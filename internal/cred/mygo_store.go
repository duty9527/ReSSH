package cred

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/egoist/mygo"

	"ssh-continue/internal/core"
)

const (
	// DefaultServiceName is the system credential store service identifier.
	DefaultServiceName = "io.sshcontinue.app"
	maxSecretKeyLen    = 250
)

var _ core.CredStore = (*MyGoStore)(nil)

var allKnownKinds = []core.CredKind{
	core.CredPassword,
	core.CredPassphrase,
	core.CredTOTPSecret,
}

// SecretBackend abstracts the underlying OS secret storage (defaulting to mygo.Secrets).
type SecretBackend interface {
	Get(key string) ([]byte, error)
	Set(key string, value []byte) error
	Delete(key string) error
}

type mygoSecretsAdapter struct {
	mod mygo.SecretsModule
}

func (a mygoSecretsAdapter) Get(key string) ([]byte, error) {
	return a.mod.Get(key)
}

func (a mygoSecretsAdapter) Set(key string, value []byte) error {
	return a.mod.Set(key, value)
}

func (a mygoSecretsAdapter) Delete(key string) error {
	return a.mod.Delete(key)
}

// MyGoOption configures a MyGoStore instance.
type MyGoOption func(*MyGoStore)

// WithService overrides the Keychain / Credential Manager service identifier.
func WithService(service string) MyGoOption {
	return func(s *MyGoStore) {
		if service != "" {
			s.service = service
			if !s.customBackend {
				s.backend = mygoSecretsAdapter{mod: mygo.Secrets.Service(service)}
			}
		}
	}
}

// WithIndexPath overrides the JSON file path used for the non-secret presence index.
// Passing an empty string disables disk persistence (in-memory presence index only).
func WithIndexPath(path string) MyGoOption {
	return func(s *MyGoStore) {
		s.indexPath = path
	}
}

// WithBackend injects a custom SecretBackend (primarily for unit tests).
func WithBackend(b SecretBackend) MyGoOption {
	return func(s *MyGoStore) {
		if b != nil {
			s.backend = b
			s.customBackend = true
		}
	}
}

// DefaultIndexPath returns the non-secret presence index path under the user's config directory.
func DefaultIndexPath() string {
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "ssh-continue", "cred_index.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "ssh-continue", "cred_index.json")
	}
	return ""
}

type presenceIndexDisk struct {
	Version int                         `json:"version"`
	Hosts   map[string][]core.CredKind  `json:"hosts"`
}

// MyGoStore wraps mygo.Secrets ("io.sshcontinue.app", key "<alias>:<kind>")
// and maintains a non-secret presence index so Has(alias, kind) never triggers
// macOS Keychain authorization dialogs during UI refresh.
type MyGoStore struct {
	mu            sync.RWMutex
	service       string
	indexPath     string
	backend       SecretBackend
	customBackend bool
	present       map[string]map[core.CredKind]bool
}

// NewMyGoStore constructs a MyGoStore and loads any existing non-secret presence index.
func NewMyGoStore(opts ...MyGoOption) *MyGoStore {
	s := &MyGoStore{
		service:   DefaultServiceName,
		indexPath: DefaultIndexPath(),
		backend:   mygoSecretsAdapter{mod: mygo.Secrets.Service(DefaultServiceName)},
		present:   make(map[string]map[core.CredKind]bool),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	s.loadIndex()
	return s
}

func makeSecretKey(alias string, kind core.CredKind) string {
	raw := fmt.Sprintf("%s:%s", alias, kind)
	if len(raw) <= maxSecretKeyLen {
		return raw
	}
	sum := sha256.Sum256([]byte(alias))
	return fmt.Sprintf("sha256-%s:%s", hex.EncodeToString(sum[:16]), kind)
}

func (s *MyGoStore) Get(alias string, kind core.CredKind) (string, bool, error) {
	if alias == "" || kind == "" {
		return "", false, nil
	}
	data, err := s.backend.Get(makeSecretKey(alias, kind))
	if err != nil {
		if errors.Is(err, mygo.ErrSecretNotFound) {
			s.markAbsent(alias, kind)
			return "", false, nil
		}
		return "", false, err
	}
	s.markPresent(alias, kind)
	return string(data), true, nil
}

func (s *MyGoStore) Set(alias string, kind core.CredKind, value string) error {
	if alias == "" {
		return errors.New("credential alias must not be empty")
	}
	if kind == "" {
		return errors.New("credential kind must not be empty")
	}
	if err := s.backend.Set(makeSecretKey(alias, kind), []byte(value)); err != nil {
		return err
	}
	s.markPresent(alias, kind)
	return nil
}

func (s *MyGoStore) Delete(alias string, kind core.CredKind) error {
	if alias == "" || kind == "" {
		return nil
	}
	if err := s.backend.Delete(makeSecretKey(alias, kind)); err != nil && !errors.Is(err, mygo.ErrSecretNotFound) {
		return err
	}
	s.markAbsent(alias, kind)
	return nil
}

func (s *MyGoStore) DeleteAll(alias string) error {
	if alias == "" {
		return nil
	}

	kindsToDelete := make(map[core.CredKind]struct{}, len(allKnownKinds))
	for _, k := range allKnownKinds {
		kindsToDelete[k] = struct{}{}
	}

	s.mu.RLock()
	for k := range s.present[alias] {
		kindsToDelete[k] = struct{}{}
	}
	s.mu.RUnlock()

	var firstErr error
	for k := range kindsToDelete {
		if err := s.backend.Delete(makeSecretKey(alias, k)); err != nil && !errors.Is(err, mygo.ErrSecretNotFound) {
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if firstErr != nil {
		return firstErr
	}

	s.mu.Lock()
	_, existed := s.present[alias]
	delete(s.present, alias)
	if existed {
		_ = s.saveIndexLocked()
	}
	s.mu.Unlock()
	return nil
}

// Has checks the non-secret presence index in memory without touching Keychain / Secret Service.
func (s *MyGoStore) Has(alias string, kind core.CredKind) bool {
	if alias == "" || kind == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	byKind, ok := s.present[alias]
	if !ok {
		return false
	}
	return byKind[kind]
}

func (s *MyGoStore) markPresent(alias string, kind core.CredKind) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byKind, ok := s.present[alias]
	if !ok {
		byKind = make(map[core.CredKind]bool)
		s.present[alias] = byKind
	}
	if !byKind[kind] {
		byKind[kind] = true
		_ = s.saveIndexLocked()
	}
}

func (s *MyGoStore) markAbsent(alias string, kind core.CredKind) {
	s.mu.Lock()
	defer s.mu.Unlock()
	byKind, ok := s.present[alias]
	if !ok || !byKind[kind] {
		return
	}
	delete(byKind, kind)
	if len(byKind) == 0 {
		delete(s.present, alias)
	}
	_ = s.saveIndexLocked()
}

func (s *MyGoStore) loadIndex() {
	if s.indexPath == "" {
		return
	}
	raw, err := os.ReadFile(s.indexPath)
	if err != nil {
		return
	}
	var disk presenceIndexDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for alias, kinds := range disk.Hosts {
		if alias == "" || len(kinds) == 0 {
			continue
		}
		m := make(map[core.CredKind]bool, len(kinds))
		for _, k := range kinds {
			if k != "" {
				m[k] = true
			}
		}
		if len(m) > 0 {
			s.present[alias] = m
		}
	}
}

func (s *MyGoStore) saveIndexLocked() error {
	if s.indexPath == "" {
		return nil
	}
	dir := filepath.Dir(s.indexPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	disk := presenceIndexDisk{
		Version: 1,
		Hosts:   make(map[string][]core.CredKind, len(s.present)),
	}
	for alias, byKind := range s.present {
		if len(byKind) == 0 {
			continue
		}
		kinds := make([]core.CredKind, 0, len(byKind))
		for k, ok := range byKind {
			if ok {
				kinds = append(kinds, k)
			}
		}
		sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
		disk.Hosts[alias] = kinds
	}

	encoded, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}

	tmpFile, err := os.CreateTemp(dir, ".cred_index-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmpFile.Write(encoded); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.indexPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}
