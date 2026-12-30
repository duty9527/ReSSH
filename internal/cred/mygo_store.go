package cred

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/egoist/mygo"

	"ssh-continue/internal/core"
)

const (
	// DefaultServiceName is the system credential store service identifier.
	DefaultServiceName  = "io.sshcontinue.app"
	maxSecretKeyLen     = 250
	currentIndexVersion = 2
)

var (
	_ core.CredStore = (*MyGoStore)(nil)

	allKnownKinds = []core.CredKind{
		core.CredPassword,
		core.CredPassphrase,
		core.CredTOTPSecret,
	}

	legacyServiceNames = []string{"ssh-continue", "SSH Continue"}
)

// HostCredMeta records non-secret host target metadata alongside presence entries
// so renamed or ad-hoc aliases can safely recover existing credentials on upgrade.
type HostCredMeta struct {
	HostName string `json:"host_name,omitempty"`
	User     string `json:"user,omitempty"`
	Port     int    `json:"port,omitempty"`
}

// EnumeratedSecret represents a discovered credential entry from OS enumeration.
type EnumeratedSecret struct {
	TargetName string
	Account    string
	Value      []byte
}

// SecretBackend abstracts the underlying OS secret storage (defaulting to mygo.Secrets).
type SecretBackend interface {
	Get(key string) ([]byte, error)
	Set(key string, value []byte) error
	Delete(key string) error
}

// EnumerableBackend is an optional capability for backends that support prefix enumeration.
type EnumerableBackend interface {
	Enumerate(prefix string) ([]EnumeratedSecret, error)
}

// FallbackVault stores secrets encrypted on disk when the OS credential store fails.
type FallbackVault interface {
	Get(key string) ([]byte, bool, error)
	Set(key string, value []byte) error
	Delete(key string) error
	ListKeys() ([]string, error)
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
		s.customIndexPath = true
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

// WithFallbackVault injects a custom FallbackVault (primarily for unit tests).
func WithFallbackVault(v FallbackVault) MyGoOption {
	return func(s *MyGoStore) {
		s.vault = v
		s.customVault = true
	}
}

// WithLegacyBackends injects custom SecretBackends keyed by legacy service name (primarily for unit tests).
func WithLegacyBackends(backends map[string]SecretBackend) MyGoOption {
	return func(s *MyGoStore) {
		if len(backends) > 0 {
			s.legacyBackends = make(map[string]SecretBackend, len(backends))
			for k, v := range backends {
				if v != nil {
					s.legacyBackends[k] = v
				}
			}
		}
	}
}

// WithLegacyIndexPaths overrides or supplements alternate legacy cred_index.json locations.
func WithLegacyIndexPaths(paths ...string) MyGoOption {
	return func(s *MyGoStore) {
		for _, p := range paths {
			if p != "" {
				s.legacyIndexPaths = append(s.legacyIndexPaths, p)
			}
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
	Version          int                        `json:"version"`
	Hosts            map[string][]core.CredKind `json:"hosts"`
	Meta             map[string]HostCredMeta    `json:"meta,omitempty"`
	MigratedServices []string                   `json:"migrated_services,omitempty"`
	MigratedPaths    []string                   `json:"migrated_paths,omitempty"`
}

// MyGoStore wraps mygo.Secrets ("io.sshcontinue.app", key "<alias>:<kind>")
// and maintains a non-secret presence index so Has(alias, kind) never triggers
// macOS Keychain authorization dialogs during UI refresh.
type MyGoStore struct {
	mu               sync.RWMutex
	service          string
	indexPath        string
	customIndexPath  bool
	backend          SecretBackend
	customBackend    bool
	vault            FallbackVault
	customVault      bool
	legacyBackends   map[string]SecretBackend
	legacyIndexPaths []string

	indexCorrupt     bool
	present          map[string]map[core.CredKind]bool
	meta             map[string]HostCredMeta
	migratedServices map[string]bool
	migratedPaths    map[string]bool
	hashedDiscovered map[string]bool
}

// NewMyGoStore constructs a MyGoStore and loads any existing non-secret presence index.
func NewMyGoStore(opts ...MyGoOption) *MyGoStore {
	s := &MyGoStore{
		service:          DefaultServiceName,
		indexPath:        DefaultIndexPath(),
		backend:          mygoSecretsAdapter{mod: mygo.Secrets.Service(DefaultServiceName)},
		present:          make(map[string]map[core.CredKind]bool),
		meta:             make(map[string]HostCredMeta),
		migratedServices: make(map[string]bool),
		migratedPaths:    make(map[string]bool),
		hashedDiscovered: make(map[string]bool),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if !s.customVault && s.indexPath != "" {
		s.vault = newDefaultFallbackVault(s.indexPath)
	}
	s.loadIndex()
	if !s.customIndexPath || len(s.legacyIndexPaths) > 0 {
		s.migrateLegacyIndexFiles()
	}
	s.discoverCredentials()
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

func parseSecretKey(account string) (alias string, kind core.CredKind, ok bool) {
	idx := strings.LastIndex(account, ":")
	if idx <= 0 || idx == len(account)-1 {
		return "", "", false
	}
	alias = account[:idx]
	kind = core.CredKind(account[idx+1:])
	for _, k := range allKnownKinds {
		if kind == k {
			return alias, kind, true
		}
	}
	return "", "", false
}

func isHashedAliasKey(alias string) bool {
	return strings.HasPrefix(alias, "sha256-") && len(alias) == len("sha256-")+32
}

func (s *MyGoStore) Get(alias string, kind core.CredKind) (string, bool, error) {
	if alias == "" || kind == "" {
		return "", false, nil
	}
	key := makeSecretKey(alias, kind)
	data, err := s.backend.Get(key)
	if err == nil {
		s.markPresent(alias, kind)
		return string(data), true, nil
	}
	if s.vault != nil {
		if vData, ok, vErr := s.vault.Get(key); vErr == nil && ok {
			s.markPresent(alias, kind)
			return string(vData), true, nil
		}
	}
	if errors.Is(err, mygo.ErrSecretNotFound) {
		s.markAbsent(alias, kind)
		return "", false, nil
	}
	return "", false, err
}

func (s *MyGoStore) Set(alias string, kind core.CredKind, value string) error {
	if alias == "" {
		return errors.New("credential alias must not be empty")
	}
	if kind == "" {
		return errors.New("credential kind must not be empty")
	}
	key := makeSecretKey(alias, kind)
	valBytes := []byte(value)
	err := s.backend.Set(key, valBytes)
	if err == nil {
		if s.vault != nil {
			_ = s.vault.Delete(key)
		}
		s.markPresent(alias, kind)
		return nil
	}
	if s.vault != nil {
		if vErr := s.vault.Set(key, valBytes); vErr == nil {
			s.markPresent(alias, kind)
			return nil
		}
	}
	return err
}

func (s *MyGoStore) Delete(alias string, kind core.CredKind) error {
	if alias == "" || kind == "" {
		return nil
	}
	key := makeSecretKey(alias, kind)
	var firstErr error
	if err := s.backend.Delete(key); err != nil && !errors.Is(err, mygo.ErrSecretNotFound) {
		firstErr = err
	}
	if s.vault != nil {
		if vErr := s.vault.Delete(key); vErr != nil && firstErr == nil {
			firstErr = vErr
		}
	}
	if firstErr != nil {
		return firstErr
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
		key := makeSecretKey(alias, k)
		if err := s.backend.Delete(key); err != nil && !errors.Is(err, mygo.ErrSecretNotFound) {
			if firstErr == nil {
				firstErr = err
			}
		}
		if s.vault != nil {
			if vErr := s.vault.Delete(key); vErr != nil && firstErr == nil {
				firstErr = vErr
			}
		}
	}
	if firstErr != nil {
		return firstErr
	}

	s.mu.Lock()
	_, existed := s.present[alias]
	_, hadMeta := s.meta[alias]
	delete(s.present, alias)
	delete(s.meta, alias)
	if existed || hadMeta {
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

// ReconcileHosts discovers/migrates OS credentials, migrates legacy aliases matching
// the same target host/user/port, and updates non-secret HostCredMeta in cred_index.json.
func (s *MyGoStore) ReconcileHosts(hosts []core.HostEntry) {
	s.discoverCredentials()
	s.migrateLegacyServicesForKnownAliases(hosts)

	// Map any hashed long-alias keys discovered during enumeration back to hosts.
	s.mu.Lock()
	changed := false
	for _, h := range hosts {
		if h.Alias == "" {
			continue
		}
		for _, k := range allKnownKinds {
			if !s.hasLocked(h.Alias, k) {
				if s.hashedDiscovered[makeSecretKey(h.Alias, k)] {
					s.setPresentLocked(h.Alias, k)
					changed = true
				}
			}
		}
	}
	if changed {
		_ = s.saveIndexLocked()
	}
	s.mu.Unlock()

	// Migrate credentials from legacy target-derived or meta-matched aliases to h.Alias.
	hostByAlias := make(map[string]core.HostEntry, len(hosts))
	for _, h := range hosts {
		if h.Alias != "" {
			hostByAlias[h.Alias] = h
		}
	}
	for _, h := range hosts {
		if h.Alias == "" {
			continue
		}
		for _, kind := range allKnownKinds {
			if s.Has(h.Alias, kind) {
				continue
			}
			candidates := s.candidateLegacyAliases(h, kind, hostByAlias)
			for _, cand := range candidates {
				if cand == "" || cand == h.Alias || !s.Has(cand, kind) {
					continue
				}
				val, ok, err := s.Get(cand, kind)
				if err != nil || !ok {
					continue
				}
				if serr := s.Set(h.Alias, kind, val); serr == nil {
					break
				}
			}
		}
	}

	// Record HostCredMeta for every host that has saved credentials.
	s.mu.Lock()
	metaChanged := false
	for _, h := range hosts {
		if h.Alias == "" || !s.hasAnyLocked(h.Alias) {
			continue
		}
		want := HostCredMeta{
			HostName: strings.TrimSpace(h.EffectiveHostName()),
			User:     strings.TrimSpace(h.User),
			Port:     h.EffectivePort(),
		}
		if cur, ok := s.meta[h.Alias]; !ok || cur != want {
			s.meta[h.Alias] = want
			metaChanged = true
		}
	}
	if metaChanged {
		_ = s.saveIndexLocked()
	}
	s.mu.Unlock()
}

func (s *MyGoStore) candidateLegacyAliases(h core.HostEntry, kind core.CredKind, hostByAlias map[string]core.HostEntry) []string {
	effHost := strings.TrimSpace(h.EffectiveHostName())
	if effHost == "" {
		return nil
	}
	effPort := h.EffectivePort()
	user := strings.TrimSpace(h.User)

	s.mu.RLock()
	defer s.mu.RUnlock()

	var out []string
	seen := make(map[string]struct{}, 8)
	add := func(cand string) {
		if cand == "" || cand == h.Alias {
			return
		}
		if _, dup := seen[cand]; dup {
			return
		}
		if m, ok := s.meta[cand]; ok && strings.TrimSpace(m.HostName) != "" && !metaMatchesHost(m, effHost, effPort, user) {
			return
		}
		if other, ok := hostByAlias[cand]; ok {
			if !strings.EqualFold(strings.TrimSpace(other.EffectiveHostName()), effHost) ||
				other.EffectivePort() != effPort ||
				strings.TrimSpace(other.User) != user {
				return
			}
		}
		seen[cand] = struct{}{}
		out = append(out, cand)
	}

	if user != "" {
		add(fmt.Sprintf("%s@%s:%d", user, effHost, effPort))
		if strings.Contains(effHost, ":") {
			add(fmt.Sprintf("%s@[%s]:%d", user, effHost, effPort))
		}
		if effPort == 22 {
			add(user + "@" + effHost)
			if strings.Contains(effHost, ":") {
				add(fmt.Sprintf("%s@[%s]", user, effHost))
			}
		}
	} else {
		add(fmt.Sprintf("%s:%d", effHost, effPort))
		if strings.Contains(effHost, ":") {
			add(fmt.Sprintf("[%s]:%d", effHost, effPort))
		}
		if effPort == 22 {
			add(effHost)
			if strings.Contains(effHost, ":") {
				add("[" + effHost + "]")
			}
		}
	}

	// Check unique HostCredMeta match among indexed aliases.
	var metaMatches []string
	for oldAlias, m := range s.meta {
		if oldAlias == "" || oldAlias == h.Alias {
			continue
		}
		if !s.hasLocked(oldAlias, kind) {
			continue
		}
		if metaMatchesHost(m, effHost, effPort, user) {
			metaMatches = append(metaMatches, oldAlias)
		}
	}

	if len(metaMatches) == 1 {
		add(metaMatches[0])
	}
	return out
}

func metaMatchesHost(m HostCredMeta, effHost string, effPort int, user string) bool {
	if strings.TrimSpace(m.HostName) == "" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(m.HostName), effHost) {
		return false
	}
	mPort := m.Port
	if mPort <= 0 {
		mPort = 22
	}
	if mPort != effPort {
		return false
	}
	return strings.TrimSpace(m.User) == user
}

func (s *MyGoStore) discoverCredentials() {
	changed := false

	// 1. Discover entries in primary service (via EnumerableBackend or Windows CredEnumerateW).
	if items, supported := s.enumerateService(s.service, s.backend); supported {
		s.mu.Lock()
		for _, item := range items {
			if alias, kind, ok := parseSecretKey(item.Account); ok {
				if isHashedAliasKey(alias) {
					s.hashedDiscovered[item.Account] = true
				} else if !s.hasLocked(alias, kind) {
					s.setPresentLocked(alias, kind)
					changed = true
				}
			}
		}
		s.mu.Unlock()
	}

	// 2. Discover & migrate legacy service prefixes when enumerating is supported.
	if s.service == DefaultServiceName || len(s.legacyBackends) > 0 {
		for _, legacySvc := range legacyServiceNames {
			s.mu.RLock()
			alreadyMigrated := s.migratedServices[legacySvc]
			s.mu.RUnlock()
			if alreadyMigrated {
				continue
			}

			var lb SecretBackend
			if s.legacyBackends != nil {
				lb = s.legacyBackends[legacySvc]
			}
			items, supported := s.enumerateService(legacySvc, lb)
			if !supported {
				continue
			}

			allOK := true
			for _, item := range items {
				if item.Account == "" {
					continue
				}
				if _, gerr := s.backend.Get(item.Account); gerr != nil {
					if serr := s.writeWithFallback(item.Account, item.Value); serr != nil {
						allOK = false
						continue
					}
					// Verify written bytes match before marking migrated.
					if verify, verr := s.readWithFallback(item.Account); verr != nil || !bytes.Equal(verify, item.Value) {
						allOK = false
						continue
					}
				}
				if alias, kind, ok := parseSecretKey(item.Account); ok {
					s.mu.Lock()
					if isHashedAliasKey(alias) {
						s.hashedDiscovered[item.Account] = true
					} else if !s.hasLocked(alias, kind) {
						s.setPresentLocked(alias, kind)
						changed = true
					}
					s.mu.Unlock()
				}
			}

			if allOK {
				s.mu.Lock()
				if !s.migratedServices[legacySvc] {
					s.migratedServices[legacySvc] = true
					changed = true
				}
				s.mu.Unlock()
			}
		}
	}

	// 3. Discover entries stored in fallback DPAPI vault.
	if s.vault != nil {
		if keys, err := s.vault.ListKeys(); err == nil {
			s.mu.Lock()
			for _, key := range keys {
				if alias, kind, ok := parseSecretKey(key); ok {
					if isHashedAliasKey(alias) {
						s.hashedDiscovered[key] = true
					} else if !s.hasLocked(alias, kind) {
						s.setPresentLocked(alias, kind)
						changed = true
					}
				}
			}
			s.mu.Unlock()
		}
	}

	if changed {
		s.mu.Lock()
		_ = s.saveIndexLocked()
		s.mu.Unlock()
	}
}

func (s *MyGoStore) enumerateService(service string, b SecretBackend) ([]EnumeratedSecret, bool) {
	if b != nil {
		if eb, ok := b.(EnumerableBackend); ok {
			items, err := eb.Enumerate(service + "/")
			if err != nil {
				return nil, true
			}
			return items, true
		}
	}
	if !s.customBackend && runtime.GOOS == "windows" {
		items, err := enumeratePlatformCredentials(service)
		if err != nil {
			return nil, true
		}
		return items, true
	}
	return nil, false
}

func (s *MyGoStore) migrateLegacyServicesForKnownAliases(hosts []core.HostEntry) {
	if s.service != DefaultServiceName && len(s.legacyBackends) == 0 {
		return
	}

	// Collect known/indexed aliases without probing arbitrary unknown aliases.
	knownSet := make(map[string]struct{}, len(hosts))
	var knownAliases []string
	addKnown := func(a string) {
		if a == "" {
			return
		}
		if _, dup := knownSet[a]; dup {
			return
		}
		knownSet[a] = struct{}{}
		knownAliases = append(knownAliases, a)
	}

	s.mu.RLock()
	for alias := range s.present {
		addKnown(alias)
	}
	s.mu.RUnlock()
	for _, h := range hosts {
		addKnown(h.Alias)
	}
	if len(knownAliases) == 0 {
		return
	}

	for _, legacySvc := range legacyServiceNames {
		s.mu.RLock()
		already := s.migratedServices[legacySvc]
		s.mu.RUnlock()
		if already {
			continue
		}

		lb := s.legacyBackendFor(legacySvc)
		if lb == nil {
			continue
		}

		allOK := true
		changed := false
		for _, alias := range knownAliases {
			for _, kind := range allKnownKinds {
				if s.Has(alias, kind) {
					continue
				}
				key := makeSecretKey(alias, kind)
				if _, gerr := s.readWithFallback(key); gerr == nil {
					s.mu.Lock()
					s.setPresentLocked(alias, kind)
					s.mu.Unlock()
					changed = true
					continue
				}
				val, err := lb.Get(key)
				if err != nil {
					continue
				}
				if werr := s.writeWithFallback(key, val); werr != nil {
					allOK = false
					continue
				}
				if verify, verr := s.readWithFallback(key); verr != nil || !bytes.Equal(verify, val) {
					allOK = false
					continue
				}
				s.mu.Lock()
				s.setPresentLocked(alias, kind)
				s.mu.Unlock()
				changed = true
			}
		}

		if allOK {
			s.mu.Lock()
			if !s.migratedServices[legacySvc] {
				s.migratedServices[legacySvc] = true
				changed = true
			}
			s.mu.Unlock()
		}
		if changed {
			s.mu.Lock()
			_ = s.saveIndexLocked()
			s.mu.Unlock()
		}
	}
}

func (s *MyGoStore) legacyBackendFor(svc string) SecretBackend {
	if s.legacyBackends != nil {
		if b, ok := s.legacyBackends[svc]; ok {
			return b
		}
	}
	if s.customBackend {
		return nil
	}
	return mygoSecretsAdapter{mod: mygo.Secrets.Service(svc)}
}

func (s *MyGoStore) writeWithFallback(key string, val []byte) error {
	err := s.backend.Set(key, val)
	if err == nil {
		if s.vault != nil {
			_ = s.vault.Delete(key)
		}
		return nil
	}
	if s.vault != nil {
		if vErr := s.vault.Set(key, val); vErr == nil {
			return nil
		}
	}
	return err
}

func (s *MyGoStore) readWithFallback(key string) ([]byte, error) {
	data, err := s.backend.Get(key)
	if err == nil {
		return data, nil
	}
	if s.vault != nil {
		if vData, ok, vErr := s.vault.Get(key); vErr == nil && ok {
			return vData, nil
		}
	}
	return nil, err
}

func (s *MyGoStore) migrateLegacyIndexFiles() {
	candidates := s.candidateLegacyIndexPaths()
	if len(candidates) == 0 {
		return
	}

	changed := false
	for _, legacyPath := range candidates {
		cleanPath := filepath.Clean(legacyPath)
		s.mu.RLock()
		done := s.migratedPaths[cleanPath]
		s.mu.RUnlock()
		if done {
			continue
		}

		raw, err := os.ReadFile(cleanPath)
		if err != nil {
			continue
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var disk presenceIndexDisk
		if err := json.Unmarshal(raw, &disk); err != nil {
			// Never clobber or mark corrupt legacy files as migrated.
			continue
		}

		s.mu.Lock()
		for alias, kinds := range disk.Hosts {
			if alias == "" {
				continue
			}
			for _, k := range kinds {
				if k != "" && !s.hasLocked(alias, k) {
					s.setPresentLocked(alias, k)
					changed = true
				}
			}
		}
		for alias, m := range disk.Meta {
			if alias == "" {
				continue
			}
			cur := s.meta[alias]
			merged := cur
			if merged.HostName == "" {
				merged.HostName = m.HostName
			}
			if merged.User == "" {
				merged.User = m.User
			}
			if merged.Port <= 0 {
				merged.Port = m.Port
			}
			if merged != cur {
				s.meta[alias] = merged
				changed = true
			}
		}
		for _, svc := range disk.MigratedServices {
			if svc != "" && !s.migratedServices[svc] {
				s.migratedServices[svc] = true
				changed = true
			}
		}
		s.migratedPaths[cleanPath] = true
		changed = true
		s.mu.Unlock()
	}

	if changed {
		s.mu.Lock()
		_ = s.saveIndexLocked()
		s.mu.Unlock()
	}
}

func (s *MyGoStore) candidateLegacyIndexPaths() []string {
	var raw []string
	if len(s.legacyIndexPaths) > 0 {
		raw = append(raw, s.legacyIndexPaths...)
	}
	if !s.customIndexPath {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			raw = append(raw, filepath.Join(home, ".config", "ssh-continue", "cred_index.json"))
		}
		if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
			raw = append(raw, filepath.Join(xdg, "ssh-continue", "cred_index.json"))
		}
		if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
			raw = append(raw, filepath.Join(localAppData, "ssh-continue", "cred_index.json"))
		}
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			raw = append(raw, filepath.Join(appData, "ssh-continue", "cred_index.json"))
		}
	}

	curClean := ""
	if s.indexPath != "" {
		curClean = filepath.Clean(s.indexPath)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if p == "" {
			continue
		}
		c := filepath.Clean(p)
		if c == curClean {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	return out
}

func (s *MyGoStore) hasLocked(alias string, kind core.CredKind) bool {
	byKind, ok := s.present[alias]
	return ok && byKind[kind]
}

func (s *MyGoStore) hasAnyLocked(alias string) bool {
	byKind, ok := s.present[alias]
	if !ok {
		return false
	}
	for _, v := range byKind {
		if v {
			return true
		}
	}
	return false
}

func (s *MyGoStore) setPresentLocked(alias string, kind core.CredKind) {
	byKind, ok := s.present[alias]
	if !ok {
		byKind = make(map[core.CredKind]bool)
		s.present[alias] = byKind
	}
	byKind[kind] = true
}

func (s *MyGoStore) markPresent(alias string, kind core.CredKind) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasLocked(alias, kind) {
		s.setPresentLocked(alias, kind)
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
		delete(s.meta, alias)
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
	if len(bytes.TrimSpace(raw)) == 0 {
		return
	}
	var disk presenceIndexDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		s.mu.Lock()
		s.indexCorrupt = true
		s.mu.Unlock()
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
	for alias, m := range disk.Meta {
		if alias != "" && (m.HostName != "" || m.User != "" || m.Port > 0) {
			s.meta[alias] = m
		}
	}
	for _, svc := range disk.MigratedServices {
		if svc != "" {
			s.migratedServices[svc] = true
		}
	}
	for _, p := range disk.MigratedPaths {
		if p != "" {
			s.migratedPaths[filepath.Clean(p)] = true
		}
	}
}

func (s *MyGoStore) saveIndexLocked() error {
	if s.indexPath == "" || s.indexCorrupt {
		return nil
	}

	disk := presenceIndexDisk{
		Version: currentIndexVersion,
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
	if len(s.meta) > 0 {
		disk.Meta = make(map[string]HostCredMeta, len(s.meta))
		for alias, m := range s.meta {
			if _, ok := disk.Hosts[alias]; ok && (m.HostName != "" || m.User != "" || m.Port > 0) {
				disk.Meta[alias] = m
			}
		}
		if len(disk.Meta) == 0 {
			disk.Meta = nil
		}
	}
	if len(s.migratedServices) > 0 {
		for svc := range s.migratedServices {
			disk.MigratedServices = append(disk.MigratedServices, svc)
		}
		sort.Strings(disk.MigratedServices)
	}
	if len(s.migratedPaths) > 0 {
		for p := range s.migratedPaths {
			disk.MigratedPaths = append(disk.MigratedPaths, p)
		}
		sort.Strings(disk.MigratedPaths)
	}

	encoded, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.indexPath, encoded, 0o600, ".cred_index-*.tmp")
}

func atomicWriteFile(path string, data []byte, perm os.FileMode, tmpPattern string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, tmpPattern)
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
