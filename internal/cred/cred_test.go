package cred

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo"

	"ssh-continue/internal/core"
)

func TestGenerateTOTP_RFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B SHA1 seed: ASCII "12345678901234567890"
	// Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
	const rfcSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

	vectors := []struct {
		unixSec int64
		want6   string // last 6 digits of RFC 6238 8-digit SHA1 test vector
	}{
		{59, "287082"},          // RFC 8-digit: 94287082
		{1111111109, "081804"},  // RFC 8-digit: 07081804
		{1111111111, "050471"},  // RFC 8-digit: 14050471
		{1234567890, "005924"},  // RFC 8-digit: 89005924
		{2000000000, "279037"},  // RFC 8-digit: 69279037
		{20000000000, "353130"}, // RFC 8-digit: 65353130
	}

	for _, tc := range vectors {
		got, err := GenerateTOTP(rfcSeed, time.Unix(tc.unixSec, 0).UTC())
		if err != nil {
			t.Fatalf("GenerateTOTP(%d) unexpected error: %v", tc.unixSec, err)
		}
		if got != tc.want6 {
			t.Errorf("GenerateTOTP(%d) = %q, want %q", tc.unixSec, got, tc.want6)
		}
	}

	// Verify tolerance for lowercase, spaces, hyphens, and missing padding.
	formatted := "gezd-gnbv gy3t-qojq gezd gnbv gy3t qojq"
	got, err := GenerateTOTP(formatted, time.Unix(1234567890, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTP(formatted) error: %v", err)
	}
	if got != "005924" {
		t.Fatalf("GenerateTOTP(formatted) = %q, want 005924", got)
	}

	// Verify GenerateTOTP also works directly when handed an otpauth:// URI.
	uri := "otpauth://totp/SSHContinue:ops@prod?secret=" + rfcSeed + "&issuer=SSHContinue"
	gotURI, err := GenerateTOTP(uri, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("GenerateTOTP(uri) error: %v", err)
	}
	if gotURI != "287082" {
		t.Fatalf("GenerateTOTP(uri) = %q, want 287082", gotURI)
	}
}

func TestParseOTPAuthURI(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{
			name:  "raw base32 with spaces hyphens and padding",
			input: "  jbsw-y3dp ehpk 3pxp=== ",
			want:  "JBSWY3DPEHPK3PXP",
		},
		{
			name:  "standard otpauth totp URI",
			input: "otpauth://totp/Corp:alice@example.com?secret=jbswy3dpehpk3pxp&issuer=Corp&digits=6&period=30",
			want:  "JBSWY3DPEHPK3PXP",
		},
		{
			name:    "reject hotp URI",
			input:   "otpauth://hotp/Corp:alice?secret=JBSWY3DPEHPK3PXP&counter=1",
			wantErr: true,
		},
		{
			name:    "reject otpauth missing secret",
			input:   "otpauth://totp/Corp:alice?issuer=Corp",
			wantErr: true,
		},
		{
			name:    "reject invalid base32 chars",
			input:   "INVALID!@#1890",
			wantErr: true,
		},
		{
			name:    "reject empty",
			input:   "   ",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseOTPAuthURI(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if got != tc.want {
				t.Fatalf("ParseOTPAuthURI(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestMemoryStoreConcurrencyAndCRUD(t *testing.T) {
	store := NewMemoryStore()

	if store.Has("prod", core.CredPassword) {
		t.Fatal("expected empty store Has=false")
	}
	if _, ok, err := store.Get("prod", core.CredPassword); err != nil || ok {
		t.Fatalf("expected missing Get=(false, nil), got ok=%v err=%v", ok, err)
	}

	if err := store.Set("prod", core.CredPassword, "s3cr3t"); err != nil {
		t.Fatalf("Set password: %v", err)
	}
	if err := store.Set("prod", core.CredTOTPSecret, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatalf("Set totp: %v", err)
	}

	if !store.Has("prod", core.CredPassword) || !store.Has("prod", core.CredTOTPSecret) {
		t.Fatal("expected saved kinds to report Has=true")
	}

	val, ok, err := store.Get("prod", core.CredPassword)
	if err != nil || !ok || val != "s3cr3t" {
		t.Fatalf("Get password = (%q, %v, %v)", val, ok, err)
	}

	// Concurrent read/write stress under -race.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_ = store.Set("host-race", core.CredPassphrase, "pass")
				_ = store.Has("host-race", core.CredPassphrase)
				_, _, _ = store.Get("host-race", core.CredPassphrase)
			}
		}(i)
	}
	wg.Wait()

	if err := store.Delete("prod", core.CredPassword); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if store.Has("prod", core.CredPassword) {
		t.Fatal("expected password deleted")
	}
	if !store.Has("prod", core.CredTOTPSecret) {
		t.Fatal("expected totp still present")
	}

	if err := store.DeleteAll("prod"); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	if store.Has("prod", core.CredTOTPSecret) {
		t.Fatal("expected all creds deleted for prod")
	}
}

type mockSecretBackend struct {
	mu       sync.Mutex
	data     map[string][]byte
	getCalls atomic.Int64
}

func newMockSecretBackend() *mockSecretBackend {
	return &mockSecretBackend{
		data: make(map[string][]byte),
	}
}

func (m *mockSecretBackend) Get(key string) ([]byte, error) {
	m.getCalls.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	if !ok {
		return nil, mygo.ErrSecretNotFound
	}
	cp := append([]byte(nil), v...)
	return cp, nil
}

func (m *mockSecretBackend) Set(key string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = append([]byte(nil), value...)
	return nil
}

func (m *mockSecretBackend) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

func TestMyGoStorePresenceIndexNeverTouchesBackendOnHas(t *testing.T) {
	tmpDir := t.TempDir()
	idxPath := filepath.Join(tmpDir, "ssh-continue", "cred_index.json")
	backend := newMockSecretBackend()

	store := NewMyGoStore(
		WithService(DefaultServiceName),
		WithIndexPath(idxPath),
		WithBackend(backend),
	)

	const superSecret = "TOP_SECRET_NEVER_ON_DISK_998877"
	if err := store.Set("bastion", core.CredPassword, superSecret); err != nil {
		t.Fatalf("Set password: %v", err)
	}
	if err := store.Set("bastion", core.CredTOTPSecret, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatalf("Set totp: %v", err)
	}

	// Verify key format "<alias>:<kind>" in backend.
	backend.mu.Lock()
	_, hasExpectedKey := backend.data["bastion:password"]
	backend.mu.Unlock()
	if !hasExpectedKey {
		t.Fatal("expected backend key 'bastion:password'")
	}

	// Verify Has() never invokes backend.Get() (0 Keychain prompts on UI refresh).
	beforeGets := backend.getCalls.Load()
	for i := 0; i < 100; i++ {
		if !store.Has("bastion", core.CredPassword) {
			t.Fatal("expected Has(bastion, password) = true")
		}
		if store.Has("bastion", core.CredPassphrase) {
			t.Fatal("expected Has(bastion, passphrase) = false")
		}
	}
	if got := backend.getCalls.Load(); got != beforeGets {
		t.Fatalf("Has() triggered %d backend.Get calls, want 0", got-beforeGets)
	}

	// Verify index file on disk contains NO secret values!
	rawDisk, err := os.ReadFile(idxPath)
	if err != nil {
		t.Fatalf("read presence index: %v", err)
	}
	if strings.Contains(string(rawDisk), superSecret) || strings.Contains(string(rawDisk), "JBSWY3DPEHPK3PXP") {
		t.Fatalf("SECURITY VIOLATION: secret value leaked into presence index file: %s", string(rawDisk))
	}

	// Reload a brand-new MyGoStore from the persisted index file and verify Has() works immediately with 0 backend.Get calls.
	reloaded := NewMyGoStore(
		WithIndexPath(idxPath),
		WithBackend(backend),
	)
	if !reloaded.Has("bastion", core.CredPassword) || !reloaded.Has("bastion", core.CredTOTPSecret) {
		t.Fatal("reloaded store failed to restore presence index from disk")
	}
	if backend.getCalls.Load() != 0 {
		t.Fatalf("reloaded store Has() triggered backend.Get(), calls=%d", backend.getCalls.Load())
	}

	// Simulate external deletion in Keychain Access: Get() returns ErrSecretNotFound and reconciles presence index.
	_ = backend.Delete("bastion:password")
	val, ok, err := reloaded.Get("bastion", core.CredPassword)
	if err != nil || ok || val != "" {
		t.Fatalf("expected missing secret after external deletion, got (%q, %v, %v)", val, ok, err)
	}
	if reloaded.Has("bastion", core.CredPassword) {
		t.Fatal("expected stale presence index entry cleared after ErrSecretNotFound")
	}

	// DeleteAll clears remaining secrets and index entries.
	if err := reloaded.DeleteAll("bastion"); err != nil {
		t.Fatalf("DeleteAll: %v", err)
	}
	if reloaded.Has("bastion", core.CredTOTPSecret) {
		t.Fatal("expected totp cleared after DeleteAll")
	}
}

type failingSetBackend struct {
	*mockSecretBackend
	failSet bool
	failGet bool
}

func (b *failingSetBackend) Get(key string) ([]byte, error) {
	if b.failGet {
		return nil, errors.New("backend get policy denied")
	}
	return b.mockSecretBackend.Get(key)
}

func (b *failingSetBackend) Set(key string, value []byte) error {
	if b.failSet {
		return errors.New("backend set policy denied")
	}
	return b.mockSecretBackend.Set(key, value)
}

type enumerableMockBackend struct {
	*mockSecretBackend
	prefix string
	failSet bool
}

func (b *enumerableMockBackend) Set(key string, value []byte) error {
	if b.failSet {
		return errors.New("write denied")
	}
	return b.mockSecretBackend.Set(key, value)
}

func (b *enumerableMockBackend) Enumerate(prefix string) ([]EnumeratedSecret, error) {
	if b.prefix != "" && prefix != b.prefix {
		return nil, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []EnumeratedSecret
	for k, v := range b.data {
		out = append(out, EnumeratedSecret{
			TargetName: prefix + k,
			Account:    k,
			Value:      append([]byte(nil), v...),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Account < out[j].Account })
	return out, nil
}

type memFallbackVault struct {
	mu    sync.Mutex
	items map[string][]byte
}

func newMemFallbackVault() *memFallbackVault {
	return &memFallbackVault{items: make(map[string][]byte)}
}

func (v *memFallbackVault) Get(key string) ([]byte, bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	val, ok := v.items[key]
	if !ok {
		return nil, false, nil
	}
	return append([]byte(nil), val...), true, nil
}

func (v *memFallbackVault) Set(key string, value []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.items[key] = append([]byte(nil), value...)
	return nil
}

func (v *memFallbackVault) Delete(key string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.items, key)
	return nil
}

func (v *memFallbackVault) ListKeys() ([]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	keys := make([]string, 0, len(v.items))
	for k := range v.items {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func TestMyGoStoreSchemaV1BackwardCompatAndCorruptNoClobber(t *testing.T) {
	tmpDir := t.TempDir()
	idxPath := filepath.Join(tmpDir, "cred_index.json")

	// 1. Write v1 index file and ensure v1 loads and upgrades to v2 on save.
	v1JSON := `{"version":1,"hosts":{"legacy-box":["password","totp_secret"]}}`
	if err := os.WriteFile(idxPath, []byte(v1JSON), 0o600); err != nil {
		t.Fatal(err)
	}
	backend := newMockSecretBackend()
	_ = backend.Set("legacy-box:password", []byte("pw1"))
	_ = backend.Set("legacy-box:totp_secret", []byte("JBSWY3DPEHPK3PXP"))

	store := NewMyGoStore(WithIndexPath(idxPath), WithBackend(backend))
	if !store.Has("legacy-box", core.CredPassword) || !store.Has("legacy-box", core.CredTOTPSecret) {
		t.Fatal("failed to load v1 presence index")
	}

	store.ReconcileHosts([]core.HostEntry{
		{Alias: "legacy-box", HostName: "10.1.2.3", User: "ops", Port: 2222},
	})

	raw, err := os.ReadFile(idxPath)
	if err != nil {
		t.Fatal(err)
	}
	var disk presenceIndexDisk
	if err := json.Unmarshal(raw, &disk); err != nil {
		t.Fatal(err)
	}
	if disk.Version != 2 {
		t.Fatalf("expected upgraded schema version 2, got %d", disk.Version)
	}
	wantMeta := HostCredMeta{HostName: "10.1.2.3", User: "ops", Port: 2222}
	if disk.Meta["legacy-box"] != wantMeta {
		t.Fatalf("expected HostCredMeta %+v, got %+v", wantMeta, disk.Meta["legacy-box"])
	}

	// 2. Corrupt cred_index.json must never be clobbered.
	corruptPath := filepath.Join(t.TempDir(), "corrupt_index.json")
	const corruptPayload = "{not valid json!!!"
	if err := os.WriteFile(corruptPath, []byte(corruptPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	corruptStore := NewMyGoStore(WithIndexPath(corruptPath), WithBackend(backend))
	corruptStore.ReconcileHosts([]core.HostEntry{{Alias: "legacy-box", HostName: "10.1.2.3"}})
	_ = corruptStore.Set("another", core.CredPassword, "abc")

	afterRaw, err := os.ReadFile(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterRaw) != corruptPayload {
		t.Fatalf("corrupt cred_index.json was clobbered! got %q, want %q", string(afterRaw), corruptPayload)
	}
}

func TestMyGoStoreLegacyIndexDirectoryMigrationIdempotent(t *testing.T) {
	tmpDir := t.TempDir()
	primaryIdx := filepath.Join(tmpDir, "primary", "cred_index.json")
	legacyIdx := filepath.Join(tmpDir, "legacy", "cred_index.json")
	if err := os.MkdirAll(filepath.Dir(legacyIdx), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyIdx, []byte(`{"version":1,"hosts":{"old-srv":["password"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	backend := newMockSecretBackend()
	_ = backend.Set("old-srv:password", []byte("s3cr3t"))

	store := NewMyGoStore(
		WithIndexPath(primaryIdx),
		WithLegacyIndexPaths(legacyIdx),
		WithBackend(backend),
	)
	if !store.Has("old-srv", core.CredPassword) {
		t.Fatal("expected legacy index entry merged non-destructively")
	}
	// Legacy file must still exist intact.
	if _, err := os.Stat(legacyIdx); err != nil {
		t.Fatalf("legacy index file should not be deleted: %v", err)
	}

	// Delete entry and reload with same legacy path: idempotency must prevent re-importing.
	if err := store.Delete("old-srv", core.CredPassword); err != nil {
		t.Fatal(err)
	}
	reloaded := NewMyGoStore(
		WithIndexPath(primaryIdx),
		WithLegacyIndexPaths(legacyIdx),
		WithBackend(backend),
	)
	if reloaded.Has("old-srv", core.CredPassword) {
		t.Fatal("legacy index path should be recorded in migrated_paths and not re-imported")
	}
}

func TestMyGoStoreDiscoveryLegacyServiceMigrationAndWriteFailureSafety(t *testing.T) {
	tmpDir := t.TempDir()
	idxPath := filepath.Join(tmpDir, "cred_index.json")

	// Primary backend supports enumeration and already has one key ("app-only:passphrase").
	primary := &enumerableMockBackend{
		mockSecretBackend: newMockSecretBackend(),
		prefix:            DefaultServiceName + "/",
	}
	_ = primary.Set("app-only:passphrase", []byte("pass-key"))

	// Legacy service "ssh-continue" has a password that should migrate.
	legacy := &enumerableMockBackend{
		mockSecretBackend: newMockSecretBackend(),
		prefix:            "ssh-continue/",
	}
	_ = legacy.Set("win-box:password", []byte("win-secret"))

	// Legacy service "SSH Continue" fails when primary fails write -> legacy entry must remain untouched.
	legacyTitle := &enumerableMockBackend{
		mockSecretBackend: newMockSecretBackend(),
		prefix:            "SSH Continue/",
	}
	_ = legacyTitle.Set("other-box:totp_secret", []byte("JBSWY3DPEHPK3PXP"))

	// Case 1: write fails during legacy migration -> must NOT lose legacy entry or mark service migrated.
	// Disable the Windows DPAPI default fallback vault so the simulated primary write failure is observed directly.
	primary.failSet = true
	storeFail := NewMyGoStore(
		WithIndexPath(idxPath),
		WithBackend(primary),
		WithFallbackVault(nil),
		WithLegacyBackends(map[string]SecretBackend{
			"ssh-continue": legacy,
			"SSH Continue": legacyTitle,
		}),
	)
	if !storeFail.Has("app-only", core.CredPassphrase) {
		t.Fatal("expected primary enumerated credential to populate presence index")
	}
	if storeFail.Has("win-box", core.CredPassword) {
		t.Fatal("failed migration write must not mark credential present")
	}
	if _, err := legacy.Get("win-box:password"); err != nil {
		t.Fatalf("legacy entry must not be deleted on write failure: %v", err)
	}

	// Case 2: write succeeds -> both primary and legacy entries discovered and migrated.
	primary.failSet = false
	storeOK := NewMyGoStore(
		WithIndexPath(idxPath),
		WithBackend(primary),
		WithFallbackVault(nil),
		WithLegacyBackends(map[string]SecretBackend{
			"ssh-continue": legacy,
			"SSH Continue": legacyTitle,
		}),
	)
	if !storeOK.Has("win-box", core.CredPassword) || !storeOK.Has("other-box", core.CredTOTPSecret) {
		t.Fatal("expected legacy credentials migrated and indexed")
	}
	gotPW, ok, err := storeOK.Get("win-box", core.CredPassword)
	if err != nil || !ok || gotPW != "win-secret" {
		t.Fatalf("migrated secret mismatch: (%q, %v, %v)", gotPW, ok, err)
	}
}

func TestMyGoStoreLegacyServiceKnownAliasProbeAndFallbackVault(t *testing.T) {
	tmpDir := t.TempDir()
	idxPath := filepath.Join(tmpDir, "cred_index.json")

	// Simulate enterprise policy blocking OS credential backend writes/reads -> fallback vault.
	primary := &failingSetBackend{
		mockSecretBackend: newMockSecretBackend(),
		failSet:           true,
		failGet:           true,
	}
	vault := newMemFallbackVault()

	// Legacy non-enumerable backend (simulating macOS Keychain).
	legacy := newMockSecretBackend()
	_ = legacy.Set("known-host:password", []byte("legacy-mac-pw"))
	_ = legacy.Set("unknown-unconfigured:password", []byte("should-not-probe"))

	store := NewMyGoStore(
		WithIndexPath(idxPath),
		WithBackend(primary),
		WithFallbackVault(vault),
		WithLegacyBackends(map[string]SecretBackend{
			"ssh-continue": legacy,
		}),
	)

	// ReconcileHosts with known host probes only known-host, NOT unknown-unconfigured.
	beforeGets := legacy.getCalls.Load()
	store.ReconcileHosts([]core.HostEntry{
		{Alias: "known-host", HostName: "10.0.0.50", User: "alice", Port: 22},
	})
	if legacy.getCalls.Load() == beforeGets {
		t.Fatal("expected legacy lookup for known host")
	}
	if store.Has("unknown-unconfigured", core.CredPassword) {
		t.Fatal("must not probe or index unknown aliases")
	}
	if !store.Has("known-host", core.CredPassword) {
		t.Fatal("expected known-host migrated into fallback vault")
	}
	val, ok, err := store.Get("known-host", core.CredPassword)
	if err != nil || !ok || val != "legacy-mac-pw" {
		t.Fatalf("Get from fallback vault = (%q, %v, %v)", val, ok, err)
	}

	// Reload from disk + vault: vault.ListKeys restores presence on fresh startup.
	reloaded := NewMyGoStore(
		WithIndexPath(filepath.Join(tmpDir, "fresh_index.json")),
		WithBackend(primary),
		WithFallbackVault(vault),
	)
	if !reloaded.Has("known-host", core.CredPassword) {
		t.Fatal("expected fresh store to discover keys from fallback vault")
	}

	if err := reloaded.DeleteAll("known-host"); err != nil {
		t.Fatal(err)
	}
	if reloaded.Has("known-host", core.CredPassword) {
		t.Fatal("expected DeleteAll to clear fallback vault")
	}
}

func TestMyGoStoreAdhocAndRenamedAliasMigration(t *testing.T) {
	tmpDir := t.TempDir()
	idxPath := filepath.Join(tmpDir, "cred_index.json")
	backend := newMockSecretBackend()

	store := NewMyGoStore(WithIndexPath(idxPath), WithBackend(backend))
	if err := store.Set("ops@10.0.0.8:2222", core.CredPassword, "adhoc-pass"); err != nil {
		t.Fatal(err)
	}
	if err := store.Set("old-name", core.CredTOTPSecret, "JBSWY3DPEHPK3PXP"); err != nil {
		t.Fatal(err)
	}
	// Record HostCredMeta for old-name.
	store.ReconcileHosts([]core.HostEntry{
		{Alias: "old-name", HostName: "10.0.0.9", User: "admin", Port: 2200},
	})

	// Now reconcile renamed hosts.
	store.ReconcileHosts([]core.HostEntry{
		{Alias: "prod-web", HostName: "10.0.0.8", User: "ops", Port: 2222},
		{Alias: "new-name", HostName: "10.0.0.9", User: "admin", Port: 2200},
	})

	if pw, ok, err := store.Get("prod-web", core.CredPassword); err != nil || !ok || pw != "adhoc-pass" {
		t.Fatalf("expected adhoc password migrated to prod-web, got (%q, %v, %v)", pw, ok, err)
	}
	if totp, ok, err := store.Get("new-name", core.CredTOTPSecret); err != nil || !ok || totp != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("expected TOTP migrated via HostCredMeta to new-name, got (%q, %v, %v)", totp, ok, err)
	}
	// Old entries must remain preserved safely.
	if !store.Has("ops@10.0.0.8:2222", core.CredPassword) || !store.Has("old-name", core.CredTOTPSecret) {
		t.Fatal("legacy alias credentials must be preserved safely")
	}

	// Ambiguous meta (two distinct aliases with identical HostCredMeta) must NOT auto-migrate.
	if err := store.Set("dup-1", core.CredPassphrase, "p1"); err != nil {
		t.Fatal(err)
	}
	if err := store.Set("dup-2", core.CredPassphrase, "p2"); err != nil {
		t.Fatal(err)
	}
	store.ReconcileHosts([]core.HostEntry{
		{Alias: "dup-1", HostName: "10.0.0.99", User: "root", Port: 22},
		{Alias: "dup-2", HostName: "10.0.0.99", User: "root", Port: 22},
	})
	store.ReconcileHosts([]core.HostEntry{
		{Alias: "ambig-target", HostName: "10.0.0.99", User: "root", Port: 22},
	})
	if store.Has("ambig-target", core.CredPassphrase) {
		t.Fatal("ambiguous HostCredMeta match should not auto-migrate")
	}
	_ = reflect.DeepEqual(nil, nil)
}

func TestMyGoStoreReconcileIsolationCrossPortCrossUserAndStaleLegacy(t *testing.T) {
	tmpDir := t.TempDir()
	idxPath := filepath.Join(tmpDir, "cred_index.json")
	backend := newMockSecretBackend()

	store := NewMyGoStore(WithIndexPath(idxPath), WithBackend(backend))
	// Port-22 adhoc and userless adhoc entries for 10.0.0.5.
	if err := store.Set("alice@10.0.0.5", core.CredPassword, "pw-alice-22"); err != nil {
		t.Fatal(err)
	}
	if err := store.Set("10.0.0.5", core.CredPassword, "pw-userless-22"); err != nil {
		t.Fatal(err)
	}

	// 1. Different port (2222) and different users (root/bob) must NOT steal port-22 or userless secrets.
	store.ReconcileHosts([]core.HostEntry{
		{Alias: "alice-2222", HostName: "10.0.0.5", User: "alice", Port: 2222},
		{Alias: "root-22", HostName: "10.0.0.5", User: "root", Port: 22},
		{Alias: "bob-22", HostName: "10.0.0.5", User: "bob", Port: 22},
	})
	if store.Has("alice-2222", core.CredPassword) {
		t.Fatal("port-2222 host must not steal port-22 password from alice@10.0.0.5")
	}
	if store.Has("root-22", core.CredPassword) || store.Has("bob-22", core.CredPassword) {
		t.Fatal("named users must not steal userless adhoc password from 10.0.0.5")
	}

	// 2. Conflicting literal-IP HostCredMeta and hosts entry must prevent leakage even to userless port-22 host.
	store2 := NewMyGoStore(WithIndexPath(filepath.Join(tmpDir, "idx2.json")), WithBackend(newMockSecretBackend()))
	_ = store2.Set("10.0.0.6", core.CredPassword, "literal-alice-2222")
	// Record meta for literal alias "10.0.0.6" as alice:2222.
	store2.ReconcileHosts([]core.HostEntry{
		{Alias: "10.0.0.6", HostName: "10.0.0.6", User: "alice", Port: 2222},
	})
	store2.ReconcileHosts([]core.HostEntry{
		{Alias: "10.0.0.6", HostName: "10.0.0.6", User: "alice", Port: 2222},
		{Alias: "userless-22", HostName: "10.0.0.6", User: "", Port: 22},
		{Alias: "bob-22", HostName: "10.0.0.6", User: "bob", Port: 22},
	})
	if store2.Has("userless-22", core.CredPassword) || store2.Has("bob-22", core.CredPassword) {
		t.Fatal("conflicting HostCredMeta/hosts entry leaked credential across user/port")
	}

	// 3. Stale legacy service password must NOT overwrite newer primary secret when cred_index.json is missing.
	primary := newMockSecretBackend()
	_ = primary.Set("prod:password", []byte("newer-primary-pw"))
	legacy := newMockSecretBackend()
	_ = legacy.Set("prod:password", []byte("stale-legacy-pw"))

	store3 := NewMyGoStore(
		WithIndexPath(filepath.Join(tmpDir, "missing_idx.json")),
		WithBackend(primary),
		WithLegacyBackends(map[string]SecretBackend{"ssh-continue": legacy}),
	)
	store3.ReconcileHosts([]core.HostEntry{
		{Alias: "prod", HostName: "10.0.0.7", User: "root", Port: 22},
	})
	gotPW, ok, err := store3.Get("prod", core.CredPassword)
	if err != nil || !ok || gotPW != "newer-primary-pw" {
		t.Fatalf("stale legacy overwrote newer primary secret: (%q, %v, %v)", gotPW, ok, err)
	}
}
