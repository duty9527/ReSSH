package cred

import (
	"os"
	"path/filepath"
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
