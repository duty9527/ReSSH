package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ssh-continue/internal/backend/openssh"
	"ssh-continue/internal/core"
	"ssh-continue/internal/cred"
	"ssh-continue/internal/ipc"
)

func TestSelectBackendKind(t *testing.T) {
	cases := []struct {
		env     string
		goos    string
		want    string
		wantErr bool
	}{
		{"", "darwin", "openssh", false},
		{"", "linux", "openssh", false},
		{"", "windows", "gomux", false},
		{"gomux", "darwin", "gomux", false},
		{"OPENSSH", "windows", "openssh", false},
		{"invalid", "darwin", "", true},
	}

	for _, tc := range cases {
		got, err := selectBackendKind(tc.env, tc.goos)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("selectBackendKind(%q, %q) expected error, got %q", tc.env, tc.goos, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("selectBackendKind(%q, %q) = (%q, %v), want (%q, nil)", tc.env, tc.goos, got, err, tc.want)
		}
	}
}

func TestTOTPNormalizingAndFallbackStore(t *testing.T) {
	failingPrimary := &brokenCredStore{}
	fb := &fallbackCredStore{
		primary:  failingPrimary,
		fallback: cred.NewMemoryStore(),
	}
	store := &totpNormalizingStore{inner: fb}

	uri := "otpauth://totp/Corp:alice?secret=jbsw-y3dp-ehpk-3pxp&issuer=Corp"
	if err := store.Set("jump", core.CredTOTPSecret, uri); err != nil {
		t.Fatalf("Set valid otpauth URI failed: %v", err)
	}
	if !store.Has("jump", core.CredTOTPSecret) {
		t.Fatal("expected Has(jump, CredTOTPSecret) == true")
	}
	got, ok, err := store.Get("jump", core.CredTOTPSecret)
	if err != nil || !ok || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Get normalized TOTP = (%q, %v, %v), want JBSWY3DPEHPK3PXP", got, ok, err)
	}

	if err := store.Set("jump", core.CredTOTPSecret, "%%%invalid%%%"); err == nil {
		t.Fatal("expected error for invalid Base32 TOTP secret")
	}
}

func TestSetupRuntimeOpenSSHAndGomux(t *testing.T) {
	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "ssh_config")
	cfgContent := "Host app-prod\n  HostName 10.10.0.5\n  User ubuntu\n  Port 2222\n"
	if err := os.WriteFile(cfgFile, []byte(cfgContent), 0o600); err != nil {
		t.Fatal(err)
	}
	profileFile := filepath.Join(tmp, "Microsoft.PowerShell_profile.ps1")

	// 1. OpenSSH runtime wiring
	rtSSH, err := setupRuntime(runtimeOptions{
		configPath:  cfgFile,
		profilePath: profileFile,
		backendEnv:  "openssh",
		goos:        "darwin",
		credStore:   cred.NewMemoryStore(),
	})
	if err != nil {
		t.Fatalf("setupRuntime openssh: %v", err)
	}
	defer rtSSH.cleanup()

	if rtSSH.backend.Name() != "openssh" || rtSSH.uiConfig.IsWindows {
		t.Fatalf("unexpected openssh runtime config: backend=%s isWin=%v", rtSSH.backend.Name(), rtSSH.uiConfig.IsWindows)
	}
	snap := rtSSH.manager.Snapshot()
	if len(snap) != 1 || snap[0].Host.Alias != "app-prod" || snap[0].Host.Port != 2222 {
		t.Fatalf("unexpected loaded hosts snapshot: %+v", snap)
	}

	// 2. Gomux runtime wiring + live IPC ping & PS7 shim install
	// Use a short socket path under /tmp to stay well below macOS 104-byte Unix socket limit.
	shortSockDir, err := os.MkdirTemp("/tmp", "sc-main-")
	if err != nil {
		shortSockDir = tmp
	} else {
		defer os.RemoveAll(shortSockDir)
	}
	ep := filepath.Join(shortSockDir, "mux.sock")

	rtMux, err := setupRuntime(runtimeOptions{
		configPath:  cfgFile,
		profilePath: profileFile,
		backendEnv:  "gomux",
		endpoint:    ep,
		goos:        "windows",
		credStore:   cred.NewMemoryStore(),
	})
	if err != nil {
		t.Fatalf("setupRuntime gomux: %v", err)
	}

	if rtMux.backend.Name() != "gomux" || !rtMux.uiConfig.IsWindows {
		rtMux.cleanup()
		t.Fatalf("unexpected gomux runtime config: backend=%s isWin=%v", rtMux.backend.Name(), rtMux.uiConfig.IsWindows)
	}

	client := ipc.NewClient(ep)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := client.Ping(ctx); err != nil {
		rtMux.cleanup()
		t.Fatalf("gomux IPC server Ping failed: %v", err)
	}

	if snippet := rtMux.uiConfig.PS7ShimSnippet(); !strings.Contains(snippet, "function ssh") {
		rtMux.cleanup()
		t.Fatalf("unexpected PS7 snippet: %q", snippet)
	}
	installedPath, err := rtMux.uiConfig.InstallPS7Shim()
	if err != nil || installedPath != profileFile {
		rtMux.cleanup()
		t.Fatalf("InstallPS7Shim = (%q, %v), want %q", installedPath, err, profileFile)
	}
	rawProfile, err := os.ReadFile(profileFile)
	if err != nil || !strings.Contains(string(rawProfile), "# >>> ssh-continue >>>") {
		rtMux.cleanup()
		t.Fatalf("profile missing installed shim: err=%v content=%q", err, string(rawProfile))
	}

	rtMux.cleanup()
}

func TestMainAskpassEarlyExit(t *testing.T) {
	if os.Getenv("TEST_SUBPROC_MAIN_ASKPASS") == "1" {
		main()
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestMainAskpassEarlyExit$")
	cmd.Env = append(os.Environ(),
		"TEST_SUBPROC_MAIN_ASKPASS=1",
		openssh.EnvAskpassMode+"=1",
		openssh.EnvAskpassSock+"=",
		openssh.EnvAskpassToken+"=",
	)
	err := cmd.Run()
	if err == nil {
		t.Fatal("expected non-zero exit when askpass env socket/token are missing")
	}
}

type brokenCredStore struct{}

func (brokenCredStore) Get(string, core.CredKind) (string, bool, error) {
	return "", false, errors.New("secret backend unavailable")
}
func (brokenCredStore) Set(string, core.CredKind, string) error {
	return errors.New("secret backend unavailable")
}
func (brokenCredStore) Delete(string, core.CredKind) error {
	return errors.New("secret backend unavailable")
}
func (brokenCredStore) DeleteAll(string) error {
	return errors.New("secret backend unavailable")
}
func (brokenCredStore) Has(string, core.CredKind) bool {
	return false
}
