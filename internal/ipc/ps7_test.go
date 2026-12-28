package ipc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPS7ShimSnippetContent(t *testing.T) {
	s := PS7ShimSnippet()
	for _, want := range []string{
		ps7StartMarker,
		ps7EndMarker,
		"function ssh",
		"Get-Command ssh -CommandType Application",
		"-ccontains",
		"& $sshcCmd exec @args",
		"status",
		"'G','V','N','L','R','D','W','O'",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("PS7ShimSnippet missing %q", want)
		}
	}
	if strings.Contains(s, " -contains ") {
		t.Fatalf("PS7ShimSnippet must use case-sensitive -ccontains instead of -contains")
	}
}

func TestInstallAndUninstallPS7ShimIdempotent(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "PowerShell", "Microsoft.PowerShell_profile.ps1")

	initial := "# my custom prompt\nSet-Alias ll Get-ChildItem\n"
	if err := os.MkdirAll(filepath.Dir(profile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profile, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	// Install twice; should remain idempotent and preserve existing content.
	if err := InstallPS7Shim(profile); err != nil {
		t.Fatalf("InstallPS7Shim 1: %v", err)
	}
	after1, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after1), initial) {
		t.Fatalf("existing profile content lost:\n%s", string(after1))
	}
	if strings.Count(string(after1), ps7StartMarker) != 1 {
		t.Fatalf("expected 1 start marker, got:\n%s", string(after1))
	}

	if err := InstallPS7Shim(profile); err != nil {
		t.Fatalf("InstallPS7Shim 2: %v", err)
	}
	after2, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if string(after1) != string(after2) {
		t.Fatalf("install is not idempotent:\n---1---\n%s\n---2---\n%s", string(after1), string(after2))
	}

	// Uninstall twice; should restore original content cleanly.
	if err := UninstallPS7Shim(profile); err != nil {
		t.Fatalf("UninstallPS7Shim 1: %v", err)
	}
	un1, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(un1), ps7StartMarker) || strings.Contains(string(un1), ps7EndMarker) {
		t.Fatalf("markers still present after uninstall:\n%s", string(un1))
	}
	if strings.TrimSpace(string(un1)) != strings.TrimSpace(initial) {
		t.Fatalf("profile mismatch after uninstall: got %q, want %q", string(un1), initial)
	}

	if err := UninstallPS7Shim(profile); err != nil {
		t.Fatalf("UninstallPS7Shim 2: %v", err)
	}
	un2, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if string(un1) != string(un2) {
		t.Fatalf("uninstall is not idempotent")
	}
}
