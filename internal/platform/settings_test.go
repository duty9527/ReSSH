package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func TestDefaultIdentityFileHint(t *testing.T) {
	if got := DefaultIdentityFileHint(true); got != `%USERPROFILE%\.ssh\id_ed25519` {
		t.Fatalf("DefaultIdentityFileHint(true) = %q, want %%USERPROFILE%%\\.ssh\\id_ed25519", got)
	}
	if got := DefaultIdentityFileHint(false); got != "~/.ssh/id_ed25519" {
		t.Fatalf("DefaultIdentityFileHint(false) = %q, want ~/.ssh/id_ed25519", got)
	}
}

func TestWindowConfigDefaultsAndNormalization(t *testing.T) {
	missingPath := filepath.Join(t.TempDir(), "missing", "settings.json")
	wcfg, err := LoadWindowConfig(missingPath)
	if err != nil {
		t.Fatalf("LoadWindowConfig missing file error: %v", err)
	}
	if wcfg != (WindowConfig{Mode: WindowModePopover}) {
		t.Fatalf("unexpected default WindowConfig: %+v", wcfg)
	}

	cases := []struct {
		in   WindowConfig
		want WindowConfig
	}{
		{
			in:   WindowConfig{Mode: "  PINNED ", X: 120, Y: 80, HasPos: true},
			want: WindowConfig{Mode: WindowModePinned, X: 120, Y: 80, HasPos: true},
		},
		{
			in:   WindowConfig{Mode: "Standalone", X: 300, Y: 200, HasPos: false},
			want: WindowConfig{Mode: WindowModeStandalone, X: 0, Y: 0, HasPos: false},
		},
		{
			in:   WindowConfig{Mode: "unknown-mode", X: 10, Y: 20, HasPos: true},
			want: WindowConfig{Mode: WindowModePopover, X: 10, Y: 20, HasPos: true},
		},
	}
	for _, tc := range cases {
		if got := tc.in.Normalize(); got != tc.want {
			t.Fatalf("%+v.Normalize() = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}

func TestV1UpgradeAndCrossPreservation(t *testing.T) {
	settingsFile := filepath.Join(t.TempDir(), "ssh-continue", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsFile), 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Seed legacy v1 settings.json (only top-level terminal_app & terminal_custom_path).
	v1JSON := `{"terminal_app":"custom","terminal_custom_path":"/Applications/WezTerm.app"}`
	if err := os.WriteFile(settingsFile, []byte(v1JSON), 0o600); err != nil {
		t.Fatal(err)
	}

	gotTerm, err := LoadTerminalConfig(settingsFile)
	if err != nil || gotTerm.AppID != TerminalCustom || gotTerm.CustomPath != "/Applications/WezTerm.app" {
		t.Fatalf("LoadTerminalConfig on v1 settings = (%+v, %v)", gotTerm, err)
	}
	gotWin, err := LoadWindowConfig(settingsFile)
	if err != nil || gotWin != (WindowConfig{Mode: WindowModePopover}) {
		t.Fatalf("LoadWindowConfig on v1 settings = (%+v, %v)", gotWin, err)
	}

	// 2. Saving WindowConfig must preserve v1 TerminalConfig and upgrade schema cleanly.
	wantWin := WindowConfig{
		Mode:   WindowModeStandalone,
		X:      420,
		Y:      180,
		HasPos: true,
	}
	if err := SaveWindowConfig(settingsFile, wantWin); err != nil {
		t.Fatalf("SaveWindowConfig failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(settingsFile)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected settings.json mode 0600, got %04o", perm)
		}
	}

	gotTermAfterWin, err := LoadTerminalConfig(settingsFile)
	if err != nil || gotTermAfterWin != gotTerm {
		t.Fatalf("SaveWindowConfig clobbered TerminalConfig: got (%+v, %v), want %+v", gotTermAfterWin, err, gotTerm)
	}
	gotWinAfterSave, err := LoadWindowConfig(settingsFile)
	if err != nil || gotWinAfterSave != wantWin {
		t.Fatalf("LoadWindowConfig after save = (%+v, %v), want %+v", gotWinAfterSave, err, wantWin)
	}

	// 3. Saving TerminalConfig must preserve WindowConfig (including coordinates & HasPos).
	nextTerm := TerminalConfig{AppID: "iterm2"}
	if err := SaveTerminalConfig(settingsFile, nextTerm); err != nil {
		t.Fatalf("SaveTerminalConfig failed: %v", err)
	}
	gotWinAfterTerm, err := LoadWindowConfig(settingsFile)
	if err != nil || gotWinAfterTerm != wantWin {
		t.Fatalf("SaveTerminalConfig clobbered WindowConfig: got (%+v, %v), want %+v", gotWinAfterTerm, err, wantWin)
	}
	gotTermFinal, err := LoadTerminalConfig(settingsFile)
	if err != nil || gotTermFinal != nextTerm {
		t.Fatalf("LoadTerminalConfig after update = (%+v, %v), want %+v", gotTermFinal, err, nextTerm)
	}

	// 4. Verify top-level JSON fields remain v1-compatible.
	raw, err := os.ReadFile(settingsFile)
	if err != nil {
		t.Fatal(err)
	}
	var decoded AppSettings
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal AppSettings: %v", err)
	}
	if decoded.Version != settingsSchemaVersion ||
		decoded.TerminalApp != "iterm2" ||
		decoded.WindowMode != WindowModeStandalone ||
		decoded.WindowX != 420 ||
		decoded.WindowY != 180 ||
		!decoded.HasWindowPos {
		t.Fatalf("unexpected serialized AppSettings: %+v\nraw:\n%s", decoded, string(raw))
	}
}

func TestConcurrentTerminalAndWindowSaves(t *testing.T) {
	settingsFile := filepath.Join(t.TempDir(), "settings.json")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if err := SaveTerminalConfig(settingsFile, TerminalConfig{
				AppID:      TerminalCustom,
				CustomPath: "/Applications/Ghostty.app",
			}); err != nil {
				t.Errorf("concurrent SaveTerminalConfig error: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if err := SaveWindowConfig(settingsFile, WindowConfig{
				Mode:   WindowModePinned,
				X:      100 + i,
				Y:      200 + i,
				HasPos: true,
			}); err != nil {
				t.Errorf("concurrent SaveWindowConfig error: %v", err)
				return
			}
		}
	}()
	wg.Wait()

	tc, err := LoadTerminalConfig(settingsFile)
	if err != nil || tc.AppID != TerminalCustom || tc.CustomPath != "/Applications/Ghostty.app" {
		t.Fatalf("terminal config lost after concurrent saves: (%+v, %v)", tc, err)
	}
	wc, err := LoadWindowConfig(settingsFile)
	if err != nil || wc.Mode != WindowModePinned || !wc.HasPos {
		t.Fatalf("window config lost after concurrent saves: (%+v, %v)", wc, err)
	}
}

func TestGuideConfigPersistenceAndCrossPreservation(t *testing.T) {
	settingsFile := filepath.Join(t.TempDir(), "ssh-continue", "settings.json")

	// Missing file defaults to Completed=false.
	gc, err := LoadGuideConfig(settingsFile)
	if err != nil || gc.Completed {
		t.Fatalf("LoadGuideConfig on missing file = (%+v, %v), want Completed=false", gc, err)
	}

	// Seed terminal and window settings first.
	wantTerm := TerminalConfig{AppID: TerminalCustom, CustomPath: "/Applications/Ghostty.app"}
	wantWin := WindowConfig{Mode: WindowModeStandalone, X: 180, Y: 90, HasPos: true}
	if err := SaveTerminalConfig(settingsFile, wantTerm); err != nil {
		t.Fatalf("SaveTerminalConfig: %v", err)
	}
	if err := SaveWindowConfig(settingsFile, wantWin); err != nil {
		t.Fatalf("SaveWindowConfig: %v", err)
	}

	// Existing settings without guide_completed still read Completed=false.
	gc, err = LoadGuideConfig(settingsFile)
	if err != nil || gc.Completed {
		t.Fatalf("LoadGuideConfig before guide save = (%+v, %v), want Completed=false", gc, err)
	}

	// Saving GuideConfig must preserve TerminalConfig and WindowConfig.
	if err := SaveGuideConfig(settingsFile, GuideConfig{Completed: true}); err != nil {
		t.Fatalf("SaveGuideConfig: %v", err)
	}
	gc, err = LoadGuideConfig(settingsFile)
	if err != nil || !gc.Completed {
		t.Fatalf("LoadGuideConfig after save = (%+v, %v), want Completed=true", gc, err)
	}
	if gotTerm, err := LoadTerminalConfig(settingsFile); err != nil || gotTerm != wantTerm {
		t.Fatalf("SaveGuideConfig clobbered TerminalConfig: got (%+v, %v), want %+v", gotTerm, err, wantTerm)
	}
	if gotWin, err := LoadWindowConfig(settingsFile); err != nil || gotWin != wantWin {
		t.Fatalf("SaveGuideConfig clobbered WindowConfig: got (%+v, %v), want %+v", gotWin, err, wantWin)
	}

	// Subsequent TerminalConfig and WindowConfig saves must preserve GuideCompleted=true.
	if err := SaveTerminalConfig(settingsFile, TerminalConfig{AppID: TerminalAuto}); err != nil {
		t.Fatalf("SaveTerminalConfig after guide: %v", err)
	}
	if err := SaveWindowConfig(settingsFile, WindowConfig{Mode: WindowModePinned, X: 20, Y: 30, HasPos: true}); err != nil {
		t.Fatalf("SaveWindowConfig after guide: %v", err)
	}
	gc, err = LoadGuideConfig(settingsFile)
	if err != nil || !gc.Completed {
		t.Fatalf("subsequent saves clobbered GuideConfig: (%+v, %v)", gc, err)
	}
}
