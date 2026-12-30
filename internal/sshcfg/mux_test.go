package sshcfg

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"ssh-continue/internal/core"
)

func TestMuxConfigDetectEnableAndDisable(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config")
	initial := "Host prod\n    HostName 10.0.0.10\n    User deploy\n"
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	loader := NewLoader(cfgPath)

	// 1. Initially disabled
	st := loader.CheckMuxConfig()
	if st.Enabled || st.Managed {
		t.Fatalf("expected mux initially disabled, got %+v", st)
	}

	// 2. Enable idempotently
	if err := loader.EnableMuxConfig(); err != nil {
		t.Fatalf("EnableMuxConfig failed: %v", err)
	}
	if err := loader.EnableMuxConfig(); err != nil {
		t.Fatalf("second EnableMuxConfig failed: %v", err)
	}

	rawAfter, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(rawAfter), muxSentinelBegin) != 1 {
		t.Fatalf("expected exactly one mux block, got:\n%s", string(rawAfter))
	}

	st = loader.CheckMuxConfig()
	if !st.Enabled || !st.Managed || st.ControlMaster != "auto" || !strings.Contains(st.ControlPath, "%C") {
		t.Fatalf("expected mux enabled & managed, got %+v", st)
	}

	// 3. Socket dir exists and has 0700 permissions on Unix
	cmDir := filepath.Dir(st.ControlPath)
	info, err := os.Stat(cmDir)
	if err != nil || !info.IsDir() {
		t.Fatalf("expected socket dir %q to exist: %v", cmDir, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 permissions on %q, got %o", cmDir, info.Mode().Perm())
	}

	// 4. Both existing user hosts and newly saved managed hosts inherit ControlPath
	if err := loader.SaveHost(core.HostEntry{Alias: "new-box", HostName: "10.0.0.20", User: "ops"}); err != nil {
		t.Fatalf("SaveHost failed: %v", err)
	}
	for _, alias := range []string{"prod", "new-box"} {
		resolved, err := loader.Resolve(alias)
		if err != nil {
			t.Fatalf("Resolve(%q) failed: %v", alias, err)
		}
		if resolved.ControlMaster != "auto" || !strings.Contains(resolved.ControlPath, "%C") {
			t.Fatalf("host %q did not inherit mux config: %+v", alias, resolved)
		}
	}

	// 5. Disable removes ONLY the managed mux block, preserving user host and managed Include
	if err := loader.DisableMuxConfig(); err != nil {
		t.Fatalf("DisableMuxConfig failed: %v", err)
	}
	st = loader.CheckMuxConfig()
	if st.Enabled || st.Managed {
		t.Fatalf("expected mux disabled after DisableMuxConfig, got %+v", st)
	}
	rawDisabled, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawDisabled), "Host prod") || strings.Contains(string(rawDisabled), muxSentinelBegin) {
		t.Fatalf("unexpected config after disable:\n%s", string(rawDisabled))
	}
}

func TestMuxConfigRespectsExistingUserConfigAndInclude(t *testing.T) {
	tmp := t.TempDir()
	incDir := filepath.Join(tmp, "conf.d")
	if err := os.MkdirAll(incDir, 0o700); err != nil {
		t.Fatal(err)
	}
	incFile := filepath.Join(incDir, "mux.conf")
	if err := os.WriteFile(incFile, []byte("Host *\n    ControlMaster auto\n    ControlPath ~/.ssh/controlmasters/%r@%h:%p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(tmp, "config")
	orig := "Include conf.d/*.conf\n\nHost web\n    HostName 10.1.1.1\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	loader := NewLoader(cfgPath)
	st := loader.CheckMuxConfig()
	if !st.Enabled || st.Managed {
		t.Fatalf("expected included user mux detected as enabled & unmanaged, got %+v", st)
	}

	// EnableMuxConfig must NOT modify existing working user config
	if err := loader.EnableMuxConfig(); err != nil {
		t.Fatalf("EnableMuxConfig on already-enabled config failed: %v", err)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != orig {
		t.Fatalf("EnableMuxConfig mutated already-configured user config:\ngot:\n%s\nwant:\n%s", string(after), orig)
	}

	// DisableMuxConfig must NOT touch unmanaged user config
	if err := loader.DisableMuxConfig(); err != nil {
		t.Fatalf("DisableMuxConfig failed: %v", err)
	}
	afterDisable, _ := os.ReadFile(cfgPath)
	if string(afterDisable) != orig {
		t.Fatalf("DisableMuxConfig mutated unmanaged user config")
	}
}

func TestMuxConfigRejectsExplicitControlPathNone(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config")
	orig := "Host *\n    ControlPath none\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	loader := NewLoader(cfgPath)
	if st := loader.CheckMuxConfig(); st.Enabled {
		t.Fatalf("expected ControlPath none to report disabled, got %+v", st)
	}
	if err := loader.EnableMuxConfig(); err == nil {
		t.Fatal("expected EnableMuxConfig to fail when earlier Host * sets ControlPath none")
	}
	// Rollback must preserve original file cleanly
	after, _ := os.ReadFile(cfgPath)
	if string(after) != orig {
		t.Fatalf("expected rollback to preserve original config, got:\n%s", string(after))
	}
}

func TestMuxConfigMissingFile(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, ".ssh", "config")
	loader := NewLoader(cfgPath)

	if st := loader.CheckMuxConfig(); st.Enabled || st.Managed {
		t.Fatalf("expected missing config to report disabled, got %+v", st)
	}
	if err := loader.EnableMuxConfig(); err != nil {
		t.Fatalf("EnableMuxConfig on missing file failed: %v", err)
	}
	if st := loader.CheckMuxConfig(); !st.Enabled || !st.Managed {
		t.Fatalf("expected enabled after creating config, got %+v", st)
	}
}
