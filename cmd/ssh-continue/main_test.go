package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"ssh-continue/internal/backend/openssh"
	"ssh-continue/internal/core"
	"ssh-continue/internal/cred"
	"ssh-continue/internal/importer"
	"ssh-continue/internal/ipc"
	"ssh-continue/internal/platform"
	"ssh-continue/internal/updater"
	"ssh-continue/skills"
)

func testGomuxEndpoint(t *testing.T, prefix string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`\\.\pipe\ssh-continue-%s-%d-%d`, prefix, os.Getpid(), time.Now().UnixNano())
	}
	// Use a short socket path under /tmp to stay well below macOS 104-byte Unix socket limit.
	shortSockDir, err := os.MkdirTemp("/tmp", "sc-"+prefix+"-")
	if err != nil {
		shortSockDir = t.TempDir()
	} else {
		t.Cleanup(func() { _ = os.RemoveAll(shortSockDir) })
	}
	return filepath.Join(shortSockDir, "mux.sock")
}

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
	settingsFile := filepath.Join(tmp, "settings.json")
	profileFile := filepath.Join(tmp, "Microsoft.PowerShell_profile.ps1")

	recStore := &reconcilableCredStore{MemoryStore: cred.NewMemoryStore()}
	wrappedPrimary := &fallbackCredStore{
		primary:  recStore,
		fallback: cred.NewMemoryStore(),
	}

	// 1. OpenSSH runtime wiring + WindowConfig & ReconcileHosts hooks
	rtSSH, err := setupRuntime(runtimeOptions{
		configPath:   cfgFile,
		settingsPath: settingsFile,
		profilePath:  profileFile,
		backendEnv:   "openssh",
		goos:         "darwin",
		credStore:    wrappedPrimary,
	})
	if err != nil {
		t.Fatalf("setupRuntime openssh: %v", err)
	}
	defer rtSSH.cleanup()

	wantBrand := platform.CurrentBrand()
	if rtSSH.uiConfig.AppName != wantBrand.Name || rtSSH.uiConfig.AppSlogan != wantBrand.Slogan {
		t.Fatalf("unexpected brand wiring: got (%q, %q), want (%q, %q)",
			rtSSH.uiConfig.AppName, rtSSH.uiConfig.AppSlogan, wantBrand.Name, wantBrand.Slogan)
	}
	if recStore.reconcileCalls < 1 || len(recStore.lastHosts) != 1 || recStore.lastHosts[0].Alias != "app-prod" {
		t.Fatalf("expected ReconcileHosts forwarded to primary store on setupRuntime, calls=%d hosts=%+v", recStore.reconcileCalls, recStore.lastHosts)
	}
	if rtSSH.uiConfig.LoadWindowConfig == nil || rtSSH.uiConfig.SaveWindowConfig == nil {
		t.Fatal("expected LoadWindowConfig and SaveWindowConfig wired in uiConfig")
	}
	if rtSSH.uiConfig.LoadGuideConfig == nil || rtSSH.uiConfig.SaveGuideConfig == nil {
		t.Fatal("expected LoadGuideConfig and SaveGuideConfig wired in uiConfig")
	}
	if rtSSH.uiConfig.OS != "darwin" {
		t.Fatalf("expected uiConfig.OS=darwin, got %q", rtSSH.uiConfig.OS)
	}
	if initGuideCfg, err := rtSSH.uiConfig.LoadGuideConfig(); err != nil || initGuideCfg.Completed {
		t.Fatalf("initial LoadGuideConfig = (%+v, %v), want Completed=false", initGuideCfg, err)
	}
	if err := rtSSH.uiConfig.SaveGuideConfig(platform.GuideConfig{Completed: true}); err != nil {
		t.Fatalf("SaveGuideConfig failed: %v", err)
	}
	initWinCfg, err := rtSSH.uiConfig.LoadWindowConfig()
	if err != nil || initWinCfg.Mode != platform.WindowModePopover {
		t.Fatalf("initial LoadWindowConfig = (%+v, %v), want popover", initWinCfg, err)
	}
	wantWinCfg := platform.WindowConfig{
		Mode:   platform.WindowModePinned,
		X:      240,
		Y:      120,
		HasPos: true,
	}
	if err := rtSSH.uiConfig.SaveWindowConfig(wantWinCfg); err != nil {
		t.Fatalf("SaveWindowConfig failed: %v", err)
	}
	if err := rtSSH.uiConfig.SaveTerminalConfig(platform.TerminalConfig{
		AppID:      platform.TerminalCustom,
		CustomPath: "/Applications/Ghostty.app",
	}); err != nil {
		t.Fatalf("SaveTerminalConfig failed: %v", err)
	}
	gotWinCfg, err := rtSSH.uiConfig.LoadWindowConfig()
	if err != nil || gotWinCfg != wantWinCfg {
		t.Fatalf("LoadWindowConfig after SaveTerminalConfig = (%+v, %v), want %+v", gotWinCfg, err, wantWinCfg)
	}
	if gotGuideCfg, err := rtSSH.uiConfig.LoadGuideConfig(); err != nil || !gotGuideCfg.Completed {
		t.Fatalf("LoadGuideConfig after Window/Terminal saves = (%+v, %v), want Completed=true", gotGuideCfg, err)
	}

	if rtSSH.backend.Name() != "openssh" || rtSSH.uiConfig.IsWindows {
		t.Fatalf("unexpected openssh runtime config: backend=%s isWin=%v", rtSSH.backend.Name(), rtSSH.uiConfig.IsWindows)
	}
	if rtSSH.uiConfig.CheckSSHMux == nil || rtSSH.uiConfig.EnableSSHMux == nil || rtSSH.uiConfig.DisableSSHMux == nil {
		t.Fatal("expected OpenSSH mux check/enable/disable hooks wired on macOS/Linux")
	}
	if rtSSH.uiConfig.DetectCompat != nil || rtSSH.uiConfig.ConfigureAgent != nil || rtSSH.uiConfig.ConfigureAgents != nil ||
		rtSSH.uiConfig.EnsureCLIPath != nil || rtSSH.uiConfig.RestartAgent != nil || rtSSH.uiConfig.UninstallPS7Shim != nil {
		t.Fatal("expected Windows Agent/Compat/PATH/Restart hooks nil on darwin runtime")
	}
	if st := rtSSH.uiConfig.CheckSSHMux(); st.Enabled {
		t.Fatalf("expected temp ssh_config mux initially disabled, got %+v", st)
	}
	if err := rtSSH.uiConfig.EnableSSHMux(); err != nil {
		t.Fatalf("EnableSSHMux failed: %v", err)
	}
	if st := rtSSH.uiConfig.CheckSSHMux(); !st.Enabled || !st.Managed {
		t.Fatalf("expected temp ssh_config mux enabled & managed, got %+v", st)
	}
	snap := rtSSH.manager.Snapshot()
	if len(snap) != 1 || snap[0].Host.Alias != "app-prod" || snap[0].Host.Port != 2222 {
		t.Fatalf("unexpected loaded hosts snapshot: %+v", snap)
	}

	// 2. Gomux runtime wiring + live IPC ping & PS7 shim install
	ep := testGomuxEndpoint(t, "main")
	isolatedHome := filepath.Join(tmp, "winhome")
	isolatedExec := filepath.Join(tmp, "winapp")
	isolatedBin := filepath.Join(isolatedExec, "bin")
	if err := os.MkdirAll(filepath.Join(isolatedHome, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(isolatedBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(isolatedBin, "ressh.exe"), []byte("exe"), 0o755); err != nil {
		t.Fatal(err)
	}

	var ensurePathDir string
	var restartedAgentID string
	cursorRunning := false
	rtMux, err := setupRuntime(runtimeOptions{
		configPath:   cfgFile,
		settingsPath: settingsFile,
		profilePath:  profileFile,
		backendEnv:   "gomux",
		endpoint:     ep,
		goos:         "windows",
		credStore:    cred.NewMemoryStore(),
		agentEnv: &ipc.AgentEnv{
			HomeDir: isolatedHome,
			PathEnv: isolatedBin,
			ExecDir: isolatedExec,
			EnsureUserPathFn: func(dir string) error {
				ensurePathDir = dir
				return nil
			},
			DetectProcesses: func() map[string]ipc.RunningAgentInfo {
				if !cursorRunning {
					return map[string]ipc.RunningAgentInfo{}
				}
				return map[string]ipc.RunningAgentInfo{
					ipc.AgentCursor: {Running: true, ExecPath: filepath.Join(isolatedBin, "Cursor.exe"), PIDs: []uint32{4242}},
				}
			},
			RestartAgentFn: func(_ context.Context, id string, _ string) error {
				restartedAgentID = id
				return nil
			},
		},
	})
	if err != nil {
		t.Fatalf("setupRuntime gomux: %v", err)
	}

	if rtMux.backend.Name() != "gomux" || !rtMux.uiConfig.IsWindows || rtMux.uiConfig.OS != "windows" {
		rtMux.cleanup()
		t.Fatalf("unexpected gomux runtime config: backend=%s isWin=%v os=%q", rtMux.backend.Name(), rtMux.uiConfig.IsWindows, rtMux.uiConfig.OS)
	}
	if rtMux.uiConfig.CheckSSHMux != nil {
		rtMux.cleanup()
		t.Fatal("expected CheckSSHMux nil on gomux backend")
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

	// Verify Windows compat & Agent setup/restore/PATH/restart/new Wave 2 hooks end-to-end against live gomux server in isolated tmp.
	if rtMux.uiConfig.DetectCompat == nil || rtMux.uiConfig.ConfigureAgent == nil ||
		rtMux.uiConfig.ConfigureAgents == nil || rtMux.uiConfig.ConfigureAllAgents == nil ||
		rtMux.uiConfig.RestoreAgent == nil || rtMux.uiConfig.RestoreAllAgents == nil ||
		rtMux.uiConfig.InstallAgents == nil || rtMux.uiConfig.UpdateAgents == nil ||
		rtMux.uiConfig.UninstallAgents == nil || rtMux.uiConfig.RunAgentDoctor == nil ||
		rtMux.uiConfig.AISkillContent == nil || rtMux.uiConfig.FormatAgentRule == nil ||
		rtMux.uiConfig.OpenDirectory == nil ||
		rtMux.uiConfig.EnsureCLIPath == nil || rtMux.uiConfig.RestartAgent == nil ||
		rtMux.uiConfig.UninstallPS7Shim == nil {
		rtMux.cleanup()
		t.Fatal("expected all Windows Agent/Compat/PATH/Restart/PS7/Wave2 hooks wired when goos=windows")
	}
	if rtMux.uiConfig.AIRuleSnippet() != skills.RuleMarkdown {
		rtMux.cleanup()
		t.Fatalf("AIRuleSnippet mismatch with embedded skills.RuleMarkdown")
	}
	if rtMux.uiConfig.AISkillContent() != skills.SkillMarkdown {
		rtMux.cleanup()
		t.Fatalf("AISkillContent mismatch with embedded skills.SkillMarkdown")
	}
	if formatted, err := rtMux.uiConfig.FormatAgentRule(ipc.AgentCursor); err != nil || !strings.Contains(formatted, "alwaysApply: true") {
		rtMux.cleanup()
		t.Fatalf("FormatAgentRule(cursor) = (%q, %v)", formatted, err)
	}
	docRep := rtMux.uiConfig.RunAgentDoctor()
	if docRep.RuleVersion != skills.RuleVersion || docRep.SkillVersion != skills.SkillVersion || len(docRep.Agents) != 7 {
		rtMux.cleanup()
		t.Fatalf("unexpected RunAgentDoctor report: %+v", docRep)
	}
	instRes := rtMux.uiConfig.InstallAgents([]string{ipc.AgentCodex})
	if len(instRes) != 1 || instRes[0].Error != "" {
		rtMux.cleanup()
		t.Fatalf("InstallAgents([codex]) = %+v", instRes)
	}
	updRes := rtMux.uiConfig.UpdateAgents([]string{ipc.AgentCodex})
	if len(updRes) != 1 || updRes[0].Error != "" {
		rtMux.cleanup()
		t.Fatalf("UpdateAgents([codex]) = %+v", updRes)
	}
	uninstRes := rtMux.uiConfig.UninstallAgents([]string{ipc.AgentCodex})
	if len(uninstRes) != 1 || uninstRes[0].Error != "" {
		rtMux.cleanup()
		t.Fatalf("UninstallAgents([codex]) = %+v", uninstRes)
	}
	rep := rtMux.uiConfig.DetectCompat()
	if !rep.CLIFound || !rep.CLIInPath || !rep.ServiceOnline || rep.PS7State != ipc.PS7Installed || len(rep.Agents) != 7 {
		rtMux.cleanup()
		t.Fatalf("unexpected live Windows compat report: %+v", rep)
	}
	if err := rtMux.uiConfig.ConfigureAgents([]string{ipc.AgentCodex}); err != nil {
		rtMux.cleanup()
		t.Fatalf("ConfigureAgents hook failed: %v", err)
	}
	if fixedDir, err := rtMux.uiConfig.EnsureCLIPath(); err != nil || fixedDir != isolatedBin || ensurePathDir != isolatedBin {
		rtMux.cleanup()
		t.Fatalf("EnsureCLIPath hook = (%q, %v) recorded=%q, want %q", fixedDir, err, ensurePathDir, isolatedBin)
	}
	if err := rtMux.uiConfig.RestartAgent(ctx, ipc.AgentCodex); err == nil {
		rtMux.cleanup()
		t.Fatal("RestartAgent(codex) expected CLI refusal error")
	}
	if err := rtMux.uiConfig.ConfigureAllAgents(); err != nil {
		rtMux.cleanup()
		t.Fatalf("ConfigureAllAgents hook failed: %v", err)
	}
	// Only detected Codex should have been configured; uninstalled Cursor/WorkBuddy/TRAE/Qoder dirs stay clean.
	for _, untouched := range []string{".cursor", ".workbuddy", ".trae", ".qoder"} {
		if _, err := os.Stat(filepath.Join(isolatedHome, untouched)); !os.IsNotExist(err) {
			rtMux.cleanup()
			t.Fatalf("ConfigureAllAgents must not pollute uninstalled %s dir, err=%v", untouched, err)
		}
	}
	cursorRunning = true
	if err := rtMux.uiConfig.RestartAgent(ctx, ipc.AgentCursor); err != nil || restartedAgentID != ipc.AgentCursor {
		rtMux.cleanup()
		t.Fatalf("RestartAgent(cursor) = %v recorded=%q, want nil/cursor", err, restartedAgentID)
	}
	cursorRunning = false
	if err := rtMux.uiConfig.ConfigureAgent(ipc.AgentCursor); err != nil {
		rtMux.cleanup()
		t.Fatalf("ConfigureAgent(cursor) hook failed: %v", err)
	}
	if err := rtMux.uiConfig.RestoreAgent(ipc.AgentCursor); err != nil {
		rtMux.cleanup()
		t.Fatalf("RestoreAgent(cursor) hook failed: %v", err)
	}
	if err := rtMux.uiConfig.RestoreAllAgents(); err != nil {
		rtMux.cleanup()
		t.Fatalf("RestoreAllAgents hook failed: %v", err)
	}
	uninstalledPath, err := rtMux.uiConfig.UninstallPS7Shim()
	if err != nil || uninstalledPath != profileFile {
		rtMux.cleanup()
		t.Fatalf("UninstallPS7Shim = (%q, %v), want %q", uninstalledPath, err, profileFile)
	}
	if repAfter := rtMux.uiConfig.DetectCompat(); repAfter.PS7State != ipc.PS7NotInstalled {
		rtMux.cleanup()
		t.Fatalf("expected PS7NotInstalled after UninstallPS7Shim, got %+v", repAfter)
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

func TestMainVersionEarlyExit(t *testing.T) {
	if flag := os.Getenv("TEST_SUBPROC_MAIN_VERSION_FLAG"); flag != "" {
		os.Args = []string{"ssh-continue", flag}
		main()
		return
	}

	want := formatVersionString()
	if want != "ssh-continue 0.1.0 (dev unknown)" {
		t.Fatalf("unexpected default formatVersionString() = %q", want)
	}

	for _, flag := range []string{"--version", "-version"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestMainVersionEarlyExit$")
		cmd.Env = append(os.Environ(), "TEST_SUBPROC_MAIN_VERSION_FLAG="+flag)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("main(%s) exited with error: %v\noutput: %s", flag, err, string(out))
		}
		if strings.TrimSpace(string(out)) != want {
			t.Fatalf("main(%s) output = %q, want %q", flag, strings.TrimSpace(string(out)), want)
		}
	}
}

func TestSetupRuntimeImportWiringAllPlatforms(t *testing.T) {
	for _, tc := range []struct {
		name       string
		goos       string
		backendEnv string
	}{
		{name: "darwin-openssh", goos: "darwin", backendEnv: "openssh"},
		{name: "windows-gomux", goos: "windows", backendEnv: "gomux"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			cfgFile := filepath.Join(tmp, "ssh_config")
			if err := os.WriteFile(cfgFile, []byte("Host existing-srv\n  HostName 10.0.0.1\n  User root\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			settingsFile := filepath.Join(tmp, "settings.json")

			isolatedHome := filepath.Join(tmp, "home")
			tabbyDir := filepath.Join(isolatedHome, "AppData", "Roaming", "tabby")
			if tc.goos == "darwin" {
				tabbyDir = filepath.Join(isolatedHome, "Library", "Application Support", "tabby")
			}
			if err := os.MkdirAll(tabbyDir, 0o755); err != nil {
				t.Fatal(err)
			}
			tabbyYAML := `profiles:
  - name: Tabby Prod
    type: ssh
    options:
      host: 10.88.0.10
      port: 2222
      user: deploy
  - name: existing-srv
    type: ssh
    options:
      host: 10.88.0.99
      port: 22
      user: admin
`
			if err := os.WriteFile(filepath.Join(tabbyDir, "config.yaml"), []byte(tabbyYAML), 0o600); err != nil {
				t.Fatal(err)
			}

			extraOpenSSH := filepath.Join(tmp, "extra_openssh_config")
			if err := os.WriteFile(extraOpenSSH, []byte("Host file-imported\n  HostName 198.51.100.20\n  User ubuntu\n  Port 2200\n"), 0o600); err != nil {
				t.Fatal(err)
			}

			opts := runtimeOptions{
				configPath:   cfgFile,
				settingsPath: settingsFile,
				backendEnv:   tc.backendEnv,
				goos:         tc.goos,
				credStore:    cred.NewMemoryStore(),
				importEnv: &importer.ScanEnv{
					HomeDir:    isolatedHome,
					AppDataDir: filepath.Dir(tabbyDir),
					OS:         tc.goos,
				},
			}
			if tc.backendEnv == "gomux" {
				opts.endpoint = testGomuxEndpoint(t, "imp")
			}

			rt, err := setupRuntime(opts)
			if err != nil {
				t.Fatalf("setupRuntime(%s): %v", tc.name, err)
			}
			defer rt.cleanup()

			if rt.uiConfig.ScanImportHosts == nil || rt.uiConfig.ParseImportFile == nil || rt.uiConfig.ImportHosts == nil {
				t.Fatalf("%s: expected ScanImportHosts, ParseImportFile, ImportHosts wired", tc.name)
			}

			// 1. ScanImportHosts discovers Tabby-Prod (selectable) and marks existing-srv as Conflict.
			scanRes := rt.uiConfig.ScanImportHosts()
			var foundProd, foundConflict bool
			var toImport []core.HostEntry
			for _, c := range scanRes.Candidates {
				if c.Entry.Alias == "Tabby-Prod" && !c.Conflict {
					foundProd = true
					toImport = append(toImport, c.Entry)
				}
				if c.Entry.Alias == "existing-srv" && c.Conflict {
					foundConflict = true
					toImport = append(toImport, c.Entry) // verify ImportHosts also refuses overwrite
				}
			}
			if !foundProd || !foundConflict {
				t.Fatalf("%s: unexpected scan candidates: %+v", tc.name, scanRes.Candidates)
			}

			// 2. ParseImportFile parses OpenSSH config file.
			fileRes, err := rt.uiConfig.ParseImportFile(extraOpenSSH)
			if err != nil || len(fileRes.Candidates) != 1 || fileRes.Candidates[0].Entry.Alias != "file-imported" {
				t.Fatalf("%s: ParseImportFile = (%+v, %v)", tc.name, fileRes, err)
			}
			toImport = append(toImport, fileRes.Candidates[0].Entry)

			// 3. ImportHosts writes managed hosts, skips existing-srv, and immediately refreshes mgr.Snapshot().
			rep, err := rt.uiConfig.ImportHosts(toImport)
			if err != nil {
				t.Fatalf("%s: ImportHosts failed: %v", tc.name, err)
			}
			if len(rep.Imported) != 2 || len(rep.Skipped) != 1 || rep.Skipped[0] != "existing-srv" {
				t.Fatalf("%s: unexpected ImportReport: %+v", tc.name, rep)
			}

			snap := rt.manager.Snapshot()
			gotAliases := make(map[string]core.HostEntry, len(snap))
			for _, hv := range snap {
				gotAliases[hv.Host.Alias] = hv.Host
			}
			if h, ok := gotAliases["Tabby-Prod"]; !ok || h.HostName != "10.88.0.10" || h.Port != 2222 || h.User != "deploy" {
				t.Fatalf("%s: Tabby-Prod missing or wrong in mgr.Snapshot(): %+v", tc.name, gotAliases)
			}
			if h, ok := gotAliases["file-imported"]; !ok || h.HostName != "198.51.100.20" || h.Port != 2200 || h.User != "ubuntu" {
				t.Fatalf("%s: file-imported missing or wrong in mgr.Snapshot(): %+v", tc.name, gotAliases)
			}
			if h, ok := gotAliases["existing-srv"]; !ok || h.HostName != "10.0.0.1" {
				t.Fatalf("%s: existing-srv must remain untouched: %+v", tc.name, h)
			}
		})
	}
}

func TestFindSiblingOrPathCLIExcludesSelfGUI(t *testing.T) {
	tmp := t.TempDir()
	guiExe := filepath.Join(tmp, "ReSSH.exe")
	if err := os.WriteFile(guiExe, []byte("gui"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Without bin/ressh.exe, self GUI binary must NEVER be returned even on case-insensitive FS.
	gotNone := findSiblingOrPathCLIWithSelf("windows", guiExe, func(name string) (string, error) {
		return guiExe, nil
	})
	if gotNone != "" {
		t.Fatalf("expected GUI executable %q excluded from CLI lookup, got %q", guiExe, gotNone)
	}

	// With bin/ressh.exe present, it must be preferred cleanly.
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cliExe := filepath.Join(binDir, "ressh.exe")
	if err := os.WriteFile(cliExe, []byte("cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	gotBin := findSiblingOrPathCLIWithSelf("windows", guiExe, nil)
	if gotBin != cliExe {
		t.Fatalf("findSiblingOrPathCLIWithSelf = %q, want %q", gotBin, cliExe)
	}

	// Sibling fallback on Unix when GUI is ssh-continue and CLI is ressh.
	unixDir := t.TempDir()
	unixGUI := filepath.Join(unixDir, "ssh-continue")
	unixCLI := filepath.Join(unixDir, "ressh")
	if err := os.WriteFile(unixGUI, []byte("gui"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unixCLI, []byte("cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	if gotUnix := findSiblingOrPathCLIWithSelf("darwin", unixGUI, nil); gotUnix != unixCLI {
		t.Fatalf("unix sibling lookup = %q, want %q", gotUnix, unixCLI)
	}
}

func TestSetupRuntimeUpdateCheckerWiring(t *testing.T) {
	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "ssh_config")
	if err := os.WriteFile(cfgFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/duty9527/ReSSH/releases/tag/v9.9.9")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	rt, err := setupRuntime(runtimeOptions{
		configPath:    cfgFile,
		settingsPath:  filepath.Join(tmp, "settings.json"),
		backendEnv:    "openssh",
		goos:          "darwin",
		credStore:     cred.NewMemoryStore(),
		updateChecker: updater.NewChecker(srv.URL + "/duty9527/ReSSH/releases/latest"),
	})
	if err != nil {
		t.Fatalf("setupRuntime failed: %v", err)
	}
	defer rt.cleanup()

	wantVer := updater.FormatVersion(buildVersion)
	if rt.uiConfig.AppVersion != wantVer {
		t.Fatalf("uiConfig.AppVersion = %q, want %q", rt.uiConfig.AppVersion, wantVer)
	}
	if rt.uiConfig.CheckUpdate == nil {
		t.Fatal("expected uiConfig.CheckUpdate wired")
	}

	res, err := rt.uiConfig.CheckUpdate(context.Background())
	if err != nil {
		t.Fatalf("CheckUpdate failed: %v", err)
	}
	if !res.HasUpdate || res.LatestVersion != "v9.9.9" || res.ReleaseURL != srv.URL+"/duty9527/ReSSH/releases/tag/v9.9.9" {
		t.Fatalf("unexpected CheckUpdate result: %+v", res)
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

type reconcilableCredStore struct {
	*cred.MemoryStore
	reconcileCalls int
	lastHosts      []core.HostEntry
}

func (s *reconcilableCredStore) ReconcileHosts(hosts []core.HostEntry) {
	s.reconcileCalls++
	s.lastHosts = append([]core.HostEntry(nil), hosts...)
}
