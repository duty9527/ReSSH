package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

var testForbiddenOSPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bmac\s*os\b`),
	regexp.MustCompile(`(?i)\bos\s*x\b`),
	regexp.MustCompile(`(?i)\bmacos\b`),
	regexp.MustCompile(`(?i)\bmac\b`),
	regexp.MustCompile(`(?i)\bdarwin\b`),
	regexp.MustCompile(`(?i)\bwindows\b`),
	regexp.MustCompile(`(?i)\bwin(10|11|32|64)?\b`),
	regexp.MustCompile(`(?i)\blinux\b`),
	regexp.MustCompile(`(?i)\bubuntu\b`),
	regexp.MustCompile(`(?i)\bdebian\b`),
	regexp.MustCompile(`操作系统|切换系统|选择系统|系统选择|系统平台`),
}

func assertNoOSLeakInMessage(t *testing.T, label, msg string) {
	t.Helper()
	for _, re := range testForbiddenOSPatterns {
		if m := re.FindString(msg); m != "" {
			t.Fatalf("%s leaked forbidden OS term %q in %q", label, m, msg)
		}
	}
}

func TestAgentCanRestartClassificationAndJSONCompat(t *testing.T) {
	home := t.TempDir()
	env := AgentEnv{
		HomeDir: home,
		PathEnv: filepath.Join(home, "emptybin"),
	}

	statuses := DetectAgents(env)
	if len(statuses) != 7 {
		t.Fatalf("expected 7 agents, got %d", len(statuses))
	}

	wantCanRestart := map[string]bool{
		AgentCodex:       false,
		AgentClaude:      false,
		AgentAntigravity: true,
		AgentCursor:      true,
		AgentWorkBuddy:   true,
		AgentTrae:        true,
		AgentQoder:       true,
	}
	for _, st := range statuses {
		want, ok := wantCanRestart[st.ID]
		if !ok {
			t.Fatalf("unexpected agent ID %q", st.ID)
		}
		if st.CanRestart != want {
			t.Fatalf("agent %s CanRestart = %v, want %v", st.ID, st.CanRestart, want)
		}
		if st.Running || st.ExecPath != "" {
			t.Fatalf("isolated clean agent %s must have Running=false ExecPath='', got %+v", st.ID, st)
		}
	}

	// Verify JSON serialization omits empty exec_path and emits running / can_restart cleanly.
	rawJSON, err := json.Marshal(statuses[3]) // cursor
	if err != nil {
		t.Fatalf("json.Marshal(AgentStatus): %v", err)
	}
	jsonStr := string(rawJSON)
	for _, requiredField := range []string{`"id":"cursor"`, `"running":false`, `"can_restart":true`} {
		if !strings.Contains(jsonStr, requiredField) {
			t.Fatalf("JSON missing %s: %s", requiredField, jsonStr)
		}
	}
	if strings.Contains(jsonStr, `"exec_path"`) {
		t.Fatalf("expected empty exec_path omitted in JSON, got %s", jsonStr)
	}
}

func TestDetectProcessesInjectionSingleSnapshotAndIsolation(t *testing.T) {
	home := t.TempDir()
	var snapshotCalls int
	cursorExe := `C:\Users\Alice\AppData\Local\Programs\cursor\Cursor.exe`

	env := AgentEnv{
		HomeDir: home,
		PathEnv: filepath.Join(home, "emptybin"),
		DetectProcesses: func() map[string]RunningAgentInfo {
			snapshotCalls++
			return map[string]RunningAgentInfo{
				AgentCursor: {
					Running:  true,
					ExecPath: cursorExe,
					PIDs:     []uint32{4100, 4120},
				},
				AgentCodex: {
					Running:  true,
					ExecPath: `C:\Program Files\nodejs\node.exe`,
					PIDs:     []uint32{5200},
				},
			}
		},
	}

	statuses := DetectAgents(env)
	if snapshotCalls != 1 {
		t.Fatalf("DetectAgents must take exactly 1 process snapshot, got %d calls", snapshotCalls)
	}

	byID := mapAgentStatuses(statuses)
	if !byID[AgentCursor].Running || !byID[AgentCursor].Detected || !byID[AgentCursor].CanRestart || byID[AgentCursor].ExecPath != cursorExe {
		t.Fatalf("unexpected running Cursor status: %+v", byID[AgentCursor])
	}
	if !byID[AgentCodex].Running || !byID[AgentCodex].Detected || byID[AgentCodex].CanRestart {
		t.Fatalf("unexpected running Codex status: %+v", byID[AgentCodex])
	}
	for _, idleID := range []string{AgentClaude, AgentAntigravity, AgentWorkBuddy, AgentTrae, AgentQoder} {
		if byID[idleID].Running || byID[idleID].ExecPath != "" {
			t.Fatalf("expected %s idle, got %+v", idleID, byID[idleID])
		}
	}

	// Verify isolation iron law: when HomeDir != "" and DetectProcesses == nil,
	// resolveAgentEnv MUST keep detectProcesses == nil even if host processes are running.
	isoRes, err := resolveAgentEnv(AgentEnv{HomeDir: home})
	if err != nil {
		t.Fatalf("resolveAgentEnv: %v", err)
	}
	if isoRes.detectProcesses != nil {
		t.Fatal("expected detectProcesses == nil when customHome == true and DetectProcesses == nil")
	}
	if procs := snapshotRunningAgents(isoRes); len(procs) != 0 {
		t.Fatalf("expected empty process map in isolated customHome, got %+v", procs)
	}
}

func TestConfigureAgentsSelectiveDedupAndValidation(t *testing.T) {
	home := t.TempDir()
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ressh.exe"), []byte("cli"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Simulate 4 installed agents on disk, but user only selects 2 (with duplicates/case/spaces).
	for _, dir := range []string{".codex", ".claude", ".cursor", ".qoder"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	var detectCalls int
	env := AgentEnv{
		HomeDir: home,
		PathEnv: binDir,
		DetectProcesses: func() map[string]RunningAgentInfo {
			detectCalls++
			return map[string]RunningAgentInfo{
				AgentCursor: {Running: true, ExecPath: `C:\Apps\Cursor\Cursor.exe`, PIDs: []uint32{101}},
			}
		},
	}

	// 1. Unknown ID in batch must fail up front without writing ANY files even for valid IDs before it!
	if _, err := ConfigureAgents(env, []string{AgentCursor, "unknown-ide"}); err == nil {
		t.Fatal("expected error when batch contains unknown agent ID")
	}
	if st := mapAgentStatuses(DetectAgents(env))[AgentCursor]; st.Configured {
		t.Fatalf("failed ConfigureAgents batch must not partially configure cursor: %+v", st)
	}

	// 2. Empty batch is a clean no-op.
	emptyRes, err := ConfigureAgents(env, nil)
	if err != nil || len(emptyRes) != 0 {
		t.Fatalf("ConfigureAgents(nil) = (%+v, %v), want empty slice & nil", emptyRes, err)
	}

	// 3. Configure subset with duplicate & mixed-case IDs: only Cursor and Qoder should be configured;
	// Codex, Claude, Antigravity, WorkBuddy, TRAE must remain completely unconfigured.
	detectCalls = 0
	configured, err := ConfigureAgents(env, []string{" Cursor ", AgentQoder, "CURSOR", "qoder"})
	if err != nil {
		t.Fatalf("ConfigureAgents([cursor, qoder]) failed: %v", err)
	}
	if detectCalls != 1 {
		t.Fatalf("ConfigureAgents must take 1 process snapshot, got %d", detectCalls)
	}
	if len(configured) != 2 || configured[0].ID != AgentCursor || configured[1].ID != AgentQoder {
		t.Fatalf("unexpected ConfigureAgents return slice: %+v", configured)
	}
	if !configured[0].Configured || !configured[0].Running || configured[0].ExecPath != `C:\Apps\Cursor\Cursor.exe` {
		t.Fatalf("expected running metadata preserved on configured Cursor: %+v", configured[0])
	}
	if !configured[1].Configured || configured[1].Outdated {
		t.Fatalf("expected Qoder configured cleanly: %+v", configured[1])
	}

	all := mapAgentStatuses(DetectAgents(env))
	for _, untouched := range []string{AgentCodex, AgentClaude, AgentAntigravity, AgentWorkBuddy, AgentTrae} {
		if all[untouched].Configured || all[untouched].Outdated {
			t.Fatalf("unselected agent %s must NOT be configured: %+v", untouched, all[untouched])
		}
	}
	for _, uninstalledDir := range []string{".gemini", ".workbuddy", ".trae"} {
		if _, serr := os.Stat(filepath.Join(home, uninstalledDir)); !os.IsNotExist(serr) {
			t.Fatalf("unselected uninstalled dir %s must not be created", uninstalledDir)
		}
	}
}

func TestEnsureCLIInUserPathResolutionHooksAndMergeLogic(t *testing.T) {
	t.Run("locate_priority_execdir_bin_then_sibling_then_default_install_then_path_excluding_gui", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		execDir := filepath.Join(root, "exec-dir")
		execBinDir := filepath.Join(execDir, "bin")
		siblingOnlyDir := filepath.Join(root, "sibling-dir")
		pathDir := filepath.Join(root, "path-dir")
		regDir := filepath.Join(root, "reg-dir")
		defaultBinDir := filepath.Join(home, "AppData", "Local", "Programs", "ReSSH", "bin")
		for _, d := range []string{home, execDir, execBinDir, siblingOnlyDir, pathDir, regDir, defaultBinDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}

		// Place GUI executable ReSSH.exe directly in execDir to prove case-insensitive APFS/NTFS
		// NEVER mistakes ReSSH.exe for ressh.exe!
		guiExe := filepath.Join(execDir, "ReSSH.exe")
		if err := os.WriteFile(guiExe, []byte("gui"), 0o755); err != nil {
			t.Fatal(err)
		}

		// 0. Only GUI ReSSH.exe exists (no ressh CLI anywhere) -> OS-neutral Chinese error.
		var hookDir string
		_, err := EnsureCLIInUserPath(AgentEnv{
			HomeDir:     home,
			ExecDir:     execDir,
			SelfExePath: guiExe,
			PathEnv:     execDir + string(os.PathListSeparator) + pathDir,
			EnsureUserPathFn: func(dir string) error {
				hookDir = dir
				return nil
			},
		})
		if err == nil {
			t.Fatal("expected error when only GUI ReSSH.exe exists and ressh CLI is missing")
		}
		assertNoOSLeakInMessage(t, "EnsureCLIInUserPath missing binary", err.Error())
		if hookDir != "" {
			t.Fatalf("hook must not be invoked when CLI is missing, got %q", hookDir)
		}

		// 1. RegistryPathEnv has ressh.exe -> resolved!
		if err := os.WriteFile(filepath.Join(regDir, "ressh.exe"), []byte("exe"), 0o755); err != nil {
			t.Fatal(err)
		}
		gotDir, err := EnsureCLIInUserPath(AgentEnv{
			HomeDir:         home,
			ExecDir:         execDir,
			SelfExePath:     guiExe,
			PathEnv:         pathDir,
			RegistryPathEnv: regDir,
			EnsureUserPathFn: func(dir string) error {
				hookDir = dir
				return nil
			},
		})
		if err != nil || gotDir != regDir || hookDir != regDir {
			t.Fatalf("tier 4b registry resolution = (%q, %v), hook=%q, want %q", gotDir, err, hookDir, regDir)
		}

		// 2. Process PathEnv has ressh.exe -> beats RegistryPathEnv!
		if err := os.WriteFile(filepath.Join(pathDir, "ressh.exe"), []byte("exe"), 0o755); err != nil {
			t.Fatal(err)
		}
		gotDir, err = EnsureCLIInUserPath(AgentEnv{
			HomeDir:         home,
			ExecDir:         execDir,
			SelfExePath:     guiExe,
			PathEnv:         pathDir,
			RegistryPathEnv: regDir,
			EnsureUserPathFn: func(dir string) error {
				hookDir = dir
				return nil
			},
		})
		if err != nil || gotDir != pathDir {
			t.Fatalf("tier 4a path resolution = (%q, %v), want %q", gotDir, err, pathDir)
		}

		// 3. Default %LOCALAPPDATA%\Programs\ReSSH\bin\ressh.exe -> beats PATH!
		if err := os.WriteFile(filepath.Join(defaultBinDir, "ressh.exe"), []byte("exe"), 0o755); err != nil {
			t.Fatal(err)
		}
		localAppData := filepath.Join(home, "AppData", "Local")
		if p, ok := resolveDefaultWindowsCLIPath(localAppData); !ok || p != filepath.Join(defaultBinDir, "ressh.exe") {
			t.Fatalf("resolveDefaultWindowsCLIPath = (%q, %v)", p, ok)
		}
		gotDir, err = EnsureCLIInUserPath(AgentEnv{
			HomeDir:         home,
			ExecDir:         execDir,
			SelfExePath:     guiExe,
			PathEnv:         pathDir,
			RegistryPathEnv: regDir,
			EnsureUserPathFn: func(dir string) error {
				hookDir = dir
				return nil
			},
		})
		if err != nil || gotDir != defaultBinDir {
			t.Fatalf("tier 3 default ReSSH\\bin resolution = (%q, %v), want %q", gotDir, err, defaultBinDir)
		}

		// 4. Lowercase sibling ressh.exe in a dev directory (where GUI is ssh-continue.exe) -> beats default dir!
		devGui := filepath.Join(siblingOnlyDir, "ssh-continue.exe")
		if err := os.WriteFile(devGui, []byte("gui"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(siblingOnlyDir, "ressh.exe"), []byte("exe"), 0o755); err != nil {
			t.Fatal(err)
		}
		gotDir, err = EnsureCLIInUserPath(AgentEnv{
			HomeDir:         home,
			ExecDir:         siblingOnlyDir,
			SelfExePath:     devGui,
			PathEnv:         pathDir,
			RegistryPathEnv: regDir,
			EnsureUserPathFn: func(dir string) error {
				hookDir = dir
				return nil
			},
		})
		if err != nil || gotDir != siblingOnlyDir {
			t.Fatalf("tier 2 sibling resolution = (%q, %v), want %q", gotDir, err, siblingOnlyDir)
		}

		// 5. ExecDir/bin/ressh.exe ($INSTDIR\bin\ressh.exe alongside $INSTDIR\ReSSH.exe) -> highest priority!
		if err := os.WriteFile(filepath.Join(execBinDir, "ressh.exe"), []byte("exe"), 0o755); err != nil {
			t.Fatal(err)
		}
		gotDir, err = EnsureCLIInUserPath(AgentEnv{
			HomeDir:         home,
			ExecDir:         execDir,
			SelfExePath:     guiExe,
			PathEnv:         pathDir,
			RegistryPathEnv: regDir,
			EnsureUserPathFn: func(dir string) error {
				hookDir = dir
				return nil
			},
		})
		if err != nil || gotDir != execBinDir {
			t.Fatalf("tier 1 ExecDir/bin resolution = (%q, %v), want %q", gotDir, err, execBinDir)
		}

		// 6. Hook error propagates cleanly.
		wantErr := errors.New("模拟写入失败")
		if _, err := EnsureCLIInUserPath(AgentEnv{
			HomeDir:          home,
			ExecDir:          execDir,
			EnsureUserPathFn: func(string) error { return wantErr },
		}); !errors.Is(err, wantErr) {
			t.Fatalf("expected hook error %v, got %v", wantErr, err)
		}

		// 7. On non-Windows without EnsureUserPathFn, returns exact neutral message "当前环境不支持自动修复 PATH".
		if runtime.GOOS != "windows" {
			_, err := EnsureCLIInUserPath(AgentEnv{
				HomeDir: home,
				ExecDir: execDir,
			})
			if err == nil || err.Error() != "当前环境不支持自动修复 PATH" {
				t.Fatalf("expected non-Windows unsupported PATH fix message, got %v", err)
			}
			assertNoOSLeakInMessage(t, "non-Windows EnsureCLIInUserPath", err.Error())
		}
	})

	t.Run("registry_path_merge_preserves_expand_sz_and_deduplicates_expanded_vars", func(t *testing.T) {
		envUpper := map[string]string{
			"USERPROFILE":  `C:\Users\Alice`,
			"LOCALAPPDATA": `C:\Users\Alice\AppData\Local`,
		}
		targetDir := `C:\Users\Alice\AppData\Local\Programs\SSH Continue\`

		// Case 1: Empty HKCU Path -> sets clean path & defaults to REG_EXPAND_SZ.
		merged, changed := mergeWindowsPathValue("", targetDir, envUpper, nil)
		if !changed || merged != `C:\Users\Alice\AppData\Local\Programs\SSH Continue` {
			t.Fatalf("empty merge = (%q, %v)", merged, changed)
		}
		if typ := chooseRegistryPathValueType(0, false, merged); typ != winRegTypeExpandSZ {
			t.Fatalf("expected REG_EXPAND_SZ (%d) for new Path value, got %d", winRegTypeExpandSZ, typ)
		}

		// Case 2: Existing HKCU Path has %USERPROFILE%\bin and >2048 chars long entries ->
		// appends without expanding/clobbering existing %USERPROFILE% and without 1024-char setx truncation!
		longPrefix := `%USERPROFILE%\.cargo\bin;` + strings.Repeat(`C:\LongToolsDir\SubFolder;`, 90)
		merged2, changed2 := mergeWindowsPathValue(longPrefix, targetDir, envUpper, nil)
		if !changed2 {
			t.Fatal("expected changed=true when targetDir not in long HKCU Path")
		}
		if !strings.HasPrefix(merged2, `%USERPROFILE%\.cargo\bin;`) ||
			!strings.HasSuffix(merged2, `;C:\Users\Alice\AppData\Local\Programs\SSH Continue`) ||
			len(merged2) <= 2048 {
			t.Fatalf("expected unexpanded %%USERPROFILE%% and >2048 chars preserved without truncation, len=%d", len(merged2))
		}
		if typ := chooseRegistryPathValueType(winRegTypeExpandSZ, true, merged2); typ != winRegTypeExpandSZ {
			t.Fatalf("expected REG_EXPAND_SZ preserved, got %d", typ)
		}

		// Case 3: Idempotent re-run (exact or different case / trailing slash) -> changed=false!
		merged3, changed3 := mergeWindowsPathValue(merged2, `c:\users\alice\appdata\local\programs\ssh continue`, envUpper, nil)
		if changed3 || merged3 != merged2 {
			t.Fatalf("expected duplicate path skipped, changed=%v", changed3)
		}

		// Case 4: Existing HKCU Path contains unexpanded `%LOCALAPPDATA%\Programs\SSH Continue` ->
		// recognized via %VAR% expansion as equivalent to targetDir, so NOT duplicated!
		unexpandedExisting := `%USERPROFILE%\bin;%LOCALAPPDATA%\Programs\SSH Continue;`
		merged4, changed4 := mergeWindowsPathValue(unexpandedExisting, targetDir, envUpper, nil)
		if changed4 || merged4 != unexpandedExisting {
			t.Fatalf("expected unexpanded %%LOCALAPPDATA%% match to prevent duplicate, got (%q, %v)", merged4, changed4)
		}

		// Case 5: Process PATH append & refreshed process environ replacement.
		procPath, procChanged := appendDirToProcessPath(`C:\Windows\System32;`, targetDir, true)
		if !procChanged || procPath != `C:\Windows\System32;C:\Users\Alice\AppData\Local\Programs\SSH Continue` {
			t.Fatalf("unexpected appendDirToProcessPath: (%q, %v)", procPath, procChanged)
		}
		if _, dupChanged := appendDirToProcessPath(procPath, targetDir, true); dupChanged {
			t.Fatal("expected second appendDirToProcessPath to be a no-op")
		}

		baseEnviron := []string{
			`=C:=C:\Users\Alice`,
			`USERPROFILE=C:\Users\Alice`,
			`Path=C:\Old\Path`,
			`PATH=C:\Duplicate\StalePath`,
			` SystemRoot=C:\Windows`,
		}
		refreshedEnv := buildRefreshedProcessEnviron(baseEnviron, procPath)
		var pathEntries []string
		for _, kv := range refreshedEnv {
			if strings.HasPrefix(strings.ToUpper(kv), "PATH=") {
				pathEntries = append(pathEntries, kv)
			}
		}
		if len(pathEntries) != 1 || pathEntries[0] != "Path="+procPath {
			t.Fatalf("expected single deduplicated Path= entry in refreshed environ, got %#v (all=%#v)", pathEntries, refreshedEnv)
		}
	})
}

func TestRestartAgentValidationHooksAndProcessMatching(t *testing.T) {
	t.Run("restart_agent_unknown_cli_idle_and_desktop_hook", func(t *testing.T) {
		home := t.TempDir()
		cursorExe := `C:\Users\Alice\AppData\Local\Programs\cursor\Cursor.exe`
		var restartedID, restartedPath string
		var restartCalls int

		env := AgentEnv{
			HomeDir: home,
			DetectProcesses: func() map[string]RunningAgentInfo {
				return map[string]RunningAgentInfo{
					AgentCursor: {Running: true, ExecPath: cursorExe, PIDs: []uint32{3001, 3005}},
					AgentCodex:  {Running: true, ExecPath: `C:\Tools\codex.exe`, PIDs: []uint32{4001}},
				}
			},
			RestartAgentFn: func(_ context.Context, id string, execPath string) error {
				restartCalls++
				restartedID = id
				restartedPath = execPath
				return nil
			},
		}

		// 1. Unknown agent ID -> error, hook NOT called.
		if err := RestartAgent(context.Background(), env, "not-an-agent"); err == nil {
			t.Fatal("expected error for unknown agent id")
		}

		// 2. CLI agents (codex, claude) -> rejected with exact terminal-reopen message even when running!
		for _, cliID := range []string{AgentCodex, AgentClaude} {
			err := RestartAgent(context.Background(), env, cliID)
			if err == nil || err.Error() != "该终端工具不支持自动重启，请在终端中重开会话" {
				t.Fatalf("RestartAgent(%s) = %v, want exact CLI rejection message", cliID, err)
			}
			assertNoOSLeakInMessage(t, "CLI RestartAgent rejection", err.Error())
		}
		if restartCalls != 0 {
			t.Fatalf("RestartAgentFn must not be called for CLI agents, calls=%d", restartCalls)
		}

		// 3. Desktop IDE that is NOT currently running (e.g. Qoder) -> "未检测到运行中的进程", hook NOT called!
		err := RestartAgent(context.Background(), env, AgentQoder)
		if err == nil || err.Error() != "未检测到运行中的进程" {
			t.Fatalf("RestartAgent(idle qoder) = %v, want '未检测到运行中的进程'", err)
		}
		assertNoOSLeakInMessage(t, "Idle RestartAgent rejection", err.Error())
		if restartCalls != 0 {
			t.Fatalf("RestartAgentFn must not be called when desktop agent is not running, calls=%d", restartCalls)
		}

		// 4. Running desktop IDE (Cursor) -> delegates to RestartAgentFn with resolved id and execPath!
		if err := RestartAgent(context.Background(), env, " CURSOR "); err != nil {
			t.Fatalf("RestartAgent(cursor) failed: %v", err)
		}
		if restartCalls != 1 || restartedID != AgentCursor || restartedPath != cursorExe {
			t.Fatalf("RestartAgentFn got calls=%d id=%q path=%q, want 1/%q/%q",
				restartCalls, restartedID, restartedPath, AgentCursor, cursorExe)
		}
	})

	t.Run("validate_restart_exec_path_rejects_bad_paths", func(t *testing.T) {
		tmp := t.TempDir()
		validExe := filepath.Join(tmp, "Cursor.exe")
		if err := os.WriteFile(validExe, []byte("MZ"), 0o755); err != nil {
			t.Fatal(err)
		}

		got, err := validateRestartExecPath(validExe)
		if err != nil || got != validExe {
			t.Fatalf("validateRestartExecPath(valid) = (%q, %v), want %q", got, err, validExe)
		}

		badInputs := []string{
			"",
			"   ",
			"relative/Cursor.exe",
			validExe + "\x00--evil",
			filepath.Join(tmp, "missing.exe"),
			tmp, // directory, not executable file
		}
		for _, bad := range badInputs {
			if _, err := validateRestartExecPath(bad); err == nil {
				t.Fatalf("expected validateRestartExecPath(%q) to fail", bad)
			} else {
				assertNoOSLeakInMessage(t, "validateRestartExecPath", err.Error())
			}
		}
	})

	t.Run("electron_tree_aggregation_and_node_peb_command_line_matching", func(t *testing.T) {
		// Simulate realistic Windows snapshot:
		// - Cursor Electron tree where child renderer appears BEFORE root main process in snapshot
		// - Trae CN desktop IDE
		// - WorkBuddy, Antigravity, Qoder
		// - Codex via npm global node.exe (@openai/codex)
		// - Claude Code via pnpm global node.exe (@anthropic-ai/claude-code) with --no-warnings
		// - Ordinary unrelated node.exe servers that mention "claude" or "codex" in project folders or CLI flags (MUST NOT FALSE-POSITIVE!)
		entries := []processSnapshotEntry{
			{
				PID:       2050,
				ParentPID: 2000, // child of PID 2000
				ExeName:   "Cursor.exe",
				FullPath:  `C:\Users\Alice\AppData\Local\Programs\cursor\resources\Cursor.exe`,
			},
			{
				PID:       2000,
				ParentPID: 880, // explorer.exe -> top-level main process!
				ExeName:   "Cursor.exe",
				FullPath:  `C:\Users\Alice\AppData\Local\Programs\cursor\Cursor.exe`,
			},
			{
				PID:       3100,
				ParentPID: 880,
				ExeName:   "Trae CN.exe",
				FullPath:  `C:\Users\Alice\AppData\Local\Programs\Trae CN\Trae CN.exe`,
			},
			{
				PID:       3200,
				ParentPID: 880,
				ExeName:   "Antigravity.exe",
				FullPath:  `C:\Users\Alice\AppData\Local\Programs\Antigravity\Antigravity.exe`,
			},
			{
				PID:       3300,
				ParentPID: 880,
				ExeName:   "WorkBuddy.exe",
				FullPath:  `C:\Users\Alice\AppData\Local\Programs\WorkBuddy\WorkBuddy.exe`,
			},
			{
				PID:       3400,
				ParentPID: 880,
				ExeName:   "Qoder.exe",
				FullPath:  `C:\Users\Alice\AppData\Local\Programs\Qoder\Qoder.exe`,
			},
			{
				PID:         4100,
				ParentPID:   1500,
				ExeName:     "node.exe",
				FullPath:    `C:\Program Files\nodejs\node.exe`,
				CommandLine: `"C:\Program Files\nodejs\node.exe" "C:\Users\O'Connor\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js" --full-auto`,
			},
			{
				PID:         4200,
				ParentPID:   1500,
				ExeName:     "node.exe",
				FullPath:    `C:\Program Files\nodejs\node.exe`,
				CommandLine: `node.exe --no-warnings -r "C:\hooks\preload.js" "C:\Users\Alice\AppData\Local\pnpm\global\5\.pnpm\@anthropic-ai+claude-code@1.0.0\node_modules\@anthropic-ai\claude-code\cli.js" --resume`,
			},
			// Unrelated node processes that MUST be ignored:
			{
				PID:         9001,
				ParentPID:   1500,
				ExeName:     "node.exe",
				FullPath:    `C:\Program Files\nodejs\node.exe`,
				CommandLine: `"C:\Program Files\nodejs\node.exe" "D:\projects\my-claude-proxy\server.js" --provider claude --fallback codex`,
			},
			{
				PID:         9002,
				ParentPID:   1500,
				ExeName:     "node.exe",
				FullPath:    `C:\Program Files\nodejs\node.exe`,
				CommandLine: `node -e "console.log('@openai/codex')"`,
			},
			{
				PID:         9003,
				ParentPID:   1500,
				ExeName:     "node.exe",
				FullPath:    `C:\Program Files\nodejs\node.exe`,
				CommandLine: "", // e.g. WOW64 or access denied -> silently ignored
			},
		}

		got := aggregateRunningAgents(entries)
		if len(got) != 7 {
			t.Fatalf("expected all 7 agents matched, got %d: %+v", len(got), got)
		}

		// Cursor must pick root PID 2000's main executable path, not child PID 2050's path!
		if got[AgentCursor].ExecPath != `C:\Users\Alice\AppData\Local\Programs\cursor\Cursor.exe` {
			t.Fatalf("expected root main process ExecPath for Cursor, got %q", got[AgentCursor].ExecPath)
		}
		if !reflect.DeepEqual(got[AgentCursor].PIDs, []uint32{2050, 2000}) {
			t.Fatalf("unexpected Cursor PIDs: %+v", got[AgentCursor].PIDs)
		}
		if got[AgentTrae].ExecPath != `C:\Users\Alice\AppData\Local\Programs\Trae CN\Trae CN.exe` {
			t.Fatalf("unexpected Trae CN ExecPath: %+v", got[AgentTrae])
		}
		// Unrelated node PIDs 9001..9003 must NEVER pollute Codex or Claude PIDs!
		if !reflect.DeepEqual(got[AgentCodex].PIDs, []uint32{4100}) {
			t.Fatalf("unexpected Codex PIDs (false positive leak?): %+v", got[AgentCodex].PIDs)
		}
		if !reflect.DeepEqual(got[AgentClaude].PIDs, []uint32{4200}) {
			t.Fatalf("unexpected Claude PIDs (false positive leak?): %+v", got[AgentClaude].PIDs)
		}
	})

	t.Run("node_command_line_edge_cases", func(t *testing.T) {
		cases := []struct {
			cmd  string
			want string
		}{
			{`"C:\Program Files\nodejs\node.exe" "C:\npm\node_modules\@openai\codex\dist\cli.js"`, AgentCodex},
			{`node C:\tools\codex.mjs --help`, AgentCodex},
			{`node.exe -- "C:\npm\node_modules\@anthropic-ai\claude-code\bin\claude.js"`, AgentClaude},
			{`node "C:\tools\claude-code.cjs"`, AgentClaude},
			// Negative cases (must NOT false-positive):
			{`node "C:\work\codex-dashboard\index.js"`, ""},
			{`node "C:\work\claude-bot\app.js" --agent claude`, ""},
			{`node --eval "require('@anthropic-ai/claude-code')"`, ""},
			{`python.exe "C:\npm\node_modules\@openai\codex\bin\codex.js"`, ""},
			{`node`, ""},
			{``, ""},
		}
		for _, tc := range cases {
			if got := matchNodeAgentCommandLine(tc.cmd); got != tc.want {
				t.Fatalf("matchNodeAgentCommandLine(%q) = %q, want %q", tc.cmd, got, tc.want)
			}
		}
	})
}
