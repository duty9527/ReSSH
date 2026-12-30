package ipc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestDetectConfigureUpdateAndRestoreAgentsIsolated(t *testing.T) {
	home := t.TempDir()
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	env := AgentEnv{
		HomeDir: home,
		PathEnv: binDir,
	}

	// 1. Clean isolated environment: 7 supported agents, 0 detected or configured.
	initial := DetectAgents(env)
	if len(initial) != 7 {
		t.Fatalf("expected 7 supported agents, got %d", len(initial))
	}
	wantOrder := []string{
		AgentCodex,
		AgentClaude,
		AgentAntigravity,
		AgentCursor,
		AgentWorkBuddy,
		AgentTrae,
		AgentQoder,
	}
	for i, st := range initial {
		if st.ID != wantOrder[i] {
			t.Fatalf("agent[%d] ID = %q, want %q", i, st.ID, wantOrder[i])
		}
		if st.Detected || st.Configured || st.Outdated {
			t.Fatalf("expected clean state for %s, got %+v", st.ID, st)
		}
	}

	// 2. Simulate Codex directory + Claude existing user CLAUDE.md + Antigravity agy.exe in PATH.
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o755); err != nil {
		t.Fatal(err)
	}
	claudeUserContent := "# Team Claude Rules\n\n- Always write table-driven Go tests.\n- Never commit secrets.\n"
	claudeRuleFile := filepath.Join(home, ".claude", "CLAUDE.md")
	if err := os.MkdirAll(filepath.Dir(claudeRuleFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudeRuleFile, []byte(claudeUserContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "agy.exe"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ressh.exe"), []byte("cli"), 0o755); err != nil {
		t.Fatal(err)
	}

	detected := DetectAgents(env)
	byID := mapAgentStatuses(detected)
	if !byID[AgentCodex].Detected || !byID[AgentClaude].Detected || !byID[AgentAntigravity].Detected {
		t.Fatalf("expected codex, claude, antigravity detected, got %+v", byID)
	}
	for _, undetectedID := range []string{AgentCursor, AgentWorkBuddy, AgentTrae, AgentQoder} {
		if byID[undetectedID].Detected {
			t.Fatalf("expected %s undetected initially, got %+v", undetectedID, byID[undetectedID])
		}
	}

	// 3. ConfigureAllAgents configures only the 3 detected agents (leaving the 4 undetected agents untouched).
	configuredList, err := ConfigureAllAgents(env)
	if err != nil {
		t.Fatalf("ConfigureAllAgents failed: %v", err)
	}
	if len(configuredList) != 3 {
		t.Fatalf("expected 3 detected agents configured, got %d: %+v", len(configuredList), configuredList)
	}
	for _, dirName := range []string{".cursor", ".workbuddy", ".codebuddy", ".trae", ".trae-cn", ".qoder"} {
		if _, err := os.Stat(filepath.Join(home, dirName)); !os.IsNotExist(err) {
			t.Fatalf("expected uninstalled %s directory untouched, stat err=%v", dirName, err)
		}
	}

	// Explicitly configure Cursor to verify .mdc frontmatter and dedicated rule behavior.
	cursorSt, err := ConfigureAgent(env, AgentCursor)
	if err != nil {
		t.Fatalf("ConfigureAgent(cursor) failed: %v", err)
	}
	if !cursorSt.Configured || cursorSt.Outdated {
		t.Fatalf("expected cursor configured & up-to-date, got %+v", cursorSt)
	}
	mdcBytes, err := os.ReadFile(cursorSt.RulePath)
	if err != nil {
		t.Fatalf("read cursor mdc: %v", err)
	}
	if !strings.Contains(string(mdcBytes), "alwaysApply: true") ||
		!strings.Contains(string(mdcBytes), "<!-- ressh:managed version=") ||
		!strings.Contains(string(mdcBytes), "ressh script") {
		t.Fatalf("cursor .mdc missing frontmatter, managed header, or rule content:\n%s", string(mdcBytes))
	}

	// Verify idempotency: running ConfigureAgent twice yields identical file bytes and zero .bak / temp files.
	claudeBeforeSecond, err := os.ReadFile(claudeRuleFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(claudeBeforeSecond), claudeUserContent) {
		t.Fatalf("expected user CLAUDE.md content preserved verbatim at top, got:\n%s", string(claudeBeforeSecond))
	}
	if _, err := ConfigureAgent(env, AgentClaude); err != nil {
		t.Fatalf("second ConfigureAgent(claude) failed: %v", err)
	}
	claudeAfterSecond, err := os.ReadFile(claudeRuleFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(claudeAfterSecond) != string(claudeBeforeSecond) {
		t.Fatalf("ConfigureAgent not idempotent:\nbefore:\n%s\nafter:\n%s", string(claudeBeforeSecond), string(claudeAfterSecond))
	}
	assertNoBackupOrTempFiles(t, home)

	// 4. Simulate legacy ssh-continue block in Codex AGENTS.md and legacy SKILL.md in Antigravity.
	codexRulePath := byID[AgentCodex].RulePath
	staleCodexBlock := "# My Codex Header\n\n# >>> ssh-continue >>>\nold outdated rule v0\n# <<< ssh-continue <<<\n\n# Footer Kept\n"
	if err := os.WriteFile(codexRulePath, []byte(staleCodexBlock), 0o644); err != nil {
		t.Fatal(err)
	}
	agySkillPath := byID[AgentAntigravity].SkillPath
	if err := os.Remove(agySkillPath); err != nil {
		t.Fatal(err)
	}
	agyLegacySkill := filepath.Join(home, ".gemini", "config", "skills", "ssh-continue", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(agyLegacySkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agyLegacySkill, []byte("---\nname: ssh-continue\n---\n# SSH Continue\nNamed Pipe\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	afterDrift := mapAgentStatuses(DetectAgents(env))
	if !afterDrift[AgentCodex].Configured || !afterDrift[AgentCodex].Outdated || afterDrift[AgentCodex].State != AgentStateOutdated {
		t.Fatalf("expected codex Outdated=true, got %+v", afterDrift[AgentCodex])
	}
	if !afterDrift[AgentAntigravity].Configured || !afterDrift[AgentAntigravity].Outdated || !afterDrift[AgentAntigravity].LegacyDetected {
		t.Fatalf("expected antigravity Outdated=true LegacyDetected=true, got %+v", afterDrift[AgentAntigravity])
	}

	// Updating Codex migrates the legacy block to <!-- ressh:begin -->..<!-- ressh:end --> while keeping header & footer verbatim.
	updatedCodex, err := ConfigureAgent(env, AgentCodex)
	if err != nil {
		t.Fatalf("update ConfigureAgent(codex) failed: %v", err)
	}
	if !updatedCodex.Configured || updatedCodex.Outdated || updatedCodex.State != AgentStateConfigured {
		t.Fatalf("expected codex updated cleanly, got %+v", updatedCodex)
	}
	codexBytes, err := os.ReadFile(codexRulePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(codexBytes), "# My Codex Header\n\n<!-- ressh:begin -->\n<!-- ressh:managed ") ||
		!strings.HasSuffix(string(codexBytes), "<!-- ressh:end -->\n\n# Footer Kept\n") {
		t.Fatalf("codex surrounding user header/footer corrupted:\n%s", string(codexBytes))
	}

	// Also migrate Antigravity so legacy skills/ssh-continue is cleaned up before RestoreAllAgents.
	if _, err := ConfigureAgent(env, AgentAntigravity); err != nil {
		t.Fatalf("update ConfigureAgent(antigravity) failed: %v", err)
	}

	// 5. Place an unrelated user rule inside ~/.cursor/rules/other.mdc and unrelated skill in ~/.claude/skills/custom/SKILL.md
	// to prove RestoreAllAgents never deletes user files.
	otherCursorRule := filepath.Join(home, ".cursor", "rules", "my-custom.mdc")
	if err := os.WriteFile(otherCursorRule, []byte("user cursor rule"), 0o644); err != nil {
		t.Fatal(err)
	}
	otherClaudeSkill := filepath.Join(home, ".claude", "skills", "my-skill", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(otherClaudeSkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(otherClaudeSkill, []byte("user claude skill"), 0o644); err != nil {
		t.Fatal(err)
	}

	restored, err := RestoreAllAgents(env)
	if err != nil {
		t.Fatalf("RestoreAllAgents failed: %v", err)
	}
	for _, st := range restored {
		if st.Configured || st.Outdated {
			t.Fatalf("expected %s unconfigured after RestoreAllAgents, got %+v", st.ID, st)
		}
	}

	// Verify CLAUDE.md matches original user bytes verbatim!
	restoredClaudeBytes, err := os.ReadFile(claudeRuleFile)
	if err != nil {
		t.Fatalf("expected CLAUDE.md preserved, got err: %v", err)
	}
	if string(restoredClaudeBytes) != claudeUserContent {
		t.Fatalf("CLAUDE.md user content drifted!\ngot:  %q\nwant: %q", string(restoredClaudeBytes), claudeUserContent)
	}

	// Verify Codex AGENTS.md kept both header and footer while markers are gone.
	restoredCodexBytes, err := os.ReadFile(codexRulePath)
	if err != nil {
		t.Fatalf("expected AGENTS.md preserved, got err: %v", err)
	}
	if strings.Contains(string(restoredCodexBytes), managedRuleBeginMarker) ||
		strings.Contains(string(restoredCodexBytes), legacyRuleStartMarker) ||
		!strings.Contains(string(restoredCodexBytes), "# My Codex Header") ||
		!strings.Contains(string(restoredCodexBytes), "# Footer Kept") {
		t.Fatalf("unexpected restored AGENTS.md:\n%s", string(restoredCodexBytes))
	}

	// Verify GEMINI.md (which had NO pre-existing user content) was cleanly removed instead of leaving an empty file.
	if _, err := os.Stat(filepath.Join(home, ".gemini", "GEMINI.md")); !os.IsNotExist(err) {
		t.Fatalf("expected empty managed-only GEMINI.md removed, stat err=%v", err)
	}

	// Verify unrelated Cursor rule and Claude skill remain intact while ssh-continue.mdc is gone.
	if _, err := os.Stat(cursorSt.RulePath); !os.IsNotExist(err) {
		t.Fatalf("expected cursor ssh-continue.mdc removed")
	}
	if _, err := os.Stat(otherCursorRule); err != nil {
		t.Fatalf("unrelated cursor rule must not be deleted: %v", err)
	}
	if _, err := os.Stat(otherClaudeSkill); err != nil {
		t.Fatalf("unrelated claude skill must not be deleted: %v", err)
	}
	assertNoBackupOrTempFiles(t, home)
}

func TestWorkBuddyTraeQoderAndWindowsGUIDetection(t *testing.T) {
	t.Run("workbuddy_codebuddy_fallback_and_frontmatter", func(t *testing.T) {
		home := t.TempDir()
		binDir := filepath.Join(t.TempDir(), "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "ressh.exe"), []byte("cli"), 0o755); err != nil {
			t.Fatal(err)
		}
		env := AgentEnv{HomeDir: home, PathEnv: binDir}

		// Only .codebuddy exists -> detected and chooses .codebuddy as root.
		codebuddyDir := filepath.Join(home, ".codebuddy")
		if err := os.MkdirAll(codebuddyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		byID := mapAgentStatuses(DetectAgents(env))
		wb := byID[AgentWorkBuddy]
		if !wb.Detected || wb.Name != "WorkBuddy AI" {
			t.Fatalf("expected WorkBuddy AI detected via .codebuddy, got %+v", wb)
		}
		if !strings.HasPrefix(wb.SkillPath, codebuddyDir) || !strings.HasPrefix(wb.RulePath, codebuddyDir) {
			t.Fatalf("expected .codebuddy base dir, got skill=%q rule=%q", wb.SkillPath, wb.RulePath)
		}

		// Configure WorkBuddy into .codebuddy and verify YAML frontmatter includes enabled: true.
		wbCfg, err := ConfigureAgent(env, AgentWorkBuddy)
		if err != nil {
			t.Fatalf("ConfigureAgent(workbuddy): %v", err)
		}
		if !wbCfg.Configured || wbCfg.Outdated {
			t.Fatalf("expected WorkBuddy configured, got %+v", wbCfg)
		}
		rawRule, err := os.ReadFile(wbCfg.RulePath)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"description:", "alwaysApply: true", "enabled: true", "ressh exec"} {
			if !strings.Contains(string(rawRule), want) {
				t.Fatalf("WorkBuddy rule missing %q:\n%s", want, string(rawRule))
			}
		}

		// Simulate older managed WorkBuddy rule version (1.9.0 with valid sha256), verify Outdated=true, then Restore preserves sibling rule.
		userRule := filepath.Join(codebuddyDir, "rules", "team.md")
		if err := os.WriteFile(userRule, []byte("keep team rule"), 0o644); err != nil {
			t.Fatal(err)
		}
		oldBody := "---\ndescription: old\nalwaysApply: true\nenabled: true\n---\n\n## ReSSH\nold body"
		oldSHA := sha256Hex12(strings.TrimSpace(oldBody))
		oldManaged := "---\ndescription: old\nalwaysApply: true\nenabled: true\n---\n" + formatManagedMetaComment("1.9.0", oldSHA) + "\n\n## ReSSH\nold body\n"
		if err := os.WriteFile(wbCfg.RulePath, []byte(oldManaged), 0o644); err != nil {
			t.Fatal(err)
		}
		if st := mapAgentStatuses(DetectAgents(env))[AgentWorkBuddy]; !st.Outdated || st.State != AgentStateOutdated {
			t.Fatalf("expected WorkBuddy Outdated=true, got %+v", st)
		}
		if err := RestoreAgent(env, AgentWorkBuddy); err != nil {
			t.Fatalf("RestoreAgent(workbuddy): %v", err)
		}
		if _, err := os.Stat(wbCfg.RulePath); !os.IsNotExist(err) {
			t.Fatalf("expected ressh.md removed, err=%v", err)
		}
		if _, err := os.Stat(userRule); err != nil {
			t.Fatalf("expected sibling user rule preserved: %v", err)
		}

		// When .workbuddy also exists, .workbuddy takes precedence over .codebuddy.
		workbuddyDir := filepath.Join(home, ".workbuddy")
		if err := os.MkdirAll(workbuddyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		wbPref := mapAgentStatuses(DetectAgents(env))[AgentWorkBuddy]
		if !strings.HasPrefix(wbPref.RulePath, workbuddyDir) {
			t.Fatalf("expected .workbuddy precedence over .codebuddy, got %q", wbPref.RulePath)
		}
	})

	t.Run("trae_cn_app_detection_and_user_rules_modes", func(t *testing.T) {
		home := t.TempDir()
		binDir := filepath.Join(t.TempDir(), "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "ressh.exe"), []byte("cli"), 0o755); err != nil {
			t.Fatal(err)
		}
		env := AgentEnv{HomeDir: home, PathEnv: binDir}

		// 1. Only Windows "Trae CN" app dir exists -> detected and selects ~/.trae-cn/user_rules.md!
		if err := os.MkdirAll(filepath.Join(home, "AppData", "Roaming", "Trae CN"), 0o755); err != nil {
			t.Fatal(err)
		}
		stCN := mapAgentStatuses(DetectAgents(env))[AgentTrae]
		wantCNBase := filepath.Join(home, ".trae-cn")
		if !stCN.Detected || stCN.RulePath != filepath.Join(wantCNBase, "user_rules.md") {
			t.Fatalf("expected TRAE detected with .trae-cn/user_rules.md, got %+v", stCN)
		}

		// Pre-populate user_rules.md with user text, configure TRAE, then restore and ensure user text stays.
		if err := os.MkdirAll(wantCNBase, 0o755); err != nil {
			t.Fatal(err)
		}
		existingTraeRules := "# User TRAE Rules\n\n- Keep concise.\n"
		if err := os.WriteFile(stCN.RulePath, []byte(existingTraeRules), 0o644); err != nil {
			t.Fatal(err)
		}
		cfgCN, err := ConfigureAgent(env, AgentTrae)
		if err != nil || !cfgCN.Configured || cfgCN.Outdated {
			t.Fatalf("ConfigureAgent(trae cn) = (%+v, %v)", cfgCN, err)
		}
		rawBlock, err := os.ReadFile(cfgCN.RulePath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(rawBlock), existingTraeRules) || !strings.Contains(string(rawBlock), managedRuleBeginMarker) {
			t.Fatalf("TRAE user_rules.md missing user text or managed block:\n%s", string(rawBlock))
		}
		if err := RestoreAgent(env, AgentTrae); err != nil {
			t.Fatalf("RestoreAgent(trae cn): %v", err)
		}
		afterRestoreBytes, err := os.ReadFile(cfgCN.RulePath)
		if err != nil || string(afterRestoreBytes) != existingTraeRules {
			t.Fatalf("TRAE user_rules.md after restore = (%q, %v), want %q", string(afterRestoreBytes), err, existingTraeRules)
		}

		// 2. When ~/.trae exists with a directory ~/.trae/user_rules, TRAE takes precedence over .trae-cn
		// and writes standalone frontmatter file ~/.trae/user_rules/ressh.md!
		traeUserRulesDir := filepath.Join(home, ".trae", "user_rules")
		if err := os.MkdirAll(traeUserRulesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		stDirMode := mapAgentStatuses(DetectAgents(env))[AgentTrae]
		wantDirRule := filepath.Join(traeUserRulesDir, "ressh.md")
		if stDirMode.RulePath != wantDirRule {
			t.Fatalf("expected TRAE directory rule path %q, got %q", wantDirRule, stDirMode.RulePath)
		}
		cfgDirMode, err := ConfigureAgent(env, AgentTrae)
		if err != nil || !cfgDirMode.Configured || cfgDirMode.Outdated {
			t.Fatalf("ConfigureAgent(trae dir mode) = (%+v, %v)", cfgDirMode, err)
		}
		dirRuleBytes, err := os.ReadFile(wantDirRule)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(dirRuleBytes), "alwaysApply: true") || strings.Contains(string(dirRuleBytes), managedRuleBeginMarker) {
			t.Fatalf("expected standalone frontmatter rule in user_rules/ressh.md, got:\n%s", string(dirRuleBytes))
		}
		if err := RestoreAgent(env, AgentTrae); err != nil {
			t.Fatalf("RestoreAgent(trae dir mode): %v", err)
		}
		if _, err := os.Stat(wantDirRule); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed, err=%v", wantDirRule, err)
		}
		if info, err := os.Stat(traeUserRulesDir); err != nil || !info.IsDir() {
			t.Fatalf("expected pre-existing user_rules dir preserved, err=%v", err)
		}
	})

	t.Run("qoder_and_windows_gui_app_dirs_and_config_env", func(t *testing.T) {
		home := t.TempDir()
		binDir := filepath.Join(t.TempDir(), "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "ressh.exe"), []byte("cli"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Simulate Windows GUI install directories under isolated home for Cursor, Antigravity, WorkBuddy, Qoder.
		for _, rel := range []string{
			filepath.Join("AppData", "Local", "Programs", "cursor"),
			filepath.Join("AppData", "Local", "Programs", "Antigravity"),
			filepath.Join("AppData", "Local", "Programs", "WorkBuddy"),
			filepath.Join("AppData", "Local", "Programs", "Qoder IDE"),
		} {
			if err := os.MkdirAll(filepath.Join(home, rel), 0o755); err != nil {
				t.Fatal(err)
			}
		}

		// When customHome=true, QODER_CONFIG_DIR from ambient env must NOT leak into isolated tests.
		leakedQoderDir := filepath.Join(t.TempDir(), "ambient-qoder")
		if err := os.MkdirAll(leakedQoderDir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("QODER_CONFIG_DIR", leakedQoderDir)

		env := AgentEnv{HomeDir: home, PathEnv: binDir}
		byID := mapAgentStatuses(DetectAgents(env))
		for _, id := range []string{AgentCursor, AgentAntigravity, AgentWorkBuddy, AgentQoder} {
			if !byID[id].Detected {
				t.Fatalf("expected %s detected via Windows GUI install dir, got %+v", id, byID[id])
			}
		}
		if !strings.HasPrefix(byID[AgentQoder].RulePath, filepath.Join(home, ".qoder")) {
			t.Fatalf("isolated customHome must ignore QODER_CONFIG_DIR, got %q", byID[AgentQoder].RulePath)
		}

		qCfg, err := ConfigureAgent(env, AgentQoder)
		if err != nil || !qCfg.Configured || qCfg.Outdated {
			t.Fatalf("ConfigureAgent(qoder) = (%+v, %v)", qCfg, err)
		}
		qRuleBytes, err := os.ReadFile(qCfg.RulePath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(qRuleBytes), "alwaysApply: true") || !strings.Contains(string(qRuleBytes), "description:") {
			t.Fatalf("unexpected Qoder rule frontmatter:\n%s", string(qRuleBytes))
		}
		if err := RestoreAgent(env, AgentQoder); err != nil {
			t.Fatalf("RestoreAgent(qoder): %v", err)
		}
		if st := mapAgentStatuses(DetectAgents(env))[AgentQoder]; st.Configured || st.Outdated {
			t.Fatalf("expected Qoder restored cleanly, got %+v", st)
		}

		// Non-isolated mode (HomeDir == "") respects QODER_CONFIG_DIR.
		nonIsoHome := t.TempDir()
		t.Setenv("HOME", nonIsoHome)
		t.Setenv("USERPROFILE", nonIsoHome)
		nonIso := mapAgentStatuses(DetectAgents(AgentEnv{PathEnv: filepath.Join(nonIsoHome, "emptybin")}))[AgentQoder]
		if !nonIso.Detected || nonIso.RulePath != filepath.Join(leakedQoderDir, "rules", "ressh.md") {
			t.Fatalf("expected non-isolated Qoder to use QODER_CONFIG_DIR, got %+v", nonIso)
		}
	})
}

func TestConfigureAllWhenNoneDetectedDoesNotPolluteAndUnknownID(t *testing.T) {
	home := t.TempDir()
	env := AgentEnv{
		HomeDir: home,
		PathEnv: filepath.Join(home, "emptybin"),
	}

	if _, err := ConfigureAgent(env, "nonexistent-agent"); err == nil {
		t.Fatal("expected error for unknown agent id")
	}
	if err := RestoreAgent(env, "nonexistent-agent"); err == nil {
		t.Fatal("expected error for unknown agent id on restore")
	}

	// When 0 agents are detected, ConfigureAllAgents MUST NOT create directories for uninstalled agents.
	res, err := ConfigureAllAgents(env)
	if err != nil {
		t.Fatalf("ConfigureAllAgents on fresh dir failed: %v", err)
	}
	if len(res) != 0 {
		t.Fatalf("expected 0 agents configured when none detected, got %d: %+v", len(res), res)
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected home directory untouched when no agents detected, found %d entries", len(entries))
	}
	for _, st := range DetectAgents(env) {
		if st.Detected || st.Configured || st.Outdated {
			t.Fatalf("expected %s clean after no-op ConfigureAllAgents, got %+v", st.ID, st)
		}
	}
}

func TestWindowsPathSplittingExpansionAndSymlinkMatching(t *testing.T) {
	t.Run("unclosed_quote_and_trailing_backslash_do_not_swallow_entries", func(t *testing.T) {
		// Previously filepath.SplitList swallowed everything after `"C:\BrokenTool` across merged sources!
		processPath := `"C:\BrokenUnclosedQuote;C:\Windows\System32;"C:\Program Files\Git\cmd\"`
		hkcuPath := `"%MY_SSHC_DIR%\" ; '%USERPROFILE%\Tools\bin\' ; C:\Windows\system32`
		hklmPath := `%SystemRoot%\System32;%EXT_PATHS%;\\fileserver\devtools\bin\`

		hklmVars := map[string]string{
			"SystemRoot": `C:\Windows`,
			"TEMP":       `%SystemRoot%\TEMP`,
			"EXT_PATHS":  `C:\Opt\BinA;"C:\Opt\BinB\"`,
		}
		processEnviron := []string{
			`SystemRoot=C:\Windows`,
			`USERPROFILE=C:\Users\O'Connor`,
			`LOCALAPPDATA=C:\Users\O'Connor\AppData\Local`,
			`TEMP=C:\Users\O'Connor\AppData\Local\Temp`,
		}
		// 3-level nested %VAR%: MY_SSHC_DIR -> %SSHC_PROGRAMS%\SSH Continue -> %LOCALAPPDATA%\Programs\SSH Continue -> C:\Users\...
		hkcuVars := map[string]string{
			"SSHC_PROGRAMS": `%localappdata%\Programs`,
			"MY_SSHC_DIR":   `%sshc_programs%\SSH Continue`,
		}

		envUpper := mergeWindowsEnvMap(processEnviron, hklmVars, hkcuVars)
		// User session TEMP must not be clobbered by HKLM's %SystemRoot%\TEMP.
		if gotTemp := envUpper["TEMP"]; gotTemp != `C:\Users\O'Connor\AppData\Local\Temp` {
			t.Fatalf("TEMP precedence wrong: got %q", gotTemp)
		}

		merged := buildWindowsSystemPath(processPath, hkcuPath, hklmPath, envUpper, nil)
		gotEntries := splitPathEntriesMode(merged, true)
		wantEntries := []string{
			`C:\BrokenUnclosedQuote`,
			`C:\Windows\System32`,
			`C:\Program Files\Git\cmd`,
			`C:\Users\O'Connor\AppData\Local\Programs\SSH Continue`,
			`C:\Users\O'Connor\Tools\bin`,
			`C:\Opt\BinA`,
			`C:\Opt\BinB`,
			`\\fileserver\devtools\bin`,
		}
		if !reflect.DeepEqual(gotEntries, wantEntries) {
			t.Fatalf("split Windows PATH entries mismatch:\ngot:  %#v\nwant: %#v", gotEntries, wantEntries)
		}
	})

	t.Run("nested_env_var_edge_cases_lone_percent_and_cycles", func(t *testing.T) {
		envUpper := map[string]string{
			"A":                 "%B%",
			"B":                 "%A%", // cycle must terminate cleanly within maxRounds
			"PROGRAMFILES(X86)": `C:\Program Files (x86)`,
			"BIN_SUB":           "bin",
		}
		if got := expandWindowsEnvVars(`%A%\tool`, envUpper, 3); got != `%B%\tool` && got != `%A%\tool` {
			t.Fatalf("unexpected cycle expansion result: %q", got)
		}
		// Lone '%' in folder name "100%" and undefined "%UNKNOWN%" must not break trailing "%BIN_SUB%".
		got := expandWindowsEnvVars(`%ProgramFiles(x86)%\100%\%UNKNOWN%\%BIN_SUB%`, envUpper, 3)
		want := `C:\Program Files (x86)\100%\%UNKNOWN%\bin`
		if got != want {
			t.Fatalf("expandWindowsEnvVars = %q, want %q", got, want)
		}
	})

	t.Run("symlink_dir_and_unclosed_quote_in_live_compat_check", func(t *testing.T) {
		root := t.TempDir()
		home := filepath.Join(root, "home")
		realExecDir := filepath.Join(root, "real-install", "ReSSH")
		realBinDir := filepath.Join(realExecDir, "bin")
		linkParent := filepath.Join(root, "short-alias")
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(realBinDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(linkParent, 0o755); err != nil {
			t.Fatal(err)
		}
		resshFile := filepath.Join(realBinDir, "ressh.exe")
		if err := os.WriteFile(resshFile, []byte("cli"), 0o755); err != nil {
			t.Fatal(err)
		}

		symlinkDir := filepath.Join(linkParent, "PROGRA~1_RESSH")
		if err := os.Symlink(realBinDir, symlinkDir); err != nil {
			t.Skipf("symlink not permitted in test environment: %v", err)
		}

		// Put an unclosed double quote in the FIRST entry of PathEnv, and the quoted+trailing-slash symlink dir second!
		sep := string(os.PathListSeparator)
		pollutedPathEnv := `"` + filepath.Join(root, "broken-unclosed") + sep + `"` + symlinkDir + string(os.PathSeparator) + `"`

		if !dirInPathList(realBinDir, pollutedPathEnv) {
			t.Fatalf("expected dirInPathList(%q, %q) == true via symlink/SameFile + quote resilience", realBinDir, pollutedPathEnv)
		}

		// Also verify CheckWindowsCompat finds ressh via CustomLook returning realBinDir while PathEnv only contains symlinkDir!
		repCustomLook := CheckWindowsCompat(context.Background(), AgentEnv{
			HomeDir: home,
			PathEnv: pollutedPathEnv,
			LookPath: func(file string) (string, error) {
				if file == "ressh" || file == "ressh.exe" {
					return resshFile, nil
				}
				return "", os.ErrNotExist
			},
			PingFn: func(context.Context) error { return nil },
		})
		if !repCustomLook.CLIFound || !repCustomLook.CLIInPath {
			t.Fatalf("expected CLIInPath=true when LookPath resolves real path and PATH has symlink, got %+v", repCustomLook)
		}

		// And without CustomLook, lookCLIInDirs must traverse past the unclosed quote and find ressh.exe!
		repDirect := CheckWindowsCompat(context.Background(), AgentEnv{
			HomeDir: home,
			PathEnv: pollutedPathEnv,
			ExecDir: realExecDir,
			PingFn:  func(context.Context) error { return nil },
		})
		if !repDirect.CLIFound || !repDirect.CLIInPath {
			t.Fatalf("expected CheckWindowsCompat to find ressh past unclosed quote, got %+v", repDirect)
		}
	})

	t.Run("system_lookpath_fallback_only_when_non_isolated", func(t *testing.T) {
		origLook := systemLookPath
		t.Cleanup(func() { systemLookPath = origLook })

		fakeCLI := filepath.Join(t.TempDir(), "WindowsApps", "ressh.exe")
		var fallbackCalls int
		systemLookPath = func(file string) (string, error) {
			if file == "ressh" || file == "ressh.exe" {
				fallbackCalls++
				return fakeCLI, nil
			}
			return "", os.ErrNotExist
		}

		// 1. Isolated test (HomeDir != ""): must NOT call systemLookPath.
		isoHome := t.TempDir()
		repIso := CheckWindowsCompat(context.Background(), AgentEnv{
			HomeDir: isoHome,
			PingFn:  func(context.Context) error { return nil },
		})
		if fallbackCalls != 0 || repIso.CLIFound {
			t.Fatalf("isolated CheckWindowsCompat must not invoke systemLookPath: calls=%d rep=%+v", fallbackCalls, repIso)
		}

		// 2. Non-isolated (HomeDir == "", PathEnv == "", LookPath == nil) with empty PATH: falls back to systemLookPath!
		nonIsoHome := t.TempDir()
		emptyPathDir := filepath.Join(t.TempDir(), "empty-path")
		if err := os.MkdirAll(emptyPathDir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", nonIsoHome)
		t.Setenv("USERPROFILE", nonIsoHome)
		t.Setenv("PATH", emptyPathDir)

		repLive := CheckWindowsCompat(context.Background(), AgentEnv{
			ExecDir: emptyPathDir,
			PingFn:  func(context.Context) error { return nil },
		})
		if fallbackCalls == 0 || !repLive.CLIFound || !repLive.CLIInPath || repLive.CLIPath != fakeCLI {
			t.Fatalf("expected non-isolated CheckWindowsCompat to fall back to systemLookPath: calls=%d rep=%+v", fallbackCalls, repLive)
		}
	})
}

func TestCheckWindowsCompatStates(t *testing.T) {
	home := t.TempDir()
	execDir := filepath.Join(t.TempDir(), "appdir")
	pathDir := filepath.Join(t.TempDir(), "pathbin")
	profilePath := filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1")
	if err := os.MkdirAll(execDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pathDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Case 1: Nothing installed, service offline.
	rep1 := CheckWindowsCompat(context.Background(), AgentEnv{
		HomeDir:     home,
		PathEnv:     pathDir,
		ExecDir:     execDir,
		ProfilePath: profilePath,
		Endpoint:    `\\.\pipe\ssh-continue-test`,
		PingFn: func(context.Context) error {
			return errors.New("pipe offline")
		},
	})
	if rep1.CLIFound || rep1.CLIInPath || rep1.ServiceOnline || rep1.PS7State != PS7NotInstalled || len(rep1.Agents) != 7 {
		t.Fatalf("unexpected initial compat report: %+v", rep1)
	}

	// Case 2: GUI ReSSH.exe sits in ExecDir while CLI ressh.exe sits in ExecDir/bin (not in PATH yet);
	// stale PS7 block in $PROFILE. Verify GUI ReSSH.exe is NEVER mistaken for CLI!
	guiExe := filepath.Join(execDir, "ReSSH.exe")
	if err := os.WriteFile(guiExe, []byte("gui"), 0o755); err != nil {
		t.Fatal(err)
	}
	repGuiOnly := CheckWindowsCompat(context.Background(), AgentEnv{
		HomeDir:     home,
		PathEnv:     execDir, // even if GUI dir is in PATH, ReSSH.exe must be excluded!
		ExecDir:     execDir,
		SelfExePath: guiExe,
		ProfilePath: profilePath,
		PingFn:      func(context.Context) error { return nil },
	})
	if repGuiOnly.CLIFound || repGuiOnly.CLIInPath {
		t.Fatalf("GUI ReSSH.exe must NEVER be mistaken for ressh CLI, got %+v", repGuiOnly)
	}

	execBinDir := filepath.Join(execDir, "bin")
	if err := os.MkdirAll(execBinDir, 0o755); err != nil {
		t.Fatal(err)
	}
	binRESSH := filepath.Join(execBinDir, "ressh.exe")
	if err := os.WriteFile(binRESSH, []byte("exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(profilePath), 0o755); err != nil {
		t.Fatal(err)
	}
	staleProfile := "Set-Alias ll Get-ChildItem\n\n# >>> ssh-continue >>>\nfunction ssh { old }\n# <<< ssh-continue <<<\n"
	if err := os.WriteFile(profilePath, []byte(staleProfile), 0o644); err != nil {
		t.Fatal(err)
	}

	rep2 := CheckWindowsCompat(context.Background(), AgentEnv{
		HomeDir:     home,
		PathEnv:     pathDir,
		ExecDir:     execDir,
		SelfExePath: guiExe,
		ProfilePath: profilePath,
		PingFn:      func(context.Context) error { return nil },
	})
	if !rep2.CLIFound || rep2.CLIPath != binRESSH || rep2.CLIInPath {
		t.Fatalf("expected CLIFound=true CLIInPath=false for ExecDir/bin/ressh.exe, got %+v", rep2)
	}
	if !rep2.ServiceOnline || rep2.PS7State != PS7Outdated {
		t.Fatalf("expected ServiceOnline=true PS7Outdated, got %+v", rep2)
	}

	// Case 3: Add execBinDir ($INSTDIR/bin) to PATH + run InstallPS7Shim -> everything green!
	if err := InstallPS7Shim(profilePath); err != nil {
		t.Fatalf("InstallPS7Shim failed: %v", err)
	}
	combinedPath := pathDir + string(filepath.ListSeparator) + execDir + string(filepath.ListSeparator) + execBinDir
	rep3 := CheckWindowsCompat(context.Background(), AgentEnv{
		HomeDir:     home,
		PathEnv:     combinedPath,
		ExecDir:     execDir,
		SelfExePath: guiExe,
		ProfilePath: profilePath,
		PingFn:      func(context.Context) error { return nil },
	})
	if !rep3.CLIFound || !rep3.CLIInPath || !rep3.ServiceOnline || rep3.PS7State != PS7Installed {
		t.Fatalf("expected all compat checks healthy, got %+v", rep3)
	}

	// Case 4: UninstallPS7Shim transitions PS7State back to PS7NotInstalled while keeping user profile lines.
	if err := UninstallPS7Shim(profilePath); err != nil {
		t.Fatalf("UninstallPS7Shim failed: %v", err)
	}
	rep4 := CheckWindowsCompat(context.Background(), AgentEnv{
		HomeDir:     home,
		PathEnv:     combinedPath,
		ExecDir:     execDir,
		ProfilePath: profilePath,
		PingFn:      func(context.Context) error { return nil },
	})
	if rep4.PS7State != PS7NotInstalled {
		t.Fatalf("expected PS7NotInstalled after uninstall, got %+v", rep4)
	}
	rawProfile, err := os.ReadFile(profilePath)
	if err != nil || !strings.Contains(string(rawProfile), "Set-Alias ll Get-ChildItem") {
		t.Fatalf("expected user $PROFILE content preserved, got err=%v content=%q", err, string(rawProfile))
	}
}

func mapAgentStatuses(list []AgentStatus) map[string]AgentStatus {
	m := make(map[string]AgentStatus, len(list))
	for _, st := range list {
		m[st.ID] = st
	}
	return m
}

func assertNoBackupOrTempFiles(t *testing.T, root string) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if strings.HasSuffix(name, ".bak") || strings.HasPrefix(name, ".sshc-tmp-") {
			t.Fatalf("unexpected backup or temp file left behind: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
}
