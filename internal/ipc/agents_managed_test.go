package ipc

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ssh-continue/skills"
)

func makeIsolatedManagedTestEnv(t *testing.T, withCLI bool) (home string, binDir string, env AgentEnv) {
	t.Helper()
	home = t.TempDir()
	binDir = filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if withCLI {
		if err := os.WriteFile(filepath.Join(binDir, "ressh.exe"), []byte("cli"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env = AgentEnv{
		HomeDir: home,
		PathEnv: binDir,
	}
	return home, binDir, env
}

func TestManagedEngineCLIPrerequisiteAndDryRunZeroWrites(t *testing.T) {
	home, _, envNoCLI := makeIsolatedManagedTestEnv(t, false)

	// Seed legacy Codex config to verify failed CLI check NEVER mutates or deletes legacy config!
	legacySkill := filepath.Join(home, ".codex", "skills", "ssh-continue", "SKILL.md")
	legacyRule := filepath.Join(home, ".codex", "AGENTS.md")
	if err := os.MkdirAll(filepath.Dir(legacySkill), 0o755); err != nil {
		t.Fatal(err)
	}
	origLegacySkill := []byte("---\nname: ssh-continue\n---\n# SSH Continue\nNamed Pipe\n")
	origLegacyRule := []byte("# Team Header\n\n# >>> ssh-continue >>>\nlegacy rule\n# <<< ssh-continue <<<\n")
	if err := os.WriteFile(legacySkill, origLegacySkill, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyRule, origLegacyRule, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Real install without ressh CLI MUST fail and preserve legacy files untouched.
	res := InstallAgents(envNoCLI, []string{AgentCodex}, false)
	if len(res) != 1 || res[0].Error == "" || res[0].Changed {
		t.Fatalf("expected CLI missing error & zero changes, got %+v", res)
	}
	if got, _ := os.ReadFile(legacySkill); !bytes.Equal(got, origLegacySkill) {
		t.Fatalf("legacy skill mutated on failed CLI check")
	}
	if got, _ := os.ReadFile(legacyRule); !bytes.Equal(got, origLegacyRule) {
		t.Fatalf("legacy rule mutated on failed CLI check")
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "skills", "ressh", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatalf("new skill must not be written when CLI is missing")
	}

	// 2. Dry-run WITH CLI reports exact migration plan and touches zero files on disk.
	_, binDir, envWithCLI := makeIsolatedManagedTestEnv(t, true)
	envWithCLI.HomeDir = home
	_ = binDir

	dryRes := InstallAgents(envWithCLI, []string{AgentCodex}, true)
	if len(dryRes) != 1 || !dryRes[0].DryRun || !dryRes[0].Changed || !dryRes[0].Migrated || len(dryRes[0].Planned) < 3 {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "skills", "ressh", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not write new skill file")
	}
	if got, _ := os.ReadFile(legacyRule); !bytes.Equal(got, origLegacyRule) {
		t.Fatalf("dry-run must not modify AGENTS.md")
	}
}

func TestLegacyMigrationCoexistenceDeduplicationAndAllSevenAgents(t *testing.T) {
	home, _, env := makeIsolatedManagedTestEnv(t, true)

	// Seed legacy artifacts across both shared-Markdown agents (Claude) and standalone-file agents (Cursor),
	// PLUS coexistence of BOTH new v2.0.0 and legacy ssh-continue in Qoder!
	claudeLegacySkill := filepath.Join(home, ".claude", "skills", "ssh-continue", "SKILL.md")
	claudeRule := filepath.Join(home, ".claude", "CLAUDE.md")
	if err := os.MkdirAll(filepath.Dir(claudeLegacySkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudeLegacySkill, []byte("---\nname: ssh-continue\n---\n# SSH Continue\nNamed Pipe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(claudeRule, []byte("# Claude Intro\n\n"+managedMarkdownRuleBlock()+"\n\n# >>> ssh-continue >>>\ndup legacy\n# <<< ssh-continue <<<\n\n# Claude Outro\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cursorLegacySkill := filepath.Join(home, ".cursor", "skills", "ssh-continue", "SKILL.md")
	cursorLegacyRule := filepath.Join(home, ".cursor", "rules", "ssh-continue.mdc")
	if err := os.MkdirAll(filepath.Dir(cursorLegacySkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(cursorLegacyRule), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cursorLegacySkill, []byte("---\nname: ssh-continue\n---\n# SSH Continue\nNamed Pipe\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cursorLegacyRule, []byte("---\ndescription: Windows SSH 连接复用（ssh-continue）\nalwaysApply: true\n---\nsshc exec\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Qoder coexistence: BOTH new skills/ressh/SKILL.md + rules/ressh.md AND legacy skills/ssh-continue/SKILL.md + rules/ssh-continue.md!
	if _, err := ConfigureAgent(env, AgentQoder); err != nil {
		t.Fatalf("seed Qoder v2: %v", err)
	}
	qoderLegacySkill := filepath.Join(home, ".qoder", "skills", "ssh-continue", "SKILL.md")
	qoderLegacyRule := filepath.Join(home, ".qoder", "rules", "ssh-continue.md")
	if err := os.MkdirAll(filepath.Dir(qoderLegacySkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(qoderLegacySkill, []byte("---\nname: ssh-continue\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(qoderLegacyRule, []byte("---\ndescription: ssh-continue\nalwaysApply: true\n---\nsshc\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pre := mapAgentStatuses(DetectAgents(env))
	for _, id := range []string{AgentClaude, AgentCursor, AgentQoder} {
		if pre[id].State != AgentStateOutdated || !pre[id].LegacyDetected || !pre[id].Outdated {
			t.Fatalf("expected %s detected as outdated+legacy before migration, got %+v", id, pre[id])
		}
	}

	// Install/migrate all 7 agents explicitly and verify 100% clean current state + legacy removal.
	allIDs := []string{AgentCodex, AgentClaude, AgentAntigravity, AgentCursor, AgentWorkBuddy, AgentTrae, AgentQoder}
	results := InstallAgents(env, allIDs, false)
	if len(results) != 7 {
		t.Fatalf("expected 7 op results, got %d", len(results))
	}
	for _, r := range results {
		if r.Error != "" || !r.Changed || r.Status.State != AgentStateConfigured {
			t.Fatalf("agent %s install/migrate failed: %+v", r.ID, r)
		}
		if r.Status.Rule.Version != skills.RuleVersion || r.Status.Skill.Version != skills.SkillVersion {
			t.Fatalf("agent %s version mismatch: rule=%+v skill=%+v", r.ID, r.Status.Rule, r.Status.Skill)
		}
	}

	// Verify legacy files & duplicate blocks were completely removed!
	for _, gone := range []string{claudeLegacySkill, cursorLegacySkill, cursorLegacyRule, qoderLegacySkill, qoderLegacyRule} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected legacy artifact %s removed, err=%v", gone, err)
		}
	}
	claudeAfter, _ := os.ReadFile(claudeRule)
	if strings.Contains(string(claudeAfter), legacyRuleStartMarker) ||
		strings.Count(string(claudeAfter), managedRuleBeginMarker) != 1 ||
		!strings.Contains(string(claudeAfter), "# Claude Intro") ||
		!strings.Contains(string(claudeAfter), "# Claude Outro") {
		t.Fatalf("unexpected deduplicated CLAUDE.md:\n%s", string(claudeAfter))
	}

	// Re-running InstallAgents is an idempotent noop across all 7 agents!
	noopResults := InstallAgents(env, allIDs, false)
	for _, r := range noopResults {
		if r.Error != "" || r.Changed || r.Action != "noop" {
			t.Fatalf("expected idempotent noop for %s, got %+v", r.ID, r)
		}
	}
	assertNoBackupOrTempFiles(t, home)
}

func TestConflictDetectionNeverOverwritesOrDeletesUserEdits(t *testing.T) {
	home, _, env := makeIsolatedManagedTestEnv(t, true)

	// 1. Codex: install, then user hand-edits text INSIDE <!-- ressh:begin -->..<!-- ressh:end -->!
	if _, err := ConfigureAgent(env, AgentCodex); err != nil {
		t.Fatal(err)
	}
	codexRule := filepath.Join(home, ".codex", "AGENTS.md")
	rawCodex, _ := os.ReadFile(codexRule)
	editedCodex := bytes.Replace(rawCodex, []byte("On macOS and Linux"), []byte("User custom SSH note"), 1)
	if err := os.WriteFile(codexRule, editedCodex, 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Cursor: pre-existing user-authored ~/.cursor/rules/ressh.mdc WITHOUT ReSSH managed header!
	cursorRule := filepath.Join(home, ".cursor", "rules", "ressh.mdc")
	if err := os.MkdirAll(filepath.Dir(cursorRule), 0o755); err != nil {
		t.Fatal(err)
	}
	userCursorRule := []byte("---\ndescription: My own personal ressh cursor rule\n---\nDo not touch me!\n")
	if err := os.WriteFile(cursorRule, userCursorRule, 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Claude: corrupted unclosed <!-- ressh:begin --> marker!
	claudeRule := filepath.Join(home, ".claude", "CLAUDE.md")
	if err := os.MkdirAll(filepath.Dir(claudeRule), 0o755); err != nil {
		t.Fatal(err)
	}
	brokenClaude := []byte("# Notes\n<!-- ressh:begin -->\nunclosed block\n")
	if err := os.WriteFile(claudeRule, brokenClaude, 0o644); err != nil {
		t.Fatal(err)
	}

	// 4. Qoder: unowned file at legacy path rules/ssh-continue.md (no official signature) + healthy Antigravity!
	qoderUnownedLegacy := filepath.Join(home, ".qoder", "rules", "ssh-continue.md")
	if err := os.MkdirAll(filepath.Dir(qoderUnownedLegacy), 0o755); err != nil {
		t.Fatal(err)
	}
	unownedLegacyBytes := []byte("# My unrelated personal notes named ssh-continue.md\n")
	if err := os.WriteFile(qoderUnownedLegacy, unownedLegacyBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	statuses := mapAgentStatuses(DetectAgents(env))
	for _, cid := range []string{AgentCodex, AgentCursor, AgentClaude, AgentQoder} {
		if statuses[cid].State != AgentStateConflict || statuses[cid].ConflictReason == "" {
			t.Fatalf("expected %s State=conflict, got %+v", cid, statuses[cid])
		}
	}

	// Batch InstallAgents with conflicts + healthy Antigravity:
	// conflicts MUST fail without overwriting, AND healthy Antigravity MUST STILL succeed!
	batch := InstallAgents(env, []string{AgentCodex, AgentCursor, AgentClaude, AgentQoder, AgentAntigravity}, false)
	byRes := make(map[string]AgentOpResult, len(batch))
	for _, r := range batch {
		byRes[r.ID] = r
	}
	for _, cid := range []string{AgentCodex, AgentCursor, AgentClaude, AgentQoder} {
		if byRes[cid].Error == "" || byRes[cid].Changed {
			t.Fatalf("expected %s install refused on conflict, got %+v", cid, byRes[cid])
		}
	}
	if byRes[AgentAntigravity].Error != "" || !byRes[AgentAntigravity].Changed || byRes[AgentAntigravity].Status.State != AgentStateConfigured {
		t.Fatalf("conflict on peers must NOT block healthy Antigravity install: %+v", byRes[AgentAntigravity])
	}

	// Batch UninstallAgents on conflicts MUST ALSO refuse to delete conflicting files!
	unBatch := UninstallAgents(env, []string{AgentCodex, AgentCursor, AgentClaude, AgentQoder}, false)
	for _, r := range unBatch {
		if r.Error == "" || r.Changed {
			t.Fatalf("expected %s uninstall refused on conflict, got %+v", r.ID, r)
		}
	}

	// Verify all 4 conflicting files remain 100% byte-for-byte untouched!
	if got, _ := os.ReadFile(codexRule); !bytes.Equal(got, editedCodex) {
		t.Fatal("hand-edited Codex AGENTS.md was altered!")
	}
	if got, _ := os.ReadFile(cursorRule); !bytes.Equal(got, userCursorRule) {
		t.Fatal("unowned Cursor ressh.mdc was altered!")
	}
	if got, _ := os.ReadFile(claudeRule); !bytes.Equal(got, brokenClaude) {
		t.Fatal("corrupted Claude CLAUDE.md was altered!")
	}
	if got, _ := os.ReadFile(qoderUnownedLegacy); !bytes.Equal(got, unownedLegacyBytes) {
		t.Fatal("unowned Qoder ssh-continue.md was altered!")
	}
}

func TestTransactionalFaultInjectionRollbackZeroResidue(t *testing.T) {
	t.Run("fresh_install_rule_write_failure_rolls_back_skill_and_new_dirs", func(t *testing.T) {
		home, binDir, _ := makeIsolatedManagedTestEnv(t, true)
		codexDir := filepath.Join(home, ".codex")
		if err := os.MkdirAll(codexDir, 0o755); err != nil {
			t.Fatal(err)
		}

		var writes int
		env := AgentEnv{
			HomeDir: home,
			PathEnv: binDir,
			WriteFileHook: func(path string, data []byte, perm os.FileMode) error {
				writes++
				if writes == 2 { // 1st write = SKILL.md succeeds; 2nd write = AGENTS.md fails!
					return errors.New("simulated disk full writing rule")
				}
				return writeFileAtomic(path, data, perm)
			},
		}

		res := InstallAgents(env, []string{AgentCodex}, false)
		if len(res) != 1 || res[0].Error == "" || res[0].Changed {
			t.Fatalf("expected failed op result, got %+v", res)
		}
		// Both SKILL.md, AGENTS.md, and newly created .codex/skills directory MUST be rolled back!
		entries, err := os.ReadDir(codexDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected .codex rolled back to completely empty, found %d entries", len(entries))
		}
	})

	t.Run("migration_legacy_remove_failure_rolls_back_new_and_legacy_files_verbatim", func(t *testing.T) {
		home, binDir, _ := makeIsolatedManagedTestEnv(t, true)
		legacySkill := filepath.Join(home, ".cursor", "skills", "ssh-continue", "SKILL.md")
		legacyRule := filepath.Join(home, ".cursor", "rules", "ssh-continue.mdc")
		if err := os.MkdirAll(filepath.Dir(legacySkill), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(legacyRule), 0o755); err != nil {
			t.Fatal(err)
		}
		origSkill := []byte("---\nname: ssh-continue\n---\n# SSH Continue\nNamed Pipe\n")
		origRule := []byte("---\ndescription: ssh-continue\nalwaysApply: true\n---\nsshc\n")
		if err := os.WriteFile(legacySkill, origSkill, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(legacyRule, origRule, 0o644); err != nil {
			t.Fatal(err)
		}

		// Fail specifically when removing legacy rule AFTER both new files were written & legacy skill removed!
		env := AgentEnv{
			HomeDir: home,
			PathEnv: binDir,
			RemoveFileHook: func(path string) error {
				if strings.HasSuffix(path, "ssh-continue.mdc") {
					return errors.New("simulated permission denied removing legacy rule")
				}
				return os.Remove(path)
			},
		}

		res := InstallAgents(env, []string{AgentCursor}, false)
		if len(res) != 1 || res[0].Error == "" || res[0].Changed {
			t.Fatalf("expected migration failure on legacy remove error, got %+v", res)
		}
		// New files MUST be rolled back (removed) and BOTH legacy files MUST be restored byte-for-byte!
		if _, err := os.Stat(filepath.Join(home, ".cursor", "skills", "ressh", "SKILL.md")); !os.IsNotExist(err) {
			t.Fatal("new Cursor SKILL.md was not rolled back")
		}
		if _, err := os.Stat(filepath.Join(home, ".cursor", "rules", "ressh.mdc")); !os.IsNotExist(err) {
			t.Fatal("new Cursor ressh.mdc was not rolled back")
		}
		if got, _ := os.ReadFile(legacySkill); !bytes.Equal(got, origSkill) {
			t.Fatal("legacy Cursor SKILL.md was not restored from memory snapshot!")
		}
		if got, _ := os.ReadFile(legacyRule); !bytes.Equal(got, origRule) {
			t.Fatal("legacy Cursor ssh-continue.mdc was not preserved!")
		}
		assertNoBackupOrTempFiles(t, home)
	})
}

func TestUTF8BOMAndCRLFPreservationAndIncompleteNeedsRestartDoctor(t *testing.T) {
	home, binDir, env := makeIsolatedManagedTestEnv(t, true)

	// 1. UTF-8 BOM + CRLF + Chinese user notes in CLAUDE.md must roundtrip 100% byte-for-byte!
	claudeRule := filepath.Join(home, ".claude", "CLAUDE.md")
	if err := os.MkdirAll(filepath.Dir(claudeRule), 0o755); err != nil {
		t.Fatal(err)
	}
	origCRLFWithBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte("# 团队规范 (CRLF + BOM)\r\n\r\n- 严禁泄露密钥。\r\n- 保持行尾 CRLF 不变。\r\n")...)
	if err := os.WriteFile(claudeRule, origCRLFWithBOM, 0o644); err != nil {
		t.Fatal(err)
	}

	if _, err := ConfigureAgent(env, AgentClaude); err != nil {
		t.Fatalf("ConfigureAgent(claude): %v", err)
	}
	installedBytes, err := os.ReadFile(claudeRule)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(installedBytes, utf8BOMBytes) {
		t.Fatal("UTF-8 BOM lost during install!")
	}
	// Every newline in installedBytes must be CRLF (zero bare LF)!
	withoutCRLF := bytes.ReplaceAll(installedBytes, []byte("\r\n"), nil)
	if bytes.Contains(withoutCRLF, []byte("\n")) {
		t.Fatalf("bare LF introduced into CRLF file:\n%q", string(installedBytes))
	}

	// Uninstall must restore origCRLFWithBOM 100% byte-for-byte!
	if err := RestoreAgent(env, AgentClaude); err != nil {
		t.Fatalf("RestoreAgent(claude): %v", err)
	}
	restoredBytes, err := os.ReadFile(claudeRule)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restoredBytes, origCRLFWithBOM) {
		t.Fatalf("BOM+CRLF roundtrip mismatch!\ngot:  %q\nwant: %q", string(restoredBytes), string(origCRLFWithBOM))
	}

	// 2. Incomplete state (only Skill exists, Rule missing) + NeedsRestart on running Cursor + RunAgentDoctor!
	if _, err := ConfigureAgent(env, AgentCodex); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(home, ".codex", "AGENTS.md")); err != nil {
		t.Fatal(err)
	}
	envRunning := AgentEnv{
		HomeDir: home,
		PathEnv: filepath.Join(home, "empty-proc-path"), // CLI not in active process PATH
		ExecDir: filepath.Dir(binDir),                  // where filepath.Base(binDir) == "bin" -> ExecDir/bin/ressh.exe!
		DetectProcesses: func() map[string]RunningAgentInfo {
			return map[string]RunningAgentInfo{
				AgentCursor: {Running: true, ExecPath: `C:\Apps\Cursor.exe`, PIDs: []uint32{777}},
			}
		},
	}
	curRes := InstallAgents(envRunning, []string{AgentCursor}, false)
	if len(curRes) != 1 || curRes[0].Error != "" || !curRes[0].Status.NeedsRestart || curRes[0].Status.State != AgentStateNeedsRestart {
		t.Fatalf("expected running newly configured Cursor in needs_restart state, got %+v", curRes)
	}

	ep, _, cleanup := startTestServer(t, newMockHandler())
	defer cleanup()

	docRep := RunAgentDoctor(context.Background(), DoctorOptions{
		CLIVersion: "0.1.0",
		CLIPath:    filepath.Join(binDir, "ressh.exe"),
		Endpoint:   ep,
		AgentEnv:   envRunning,
		RunCmd:     func(context.Context, string, ...string) (string, error) { return "", errors.New("skip") },
	})
	if docRep.RuleVersion != skills.RuleVersion || docRep.SkillVersion != skills.SkillVersion {
		t.Fatalf("unexpected catalog versions in AgentDoctorReport: %+v", docRep)
	}
	if docRep.Summary.Incomplete != 1 || docRep.Summary.NeedsRestart != 1 || len(docRep.Suggestions) == 0 {
		t.Fatalf("unexpected AgentDoctorReport summary/suggestions: summary=%+v suggestions=%v", docRep.Summary, docRep.Suggestions)
	}
}
