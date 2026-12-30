package ipc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ssh-continue/skills"
)

func TestAIRuleAndSkillSingleSourceConsistency(t *testing.T) {
	rule := AIRuleSnippet()
	if rule != skills.RuleMarkdown {
		t.Fatalf("AIRuleSnippet drifted from skills.RuleMarkdown")
	}
	repoRulePath := filepath.Join("..", "..", "skills", "ressh", "RULE.md")
	diskRule, err := os.ReadFile(repoRulePath)
	if err != nil {
		t.Fatalf("read %s: %v", repoRulePath, err)
	}
	if string(diskRule) != rule {
		t.Fatalf("skills/ressh/RULE.md drifted from ipc.AIRuleSnippet()")
	}

	skill := AISkillContent()
	if skill != skills.SkillMarkdown {
		t.Fatalf("AISkillContent drifted from skills.SkillMarkdown")
	}
	repoSkillPath := filepath.Join("..", "..", "skills", "ressh", "SKILL.md")
	diskSkill, err := os.ReadFile(repoSkillPath)
	if err != nil {
		t.Fatalf("read %s: %v", repoSkillPath, err)
	}
	if string(diskSkill) != skill {
		t.Fatalf("skills/ressh/SKILL.md drifted from ipc.AISkillContent()")
	}

	// Ensure legacy skills/ssh-continue/SKILL.md was deleted to prevent dual-source drift.
	legacyRepoSkill := filepath.Join("..", "..", "skills", "ssh-continue", "SKILL.md")
	if _, err := os.Stat(legacyRepoSkill); !os.IsNotExist(err) {
		t.Fatalf("legacy %s must be removed, stat err=%v", legacyRepoSkill, err)
	}
}

func TestInstallDryRunLegacyCleanupConflictAndUninstallAISkill(t *testing.T) {
	root1 := filepath.Join(t.TempDir(), "skills-a")
	root2 := filepath.Join(t.TempDir(), "skills-b")

	// Seed confirmed legacy ssh-continue skill under root1.
	legacySkill := filepath.Join(root1, "ssh-continue", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(legacySkill), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacySkill, []byte("---\nname: ssh-continue\n---\n# SSH Continue\nNamed Pipe\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Dry run creates nothing and leaves legacy untouched.
	planned, err := InstallAISkill([]string{root1, root2}, true)
	if err != nil {
		t.Fatalf("dry-run InstallAISkill error: %v", err)
	}
	if len(planned) != 2 {
		t.Fatalf("expected 2 planned paths, got %v", planned)
	}
	if _, err := os.Stat(planned[0]); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not write file: %s", planned[0])
	}
	if _, err := os.Stat(legacySkill); err != nil {
		t.Fatalf("dry-run must not remove legacy skill: %v", err)
	}

	// Real install writes <root>/ressh/SKILL.md idempotently and removes legacy <root>/ssh-continue.
	installed, err := InstallAISkill([]string{root1, root2, root1}, false)
	if err != nil {
		t.Fatalf("InstallAISkill error: %v", err)
	}
	if len(installed) != 2 {
		t.Fatalf("expected deduplicated 2 paths, got %v", installed)
	}
	for _, p := range installed {
		if filepath.Base(filepath.Dir(p)) != "ressh" {
			t.Fatalf("expected skill dir 'ressh', got %s", p)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read installed skill %s: %v", p, err)
		}
		if string(data) != AISkillContent() {
			t.Fatalf("installed skill mismatch at %s", p)
		}
	}
	if _, err := os.Stat(filepath.Dir(legacySkill)); !os.IsNotExist(err) {
		t.Fatalf("expected legacy ssh-continue dir cleaned up, err=%v", err)
	}

	// Conflict protection: if user manually modifies installed SKILL.md, both InstallAISkill and UninstallAISkill refuse!
	tampered := strings.Replace(AISkillContent(), "ressh ls --json", "custom user edit", 1)
	if err := os.WriteFile(installed[1], []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallAISkill([]string{root2}, false); err == nil {
		t.Fatal("expected InstallAISkill to refuse overwriting tampered SKILL.md")
	}
	if _, err := UninstallAISkill([]string{root2}); err == nil {
		t.Fatal("expected UninstallAISkill to refuse deleting tampered SKILL.md")
	}

	// Restore untampered root1 cleanly.
	removed, err := UninstallAISkill([]string{root1})
	if err != nil {
		t.Fatalf("UninstallAISkill(root1) error: %v", err)
	}
	if len(removed) != 1 {
		t.Fatalf("expected 1 removed path, got %v", removed)
	}
	if _, err := os.Stat(installed[0]); !os.IsNotExist(err) {
		t.Fatalf("expected %s removed", installed[0])
	}
}

func TestDefaultAISkillDirsIncludesNewAgents(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	for _, dotDir := range []string{".workbuddy", ".codebuddy", ".trae", ".trae-cn", ".qoder"} {
		if err := os.MkdirAll(filepath.Join(home, dotDir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got, err := DefaultAISkillDirs()
	if err != nil {
		t.Fatalf("DefaultAISkillDirs: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("expected 5 discovered skill dirs, got %v", got)
	}
}
