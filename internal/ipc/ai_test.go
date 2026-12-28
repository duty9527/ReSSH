package ipc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAIRuleAndSkillContent(t *testing.T) {
	rule := AIRuleSnippet()
	for _, want := range []string{"sshc ls", "sshc status", "sshc exec", "sshc cp", "-NoProfile"} {
		if !strings.Contains(rule, want) {
			t.Errorf("AIRuleSnippet missing %q", want)
		}
	}

	skill := AISkillContent()
	for _, want := range []string{"name: ssh-continue", "sshc exec", "sshc cp", "Named Pipe"} {
		if !strings.Contains(skill, want) {
			t.Errorf("AISkillContent missing %q", want)
		}
	}

	// Ensure repo skills/ssh-continue/SKILL.md stays in sync with embedded AISkillContent.
	repoSkillPath := filepath.Join("..", "..", "skills", "ssh-continue", "SKILL.md")
	diskBytes, err := os.ReadFile(repoSkillPath)
	if err != nil {
		t.Fatalf("read %s: %v", repoSkillPath, err)
	}
	if string(diskBytes) != skill {
		t.Fatalf("skills/ssh-continue/SKILL.md drifted from ipc.AISkillContent()")
	}
}

func TestInstallDryRunAndUninstallAISkill(t *testing.T) {
	root1 := filepath.Join(t.TempDir(), "skills-a")
	root2 := filepath.Join(t.TempDir(), "skills-b")

	// Dry run creates nothing.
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

	// Real install writes idempotently.
	installed, err := InstallAISkill([]string{root1, root2, root1}, false)
	if err != nil {
		t.Fatalf("InstallAISkill error: %v", err)
	}
	if len(installed) != 2 {
		t.Fatalf("expected deduplicated 2 paths, got %v", installed)
	}
	for _, p := range installed {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read installed skill %s: %v", p, err)
		}
		if string(data) != AISkillContent() {
			t.Fatalf("installed skill mismatch at %s", p)
		}
	}

	// Uninstall removes files cleanly.
	removed, err := UninstallAISkill([]string{root1, root2})
	if err != nil {
		t.Fatalf("UninstallAISkill error: %v", err)
	}
	if len(removed) != 2 {
		t.Fatalf("expected 2 removed paths, got %v", removed)
	}
	for _, p := range removed {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed", p)
		}
	}
}
