package skills_test

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"ssh-continue/skills"
)

var managedHeaderRe = regexp.MustCompile(`(?m)^<!-- ressh:managed version=([^\s]+) sha256=([0-9a-f]{12}) -->\n?`)

func TestEmbeddedSingleSourceRuleAndSkill(t *testing.T) {
	if skills.RuleVersion == "" || skills.SkillVersion == "" {
		t.Fatalf("versions must not be empty: rule=%q skill=%q", skills.RuleVersion, skills.SkillVersion)
	}

	// 1. RULE.md checks: English, 100-150 words, zero install paths, zero internal markers.
	rule := strings.ReplaceAll(skills.RuleMarkdown, "\r\n", "\n")
	if !strings.HasPrefix(rule, "## ReSSH\n") {
		t.Fatalf("RULE.md must start with '## ReSSH', got:\n%s", rule)
	}
	words := strings.Fields(rule)
	if len(words) < 100 || len(words) > 150 {
		t.Fatalf("RULE.md word/token count = %d, want 100..150", len(words))
	}
	for _, forbidden := range []string{
		"LOCALAPPDATA",
		`C:\`,
		"AppData",
		"ssh-continue",
		"Named Pipe",
		`\\.\pipe`,
	} {
		if strings.Contains(rule, forbidden) {
			t.Errorf("RULE.md must not leak installation path or internal detail %q", forbidden)
		}
	}
	for _, required := range []string{
		"ressh status --json <alias>",
		"ressh exec",
		"ressh script",
		"ressh cp",
		"Never fall back to native ssh, scp, or sftp",
		"Never request, read, or pass plaintext credentials.",
		"On macOS and Linux, use native OpenSSH as usual.",
	} {
		if !strings.Contains(rule, required) {
			t.Errorf("RULE.md missing required guidance %q", required)
		}
	}

	// 2. SKILL.md checks: frontmatter name: ressh, managed header sha256 integrity, and all 5 workflows.
	skill := strings.ReplaceAll(skills.SkillMarkdown, "\r\n", "\n")
	if !strings.HasPrefix(skill, "---\nname: ressh\ndescription:") {
		t.Fatalf("SKILL.md missing expected frontmatter:\n%s", skill[:min(200, len(skill))])
	}
	matches := managedHeaderRe.FindAllStringSubmatch(skill, -1)
	if len(matches) != 1 {
		t.Fatalf("expected exactly 1 managed header in SKILL.md, found %d", len(matches))
	}
	gotVer, gotSHA := matches[0][1], matches[0][2]
	if gotVer != skills.SkillVersion {
		t.Fatalf("SKILL.md managed header version = %q, want %q", gotVer, skills.SkillVersion)
	}
	stripped := strings.TrimSpace(managedHeaderRe.ReplaceAllString(skill, ""))
	sum := sha256.Sum256([]byte(stripped))
	wantSHA := hex.EncodeToString(sum[:])[:12]
	if gotSHA != wantSHA {
		t.Fatalf("SKILL.md sha256 mismatch: header=%s computed=%s", gotSHA, wantSHA)
	}

	for _, required := range []string{
		"ressh ls --json",
		"ressh status --json",
		`ressh exec --non-interactive --timeout 30s prod -- "uname -a"`,
		"--command",
		"ressh script prod --file",
		`--interpreter "python3 -"`,
		`--interpreter "bash -s"`,
		"us-ascii",
		"Remove-Item",
		"ressh cp --timeout 120s --checksum --json",
		"ressh cp -r",
		"posix-rename@openssh.com",
		"ressh doctor --json",
		"result_unknown",
		"macOS and Linux",
	} {
		if !strings.Contains(skill, required) {
			t.Errorf("SKILL.md missing required workflow element %q", required)
		}
	}
}
