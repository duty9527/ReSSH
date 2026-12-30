package ipc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"ssh-continue/skills"
)

const (
	skillDirName       = "ressh"
	legacySkillDirName = "ssh-continue"
)

// AIRuleSnippet returns the canonical embedded ReSSH agent rule markdown
// (single source of truth from skills/ressh/RULE.md).
func AIRuleSnippet() string {
	return skills.RuleMarkdown
}

// AISkillContent returns the canonical embedded ReSSH SKILL.md document
// (single source of truth from skills/ressh/SKILL.md).
func AISkillContent() string {
	return skills.SkillMarkdown
}

// DefaultAISkillDirs returns existing standard AI agent skill roots under the user's
// home directory. If none exist yet, it falls back to ~/.agents/skills.
func DefaultAISkillDirs() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return nil, errors.New("cannot determine user home directory")
	}

	candidates := []struct {
		parent string
		skills string
	}{
		{filepath.Join(home, ".agents"), filepath.Join(home, ".agents", "skills")},
		{filepath.Join(home, ".gemini", "config"), filepath.Join(home, ".gemini", "config", "skills")},
		{filepath.Join(home, ".claude"), filepath.Join(home, ".claude", "skills")},
		{filepath.Join(home, ".codex"), filepath.Join(home, ".codex", "skills")},
		{filepath.Join(home, ".cursor"), filepath.Join(home, ".cursor", "skills")},
		{filepath.Join(home, ".workbuddy"), filepath.Join(home, ".workbuddy", "skills")},
		{filepath.Join(home, ".codebuddy"), filepath.Join(home, ".codebuddy", "skills")},
		{filepath.Join(home, ".trae"), filepath.Join(home, ".trae", "skills")},
		{filepath.Join(home, ".trae-cn"), filepath.Join(home, ".trae-cn", "skills")},
		{filepath.Join(home, ".qoder"), filepath.Join(home, ".qoder", "skills")},
	}

	var found []string
	for _, c := range candidates {
		if info, statErr := os.Stat(c.parent); statErr == nil && info.IsDir() {
			found = append(found, c.skills)
		}
	}
	if len(found) == 0 {
		found = append(found, filepath.Join(home, ".agents", "skills"))
	}
	return found, nil
}

// InstallAISkill writes <dir>/ressh/SKILL.md into each skill root directory,
// verifies no unmanaged conflict exists at the target path, and cleans up any
// confirmed legacy <dir>/ssh-continue/SKILL.md directory.
func InstallAISkill(dirs []string, dryRun bool) ([]string, error) {
	targets, err := resolveSkillRoots(dirs)
	if err != nil {
		return nil, err
	}

	content := []byte(AISkillContent())
	installed := make([]string, 0, len(targets))
	for _, root := range targets {
		skillDir := filepath.Join(root, skillDirName)
		skillFile := filepath.Join(skillDir, "SKILL.md")
		legacyFile := filepath.Join(root, legacySkillDirName, "SKILL.md")

		st := inspectStandaloneManagedFile(skillFile, legacyFile, skills.SkillVersion, isConfirmedLegacySkillContent)
		if st.State == ArtifactConflict {
			return installed, fmt.Errorf("skill conflict at %s: %s", skillFile, st.ConflictReason)
		}
		if st.State == ArtifactError {
			return installed, fmt.Errorf("inspect skill %s: %s", skillFile, st.Error)
		}

		if !dryRun {
			snap := captureSnapshots([]string{skillFile, legacyFile}, []string{root, skillDir})
			if err := writeAndVerifyAtomic(writeFileAtomic, skillFile, content, 0o644); err != nil {
				rollbackSnapshots(snap)
				return installed, fmt.Errorf("write skill %s: %w", skillFile, err)
			}
			if st.LegacyDetected && st.LegacyPath != "" {
				if rerr := os.Remove(st.LegacyPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					rollbackSnapshots(snap)
					return installed, fmt.Errorf("remove legacy skill %s: %w", st.LegacyPath, rerr)
				}
				_ = os.Remove(filepath.Dir(st.LegacyPath))
			}
		}
		installed = append(installed, skillFile)
	}
	return installed, nil
}

// UninstallAISkill removes owned <dir>/ressh/SKILL.md (and legacy <dir>/ssh-continue/SKILL.md)
// while refusing to delete user-modified or unowned conflicting files.
func UninstallAISkill(dirs []string) ([]string, error) {
	targets, err := resolveSkillRoots(dirs)
	if err != nil {
		return nil, err
	}

	var removed []string
	for _, root := range targets {
		skillDir := filepath.Join(root, skillDirName)
		skillFile := filepath.Join(skillDir, "SKILL.md")
		legacyDir := filepath.Join(root, legacySkillDirName)
		legacyFile := filepath.Join(legacyDir, "SKILL.md")

		st := inspectStandaloneManagedFile(skillFile, legacyFile, skills.SkillVersion, isConfirmedLegacySkillContent)
		if st.State == ArtifactConflict {
			return removed, fmt.Errorf("refusing to remove conflicting skill at %s: %s", skillFile, st.ConflictReason)
		}
		if st.State == ArtifactError {
			return removed, fmt.Errorf("inspect skill %s: %s", skillFile, st.Error)
		}
		if st.State == ArtifactMissing {
			continue
		}

		if _, statErr := os.Stat(skillFile); statErr == nil {
			if err := os.Remove(skillFile); err != nil {
				return removed, fmt.Errorf("remove skill %s: %w", skillFile, err)
			}
			_ = os.Remove(skillDir)
			removed = append(removed, skillFile)
		}
		if st.LegacyDetected && st.LegacyPath != "" {
			if _, lerr := os.Stat(st.LegacyPath); lerr == nil {
				if err := os.Remove(st.LegacyPath); err != nil {
					return removed, fmt.Errorf("remove legacy skill %s: %w", st.LegacyPath, err)
				}
				_ = os.Remove(legacyDir)
				if len(removed) == 0 || removed[len(removed)-1] != skillFile {
					removed = append(removed, st.LegacyPath)
				}
			}
		}
	}
	return removed, nil
}

func resolveSkillRoots(dirs []string) ([]string, error) {
	if len(dirs) == 0 {
		return DefaultAISkillDirs()
	}
	seen := make(map[string]struct{}, len(dirs))
	out := make([]string, 0, len(dirs))
	for _, raw := range dirs {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		clean := filepath.Clean(d)
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	if len(out) == 0 {
		return nil, errors.New("no valid skill directory specified")
	}
	return out, nil
}
