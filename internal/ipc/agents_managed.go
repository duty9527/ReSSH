package ipc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"ssh-continue/skills"
)

const (
	managedRuleBeginMarker = "<!-- ressh:begin -->"
	managedRuleEndMarker   = "<!-- ressh:end -->"

	legacyRuleStartMarker = "# >>> ssh-continue >>>"
	legacyRuleEndMarker   = "# <<< ssh-continue <<<"

	standaloneRuleDesc = "Windows SSH connection multiplexing via ReSSH — use ressh to reuse authenticated sessions without falling back to native ssh.exe"
)

var (
	utf8BOMBytes      = []byte{0xEF, 0xBB, 0xBF}
	managedMetaLineRe = regexp.MustCompile(`^<!-- ressh:managed version=([^\s]+) sha256=([0-9a-f]{12}) -->$`)
)

// ArtifactState represents the lifecycle and integrity state of one managed rule or skill artifact.
type ArtifactState string

const (
	ArtifactMissing  ArtifactState = "missing"
	ArtifactCurrent  ArtifactState = "current"
	ArtifactOutdated ArtifactState = "outdated"
	ArtifactConflict ArtifactState = "conflict"
	ArtifactError    ArtifactState = "error"
)

// AgentConfigState summarizes the overall configuration and runtime readiness of an AI agent.
type AgentConfigState string

const (
	AgentStateNotConfigured AgentConfigState = "not_configured"
	AgentStateConfigured    AgentConfigState = "configured"
	AgentStateOutdated      AgentConfigState = "outdated"
	AgentStateIncomplete    AgentConfigState = "incomplete"
	AgentStateNeedsRestart  AgentConfigState = "needs_restart"
	AgentStateConflict      AgentConfigState = "conflict"
	AgentStateError         AgentConfigState = "error"
)

// AgentArtifactStatus reports granular version, path, legacy migration, and conflict diagnostics
// for either the Rule or the Skill artifact of an AI agent.
type AgentArtifactStatus struct {
	State          ArtifactState `json:"state"`
	Version        string        `json:"version,omitempty"`
	TargetVersion  string        `json:"target_version"`
	Path           string        `json:"path"`
	LegacyPath     string        `json:"legacy_path,omitempty"`
	LegacyDetected bool          `json:"legacy_detected,omitempty"`
	ConflictReason string        `json:"conflict_reason,omitempty"`
	Error          string        `json:"error,omitempty"`
}

// AgentOpResult captures the outcome (or dry-run plan) of installing, updating, or uninstalling
// ReSSH managed artifacts for a single AI agent without letting one failure block others.
type AgentOpResult struct {
	ID       string      `json:"id"`
	Name     string      `json:"name"`
	Action   string      `json:"action"`
	Changed  bool        `json:"changed"`
	DryRun   bool        `json:"dry_run"`
	Migrated bool        `json:"migrated,omitempty"`
	Skipped  bool        `json:"skipped,omitempty"`
	Planned  []string    `json:"planned,omitempty"`
	Status   AgentStatus `json:"status"`
	Error    string      `json:"error,omitempty"`
}

// AgentDoctorSummary aggregates per-state counts across all 7 supported AI agents.
type AgentDoctorSummary struct {
	Total          int `json:"total"`
	Detected       int `json:"detected"`
	Configured     int `json:"configured"`
	Outdated       int `json:"outdated"`
	Incomplete     int `json:"incomplete"`
	NeedsRestart   int `json:"needs_restart"`
	Conflict       int `json:"conflict"`
	Error          int `json:"error"`
	LegacyDetected int `json:"legacy_detected"`
}

// AgentDoctorReport combines runtime/CLI/service/PowerShell diagnostics with deep
// per-agent artifact states, summary counts, and actionable remediation suggestions.
type AgentDoctorReport struct {
	DoctorReport
	RuleVersion  string             `json:"rule_version"`
	SkillVersion string             `json:"skill_version"`
	Summary      AgentDoctorSummary `json:"summary"`
	Suggestions  []string           `json:"suggestions,omitempty"`
}

func sha256Hex12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func formatManagedMetaComment(version, sha12 string) string {
	return fmt.Sprintf("<!-- ressh:managed version=%s sha256=%s -->", version, sha12)
}

func parseManagedMetaLine(line string) (version, sha12 string, ok bool) {
	m := managedMetaLineRe.FindStringSubmatch(strings.TrimSpace(line))
	if len(m) != 3 {
		return "", "", false
	}
	return m[1], m[2], true
}

// managedMarkdownRuleBlock builds the canonical LF-delimited shared Markdown rule block
// embedded inside AGENTS.md, CLAUDE.md, GEMINI.md, and TRAE user_rules.md.
func managedMarkdownRuleBlock() string {
	body := strings.TrimSpace(normalizeLF(AIRuleSnippet()))
	meta := formatManagedMetaComment(skills.RuleVersion, sha256Hex12(body))
	return managedRuleBeginMarker + "\n" + meta + "\n" + body + "\n" + managedRuleEndMarker
}

// frontmatterRuleContent builds the canonical LF-normalized standalone rule file
// for Cursor (.mdc), WorkBuddy AI (with enabled: true), TRAE (user_rules/ressh.md), and Qoder.
func frontmatterRuleContent(includeEnabled bool) string {
	var header string
	if includeEnabled {
		header = "---\ndescription: " + standaloneRuleDesc + "\nalwaysApply: true\nenabled: true\n---"
	} else {
		header = "---\ndescription: " + standaloneRuleDesc + "\nalwaysApply: true\n---"
	}
	body := strings.TrimSpace(normalizeLF(AIRuleSnippet()))
	withoutMeta := header + "\n\n" + body + "\n"
	sha12 := sha256Hex12(strings.TrimSpace(withoutMeta))
	meta := formatManagedMetaComment(skills.RuleVersion, sha12)
	return header + "\n" + meta + "\n\n" + body + "\n"
}

// FormatAgentRule formats the canonical ReSSH rule snippet for preview or manual use.
// Supported formats: "", "raw", "codex", "claude", "antigravity", "cursor", "workbuddy", "trae", "qoder".
func FormatAgentRule(format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "raw":
		return strings.TrimRight(normalizeLF(AIRuleSnippet()), "\n") + "\n", nil
	case AgentCodex, AgentClaude, AgentAntigravity, AgentTrae, "markdown", "shared":
		return managedMarkdownRuleBlock() + "\n", nil
	case AgentCursor, AgentQoder:
		return frontmatterRuleContent(false), nil
	case AgentWorkBuddy:
		return frontmatterRuleContent(true), nil
	default:
		return "", fmt.Errorf("unsupported rule format %q (expected raw, codex, claude, antigravity, cursor, workbuddy, trae, or qoder)", format)
	}
}

func isConfirmedLegacySkillContent(raw string) bool {
	norm := normalizeLF(strings.TrimPrefix(raw, "\xEF\xBB\xBF"))
	if strings.Contains(norm, "name: ssh-continue") {
		return true
	}
	if (strings.Contains(norm, "SSH Continue") || strings.Contains(norm, "ReSSH")) &&
		strings.Contains(norm, "Named Pipe") {
		return true
	}
	return false
}

func isConfirmedLegacyStandaloneRuleContent(raw string) bool {
	norm := normalizeLF(strings.TrimPrefix(raw, "\xEF\xBB\xBF"))
	if !strings.HasPrefix(strings.TrimSpace(norm), "---\n") {
		return false
	}
	if !strings.Contains(norm, "alwaysApply: true") {
		return false
	}
	for _, sig := range []string{
		"ssh-continue",
		"Windows SSH 连接复用",
		"sshc ",
		"ressh ",
		"ReSSH",
	} {
		if strings.Contains(norm, sig) {
			return true
		}
	}
	return false
}

// extractStandaloneMetaAndBody locates a single `<!-- ressh:managed ... -->` line,
// returns its version & sha12, and reconstructs the canonical LF text without that line.
func extractStandaloneMetaAndBody(raw string) (version, sha12, stripped string, count int) {
	norm := normalizeLF(strings.TrimPrefix(raw, "\xEF\xBB\xBF"))
	lines := strings.Split(norm, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "<!-- ressh:managed") {
			count++
			if v, h, ok := parseManagedMetaLine(trimmed); ok && count == 1 {
				version = v
				sha12 = h
				continue
			}
			// Malformed managed tag counts towards invalid meta
			return "", "", "", count + 1
		}
		kept = append(kept, line)
	}
	return version, sha12, strings.TrimSpace(strings.Join(kept, "\n")), count
}

func inspectStandaloneManagedFile(
	newPath string,
	legacyPath string,
	targetVersion string,
	legacyValidator func(string) bool,
) AgentArtifactStatus {
	st := AgentArtifactStatus{
		State:         ArtifactMissing,
		TargetVersion: targetVersion,
		Path:          newPath,
	}

	legacyOwned := false
	legacyConflictReason := ""
	if legacyPath != "" && legacyPath != newPath {
		if linfo, lerr := os.Stat(legacyPath); lerr == nil {
			if linfo.IsDir() {
				st.State = ArtifactError
				st.Error = fmt.Sprintf("legacy path %s is a directory", legacyPath)
				return st
			}
			rawLegacy, rerr := os.ReadFile(legacyPath)
			if rerr != nil {
				st.State = ArtifactError
				st.Error = fmt.Sprintf("read legacy %s: %v", legacyPath, rerr)
				return st
			}
			if legacyValidator != nil && legacyValidator(string(rawLegacy)) {
				legacyOwned = true
				st.LegacyDetected = true
				st.LegacyPath = legacyPath
			} else {
				legacyConflictReason = fmt.Sprintf("unowned file at legacy path %s lacks official ssh-continue signature", legacyPath)
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			st.State = ArtifactError
			st.Error = fmt.Sprintf("stat legacy %s: %v", legacyPath, lerr)
			return st
		}
	}

	info, err := os.Stat(newPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if legacyConflictReason != "" {
				st.State = ArtifactConflict
				st.ConflictReason = legacyConflictReason
				return st
			}
			if legacyOwned {
				st.State = ArtifactOutdated
				st.Version = "1.0.0-legacy"
				return st
			}
			st.State = ArtifactMissing
			return st
		}
		st.State = ArtifactError
		st.Error = fmt.Sprintf("stat %s: %v", newPath, err)
		return st
	}
	if info.IsDir() {
		st.State = ArtifactError
		st.Error = fmt.Sprintf("target path %s is a directory", newPath)
		return st
	}

	rawNew, rerr := os.ReadFile(newPath)
	if rerr != nil {
		st.State = ArtifactError
		st.Error = fmt.Sprintf("read %s: %v", newPath, rerr)
		return st
	}

	ver, declaredSHA, strippedBody, metaCount := extractStandaloneMetaAndBody(string(rawNew))
	if metaCount == 0 {
		st.State = ArtifactConflict
		st.ConflictReason = fmt.Sprintf("existing file %s is not managed by ReSSH (missing ownership header)", newPath)
		return st
	}
	if metaCount != 1 || ver == "" || declaredSHA == "" {
		st.State = ArtifactConflict
		st.ConflictReason = fmt.Sprintf("corrupted ReSSH managed metadata header in %s", newPath)
		return st
	}

	st.Version = ver
	actualSHA := sha256Hex12(strippedBody)
	if actualSHA != declaredSHA {
		st.State = ArtifactConflict
		st.ConflictReason = fmt.Sprintf("managed file %s was manually modified (sha256=%s, expected %s)", newPath, actualSHA, declaredSHA)
		return st
	}
	if legacyConflictReason != "" {
		st.State = ArtifactConflict
		st.ConflictReason = legacyConflictReason
		return st
	}
	if ver != targetVersion || legacyOwned {
		st.State = ArtifactOutdated
		return st
	}
	st.State = ArtifactCurrent
	return st
}

func countExactLineToken(norm string, marker string) (count int, firstIdx int) {
	firstIdx = -1
	offset := 0
	for _, line := range strings.SplitAfter(norm, "\n") {
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == marker {
			count++
			if firstIdx < 0 {
				firstIdx = offset
			}
		}
		offset += len(line)
	}
	return count, firstIdx
}

func inspectSharedMarkdownRule(path string, targetVersion string) AgentArtifactStatus {
	st := AgentArtifactStatus{
		State:         ArtifactMissing,
		TargetVersion: targetVersion,
		Path:          path,
	}

	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st
		}
		st.State = ArtifactError
		st.Error = fmt.Sprintf("stat %s: %v", path, err)
		return st
	}
	if info.IsDir() {
		st.State = ArtifactError
		st.Error = fmt.Sprintf("rule path %s is a directory", path)
		return st
	}

	raw, rerr := os.ReadFile(path)
	if rerr != nil {
		st.State = ArtifactError
		st.Error = fmt.Sprintf("read %s: %v", path, rerr)
		return st
	}

	norm := normalizeLF(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"))

	legBeginCount, legBeginIdx := countExactLineToken(norm, legacyRuleStartMarker)
	legEndCount, legEndIdx := countExactLineToken(norm, legacyRuleEndMarker)
	rawLegBegin := strings.Count(norm, legacyRuleStartMarker)
	rawLegEnd := strings.Count(norm, legacyRuleEndMarker)
	if legBeginCount != rawLegBegin || legEndCount != rawLegEnd ||
		legBeginCount != legEndCount || legBeginCount > 1 ||
		(legBeginCount == 1 && legEndIdx <= legBeginIdx) {
		st.State = ArtifactConflict
		st.ConflictReason = fmt.Sprintf("corrupted legacy ssh-continue block markers in %s", path)
		return st
	}
	hasLegacy := legBeginCount == 1
	if hasLegacy {
		st.LegacyDetected = true
		st.LegacyPath = path
	}

	beginCount, beginIdx := countExactLineToken(norm, managedRuleBeginMarker)
	endCount, endIdx := countExactLineToken(norm, managedRuleEndMarker)
	rawBegin := strings.Count(norm, managedRuleBeginMarker)
	rawEnd := strings.Count(norm, managedRuleEndMarker)

	if beginCount == 0 && endCount == 0 && rawBegin == 0 && rawEnd == 0 {
		if hasLegacy {
			st.State = ArtifactOutdated
			st.Version = "1.0.0-legacy"
			return st
		}
		st.State = ArtifactMissing
		return st
	}

	if beginCount != rawBegin || endCount != rawEnd ||
		beginCount != 1 || endCount != 1 || endIdx <= beginIdx {
		st.State = ArtifactConflict
		st.ConflictReason = fmt.Sprintf("corrupted ReSSH managed block markers in %s", path)
		return st
	}

	if hasLegacy {
		legSpanEnd := legEndIdx + len(legacyRuleEndMarker)
		newSpanEnd := endIdx + len(managedRuleEndMarker)
		if !(legSpanEnd <= beginIdx || newSpanEnd <= legBeginIdx) {
			st.State = ArtifactConflict
			st.ConflictReason = fmt.Sprintf("overlapping ReSSH and legacy ssh-continue markers in %s", path)
			return st
		}
	}

	innerStart := beginIdx + len(managedRuleBeginMarker)
	if innerStart < len(norm) && norm[innerStart] == '\n' {
		innerStart++
	}
	inner := norm[innerStart:endIdx]
	innerLines := strings.Split(inner, "\n")
	if len(innerLines) < 2 {
		st.State = ArtifactConflict
		st.ConflictReason = fmt.Sprintf("ReSSH managed block in %s is missing metadata header", path)
		return st
	}

	ver, declaredSHA, ok := parseManagedMetaLine(innerLines[0])
	if !ok {
		st.State = ArtifactConflict
		st.ConflictReason = fmt.Sprintf("ReSSH managed block in %s has invalid metadata header", path)
		return st
	}
	st.Version = ver
	bodyPayload := strings.TrimSpace(strings.Join(innerLines[1:], "\n"))
	actualSHA := sha256Hex12(bodyPayload)
	if actualSHA != declaredSHA {
		st.State = ArtifactConflict
		st.ConflictReason = fmt.Sprintf("managed rule block in %s was manually modified (sha256=%s, expected %s)", path, actualSHA, declaredSHA)
		return st
	}

	if ver != targetVersion || hasLegacy {
		st.State = ArtifactOutdated
		return st
	}
	st.State = ArtifactCurrent
	return st
}

// findExactLineMarkerSpan finds [startByte, endByte) of an exact single-line startMarker .. endMarker block
// inside text without normalizing CRLF/LF in surrounding user bytes.
func findExactLineMarkerSpan(text, startMarker, endMarker string) (startIdx, afterMarkerIdx int, ok bool) {
	startIdx = -1
	offset := 0
	for _, line := range strings.SplitAfter(text, "\n") {
		trimmed := strings.TrimRight(line, "\r\n")
		if startIdx < 0 {
			if trimmed == startMarker {
				startIdx = offset
			}
		} else if trimmed == endMarker {
			return startIdx, offset + len(trimmed), true
		}
		offset += len(line)
	}
	return -1, -1, false
}

func detectPreferredEOL(text string) string {
	if strings.Contains(text, "\r\n") {
		return "\r\n"
	}
	return "\n"
}

// removeDelimitedBlockExact removes one [startMarker..endMarker] block from text
// while preserving surrounding CRLF/LF bytes verbatim.
func removeDelimitedBlockExact(text, startMarker, endMarker string) (string, bool) {
	startIdx, afterEnd, ok := findExactLineMarkerSpan(text, startMarker, endMarker)
	if !ok {
		return text, false
	}
	prefix := text[:startIdx]
	if strings.HasPrefix(text[afterEnd:], "\r\n") {
		afterEnd += 2
	} else if strings.HasPrefix(text[afterEnd:], "\n") {
		afterEnd++
	}
	suffix := text[afterEnd:]

	switch {
	case strings.TrimSpace(prefix) == "" && strings.TrimSpace(suffix) == "":
		return "", true
	case strings.TrimSpace(prefix) == "":
		return strings.TrimLeft(suffix, "\r\n"), true
	case strings.TrimSpace(suffix) == "":
		if strings.HasSuffix(prefix, "\r\n\r\n") {
			return strings.TrimSuffix(prefix, "\r\n"), true
		}
		if strings.HasSuffix(prefix, "\n\n") {
			return strings.TrimSuffix(prefix, "\n"), true
		}
		return prefix, true
	default:
		if strings.HasSuffix(prefix, "\r\n\r\n") && strings.HasPrefix(suffix, "\r\n") {
			suffix = strings.TrimPrefix(suffix, "\r\n")
		} else if strings.HasSuffix(prefix, "\n\n") && strings.HasPrefix(suffix, "\n") {
			suffix = strings.TrimPrefix(suffix, "\n")
		}
		return prefix + suffix, true
	}
}

// upsertSharedMarkdownBytes inserts or updates canonicalBlockLF inside existingRaw,
// deduplicating any legacy `# >>> ssh-continue >>>` block and preserving UTF-8 BOM
// and CRLF/LF line endings of all user content byte-for-byte.
func upsertSharedMarkdownBytes(existingRaw []byte, canonicalBlockLF string) []byte {
	hasBOM := bytes.HasPrefix(existingRaw, utf8BOMBytes)
	body := string(existingRaw)
	if hasBOM {
		body = string(existingRaw[len(utf8BOMBytes):])
	}

	eol := detectPreferredEOL(body)
	block := canonicalBlockLF
	if eol == "\r\n" {
		block = strings.ReplaceAll(block, "\n", "\r\n")
	}

	_, _, hasNew := findExactLineMarkerSpan(body, managedRuleBeginMarker, managedRuleEndMarker)
	_, _, hasLegacy := findExactLineMarkerSpan(body, legacyRuleStartMarker, legacyRuleEndMarker)

	var updated string
	switch {
	case hasNew && hasLegacy:
		cleaned, _ := removeDelimitedBlockExact(body, legacyRuleStartMarker, legacyRuleEndMarker)
		ns, ne, ok := findExactLineMarkerSpan(cleaned, managedRuleBeginMarker, managedRuleEndMarker)
		if ok {
			updated = cleaned[:ns] + block + cleaned[ne:]
		} else {
			updated = appendBlockPreservingEOL(cleaned, block, eol)
		}
	case hasNew:
		ns, ne, _ := findExactLineMarkerSpan(body, managedRuleBeginMarker, managedRuleEndMarker)
		updated = body[:ns] + block + body[ne:]
	case hasLegacy:
		ls, le, _ := findExactLineMarkerSpan(body, legacyRuleStartMarker, legacyRuleEndMarker)
		updated = body[:ls] + block + body[le:]
	default:
		updated = appendBlockPreservingEOL(body, block, eol)
	}

	if hasBOM {
		out := make([]byte, 0, len(utf8BOMBytes)+len(updated))
		out = append(out, utf8BOMBytes...)
		out = append(out, updated...)
		return out
	}
	return []byte(updated)
}

func appendBlockPreservingEOL(body, block, eol string) string {
	if body == "" {
		return block + eol
	}
	if strings.HasSuffix(body, "\r\n\r\n") || strings.HasSuffix(body, "\n\n") {
		return body + block + eol
	}
	if strings.HasSuffix(body, "\r\n") || strings.HasSuffix(body, "\n") {
		return body + eol + block + eol
	}
	return body + eol + eol + block + eol
}

// removeSharedMarkdownBytes strips both current ReSSH and legacy ssh-continue blocks
// while preserving UTF-8 BOM and CRLF/LF of remaining user text byte-for-byte.
func removeSharedMarkdownBytes(existingRaw []byte) (remaining []byte, isEmpty bool, changed bool) {
	hasBOM := bytes.HasPrefix(existingRaw, utf8BOMBytes)
	body := string(existingRaw)
	if hasBOM {
		body = string(existingRaw[len(utf8BOMBytes):])
	}

	afterNew, c1 := removeDelimitedBlockExact(body, managedRuleBeginMarker, managedRuleEndMarker)
	afterBoth, c2 := removeDelimitedBlockExact(afterNew, legacyRuleStartMarker, legacyRuleEndMarker)
	if !c1 && !c2 {
		return existingRaw, false, false
	}
	if strings.TrimSpace(afterBoth) == "" {
		return nil, true, true
	}
	if hasBOM {
		out := make([]byte, 0, len(utf8BOMBytes)+len(afterBoth))
		out = append(out, utf8BOMBytes...)
		out = append(out, afterBoth...)
		return out, false, true
	}
	return []byte(afterBoth), false, true
}

type fileSnapshotEntry struct {
	path    string
	existed bool
	data    []byte
	perm    os.FileMode
}

type transactionSnapshot struct {
	files        []fileSnapshotEntry
	missingDirs  []string // directories that did NOT exist prior to transaction (deepest last)
}

func collectAncestorDirs(baseStop string, targetPaths []string) []string {
	seen := make(map[string]struct{})
	var dirs []string
	stopClean := ""
	if strings.TrimSpace(baseStop) != "" {
		stopClean = filepath.Clean(baseStop)
	}
	for _, p := range targetPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		cur := filepath.Clean(filepath.Dir(p))
		var chain []string
		for cur != "" && cur != "." && cur != string(filepath.Separator) {
			if stopClean != "" && (cur == stopClean || !strings.HasPrefix(cur, stopClean+string(filepath.Separator))) {
				break
			}
			chain = append(chain, cur)
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
		// Reverse chain so shallowest comes first.
		for i := len(chain) - 1; i >= 0; i-- {
			d := chain[i]
			if _, ok := seen[d]; !ok {
				seen[d] = struct{}{}
				dirs = append(dirs, d)
			}
		}
	}
	return dirs
}

func captureSnapshots(filePaths []string, candidateDirs []string) transactionSnapshot {
	seen := make(map[string]struct{}, len(filePaths))
	var snap transactionSnapshot
	for _, raw := range filePaths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		entry := fileSnapshotEntry{path: clean, perm: 0o644}
		if info, err := os.Stat(clean); err == nil && !info.IsDir() {
			if data, rerr := os.ReadFile(clean); rerr == nil {
				entry.existed = true
				entry.data = data
				entry.perm = info.Mode().Perm()
			}
		}
		snap.files = append(snap.files, entry)
	}

	dirSeen := make(map[string]struct{}, len(candidateDirs))
	for _, rawDir := range candidateDirs {
		d := strings.TrimSpace(rawDir)
		if d == "" {
			continue
		}
		clean := filepath.Clean(d)
		if _, dup := dirSeen[clean]; dup {
			continue
		}
		dirSeen[clean] = struct{}{}
		if _, err := os.Stat(clean); errors.Is(err, os.ErrNotExist) {
			snap.missingDirs = append(snap.missingDirs, clean)
		}
	}
	return snap
}

func rollbackSnapshots(snap transactionSnapshot) {
	for _, f := range snap.files {
		if f.existed {
			_ = writeFileAtomic(f.path, f.data, f.perm)
		} else {
			_ = os.Remove(f.path)
		}
	}
	// Remove newly created directories from deepest to shallowest if empty.
	for i := len(snap.missingDirs) - 1; i >= 0; i-- {
		_ = os.Remove(snap.missingDirs[i])
	}
}

func writeAndVerifyAtomic(
	writeFn func(path string, data []byte, perm os.FileMode) error,
	path string,
	want []byte,
	perm os.FileMode,
) error {
	if writeFn == nil {
		writeFn = writeFileAtomic
	}
	if err := writeFn(path, want, perm); err != nil {
		return err
	}
	got, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read-back verification failed for %s: %w", path, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("read-back content mismatch for %s (%d vs %d bytes)", path, len(got), len(want))
	}
	return nil
}

type resolvedCLIInfo struct {
	available   bool
	path        string
	inProcPath  bool
	inRegPath   bool
}

func inspectResolvedCLI(res resolvedAgentEnv) resolvedCLIInfo {
	var info resolvedCLIInfo

	var procCLI string
	if res.hasCustomLook {
		procCLI = findCLIExecutable(res.lookPath, res.selfGUIExe)
	} else {
		procCLI = lookCLIInDirs(res.pathEnv, res.selfGUIExe)
	}
	if procCLI != "" {
		if res.hasCustomLook && res.pathEnv != "" {
			info.inProcPath = dirInPathList(filepath.Dir(procCLI), res.pathEnv)
		} else {
			info.inProcPath = true
		}
	} else if res.allowOSLookPath {
		if p := findCLIExecutable(systemLookPath, res.selfGUIExe); p != "" {
			procCLI = p
			info.inProcPath = true
		}
	}

	var regCLI string
	if res.registryPathEnv != "" {
		regCLI = lookCLIInDirs(res.registryPathEnv, res.selfGUIExe)
		if regCLI != "" {
			info.inRegPath = true
		}
	}

	if dir, p := locateCLIFile(res, procCLI, regCLI); p != "" {
		_ = dir
		info.available = true
		info.path = p
		if !info.inProcPath && !res.hasCustomLook && dirInPathList(filepath.Dir(p), res.pathEnv) {
			info.inProcPath = true
		}
		if !info.inRegPath && res.registryPathEnv != "" && dirInPathList(filepath.Dir(p), res.registryPathEnv) {
			info.inRegPath = true
		}
	}
	return info
}

func locateCLIFile(res resolvedAgentEnv, procCLI, regCLI string) (dir, file string) {
	if res.execDir != "" {
		if p := findCLIBinaryInDir(filepath.Join(res.execDir, "bin"), res.selfGUIExe); p != "" {
			return cleanResolvedCLIDir(filepath.Dir(p)), p
		}
		if p := findCLIBinaryInDir(res.execDir, res.selfGUIExe); p != "" {
			return cleanResolvedCLIDir(filepath.Dir(p)), p
		}
	}
	for _, d := range candidateDefaultCLIBinDirs(res) {
		if p := findCLIBinaryInDir(d, res.selfGUIExe); p != "" {
			return cleanResolvedCLIDir(filepath.Dir(p)), p
		}
	}
	if procCLI != "" {
		return cleanResolvedCLIDir(filepath.Dir(procCLI)), procCLI
	}
	if regCLI != "" {
		return cleanResolvedCLIDir(filepath.Dir(regCLI)), regCLI
	}
	return "", ""
}

// InstallAgents installs, updates, or migrates ReSSH managed Skill and Rule artifacts
// for the requested agent IDs using atomic writes, read-back verification, legacy
// ssh-continue deduplication/cleanup, and full memory-snapshot rollback on error.
// Failure on one agent never blocks remaining agents in the slice.
func InstallAgents(env AgentEnv, ids []string, dryRun bool) []AgentOpResult {
	return runAgentWriteBatch(env, ids, dryRun, false)
}

// UpdateAgents updates or migrates already-configured (or legacy/incomplete) AI agents,
// skipping agents that are completely unconfigured while reporting conflicts cleanly.
func UpdateAgents(env AgentEnv, ids []string, dryRun bool) []AgentOpResult {
	return runAgentWriteBatch(env, ids, dryRun, true)
}

func runAgentWriteBatch(env AgentEnv, ids []string, dryRun bool, updateOnly bool) []AgentOpResult {
	actionName := "install"
	if updateOnly {
		actionName = "update"
	}
	if len(ids) == 0 {
		return []AgentOpResult{}
	}

	res, resErr := resolveAgentEnv(env)
	var procs map[string]RunningAgentInfo
	var cliInfo resolvedCLIInfo
	if resErr == nil {
		procs = snapshotRunningAgents(res)
		cliInfo = inspectResolvedCLI(res)
	}

	writeFn := env.WriteFileHook
	if writeFn == nil {
		writeFn = writeFileAtomic
	}
	removeFn := env.RemoveFileHook
	if removeFn == nil {
		removeFn = os.Remove
	}

	seen := make(map[string]struct{}, len(ids))
	results := make([]AgentOpResult, 0, len(ids))

	for _, rawID := range ids {
		key := strings.ToLower(strings.TrimSpace(rawID))
		if key == "" {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		spec, ok := findAgentSpec(key)
		if !ok {
			results = append(results, AgentOpResult{
				ID:     rawID,
				Action: actionName,
				DryRun: dryRun,
				Error:  fmt.Sprintf("unknown agent id %q", rawID),
			})
			continue
		}
		if resErr != nil {
			results = append(results, AgentOpResult{
				ID:     spec.id,
				Name:   spec.name,
				Action: actionName,
				DryRun: dryRun,
				Error:  resErr.Error(),
			})
			continue
		}

		pre := detectSingleAgent(res, spec, procs[spec.id], cliInfo)
		opRes := executeSingleAgentUpsert(res, spec, pre, procs[spec.id], cliInfo, dryRun, updateOnly, writeFn, removeFn)
		results = append(results, opRes)
	}
	return results
}

func executeSingleAgentUpsert(
	res resolvedAgentEnv,
	spec agentSpec,
	pre AgentStatus,
	proc RunningAgentInfo,
	cliInfo resolvedCLIInfo,
	dryRun bool,
	updateOnly bool,
	writeFn func(string, []byte, os.FileMode) error,
	removeFn func(string) error,
) AgentOpResult {
	action := "install"
	if updateOnly {
		action = "update"
	} else if pre.LegacyDetected {
		action = "migrate"
	} else if pre.Configured {
		action = "update"
	}

	out := AgentOpResult{
		ID:     spec.id,
		Name:   spec.name,
		Action: action,
		DryRun: dryRun,
		Status: pre,
	}

	// In update-only mode, skip completely unconfigured agents before failing or touching anything.
	if updateOnly && pre.State == AgentStateNotConfigured {
		out.Skipped = true
		out.Action = "skip"
		return out
	}

	// 1. Refuse on I/O error or conflict without touching disk.
	if pre.State == AgentStateError {
		out.Error = pre.Error
		return out
	}
	if pre.State == AgentStateConflict {
		out.Error = fmt.Sprintf("%s conflict: %s", spec.id, pre.ConflictReason)
		return out
	}

	// 2. Verify new ressh CLI binary availability BEFORE mutating or migrating any config.
	if !cliInfo.available {
		out.Error = errMsgCLINotFound
		if !dryRun {
			return out
		}
	}

	// 3. If both Rule and Skill are already current with zero legacy artifacts left, idempotent no-op!
	if pre.Rule.State == ArtifactCurrent && pre.Skill.State == ArtifactCurrent && !pre.LegacyDetected {
		out.Action = "noop"
		out.Changed = false
		return out
	}

	skillPath := spec.skillPath(res)
	legacySkillPath := spec.legacySkillPath(res)
	rt := spec.ruleTarget(res)

	targetSkillBytes := []byte(AISkillContent())
	var targetRuleBytes []byte
	switch rt.format {
	case ruleFrontmatterStandard:
		targetRuleBytes = []byte(frontmatterRuleContent(false))
	case ruleFrontmatterEnabled:
		targetRuleBytes = []byte(frontmatterRuleContent(true))
	case ruleMarkdownBlock:
		var existingRaw []byte
		if raw, rerr := os.ReadFile(rt.path); rerr == nil {
			existingRaw = raw
		} else if !errors.Is(rerr, os.ErrNotExist) {
			out.Error = fmt.Sprintf("read %s rule: %v", spec.id, rerr)
			return out
		}
		targetRuleBytes = upsertSharedMarkdownBytes(existingRaw, managedMarkdownRuleBlock())
	}

	needWriteSkill := pre.Skill.State != ArtifactCurrent
	needWriteRule := pre.Rule.State != ArtifactCurrent
	removeLegacySkill := pre.Skill.LegacyDetected && pre.Skill.LegacyPath != "" && pre.Skill.LegacyPath != skillPath
	removeLegacyStandaloneRule := pre.Rule.LegacyDetected && pre.Rule.LegacyPath != "" && pre.Rule.LegacyPath != rt.path

	var planned []string
	if needWriteSkill {
		planned = append(planned, "write skill "+skillPath)
	}
	if needWriteRule {
		planned = append(planned, "write rule "+rt.path)
	}
	if removeLegacySkill {
		planned = append(planned, "remove legacy skill "+legacySkillPath)
	}
	if removeLegacyStandaloneRule {
		planned = append(planned, "remove legacy rule "+rt.legacyPath)
	}
	out.Planned = planned
	out.Migrated = pre.LegacyDetected

	if dryRun {
		out.Changed = len(planned) > 0 && cliInfo.available
		return out
	}

	// 4. Capture in-memory snapshot (never leaving .bak files on disk).
	trackedFiles := []string{skillPath, rt.path}
	if removeLegacySkill {
		trackedFiles = append(trackedFiles, legacySkillPath)
	}
	if removeLegacyStandaloneRule {
		trackedFiles = append(trackedFiles, rt.legacyPath)
	}
	ancestorDirs := collectAncestorDirs(res.homeDir, []string{skillPath, rt.path})
	snap := captureSnapshots(trackedFiles, ancestorDirs)

	// 5. Atomic write + read-back byte verification.
	if needWriteSkill {
		if err := writeAndVerifyAtomic(writeFn, skillPath, targetSkillBytes, 0o644); err != nil {
			rollbackSnapshots(snap)
			out.Status = detectSingleAgent(res, spec, proc, cliInfo)
			out.Error = fmt.Sprintf("write %s skill: %v", spec.id, err)
			return out
		}
	}
	if needWriteRule {
		if err := writeAndVerifyAtomic(writeFn, rt.path, targetRuleBytes, 0o644); err != nil {
			rollbackSnapshots(snap)
			out.Status = detectSingleAgent(res, spec, proc, cliInfo)
			out.Error = fmt.Sprintf("write %s rule: %v", spec.id, err)
			return out
		}
	}

	// 6. Clean up confirmed legacy ssh-continue artifacts only after new writes verify cleanly.
	if removeLegacySkill {
		if err := removeFn(legacySkillPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollbackSnapshots(snap)
			out.Status = detectSingleAgent(res, spec, proc, cliInfo)
			out.Error = fmt.Sprintf("remove %s legacy skill: %v", spec.id, err)
			return out
		}
		_ = os.Remove(filepath.Dir(legacySkillPath))
	}
	if removeLegacyStandaloneRule {
		if err := removeFn(rt.legacyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollbackSnapshots(snap)
			out.Status = detectSingleAgent(res, spec, proc, cliInfo)
			out.Error = fmt.Sprintf("remove %s legacy rule: %v", spec.id, err)
			return out
		}
	}

	post := detectSingleAgent(res, spec, proc, cliInfo)
	if proc.Running && post.Configured && post.State == AgentStateConfigured {
		post.NeedsRestart = true
		post.State = AgentStateNeedsRestart
	}
	out.Changed = true
	out.Status = post
	return out
}

// UninstallAgents cleanly removes ReSSH managed (and confirmed legacy ssh-continue)
// Skill and Rule artifacts for the specified agent IDs while preserving user text,
// UTF-8 BOM, and CRLF/LF line endings, and refusing to touch conflicting user files.
func UninstallAgents(env AgentEnv, ids []string, dryRun bool) []AgentOpResult {
	if len(ids) == 0 {
		return []AgentOpResult{}
	}

	res, resErr := resolveAgentEnv(env)
	var procs map[string]RunningAgentInfo
	var cliInfo resolvedCLIInfo
	if resErr == nil {
		procs = snapshotRunningAgents(res)
		cliInfo = inspectResolvedCLI(res)
	}

	writeFn := env.WriteFileHook
	if writeFn == nil {
		writeFn = writeFileAtomic
	}
	removeFn := env.RemoveFileHook
	if removeFn == nil {
		removeFn = os.Remove
	}

	seen := make(map[string]struct{}, len(ids))
	results := make([]AgentOpResult, 0, len(ids))

	for _, rawID := range ids {
		key := strings.ToLower(strings.TrimSpace(rawID))
		if key == "" {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}

		spec, ok := findAgentSpec(key)
		if !ok {
			results = append(results, AgentOpResult{
				ID:     rawID,
				Action: "uninstall",
				DryRun: dryRun,
				Error:  fmt.Sprintf("unknown agent id %q", rawID),
			})
			continue
		}
		if resErr != nil {
			results = append(results, AgentOpResult{
				ID:     spec.id,
				Name:   spec.name,
				Action: "uninstall",
				DryRun: dryRun,
				Error:  resErr.Error(),
			})
			continue
		}

		pre := detectSingleAgent(res, spec, procs[spec.id], cliInfo)
		results = append(results, executeSingleAgentUninstall(res, spec, pre, procs[spec.id], cliInfo, dryRun, writeFn, removeFn))
	}
	return results
}

func executeSingleAgentUninstall(
	res resolvedAgentEnv,
	spec agentSpec,
	pre AgentStatus,
	proc RunningAgentInfo,
	cliInfo resolvedCLIInfo,
	dryRun bool,
	writeFn func(string, []byte, os.FileMode) error,
	removeFn func(string) error,
) AgentOpResult {
	out := AgentOpResult{
		ID:     spec.id,
		Name:   spec.name,
		Action: "uninstall",
		DryRun: dryRun,
		Status: pre,
	}

	if pre.State == AgentStateError {
		out.Error = pre.Error
		return out
	}
	if pre.State == AgentStateConflict {
		out.Error = fmt.Sprintf("refusing to uninstall %s due to conflict: %s", spec.id, pre.ConflictReason)
		return out
	}
	if pre.State == AgentStateNotConfigured {
		out.Action = "noop"
		out.Skipped = true
		return out
	}

	skillPath := spec.skillPath(res)
	legacySkillPath := spec.legacySkillPath(res)
	rt := spec.ruleTarget(res)

	hasCurrentOrOutdatedNewSkill := fileExistsRegular(skillPath)
	hasLegacySkill := pre.Skill.LegacyDetected && pre.Skill.LegacyPath != "" && fileExistsRegular(pre.Skill.LegacyPath)

	var planned []string
	if hasCurrentOrOutdatedNewSkill {
		planned = append(planned, "remove skill "+skillPath)
	}
	if hasLegacySkill {
		planned = append(planned, "remove legacy skill "+legacySkillPath)
	}

	var (
		removeStandaloneRule       bool
		removeLegacyStandaloneRule bool
		rewriteSharedRule          bool
		deleteEmptySharedRule      bool
		remainingSharedBytes       []byte
	)

	switch rt.format {
	case ruleFrontmatterStandard, ruleFrontmatterEnabled:
		if fileExistsRegular(rt.path) {
			removeStandaloneRule = true
			planned = append(planned, "remove rule "+rt.path)
		}
		if pre.Rule.LegacyDetected && pre.Rule.LegacyPath != "" && pre.Rule.LegacyPath != rt.path && fileExistsRegular(pre.Rule.LegacyPath) {
			removeLegacyStandaloneRule = true
			planned = append(planned, "remove legacy rule "+rt.legacyPath)
		}
	case ruleMarkdownBlock:
		if fileExistsRegular(rt.path) {
			raw, rerr := os.ReadFile(rt.path)
			if rerr != nil {
				out.Error = fmt.Sprintf("read %s rule: %v", spec.id, rerr)
				return out
			}
			rem, empty, changed := removeSharedMarkdownBytes(raw)
			if changed {
				if empty {
					deleteEmptySharedRule = true
					planned = append(planned, "remove empty managed rule file "+rt.path)
				} else {
					rewriteSharedRule = true
					remainingSharedBytes = rem
					planned = append(planned, "strip managed rule block from "+rt.path)
				}
			}
		}
	}

	out.Planned = planned
	if dryRun {
		out.Changed = len(planned) > 0
		return out
	}

	snap := captureSnapshots([]string{skillPath, legacySkillPath, rt.path, rt.legacyPath}, nil)

	if hasCurrentOrOutdatedNewSkill {
		if err := removeFn(skillPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollbackSnapshots(snap)
			out.Status = detectSingleAgent(res, spec, proc, cliInfo)
			out.Error = fmt.Sprintf("remove %s skill: %v", spec.id, err)
			return out
		}
		skillDir := filepath.Dir(skillPath)
		_ = os.Remove(skillDir)
		_ = os.Remove(filepath.Dir(skillDir))
	}
	if hasLegacySkill {
		if err := removeFn(legacySkillPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollbackSnapshots(snap)
			out.Status = detectSingleAgent(res, spec, proc, cliInfo)
			out.Error = fmt.Sprintf("remove %s legacy skill: %v", spec.id, err)
			return out
		}
		legacyDir := filepath.Dir(legacySkillPath)
		_ = os.Remove(legacyDir)
		_ = os.Remove(filepath.Dir(legacyDir))
	}

	if removeStandaloneRule {
		if err := removeFn(rt.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollbackSnapshots(snap)
			out.Status = detectSingleAgent(res, spec, proc, cliInfo)
			out.Error = fmt.Sprintf("remove %s rule: %v", spec.id, err)
			return out
		}
		if rt.cleanDir {
			_ = os.Remove(filepath.Dir(rt.path))
		}
	}
	if removeLegacyStandaloneRule {
		if err := removeFn(rt.legacyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollbackSnapshots(snap)
			out.Status = detectSingleAgent(res, spec, proc, cliInfo)
			out.Error = fmt.Sprintf("remove %s legacy rule: %v", spec.id, err)
			return out
		}
		if rt.cleanDir {
			_ = os.Remove(filepath.Dir(rt.legacyPath))
		}
	}
	if deleteEmptySharedRule {
		if err := removeFn(rt.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			rollbackSnapshots(snap)
			out.Status = detectSingleAgent(res, spec, proc, cliInfo)
			out.Error = fmt.Sprintf("remove empty %s rule: %v", spec.id, err)
			return out
		}
	} else if rewriteSharedRule {
		if err := writeAndVerifyAtomic(writeFn, rt.path, remainingSharedBytes, 0o644); err != nil {
			rollbackSnapshots(snap)
			out.Status = detectSingleAgent(res, spec, proc, cliInfo)
			out.Error = fmt.Sprintf("restore %s rule: %v", spec.id, err)
			return out
		}
	}

	out.Changed = len(planned) > 0
	out.Status = detectSingleAgent(res, spec, proc, cliInfo)
	return out
}

func fileExistsRegular(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// RunAgentDoctor runs full runtime + 7-agent configuration diagnostics and produces
// structured summary counts and actionable remediation advice.
func RunAgentDoctor(ctx context.Context, opts DoctorOptions) AgentDoctorReport {
	base := RunDoctor(ctx, opts)
	rep := AgentDoctorReport{
		DoctorReport: base,
		RuleVersion:  skills.RuleVersion,
		SkillVersion: skills.SkillVersion,
		Summary: AgentDoctorSummary{
			Total: len(base.Agents),
		},
	}

	var outdatedIDs, incompleteIDs, conflictIDs, restartIDs []string
	for _, ag := range base.Agents {
		if ag.Detected {
			rep.Summary.Detected++
		}
		if ag.LegacyDetected {
			rep.Summary.LegacyDetected++
		}
		switch ag.State {
		case AgentStateConfigured:
			rep.Summary.Configured++
		case AgentStateNeedsRestart:
			rep.Summary.Configured++
			rep.Summary.NeedsRestart++
			restartIDs = append(restartIDs, ag.ID)
		case AgentStateOutdated:
			rep.Summary.Outdated++
			outdatedIDs = append(outdatedIDs, ag.ID)
		case AgentStateIncomplete:
			rep.Summary.Incomplete++
			incompleteIDs = append(incompleteIDs, ag.ID)
		case AgentStateConflict:
			rep.Summary.Conflict++
			conflictIDs = append(conflictIDs, ag.ID)
		case AgentStateError:
			rep.Summary.Error++
		}
	}

	if !base.CLI.Installed {
		rep.Suggestions = append(rep.Suggestions, "Install or repair ReSSH so ressh CLI is present under %LOCALAPPDATA%\\Programs\\ReSSH\\bin\\ressh.exe.")
	} else if !base.CLI.AvailableInProcess {
		if base.CLI.RegisteredInPath {
			rep.Suggestions = append(rep.Suggestions, "Restart open terminals and running AI agents so the updated User PATH (containing ressh) takes effect.")
		} else {
			rep.Suggestions = append(rep.Suggestions, "Add the ReSSH bin directory to User PATH (via ReSSH Settings -> Fix PATH or reinstalling ReSSH).")
		}
	}
	if !base.ServiceOnline {
		rep.Suggestions = append(rep.Suggestions, "Start the ReSSH tray application and connect target SSH hosts before running remote commands.")
	} else if !base.Service.ProtocolCompatible {
		rep.Suggestions = append(rep.Suggestions, "Upgrade and restart the ReSSH tray application so tray service and ressh CLI versions match.")
	}
	if len(outdatedIDs) > 0 || len(incompleteIDs) > 0 {
		rep.Suggestions = append(rep.Suggestions, fmt.Sprintf("Run `ressh agent install --all` or `ressh agent update --all` to migrate/repair outdated or incomplete agents (%s).", strings.Join(append(outdatedIDs, incompleteIDs...), ", ")))
	}
	if len(conflictIDs) > 0 {
		rep.Suggestions = append(rep.Suggestions, fmt.Sprintf("Inspect conflicting files on (%s) — manually edited or unowned files are never overwritten automatically.", strings.Join(conflictIDs, ", ")))
	}
	if len(restartIDs) > 0 {
		rep.Suggestions = append(rep.Suggestions, fmt.Sprintf("Restart running agents (%s) so newly configured rules, skills, or PATH changes load cleanly.", strings.Join(restartIDs, ", ")))
	}

	return rep
}
