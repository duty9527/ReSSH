package sshcfg

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"ssh-continue/internal/core"
)

const (
	managedDirName        = "config.d"
	managedFileName       = "ssh-continue.conf"
	managedIncludeRel     = "config.d/ssh-continue.conf"
	managedSentinelBegin  = "# >>> ssh-continue >>>"
	managedSentinelEnd    = "# <<< ssh-continue <<<"
	managedFileHeaderLine = "# Managed by SSH Continue. Safe to edit via app."
)

var (
	_ core.HostStore   = (*Loader)(nil)
	_ core.HostRenamer = (*Loader)(nil)
)

// ManagedConfigPath returns the dedicated config file managed by SSH Continue
// alongside rootConfigPath (e.g. ~/.ssh/config.d/ssh-continue.conf).
func ManagedConfigPath(rootConfigPath string) string {
	if strings.TrimSpace(rootConfigPath) == "" {
		rootConfigPath = DefaultConfigPath()
	}
	return filepath.Join(filepath.Dir(rootConfigPath), managedDirName, managedFileName)
}

// ManagedConfigPath returns the managed config path for this loader.
func (l *Loader) ManagedConfigPath() string {
	return ManagedConfigPath(l.ConfigPath())
}

// ImportReport summarizes a batch host import operation.
type ImportReport struct {
	Imported []string
	Skipped  []string
}

// ImportHosts atomically appends non-conflicting entries into ~/.ssh/config.d/ssh-continue.conf
// and ensures the sentinel-guarded Include block exists in ~/.ssh/config.
// Existing aliases in ~/.ssh/config or managed config (as well as duplicate aliases within entries)
// are never overwritten and are recorded in Skipped.
// If 0 hosts are imported, no files are modified or created.
func (l *Loader) ImportHosts(entries []core.HostEntry) (ImportReport, error) {
	var report ImportReport
	if len(entries) == 0 {
		return report, nil
	}

	rootPath := l.ConfigPath()
	managedPath := ManagedConfigPath(rootPath)
	home := userHomeDir()

	existingManaged, err := loadManagedEntries(managedPath, home)
	if err != nil {
		return ImportReport{}, err
	}

	rootBlocks, rootAliases, rootErr := parseRootConfig(rootPath, home)
	if rootErr != nil && !os.IsNotExist(rootErr) {
		return ImportReport{}, rootErr
	}

	taken := make(map[string]struct{}, len(rootAliases)+len(existingManaged)+len(entries))
	for _, a := range rootAliases {
		taken[a] = struct{}{}
	}
	for _, m := range existingManaged {
		taken[m.Alias] = struct{}{}
	}

	toImport := make([]core.HostEntry, 0, len(entries))
	for _, raw := range entries {
		norm, err := normalizeManagedHost(raw)
		if err != nil {
			return ImportReport{}, err
		}
		if _, exists := taken[norm.Alias]; exists {
			report.Skipped = append(report.Skipped, norm.Alias)
			continue
		}
		taken[norm.Alias] = struct{}{}
		toImport = append(toImport, norm)
		report.Imported = append(report.Imported, norm.Alias)
	}

	if len(toImport) == 0 {
		return report, nil
	}

	combined := make([]core.HostEntry, 0, len(existingManaged)+len(toImport))
	combined = append(combined, existingManaged...)
	combined = append(combined, toImport...)

	if err := validateBatchProxyJumpGraph(toImport, rootBlocks, rootAliases, combined); err != nil {
		return ImportReport{}, err
	}

	if err := writeManagedEntries(managedPath, combined); err != nil {
		return ImportReport{}, err
	}
	if err := EnsureManagedInclude(rootPath); err != nil {
		return ImportReport{}, err
	}
	return report, nil
}

func validateBatchProxyJumpGraph(toImport []core.HostEntry, rootBlocks []*hostBlock, rootAliases []string, allManaged []core.HostEntry) error {
	adj := make(map[string][]string, len(rootAliases)+len(allManaged))
	for _, a := range rootAliases {
		entry := resolveFromBlocks(rootBlocks, a, false)
		if h := ExtractProxyJumpAliases(entry.ProxyJump); len(h) > 0 {
			adj[a] = h
		}
	}
	for _, m := range allManaged {
		hops := ExtractProxyJumpAliases(m.ProxyJump)
		for _, hop := range hops {
			if hop == m.Alias {
				return errors.New("代理不能指向自身")
			}
		}
		if len(hops) > 0 {
			adj[m.Alias] = hops
		} else {
			delete(adj, m.Alias)
		}
	}

	const (
		stateUnvisited = 0
		stateVisiting  = 1
		stateVisited   = 2
	)
	state := make(map[string]int, len(adj))
	var dfs func(node string) error
	dfs = func(node string) error {
		state[node] = stateVisiting
		for _, next := range adj[node] {
			if next == node {
				return errors.New("代理不能指向自身")
			}
			if state[next] == stateVisiting {
				return errors.New("代理存在循环引用")
			}
			if state[next] == stateUnvisited {
				if err := dfs(next); err != nil {
					return err
				}
			}
		}
		state[node] = stateVisited
		return nil
	}

	for _, m := range toImport {
		if state[m.Alias] == stateUnvisited {
			if err := dfs(m.Alias); err != nil {
				return err
			}
		}
	}
	return nil
}

// SaveHost validates and persists entry into ~/.ssh/config.d/ssh-continue.conf,
// and ensures a sentinel-guarded Include line exists at the top of ~/.ssh/config.
func (l *Loader) SaveHost(entry core.HostEntry) error {
	norm, err := normalizeManagedHost(entry)
	if err != nil {
		return err
	}

	rootPath := l.ConfigPath()
	managedPath := ManagedConfigPath(rootPath)
	home := userHomeDir()

	existing, err := loadManagedEntries(managedPath, home)
	if err != nil {
		return err
	}

	if err := validateProxyJumpGraph(norm.Alias, norm.ProxyJump, rootPath, existing, home); err != nil {
		return err
	}

	updated := false
	for i := range existing {
		if existing[i].Alias == norm.Alias {
			existing[i] = norm
			updated = true
			break
		}
	}
	if !updated {
		existing = append(existing, norm)
	}

	if err := writeManagedEntries(managedPath, existing); err != nil {
		return err
	}
	return EnsureManagedInclude(rootPath)
}

// RenameHost atomically updates an existing managed host while allowing its Alias to change.
// It prevents alias collisions, updates downstream managed ProxyJump references from oldAlias
// to the new alias, validates the resulting proxy graph, and preserves list ordering.
func (l *Loader) RenameHost(oldAlias string, entry core.HostEntry) error {
	oldAlias = strings.TrimSpace(oldAlias)
	norm, err := normalizeManagedHost(entry)
	if err != nil {
		return err
	}
	if oldAlias == "" || oldAlias == norm.Alias {
		return l.SaveHost(entry)
	}

	rootPath := l.ConfigPath()
	managedPath := ManagedConfigPath(rootPath)
	home := userHomeDir()

	existing, err := loadManagedEntries(managedPath, home)
	if err != nil {
		return err
	}

	oldIdx := -1
	for i := range existing {
		if existing[i].Alias == oldAlias {
			oldIdx = i
		} else if existing[i].Alias == norm.Alias {
			return errors.New("名称已存在")
		}
	}
	if oldIdx < 0 {
		return fmt.Errorf("未找到可编辑的托管主机: %s", oldAlias)
	}

	// Reject collisions with user-authored hosts in ~/.ssh/config as well.
	if _, aliases, perr := parseRootConfig(rootPath, home); perr == nil {
		for _, a := range aliases {
			if a == norm.Alias && a != oldAlias {
				return errors.New("名称已存在")
			}
		}
	}

	next := make([]core.HostEntry, len(existing))
	copy(next, existing)
	next[oldIdx] = norm
	for i := range next {
		if i == oldIdx || next[i].ProxyJump == "" {
			continue
		}
		next[i].ProxyJump = rewriteProxyJumpAlias(next[i].ProxyJump, oldAlias, norm.Alias)
	}

	if err := validateProxyJumpGraphWithSkip(norm.Alias, norm.ProxyJump, oldAlias, rootPath, next, home); err != nil {
		return err
	}

	if err := writeManagedEntries(managedPath, next); err != nil {
		return err
	}
	return EnsureManagedInclude(rootPath)
}

func rewriteProxyJumpAlias(raw, oldAlias, newAlias string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || oldAlias == "" || newAlias == "" || oldAlias == newAlias {
		return raw
	}
	parts := strings.Split(raw, ",")
	changed := false
	for i, part := range parts {
		hop := strings.TrimSpace(part)
		if hop == "" {
			continue
		}
		if hop == oldAlias {
			parts[i] = newAlias
			changed = true
			continue
		}
		if parsed, err := core.ParseAdhocSpec(hop); err == nil && parsed.HostName == oldAlias {
			rebuilt := newAlias
			if parsed.User != "" {
				rebuilt = parsed.User + "@" + rebuilt
			}
			if hasExplicitSpecPort(hop) && parsed.Port > 0 {
				rebuilt = fmt.Sprintf("%s:%d", rebuilt, parsed.Port)
			}
			parts[i] = rebuilt
			changed = true
		}
	}
	if !changed {
		return raw
	}
	return strings.Join(parts, ",")
}

// DeleteHost removes alias from ~/.ssh/config.d/ssh-continue.conf without modifying
// user-authored blocks in ~/.ssh/config.
func (l *Loader) DeleteHost(alias string) error {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return errors.New("主机名称不能为空")
	}

	managedPath := ManagedConfigPath(l.ConfigPath())
	home := userHomeDir()

	existing, err := loadManagedEntries(managedPath, home)
	if err != nil {
		return err
	}

	filtered := make([]core.HostEntry, 0, len(existing))
	found := false
	for _, h := range existing {
		if h.Alias == alias {
			found = true
			continue
		}
		filtered = append(filtered, h)
	}
	if !found {
		return fmt.Errorf("未找到可删除的托管主机: %s", alias)
	}
	return writeManagedEntries(managedPath, filtered)
}

// EnsureManagedInclude idempotently prepends a sentinel-guarded Include line
// for config.d/ssh-continue.conf at the top of rootConfigPath so OpenSSH (and AI/terminals)
// resolve managed host aliases while inheriting the user's Host * ControlMaster defaults.
func EnsureManagedInclude(rootConfigPath string) error {
	if strings.TrimSpace(rootConfigPath) == "" {
		rootConfigPath = DefaultConfigPath()
	}

	var existing []byte
	var perm os.FileMode = 0o600
	if info, err := os.Stat(rootConfigPath); err == nil {
		perm = info.Mode().Perm()
		if perm == 0 {
			perm = 0o600
		}
		data, rerr := os.ReadFile(rootConfigPath)
		if rerr != nil {
			return rerr
		}
		existing = data
	} else if !os.IsNotExist(err) {
		return err
	}

	text := string(existing)
	if hasManagedInclude(text) {
		return nil
	}

	block := managedSentinelBegin + "\nInclude " + managedIncludeRel + "\n" + managedSentinelEnd + "\n"
	var next string
	if strings.TrimSpace(text) == "" {
		next = block
	} else {
		next = block + "\n" + text
	}

	return atomicWriteFile(rootConfigPath, []byte(next), perm)
}

func hasManagedInclude(content string) bool {
	if strings.Contains(content, managedSentinelBegin) && strings.Contains(content, managedIncludeRel) {
		return true
	}
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, rest, ok := extractDirective(line)
		if !ok || !strings.EqualFold(key, "include") {
			continue
		}
		for _, tok := range tokenizeArgs(rest) {
			norm := filepath.ToSlash(strings.TrimSpace(tok))
			if norm == managedIncludeRel || strings.HasSuffix(norm, "/"+managedIncludeRel) {
				return true
			}
		}
	}
	return false
}

func managedAliasesSet(managedPath, home string) map[string]struct{} {
	entries, err := loadManagedEntries(managedPath, home)
	if err != nil || len(entries) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(entries))
	for _, h := range entries {
		set[h.Alias] = struct{}{}
	}
	return set
}

func loadManagedEntries(managedPath, home string) ([]core.HostEntry, error) {
	blocks, aliases, err := parseRootConfig(managedPath, home)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]core.HostEntry, 0, len(aliases))
	for _, alias := range aliases {
		entry := resolveFromBlocks(blocks, alias, false)
		entry.Source = "managed"
		if entry.User == "" {
			entry.User = "root"
		}
		out = append(out, entry)
	}
	return out, nil
}

func writeManagedEntries(managedPath string, entries []core.HostEntry) error {
	var b strings.Builder
	b.WriteString(managedFileHeaderLine)
	b.WriteByte('\n')

	for _, h := range entries {
		b.WriteByte('\n')
		b.WriteString("Host ")
		b.WriteString(h.Alias)
		b.WriteByte('\n')

		if h.HostName != "" {
			b.WriteString("    HostName ")
			b.WriteString(h.HostName)
			b.WriteByte('\n')
		}
		if h.User != "" {
			b.WriteString("    User ")
			b.WriteString(h.User)
			b.WriteByte('\n')
		}
		if h.Port > 0 && h.Port != 22 {
			b.WriteString("    Port ")
			b.WriteString(strconv.Itoa(h.Port))
			b.WriteByte('\n')
		}
		for _, id := range h.IdentityFiles {
			if strings.TrimSpace(id) == "" {
				continue
			}
			b.WriteString("    IdentityFile ")
			b.WriteString(formatSSHConfigValue(id))
			b.WriteByte('\n')
		}
		if h.ProxyJump != "" {
			b.WriteString("    ProxyJump ")
			b.WriteString(h.ProxyJump)
			b.WriteByte('\n')
		}
	}

	return atomicWriteFile(managedPath, []byte(b.String()), 0o600)
}

func normalizeManagedHost(in core.HostEntry) (core.HostEntry, error) {
	alias := strings.TrimSpace(in.Alias)
	hostName := strings.TrimSpace(in.HostName)
	user := strings.TrimSpace(in.User)
	port := in.Port
	proxyJump := strings.TrimSpace(in.ProxyJump)

	// Allow pasting "[user@]host[:port]" directly into HostName when user/port weren't split out.
	if hostName != "" && (strings.ContainsAny(hostName, "@:") || strings.HasPrefix(hostName, "ssh://")) {
		if parsed, err := core.ParseAdhocSpec(hostName); err == nil {
			hostName = parsed.HostName
			if user == "" && parsed.User != "" {
				user = parsed.User
			}
			if port <= 0 && hasExplicitSpecPort(in.HostName) {
				port = parsed.Port
			}
		}
	}

	if hostName == "" {
		return core.HostEntry{}, errors.New("主机地址不能为空")
	}
	if user == "" {
		user = "root"
	}
	if alias == "" {
		alias = hostName
	}

	if err := validateConfigToken(alias, "名称", true); err != nil {
		return core.HostEntry{}, err
	}
	if err := validateConfigToken(hostName, "地址", false); err != nil {
		return core.HostEntry{}, err
	}
	if user != "" {
		if err := validateConfigToken(user, "用户", false); err != nil {
			return core.HostEntry{}, err
		}
	}
	if port < 0 || port > 65535 {
		return core.HostEntry{}, errors.New("端口号无效")
	}
	if strings.EqualFold(proxyJump, "none") {
		proxyJump = ""
	}
	if proxyJump != "" {
		if err := validateConfigToken(proxyJump, "代理", false); err != nil {
			return core.HostEntry{}, err
		}
	}

	var idFiles []string
	for _, rawID := range in.IdentityFiles {
		id := StripMatchingQuotes(rawID)
		if id == "" {
			continue
		}
		if strings.ContainsAny(id, "\r\n\x00") {
			return core.HostEntry{}, errors.New("私钥路径无效")
		}
		idFiles = appendUnique(idFiles, id)
	}

	return core.HostEntry{
		Alias:         alias,
		HostName:      hostName,
		User:          user,
		Port:          port,
		IdentityFiles: idFiles,
		ProxyJump:     proxyJump,
		Source:        "managed",
	}, nil
}

func validateConfigToken(val, label string, forbidWildcard bool) error {
	if val == "" {
		return fmt.Errorf("%s不能为空", label)
	}
	if strings.HasPrefix(val, "-") {
		return fmt.Errorf("%s不能以 '-' 开头", label)
	}
	if strings.ContainsAny(val, " \t\r\n\x00#\"'") {
		return fmt.Errorf("%s包含非法字符", label)
	}
	if forbidWildcard && strings.ContainsAny(val, "*?!") {
		return fmt.Errorf("%s不能包含通配符", label)
	}
	return nil
}

// ExtractProxyJumpAliases splits a ProxyJump directive (single alias, comma-separated
// multi-hop, or [ssh://][user@]alias[:port]) into its referenced host alias tokens.
func ExtractProxyJumpAliases(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "none") {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		hop := strings.TrimSpace(part)
		if hop == "" || strings.EqualFold(hop, "none") {
			continue
		}
		if parsed, err := core.ParseAdhocSpec(hop); err == nil && parsed.HostName != "" {
			hop = parsed.HostName
		}
		out = appendUnique(out, hop)
	}
	return out
}

func validateProxyJumpGraph(alias, proxyJump, rootPath string, managedEntries []core.HostEntry, home string) error {
	return validateProxyJumpGraphWithSkip(alias, proxyJump, "", rootPath, managedEntries, home)
}

func validateProxyJumpGraphWithSkip(alias, proxyJump, skipRootAlias, rootPath string, managedEntries []core.HostEntry, home string) error {
	hops := ExtractProxyJumpAliases(proxyJump)
	if len(hops) == 0 {
		return nil
	}

	for _, hop := range hops {
		if hop == alias {
			return errors.New("代理不能指向自身")
		}
	}

	adj := make(map[string][]string)
	if blocks, aliases, err := parseRootConfig(rootPath, home); err == nil {
		for _, a := range aliases {
			if skipRootAlias != "" && a == skipRootAlias {
				continue
			}
			entry := resolveFromBlocks(blocks, a, false)
			if h := ExtractProxyJumpAliases(entry.ProxyJump); len(h) > 0 {
				adj[a] = h
			}
		}
	}
	for _, m := range managedEntries {
		adj[m.Alias] = ExtractProxyJumpAliases(m.ProxyJump)
	}
	// Apply the proposed edge set for alias.
	adj[alias] = hops

	const (
		stateUnvisited = 0
		stateVisiting  = 1
		stateVisited   = 2
	)
	state := make(map[string]int, len(adj)+1)
	var dfs func(node string) bool
	dfs = func(node string) bool {
		state[node] = stateVisiting
		for _, next := range adj[node] {
			if next == alias || state[next] == stateVisiting {
				return true
			}
			if state[next] == stateUnvisited && dfs(next) {
				return true
			}
		}
		state[node] = stateVisited
		return false
	}
	if dfs(alias) {
		return errors.New("代理存在循环引用")
	}
	return nil
}

func formatSSHConfigValue(v string) string {
	if strings.ContainsAny(v, " \t") {
		return `"` + strings.ReplaceAll(v, `"`, `\"`) + `"`
	}
	return v
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ssh-continue-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
