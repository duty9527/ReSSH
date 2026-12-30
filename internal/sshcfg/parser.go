package sshcfg

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"ssh-continue/internal/core"
)

const (
	maxIncludeDepth = 32
	maxTotalFiles   = 256
)

type hostBlock struct {
	patterns       []string
	isImplicit     bool
	isSkippedMatch bool

	hostName       *string
	user           *string
	port           *int
	identityFiles  []string
	proxyJump      *string
	proxyCommand   *string
	controlMaster  *string
	controlPath    *string
	controlPersist *string
}

type parseState struct {
	homeDir         string
	rootPath        string
	rootUnderDotSSH bool
	inStack         map[string]bool
	depth           int
	totalFiles      int
	blocks          []*hostBlock
	current         *hostBlock
	aliases         []string
	seenAliases     map[string]struct{}
}

func parseRootConfig(rootPath, homeDir string) ([]*hostBlock, []string, error) {
	f, err := os.Open(rootPath)
	if err != nil {
		return nil, nil, err
	}
	_ = f.Close()

	globalBlock := &hostBlock{
		patterns:   []string{"*"},
		isImplicit: true,
	}

	dotSSH := ""
	if homeDir != "" {
		dotSSH = filepath.Join(homeDir, ".ssh")
	}

	st := &parseState{
		homeDir:         homeDir,
		rootPath:        rootPath,
		rootUnderDotSSH: dotSSH != "" && isPathUnderDir(rootPath, dotSSH),
		inStack:         make(map[string]bool),
		blocks:          []*hostBlock{globalBlock},
		current:         globalBlock,
		seenAliases:     make(map[string]struct{}),
	}

	if err := parseFile(rootPath, st); err != nil {
		return nil, nil, err
	}
	return st.blocks, st.aliases, nil
}

func parseFile(path string, st *parseState) error {
	if st.depth > maxIncludeDepth || st.totalFiles >= maxTotalFiles {
		return nil
	}
	canon := canonicalPath(path)
	if st.inStack[canon] {
		// Cycle detected: ignore recursive self-include safely.
		return nil
	}

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	st.inStack[canon] = true
	st.depth++
	st.totalFiles++
	defer func() {
		st.depth--
		delete(st.inStack, canon)
	}()

	scanner := bufio.NewScanner(f)
	// Support long ProxyCommand / multi-host lines up to 1MB.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := 0
	for scanner.Scan() {
		line := scanner.Text()
		lineNum++
		if lineNum == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		parseLine(line, st)
	}
	return scanner.Err()
}

func parseLine(raw string, st *parseState) {
	s := strings.TrimLeft(raw, " \t\r")
	if s == "" || strings.HasPrefix(s, "#") {
		return
	}

	key, rest, ok := extractDirective(s)
	if !ok || key == "" {
		return
	}

	switch strings.ToLower(key) {
	case "include":
		if st.current.isSkippedMatch {
			return
		}
		patterns := tokenizeArgs(rest)
		for _, pat := range patterns {
			if pat == "" {
				continue
			}
			matches := resolveIncludeGlob(pat, st)
			for _, incPath := range matches {
				fi, err := os.Stat(incPath)
				if err != nil || fi.IsDir() {
					continue
				}
				savedCurrent := st.current
				_ = parseFile(incPath, st)
				st.current = savedCurrent
			}
		}

	case "host":
		patterns := tokenizeArgs(rest)
		if len(patterns) == 0 {
			return
		}
		blk := &hostBlock{
			patterns: patterns,
		}
		st.blocks = append(st.blocks, blk)
		st.current = blk
		for _, pat := range patterns {
			if isConcreteAlias(pat) {
				if _, exists := st.seenAliases[pat]; !exists {
					st.seenAliases[pat] = struct{}{}
					st.aliases = append(st.aliases, pat)
				}
			}
		}

	case "match":
		args := tokenizeArgs(rest)
		if len(args) == 1 && strings.EqualFold(args[0], "all") {
			blk := &hostBlock{
				patterns:   []string{"*"},
				isImplicit: true,
			}
			st.blocks = append(st.blocks, blk)
			st.current = blk
		} else {
			blk := &hostBlock{
				isSkippedMatch: true,
			}
			st.blocks = append(st.blocks, blk)
			st.current = blk
		}

	case "hostname":
		if st.current.isSkippedMatch || st.current.hostName != nil {
			return
		}
		if v, ok := firstToken(rest); ok {
			st.current.hostName = &v
		}

	case "user":
		if st.current.isSkippedMatch || st.current.user != nil {
			return
		}
		if v, ok := firstToken(rest); ok {
			st.current.user = &v
		}

	case "port":
		if st.current.isSkippedMatch || st.current.port != nil {
			return
		}
		if v, ok := firstToken(rest); ok {
			if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
				st.current.port = &p
			}
		}

	case "identityfile":
		if st.current.isSkippedMatch {
			return
		}
		for _, tok := range tokenizeArgs(rest) {
			if tok == "" || strings.EqualFold(tok, "none") {
				continue
			}
			expanded := ExpandSSHPath(tok, st.homeDir, runtime.GOOS)
			if expanded != "" {
				st.current.identityFiles = appendUnique(st.current.identityFiles, expanded)
			}
		}

	case "proxyjump":
		if st.current.isSkippedMatch || st.current.proxyJump != nil {
			return
		}
		if v, ok := firstToken(rest); ok {
			st.current.proxyJump = &v
		}

	case "proxycommand":
		if st.current.isSkippedMatch || st.current.proxyCommand != nil {
			return
		}
		v := extractRawCommand(rest)
		if v != "" {
			st.current.proxyCommand = &v
		}

	case "controlmaster":
		if st.current.isSkippedMatch || st.current.controlMaster != nil {
			return
		}
		if v, ok := firstToken(rest); ok {
			lv := strings.ToLower(v)
			st.current.controlMaster = &lv
		}

	case "controlpath":
		if st.current.isSkippedMatch || st.current.controlPath != nil {
			return
		}
		if v, ok := firstToken(rest); ok {
			if !strings.EqualFold(v, "none") {
				v = expandTilde(v, st.homeDir)
			}
			st.current.controlPath = &v
		}

	case "controlpersist":
		if st.current.isSkippedMatch || st.current.controlPersist != nil {
			return
		}
		if v, ok := firstToken(rest); ok {
			st.current.controlPersist = &v
		}
	}
}

func resolveFromBlocks(blocks []*hostBlock, alias string, fillDefaultPort bool) core.HostEntry {
	var (
		hostName       *string
		user           *string
		port           *int
		identityFiles  []string
		proxyJump      *string
		proxyCommand   *string
		controlMaster  *string
		controlPath    *string
		controlPersist *string
	)

	for _, blk := range blocks {
		if blk.isSkippedMatch || !matchHostPatterns(blk.patterns, alias) {
			continue
		}
		if hostName == nil && blk.hostName != nil {
			hostName = blk.hostName
		}
		if user == nil && blk.user != nil {
			user = blk.user
		}
		if port == nil && blk.port != nil {
			port = blk.port
		}
		for _, idFile := range blk.identityFiles {
			identityFiles = appendUnique(identityFiles, idFile)
		}
		if proxyJump == nil && blk.proxyJump != nil {
			proxyJump = blk.proxyJump
		}
		if proxyCommand == nil && blk.proxyCommand != nil {
			proxyCommand = blk.proxyCommand
		}
		if controlMaster == nil && blk.controlMaster != nil {
			controlMaster = blk.controlMaster
		}
		if controlPath == nil && blk.controlPath != nil {
			controlPath = blk.controlPath
		}
		if controlPersist == nil && blk.controlPersist != nil {
			controlPersist = blk.controlPersist
		}
	}

	entry := core.HostEntry{
		Alias:         alias,
		HostName:      alias,
		IdentityFiles: identityFiles,
		Source:        "ssh_config",
	}

	if hostName != nil && *hostName != "" {
		entry.HostName = expandHostToken(*hostName, alias)
	}
	if user != nil {
		entry.User = *user
	}
	if port != nil {
		entry.Port = *port
	} else if fillDefaultPort {
		entry.Port = 22
	}
	if proxyJump != nil && !strings.EqualFold(*proxyJump, "none") {
		entry.ProxyJump = *proxyJump
	}
	if proxyCommand != nil && !strings.EqualFold(*proxyCommand, "none") {
		entry.ProxyCommand = *proxyCommand
	}
	if controlMaster != nil {
		entry.ControlMaster = *controlMaster
	}
	if controlPath != nil && !strings.EqualFold(*controlPath, "none") {
		entry.ControlPath = *controlPath
	}
	if controlPersist != nil {
		entry.ControlPersist = *controlPersist
	}
	return entry
}

func expandHostToken(raw, alias string) string {
	if !strings.Contains(raw, "%") {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw) + len(alias))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+1 < len(raw) {
			switch raw[i+1] {
			case 'h':
				b.WriteString(alias)
				i++
				continue
			case '%':
				b.WriteByte('%')
				i++
				continue
			}
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

func isConcreteAlias(pat string) bool {
	if pat == "" || strings.HasPrefix(pat, "!") {
		return false
	}
	if strings.ContainsAny(pat, "*? \t\r\n") {
		return false
	}
	return true
}

// matchHostPatterns implements OpenSSH match_pattern_list:
// at least one positive pattern must match and no negated (!pat) pattern may match.
func matchHostPatterns(patterns []string, target string) bool {
	if len(patterns) == 0 {
		return false
	}
	matchedPositive := false
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "!") {
			neg := pat[1:]
			if neg != "" && matchWildcard(neg, target) {
				return false
			}
			continue
		}
		if !matchedPositive && matchWildcard(pat, target) {
			matchedPositive = true
		}
	}
	return matchedPositive
}

// matchWildcard matches '*' (any zero or more chars) and '?' (any single char).
func matchWildcard(pattern, s string) bool {
	px, sx := 0, 0
	nextPx, nextSx := 0, 0
	for px < len(pattern) || sx < len(s) {
		if px < len(pattern) {
			c := pattern[px]
			switch c {
			case '?':
				if sx < len(s) {
					px++
					sx++
					continue
				}
			case '*':
				nextPx = px
				nextSx = sx + 1
				px++
				continue
			default:
				if sx < len(s) && s[sx] == c {
					px++
					sx++
					continue
				}
			}
		}
		if nextSx > 0 && nextSx <= len(s) {
			px = nextPx
			sx = nextSx
			continue
		}
		return false
	}
	return true
}

func resolveIncludeGlob(pat string, st *parseState) []string {
	expanded := expandTilde(pat, st.homeDir)
	if filepath.IsAbs(expanded) {
		matches, _ := filepath.Glob(expanded)
		sort.Strings(matches)
		return matches
	}

	dotSSH := ""
	if st.homeDir != "" {
		dotSSH = filepath.Join(st.homeDir, ".ssh")
	}

	if st.rootUnderDotSSH && dotSSH != "" {
		matches, _ := filepath.Glob(filepath.Join(dotSSH, expanded))
		sort.Strings(matches)
		return matches
	}

	// Custom config file outside ~/.ssh: check root config's directory first,
	// then fall back to ~/.ssh per OpenSSH user config rules.
	rootDir := filepath.Dir(st.rootPath)
	if matches, _ := filepath.Glob(filepath.Join(rootDir, expanded)); len(matches) > 0 {
		sort.Strings(matches)
		return matches
	}
	if dotSSH != "" {
		matches, _ := filepath.Glob(filepath.Join(dotSSH, expanded))
		sort.Strings(matches)
		return matches
	}
	return nil
}

func expandTilde(p, homeDir string) string {
	if homeDir == "" || !strings.HasPrefix(p, "~") {
		return p
	}
	if p == "~" {
		return homeDir
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(homeDir, p[2:])
	}
	return p
}

// StripMatchingQuotes trims whitespace and removes matching outer "..." or '...' quotes.
func StripMatchingQuotes(raw string) string {
	s := strings.TrimSpace(raw)
	for len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			s = strings.TrimSpace(s[1 : len(s)-1])
			continue
		}
		break
	}
	return s
}

// ExpandSSHPath performs OS-aware expansion for SSH paths (such as IdentityFile):
//   - trims whitespace and matching outer quotes
//   - expands %USERPROFILE%, %HOME%, %HOMEDRIVE%%HOMEPATH% (case-insensitive) and $HOME / ${HOME}
//   - expands ~, ~/..., ~\... to homeDir
//   - resolves relative paths against <homeDir>/.ssh when not found as-is
func ExpandSSHPath(raw, homeDir, goos string) string {
	s := StripMatchingQuotes(raw)
	if s == "" {
		return ""
	}
	if goos == "" {
		goos = runtime.GOOS
	}
	if homeDir == "" {
		homeDir = userHomeDir()
	}

	s = expandSSHEnvVars(s, homeDir)

	if s == "~" {
		if homeDir != "" {
			s = homeDir
		}
	} else if strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		if homeDir != "" {
			s = joinSSHPathForOS(goos, homeDir, s[2:])
		}
	}

	if !isAbsSSHPathForOS(goos, s) {
		foundAsIs := false
		if goos == runtime.GOOS {
			if _, err := os.Stat(s); err == nil {
				foundAsIs = true
			}
		}
		if !foundAsIs && homeDir != "" {
			s = joinSSHPathForOS(goos, homeDir, ".ssh", s)
		}
	}

	if goos == "windows" {
		s = strings.ReplaceAll(s, "/", `\`)
	}
	return s
}

func expandSSHEnvVars(s, homeDir string) string {
	homeEnv := os.Getenv("HOME")
	if homeEnv == "" {
		homeEnv = homeDir
	}
	userProfile := os.Getenv("USERPROFILE")
	if userProfile == "" {
		userProfile = homeDir
	}
	homeDrive := os.Getenv("HOMEDRIVE")
	homePath := os.Getenv("HOMEPATH")
	driveHome := ""
	if homeDrive != "" && homePath != "" {
		driveHome = homeDrive + homePath
	} else {
		driveHome = homeDir
	}

	if driveHome != "" {
		s = replaceFold(s, "%HOMEDRIVE%%HOMEPATH%", driveHome)
	}
	if userProfile != "" {
		s = replaceFold(s, "%USERPROFILE%", userProfile)
	}
	if homeEnv != "" {
		s = replaceFold(s, "%HOME%", homeEnv)
		s = strings.ReplaceAll(s, "${HOME}", homeEnv)
		s = replaceDollarHome(s, homeEnv)
	}
	if homeDrive != "" {
		s = replaceFold(s, "%HOMEDRIVE%", homeDrive)
	}
	if homePath != "" {
		s = replaceFold(s, "%HOMEPATH%", homePath)
	}
	return s
}

func replaceFold(s, old, replacement string) string {
	if old == "" || len(s) < len(old) {
		return s
	}
	lowerS := strings.ToLower(s)
	lowerOld := strings.ToLower(old)
	var b strings.Builder
	i := 0
	for {
		idx := strings.Index(lowerS[i:], lowerOld)
		if idx < 0 {
			if i == 0 {
				return s
			}
			b.WriteString(s[i:])
			return b.String()
		}
		b.WriteString(s[i : i+idx])
		b.WriteString(replacement)
		i += idx + len(old)
	}
}

func replaceDollarHome(s, replacement string) string {
	if !strings.Contains(s, "$HOME") {
		return s
	}
	var b strings.Builder
	i := 0
	for i < len(s) {
		idx := strings.Index(s[i:], "$HOME")
		if idx < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+idx])
		after := i + idx + len("$HOME")
		if after < len(s) && (isASCIIAlphaNum(s[after]) || s[after] == '_') {
			b.WriteString("$HOME")
		} else {
			b.WriteString(replacement)
		}
		i = after
	}
	return b.String()
}

func isASCIIAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isAbsSSHPathForOS(goos, p string) bool {
	if p == "" {
		return false
	}
	if goos == "windows" {
		if len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
			return true
		}
		return strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") || strings.HasPrefix(p, `\`) || strings.HasPrefix(p, "/")
	}
	return strings.HasPrefix(p, "/")
}

func joinSSHPathForOS(goos, base string, elems ...string) string {
	if goos == runtime.GOOS {
		parts := make([]string, 0, 1+len(elems))
		parts = append(parts, base)
		parts = append(parts, elems...)
		return filepath.Join(parts...)
	}
	sep := "/"
	if goos == "windows" {
		sep = `\`
	}
	res := strings.TrimRight(base, `\/`)
	for _, el := range elems {
		trimmed := strings.Trim(el, `\/`)
		if trimmed == "" {
			continue
		}
		if goos == "windows" {
			trimmed = strings.ReplaceAll(trimmed, "/", `\`)
		} else {
			trimmed = strings.ReplaceAll(trimmed, `\`, "/")
		}
		if res == "" {
			res = trimmed
		} else {
			res += sep + trimmed
		}
	}
	return res
}

func canonicalPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(abs)
}

func isPathUnderDir(targetPath, dir string) bool {
	cTarget := canonicalPath(targetPath)
	cDir := canonicalPath(dir)
	rel, err := filepath.Rel(cDir, cTarget)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func extractDirective(s string) (key, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}

	var i int
	if s[0] == '"' {
		end := strings.IndexByte(s[1:], '"')
		if end < 0 {
			return "", "", false
		}
		key = s[1 : 1+end]
		i = 1 + end + 1
	} else {
		for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '=' {
			i++
		}
		key = s[:i]
	}

	rem := strings.TrimLeft(s[i:], " \t")
	if strings.HasPrefix(rem, "=") {
		rem = strings.TrimLeft(rem[1:], " \t")
	}
	if rem == "" {
		return key, "", false
	}
	return key, strings.TrimRight(rem, " \t\r"), true
}

func splitKeywordValue(line string) (string, string, bool) {
	idx := strings.IndexAny(line, " \t")
	if idx < 0 {
		return line, "", false
	}
	return line[:idx], strings.TrimSpace(line[idx+1:]), true
}

func tokenizeArgs(s string) []string {
	var args []string
	i := 0
	n := len(s)

	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
			i++
		}
		if i >= n {
			break
		}
		if s[i] == '#' {
			// Unquoted trailing comment.
			break
		}

		var tok strings.Builder
		for i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' {
			ch := s[i]
			if ch == '"' || ch == '\'' {
				quote := ch
				i++
				for i < n && s[i] != quote {
					if s[i] == '\\' && quote == '"' && i+1 < n && s[i+1] == '"' {
						i++
					}
					tok.WriteByte(s[i])
					i++
				}
				if i < n && s[i] == quote {
					i++
				}
				continue
			}
			tok.WriteByte(ch)
			i++
		}
		args = append(args, tok.String())
	}
	return args
}

func firstToken(s string) (string, bool) {
	toks := tokenizeArgs(s)
	if len(toks) == 0 || toks[0] == "" {
		return "", false
	}
	return toks[0], true
}

func extractRawCommand(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		quote := s[0]
		inner := s[1 : len(s)-1]
		if !strings.ContainsRune(inner, rune(quote)) {
			return inner
		}
	}
	return s
}

func appendUnique(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}
