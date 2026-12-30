package importer

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"ssh-continue/internal/core"
)

const (
	maxScanFilesPerDir = 4096
	maxScanWalkDepth   = 12
)

type resolvedScanEnv struct {
	customHome      bool
	homeDir         string
	appDataDir      string
	localAppDataDir string
	documentsDir    string
	goos            string
	readPuTTYFn     func() ([]PuTTYSession, error)
}

func resolveScanEnv(env ScanEnv) resolvedScanEnv {
	goos := strings.TrimSpace(env.OS)
	if goos == "" {
		goos = runtime.GOOS
	}

	customHome := strings.TrimSpace(env.HomeDir) != ""
	if customHome {
		// Test isolation iron rule: when HomeDir is set, NEVER read os.UserHomeDir(),
		// host environment variables ($HOME / %APPDATA% / %LOCALAPPDATA%), or real Windows registry.
		home := filepath.Clean(strings.TrimSpace(env.HomeDir))
		appData := strings.TrimSpace(env.AppDataDir)
		if appData == "" {
			appData = filepath.Join(home, "AppData", "Roaming")
		}
		localAppData := strings.TrimSpace(env.LocalAppDataDir)
		if localAppData == "" {
			localAppData = filepath.Join(home, "AppData", "Local")
		}
		docs := strings.TrimSpace(env.DocumentsDir)
		if docs == "" {
			docs = filepath.Join(home, "Documents")
		}
		return resolvedScanEnv{
			customHome:      true,
			homeDir:         home,
			appDataDir:      appData,
			localAppDataDir: localAppData,
			documentsDir:    docs,
			goos:            goos,
			readPuTTYFn:     env.ReadPuTTYFn,
		}
	}

	home := liveHomeDir()
	appData := strings.TrimSpace(env.AppDataDir)
	if appData == "" {
		appData = strings.TrimSpace(os.Getenv("APPDATA"))
	}
	if appData == "" && home != "" {
		switch goos {
		case "darwin":
			appData = filepath.Join(home, "Library", "Application Support")
		case "windows":
			appData = filepath.Join(home, "AppData", "Roaming")
		default:
			if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
				appData = xdg
			} else {
				appData = filepath.Join(home, ".config")
			}
		}
	}

	localAppData := strings.TrimSpace(env.LocalAppDataDir)
	if localAppData == "" {
		localAppData = strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	}
	if localAppData == "" && home != "" {
		localAppData = filepath.Join(home, "AppData", "Local")
	}

	docs := strings.TrimSpace(env.DocumentsDir)
	if docs == "" && home != "" {
		docs = filepath.Join(home, "Documents")
	}

	puttyReader := env.ReadPuTTYFn
	if puttyReader == nil && goos == "windows" {
		puttyReader = readPlatformPuTTYSessions
	}

	return resolvedScanEnv{
		customHome:      false,
		homeDir:         home,
		appDataDir:      appData,
		localAppDataDir: localAppData,
		documentsDir:    docs,
		goos:            goos,
		readPuTTYFn:     puttyReader,
	}
}

func liveHomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return os.Getenv("USERPROFILE")
}

// ScanLocal performs a read-only local scan across supported third-party SSH clients
// (Xshell, MobaXterm, PuTTY, FinalShell, Tabby, WindTerm, SecureCRT) and annotates
// conflicts/duplicates against existing hosts.
func ScanLocal(env ScanEnv, existing []core.HostEntry) ScanResult {
	resEnv := resolveScanEnv(env)

	var (
		sources    []SourceSummary
		candidates []Candidate
		warnings   []string
		seq        int
	)

	addWarning := func(w string) {
		if w != "" && !containsString(warnings, w) {
			warnings = append(warnings, w)
		}
	}

	appendSource := func(id SourceID, origin string, found []Candidate) {
		if len(found) == 0 {
			return
		}
		sources = append(sources, SourceSummary{
			ID:     id,
			Name:   SourceDisplayName(id),
			Count:  len(found),
			Origin: origin,
		})
		candidates = append(candidates, found...)
	}

	// 1. Xshell (.xsh under Documents / AppData NetSarang Sessions)
	{
		dirs := expandDirPatterns(
			joinIfBase(resEnv.documentsDir, "NetSarang Computer", "*", "Xshell", "Sessions"),
			joinIfBase(resEnv.documentsDir, "NetSarang", "Xshell", "Sessions"),
			joinIfBase(resEnv.appDataDir, "NetSarang Computer", "*", "Xshell", "Sessions"),
			joinIfBase(resEnv.appDataDir, "NetSarang", "Xshell", "Sessions"),
		)
		files, firstDir := collectFilesWithExt(dirs, ".xsh")
		var found []Candidate
		for _, f := range files {
			cands, err := parseXshellFile(f, seq)
			if errors.Is(err, errOversizedFile) {
				addWarning(warnOversizedSkip)
				continue
			}
			if err == nil && len(cands) > 0 {
				found = append(found, cands...)
				seq += len(cands)
			}
		}
		appendSource(SourceXshell, firstDir, found)
	}

	// 2. MobaXterm (MobaXterm.ini)
	{
		files := uniqueExistingFiles(
			joinIfBase(resEnv.appDataDir, "MobaXterm", "MobaXterm.ini"),
			joinIfBase(resEnv.documentsDir, "MobaXterm", "MobaXterm.ini"),
			joinIfBase(resEnv.localAppDataDir, "MobaXterm", "MobaXterm.ini"),
		)
		var found []Candidate
		var origin string
		for _, f := range files {
			cands, err := parseMobaXtermFile(f, seq)
			if errors.Is(err, errOversizedFile) {
				addWarning(warnOversizedSkip)
				continue
			}
			if err == nil && len(cands) > 0 {
				if origin == "" {
					origin = f
				}
				found = append(found, cands...)
				seq += len(cands)
			}
		}
		appendSource(SourceMobaXterm, origin, found)
	}

	// 3. PuTTY (Windows Registry or injected ReadPuTTYFn)
	if resEnv.readPuTTYFn != nil {
		sessions, err := resEnv.readPuTTYFn()
		if err != nil {
			addWarning(warnPuTTYReadError)
		} else {
			found := convertPuTTYSessions(sessions, seq)
			seq += len(found)
			appendSource(SourcePuTTY, puttyOriginLabel, found)
		}
	}

	// 4. FinalShell (conn/*.json)
	{
		dirs := uniqueExistingDirs(
			joinIfBase(resEnv.localAppDataDir, "finalshell", "conn"),
			joinIfBase(resEnv.appDataDir, "finalshell", "conn"),
			joinIfBase(resEnv.homeDir, "Library", "FinalShell", "conn"),
			joinIfBase(resEnv.homeDir, ".finalshell", "conn"),
			joinIfBase(resEnv.homeDir, "finalshell", "conn"),
		)
		files, firstDir := collectFilesWithExt(dirs, ".json")
		var found []Candidate
		for _, f := range files {
			cands, err := parseFinalShellFile(f, seq)
			if errors.Is(err, errOversizedFile) {
				addWarning(warnOversizedSkip)
				continue
			}
			if err == nil && len(cands) > 0 {
				found = append(found, cands...)
				seq += len(cands)
			}
		}
		appendSource(SourceFinalShell, firstDir, found)
	}

	// 5. Tabby (config.yaml)
	{
		files := uniqueExistingFiles(
			joinIfBase(resEnv.appDataDir, "tabby", "config.yaml"),
			joinIfBase(resEnv.homeDir, "Library", "Application Support", "tabby", "config.yaml"),
			joinIfBase(resEnv.homeDir, ".config", "tabby", "config.yaml"),
		)
		var found []Candidate
		var origin string
		for _, f := range files {
			cands, err := parseTabbyFile(f, seq)
			if errors.Is(err, errOversizedFile) {
				addWarning(warnOversizedSkip)
				continue
			}
			if err == nil && len(cands) > 0 {
				if origin == "" {
					origin = f
				}
				found = append(found, cands...)
				seq += len(cands)
			}
		}
		appendSource(SourceTabby, origin, found)
	}

	// 6. WindTerm (profiles/*/terminal/user.sessions)
	{
		files := expandFilePatterns(
			joinIfBase(resEnv.homeDir, ".wind", "profiles", "*", "terminal", "user.sessions"),
			joinIfBase(resEnv.appDataDir, "WindTerm", "profiles", "*", "terminal", "user.sessions"),
			joinIfBase(resEnv.localAppDataDir, "WindTerm", "profiles", "*", "terminal", "user.sessions"),
			joinIfBase(resEnv.documentsDir, "WindTerm", "profiles", "*", "terminal", "user.sessions"),
			joinIfBase(resEnv.homeDir, "WindTerm", "profiles", "*", "terminal", "user.sessions"),
			joinIfBase(resEnv.homeDir, "profiles", "*", "terminal", "user.sessions"),
		)
		var found []Candidate
		var origin string
		for _, f := range files {
			cands, err := parseWindTermFile(f, seq)
			if errors.Is(err, errOversizedFile) {
				addWarning(warnOversizedSkip)
				continue
			}
			if err == nil && len(cands) > 0 {
				if origin == "" {
					origin = f
				}
				found = append(found, cands...)
				seq += len(cands)
			}
		}
		appendSource(SourceWindTerm, origin, found)
	}

	// 7. SecureCRT (Sessions/**/*.ini)
	{
		dirs := uniqueExistingDirs(
			joinIfBase(resEnv.appDataDir, "VanDyke", "Config", "Sessions"),
			joinIfBase(resEnv.homeDir, "Library", "Application Support", "VanDyke", "SecureCRT", "Config", "Sessions"),
			joinIfBase(resEnv.appDataDir, "VanDyke", "SecureCRT", "Config", "Sessions"),
			joinIfBase(resEnv.homeDir, ".vandyke", "SecureCRT", "Config", "Sessions"),
			joinIfBase(resEnv.homeDir, ".config", "VanDyke", "SecureCRT", "Config", "Sessions"),
		)
		files, firstDir := collectFilesWithExt(dirs, ".ini")
		var found []Candidate
		for _, f := range files {
			if isSkippedSecureCRTFile(filepath.Base(f)) {
				continue
			}
			cands, err := parseSecureCRTFile(f, seq)
			if errors.Is(err, errOversizedFile) {
				addWarning(warnOversizedSkip)
				continue
			}
			if err == nil && len(cands) > 0 {
				found = append(found, cands...)
				seq += len(cands)
			}
		}
		appendSource(SourceSecureCRT, firstDir, found)
	}

	annotated := AnnotateConflicts(candidates, existing)
	return ScanResult{
		Sources:    sources,
		Candidates: annotated,
		Warnings:   warnings,
	}
}

// ParseFile sniffs and parses a user-selected configuration file (.xsh, MobaXterm.ini,
// FinalShell .json, Tabby .yaml/.yml, WindTerm .sessions, SecureCRT .ini, or OpenSSH config)
// and annotates conflicts/duplicates against existing hosts.
func ParseFile(path string, existing []core.HostEntry) (ScanResult, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath == "" {
		return ScanResult{}, errors.New(errMsgFileNotFound)
	}

	content, err := readBoundedTextFile(cleanPath)
	if err != nil {
		return ScanResult{}, err
	}

	base := filepath.Base(cleanPath)
	ext := strings.ToLower(filepath.Ext(base))
	originName := strings.TrimSuffix(base, filepath.Ext(base))

	var (
		sourceID   SourceID
		candidates []Candidate
		recognized bool
	)

	switch {
	case isSkippedSecureCRTFile(base):
		sourceID = SourceSecureCRT
		recognized = true

	case looksLikeSecureCRT(base, content):
		sourceID = SourceSecureCRT
		candidates = parseSecureCRTContent(content, originName, cleanPath, 0)
		recognized = true

	case looksLikeMobaXterm(base, content):
		sourceID = SourceMobaXterm
		candidates = parseMobaXtermContent(content, cleanPath, 0)
		recognized = true

	case looksLikeXshell(ext, content):
		sourceID = SourceXshell
		candidates = parseXshellContent(content, originName, cleanPath, 0)
		recognized = true
	}

	if !recognized && (looksLikeWindTerm(ext, base, content) || strings.HasPrefix(strings.TrimSpace(content), "{") || strings.HasPrefix(strings.TrimSpace(content), "[")) {
		isExplicitSessions := ext == ".sessions" || strings.EqualFold(base, "user.sessions")
		if cands, ok := parseWindTermContent(content, cleanPath, isExplicitSessions, 0); ok {
			sourceID = SourceWindTerm
			candidates = cands
			recognized = true
		}
	}
	if !recognized && looksLikeFinalShell(ext, content) {
		sourceID = SourceFinalShell
		candidates = parseFinalShellContent(content, originName, cleanPath, 0)
		recognized = true
	}
	if !recognized && looksLikeTabby(ext, content) {
		if cands, ok := parseTabbyContent(content, cleanPath, 0); ok {
			sourceID = SourceTabby
			candidates = cands
			recognized = true
		}
	}
	if !recognized && looksLikeOpenSSH(content) {
		sourceID = SourceOpenSSH
		candidates = parseOpenSSHContent(content, cleanPath, 0)
		recognized = true
	}

	if !recognized {
		return ScanResult{}, errors.New(errMsgUnknownFormat)
	}

	annotated := AnnotateConflicts(candidates, existing)
	var sources []SourceSummary
	if len(annotated) > 0 {
		sources = []SourceSummary{
			{
				ID:     sourceID,
				Name:   SourceDisplayName(sourceID),
				Count:  len(annotated),
				Origin: cleanPath,
			},
		}
	}

	return ScanResult{
		Sources:    sources,
		Candidates: annotated,
	}, nil
}

func joinIfBase(base string, elems ...string) string {
	if strings.TrimSpace(base) == "" {
		return ""
	}
	parts := make([]string, 0, 1+len(elems))
	parts = append(parts, base)
	parts = append(parts, elems...)
	return filepath.Join(parts...)
}

func canonicalFileKey(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(abs)
}

func uniqueExistingFiles(paths ...string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, p := range paths {
		if p == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		key := canonicalFileKey(p)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

func uniqueExistingDirs(paths ...string) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, p := range paths {
		if p == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || !fi.IsDir() {
			continue
		}
		key := canonicalFileKey(p)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

func expandDirPatterns(patterns ...string) []string {
	var matched []string
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if strings.ContainsAny(pat, "*?[") {
			hits, err := filepath.Glob(pat)
			if err == nil {
				sort.Strings(hits)
				matched = append(matched, hits...)
			}
			continue
		}
		matched = append(matched, pat)
	}
	return uniqueExistingDirs(matched...)
}

func expandFilePatterns(patterns ...string) []string {
	var matched []string
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if strings.ContainsAny(pat, "*?[") {
			hits, err := filepath.Glob(pat)
			if err == nil {
				sort.Strings(hits)
				matched = append(matched, hits...)
			}
			continue
		}
		matched = append(matched, pat)
	}
	return uniqueExistingFiles(matched...)
}

func collectFilesWithExt(dirs []string, lowerExt string) (files []string, firstDir string) {
	seen := make(map[string]struct{})
	for _, root := range dirs {
		rootSlashCount := strings.Count(filepath.Clean(root), string(filepath.Separator))
		count := 0
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				depth := strings.Count(filepath.Clean(p), string(filepath.Separator)) - rootSlashCount
				if depth > maxScanWalkDepth {
					return filepath.SkipDir
				}
				return nil
			}
			if count >= maxScanFilesPerDir {
				return filepath.SkipAll
			}
			if !strings.EqualFold(filepath.Ext(d.Name()), lowerExt) {
				return nil
			}
			key := canonicalFileKey(p)
			if _, dup := seen[key]; dup {
				return nil
			}
			seen[key] = struct{}{}
			if firstDir == "" {
				firstDir = root
			}
			files = append(files, p)
			count++
			return nil
		})
	}
	return files, firstDir
}
