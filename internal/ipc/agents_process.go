package ipc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	errMsgCLINotFound           = "未找到 ressh 可执行文件，请检查安装目录"
	errMsgPathFixUnsupported   = "当前环境不支持自动修复 PATH"
	errMsgCLIRestartUnsupported = "该终端工具不支持自动重启，请在终端中重开会话"
	errMsgAgentNotRunning      = "未检测到运行中的进程"
	errMsgRestartUnsupported   = "当前环境不支持自动重启应用"
	errMsgRestartCloseTimeout  = "未自动关闭，请先保存更改并手动重启"
)

// EnsureCLIInUserPath locates the directory containing ressh (typically $INSTDIR\bin)
// and ensures it is present in the persisted user PATH and current process PATH.
func EnsureCLIInUserPath(env AgentEnv) (string, error) {
	res, err := resolveAgentEnv(env)
	if err != nil {
		return "", err
	}
	cliDir, err := locateCLIDir(res)
	if err != nil {
		return "", err
	}
	if env.EnsureUserPathFn != nil {
		if err := env.EnsureUserPathFn(cliDir); err != nil {
			return "", err
		}
		return cliDir, nil
	}
	if err := ensureUserPathOS(cliDir); err != nil {
		return "", err
	}
	return cliDir, nil
}

// RestartAgent gracefully closes a running desktop IDE agent via WM_CLOSE (never
// force-killing) and relaunches it with a fresh merged PATH environment block.
// CLI agents (codex, claude) are explicitly rejected with a terminal-reopen hint.
func RestartAgent(ctx context.Context, env AgentEnv, id string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	spec, ok := findAgentSpec(id)
	if !ok {
		return fmt.Errorf("unknown agent id %q", id)
	}
	if !spec.canRestart {
		return errors.New(errMsgCLIRestartUnsupported)
	}
	res, err := resolveAgentEnv(env)
	if err != nil {
		return err
	}
	procs := snapshotRunningAgents(res)
	info := procs[spec.id]
	if !info.Running {
		return errors.New(errMsgAgentNotRunning)
	}
	if env.RestartAgentFn != nil {
		return env.RestartAgentFn(ctx, spec.id, info.ExecPath)
	}
	return restartAgentOS(ctx, info)
}

func snapshotRunningAgents(res resolvedAgentEnv) map[string]RunningAgentInfo {
	if res.detectProcesses == nil {
		return map[string]RunningAgentInfo{}
	}
	procs := res.detectProcesses()
	if procs == nil {
		return map[string]RunningAgentInfo{}
	}
	return procs
}

func locateCLIDir(res resolvedAgentEnv) (string, error) {
	// 1. Subdirectory bin under ExecDir ($INSTDIR\bin\ressh.exe) — highest priority.
	if res.execDir != "" {
		if p := findCLIBinaryInDir(filepath.Join(res.execDir, "bin"), res.selfGUIExe); p != "" {
			return cleanResolvedCLIDir(filepath.Dir(p)), nil
		}
		// 2. Sibling binary in ExecDir (excluding GUI ReSSH.exe / os.Executable()).
		if p := findCLIBinaryInDir(res.execDir, res.selfGUIExe); p != "" {
			return cleanResolvedCLIDir(filepath.Dir(p)), nil
		}
	}

	// 3. Default Windows CLI bin directory (%LOCALAPPDATA%\Programs\ReSSH\bin\ressh.exe).
	for _, d := range candidateDefaultCLIBinDirs(res) {
		if p := findCLIBinaryInDir(d, res.selfGUIExe); p != "" {
			return cleanResolvedCLIDir(filepath.Dir(p)), nil
		}
	}

	// 4. Current process PATH / custom LookPath or persisted registry PATH.
	if res.hasCustomLook {
		if p := findCLIExecutable(res.lookPath, res.selfGUIExe); p != "" {
			return cleanResolvedCLIDir(filepath.Dir(p)), nil
		}
	} else if p := lookCLIInDirs(res.pathEnv, res.selfGUIExe); p != "" {
		return cleanResolvedCLIDir(filepath.Dir(p)), nil
	}
	if res.registryPathEnv != "" {
		if p := lookCLIInDirs(res.registryPathEnv, res.selfGUIExe); p != "" {
			return cleanResolvedCLIDir(filepath.Dir(p)), nil
		}
	}
	if res.allowOSLookPath {
		if p := findCLIExecutable(systemLookPath, res.selfGUIExe); p != "" {
			return cleanResolvedCLIDir(filepath.Dir(p)), nil
		}
	}

	return "", errors.New(errMsgCLINotFound)
}

func cleanResolvedCLIDir(dir string) string {
	cleaned := filepath.Clean(strings.TrimSpace(dir))
	if abs, err := filepath.Abs(cleaned); err == nil && abs != "" {
		return abs
	}
	return cleaned
}

// processSnapshotEntry represents one live OS process entry collected during a
// process snapshot before grouping into supported AI agents.
type processSnapshotEntry struct {
	PID         uint32
	ParentPID   uint32
	ExeName     string
	FullPath    string
	CommandLine string
}

func isCandidateProcessExeName(exeName string) bool {
	if matchDesktopOrNativeCLIExe(exeName) != "" {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(exeName), "node.exe")
}

func matchDesktopOrNativeCLIExe(exeName string) string {
	switch strings.ToLower(strings.TrimSpace(exeName)) {
	case "antigravity.exe":
		return AgentAntigravity
	case "cursor.exe":
		return AgentCursor
	case "workbuddy.exe":
		return AgentWorkBuddy
	case "trae.exe", "trae cn.exe":
		return AgentTrae
	case "qoder.exe":
		return AgentQoder
	case "codex.exe":
		return AgentCodex
	case "claude.exe":
		return AgentClaude
	default:
		return ""
	}
}

func aggregateRunningAgents(entries []processSnapshotEntry) map[string]RunningAgentInfo {
	if len(entries) == 0 {
		return map[string]RunningAgentInfo{}
	}

	type matchedProc struct {
		entry processSnapshotEntry
	}
	grouped := make(map[string][]matchedProc)
	for _, e := range entries {
		agentID := matchDesktopOrNativeCLIExe(e.ExeName)
		if agentID == "" && strings.EqualFold(strings.TrimSpace(e.ExeName), "node.exe") {
			agentID = matchNodeAgentCommandLine(e.CommandLine)
		}
		if agentID == "" {
			continue
		}
		grouped[agentID] = append(grouped[agentID], matchedProc{entry: e})
	}

	out := make(map[string]RunningAgentInfo, len(grouped))
	for agentID, list := range grouped {
		pidSet := make(map[uint32]struct{}, len(list))
		pids := make([]uint32, 0, len(list))
		for _, item := range list {
			if item.entry.PID == 0 {
				continue
			}
			if _, dup := pidSet[item.entry.PID]; dup {
				continue
			}
			pidSet[item.entry.PID] = struct{}{}
			pids = append(pids, item.entry.PID)
		}

		// Prefer the executable path of a top-level root process (whose ParentPID
		// is not another process of the same agent group, e.g. Electron main process).
		execPath := ""
		for _, item := range list {
			fp := strings.TrimSpace(item.entry.FullPath)
			if fp == "" {
				continue
			}
			if _, parentInGroup := pidSet[item.entry.ParentPID]; !parentInGroup {
				execPath = fp
				break
			}
		}
		if execPath == "" {
			for _, item := range list {
				if fp := strings.TrimSpace(item.entry.FullPath); fp != "" {
					execPath = fp
					break
				}
			}
		}

		out[agentID] = RunningAgentInfo{
			Running:  true,
			ExecPath: execPath,
			PIDs:     pids,
		}
	}
	return out
}

// matchNodeAgentCommandLine inspects a node.exe PEB command line and matches
// ONLY when the script entry argument itself belongs to Codex or Claude Code,
// avoiding false positives on ordinary user Node.js apps or flags.
func matchNodeAgentCommandLine(cmdLine string) string {
	args := splitWindowsCommandLine(cmdLine)
	if len(args) < 2 {
		return ""
	}

	// Token 0 must be node / node.exe.
	exeBase := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(args[0]), `\`, "/")))
	if exeBase != "node" && exeBase != "node.exe" {
		return ""
	}

	scriptArg := extractNodeScriptEntryArg(args[1:])
	if scriptArg == "" {
		return ""
	}

	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(scriptArg), `\`, "/"))
	norm = strings.TrimRight(norm, "/")
	if norm == "" {
		return ""
	}

	if strings.Contains(norm, "/@openai/codex/") || strings.HasSuffix(norm, "/@openai/codex") {
		return AgentCodex
	}
	if strings.Contains(norm, "/@anthropic-ai/claude-code/") || strings.HasSuffix(norm, "/@anthropic-ai/claude-code") {
		return AgentClaude
	}

	switch path.Base(norm) {
	case "codex", "codex.js", "codex.mjs", "codex.cjs":
		return AgentCodex
	case "claude", "claude.js", "claude.mjs", "claude.cjs",
		"claude-code", "claude-code.js", "claude-code.mjs", "claude-code.cjs":
		return AgentClaude
	default:
		return ""
	}
}

func extractNodeScriptEntryArg(args []string) string {
	for i := 0; i < len(args); i++ {
		tok := strings.TrimSpace(args[i])
		if tok == "" {
			continue
		}
		if tok == "--" {
			if i+1 < len(args) {
				return strings.TrimSpace(args[i+1])
			}
			return ""
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			if tok == "-" {
				return ""
			}
			return tok
		}

		// Inline eval / print / interactive REPL flags mean there is no script file entry.
		switch {
		case tok == "-e" || tok == "--eval" || strings.HasPrefix(tok, "--eval="),
			tok == "-p" || tok == "--print" || strings.HasPrefix(tok, "--print="),
			tok == "-i" || tok == "--interactive":
			return ""
		}

		// Node runtime options that consume the next argument token when not using --opt=val.
		switch tok {
		case "-r", "--require",
			"--import",
			"--loader", "--experimental-loader",
			"-C", "--conditions",
			"--input-type",
			"--env-file", "--env-file-if-exists",
			"--inspect-port",
			"--title",
			"--redirect-warnings",
			"--diagnostic-dir",
			"--heapsnapshot-signal",
			"--openssl-config",
			"--tls-cipher-list":
			i++
		}
	}
	return ""
}

// splitWindowsCommandLine tokenizes a Win32 command line following CommandLineToArgvW
// quoting/backslash rules so Windows path separators ('\') are preserved verbatim.
func splitWindowsCommandLine(cmdLine string) []string {
	s := strings.TrimSpace(cmdLine)
	if s == "" {
		return nil
	}

	var args []string
	var cur strings.Builder
	inQuotes := false
	hasToken := false

	for i := 0; i < len(s); {
		ch := s[i]
		switch {
		case ch == '\\':
			bsCount := 0
			for i < len(s) && s[i] == '\\' {
				bsCount++
				i++
			}
			if i < len(s) && s[i] == '"' {
				for range bsCount / 2 {
					cur.WriteByte('\\')
				}
				if bsCount%2 == 0 {
					inQuotes = !inQuotes
					hasToken = true
				} else {
					cur.WriteByte('"')
					hasToken = true
				}
				i++
			} else {
				for range bsCount {
					cur.WriteByte('\\')
				}
				hasToken = true
			}

		case ch == '"':
			if inQuotes && i+1 < len(s) && s[i+1] == '"' {
				cur.WriteByte('"')
				hasToken = true
				i += 2
				continue
			}
			inQuotes = !inQuotes
			hasToken = true
			i++

		case (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') && !inQuotes:
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
			for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n') {
				i++
			}

		default:
			cur.WriteByte(ch)
			hasToken = true
			i++
		}
	}
	if hasToken {
		args = append(args, cur.String())
	}
	return args
}

func validateRestartExecPath(execPath string) (string, error) {
	p := strings.TrimSpace(execPath)
	if p == "" || strings.ContainsRune(p, '\x00') {
		return "", errors.New("可执行文件路径无效")
	}
	if !filepath.IsAbs(p) {
		return "", errors.New("可执行文件路径必须为绝对路径")
	}
	clean := filepath.Clean(p)
	info, err := os.Stat(clean)
	if err != nil {
		return "", errors.New("未找到应用可执行文件")
	}
	if info.IsDir() {
		return "", errors.New("可执行文件路径无效")
	}
	return clean, nil
}

const (
	winRegTypeSZ       = uint32(1)
	winRegTypeExpandSZ = uint32(2)
)

// chooseRegistryPathValueType preserves REG_EXPAND_SZ by default (and whenever
// the value contains %VAR% placeholders), keeping REG_SZ only when an existing
// value was explicitly REG_SZ and contains no %VAR% references.
func chooseRegistryPathValueType(existingType uint32, existed bool, newValue string) uint32 {
	if !existed {
		return winRegTypeExpandSZ
	}
	if existingType == winRegTypeSZ && !strings.Contains(newValue, "%") {
		return winRegTypeSZ
	}
	return winRegTypeExpandSZ
}

// mergeWindowsPathValue appends targetDir to a raw HKCU\Environment Path string
// ONLY if targetDir is not already present (either literally or after %VAR% expansion),
// preserving all pre-existing raw %VAR% segments without truncation or rewrite.
func mergeWindowsPathValue(
	existingRaw string,
	targetDir string,
	envUpper map[string]string,
	osExpand func(string) string,
) (newRaw string, changed bool) {
	targetClean := cleanPathEntryMode(targetDir, true)
	if targetClean == "" {
		return existingRaw, false
	}

	if strings.TrimSpace(existingRaw) != "" {
		for _, seg := range strings.Split(existingRaw, ";") {
			if cleaned := cleanPathEntryMode(seg, true); cleaned != "" && strings.EqualFold(cleaned, targetClean) {
				return existingRaw, false
			}
		}
		expanded := buildWindowsSystemPath("", existingRaw, "", envUpper, osExpand)
		for _, entry := range splitPathEntriesMode(expanded, true) {
			if strings.EqualFold(entry, targetClean) {
				return existingRaw, false
			}
		}
		if runtime.GOOS == "windows" && dirInPathList(targetClean, expanded) {
			return existingRaw, false
		}
	}

	trimmed := strings.TrimRight(existingRaw, " \t;")
	if strings.TrimSpace(trimmed) == "" {
		return targetClean, true
	}
	return trimmed + ";" + targetClean, true
}

func appendDirToProcessPath(currentPath, targetDir string, winMode bool) (string, bool) {
	targetClean := cleanPathEntryMode(targetDir, winMode)
	if targetClean == "" {
		return currentPath, false
	}
	for _, entry := range splitPathEntriesMode(currentPath, winMode) {
		if entry == targetClean || (winMode && strings.EqualFold(entry, targetClean)) {
			return currentPath, false
		}
	}
	sep := ":"
	if winMode {
		sep = ";"
	}
	trimmed := strings.TrimRight(currentPath, " \t"+sep)
	if strings.TrimSpace(trimmed) == "" {
		return targetClean, true
	}
	return trimmed + sep + targetClean, true
}

// buildRefreshedProcessEnviron returns a copy of baseEnv with PATH replaced by
// freshPath (deduplicating any mixed-case Path/PATH entries while preserving key case).
func buildRefreshedProcessEnviron(baseEnv []string, freshPath string) []string {
	freshPath = strings.TrimSpace(freshPath)
	out := make([]string, 0, len(baseEnv)+1)
	replaced := false
	for _, kv := range baseEnv {
		if kv == "" {
			continue
		}
		// Keep special Windows per-drive working directory entries like "=C:=C:\..."
		if kv[0] == '=' {
			out = append(out, kv)
			continue
		}
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			out = append(out, kv)
			continue
		}
		key := kv[:idx]
		if strings.EqualFold(strings.TrimSpace(key), "PATH") {
			if !replaced {
				if freshPath != "" {
					out = append(out, key+"="+freshPath)
				} else {
					out = append(out, kv)
				}
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced && freshPath != "" {
		out = append(out, "Path="+freshPath)
	}
	return out
}
