package openssh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"ssh-continue/internal/core"
)

const (
	// macOS sockaddr_un.sun_path is 104 bytes (103 usable chars before NUL).
	// Keep allocated socket paths strictly <= 100 bytes.
	maxControlSocketPathLen = 100
)

var (
	_ core.Backend = (*Backend)(nil)

	pidPattern = regexp.MustCompile(`pid=(\d+)`)
)

// Options configures the OpenSSH ControlMaster backend.
type Options struct {
	SSHBinary           string
	ControlDir          string
	ConfigFile          string
	AskpassExec         string
	ReadyPollInterval   time.Duration
	CheckTimeout        time.Duration
	ServerAliveInterval int
	ServerAliveCountMax int
}

type managedMaster struct {
	alias        string
	host         core.HostEntry
	controlPath  string
	expandedPath string
	cmd          *exec.Cmd
	pid          int
	adopted      bool
	connectedAt  time.Time
	done         chan struct{}
}

// Backend implements core.Backend using OpenSSH ControlMaster (`ssh -MN`) and
// a self-executing SSH_ASKPASS local Unix domain socket IPC bridge.
type Backend struct {
	opts    Options
	mu      sync.RWMutex
	masters map[string]*managedMaster
}

// NewBackend creates a new OpenSSH ControlMaster backend.
func NewBackend(opts Options) *Backend {
	if opts.SSHBinary == "" {
		opts.SSHBinary = "ssh"
	}
	if opts.ReadyPollInterval <= 0 {
		opts.ReadyPollInterval = 120 * time.Millisecond
	}
	if opts.CheckTimeout <= 0 {
		opts.CheckTimeout = 3 * time.Second
	}
	if opts.ServerAliveInterval <= 0 {
		opts.ServerAliveInterval = 30
	}
	if opts.ServerAliveCountMax <= 0 {
		opts.ServerAliveCountMax = 3
	}
	return &Backend{
		opts:    opts,
		masters: make(map[string]*managedMaster),
	}
}

// Name returns the backend identifier ("openssh").
func (b *Backend) Name() string {
	return "openssh"
}

// ControlPath resolves the ControlMaster socket path for host.
// It honors host.ControlPath when set (and not "none"); otherwise it allocates a
// short user/host/port-segmented path under ~/.ssh/cm/ (0700) guaranteed below
// macOS's 104-byte sun_path limit.
func (b *Backend) ControlPath(host core.HostEntry) (string, error) {
	home := currentHomeDir()
	rawCP := strings.TrimSpace(host.ControlPath)
	if rawCP != "" && !strings.EqualFold(rawCP, "none") {
		cp := expandTildePath(rawCP, home)
		parent := filepath.Dir(cp)
		if parent != "" && parent != "." && !strings.Contains(parent, "%") {
			if err := ensurePrivateDir(parent); err != nil {
				return "", err
			}
		}
		return cp, nil
	}

	baseDir := strings.TrimSpace(b.opts.ControlDir)
	if baseDir != "" {
		baseDir = expandTildePath(baseDir, home)
	} else if home != "" {
		baseDir = filepath.Join(home, ".ssh", "cm")
	} else {
		baseDir = filepath.Join(os.TempDir(), "sc-cm")
	}

	sockName := hashedSocketFilename(host)
	candidate := filepath.Join(baseDir, sockName)

	if len(candidate) > maxControlSocketPathLen {
		fallbackDir := shortFallbackControlDir()
		if err := ensurePrivateDir(fallbackDir); err != nil {
			return "", err
		}
		candidate = filepath.Join(fallbackDir, sockName)
		if len(candidate) > maxControlSocketPathLen {
			return "", fmt.Errorf("allocated ControlPath %q exceeds Unix socket length limit", candidate)
		}
		return candidate, nil
	}

	if err := ensurePrivateDir(baseDir); err != nil {
		return "", err
	}
	return candidate, nil
}

func hashedSocketFilename(host core.HostEntry) string {
	effUser := strings.TrimSpace(host.User)
	if effUser == "" {
		effUser = currentUsername()
	}
	effHost := strings.ToLower(strings.TrimSpace(host.EffectiveHostName()))
	effPort := strconv.Itoa(host.EffectivePort())
	proxyJump := strings.TrimSpace(host.ProxyJump)
	proxyCmd := strings.TrimSpace(host.ProxyCommand)

	var keyBuf bytes.Buffer
	keyBuf.WriteString(effUser)
	keyBuf.WriteByte(0)
	keyBuf.WriteString(effHost)
	keyBuf.WriteByte(0)
	keyBuf.WriteString(effPort)
	if proxyJump != "" || proxyCmd != "" {
		keyBuf.WriteByte(0)
		keyBuf.WriteString(proxyJump)
		keyBuf.WriteByte(0)
		keyBuf.WriteString(proxyCmd)
	}

	sum := sha256.Sum256(keyBuf.Bytes())
	return "sc-" + hex.EncodeToString(sum[:8])
}

func shortFallbackControlDir() string {
	uid := os.Getuid()
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = os.TempDir()
	} else if fi, err := os.Stat(base); err != nil || !fi.IsDir() {
		base = os.TempDir()
	}
	if uid >= 0 {
		return filepath.Join(base, fmt.Sprintf("sc-cm-%d", uid))
	}
	return filepath.Join(base, "sc-cm")
}

// Connect establishes or adopts an OpenSSH ControlMaster connection for host.
func (b *Backend) Connect(
	ctx context.Context,
	host core.HostEntry,
	prompter core.AuthPrompter,
	creds core.CredStore,
) error {
	target, targetFlags, err := buildTargetAndFlags(host)
	if err != nil {
		return err
	}

	controlPath, err := b.ControlPath(host)
	if err != nil {
		return err
	}
	expandedPath := expandControlPathTokens(controlPath, host)

	// 1. Adopt an already-live master if `ssh -O check` already succeeds.
	if pid, ok := b.probeControlSocket(ctx, controlPath, targetFlags, target); ok {
		b.recordMaster(&managedMaster{
			alias:        host.Alias,
			host:         host,
			controlPath:  controlPath,
			expandedPath: expandedPath,
			pid:          pid,
			adopted:      true,
			connectedAt:  time.Now(),
		})
		return nil
	}

	// 2. Clean up any stale socket left over from a dead master before spawning ssh -MN.
	removeDeadSocketFile(expandedPath)

	// 3. Start per-attempt self-executing SSH_ASKPASS IPC server.
	askpassExec := b.opts.AskpassExec
	if askpassExec == "" {
		exe, exeErr := os.Executable()
		if exeErr != nil {
			return fmt.Errorf("resolve executable for SSH_ASKPASS: %w", exeErr)
		}
		askpassExec = exe
	}

	askpassSrv, err := startAskpassServer(ctx, host.Alias, prompter, creds, time.Now)
	if err != nil {
		return err
	}
	defer askpassSrv.Close()

	// 4. Spawn managed `ssh -MN` child process (without -f and with ControlPersist=no,
	//    so ssh never detaches into a background fork and we monitor live exit & stderr).
	args := []string{
		"-M", "-N",
		"-o", "ControlMaster=yes",
		"-o", "ControlPersist=no",
		"-o", "ExitOnForwardFailure=yes",
		"-o", fmt.Sprintf("ServerAliveInterval=%d", b.opts.ServerAliveInterval),
		"-o", fmt.Sprintf("ServerAliveCountMax=%d", b.opts.ServerAliveCountMax),
		"-o", fmt.Sprintf("ControlPath=%s", controlPath),
	}
	if b.opts.ConfigFile != "" {
		args = append(args, "-F", b.opts.ConfigFile)
	}
	args = append(args, targetFlags...)
	args = append(args, "--", target)

	cmd := exec.Command(b.opts.SSHBinary, args...)
	configureChildProc(cmd)
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Env = buildAskpassEnv(os.Environ(), askpassExec, askpassSrv.sockPath, askpassSrv.token)

	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("open ssh stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start ssh master: %w", err)
	}

	var (
		stderrMu     sync.Mutex
		recentStderr []string
		seenURLs     = make(map[string]struct{})
		connecting   sync.Mutex
		isConnecting = true
		waitErr      error
		done         = make(chan struct{})
	)

	setNotConnecting := func() {
		connecting.Lock()
		isConnecting = false
		connecting.Unlock()
	}

	go func() {
		scanStderrLines(stderrPipe, func(line string) {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				return
			}
			stderrMu.Lock()
			if len(recentStderr) >= 12 {
				recentStderr = recentStderr[1:]
			}
			recentStderr = append(recentStderr, trimmed)
			stderrMu.Unlock()

			if url := ExtractSSOURL(trimmed); url != "" {
				connecting.Lock()
				stillConnecting := isConnecting
				_, dup := seenURLs[url]
				if !dup {
					seenURLs[url] = struct{}{}
				}
				connecting.Unlock()

				if stillConnecting && !dup && prompter != nil {
					prompter.Notify(host.Alias, core.AuthBrowserURL, "请完成浏览器认证", url)
				}
			}
		})
		waitErr = cmd.Wait()
		close(done)
	}()

	defer setNotConnecting()

	// 5. Poll `ssh -S <path> -O check <target>` until ready, process exits, or ctx cancels.
	pollTimer := time.NewTimer(40 * time.Millisecond)
	defer pollTimer.Stop()

	for {
		select {
		case <-ctx.Done():
			terminateChild(cmd, done)
			removeDeadSocketFile(expandedPath)
			return ctx.Err()

		case <-done:
			// Check one final time in case an existing master took over cleanly.
			if pid, ok := b.probeControlSocket(context.Background(), controlPath, targetFlags, target); ok {
				b.recordMaster(&managedMaster{
					alias:        host.Alias,
					host:         host,
					controlPath:  controlPath,
					expandedPath: expandedPath,
					pid:          pid,
					adopted:      true,
					connectedAt:  time.Now(),
				})
				return nil
			}
			removeDeadSocketFile(expandedPath)
			if askpassSrv.WasUserCanceled() {
				return fmt.Errorf("已取消验证: %w", context.Canceled)
			}
			stderrMu.Lock()
			errDetail := formatSSHFailure(recentStderr, waitErr)
			stderrMu.Unlock()
			return errors.New(errDetail)

		case <-pollTimer.C:
			if pid, ok := b.probeControlSocket(ctx, controlPath, targetFlags, target); ok {
				if pid <= 0 && cmd.Process != nil {
					pid = cmd.Process.Pid
				}
				entry := &managedMaster{
					alias:        host.Alias,
					host:         host,
					controlPath:  controlPath,
					expandedPath: expandedPath,
					cmd:          cmd,
					pid:          pid,
					connectedAt:  time.Now(),
					done:         done,
				}
				b.recordMaster(entry)
				go b.watchMasterExit(host.Alias, entry)
				return nil
			}
			pollTimer.Reset(b.opts.ReadyPollInterval)
		}
	}
}

// Check verifies whether the OpenSSH ControlMaster socket for host is currently active.
func (b *Backend) Check(ctx context.Context, host core.HostEntry) (core.ConnStatus, error) {
	baseStatus := core.ConnStatus{
		Alias:   host.Alias,
		State:   core.StateDisconnected,
		Backend: b.Name(),
	}

	target, targetFlags, err := buildTargetAndFlags(host)
	if err != nil {
		return baseStatus, err
	}

	controlPath, err := b.ControlPath(host)
	if err != nil {
		return baseStatus, err
	}
	expandedPath := expandControlPathTokens(controlPath, host)
	baseStatus.ControlPath = expandedPath

	pid, ok := b.probeControlSocket(ctx, controlPath, targetFlags, target)
	if !ok {
		return baseStatus, nil
	}

	var connectedAt time.Time
	b.mu.RLock()
	if tracked, exists := b.masters[host.Alias]; exists {
		if pid <= 0 {
			pid = tracked.pid
		}
		connectedAt = tracked.connectedAt
	}
	b.mu.RUnlock()

	return core.ConnStatus{
		Alias:       host.Alias,
		State:       core.StateConnected,
		Backend:     b.Name(),
		ControlPath: expandedPath,
		ConnectedAt: connectedAt,
		PID:         pid,
	}, nil
}

// Disconnect exits the OpenSSH ControlMaster, terminates any managed child process,
// and removes any dead socket file.
func (b *Backend) Disconnect(ctx context.Context, host core.HostEntry) error {
	b.mu.Lock()
	tracked := b.masters[host.Alias]
	delete(b.masters, host.Alias)
	b.mu.Unlock()

	effectiveHost := host
	if tracked != nil && effectiveHost.HostName == "" && effectiveHost.ControlPath == "" {
		effectiveHost = tracked.host
	}

	var controlPath, expandedPath string
	if tracked != nil && tracked.controlPath != "" {
		controlPath = tracked.controlPath
		expandedPath = tracked.expandedPath
	} else if cp, err := b.ControlPath(effectiveHost); err == nil {
		controlPath = cp
		expandedPath = expandControlPathTokens(cp, effectiveHost)
	}

	if controlPath != "" {
		if target, targetFlags, err := buildTargetAndFlags(effectiveHost); err == nil {
			b.sendControlExit(ctx, controlPath, targetFlags, target)
		}
	}

	if tracked != nil && tracked.cmd != nil {
		terminateChild(tracked.cmd, tracked.done)
	}

	if expandedPath != "" {
		removeDeadSocketFile(expandedPath)
	}
	return nil
}

// CloseAll disconnects and terminates all tracked ControlMaster connections.
func (b *Backend) CloseAll(ctx context.Context) error {
	b.mu.Lock()
	entries := make([]*managedMaster, 0, len(b.masters))
	for _, m := range b.masters {
		entries = append(entries, m)
	}
	b.masters = make(map[string]*managedMaster)
	b.mu.Unlock()

	var wg sync.WaitGroup
	for _, entry := range entries {
		entry := entry
		wg.Add(1)
		go func() {
			defer wg.Done()
			if target, targetFlags, err := buildTargetAndFlags(entry.host); err == nil && entry.controlPath != "" {
				b.sendControlExit(ctx, entry.controlPath, targetFlags, target)
			}
			if entry.cmd != nil {
				terminateChild(entry.cmd, entry.done)
			}
			if entry.expandedPath != "" {
				removeDeadSocketFile(entry.expandedPath)
			}
		}()
	}
	wg.Wait()
	return nil
}

func (b *Backend) recordMaster(m *managedMaster) {
	b.mu.Lock()
	prev := b.masters[m.alias]
	b.masters[m.alias] = m
	b.mu.Unlock()

	if prev != nil && prev != m && prev.cmd != nil && prev.cmd != m.cmd {
		terminateChild(prev.cmd, prev.done)
	}
}

func (b *Backend) watchMasterExit(alias string, entry *managedMaster) {
	if entry.done == nil {
		return
	}
	<-entry.done
	b.mu.Lock()
	if cur, ok := b.masters[alias]; ok && cur == entry {
		delete(b.masters, alias)
	}
	b.mu.Unlock()
}

func (b *Backend) probeControlSocket(
	ctx context.Context,
	controlPath string,
	targetFlags []string,
	target string,
) (int, bool) {
	probeCtx, cancel := context.WithTimeout(ctx, b.opts.CheckTimeout)
	defer cancel()

	args := []string{"-S", controlPath, "-O", "check"}
	if b.opts.ConfigFile != "" {
		args = append(args, "-F", b.opts.ConfigFile)
	}
	args = append(args, targetFlags...)
	args = append(args, "--", target)

	cmd := exec.CommandContext(probeCtx, b.opts.SSHBinary, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, false
	}
	pid := parseMasterPID(string(out))
	return pid, true
}

func (b *Backend) sendControlExit(
	ctx context.Context,
	controlPath string,
	targetFlags []string,
	target string,
) {
	exitCtx, cancel := context.WithTimeout(ctx, b.opts.CheckTimeout)
	defer cancel()

	args := []string{"-S", controlPath, "-O", "exit"}
	if b.opts.ConfigFile != "" {
		args = append(args, "-F", b.opts.ConfigFile)
	}
	args = append(args, targetFlags...)
	args = append(args, "--", target)

	cmd := exec.CommandContext(exitCtx, b.opts.SSHBinary, args...)
	_ = cmd.Run()
}

func parseMasterPID(output string) int {
	m := pidPattern.FindStringSubmatch(output)
	if len(m) < 2 {
		return 0
	}
	pid, err := strconv.Atoi(m[1])
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

func buildTargetAndFlags(host core.HostEntry) (string, []string, error) {
	if host.Source == "adhoc" {
		target := strings.TrimSpace(host.EffectiveHostName())
		if err := validateSSHToken(target, "hostname"); err != nil {
			return "", nil, err
		}
		var flags []string
		if u := strings.TrimSpace(host.User); u != "" {
			if err := validateSSHToken(u, "user"); err != nil {
				return "", nil, err
			}
			flags = append(flags, "-l", u)
		}
		if p := host.EffectivePort(); p > 0 {
			flags = append(flags, "-p", strconv.Itoa(p))
		}
		return target, flags, nil
	}

	target := strings.TrimSpace(host.Alias)
	if target == "" {
		target = strings.TrimSpace(host.EffectiveHostName())
	}
	if err := validateSSHToken(target, "host alias"); err != nil {
		return "", nil, err
	}
	var flags []string
	if host.Source == "managed" {
		if u := strings.TrimSpace(host.User); u != "" {
			if err := validateSSHToken(u, "user"); err != nil {
				return "", nil, err
			}
			flags = append(flags, "-l", u)
		}
	}
	return target, flags, nil
}

func validateSSHToken(val, label string) error {
	if val == "" {
		return fmt.Errorf("empty %s", label)
	}
	if strings.HasPrefix(val, "-") {
		return fmt.Errorf("invalid %s %q: must not start with '-'", label, val)
	}
	if strings.ContainsAny(val, " \t\r\n\x00") {
		return fmt.Errorf("invalid %s %q: contains whitespace or control characters", label, val)
	}
	return nil
}

func buildAskpassEnv(base []string, askpassExec, sockPath, token string) []string {
	filtered := make([]string, 0, len(base)+6)
	for _, kv := range base {
		switch {
		case strings.HasPrefix(kv, "SSH_ASKPASS="),
			strings.HasPrefix(kv, "SSH_ASKPASS_REQUIRE="),
			strings.HasPrefix(kv, EnvAskpassMode+"="),
			strings.HasPrefix(kv, EnvAskpassSock+"="),
			strings.HasPrefix(kv, EnvAskpassToken+"="),
			strings.HasPrefix(kv, "DISPLAY="):
			continue
		default:
			filtered = append(filtered, kv)
		}
	}
	filtered = append(filtered,
		"SSH_ASKPASS="+askpassExec,
		"SSH_ASKPASS_REQUIRE=force",
		EnvAskpassMode+"=1",
		EnvAskpassSock+"="+sockPath,
		EnvAskpassToken+"="+token,
		"DISPLAY=:0",
	)
	return filtered
}

func terminateChild(cmd *exec.Cmd, done chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if done != nil {
		select {
		case <-done:
			return
		default:
		}
	}

	_ = signalTerminate(cmd.Process)

	if done != nil {
		select {
		case <-done:
			return
		case <-time.After(350 * time.Millisecond):
		}
	}

	_ = cmd.Process.Kill()
	if done != nil {
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func removeDeadSocketFile(path string) {
	if path == "" || strings.Contains(path, "%") {
		return
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return
	}
	if fi.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
}

func expandControlPathTokens(cp string, host core.HostEntry) string {
	if !strings.Contains(cp, "%") {
		return cp
	}
	effUser := strings.TrimSpace(host.User)
	if effUser == "" {
		effUser = currentUsername()
	}
	effHost := host.EffectiveHostName()
	effPort := strconv.Itoa(host.EffectivePort())
	alias := host.Alias
	if alias == "" {
		alias = effHost
	}

	var b strings.Builder
	b.Grow(len(cp) + 32)
	for i := 0; i < len(cp); i++ {
		if cp[i] == '%' && i+1 < len(cp) {
			switch cp[i+1] {
			case 'h':
				b.WriteString(effHost)
				i++
				continue
			case 'p':
				b.WriteString(effPort)
				i++
				continue
			case 'r':
				b.WriteString(effUser)
				i++
				continue
			case 'n':
				b.WriteString(alias)
				i++
				continue
			case '%':
				b.WriteByte('%')
				i++
				continue
			}
		}
		b.WriteByte(cp[i])
	}
	return b.String()
}

func scanStderrLines(r io.Reader, onLine func(string)) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	scanner.Split(splitCRLF)
	for scanner.Scan() {
		onLine(scanner.Text())
	}
}

// splitCRLF splits lines on either '\n' or '\r' so SSH banners using CR still stream immediately.
func splitCRLF(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	for i, b := range data {
		if b == '\n' {
			return i + 1, data[:i], nil
		}
		if b == '\r' {
			if i+1 < len(data) && data[i+1] == '\n' {
				return i + 2, data[:i], nil
			}
			if !atEOF && i+1 == len(data) {
				// Wait for potential '\n' following '\r'.
				return 0, nil, nil
			}
			return i + 1, data[:i], nil
		}
	}
	if atEOF {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func formatSSHFailure(stderrLines []string, waitErr error) string {
	var keyErr string
	var lastErr string
	for _, line := range stderrLines {
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "warning: permanently added") {
			continue
		}
		if strings.Contains(lower, "identity file") && strings.Contains(lower, "not accessible") ||
			strings.Contains(lower, "no such identity") ||
			strings.Contains(lower, "permissions") && strings.Contains(lower, "too open") ||
			strings.Contains(lower, "invalid format") {
			if keyErr == "" {
				keyErr = line
			}
		}
		lastErr = line
	}
	if keyErr != "" && lastErr != "" && keyErr != lastErr {
		return keyErr + "; " + lastErr
	}
	if lastErr != "" {
		return lastErr
	}
	if keyErr != "" {
		return keyErr
	}
	if len(stderrLines) > 0 {
		return stderrLines[len(stderrLines)-1]
	}
	if waitErr != nil {
		return fmt.Sprintf("ssh 连接失败: %v", waitErr)
	}
	return "ssh 连接失败"
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func expandTildePath(p, home string) string {
	if home == "" || !strings.HasPrefix(p, "~") {
		return p
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		return filepath.Join(home, p[2:])
	}
	return p
}

func currentHomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return os.Getenv("USERPROFILE")
}

func currentUsername() string {
	if u, err := user.Current(); err == nil && u != nil && u.Username != "" {
		return u.Username
	}
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	if u := os.Getenv("USERNAME"); u != "" {
		return u
	}
	return "default"
}
