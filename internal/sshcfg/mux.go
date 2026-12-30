package sshcfg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	muxSentinelBegin = "# >>> ssh-continue-mux >>>"
	muxSentinelEnd   = "# <<< ssh-continue-mux <<<"
	muxProbeHost     = "ssh-continue-probe.invalid"
	// macOS sockaddr_un.sun_path limit is 104 bytes; %C expands to 40 hex chars.
	maxControlDirWithHashToken = 58
)

// MuxStatus describes whether OpenSSH session multiplexing is active globally
// for external terminals and AI tools via ~/.ssh/config (or system ssh_config).
type MuxStatus struct {
	Enabled        bool
	ControlMaster  string
	ControlPath    string
	ControlPersist string
	Managed        bool
	ConfigPath     string
}

// CheckMuxConfig inspects effective global OpenSSH multiplexing settings
// (matching Host *) via ssh -G (when using the default config on Unix) and
// pure-Go config parsing, plus whether ssh-continue's managed mux block exists.
func (l *Loader) CheckMuxConfig() MuxStatus {
	cfgPath := l.ConfigPath()
	home := userHomeDir()
	status := MuxStatus{
		ConfigPath: cfgPath,
	}

	if raw, err := os.ReadFile(cfgPath); err == nil {
		status.Managed = hasMuxBlock(string(raw))
	}

	var parsedCM, parsedCP, parsedPersist string
	if blocks, _, err := parseRootConfig(cfgPath, home); err == nil {
		entry := resolveFromBlocks(blocks, muxProbeHost, false)
		parsedCM = entry.ControlMaster
		parsedCP = entry.ControlPath
		parsedPersist = entry.ControlPersist
	}

	cm, cp, persist := parsedCM, parsedCP, parsedPersist
	if l.shouldUseSSHG(muxProbeHost) {
		if gCM, gCP, gPersist, ok := l.probeMuxWithSSHG(); ok {
			cm, cp, persist = gCM, gCP, gPersist
		}
	}

	status.ControlMaster = strings.ToLower(strings.TrimSpace(cm))
	status.ControlPersist = strings.TrimSpace(persist)

	cp = strings.TrimSpace(cp)
	if cp != "" && !strings.EqualFold(cp, "none") {
		status.Enabled = true
		displayCP := strings.TrimSpace(parsedCP)
		if displayCP == "" || strings.EqualFold(displayCP, "none") {
			// Came from system /etc/ssh/ssh_config; avoid displaying the synthetic probe hostname.
			if strings.Contains(cp, muxProbeHost) {
				displayCP = filepath.Dir(cp)
			} else {
				displayCP = cp
			}
		}
		status.ControlPath = shortenTilde(displayCP, home)
	}
	return status
}

// EnableMuxConfig safely enables global OpenSSH ControlMaster multiplexing by:
//  1. Leaving existing user-configured ControlPath untouched (no-op when already enabled).
//  2. Creating the private socket directory (0700) sized safely below macOS's 104-byte sun_path limit.
//  3. Appending a sentinel-guarded `Host *` block at the bottom of ~/.ssh/config so
//     per-host user settings always take precedence (OpenSSH first-match-wins).
func (l *Loader) EnableMuxConfig() error {
	cur := l.CheckMuxConfig()
	if cur.Enabled && !cur.Managed {
		return nil
	}

	cfgPath := l.ConfigPath()
	home := userHomeDir()

	sockDir, controlPathVal := preferredControlDirAndPath(cfgPath, home)
	if err := ensurePrivateDir(sockDir); err != nil {
		return fmt.Errorf("创建复用目录失败: %w", err)
	}

	var existing []byte
	var perm os.FileMode = 0o600
	existed := false
	if info, err := os.Stat(cfgPath); err == nil {
		existed = true
		perm = info.Mode().Perm()
		if perm == 0 {
			perm = 0o600
		}
		data, rerr := os.ReadFile(cfgPath)
		if rerr != nil {
			return rerr
		}
		existing = data
	} else if !os.IsNotExist(err) {
		return err
	}

	block := renderMuxBlock(controlPathVal)
	next := upsertMuxBlock(string(existing), block)
	if err := atomicWriteFile(cfgPath, []byte(next), perm); err != nil {
		return err
	}

	// Verify the appended block actually took effect (it will not if an earlier
	// user-authored `Host *` explicitly sets `ControlPath none`).
	after := l.CheckMuxConfig()
	if !after.Enabled {
		if existed {
			_ = atomicWriteFile(cfgPath, existing, perm)
		} else {
			_ = os.Remove(cfgPath)
		}
		return errors.New("config 已禁用 ControlPath")
	}
	return nil
}

// DisableMuxConfig cleanly removes only ssh-continue's sentinel-guarded mux block
// from ~/.ssh/config, leaving all user-authored configuration untouched.
func (l *Loader) DisableMuxConfig() error {
	cfgPath := l.ConfigPath()
	info, err := os.Stat(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	perm := info.Mode().Perm()
	if perm == 0 {
		perm = 0o600
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	text := string(data)
	if !hasMuxBlock(text) {
		return nil
	}
	next := removeMuxBlock(text)
	return atomicWriteFile(cfgPath, []byte(next), perm)
}

func (l *Loader) probeMuxWithSSHG() (controlMaster, controlPath, controlPersist string, ok bool) {
	bin := l.sshBinary
	if bin == "" {
		bin = "ssh"
	}
	timeout := l.sshGTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, "-G", "--", muxProbeHost)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", "", "", false
	}

	for _, rawLine := range strings.Split(stdout.String(), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		key, val, hasVal := splitKeywordValue(line)
		if !hasVal {
			continue
		}
		switch strings.ToLower(key) {
		case "controlmaster":
			controlMaster = val
		case "controlpath":
			controlPath = val
		case "controlpersist":
			controlPersist = val
		}
	}
	return controlMaster, controlPath, controlPersist, true
}

func preferredControlDirAndPath(cfgPath, home string) (dir string, configVal string) {
	baseDir := filepath.Join(filepath.Dir(cfgPath), "cm")
	if len(baseDir) <= maxControlDirWithHashToken {
		if home != "" {
			dotSSHCM := filepath.Join(home, ".ssh", "cm")
			if filepath.Clean(baseDir) == filepath.Clean(dotSSHCM) {
				return baseDir, "~/.ssh/cm/%C"
			}
		}
		return baseDir, filepath.Join(baseDir, "%C")
	}

	// Fallback to short /tmp path when $HOME is unusually long so %C never exceeds 104 bytes.
	tmpBase := "/tmp"
	if runtime.GOOS == "windows" {
		tmpBase = os.TempDir()
	} else if fi, err := os.Stat(tmpBase); err != nil || !fi.IsDir() {
		tmpBase = os.TempDir()
	}
	uid := os.Getuid()
	if uid >= 0 {
		dir = filepath.Join(tmpBase, fmt.Sprintf("sc-cm-%d", uid))
	} else {
		dir = filepath.Join(tmpBase, "sc-cm")
	}
	return dir, filepath.Join(dir, "%C")
}

func renderMuxBlock(controlPathVal string) string {
	return muxSentinelBegin + "\n" +
		"Host *\n" +
		"    ControlMaster auto\n" +
		"    ControlPath " + formatSSHConfigValue(controlPathVal) + "\n" +
		"    ControlPersist 10m\n" +
		muxSentinelEnd + "\n"
}

func hasMuxBlock(content string) bool {
	begin := strings.Index(content, muxSentinelBegin)
	if begin < 0 {
		return false
	}
	end := strings.Index(content[begin:], muxSentinelEnd)
	return end > 0
}

func upsertMuxBlock(content, block string) string {
	cleaned := removeMuxBlock(content)
	trimmed := strings.TrimRight(cleaned, " \t\r\n")
	if trimmed == "" {
		return block
	}
	return trimmed + "\n\n" + block
}

func removeMuxBlock(content string) string {
	begin := strings.Index(content, muxSentinelBegin)
	if begin < 0 {
		return content
	}
	relEnd := strings.Index(content[begin:], muxSentinelEnd)
	if relEnd < 0 {
		return content
	}
	end := begin + relEnd + len(muxSentinelEnd)
	if end < len(content) && content[end] == '\r' {
		end++
	}
	if end < len(content) && content[end] == '\n' {
		end++
	}

	before := strings.TrimRight(content[:begin], "\r\n")
	after := strings.TrimLeft(content[end:], "\r\n")
	switch {
	case before == "" && after == "":
		return ""
	case before == "":
		return after
	case after == "":
		return before + "\n"
	default:
		return before + "\n\n" + after
	}
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func shortenTilde(p, home string) string {
	if home == "" {
		return p
	}
	cleanHome := filepath.Clean(home)
	cleanP := filepath.Clean(p)
	if cleanP == cleanHome {
		return "~"
	}
	prefix := cleanHome + string(filepath.Separator)
	if strings.HasPrefix(cleanP, prefix) {
		return "~/" + filepath.ToSlash(strings.TrimPrefix(cleanP, prefix))
	}
	return p
}
