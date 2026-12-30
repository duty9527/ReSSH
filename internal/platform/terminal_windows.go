//go:build windows

package platform

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

type windowsTerminalSpec struct {
	id   string
	name string
	bin  string
}

var windowsKnownTerminals = []windowsTerminalSpec{
	{id: "wt", name: "Windows Terminal", bin: "wt.exe"},
	{id: "pwsh", name: "PowerShell 7", bin: "pwsh.exe"},
	{id: "wezterm", name: "WezTerm", bin: "wezterm-gui.exe"},
	{id: "alacritty", name: "Alacritty", bin: "alacritty.exe"},
	{id: "console", name: "系统终端", bin: "ssh.exe"},
}

func detectPlatformTerminals() []TerminalOption {
	var out []TerminalOption
	for _, spec := range windowsKnownTerminals {
		if spec.id == "console" {
			if p, err := findWindowsSSH(); err == nil {
				out = append(out, TerminalOption{ID: spec.id, Name: spec.name, Path: p})
			}
			continue
		}
		if p, err := exec.LookPath(spec.bin); err == nil && p != "" {
			out = append(out, TerminalOption{ID: spec.id, Name: spec.name, Path: p})
		}
	}
	return out
}

func openTerminalWithSSH(sshArgs []string, cfg TerminalConfig) error {
	sshExe, err := findWindowsSSH()
	if err != nil {
		return err
	}
	return openTerminalWithCommand(sshExe, sshArgs, cfg)
}

func openTerminalWithCommand(cmdExe string, cmdArgs []string, cfg TerminalConfig) error {
	switch cfg.AppID {
	case "", TerminalAuto:
		for _, opt := range detectPlatformTerminals() {
			if err := launchWindowsTerminalByID(opt.ID, opt.Path, cmdExe, cmdArgs); err == nil {
				return nil
			}
		}
		return launchWindowsConsole(cmdExe, cmdArgs)

	case TerminalCustom:
		return launchWindowsCustom(cfg.CustomPath, cmdExe, cmdArgs)

	default:
		path := ""
		for _, opt := range detectPlatformTerminals() {
			if opt.ID == cfg.AppID {
				path = opt.Path
				break
			}
		}
		if path == "" && cfg.AppID != "console" {
			return fmt.Errorf("未找到终端程序: %s", cfg.AppID)
		}
		return launchWindowsTerminalByID(cfg.AppID, path, cmdExe, cmdArgs)
	}
}

func launchWindowsTerminalByID(id, binPath, sshExe string, sshArgs []string) error {
	switch id {
	case "wt":
		wtArgs := make([]string, 0, 3+len(sshArgs))
		wtArgs = append(wtArgs, "new-tab", "--", sshExe)
		wtArgs = append(wtArgs, sshArgs...)
		return exec.Command(binPath, wtArgs...).Start()

	case "pwsh":
		// PowerShell single-quoted discrete invocation; sshArgs are already strictly validated.
		parts := make([]string, 0, 1+len(sshArgs))
		parts = append(parts, psSingleQuote(sshExe))
		for _, a := range sshArgs {
			parts = append(parts, psSingleQuote(a))
		}
		cmdLine := "& " + strings.Join(parts, " ")
		cmd := exec.Command(binPath, "-NoLogo", "-Command", cmdLine)
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE}
		return cmd.Start()

	case "wezterm":
		args := make([]string, 0, 3+len(sshArgs))
		args = append(args, "start", "--", sshExe)
		args = append(args, sshArgs...)
		return exec.Command(binPath, args...).Start()

	case "alacritty":
		args := make([]string, 0, 2+len(sshArgs))
		args = append(args, "-e", sshExe)
		args = append(args, sshArgs...)
		return exec.Command(binPath, args...).Start()

	case "console":
		return launchWindowsConsole(sshExe, sshArgs)

	default:
		return fmt.Errorf("不支持的终端: %s", id)
	}
}

func launchWindowsCustom(customPath, sshExe string, sshArgs []string) error {
	p := strings.TrimSpace(customPath)
	if p == "" {
		return errors.New("未配置自定义终端路径")
	}
	if _, err := os.Stat(p); err != nil {
		if lp, lerr := exec.LookPath(p); lerr == nil {
			p = lp
		} else {
			return fmt.Errorf("终端路径不存在: %s", p)
		}
	}

	low := strings.ToLower(filepath.Base(p))
	switch {
	case low == "wt.exe":
		return launchWindowsTerminalByID("wt", p, sshExe, sshArgs)
	case low == "pwsh.exe" || low == "powershell.exe":
		return launchWindowsTerminalByID("pwsh", p, sshExe, sshArgs)
	case strings.Contains(low, "wezterm"):
		return launchWindowsTerminalByID("wezterm", p, sshExe, sshArgs)
	case strings.Contains(low, "alacritty"):
		return launchWindowsTerminalByID("alacritty", p, sshExe, sshArgs)
	default:
		args := make([]string, 0, 2+len(sshArgs))
		args = append(args, "-e", sshExe)
		args = append(args, sshArgs...)
		return exec.Command(p, args...).Start()
	}
}

func launchWindowsConsole(sshExe string, sshArgs []string) error {
	cmd := exec.Command(sshExe, sshArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_CONSOLE,
	}
	return cmd.Start()
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func findWindowsSSH() (string, error) {
	if p, err := exec.LookPath("ssh.exe"); err == nil && p != "" {
		return p, nil
	}
	if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
		candidate := filepath.Join(sysRoot, "System32", "OpenSSH", "ssh.exe")
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
	}
	return "", errors.New("ssh.exe not found on Windows")
}
