//go:build linux

package platform

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

type linuxTermSpec struct {
	id     string
	name   string
	bin    string
	prefix []string
}

var linuxTerminals = []linuxTermSpec{
	{id: "ghostty", name: "Ghostty", bin: "ghostty", prefix: []string{"-e", "ssh"}},
	{id: "wezterm", name: "WezTerm", bin: "wezterm", prefix: []string{"start", "--", "ssh"}},
	{id: "kitty", name: "kitty", bin: "kitty", prefix: []string{"ssh"}},
	{id: "alacritty", name: "Alacritty", bin: "alacritty", prefix: []string{"-e", "ssh"}},
	{id: "gnome-terminal", name: "GNOME Terminal", bin: "gnome-terminal", prefix: []string{"--", "ssh"}},
	{id: "konsole", name: "Konsole", bin: "konsole", prefix: []string{"-e", "ssh"}},
	{id: "xfce4-terminal", name: "XFCE Terminal", bin: "xfce4-terminal", prefix: []string{"-x", "ssh"}},
	{id: "x-terminal-emulator", name: "系统终端", bin: "x-terminal-emulator", prefix: []string{"-e", "ssh"}},
	{id: "xterm", name: "xterm", bin: "xterm", prefix: []string{"-e", "ssh"}},
}

func detectPlatformTerminals() []TerminalOption {
	var out []TerminalOption
	for _, spec := range linuxTerminals {
		if path, err := exec.LookPath(spec.bin); err == nil && path != "" {
			out = append(out, TerminalOption{ID: spec.id, Name: spec.name, Path: path})
		}
	}
	return out
}

func openTerminalWithSSH(sshArgs []string, cfg TerminalConfig) error {
	return openTerminalWithCommand("ssh", sshArgs, cfg)
}

func openTerminalWithCommand(cmdBin string, cmdArgs []string, cfg TerminalConfig) error {
	if cfg.AppID == TerminalCustom {
		p := strings.TrimSpace(cfg.CustomPath)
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
		args := make([]string, 0, 2+len(cmdArgs))
		args = append(args, "-e", cmdBin)
		args = append(args, cmdArgs...)
		return exec.Command(p, args...).Start()
	}

	for _, spec := range linuxTerminals {
		if cfg.AppID != "" && cfg.AppID != TerminalAuto && spec.id != cfg.AppID {
			continue
		}
		path, err := exec.LookPath(spec.bin)
		if err != nil {
			continue
		}
		args := make([]string, 0, len(spec.prefix)+len(cmdArgs))
		for _, p := range spec.prefix {
			if p == "ssh" {
				args = append(args, cmdBin)
			} else {
				args = append(args, p)
			}
		}
		args = append(args, cmdArgs...)
		return exec.Command(path, args...).Start()
	}
	return errors.New("no supported terminal emulator found in PATH")
}
