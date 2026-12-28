//go:build linux

package platform

import (
	"errors"
	"os/exec"
)

type linuxTermSpec struct {
	bin    string
	prefix []string
}

var linuxTerminals = []linuxTermSpec{
	{bin: "x-terminal-emulator", prefix: []string{"-e", "ssh"}},
	{bin: "gnome-terminal", prefix: []string{"--", "ssh"}},
	{bin: "konsole", prefix: []string{"-e", "ssh"}},
	{bin: "xfce4-terminal", prefix: []string{"-x", "ssh"}},
	{bin: "alacritty", prefix: []string{"-e", "ssh"}},
	{bin: "kitty", prefix: []string{"ssh"}},
	{bin: "wezterm", prefix: []string{"start", "--", "ssh"}},
	{bin: "xterm", prefix: []string{"-e", "ssh"}},
}

func openTerminalWithSSH(sshArgs []string) error {
	for _, spec := range linuxTerminals {
		path, err := exec.LookPath(spec.bin)
		if err != nil {
			continue
		}
		args := make([]string, 0, len(spec.prefix)+len(sshArgs))
		args = append(args, spec.prefix...)
		args = append(args, sshArgs...)
		return exec.Command(path, args...).Start()
	}
	return errors.New("no supported terminal emulator found in PATH")
}
