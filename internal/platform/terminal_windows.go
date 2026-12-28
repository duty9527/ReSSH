//go:build windows

package platform

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

func openTerminalWithSSH(sshArgs []string) error {
	sshExe, err := findWindowsSSH()
	if err != nil {
		return err
	}

	if wtExe, wtErr := exec.LookPath("wt.exe"); wtErr == nil {
		wtArgs := make([]string, 0, 3+len(sshArgs))
		wtArgs = append(wtArgs, "new-tab", "--", sshExe)
		wtArgs = append(wtArgs, sshArgs...)
		return exec.Command(wtExe, wtArgs...).Start()
	}

	cmd := exec.Command(sshExe, sshArgs...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_CONSOLE,
	}
	return cmd.Start()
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
