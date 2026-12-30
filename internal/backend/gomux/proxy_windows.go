//go:build windows

package gomux

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
)

func buildProxyExecCmd(expanded string) (*exec.Cmd, error) {
	cmdExe := strings.TrimSpace(os.Getenv("COMSPEC"))
	if cmdExe == "" {
		cmdExe = "cmd.exe"
	}
	cmdLine, err := buildWindowsProxyCmdLine(cmdExe, expanded)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(cmdExe)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine: cmdLine,
	}
	return cmd, nil
}
