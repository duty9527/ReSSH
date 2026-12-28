//go:build windows

package openssh

import (
	"os"
	"os/exec"
)

func configureChildProc(cmd *exec.Cmd) {}

func signalTerminate(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Kill()
}
