//go:build !windows

package openssh

import (
	"os"
	"os/exec"
	"syscall"
)

func configureChildProc(cmd *exec.Cmd) {
	// Detach from any parent controlling terminal so OpenSSH always routes
	// interactive prompts through SSH_ASKPASS instead of /dev/tty.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}

func signalTerminate(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Signal(syscall.SIGTERM)
}
