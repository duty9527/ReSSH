package openssh

import "os/exec"

func newExecCommand(name string, args ...string) *exec.Cmd {
	return exec.Command(name, args...)
}
