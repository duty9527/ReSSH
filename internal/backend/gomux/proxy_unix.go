//go:build !windows

package gomux

import "os/exec"

func buildProxyExecCmd(expanded string) (*exec.Cmd, error) {
	return exec.Command("sh", "-c", expanded), nil
}
