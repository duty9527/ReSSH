//go:build !windows

package ipc

import (
	"context"
	"errors"
)

func scanRunningAgentsOS() map[string]RunningAgentInfo {
	return nil
}

func ensureUserPathOS(_ string) error {
	return errors.New(errMsgPathFixUnsupported)
}

func restartAgentOS(_ context.Context, _ RunningAgentInfo) error {
	return errors.New(errMsgRestartUnsupported)
}
