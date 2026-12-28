//go:build windows

package gomux

import (
	"context"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

const windowsAgentPipe = `\\.\pipe\openssh-ssh-agent`

func dialSSHAgent(ctx context.Context) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return winio.DialPipeContext(dialCtx, windowsAgentPipe)
}
