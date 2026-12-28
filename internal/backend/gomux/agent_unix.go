//go:build !windows

package gomux

import (
	"context"
	"net"
	"os"
	"time"
)

func dialSSHAgent(ctx context.Context) (net.Conn, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, os.ErrNotExist
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	return d.DialContext(ctx, "unix", sock)
}
