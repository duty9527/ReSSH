//go:build !windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
)

func defaultPlatformEndpoint() string {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		base = os.TempDir()
	}
	ep := filepath.Join(base, fmt.Sprintf("ssh-continue-%d", os.Getuid()), "ipc.sock")
	// macOS sockaddr_un.sun_path is limited to 104 bytes; fall back to /tmp if too long.
	if len(ep) > 96 {
		ep = filepath.Join("/tmp", fmt.Sprintf("ssh-continue-%d", os.Getuid()), "ipc.sock")
	}
	return ep
}

// Listen creates a Unix domain socket listener with 0700 parent dir and 0600 socket permissions.
func Listen(endpoint string) (net.Listener, error) {
	if endpoint == "" {
		endpoint = DefaultEndpoint()
	}
	dir := filepath.Dir(endpoint)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create ipc dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod ipc dir: %w", err)
	}

	if info, err := os.Lstat(endpoint); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("ipc endpoint %q exists and is not a socket", endpoint)
		}
		conn, dialErr := net.DialTimeout("unix", endpoint, 200*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("ipc endpoint %q is already active", endpoint)
		}
		if rmErr := os.Remove(endpoint); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return nil, fmt.Errorf("remove stale socket: %w", rmErr)
		}
	}

	ln, err := net.Listen("unix", endpoint)
	if err != nil {
		return nil, fmt.Errorf("listen unix %q: %w", endpoint, err)
	}
	if err := os.Chmod(endpoint, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(endpoint)
		return nil, fmt.Errorf("chmod socket 0600: %w", err)
	}
	return ln, nil
}

// Dial connects to the Unix domain socket at endpoint.
func Dial(ctx context.Context, endpoint string) (net.Conn, error) {
	if endpoint == "" {
		endpoint = DefaultEndpoint()
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", endpoint)
}
