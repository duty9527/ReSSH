//go:build windows

package ipc

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/user"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func defaultPlatformEndpoint() string {
	username := ""
	if u, err := user.Current(); err == nil && u.Username != "" {
		username = u.Username
	}
	if username == "" {
		username = os.Getenv("USERNAME")
	}
	return `\\.\pipe\ssh-continue-` + sanitizeUsername(username)
}

func currentUserSDDL() (string, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("query current token user: %w", err)
	}
	return fmt.Sprintf("D:P(A;;GA;;;%s)", tu.User.Sid.String()), nil
}

// Listen creates a Windows Named Pipe listener restricted to the current process user SID.
func Listen(endpoint string) (net.Listener, error) {
	if endpoint == "" {
		endpoint = DefaultEndpoint()
	}
	sddl, err := currentUserSDDL()
	if err != nil {
		return nil, err
	}
	ln, err := winio.ListenPipe(endpoint, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		MessageMode:        false,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	})
	if err != nil {
		return nil, fmt.Errorf("listen pipe %q: %w", endpoint, err)
	}
	return ln, nil
}

// Dial connects to the Windows Named Pipe at endpoint.
func Dial(ctx context.Context, endpoint string) (net.Conn, error) {
	if endpoint == "" {
		endpoint = DefaultEndpoint()
	}
	return winio.DialPipeContext(ctx, endpoint)
}
