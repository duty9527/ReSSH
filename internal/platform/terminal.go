package platform

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

const forbiddenMetachars = " \t\r\n\x00`$;&|<>(){}'\"\\!*?#%^"

// OpenInTerminal opens the user's native OS terminal application and starts an
// interactive SSH session to alias, guarding strictly against shell or argument injection.
func OpenInTerminal(alias string) error {
	sshArgs, err := BuildSSHArgs(alias)
	if err != nil {
		return err
	}
	return openTerminalWithSSH(sshArgs)
}

// BuildSSHArgs validates an SSH host alias or ad-hoc spec ("[user@]host[:port]")
// and returns safe discrete argv elements for `ssh` (never interpolated into a shell).
func BuildSSHArgs(alias string) ([]string, error) {
	if alias == "" {
		return nil, errors.New("host alias must not be empty")
	}
	if strings.HasPrefix(alias, "-") {
		return nil, errors.New("host alias must not start with '-'")
	}
	for i := 0; i < len(alias); i++ {
		b := alias[i]
		if b < 0x20 || b == 0x7f {
			return nil, errors.New("host alias contains control characters")
		}
	}
	if strings.ContainsAny(alias, forbiddenMetachars) {
		return nil, fmt.Errorf("host alias %q contains unsafe characters", alias)
	}

	var user, hostPort string
	if idx := strings.LastIndex(alias, "@"); idx >= 0 {
		user = alias[:idx]
		hostPort = alias[idx+1:]
		if user == "" || strings.HasPrefix(user, "-") {
			return nil, fmt.Errorf("invalid SSH user in %q", alias)
		}
	} else {
		hostPort = alias
	}
	if hostPort == "" || strings.HasPrefix(hostPort, "-") {
		return nil, fmt.Errorf("invalid SSH host in %q", alias)
	}

	// Handle ad-hoc "[user@]host:port" or "[user@][ipv6]:port" forms cleanly.
	if strings.HasPrefix(hostPort, "[") {
		if h, p, err := net.SplitHostPort(hostPort); err == nil {
			if err := validateHostAndPort(h, p); err != nil {
				return nil, err
			}
			return []string{"-p", p, "--", joinUserHost(user, h)}, nil
		}
		if strings.HasSuffix(hostPort, "]") {
			h := strings.TrimSuffix(strings.TrimPrefix(hostPort, "["), "]")
			if h == "" || strings.HasPrefix(h, "-") {
				return nil, fmt.Errorf("invalid IPv6 host in %q", alias)
			}
			return []string{"--", joinUserHost(user, h)}, nil
		}
		return nil, fmt.Errorf("malformed bracketed host in %q", alias)
	}

	if strings.Count(hostPort, ":") == 1 {
		h, p, err := net.SplitHostPort(hostPort)
		if err != nil {
			return nil, fmt.Errorf("invalid host:port %q: %w", alias, err)
		}
		if err := validateHostAndPort(h, p); err != nil {
			return nil, err
		}
		return []string{"-p", p, "--", joinUserHost(user, h)}, nil
	}

	return []string{"--", alias}, nil
}

func validateHostAndPort(host, portStr string) error {
	if host == "" || strings.HasPrefix(host, "-") {
		return fmt.Errorf("invalid SSH hostname %q", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid SSH port %q", portStr)
	}
	return nil
}

func joinUserHost(user, host string) string {
	if user == "" {
		return host
	}
	return user + "@" + host
}
