package ipc

import (
	"os"
	"strings"
)

const EnvEndpoint = "SSH_CONTINUE_ENDPOINT"

// DefaultEndpoint returns the default local IPC endpoint for the current user,
// honoring SSH_CONTINUE_ENDPOINT if set.
func DefaultEndpoint() string {
	if ep := strings.TrimSpace(os.Getenv(EnvEndpoint)); ep != "" {
		return ep
	}
	return defaultPlatformEndpoint()
}

func sanitizeUsername(name string) string {
	if name == "" {
		return "user"
	}
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._-")
	if out == "" {
		return "user"
	}
	return out
}
