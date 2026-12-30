package gomux

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"ssh-continue/internal/core"
)

func validateProxyToken(kind, val string) error {
	if val == "" {
		return fmt.Errorf("proxycommand %s must not be empty", kind)
	}
	if strings.HasPrefix(val, "-") {
		return fmt.Errorf("proxycommand %s %q must not start with '-'", kind, val)
	}
	if kind == "host" && net.ParseIP(strings.Trim(val, "[]")) != nil {
		return nil
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if isAlphaNum || c == '.' || c == '_' || c == '-' {
			continue
		}
		return fmt.Errorf("proxycommand %s %q contains unsafe character %q", kind, val, c)
	}
	return nil
}

func expandProxyCommand(tmpl string, host core.HostEntry, user string) (string, error) {
	targetHost := host.EffectiveHostName()
	targetPort := strconv.Itoa(host.EffectivePort())

	if err := validateProxyToken("host", targetHost); err != nil {
		return "", err
	}
	if err := validateProxyToken("user", user); err != nil {
		return "", err
	}

	var b strings.Builder
	b.Grow(len(tmpl))
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] == '%' && i+1 < len(tmpl) {
			switch tmpl[i+1] {
			case 'h':
				b.WriteString(targetHost)
				i++
				continue
			case 'p':
				b.WriteString(targetPort)
				i++
				continue
			case 'r':
				b.WriteString(user)
				i++
				continue
			case '%':
				b.WriteByte('%')
				i++
				continue
			}
		}
		b.WriteByte(tmpl[i])
	}
	return b.String(), nil
}

type boundedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() < b.max {
		rem := b.max - b.buf.Len()
		if len(p) <= rem {
			b.buf.Write(p)
		} else {
			b.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

// cmdConn adapts a ProxyCommand subprocess's stdin/stdout pipes into a net.Conn.
type cmdConn struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr *boundedBuffer
	addr   net.Addr

	closeOnce sync.Once
	closeErr  error
}

type proxyAddr string

func (a proxyAddr) Network() string { return "proxycommand" }
func (a proxyAddr) String() string  { return string(a) }

// buildWindowsProxyCmdLine constructs a Win32 CreateProcess command line using
// `cmd.exe /S /C "<expanded>"`. Per cmd.exe /S /C semantics, exactly the single outer
// quote pair is stripped and <expanded> (including quoted executables with spaces,
// quoted arguments, and UNC paths) is executed verbatim without Go's \" re-escaping.
func buildWindowsProxyCmdLine(cmdExe, expanded string) (string, error) {
	if strings.ContainsAny(expanded, "\r\n\x00") {
		return "", errors.New("proxycommand contains unsafe newline or NUL character")
	}
	exe := strings.TrimSpace(cmdExe)
	if exe == "" {
		exe = "cmd.exe"
	}
	exe = strings.Trim(exe, `"`)
	return fmt.Sprintf(`"%s" /S /C "%s"`, exe, expanded), nil
}

func dialProxyCommand(tmpl string, host core.HostEntry, user string) (net.Conn, error) {
	expanded, err := expandProxyCommand(tmpl, host, user)
	if err != nil {
		return nil, err
	}
	cmd, err := buildProxyExecCmd(expanded)
	if err != nil {
		return nil, err
	}

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("proxycommand stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("proxycommand stdout pipe: %w", err)
	}
	stderr := &boundedBuffer{max: 4096}
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("start proxycommand %q: %w", expanded, err)
	}

	return &cmdConn{
		cmd:    cmd,
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
		addr:   proxyAddr(net.JoinHostPort(host.EffectiveHostName(), strconv.Itoa(host.EffectivePort()))),
	}, nil
}

func (c *cmdConn) Read(p []byte) (int, error) {
	n, err := c.stdout.Read(p)
	if err != nil && c.stderr != nil {
		if msg := c.stderr.String(); msg != "" && errors.Is(err, io.EOF) {
			return n, fmt.Errorf("proxycommand EOF (%s): %w", msg, err)
		}
	}
	return n, err
}

func (c *cmdConn) Write(p []byte) (int, error) {
	return c.stdin.Write(p)
}

func (c *cmdConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.stdin.Close()
		_ = c.stdout.Close()
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
		err := c.cmd.Wait()
		// Ignore wait error caused by our own kill.
		if err != nil && c.cmd.ProcessState != nil && !c.cmd.ProcessState.Success() {
			c.closeErr = nil
			return
		}
		c.closeErr = err
	})
	return c.closeErr
}

func (c *cmdConn) LocalAddr() net.Addr                { return proxyAddr("local") }
func (c *cmdConn) RemoteAddr() net.Addr               { return c.addr }
func (c *cmdConn) SetDeadline(t time.Time) error      { return nil }
func (c *cmdConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *cmdConn) SetWriteDeadline(t time.Time) error { return nil }

func splitProxyJumps(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (b *Backend) resolveHop(spec string) (core.HostEntry, error) {
	if strings.ContainsAny(spec, "@:") {
		parsed, err := core.ParseAdhocSpec(spec)
		if err != nil {
			return core.HostEntry{}, err
		}
		if b.opts.ResolveHost != nil {
			if base, err := b.opts.ResolveHost(parsed.HostName); err == nil {
				if parsed.User != "" {
					base.User = parsed.User
				}
				if hasExplicitPort(spec) {
					base.Port = parsed.Port
				}
				base.Alias = spec
				return base, nil
			}
		}
		return parsed, nil
	}

	if b.opts.ResolveHost != nil {
		if h, err := b.opts.ResolveHost(spec); err == nil {
			return h, nil
		}
	}
	return core.ParseAdhocSpec(spec)
}

func hasExplicitPort(spec string) bool {
	s := spec
	if idx := strings.LastIndex(s, "@"); idx >= 0 {
		s = s[idx+1:]
	}
	if strings.HasPrefix(s, "[") {
		_, _, err := net.SplitHostPort(s)
		return err == nil
	}
	return strings.Count(s, ":") == 1
}
