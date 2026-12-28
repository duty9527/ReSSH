package gomux

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
)

const (
	defaultKeepaliveInterval = 30 * time.Second
	defaultDialTimeout       = 15 * time.Second
	keepaliveSendTimeout     = 10 * time.Second
)

// Options configures a pure-Go SSH multiplexer Backend.
type Options struct {
	KnownHostsPath    string
	GenerateTOTP      func(secret string) (string, error)
	ResolveHost       func(alias string) (core.HostEntry, error)
	Endpoint          string
	KeepaliveInterval time.Duration
	DialTimeout       time.Duration
}

type activeSession struct {
	alias       string
	host        core.HostEntry
	user        string
	client      *ssh.Client
	jumpClients []*ssh.Client
	connectedAt time.Time
	cancel      context.CancelFunc
	done        chan struct{}
}

// Backend implements core.Backend and ipc.Handler using pure Go golang.org/x/crypto/ssh.
type Backend struct {
	opts Options

	mu       sync.RWMutex
	sessions map[string]*activeSession

	khMu sync.Mutex

	srvMu    sync.Mutex
	ipcSrv   *ipc.Server
	endpoint string
	srvDone  chan struct{}
}

// NewBackend creates a new pure-Go SSH multiplexer backend.
func NewBackend(opts Options) *Backend {
	if opts.KeepaliveInterval <= 0 {
		opts.KeepaliveInterval = defaultKeepaliveInterval
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultDialTimeout
	}
	return &Backend{
		opts:     opts,
		sessions: make(map[string]*activeSession),
	}
}

// Name returns the backend identifier.
func (b *Backend) Name() string {
	return "gomux"
}

// Endpoint returns the active IPC endpoint (or configured/default endpoint before StartServer).
func (b *Backend) Endpoint() string {
	b.srvMu.Lock()
	defer b.srvMu.Unlock()
	if b.endpoint != "" {
		return b.endpoint
	}
	if b.opts.Endpoint != "" {
		return b.opts.Endpoint
	}
	return ipc.DefaultEndpoint()
}

// StartServer starts the local IPC server (Named Pipe on Windows, Unix socket on macOS/Linux).
func (b *Backend) StartServer(ctx context.Context) error {
	b.srvMu.Lock()
	if b.ipcSrv != nil {
		b.srvMu.Unlock()
		return errors.New("ipc server already running")
	}
	ep := b.opts.Endpoint
	if ep == "" {
		ep = ipc.DefaultEndpoint()
	}
	ln, err := ipc.Listen(ep)
	if err != nil {
		b.srvMu.Unlock()
		return err
	}
	srv := ipc.NewServer(b)
	done := make(chan struct{})
	b.ipcSrv = srv
	b.endpoint = ep
	b.srvDone = done
	b.srvMu.Unlock()

	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	return nil
}

// StopServer stops the local IPC server and waits for active handlers to finish.
func (b *Backend) StopServer() error {
	b.srvMu.Lock()
	srv := b.ipcSrv
	done := b.srvDone
	b.ipcSrv = nil
	b.srvDone = nil
	b.srvMu.Unlock()

	if srv == nil {
		return nil
	}
	err := srv.Close()
	if done != nil {
		<-done
	}
	return err
}

func effectiveUser(host core.HostEntry) string {
	if host.User != "" {
		return host.User
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		// On Windows user.Current().Username may be DOMAIN\user; keep suffix.
		if idx := strings.LastIndexAny(u.Username, `\/`); idx >= 0 {
			return u.Username[idx+1:]
		}
		return u.Username
	}
	return "root"
}

// Connect establishes and registers a multiplexed SSH session for host.
func (b *Backend) Connect(ctx context.Context, host core.HostEntry, prompter core.AuthPrompter, creds core.CredStore) error {
	if st, err := b.Check(ctx, host); err == nil && st.State == core.StateConnected {
		return nil
	}

	visited := make(map[string]bool)
	client, jumps, err := b.dialClient(ctx, host, prompter, creds, visited)
	if err != nil {
		return err
	}

	sessCtx, cancel := context.WithCancel(context.Background())
	sess := &activeSession{
		alias:       host.Alias,
		host:        host,
		user:        effectiveUser(host),
		client:      client,
		jumpClients: jumps,
		connectedAt: time.Now(),
		cancel:      cancel,
		done:        make(chan struct{}),
	}

	b.mu.Lock()
	prev := b.sessions[host.Alias]
	b.sessions[host.Alias] = sess
	b.mu.Unlock()

	if prev != nil {
		prev.closeSession()
	}

	go b.keepaliveLoop(sessCtx, sess)
	return nil
}

func (b *Backend) dialClient(
	ctx context.Context,
	host core.HostEntry,
	prompter core.AuthPrompter,
	creds core.CredStore,
	visited map[string]bool,
) (*ssh.Client, []*ssh.Client, error) {
	if visited[host.Alias] {
		return nil, nil, fmt.Errorf("proxyjump cycle detected at %q", host.Alias)
	}
	visited[host.Alias] = true
	defer delete(visited, host.Alias)

	userName := effectiveUser(host)
	targetAddr := net.JoinHostPort(host.EffectiveHostName(), strconv.Itoa(host.EffectivePort()))

	var (
		rawConn     net.Conn
		jumpClients []*ssh.Client
		err         error
	)

	cleanupJumps := func() {
		for i := len(jumpClients) - 1; i >= 0; i-- {
			_ = jumpClients[i].Close()
		}
	}

	jumps := splitProxyJumps(host.ProxyJump)
	if len(jumps) > 0 {
		for i, hopSpec := range jumps {
			hopEntry, herr := b.resolveHop(hopSpec)
			if herr != nil {
				cleanupJumps()
				return nil, nil, fmt.Errorf("resolve ProxyJump hop %q: %w", hopSpec, herr)
			}
			var hopClient *ssh.Client
			var nestedJumps []*ssh.Client
			if i == 0 {
				hopClient, nestedJumps, herr = b.dialClient(ctx, hopEntry, prompter, creds, visited)
			} else {
				hopAddr := net.JoinHostPort(hopEntry.EffectiveHostName(), strconv.Itoa(hopEntry.EffectivePort()))
				hopConn, derr := jumpClients[len(jumpClients)-1].DialContext(ctx, "tcp", hopAddr)
				if derr != nil {
					cleanupJumps()
					return nil, nil, fmt.Errorf("dial ProxyJump hop %q (%s): %w", hopSpec, hopAddr, derr)
				}
				hopClient, herr = b.sshHandshake(ctx, hopConn, hopAddr, hopEntry, prompter, creds)
				if herr != nil {
					_ = hopConn.Close()
				}
			}
			if herr != nil {
				cleanupJumps()
				return nil, nil, fmt.Errorf("connect ProxyJump hop %q: %w", hopSpec, herr)
			}
			jumpClients = append(jumpClients, nestedJumps...)
			jumpClients = append(jumpClients, hopClient)
		}

		rawConn, err = jumpClients[len(jumpClients)-1].DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			cleanupJumps()
			return nil, nil, fmt.Errorf("dial %s via ProxyJump: %w", targetAddr, err)
		}
	} else if host.ProxyCommand != "" {
		rawConn, err = dialProxyCommand(host.ProxyCommand, host, userName)
		if err != nil {
			return nil, nil, err
		}
	} else {
		dialer := net.Dialer{Timeout: b.opts.DialTimeout}
		rawConn, err = dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			return nil, nil, fmt.Errorf("dial %s: %w", targetAddr, err)
		}
	}

	client, err := b.sshHandshake(ctx, rawConn, targetAddr, host, prompter, creds)
	if err != nil {
		_ = rawConn.Close()
		cleanupJumps()
		return nil, nil, err
	}
	return client, jumpClients, nil
}

func (b *Backend) sshHandshake(
	ctx context.Context,
	conn net.Conn,
	addr string,
	host core.HostEntry,
	prompter core.AuthPrompter,
	creds core.CredStore,
) (*ssh.Client, error) {
	userName := effectiveUser(host)
	authMethods, cleanupAuth := b.buildAuthMethods(ctx, host, userName, prompter, creds)
	defer cleanupAuth()

	cfg := &ssh.ClientConfig{
		User:            userName,
		Auth:            authMethods,
		HostKeyCallback: b.hostKeyCallback(ctx, host, prompter, &b.khMu),
		Timeout:         b.opts.DialTimeout,
	}

	// Abort handshake immediately if ctx is canceled.
	handshakeDone := make(chan struct{})
	defer close(handshakeDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-handshakeDone:
		}
	}()

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func (s *activeSession) closeConnections() {
	_ = s.client.Close()
	for i := len(s.jumpClients) - 1; i >= 0; i-- {
		_ = s.jumpClients[i].Close()
	}
}

func (s *activeSession) closeSession() {
	s.cancel()
	s.closeConnections()
	<-s.done
}

func (b *Backend) keepaliveLoop(ctx context.Context, sess *activeSession) {
	defer close(sess.done)

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- sess.client.Wait()
	}()

	ticker := time.NewTicker(b.opts.KeepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-waitCh:
			sess.closeConnections()
			b.evictSession(sess)
			return
		case <-ticker.C:
			kaErrCh := make(chan error, 1)
			go func() {
				_, _, err := sess.client.SendRequest("keepalive@openssh.com", true, nil)
				kaErrCh <- err
			}()

			select {
			case <-ctx.Done():
				return
			case <-waitCh:
				sess.closeConnections()
				b.evictSession(sess)
				return
			case err := <-kaErrCh:
				if err != nil {
					sess.closeConnections()
					b.evictSession(sess)
					return
				}
			case <-time.After(keepaliveSendTimeout):
				sess.closeConnections()
				b.evictSession(sess)
				return
			}
		}
	}
}

func (b *Backend) evictSession(sess *activeSession) {
	b.mu.Lock()
	if cur, ok := b.sessions[sess.alias]; ok && cur == sess {
		delete(b.sessions, sess.alias)
	}
	b.mu.Unlock()
}

// Disconnect closes the active multiplexed connection for host.
func (b *Backend) Disconnect(ctx context.Context, host core.HostEntry) error {
	b.mu.Lock()
	sess, ok := b.sessions[host.Alias]
	if ok {
		delete(b.sessions, host.Alias)
	}
	b.mu.Unlock()

	if ok && sess != nil {
		sess.closeSession()
	}
	return nil
}

// Check inspects whether host currently has a live multiplexed session.
func (b *Backend) Check(ctx context.Context, host core.HostEntry) (core.ConnStatus, error) {
	b.mu.RLock()
	sess, ok := b.sessions[host.Alias]
	b.mu.RUnlock()

	if !ok || sess == nil {
		return core.ConnStatus{
			Alias:   host.Alias,
			State:   core.StateDisconnected,
			Backend: b.Name(),
		}, nil
	}
	return core.ConnStatus{
		Alias:       host.Alias,
		State:       core.StateConnected,
		Backend:     b.Name(),
		ControlPath: b.Endpoint(),
		ConnectedAt: sess.connectedAt,
	}, nil
}

// CloseAll disconnects all active sessions and stops the IPC server if running.
func (b *Backend) CloseAll(ctx context.Context) error {
	b.mu.Lock()
	all := make([]*activeSession, 0, len(b.sessions))
	for k, sess := range b.sessions {
		all = append(all, sess)
		delete(b.sessions, k)
	}
	b.mu.Unlock()

	for _, sess := range all {
		sess.closeSession()
	}
	return nil
}

func (b *Backend) lookupSession(host string) (*activeSession, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if sess, ok := b.sessions[host]; ok {
		return sess, true
	}
	// Support user@alias queries by matching alias if user matches.
	if idx := strings.LastIndex(host, "@"); idx > 0 && idx < len(host)-1 {
		u := host[:idx]
		alias := host[idx+1:]
		if sess, ok := b.sessions[alias]; ok && (sess.user == u || sess.user == "") {
			return sess, true
		}
	}
	return nil, false
}

// List implements ipc.Handler.
func (b *Backend) List(ctx context.Context) ([]core.ConnStatus, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	ep := b.Endpoint()
	out := make([]core.ConnStatus, 0, len(b.sessions))
	for _, sess := range b.sessions {
		out = append(out, core.ConnStatus{
			Alias:       sess.alias,
			State:       core.StateConnected,
			Backend:     b.Name(),
			ControlPath: ep,
			ConnectedAt: sess.connectedAt,
		})
	}
	return out, nil
}

// Status implements ipc.Handler.
func (b *Backend) Status(ctx context.Context, host string) (core.ConnStatus, error) {
	if sess, ok := b.lookupSession(host); ok {
		return core.ConnStatus{
			Alias:       sess.alias,
			State:       core.StateConnected,
			Backend:     b.Name(),
			ControlPath: b.Endpoint(),
			ConnectedAt: sess.connectedAt,
		}, nil
	}
	return core.ConnStatus{
		Alias:   host,
		State:   core.StateDisconnected,
		Backend: b.Name(),
	}, nil
}

// Exec implements ipc.Handler by running a remote command or shell over the active SSH client.
func (b *Backend) Exec(ctx context.Context, req ipc.ExecRequest) (int, error) {
	sess, ok := b.lookupSession(req.Host)
	if !ok {
		return 1, fmt.Errorf("host %q is not connected", req.Host)
	}

	sshSess, err := sess.client.NewSession()
	if err != nil {
		b.evictSession(sess)
		return 1, fmt.Errorf("open ssh session: %w", err)
	}
	defer sshSess.Close()

	if req.TTY {
		modes := ssh.TerminalModes{
			ssh.ECHO:          1,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}
		if err := sshSess.RequestPty("xterm-256color", 24, 80, modes); err != nil {
			return 1, fmt.Errorf("request pty: %w", err)
		}
	}

	sshSess.Stdin = req.Stdin
	sshSess.Stdout = req.Stdout
	sshSess.Stderr = req.Stderr

	cmdLine := strings.TrimSpace(req.Command)
	if len(req.Args) > 0 {
		if cmdLine == "" {
			cmdLine = strings.Join(req.Args, " ")
		} else {
			cmdLine = cmdLine + " " + strings.Join(req.Args, " ")
		}
	}

	if cmdLine == "" {
		if err := sshSess.Shell(); err != nil {
			return 1, err
		}
	} else {
		if err := sshSess.Start(cmdLine); err != nil {
			return 1, err
		}
	}

	waitDone := make(chan struct{})
	defer close(waitDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = sshSess.Signal(ssh.SIGTERM)
			_ = sshSess.Close()
		case <-waitDone:
		}
	}()

	err = sshSess.Wait()
	if err == nil {
		return 0, nil
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitStatus(), nil
	}
	if ctx.Err() != nil {
		return 130, ctx.Err()
	}
	return 1, err
}

// SFTPPut implements ipc.Handler by uploading r to remotePath via SFTP.
func (b *Backend) SFTPPut(ctx context.Context, host string, remotePath string, r io.Reader, mode os.FileMode) error {
	sess, ok := b.lookupSession(host)
	if !ok {
		return fmt.Errorf("host %q is not connected", host)
	}
	sc, err := sftp.NewClient(sess.client)
	if err != nil {
		return fmt.Errorf("start sftp client: %w", err)
	}
	defer sc.Close()

	f, err := sc.Create(remotePath)
	if err != nil {
		return fmt.Errorf("sftp create %q: %w", remotePath, err)
	}

	if err := copyWithContext(ctx, f, r); err != nil {
		_ = f.Close()
		return err
	}
	if mode != 0 {
		_ = f.Chmod(mode)
	}
	return f.Close()
}

// SFTPGet implements ipc.Handler by downloading remotePath via SFTP into w.
func (b *Backend) SFTPGet(ctx context.Context, host string, remotePath string, w io.Writer) error {
	sess, ok := b.lookupSession(host)
	if !ok {
		return fmt.Errorf("host %q is not connected", host)
	}
	sc, err := sftp.NewClient(sess.client)
	if err != nil {
		return fmt.Errorf("start sftp client: %w", err)
	}
	defer sc.Close()

	f, err := sc.Open(remotePath)
	if err != nil {
		return fmt.Errorf("sftp open %q: %w", remotePath, err)
	}
	defer f.Close()

	return copyWithContext(ctx, w, f)
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) error {
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}
