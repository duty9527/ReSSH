package gomux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
)

const (
	defaultKeepaliveInterval = 30 * time.Second
	defaultDialTimeout       = 15 * time.Second
	keepaliveSendTimeout     = 10 * time.Second
	defaultQuotaRetryBudget  = 400 * time.Millisecond
)

// Options configures a pure-Go SSH multiplexer Backend.
type Options struct {
	KnownHostsPath     string
	GenerateTOTP       func(secret string) (string, error)
	ResolveHost        func(alias string) (core.HostEntry, error)
	Endpoint           string
	KeepaliveInterval  time.Duration
	DialTimeout        time.Duration
	MaxSessionsPerConn int
	QuotaRetryBudget   time.Duration
	ServerInfo         ipc.ServerInfo
}

type resolvedProxyHop struct {
	raw      string
	hostName string
	user     string
	port     int
}

type activeSession struct {
	id               uint64
	alias            string
	host             core.HostEntry
	user             string
	resolvedHostName string
	port             int
	proxyJump        string
	proxyHops        []resolvedProxyHop
	proxyCommand     string
	remoteIP         net.IP
	client           *ssh.Client
	jumpClients      []*ssh.Client
	connectedAt      time.Time
	cancel           context.CancelFunc
	done             chan struct{}
	limiter          *sessionLimiter
}

// Backend implements core.Backend and ipc.Handler using pure Go golang.org/x/crypto/ssh.
type Backend struct {
	opts Options

	nextSessID atomic.Uint64

	mu       sync.RWMutex
	sessions map[string]*activeSession

	khMu sync.Mutex

	srvMu    sync.Mutex
	ipcSrv   *ipc.Server
	endpoint string
	srvDone  chan struct{}

	// Optional unexported test hook for deterministic SFTP fault injection.
	faultHooks *transferFaultHooks
}

// NewBackend creates a new pure-Go SSH multiplexer backend.
func NewBackend(opts Options) *Backend {
	if opts.KeepaliveInterval <= 0 {
		opts.KeepaliveInterval = defaultKeepaliveInterval
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultDialTimeout
	}
	if opts.MaxSessionsPerConn <= 0 {
		opts.MaxSessionsPerConn = defaultMaxSessionsPerConn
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
	srv := ipc.NewServerWithInfo(b, b.opts.ServerInfo)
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
	if host.Source == "managed" {
		return "root"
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
	client, jumps, hops, remoteIP, err := b.dialClient(ctx, host, prompter, creds, visited)
	if err != nil {
		return err
	}

	sessCtx, cancel := context.WithCancel(context.Background())
	sess := &activeSession{
		id:               b.nextSessID.Add(1),
		alias:            host.Alias,
		host:             host,
		user:             effectiveUser(host),
		resolvedHostName: host.EffectiveHostName(),
		port:             host.EffectivePort(),
		proxyJump:        strings.TrimSpace(host.ProxyJump),
		proxyHops:        hops,
		proxyCommand:     strings.TrimSpace(host.ProxyCommand),
		remoteIP:         remoteIP,
		client:           client,
		jumpClients:      jumps,
		connectedAt:      time.Now(),
		cancel:           cancel,
		done:             make(chan struct{}),
		limiter:          newSessionLimiter(b.opts.MaxSessionsPerConn),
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

func extractRemoteIP(conn net.Conn, host core.HostEntry) net.IP {
	if conn != nil {
		if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ta.IP != nil {
			return ta.IP
		}
	}
	if ip := net.ParseIP(strings.Trim(host.EffectiveHostName(), "[]")); ip != nil {
		return ip
	}
	return nil
}

func (b *Backend) dialClient(
	ctx context.Context,
	host core.HostEntry,
	prompter core.AuthPrompter,
	creds core.CredStore,
	visited map[string]bool,
) (*ssh.Client, []*ssh.Client, []resolvedProxyHop, net.IP, error) {
	if visited[host.Alias] {
		return nil, nil, nil, nil, fmt.Errorf("proxyjump cycle detected at %q", host.Alias)
	}
	visited[host.Alias] = true
	defer delete(visited, host.Alias)

	userName := effectiveUser(host)
	targetAddr := net.JoinHostPort(host.EffectiveHostName(), strconv.Itoa(host.EffectivePort()))

	var (
		rawConn      net.Conn
		jumpClients  []*ssh.Client
		resolvedHops []resolvedProxyHop
		err          error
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
				return nil, nil, nil, nil, fmt.Errorf("resolve ProxyJump hop %q: %w", hopSpec, herr)
			}
			var hopClient *ssh.Client
			var nestedJumps []*ssh.Client
			if i == 0 {
				hopClient, nestedJumps, _, _, herr = b.dialClient(ctx, hopEntry, prompter, creds, visited)
			} else {
				if hopEntry.Alias != "" && visited[hopEntry.Alias] {
					cleanupJumps()
					return nil, nil, nil, nil, fmt.Errorf("proxyjump cycle detected at %q", hopEntry.Alias)
				}
				if hopEntry.Alias != "" {
					visited[hopEntry.Alias] = true
					defer delete(visited, hopEntry.Alias)
				}
				hopAddr := net.JoinHostPort(hopEntry.EffectiveHostName(), strconv.Itoa(hopEntry.EffectivePort()))
				hopConn, derr := jumpClients[len(jumpClients)-1].DialContext(ctx, "tcp", hopAddr)
				if derr != nil {
					cleanupJumps()
					return nil, nil, nil, nil, fmt.Errorf("dial ProxyJump hop %q (%s): %w", hopSpec, hopAddr, derr)
				}
				hopClient, herr = b.sshHandshake(ctx, hopConn, hopAddr, hopEntry, prompter, creds)
				if herr != nil {
					_ = hopConn.Close()
				}
			}
			if herr != nil {
				cleanupJumps()
				return nil, nil, nil, nil, fmt.Errorf("connect ProxyJump hop %q: %w", hopSpec, herr)
			}
			jumpClients = append(jumpClients, nestedJumps...)
			jumpClients = append(jumpClients, hopClient)
			resolvedHops = append(resolvedHops, resolvedProxyHop{
				raw:      hopSpec,
				hostName: hopEntry.EffectiveHostName(),
				user:     effectiveUser(hopEntry),
				port:     hopEntry.EffectivePort(),
			})
		}

		rawConn, err = jumpClients[len(jumpClients)-1].DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			cleanupJumps()
			return nil, nil, nil, nil, fmt.Errorf("dial %s via ProxyJump: %w", targetAddr, err)
		}
	} else if host.ProxyCommand != "" {
		rawConn, err = dialProxyCommand(host.ProxyCommand, host, userName)
		if err != nil {
			return nil, nil, nil, nil, err
		}
	} else {
		dialer := net.Dialer{Timeout: b.opts.DialTimeout}
		rawConn, err = dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("dial %s: %w", targetAddr, err)
		}
	}

	remoteIP := extractRemoteIP(rawConn, host)
	client, err := b.sshHandshake(ctx, rawConn, targetAddr, host, prompter, creds)
	if err != nil {
		_ = rawConn.Close()
		cleanupJumps()
		return nil, nil, nil, nil, err
	}
	return client, jumpClients, resolvedHops, remoteIP, nil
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
	authMethods, diag, cleanupAuth := b.buildAuthMethods(ctx, host, userName, prompter, creds)
	defer cleanupAuth()

	cfg := &ssh.ClientConfig{
		User:              userName,
		Auth:              authMethods,
		HostKeyAlgorithms: b.hostKeyAlgorithmsFor(addr, conn.RemoteAddr()),
		HostKeyCallback:   b.hostKeyCallback(ctx, host, prompter, &b.khMu),
		Timeout:           b.opts.DialTimeout,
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
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			if errors.Is(ctxErr, context.Canceled) {
				return nil, fmt.Errorf("已取消连接: %w (%v)", ctxErr, err)
			}
			return nil, fmt.Errorf("%w (%v)", ctxErr, err)
		}
		return nil, enrichSSHAuthError(err, userName, diag)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func isSSHAuthError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unable to authenticate") || strings.Contains(msg, "no supported methods remain")
}

func enrichSSHAuthError(err error, userName string, diag *authDiagnostics) error {
	if err == nil || diag == nil || !isSSHAuthError(err) {
		return err
	}
	explicit, defIssues, signers, passwordHit := diag.snapshot()
	if len(explicit) > 0 {
		return fmt.Errorf("SSH 密钥加载失败（%s）；原始错误: %w", strings.Join(explicit, "；"), err)
	}
	if signers == 0 && !passwordHit {
		if len(defIssues) > 0 {
			return fmt.Errorf("SSH 密钥加载失败（%s）；原始错误: %w", strings.Join(defIssues, "；"), err)
		}
		return fmt.Errorf("未找到可用 SSH 私钥（已检查默认路径与 ssh-agent），请在「编辑主机」中配置私钥或确认服务端允许密码登录；原始错误: %w", err)
	}
	if signers > 0 && !passwordHit {
		return fmt.Errorf("已尝试 %d 个私钥均被服务端拒绝（请检查服务端 authorized_keys、用户名 %s 或在「编辑主机」中指定正确私钥）；原始错误: %w", signers, userName, err)
	}
	return err
}

func (s *activeSession) closeConnections() {
	if s.limiter != nil {
		s.limiter.Close()
	}
	if s.client != nil {
		_ = s.client.Close()
	}
	for i := len(s.jumpClients) - 1; i >= 0; i-- {
		_ = s.jumpClients[i].Close()
	}
}

func (s *activeSession) closeSession() {
	if s.cancel != nil {
		s.cancel()
	}
	s.closeConnections()
	if s.done != nil {
		<-s.done
	}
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
	if sess == nil {
		return
	}
	b.mu.Lock()
	if cur, ok := b.sessions[sess.alias]; ok && cur == sess && cur.id == sess.id {
		delete(b.sessions, sess.alias)
	}
	b.mu.Unlock()
}

func (b *Backend) isSessionCurrent(sess *activeSession) bool {
	if sess == nil {
		return false
	}
	b.mu.RLock()
	cur, ok := b.sessions[sess.alias]
	b.mu.RUnlock()
	return ok && cur == sess && cur.id == sess.id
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
	return b.sessionToConnStatus(sess), nil
}

// CloseAll disconnects all active sessions cleanly.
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

func (b *Backend) sessionToConnStatus(sess *activeSession) core.ConnStatus {
	hostName := sess.resolvedHostName
	if hostName == "" {
		hostName = sess.host.EffectiveHostName()
	}
	port := sess.port
	if port <= 0 {
		port = sess.host.EffectivePort()
	}
	return core.ConnStatus{
		Alias:       sess.alias,
		State:       core.StateConnected,
		Backend:     b.Name(),
		ControlPath: b.Endpoint(),
		ConnectedAt: sess.connectedAt,
		HostName:    hostName,
		User:        sess.user,
		Port:        port,
		ProxyJump:   sess.proxyJump,
	}
}

func (s *activeSession) effectiveHostName() string {
	if s.resolvedHostName != "" {
		return s.resolvedHostName
	}
	return s.host.EffectiveHostName()
}

func (s *activeSession) effectivePort() int {
	if s.port > 0 {
		return s.port
	}
	return s.host.EffectivePort()
}

func (s *activeSession) effectiveProxyJump() string {
	if s.proxyJump != "" {
		return s.proxyJump
	}
	return strings.TrimSpace(s.host.ProxyJump)
}

func (s *activeSession) effectiveProxyCommand() string {
	if s.proxyCommand != "" {
		return s.proxyCommand
	}
	return strings.TrimSpace(s.host.ProxyCommand)
}

// List implements ipc.Handler.
func (b *Backend) List(ctx context.Context) ([]core.ConnStatus, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]core.ConnStatus, 0, len(b.sessions))
	for _, sess := range b.sessions {
		out = append(out, b.sessionToConnStatus(sess))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Alias < out[j].Alias
	})
	return out, nil
}

// Status implements ipc.Handler using the exact same strict target matching rules as Exec/SFTP.
func (b *Backend) Status(ctx context.Context, req ipc.StatusRequest) (core.ConnStatus, error) {
	target, err := ipc.TargetFromLegacy(req.Target, req.Host, "", 0)
	if err != nil {
		return core.ConnStatus{}, err
	}
	sess, err := b.matchSession(target)
	if err != nil {
		if ce, ok := ipc.AsCodedError(err); ok && ce.Kind == ipc.ErrNotConnected {
			return core.ConnStatus{
				Alias:   target.RawHost,
				State:   core.StateDisconnected,
				Backend: b.Name(),
			}, nil
		}
		return core.ConnStatus{}, err
	}
	return b.sessionToConnStatus(sess), nil
}

func isSessionQuotaOpenError(err error) bool {
	var openErr *ssh.OpenChannelError
	if !errors.As(err, &openErr) {
		return false
	}
	if openErr.Reason == ssh.ResourceShortage {
		return true
	}
	// Real OpenSSH sshd returns SSH_OPEN_CONNECT_FAILED ("open failed") when
	// session_new() hits MaxSessions on a "session" channel.
	return openErr.Reason == ssh.ConnectionFailed && strings.EqualFold(strings.TrimSpace(openErr.Message), "open failed")
}

func (b *Backend) classifyOpenError(ctx context.Context, sess *activeSession, op string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		ce := ipc.ClassifyError(ctxErr)
		ce.ResultUnknown = false
		return ce
	}

	var openErr *ssh.OpenChannelError
	if errors.As(err, &openErr) {
		if isSessionQuotaOpenError(err) {
			// Master connection is healthy; remote MaxSessions / channel quota was hit.
			return &ipc.CodedError{
				Kind:      ipc.ErrChannelLimit,
				Code:      1,
				Retryable: true,
				Message:   fmt.Sprintf("%s on %q rejected (channel quota reached): %v", op, sess.alias, err),
				Hint:      "远端通道并发配额已满，健康主连接已保留；可降低并发后重试",
				Cause:     err,
			}
		}
		// Policy or channel-type rejection; keep healthy master connection intact!
		return &ipc.CodedError{
			Kind:      ipc.ErrChannelRejected,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("%s on %q rejected by server policy (%v): %v", op, sess.alias, openErr.Reason, err),
			Hint:      "远端拒绝打开新通道（健康主连接已保留），请检查服务端策略或子系统配置",
			Cause:     err,
		}
	}

	// Only evict THIS exact session instance if the underlying SSH transport is genuinely dead.
	if b.isSessionTransportDead(sess, err) {
		sess.closeConnections()
		b.evictSession(sess)
		return &ipc.CodedError{
			Kind:      ipc.ErrConnectionLost,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("%s on %q failed (transport disconnected): %v", op, sess.alias, err),
			Hint:      "主连接已断开并在托盘下线，请重新连接主机",
			Cause:     err,
		}
	}

	return &ipc.CodedError{
		Kind:      ipc.ErrInternal,
		Code:      1,
		Retryable: false,
		Message:   fmt.Sprintf("%s on %q: %v", op, sess.alias, err),
		Cause:     err,
	}
}

func (b *Backend) isSessionTransportDead(sess *activeSession, err error) bool {
	if sess == nil || sess.client == nil {
		return true
	}
	if sess.done != nil {
		select {
		case <-sess.done:
			return true
		default:
		}
	}
	if err != nil {
		low := strings.ToLower(err.Error())
		if errors.Is(err, net.ErrClosed) ||
			strings.Contains(low, "eof") ||
			strings.Contains(low, "use of closed network connection") ||
			strings.Contains(low, "broken pipe") ||
			strings.Contains(low, "connection reset") {
			return true
		}
	}
	// Active liveness probe before evicting a potentially healthy master connection.
	probeCh := make(chan error, 1)
	go func() {
		_, _, perr := sess.client.SendRequest("keepalive@openssh.com", true, nil)
		probeCh <- perr
	}()
	select {
	case perr := <-probeCh:
		return perr != nil
	case <-time.After(1500 * time.Millisecond):
		return true
	}
}

// Exec implements ipc.Handler by running a remote command or shell over the active SSH client.
func (b *Backend) Exec(ctx context.Context, req ipc.ExecRequest) (int, error) {
	target, err := ipc.TargetFromLegacy(req.Target, req.Host, req.User, req.Port)
	if err != nil {
		return 2, err
	}

	cmdLine, useShell := buildExecCommand(req)
	if req.NonInteractive {
		if useShell {
			return 2, &ipc.CodedError{
				Kind:    ipc.ErrInvalidArgs,
				Code:    2,
				Message: "--non-interactive refuses to start an interactive shell without a command",
				Hint:    "请提供明确命令或改用 sshc script",
			}
		}
		if req.TTY {
			return 2, &ipc.CodedError{
				Kind:    ipc.ErrOptionConflict,
				Code:    2,
				Message: "--non-interactive conflicts with PTY allocation (-t)",
			}
		}
	}

	sess, err := b.matchSession(target)
	if err != nil {
		code := 1
		if ce, ok := ipc.AsCodedError(err); ok && ce.Code != 0 {
			code = ce.Code
		}
		return code, err
	}

	// Acquire per-master-connection concurrency slot (fair FIFO, cancellable).
	release, err := sess.limiter.Acquire(ctx)
	if err != nil {
		code := 1
		if ce, ok := ipc.AsCodedError(err); ok && ce.Code != 0 {
			code = ce.Code
		}
		return code, err
	}
	defer release()

	// Re-verify session identity after queue wait so concurrent reconnect cannot cross sessions.
	if !b.isSessionCurrent(sess) {
		return 1, &ipc.CodedError{
			Kind:      ipc.ErrConnectionLost,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("session %q was replaced or disconnected while queued; refusing to run on different session", sess.alias),
			Hint:      "请确认目标连接状态后重新发起命令",
		}
	}

	sshSess, err := b.openSessionWithQuotaBackoff(ctx, sess)
	if err != nil {
		code := 1
		if ce, ok := ipc.AsCodedError(err); ok && ce.Code != 0 {
			code = ce.Code
		}
		return code, err
	}
	defer sshSess.Close()

	// Start cancel & resize watcher BEFORE RequestPty/Start/Shell so timeouts or cancels
	// during PTY setup or Start are never stranded.
	var cmdStarted atomic.Bool
	waitDone := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		resizeCh := req.ResizeCh
		for {
			select {
			case <-ctx.Done():
				if cmdStarted.Load() {
					_ = sshSess.Signal(ssh.SIGTERM)
				}
				_ = sshSess.Close()
				return
			case sz, ok := <-resizeCh:
				if !ok {
					resizeCh = nil
					continue
				}
				if req.TTY && sz[0] > 0 && sz[1] > 0 {
					_ = sshSess.WindowChange(sz[0], sz[1])
				}
			case <-waitDone:
				return
			}
		}
	}()
	stopSessionWatcher := func() {
		close(waitDone)
		<-watcherDone
	}
	defer stopSessionWatcher()

	if req.TTY {
		rows, cols := req.Rows, req.Cols
		if rows <= 0 {
			rows = 24
		}
		if cols <= 0 {
			cols = 80
		}
		modes := ssh.TerminalModes{
			ssh.ECHO:          1,
			ssh.ECHOE:         1,
			ssh.ECHOK:         1,
			ssh.ICRNL:         1,
			ssh.ISIG:          1,
			ssh.ICANON:        1,
			ssh.IEXTEN:        1,
			ssh.OPOST:         1,
			ssh.ONLCR:         1,
			ssh.IUTF8:         1,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}
		if err := sshSess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				ce := ipc.ClassifyError(ctxErr)
				ce.ResultUnknown = false
				return ce.Code, ce
			}
			return 1, fmt.Errorf("request pty: %w", err)
		}
	}

	sshSess.Stdin = req.Stdin
	sshSess.Stdout = req.Stdout
	sshSess.Stderr = req.Stderr

	// Mark started right as we transmit the exec/shell request so a cancel racing with Start
	// is conservatively marked ResultUnknown=true (never replayed!).
	cmdStarted.Store(true)
	if useShell {
		if err := sshSess.Shell(); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				ce := ipc.ClassifyError(ctxErr)
				ce.ResultUnknown = true
				return ce.Code, ce
			}
			return 1, err
		}
	} else {
		if err := sshSess.Start(cmdLine); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				ce := ipc.ClassifyError(ctxErr)
				ce.ResultUnknown = true
				return ce.Code, ce
			}
			return 1, err
		}
	}

	err = sshSess.Wait()
	if ctxErr := ctx.Err(); ctxErr != nil {
		ce := ipc.ClassifyError(ctxErr)
		ce.ResultUnknown = true // command already started on remote; closing channel does not guarantee remote child exited
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			ce.Code = 124
			ce.Message = fmt.Sprintf("command timed out on %q (remote outcome unknown; closing SSH channel does not guarantee remote process exited)", sess.alias)
		} else {
			ce.Code = 130
			ce.Message = fmt.Sprintf("command canceled on %q (remote outcome unknown; closing SSH channel does not guarantee remote process exited)", sess.alias)
		}
		return ce.Code, ce
	}
	if err == nil {
		return 0, nil
	}
	var exitErr *ssh.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitStatus(), nil
	}
	var exitMissing *ssh.ExitMissingError
	if errors.As(err, &exitMissing) {
		return 1, &ipc.CodedError{
			Kind:          ipc.ErrResultUnknown,
			Code:          1,
			Retryable:     false,
			ResultUnknown: true,
			Message:       fmt.Sprintf("remote session closed without exit status on %q: %v", sess.alias, err),
			Hint:          "远端退出状态未知，请先核对远端状态，禁止盲目重试写入操作",
			Cause:         err,
		}
	}
	return 1, &ipc.CodedError{
		Kind:          ipc.ErrResultUnknown,
		Code:          1,
		Retryable:     false,
		ResultUnknown: true,
		Message:       fmt.Sprintf("command terminated abnormally on %q: %v", sess.alias, err),
		Hint:          "连接中断或通道异常关闭，远端执行结果未知；请核对远端状态后再决定是否重试",
		Cause:         err,
	}
}

func newSSHSessionWithContext(ctx context.Context, client *ssh.Client) (*ssh.Session, error) {
	type res struct {
		s   *ssh.Session
		err error
	}
	ch := make(chan res, 1)
	go func() {
		s, err := client.NewSession()
		ch <- res{s: s, err: err}
	}()
	select {
	case r := <-ch:
		return r.s, r.err
	case <-ctx.Done():
		// Clean up late-arriving session without affecting sibling channels or the master client.
		go func() {
			if r := <-ch; r.s != nil {
				_ = r.s.Close()
			}
		}()
		ce := ipc.ClassifyError(ctx.Err())
		ce.ResultUnknown = false
		return nil, ce
	}
}

// openChannelWithQuotaBackoff opens an SSH channel (exec session or SFTP subsystem)
// strictly BEFORE any command or file operation is sent. Only explicit pre-execution
// remote channel-quota rejections (ssh.ResourceShortage or OpenSSH MaxSessions
// ConnectionFailed "open failed") trigger bounded backoff while in-flight channel closes
// drain; policy rejections and post-start errors are NEVER retried.
func openChannelWithQuotaBackoff[T any](
	b *Backend,
	ctx context.Context,
	sess *activeSession,
	op string,
	openFn func(context.Context, *ssh.Client) (T, error),
) (T, error) {
	var zero T
	budget := b.opts.QuotaRetryBudget
	if budget <= 0 {
		budget = defaultQuotaRetryBudget
	}
	deadline := time.Now().Add(budget)
	delay := 5 * time.Millisecond

	for {
		if !b.isSessionCurrent(sess) {
			return zero, &ipc.CodedError{
				Kind:      ipc.ErrConnectionLost,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("session %q closed before %s", sess.alias, op),
			}
		}
		ch, err := openFn(ctx, sess.client)
		if err == nil {
			sess.limiter.OnQuotaSuccess()
			return ch, nil
		}
		if isSessionQuotaOpenError(err) {
			sess.limiter.OnQuotaRejected()
			rem := time.Until(deadline)
			if rem > 0 && ctx.Err() == nil {
				wait := delay
				if wait > rem {
					wait = rem
				}
				timer := time.NewTimer(wait)
				select {
				case <-sess.limiter.ReleaseNotify():
					timer.Stop()
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					ce := ipc.ClassifyError(ctx.Err())
					ce.ResultUnknown = false
					return zero, ce
				}
				if delay < 80*time.Millisecond {
					delay *= 2
				}
				continue
			}
		}
		return zero, b.classifyOpenError(ctx, sess, op, err)
	}
}

func (b *Backend) openSessionWithQuotaBackoff(ctx context.Context, sess *activeSession) (*ssh.Session, error) {
	return openChannelWithQuotaBackoff(b, ctx, sess, "open ssh session", newSSHSessionWithContext)
}

func quotePOSIXArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildExecCommand(req ipc.ExecRequest) (string, bool) {
	if req.RawCommand {
		return req.Command, false
	}
	if len(req.Args) == 0 {
		if req.Command == "" {
			return "", true
		}
		return req.Command, false
	}
	tokens := make([]string, 0, 1+len(req.Args))
	if req.Command != "" {
		tokens = append(tokens, req.Command)
	}
	tokens = append(tokens, req.Args...)
	quoted := make([]string, len(tokens))
	for i, tok := range tokens {
		quoted[i] = quotePOSIXArg(tok)
	}
	return strings.Join(quoted, " "), false
}
