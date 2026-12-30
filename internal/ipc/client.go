package ipc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ssh-continue/internal/core"
)

// Client calls an IPC Server over a local Named Pipe or Unix socket.
type Client struct {
	endpoint string

	infoMu  sync.Mutex
	infoOK  bool
	srvInfo ServerInfo
}

// NewClient returns an IPC Client targeting endpoint (or DefaultEndpoint() if empty).
func NewClient(endpoint string) *Client {
	return &Client{endpoint: endpoint}
}

func newTaskID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("task-%d", time.Now().UnixNano())
}

func (c *Client) dial(ctx context.Context) (*frameConn, error) {
	ep := c.endpoint
	if ep == "" {
		ep = DefaultEndpoint()
	}
	conn, err := Dial(ctx, ep)
	if err != nil {
		return nil, ClassifyError(err)
	}
	return newFrameConn(conn), nil
}

// Ping checks whether the IPC server is reachable.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.PingInfo(ctx)
	return err
}

// PingInfo checks server reachability and returns protocol version, server build info, and capabilities.
func (c *Client) PingInfo(ctx context.Context) (ServerInfo, error) {
	fc, err := c.dial(ctx)
	if err != nil {
		return ServerInfo{}, err
	}
	defer fc.conn.Close()

	if err := fc.writeFrame(Frame{
		Type:            frameReq,
		ProtocolVersion: ProtocolVersion,
		Op:              OpPing,
	}); err != nil {
		return ServerInfo{}, ClassifyError(err)
	}
	resp, err := fc.readFrame()
	if err != nil {
		return ServerInfo{}, ClassifyError(err)
	}
	if resp.Type == frameError {
		return ServerInfo{}, codedErrorFromFrame(resp)
	}
	if !resp.OK {
		return ServerInfo{}, &CodedError{Kind: ErrServiceUnavailable, Code: 1, Message: "ping failed"}
	}
	proto := resp.ProtocolVersion
	if proto <= 0 {
		proto = 1 // legacy server without capability negotiation
	}
	info := ServerInfo{
		ProtocolVersion: proto,
		Version:         resp.ServerVersion,
		Commit:          resp.ServerCommit,
		BuildTime:       resp.BuildTime,
		Capabilities:    resp.Capabilities,
	}
	c.infoMu.Lock()
	c.srvInfo = info
	c.infoOK = true
	c.infoMu.Unlock()
	return info, nil
}

func (c *Client) ensureCapabilities(ctx context.Context, required ...string) (ServerInfo, error) {
	c.infoMu.Lock()
	ok := c.infoOK
	info := c.srvInfo
	c.infoMu.Unlock()
	if !ok {
		var err error
		info, err = c.PingInfo(ctx)
		if err != nil {
			return ServerInfo{}, err
		}
	}
	if info.ProtocolVersion < ProtocolVersion {
		return info, &CodedError{
			Kind:      ErrVersionIncompatible,
			Code:      3,
			Retryable: false,
			Message: fmt.Sprintf(
				"ReSSH server protocol v%d is incompatible with ressh protocol v%d (cannot guarantee strict target matching or safe file transfer)",
				info.ProtocolVersion, ProtocolVersion,
			),
			Hint: "请升级并重启 ReSSH 托盘服务，使服务端与 ressh CLI 版本保持一致",
		}
	}
	for _, capName := range required {
		if !info.HasCapability(capName) {
			return info, &CodedError{
				Kind:      ErrVersionIncompatible,
				Code:      3,
				Retryable: false,
				Message: fmt.Sprintf("ReSSH server does not advertise required capability %q", capName),
				Hint:    "请升级并重启 ReSSH 托盘服务以启用该能力",
			}
		}
	}
	return info, nil
}

func (c *Client) sendOutOfBandCancel(taskID string) {
	if taskID == "" {
		return
	}
	cancelCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	fc, err := c.dial(cancelCtx)
	if err != nil {
		return
	}
	defer fc.conn.Close()
	_ = fc.conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	_ = fc.writeFrame(Frame{
		Type:            frameReq,
		ProtocolVersion: ProtocolVersion,
		Op:              OpCancel,
		TaskID:          taskID,
	})
	_, _ = fc.readFrame()
}

// startCancelWatcher monitors ctx (and optional triggerCh) and cancels the remote task
// out-of-band without blocking on a backpressured data stream, ensuring zero goroutine leaks.
func (c *Client) startCancelWatcher(
	ctx context.Context,
	info ServerInfo,
	taskID string,
	fc *frameConn,
	closeConn func(),
	triggerCh <-chan struct{},
) (stop func()) {
	done := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		select {
		case <-ctx.Done():
		case <-triggerCh:
		case <-done:
			return
		}
		if info.HasCapability(CapOutOfBandCancel) {
			c.sendOutOfBandCancel(taskID)
		}
		_ = fc.conn.SetWriteDeadline(time.Now().Add(40 * time.Millisecond))
		inbandDone := make(chan struct{})
		go func() {
			defer close(inbandDone)
			_ = fc.writeFrame(Frame{Type: frameCancel})
		}()
		select {
		case <-inbandDone:
		case <-time.After(45 * time.Millisecond):
		}
		// Give the server a short bounded grace window to flush its structured frameError
		// (preserving pre-start ResultUnknown=false vs post-start ResultUnknown=true)
		// before force-closing the transport.
		select {
		case <-done:
			return
		case <-time.After(120 * time.Millisecond):
		}
		closeConn()
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			<-watcherDone
		})
	}
}

func promoteTimeoutError(ctx context.Context, ce *CodedError, defaultHint string) *CodedError {
	if ce == nil {
		return nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) && (ce.Kind == ErrCanceled || ce.Kind == ErrTimeout) {
		ce.Kind = ErrTimeout
		ce.Code = 124
		ce.Retryable = false
		if ce.Message == "" || ce.Message == context.Canceled.Error() {
			ce.Message = context.DeadlineExceeded.Error()
		}
		if ce.Hint == "" {
			ce.Hint = defaultHint
		}
	}
	return ce
}

// List returns active host connection statuses from the server.
func (c *Client) List(ctx context.Context) ([]core.ConnStatus, error) {
	fc, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer fc.conn.Close()

	if err := fc.writeFrame(Frame{
		Type:            frameReq,
		ProtocolVersion: ProtocolVersion,
		Op:              OpList,
	}); err != nil {
		return nil, ClassifyError(err)
	}
	resp, err := fc.readFrame()
	if err != nil {
		return nil, ClassifyError(err)
	}
	if resp.Type == frameError {
		return nil, codedErrorFromFrame(resp)
	}
	return resp.Hosts, nil
}

// Status returns the connection status of a single host target string using strict matching.
func (c *Client) Status(ctx context.Context, host string) (core.ConnStatus, error) {
	target, _, err := ParseTargetSpec(TargetParseInput{RawHost: host})
	if err != nil {
		return core.ConnStatus{}, err
	}
	return c.StatusTarget(ctx, target)
}

// StatusTarget queries connection status with full validated target constraints.
func (c *Client) StatusTarget(ctx context.Context, target TargetSpec) (core.ConnStatus, error) {
	valid, err := target.Validate()
	if err != nil {
		return core.ConnStatus{}, err
	}
	if _, err := c.ensureCapabilities(ctx, CapStrictTarget); err != nil {
		return core.ConnStatus{}, err
	}

	fc, err := c.dial(ctx)
	if err != nil {
		return core.ConnStatus{}, err
	}
	defer fc.conn.Close()

	if err := fc.writeFrame(Frame{
		Type:            frameReq,
		ProtocolVersion: ProtocolVersion,
		Op:              OpStatus,
		Host:            valid.RawHost,
		User:            valid.User,
		Port:            valid.Port,
		Target:          &valid,
	}); err != nil {
		return core.ConnStatus{}, ClassifyError(err)
	}
	resp, err := fc.readFrame()
	if err != nil {
		return core.ConnStatus{}, ClassifyError(err)
	}
	if resp.Type == frameError {
		return core.ConnStatus{}, codedErrorFromFrame(resp)
	}
	if resp.Status == nil {
		return core.ConnStatus{Alias: valid.RawHost, State: core.StateDisconnected}, nil
	}
	return *resp.Status, nil
}

// Exec executes a remote command over the multiplexed connection, streaming stdio and returning exit code.
func (c *Client) Exec(ctx context.Context, req ExecRequest) (int, error) {
	target, err := TargetFromLegacy(req.Target, req.Host, req.User, req.Port)
	if err != nil {
		return 2, err
	}
	if req.NonInteractive {
		isShell := req.Command == "" && len(req.Args) == 0 && !req.RawCommand
		if isShell {
			return 2, &CodedError{
				Kind:    ErrInvalidArgs,
				Code:    2,
				Message: "--non-interactive requires a remote command (refusing to start an interactive shell)",
				Hint:    "请显式传入远端命令或使用 ressh script",
			}
		}
		if req.TTY {
			return 2, &CodedError{
				Kind:    ErrOptionConflict,
				Code:    2,
				Message: "--non-interactive conflicts with PTY allocation (-t)",
				Hint:    "非交互模式请勿同时指定 -t",
			}
		}
	}

	info, err := c.ensureCapabilities(ctx, CapStrictTarget, CapExecSemantics)
	if err != nil {
		return 3, err
	}

	fc, err := c.dial(ctx)
	if err != nil {
		return 1, err
	}

	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			_ = fc.conn.Close()
		})
	}
	defer closeConn()

	taskID := newTaskID()
	if err := fc.writeFrame(Frame{
		Type:            frameReq,
		ProtocolVersion: ProtocolVersion,
		TaskID:          taskID,
		Op:              OpExec,
		Host:            target.RawHost,
		User:            target.User,
		Port:            target.Port,
		Target:          &target,
		Command:         req.Command,
		Args:            req.Args,
		RawCommand:      req.RawCommand,
		NonInteractive:  req.NonInteractive,
		TTY:             req.TTY,
		Rows:            req.Rows,
		Cols:            req.Cols,
	}); err != nil {
		return 1, ClassifyError(err)
	}

	done := make(chan struct{})
	abortCh := make(chan struct{})
	var abortOnce sync.Once
	triggerAbort := func() {
		abortOnce.Do(func() {
			close(abortCh)
		})
	}
	stopWatcher := c.startCancelWatcher(ctx, info, taskID, fc, closeConn, abortCh)
	var resizeWg sync.WaitGroup
	defer func() {
		close(done)
		resizeWg.Wait()
		stopWatcher()
	}()

	// Terminal window resize forwarder.
	if req.ResizeCh != nil {
		resizeWg.Add(1)
		go func() {
			defer resizeWg.Done()
			for {
				select {
				case <-done:
					return
				case sz, ok := <-req.ResizeCh:
					if !ok {
						return
					}
					if sz[0] > 0 && sz[1] > 0 {
						if werr := fc.writeFrame(Frame{Type: frameResize, Rows: sz[0], Cols: sz[1]}); werr != nil {
							return
						}
					}
				}
			}
		}()
	}

	// Stdin pump: strictly distinguishes clean io.EOF from read errors (including
	// partial bytes returned alongside a non-EOF error like io.ErrUnexpectedEOF).
	// On read error, NEVER sends the corrupted partial chunk or frameStdinEOF; instead
	// cancels the remote task and records the input error so remote exit 0 cannot mask it.
	var (
		stdinErrMu    sync.Mutex
		stdinReadErr  error
		stdinSentAny  atomic.Bool
		stdinFinished = make(chan struct{})
	)
	recordStdinErr := func(e error) {
		stdinErrMu.Lock()
		if stdinReadErr == nil {
			stdinReadErr = e
		}
		stdinErrMu.Unlock()
	}
	getStdinErr := func() error {
		stdinErrMu.Lock()
		defer stdinErrMu.Unlock()
		return stdinReadErr
	}

	if req.Stdin != nil {
		go func() {
			defer close(stdinFinished)
			buf := make([]byte, streamChunkSize)
			for {
				select {
				case <-done:
					return
				default:
				}
				n, rerr := req.Stdin.Read(buf)
				if rerr != nil && !errors.Is(rerr, io.EOF) {
					// Input stream failed (possibly alongside partial bytes n > 0):
					// do NOT flush the partial broken chunk and do NOT send frameStdinEOF.
					recordStdinErr(rerr)
					triggerAbort()
					return
				}
				if n > 0 {
					chunk := make([]byte, n)
					copy(chunk, buf[:n])
					if werr := fc.writeFrame(Frame{Type: frameStdin, Data: chunk}); werr != nil {
						return
					}
					stdinSentAny.Store(true)
				}
				if errors.Is(rerr, io.EOF) {
					_ = fc.writeFrame(Frame{Type: frameStdinEOF})
					return
				}
			}
		}()
	} else {
		_ = fc.writeFrame(Frame{Type: frameStdinEOF})
		close(stdinFinished)
	}

	buildStdinCodedErr := func(rerr error) *CodedError {
		// Remote command was already launched via OpExec; if any prior stdin bytes were sent
		// (or remote already completed), remote state may have partially executed -> result_unknown.
		partial := stdinSentAny.Load()
		kind := ErrIO
		hint := "本地输入读取失败，已中止远端任务且不会自动重放"
		if partial {
			kind = ErrResultUnknown
			hint = "输入流在已发送部分数据后读取失败，已取消远端任务；远端可能已部分执行，请核对远端状态且勿盲目重试"
		}
		return &CodedError{
			Kind:          kind,
			Code:          1,
			Retryable:     false,
			ResultUnknown: partial,
			Message:       fmt.Sprintf("read stdin failed: %v", rerr),
			Hint:          hint,
			Cause:         rerr,
		}
	}

	for {
		f, err := fc.readFrame()
		if err != nil {
			// Check whether local stdin error caused the abort.
			if serr := getStdinErr(); serr != nil {
				return 1, buildStdinCodedErr(serr)
			}
			// Give stdin pump a tiny window if it just triggered abort concurrently.
			select {
			case <-stdinFinished:
				if serr := getStdinErr(); serr != nil {
					return 1, buildStdinCodedErr(serr)
				}
			case <-time.After(10 * time.Millisecond):
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				ce := ClassifyError(ctxErr)
				return ce.Code, ce
			}
			return 1, &CodedError{
				Kind:          ErrResultUnknown,
				Code:          1,
				Retryable:     false,
				ResultUnknown: true,
				Message:       fmt.Sprintf("IPC stream closed before remote exit status was received: %v", err),
				Hint:          "远端命令可能仍在运行或已部分生效，请先核对远端状态再决定是否重试",
				Cause:         err,
			}
		}
		switch f.Type {
		case frameStdout:
			if req.Stdout != nil && len(f.Data) > 0 {
				if _, werr := req.Stdout.Write(f.Data); werr != nil {
					triggerAbort()
					return 1, werr
				}
			}
		case frameStderr:
			if req.Stderr != nil && len(f.Data) > 0 {
				if _, werr := req.Stderr.Write(f.Data); werr != nil {
					triggerAbort()
					return 1, werr
				}
			}
		case frameExit:
			// Never let a remote exit 0 mask a local stdin read failure!
			if serr := getStdinErr(); serr != nil {
				ce := buildStdinCodedErr(serr)
				ce.ResultUnknown = true // remote already exited while input stream failed
				ce.Kind = ErrResultUnknown
				return 1, ce
			}
			return f.Code, nil
		case frameError:
			if serr := getStdinErr(); serr != nil {
				return 1, buildStdinCodedErr(serr)
			}
			ce := promoteTimeoutError(ctx, codedErrorFromFrame(f), "命令执行超时，远端状态可能未知；请先确认远端状态再决定是否重试")
			return ce.Code, ce
		}
	}
}

// SFTPPut uploads data via the safe atomic SFTP path.
func (c *Client) SFTPPut(ctx context.Context, host, remotePath string, r io.Reader, mode os.FileMode) error {
	_, err := c.SFTPPutSafe(ctx, SFTPPutRequest{
		Host:            host,
		RemotePath:      remotePath,
		Reader:          r,
		Mode:            mode,
		HasMode:         mode != 0,
		NoFollowSymlink: true,
	})
	return err
}

// SFTPPutSafe uploads data with strict target validation, optional size/SHA-256 verification, and atomic commit.
func (c *Client) SFTPPutSafe(ctx context.Context, req SFTPPutRequest) (SFTPPutResult, error) {
	target, err := TargetFromLegacy(req.Target, req.Host, "", 0)
	if err != nil {
		return SFTPPutResult{}, err
	}
	info, err := c.ensureCapabilities(ctx, CapStrictTarget, CapSafeCopy)
	if err != nil {
		return SFTPPutResult{}, err
	}

	fc, err := c.dial(ctx)
	if err != nil {
		return SFTPPutResult{}, err
	}
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			_ = fc.conn.Close()
		})
	}
	defer closeConn()

	taskID := newTaskID()
	if err := fc.writeFrame(Frame{
		Type:            frameReq,
		ProtocolVersion: ProtocolVersion,
		TaskID:          taskID,
		Op:              OpSFTPPut,
		Host:            target.RawHost,
		User:            target.User,
		Port:            target.Port,
		Target:          &target,
		Path:            req.RemotePath,
		Mode:            uint32(req.Mode),
		HasMode:         req.HasMode,
		ExplicitMode:    req.ExplicitMode,
		ExpectedSize:    req.ExpectedSize,
		HasExpectedSize: req.HasExpectedSize,
		ExpectedSHA256:  req.ExpectedSHA256,
		RequireSHA256:   req.RequireSHA256,
		NoFollowSymlink: req.NoFollowSymlink,
	}); err != nil {
		return SFTPPutResult{}, ClassifyError(err)
	}

	stopWatcher := c.startCancelWatcher(ctx, info, taskID, fc, closeConn, nil)
	defer stopWatcher()

	type putResp struct {
		res SFTPPutResult
		err error
	}
	respCh := make(chan putResp, 1)
	go func() {
		for {
			f, rerr := fc.readFrame()
			if rerr != nil {
				respCh <- putResp{err: rerr}
				return
			}
			switch f.Type {
			case frameResp:
				if f.OK {
					respCh <- putResp{res: SFTPPutResult{
						BytesWritten: f.Size,
						SHA256:       f.SHA256,
						Replaced:     f.Replaced,
					}}
				} else {
					respCh <- putResp{err: errors.New("sftp_put failed")}
				}
				return
			case frameError:
				respCh <- putResp{err: codedErrorFromFrame(f)}
				return
			}
		}
	}()

	awaitPutErr := func(werr error) error {
		select {
		case pr := <-respCh:
			if pr.err != nil {
				if ce, ok := AsCodedError(pr.err); ok {
					return promoteTimeoutError(ctx, ce, "")
				}
			}
		case <-time.After(300 * time.Millisecond):
		case <-ctx.Done():
			return ClassifyError(ctx.Err())
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ClassifyError(ctxErr)
		}
		return ClassifyError(werr)
	}

	buf := make([]byte, streamChunkSize)
	sentEOF := false
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			ce := ClassifyError(ctxErr)
			ce.ResultUnknown = false // never sent EOF / commit
			return SFTPPutResult{}, ce
		}
		n, rerr := req.Reader.Read(buf)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			_ = fc.writeFrame(Frame{Type: frameCancel})
			closeConn()
			return SFTPPutResult{}, &CodedError{
				Kind:      ErrIO,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("read upload source failed: %v", rerr),
				Cause:     rerr,
			}
		}
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			if werr := fc.writeFrame(Frame{Type: frameData, Data: chunk}); werr != nil {
				return SFTPPutResult{}, awaitPutErr(werr)
			}
		}
		if errors.Is(rerr, io.EOF) {
			if werr := fc.writeFrame(Frame{Type: frameEOF}); werr != nil {
				return SFTPPutResult{}, awaitPutErr(werr)
			}
			sentEOF = true
			break
		}
	}

	pr := <-respCh
	if pr.err != nil {
		if ce, ok := AsCodedError(pr.err); ok {
			return SFTPPutResult{}, promoteTimeoutError(ctx, ce, "")
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			ce := ClassifyError(ctxErr)
			if sentEOF {
				ce.ResultUnknown = true
			}
			return SFTPPutResult{}, ce
		}
		if sentEOF {
			return SFTPPutResult{}, &CodedError{
				Kind:          ErrResultUnknown,
				Code:          1,
				Retryable:     false,
				ResultUnknown: true,
				Message:       fmt.Sprintf("upload commit response lost: %v", pr.err),
				Hint:          "文件提交响应丢失，远端目标文件状态未知；请先核对远端文件大小与哈希再决定是否重试",
				Cause:         pr.err,
			}
		}
		return SFTPPutResult{}, ClassifyError(pr.err)
	}
	if req.RequireSHA256 && strings.TrimSpace(pr.res.SHA256) == "" {
		return SFTPPutResult{}, &CodedError{
			Kind:      ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("upload strict checksum requested for %q but server returned empty SHA-256", req.RemotePath),
			Hint:      "严格校验模式要求服务端返回 SHA-256 摘要，请升级服务端或重新核对远端文件",
		}
	}
	return pr.res, nil
}

// SFTPGet downloads remotePath from host and writes it to w.
func (c *Client) SFTPGet(ctx context.Context, host, remotePath string, w io.Writer) error {
	_, err := c.SFTPGetSafe(ctx, SFTPGetRequest{
		Host:            host,
		RemotePath:      remotePath,
		Writer:          w,
		NoFollowSymlink: true,
	})
	return err
}

// SFTPGetSafe downloads a file and returns verified remote byte length, SHA-256, and mode.
func (c *Client) SFTPGetSafe(ctx context.Context, req SFTPGetRequest) (SFTPGetResult, error) {
	target, err := TargetFromLegacy(req.Target, req.Host, "", 0)
	if err != nil {
		return SFTPGetResult{}, err
	}
	info, err := c.ensureCapabilities(ctx, CapStrictTarget, CapSafeCopy)
	if err != nil {
		return SFTPGetResult{}, err
	}

	fc, err := c.dial(ctx)
	if err != nil {
		return SFTPGetResult{}, err
	}
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			_ = fc.conn.Close()
		})
	}
	defer closeConn()

	taskID := newTaskID()
	if err := fc.writeFrame(Frame{
		Type:            frameReq,
		ProtocolVersion: ProtocolVersion,
		TaskID:          taskID,
		Op:              OpSFTPGet,
		Host:            target.RawHost,
		User:            target.User,
		Port:            target.Port,
		Target:          &target,
		Path:            req.RemotePath,
		RequireSHA256:   req.RequireSHA256,
		NoFollowSymlink: req.NoFollowSymlink,
	}); err != nil {
		return SFTPGetResult{}, ClassifyError(err)
	}

	abortCh := make(chan struct{})
	var abortOnce sync.Once
	triggerAbort := func() {
		abortOnce.Do(func() {
			close(abortCh)
		})
	}
	stopWatcher := c.startCancelWatcher(ctx, info, taskID, fc, closeConn, abortCh)
	defer stopWatcher()

	var totalReceived int64
	for {
		f, rerr := fc.readFrame()
		if rerr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				ce := ClassifyError(ctxErr)
				ce.ResultUnknown = false
				return SFTPGetResult{}, ce
			}
			return SFTPGetResult{}, &CodedError{
				Kind:      ErrConnectionLost,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("read sftp_get frame: %v", rerr),
				Cause:     rerr,
			}
		}
		switch f.Type {
		case frameData:
			if len(f.Data) > 0 {
				n, werr := req.Writer.Write(f.Data)
				if n > 0 {
					totalReceived += int64(n)
				}
				if werr != nil {
					triggerAbort()
					return SFTPGetResult{}, werr
				}
				if n != len(f.Data) {
					triggerAbort()
					return SFTPGetResult{}, io.ErrShortWrite
				}
			}
		case frameEOF:
			if totalReceived != f.Size {
				return SFTPGetResult{}, &CodedError{
					Kind:      ErrChecksumMismatch,
					Code:      1,
					Retryable: false,
					Message:   fmt.Sprintf("download length mismatch for %q: received %d bytes, server reported %d", req.RemotePath, totalReceived, f.Size),
					Hint:      "下载数据长度与服务端声明不符，已拒绝提交",
				}
			}
			if f.HasSourceSize && totalReceived != f.SourceSize {
				return SFTPGetResult{}, &CodedError{
					Kind:      ErrChecksumMismatch,
					Code:      1,
					Retryable: false,
					Message:   fmt.Sprintf("download truncated for %q: received %d bytes, source size %d", req.RemotePath, totalReceived, f.SourceSize),
					Hint:      "下载字节数与源文件声明大小不一致，已拒绝提交",
				}
			}
			if req.RequireSHA256 && strings.TrimSpace(f.SHA256) == "" {
				return SFTPGetResult{}, &CodedError{
					Kind:      ErrChecksumMismatch,
					Code:      1,
					Retryable: false,
					Message:   fmt.Sprintf("download strict checksum requested for %q but server returned empty SHA-256", req.RemotePath),
					Hint:      "严格校验模式要求服务端提供 SHA-256 摘要，缺失摘要已拒绝提交",
				}
			}
			return SFTPGetResult{
				BytesRead:     f.Size,
				SourceSize:    f.SourceSize,
				HasSourceSize: f.HasSourceSize,
				SHA256:        f.SHA256,
				Mode:          os.FileMode(f.Mode),
				HasMode:       f.HasMode || f.Mode != 0,
			}, nil
		case frameError:
			ce := promoteTimeoutError(ctx, codedErrorFromFrame(f), "")
			return SFTPGetResult{}, ce
		}
	}
}

// SFTPStat performs a non-following Lstat on remotePath via IPC.
func (c *Client) SFTPStat(ctx context.Context, target TargetSpec, remotePath string) (SFTPEntry, error) {
	valid, err := target.Validate()
	if err != nil {
		return SFTPEntry{}, err
	}
	if _, err := c.ensureCapabilities(ctx, CapStrictTarget, CapSafeCopy); err != nil {
		return SFTPEntry{}, err
	}
	fc, err := c.dial(ctx)
	if err != nil {
		return SFTPEntry{}, err
	}
	defer fc.conn.Close()

	if err := fc.writeFrame(Frame{
		Type:            frameReq,
		ProtocolVersion: ProtocolVersion,
		Op:              OpSFTPStat,
		Host:            valid.RawHost,
		User:            valid.User,
		Port:            valid.Port,
		Target:          &valid,
		Path:            remotePath,
	}); err != nil {
		return SFTPEntry{}, ClassifyError(err)
	}
	resp, err := fc.readFrame()
	if err != nil {
		return SFTPEntry{}, ClassifyError(err)
	}
	if resp.Type == frameError {
		return SFTPEntry{}, codedErrorFromFrame(resp)
	}
	if resp.Entry == nil {
		return SFTPEntry{}, &CodedError{Kind: ErrInternal, Code: 1, Message: "missing sftp_stat entry in response"}
	}
	return *resp.Entry, nil
}

// SFTPList reads a remote directory via IPC without following symlinks.
func (c *Client) SFTPList(ctx context.Context, target TargetSpec, remotePath string) ([]SFTPEntry, error) {
	valid, err := target.Validate()
	if err != nil {
		return nil, err
	}
	if _, err := c.ensureCapabilities(ctx, CapStrictTarget, CapRecursiveCopy); err != nil {
		return nil, err
	}
	fc, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer fc.conn.Close()

	if err := fc.writeFrame(Frame{
		Type:            frameReq,
		ProtocolVersion: ProtocolVersion,
		Op:              OpSFTPList,
		Host:            valid.RawHost,
		User:            valid.User,
		Port:            valid.Port,
		Target:          &valid,
		Path:            remotePath,
	}); err != nil {
		return nil, ClassifyError(err)
	}
	resp, err := fc.readFrame()
	if err != nil {
		return nil, ClassifyError(err)
	}
	if resp.Type == frameError {
		return nil, codedErrorFromFrame(resp)
	}
	return resp.Entries, nil
}

// SFTPMkdir creates a remote directory (and missing parents) via IPC.
func (c *Client) SFTPMkdir(ctx context.Context, target TargetSpec, remotePath string, mode os.FileMode) error {
	valid, err := target.Validate()
	if err != nil {
		return err
	}
	if _, err := c.ensureCapabilities(ctx, CapStrictTarget, CapRecursiveCopy); err != nil {
		return err
	}
	fc, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer fc.conn.Close()

	if err := fc.writeFrame(Frame{
		Type:            frameReq,
		ProtocolVersion: ProtocolVersion,
		Op:              OpSFTPMkdir,
		Host:            valid.RawHost,
		User:            valid.User,
		Port:            valid.Port,
		Target:          &valid,
		Path:            remotePath,
		Mode:            uint32(mode),
	}); err != nil {
		return ClassifyError(err)
	}
	resp, err := fc.readFrame()
	if err != nil {
		return ClassifyError(err)
	}
	if resp.Type == frameError {
		return codedErrorFromFrame(resp)
	}
	return nil
}
