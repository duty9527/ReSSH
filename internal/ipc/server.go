package ipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Server accepts IPC connections and dispatches requests to a Handler.
type Server struct {
	handler Handler

	mu     sync.Mutex
	info   ServerInfo
	ln     net.Listener
	cancel context.CancelFunc
	wg     sync.WaitGroup

	tasksMu sync.Mutex
	tasks   map[string]context.CancelFunc
}

// NewServer creates an IPC Server backed by handler with default protocol v2 metadata.
func NewServer(handler Handler) *Server {
	return NewServerWithInfo(handler, ServerInfo{})
}

// NewServerWithInfo creates an IPC Server with explicit build version/commit metadata.
func NewServerWithInfo(handler Handler, info ServerInfo) *Server {
	if info.ProtocolVersion <= 0 {
		info.ProtocolVersion = ProtocolVersion
	}
	if len(info.Capabilities) == 0 {
		info.Capabilities = AllCapabilities()
	}
	return &Server{
		handler: handler,
		info:    info,
		tasks:   make(map[string]context.CancelFunc),
	}
}

// SetServerInfo updates the server metadata advertised in OpPing responses.
func (s *Server) SetServerInfo(info ServerInfo) {
	if info.ProtocolVersion <= 0 {
		info.ProtocolVersion = ProtocolVersion
	}
	if len(info.Capabilities) == 0 {
		info.Capabilities = AllCapabilities()
	}
	s.mu.Lock()
	s.info = info
	s.mu.Unlock()
}

func (s *Server) serverInfo() ServerInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.info
	if len(out.Capabilities) > 0 {
		out.Capabilities = append([]string(nil), out.Capabilities...)
	}
	return out
}

func (s *Server) registerTask(taskID string, cancel context.CancelFunc) func() {
	if taskID == "" {
		return func() {}
	}
	s.tasksMu.Lock()
	s.tasks[taskID] = cancel
	s.tasksMu.Unlock()
	return func() {
		s.tasksMu.Lock()
		delete(s.tasks, taskID)
		s.tasksMu.Unlock()
	}
}

func (s *Server) cancelTask(taskID string) bool {
	if taskID == "" {
		return false
	}
	s.tasksMu.Lock()
	cancel, ok := s.tasks[taskID]
	s.tasksMu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
	return ok
}

// Serve accepts connections on ln until ctx is canceled or Close is called.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srvCtx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.ln = ln
	s.cancel = cancel
	s.mu.Unlock()

	defer func() {
		cancel()
		_ = ln.Close()
		s.wg.Wait()
	}()

	go func() {
		<-srvCtx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if srvCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConn(srvCtx, conn)
		}()
	}
}

// Close stops accepting new connections and cancels active request handlers.
func (s *Server) Close() error {
	s.mu.Lock()
	cancel := s.cancel
	ln := s.ln
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if ln != nil {
		err = ln.Close()
	}
	s.wg.Wait()
	return err
}

func checkClientProtocol(req Frame) error {
	if req.ProtocolVersion < MinSupportedClientProtocol {
		return &CodedError{
			Kind:      ErrVersionIncompatible,
			Code:      3,
			Retryable: false,
			Message: fmt.Sprintf(
				"client protocol version %d is too old for %s (server requires protocol >= %d to guarantee strict target matching and safe transfer)",
				req.ProtocolVersion, req.Op, MinSupportedClientProtocol,
			),
			Hint: "请升级 ressh CLI 至与当前 ReSSH 托盘服务一致的版本",
		}
	}
	return nil
}

func resolveFrameTarget(req Frame) (TargetSpec, error) {
	var spec TargetSpec
	if req.Target != nil {
		spec = *req.Target
	}
	return TargetFromLegacy(spec, req.Host, req.User, req.Port)
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	fc := newFrameConn(conn)

	req, err := fc.readFrame()
	if err != nil {
		return
	}
	if req.Type != frameReq {
		_ = fc.writeFrame(errorFrame(&CodedError{Kind: ErrInvalidArgs, Code: 2, Message: "expected request frame"}, 2))
		return
	}

	switch req.Op {
	case OpPing:
		info := s.serverInfo()
		_ = fc.writeFrame(Frame{
			Type:            frameResp,
			OK:              true,
			ProtocolVersion: info.ProtocolVersion,
			ServerVersion:   info.Version,
			ServerCommit:    info.Commit,
			BuildTime:       info.BuildTime,
			Capabilities:    info.Capabilities,
		})

	case OpCancel:
		ok := s.cancelTask(req.TaskID)
		_ = fc.writeFrame(Frame{Type: frameResp, OK: ok})

	case OpList:
		if s.handler == nil {
			_ = fc.writeFrame(errorFrame(errors.New("handler unavailable"), 1))
			return
		}
		hosts, err := s.handler.List(ctx)
		if err != nil {
			_ = fc.writeFrame(errorFrame(err, 1))
			return
		}
		_ = fc.writeFrame(Frame{Type: frameResp, OK: true, ProtocolVersion: s.serverInfo().ProtocolVersion, Hosts: hosts})

	case OpStatus:
		if err := checkClientProtocol(req); err != nil {
			_ = fc.writeFrame(errorFrame(err, 3))
			return
		}
		if s.handler == nil {
			_ = fc.writeFrame(errorFrame(errors.New("handler unavailable"), 1))
			return
		}
		target, err := resolveFrameTarget(req)
		if err != nil {
			_ = fc.writeFrame(errorFrame(err, 2))
			return
		}
		st, err := s.handler.Status(ctx, StatusRequest{Host: target.RawHost, Target: target})
		if err != nil {
			_ = fc.writeFrame(errorFrame(err, 1))
			return
		}
		_ = fc.writeFrame(Frame{Type: frameResp, OK: true, ProtocolVersion: s.serverInfo().ProtocolVersion, Status: &st})

	case OpExec:
		if err := checkClientProtocol(req); err != nil {
			_ = fc.writeFrame(errorFrame(err, 3))
			return
		}
		s.handleExec(ctx, fc, req)

	case OpSFTPPut:
		if err := checkClientProtocol(req); err != nil {
			_ = fc.writeFrame(errorFrame(err, 3))
			return
		}
		s.handleSFTPPut(ctx, fc, req)

	case OpSFTPGet:
		if err := checkClientProtocol(req); err != nil {
			_ = fc.writeFrame(errorFrame(err, 3))
			return
		}
		s.handleSFTPGet(ctx, fc, req)

	case OpSFTPStat:
		if err := checkClientProtocol(req); err != nil {
			_ = fc.writeFrame(errorFrame(err, 3))
			return
		}
		if s.handler == nil {
			_ = fc.writeFrame(errorFrame(errors.New("handler unavailable"), 1))
			return
		}
		target, err := resolveFrameTarget(req)
		if err != nil {
			_ = fc.writeFrame(errorFrame(err, 2))
			return
		}
		entry, err := s.handler.SFTPStat(ctx, target, req.Path)
		if err != nil {
			_ = fc.writeFrame(errorFrame(err, 1))
			return
		}
		_ = fc.writeFrame(Frame{Type: frameResp, OK: true, Entry: &entry})

	case OpSFTPList:
		if err := checkClientProtocol(req); err != nil {
			_ = fc.writeFrame(errorFrame(err, 3))
			return
		}
		if s.handler == nil {
			_ = fc.writeFrame(errorFrame(errors.New("handler unavailable"), 1))
			return
		}
		target, err := resolveFrameTarget(req)
		if err != nil {
			_ = fc.writeFrame(errorFrame(err, 2))
			return
		}
		entries, err := s.handler.SFTPList(ctx, target, req.Path)
		if err != nil {
			_ = fc.writeFrame(errorFrame(err, 1))
			return
		}
		_ = fc.writeFrame(Frame{Type: frameResp, OK: true, Entries: entries})

	case OpSFTPMkdir:
		if err := checkClientProtocol(req); err != nil {
			_ = fc.writeFrame(errorFrame(err, 3))
			return
		}
		if s.handler == nil {
			_ = fc.writeFrame(errorFrame(errors.New("handler unavailable"), 1))
			return
		}
		target, err := resolveFrameTarget(req)
		if err != nil {
			_ = fc.writeFrame(errorFrame(err, 2))
			return
		}
		if err := s.handler.SFTPMkdir(ctx, target, req.Path, os.FileMode(req.Mode)); err != nil {
			_ = fc.writeFrame(errorFrame(err, 1))
			return
		}
		_ = fc.writeFrame(Frame{Type: frameResp, OK: true})

	default:
		_ = fc.writeFrame(errorFrame(&CodedError{Kind: ErrInvalidArgs, Code: 2, Message: "unknown operation: " + string(req.Op)}, 2))
	}
}

func (s *Server) handleExec(ctx context.Context, fc *frameConn, req Frame) {
	if s.handler == nil {
		_ = fc.writeFrame(errorFrame(errors.New("handler unavailable"), 1))
		return
	}
	target, err := resolveFrameTarget(req)
	if err != nil {
		_ = fc.writeFrame(errorFrame(err, 2))
		return
	}

	execCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	unreg := s.registerTask(req.TaskID, cancel)
	defer unreg()

	stdinR, stdinW := io.Pipe()
	resizeCh := make(chan [2]int, 8)
	stdinCh := make(chan []byte, 16)

	// Dedicated writer goroutine decouples stdin backpressure from frame reading / cancel handling.
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer stdinW.Close()
		for {
			select {
			case <-execCtx.Done():
				_ = stdinW.CloseWithError(execCtx.Err())
				return
			case chunk, ok := <-stdinCh:
				if !ok {
					return
				}
				if _, werr := stdinW.Write(chunk); werr != nil {
					_ = stdinW.CloseWithError(werr)
					return
				}
			}
		}
	}()

	// Unblock stdin pipe and any backpressured stdout/stderr writes promptly when execCtx is canceled.
	handlerDone := make(chan struct{})
	closerDone := make(chan struct{})
	go func() {
		defer close(closerDone)
		select {
		case <-handlerDone:
			return
		case <-execCtx.Done():
			_ = stdinW.CloseWithError(execCtx.Err())
			_ = stdinR.CloseWithError(execCtx.Err())
			_ = fc.conn.SetWriteDeadline(time.Now())
		}
	}()

	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		stdinClosed := false
		closeStdinCh := func() {
			if !stdinClosed {
				close(stdinCh)
				stdinClosed = true
			}
		}
		defer closeStdinCh()

		for {
			f, err := fc.readFrame()
			if err != nil {
				cancel()
				return
			}
			switch f.Type {
			case frameStdin:
				if !stdinClosed && len(f.Data) > 0 {
					select {
					case stdinCh <- f.Data:
					case <-execCtx.Done():
						return
					}
				}
			case frameStdinEOF:
				closeStdinCh()
			case frameResize:
				if f.Rows > 0 && f.Cols > 0 {
					select {
					case resizeCh <- [2]int{f.Rows, f.Cols}:
					default:
						select {
						case <-resizeCh:
						default:
						}
						select {
						case resizeCh <- [2]int{f.Rows, f.Cols}:
						default:
						}
					}
				}
			case frameCancel:
				cancel()
				return
			}
		}
	}()

	stdoutW := &streamFrameWriter{ctx: execCtx, fc: fc, frameType: frameStdout}
	stderrW := &streamFrameWriter{ctx: execCtx, fc: fc, frameType: frameStderr}

	code, err := s.handler.Exec(execCtx, ExecRequest{
		Host:           target.RawHost,
		User:           target.User,
		Port:           target.Port,
		Target:         target,
		Command:        req.Command,
		Args:           req.Args,
		RawCommand:     req.RawCommand,
		NonInteractive: req.NonInteractive,
		TTY:            req.TTY,
		Rows:           req.Rows,
		Cols:           req.Cols,
		ResizeCh:       resizeCh,
		Stdin:          stdinR,
		Stdout:         stdoutW,
		Stderr:         stderrW,
	})
	_ = stdinR.Close()
	close(handlerDone)
	<-closerDone
	_ = fc.conn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))

	if err != nil {
		_ = fc.writeFrame(errorFrame(err, code))
	} else {
		_ = fc.writeFrame(Frame{Type: frameExit, Code: code})
	}
	cancel()
	_ = fc.conn.Close()
	<-pumpDone
	<-writerDone
}

func (s *Server) handleSFTPPut(ctx context.Context, fc *frameConn, req Frame) {
	if s.handler == nil {
		_ = fc.writeFrame(errorFrame(errors.New("handler unavailable"), 1))
		return
	}
	target, err := resolveFrameTarget(req)
	if err != nil {
		_ = fc.writeFrame(errorFrame(err, 2))
		return
	}

	putCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	unreg := s.registerTask(req.TaskID, cancel)
	defer unreg()

	pr, pw := io.Pipe()
	dataCh := make(chan []byte, 16)
	var pipeErrMu sync.Mutex
	var pipeErr error
	setPipeErr := func(e error) {
		pipeErrMu.Lock()
		if pipeErr == nil {
			pipeErr = e
		}
		pipeErrMu.Unlock()
	}

	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for {
			select {
			case <-putCtx.Done():
				_ = pw.CloseWithError(putCtx.Err())
				return
			case chunk, ok := <-dataCh:
				if !ok {
					pipeErrMu.Lock()
					perr := pipeErr
					pipeErrMu.Unlock()
					if perr != nil {
						_ = pw.CloseWithError(perr)
					} else {
						_ = pw.Close()
					}
					return
				}
				if _, werr := pw.Write(chunk); werr != nil {
					_ = pw.CloseWithError(werr)
					return
				}
			}
		}
	}()

	handlerDone := make(chan struct{})
	closerDone := make(chan struct{})
	go func() {
		defer close(closerDone)
		select {
		case <-handlerDone:
			return
		case <-putCtx.Done():
			_ = pw.CloseWithError(putCtx.Err())
			_ = pr.CloseWithError(putCtx.Err())
		}
	}()

	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		defer close(dataCh)
		for {
			f, err := fc.readFrame()
			if err != nil {
				setPipeErr(err)
				cancel()
				return
			}
			switch f.Type {
			case frameData:
				if len(f.Data) > 0 {
					select {
					case dataCh <- f.Data:
					case <-putCtx.Done():
						return
					}
				}
			case frameEOF:
				return
			case frameCancel:
				setPipeErr(context.Canceled)
				cancel()
				return
			default:
				setPipeErr(errors.New("unexpected frame during sftp_put: " + f.Type))
				cancel()
				return
			}
		}
	}()

	res, err := s.handler.SFTPPut(putCtx, SFTPPutRequest{
		Host:            target.RawHost,
		Target:          target,
		RemotePath:      req.Path,
		Reader:          pr,
		Mode:            os.FileMode(req.Mode),
		HasMode:         req.HasMode || req.Mode != 0,
		ExplicitMode:    req.ExplicitMode,
		ExpectedSize:    req.ExpectedSize,
		HasExpectedSize: req.HasExpectedSize,
		ExpectedSHA256:  req.ExpectedSHA256,
		RequireSHA256:   req.RequireSHA256,
		NoFollowSymlink: req.NoFollowSymlink,
	})
	_ = pr.Close()
	close(handlerDone)
	<-closerDone
	_ = fc.conn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
	if err == nil && req.RequireSHA256 && strings.TrimSpace(res.SHA256) == "" {
		err = &CodedError{
			Kind:      ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("upload strict checksum requested for %q but backend returned empty SHA-256", req.Path),
			Hint:      "严格校验模式要求返回服务端 SHA-256 摘要，请升级服务端或检查传输完整性",
		}
	}
	if err != nil {
		_ = fc.writeFrame(errorFrame(err, 1))
	} else {
		_ = fc.writeFrame(Frame{
			Type:     frameResp,
			OK:       true,
			Size:     res.BytesWritten,
			SHA256:   res.SHA256,
			Replaced: res.Replaced,
		})
	}
	cancel()
	_ = fc.conn.Close()
	<-pumpDone
	<-writerDone
}

func (s *Server) handleSFTPGet(ctx context.Context, fc *frameConn, req Frame) {
	if s.handler == nil {
		_ = fc.writeFrame(errorFrame(errors.New("handler unavailable"), 1))
		return
	}
	target, err := resolveFrameTarget(req)
	if err != nil {
		_ = fc.writeFrame(errorFrame(err, 2))
		return
	}

	getCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	unreg := s.registerTask(req.TaskID, cancel)
	defer unreg()

	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		for {
			f, err := fc.readFrame()
			if err != nil {
				cancel()
				return
			}
			if f.Type == frameCancel {
				cancel()
				return
			}
		}
	}()

	handlerDone := make(chan struct{})
	closerDone := make(chan struct{})
	go func() {
		defer close(closerDone)
		select {
		case <-handlerDone:
			return
		case <-getCtx.Done():
			_ = fc.conn.SetWriteDeadline(time.Now())
		}
	}()

	dataW := &streamFrameWriter{ctx: getCtx, fc: fc, frameType: frameData}
	res, err := s.handler.SFTPGet(getCtx, SFTPGetRequest{
		Host:            target.RawHost,
		Target:          target,
		RemotePath:      req.Path,
		Writer:          dataW,
		RequireSHA256:   req.RequireSHA256,
		NoFollowSymlink: req.NoFollowSymlink,
	})
	close(handlerDone)
	<-closerDone
	_ = fc.conn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))

	if err == nil {
		if res.HasSourceSize && res.BytesRead != res.SourceSize {
			err = &CodedError{
				Kind:      ErrChecksumMismatch,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("download truncated for %q: read %d bytes, source size %d", req.Path, res.BytesRead, res.SourceSize),
				Hint:      "远端文件读取字节数与源大小不一致，已拒绝提交",
			}
		} else if req.RequireSHA256 && strings.TrimSpace(res.SHA256) == "" {
			err = &CodedError{
				Kind:      ErrChecksumMismatch,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("download strict checksum requested for %q but backend returned empty SHA-256", req.Path),
				Hint:      "严格校验模式要求服务端返回 SHA-256 摘要，已拒绝提交",
			}
		}
	}

	if err != nil {
		_ = fc.writeFrame(errorFrame(err, 1))
	} else {
		_ = fc.writeFrame(Frame{
			Type:          frameEOF,
			Size:          res.BytesRead,
			SourceSize:    res.SourceSize,
			HasSourceSize: res.HasSourceSize,
			SHA256:        res.SHA256,
			Mode:          uint32(res.Mode),
			HasMode:       res.HasMode,
		})
	}
	cancel()
	_ = fc.conn.Close()
	<-pumpDone
}
