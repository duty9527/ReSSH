package ipc

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
)

// Server accepts IPC connections and dispatches requests to a Handler.
type Server struct {
	handler Handler

	mu     sync.Mutex
	ln     net.Listener
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewServer creates an IPC Server backed by handler.
func NewServer(handler Handler) *Server {
	return &Server{handler: handler}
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

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	fc := newFrameConn(conn)

	req, err := fc.readFrame()
	if err != nil {
		return
	}
	if req.Type != frameReq {
		_ = fc.writeFrame(Frame{Type: frameError, Error: "expected request frame"})
		return
	}

	switch req.Op {
	case OpPing:
		_ = fc.writeFrame(Frame{Type: frameResp, OK: true})

	case OpList:
		if s.handler == nil {
			_ = fc.writeFrame(Frame{Type: frameError, Error: "handler unavailable"})
			return
		}
		hosts, err := s.handler.List(ctx)
		if err != nil {
			_ = fc.writeFrame(Frame{Type: frameError, Error: err.Error()})
			return
		}
		_ = fc.writeFrame(Frame{Type: frameResp, OK: true, Hosts: hosts})

	case OpStatus:
		if s.handler == nil {
			_ = fc.writeFrame(Frame{Type: frameError, Error: "handler unavailable"})
			return
		}
		st, err := s.handler.Status(ctx, req.Host)
		if err != nil {
			_ = fc.writeFrame(Frame{Type: frameError, Error: err.Error()})
			return
		}
		_ = fc.writeFrame(Frame{Type: frameResp, OK: true, Status: &st})

	case OpExec:
		s.handleExec(ctx, fc, req)

	case OpSFTPPut:
		s.handleSFTPPut(ctx, fc, req)

	case OpSFTPGet:
		s.handleSFTPGet(ctx, fc, req)

	default:
		_ = fc.writeFrame(Frame{Type: frameError, Error: "unknown operation: " + string(req.Op)})
	}
}

func (s *Server) handleExec(ctx context.Context, fc *frameConn, req Frame) {
	if s.handler == nil {
		_ = fc.writeFrame(Frame{Type: frameError, Error: "handler unavailable"})
		return
	}

	execCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	stdinR, stdinW := io.Pipe()
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		defer stdinW.Close()
		for {
			f, err := fc.readFrame()
			if err != nil {
				cancel()
				return
			}
			switch f.Type {
			case frameStdin:
				if len(f.Data) > 0 {
					if _, werr := stdinW.Write(f.Data); werr != nil {
						return
					}
				}
			case frameStdinEOF:
				_ = stdinW.Close()
				return
			case frameCancel:
				cancel()
				return
			}
		}
	}()

	stdoutW := &streamFrameWriter{fc: fc, frameType: frameStdout}
	stderrW := &streamFrameWriter{fc: fc, frameType: frameStderr}

	code, err := s.handler.Exec(execCtx, ExecRequest{
		Host:    req.Host,
		User:    req.User,
		Port:    req.Port,
		Command: req.Command,
		Args:    req.Args,
		TTY:     req.TTY,
		Stdin:   stdinR,
		Stdout:  stdoutW,
		Stderr:  stderrW,
	})
	_ = stdinR.Close()

	if err != nil {
		_ = fc.writeFrame(Frame{Type: frameError, Error: err.Error(), Code: code})
	} else {
		_ = fc.writeFrame(Frame{Type: frameExit, Code: code})
	}
	_ = fc.conn.Close()
	<-pumpDone
}

func (s *Server) handleSFTPPut(ctx context.Context, fc *frameConn, req Frame) {
	if s.handler == nil {
		_ = fc.writeFrame(Frame{Type: frameError, Error: "handler unavailable"})
		return
	}

	putCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	pumpDone := make(chan struct{})
	go func() {
		defer close(pumpDone)
		for {
			f, err := fc.readFrame()
			if err != nil {
				_ = pw.CloseWithError(err)
				cancel()
				return
			}
			switch f.Type {
			case frameData:
				if len(f.Data) > 0 {
					if _, werr := pw.Write(f.Data); werr != nil {
						return
					}
				}
			case frameEOF:
				_ = pw.Close()
				return
			case frameCancel:
				_ = pw.CloseWithError(context.Canceled)
				cancel()
				return
			default:
				_ = pw.CloseWithError(errors.New("unexpected frame during sftp_put: " + f.Type))
				return
			}
		}
	}()

	err := s.handler.SFTPPut(putCtx, req.Host, req.Path, pr, os.FileMode(req.Mode))
	_ = pr.Close()
	if err != nil {
		_ = fc.writeFrame(Frame{Type: frameError, Error: err.Error()})
	} else {
		_ = fc.writeFrame(Frame{Type: frameResp, OK: true})
	}
	_ = fc.conn.Close()
	<-pumpDone
}

func (s *Server) handleSFTPGet(ctx context.Context, fc *frameConn, req Frame) {
	if s.handler == nil {
		_ = fc.writeFrame(Frame{Type: frameError, Error: "handler unavailable"})
		return
	}

	getCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Watch for cancel or disconnect while streaming file out.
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

	dataW := &streamFrameWriter{fc: fc, frameType: frameData}
	if err := s.handler.SFTPGet(getCtx, req.Host, req.Path, dataW); err != nil {
		_ = fc.writeFrame(Frame{Type: frameError, Error: err.Error()})
	} else {
		_ = fc.writeFrame(Frame{Type: frameEOF})
	}
	_ = fc.conn.Close()
	<-pumpDone
}
