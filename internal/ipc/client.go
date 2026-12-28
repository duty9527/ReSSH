package ipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"ssh-continue/internal/core"
)

// Client calls an IPC Server over a local Named Pipe or Unix socket.
type Client struct {
	endpoint string
}

// NewClient returns an IPC Client targeting endpoint (or DefaultEndpoint() if empty).
func NewClient(endpoint string) *Client {
	return &Client{endpoint: endpoint}
}

func (c *Client) dial(ctx context.Context) (*frameConn, error) {
	ep := c.endpoint
	if ep == "" {
		ep = DefaultEndpoint()
	}
	conn, err := Dial(ctx, ep)
	if err != nil {
		return nil, err
	}
	return newFrameConn(conn), nil
}

// Ping checks whether the IPC server is reachable.
func (c *Client) Ping(ctx context.Context) error {
	fc, err := c.dial(ctx)
	if err != nil {
		return err
	}
	defer fc.conn.Close()

	if err := fc.writeFrame(Frame{Type: frameReq, Op: OpPing}); err != nil {
		return err
	}
	resp, err := fc.readFrame()
	if err != nil {
		return err
	}
	if resp.Type == frameError {
		return errors.New(resp.Error)
	}
	if !resp.OK {
		return errors.New("ping failed")
	}
	return nil
}

// List returns active host connection statuses from the server.
func (c *Client) List(ctx context.Context) ([]core.ConnStatus, error) {
	fc, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer fc.conn.Close()

	if err := fc.writeFrame(Frame{Type: frameReq, Op: OpList}); err != nil {
		return nil, err
	}
	resp, err := fc.readFrame()
	if err != nil {
		return nil, err
	}
	if resp.Type == frameError {
		return nil, errors.New(resp.Error)
	}
	return resp.Hosts, nil
}

// Status returns the connection status of a single host alias.
func (c *Client) Status(ctx context.Context, host string) (core.ConnStatus, error) {
	fc, err := c.dial(ctx)
	if err != nil {
		return core.ConnStatus{}, err
	}
	defer fc.conn.Close()

	if err := fc.writeFrame(Frame{Type: frameReq, Op: OpStatus, Host: host}); err != nil {
		return core.ConnStatus{}, err
	}
	resp, err := fc.readFrame()
	if err != nil {
		return core.ConnStatus{}, err
	}
	if resp.Type == frameError {
		return core.ConnStatus{}, errors.New(resp.Error)
	}
	if resp.Status == nil {
		return core.ConnStatus{Alias: host, State: core.StateDisconnected}, nil
	}
	return *resp.Status, nil
}

// Exec executes a remote command over the multiplexed connection, streaming stdio and returning exit code.
func (c *Client) Exec(ctx context.Context, req ExecRequest) (int, error) {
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

	if err := fc.writeFrame(Frame{
		Type:    frameReq,
		Op:      OpExec,
		Host:    req.Host,
		User:    req.User,
		Port:    req.Port,
		Command: req.Command,
		Args:    req.Args,
		TTY:     req.TTY,
	}); err != nil {
		return 1, err
	}

	done := make(chan struct{})
	defer close(done)

	// Cancellation watcher.
	go func() {
		select {
		case <-ctx.Done():
			_ = fc.writeFrame(Frame{Type: frameCancel})
			closeConn()
		case <-done:
		}
	}()

	// Stdin pump.
	if req.Stdin != nil {
		go func() {
			buf := make([]byte, streamChunkSize)
			for {
				n, rerr := req.Stdin.Read(buf)
				if n > 0 {
					chunk := make([]byte, n)
					copy(chunk, buf[:n])
					if werr := fc.writeFrame(Frame{Type: frameStdin, Data: chunk}); werr != nil {
						return
					}
				}
				if rerr != nil {
					_ = fc.writeFrame(Frame{Type: frameStdinEOF})
					return
				}
				select {
				case <-done:
					return
				default:
				}
			}
		}()
	} else {
		_ = fc.writeFrame(Frame{Type: frameStdinEOF})
	}

	for {
		f, err := fc.readFrame()
		if err != nil {
			if ctx.Err() != nil {
				return 130, ctx.Err()
			}
			return 1, err
		}
		switch f.Type {
		case frameStdout:
			if req.Stdout != nil && len(f.Data) > 0 {
				if _, werr := req.Stdout.Write(f.Data); werr != nil {
					return 1, werr
				}
			}
		case frameStderr:
			if req.Stderr != nil && len(f.Data) > 0 {
				if _, werr := req.Stderr.Write(f.Data); werr != nil {
					return 1, werr
				}
			}
		case frameExit:
			return f.Code, nil
		case frameError:
			code := f.Code
			if code == 0 {
				code = 1
			}
			return code, errors.New(f.Error)
		}
	}
}

// SFTPPut uploads data from r to remotePath on host.
func (c *Client) SFTPPut(ctx context.Context, host, remotePath string, r io.Reader, mode os.FileMode) error {
	fc, err := c.dial(ctx)
	if err != nil {
		return err
	}
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			_ = fc.conn.Close()
		})
	}
	defer closeConn()

	if err := fc.writeFrame(Frame{
		Type: frameReq,
		Op:   OpSFTPPut,
		Host: host,
		Path: remotePath,
		Mode: uint32(mode),
	}); err != nil {
		return err
	}

	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			_ = fc.writeFrame(Frame{Type: frameCancel})
			closeConn()
		case <-done:
		}
	}()

	respCh := make(chan error, 1)
	go func() {
		for {
			f, rerr := fc.readFrame()
			if rerr != nil {
				respCh <- rerr
				return
			}
			switch f.Type {
			case frameResp:
				if f.OK {
					respCh <- nil
				} else {
					respCh <- errors.New("sftp_put failed")
				}
				return
			case frameError:
				respCh <- errors.New(f.Error)
				return
			}
		}
	}()

	buf := make([]byte, streamChunkSize)
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])
			if werr := fc.writeFrame(Frame{Type: frameData, Data: chunk}); werr != nil {
				select {
				case srvErr := <-respCh:
					if srvErr != nil {
						return srvErr
					}
				default:
				}
				return werr
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				_ = fc.writeFrame(Frame{Type: frameCancel})
				return rerr
			}
			if werr := fc.writeFrame(Frame{Type: frameEOF}); werr != nil {
				select {
				case srvErr := <-respCh:
					if srvErr != nil {
						return srvErr
					}
				default:
				}
				return werr
			}
			break
		}
	}

	return <-respCh
}

// SFTPGet downloads remotePath from host and writes it to w.
func (c *Client) SFTPGet(ctx context.Context, host, remotePath string, w io.Writer) error {
	fc, err := c.dial(ctx)
	if err != nil {
		return err
	}
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			_ = fc.conn.Close()
		})
	}
	defer closeConn()

	if err := fc.writeFrame(Frame{
		Type: frameReq,
		Op:   OpSFTPGet,
		Host: host,
		Path: remotePath,
	}); err != nil {
		return err
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = fc.writeFrame(Frame{Type: frameCancel})
			closeConn()
		case <-done:
		}
	}()

	for {
		f, rerr := fc.readFrame()
		if rerr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("read sftp_get frame: %w", rerr)
		}
		switch f.Type {
		case frameData:
			if len(f.Data) > 0 {
				if _, werr := w.Write(f.Data); werr != nil {
					return werr
				}
			}
		case frameEOF:
			return nil
		case frameError:
			return errors.New(f.Error)
		}
	}
}
