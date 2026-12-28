package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"ssh-continue/internal/core"
)

// Op identifies an IPC RPC operation.
type Op string

const (
	OpPing    Op = "ping"
	OpList    Op = "list"
	OpStatus  Op = "status"
	OpExec    Op = "exec"
	OpSFTPPut Op = "sftp_put"
	OpSFTPGet Op = "sftp_get"
)

const (
	frameReq      = "req"
	frameResp     = "resp"
	frameError    = "error"
	frameStdin    = "stdin"
	frameStdinEOF = "stdin_eof"
	frameCancel   = "cancel"
	frameStdout   = "stdout"
	frameStderr   = "stderr"
	frameExit     = "exit"
	frameData     = "data"
	frameEOF      = "eof"

	streamChunkSize = 32 * 1024
)

// Frame is a single NDJSON message exchanged over the local IPC transport.
// Byte slices are serialized as standard base64 by encoding/json.
type Frame struct {
	Type    string            `json:"type"`
	Op      Op                `json:"op,omitempty"`
	Host    string            `json:"host,omitempty"`
	User    string            `json:"user,omitempty"`
	Port    int               `json:"port,omitempty"`
	Command string            `json:"command,omitempty"`
	Args    []string          `json:"args,omitempty"`
	TTY     bool              `json:"tty,omitempty"`
	Path    string            `json:"path,omitempty"`
	Mode    uint32            `json:"mode,omitempty"`
	Data    []byte            `json:"data,omitempty"`
	Code    int               `json:"code,omitempty"`
	OK      bool              `json:"ok,omitempty"`
	Error   string            `json:"error,omitempty"`
	Hosts   []core.ConnStatus `json:"hosts,omitempty"`
	Status  *core.ConnStatus  `json:"status,omitempty"`
}

// ExecRequest describes a multiplexed remote command execution over IPC.
type ExecRequest struct {
	Host    string
	User    string
	Port    int
	Command string
	Args    []string
	TTY     bool
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
}

// Handler serves incoming IPC operations.
type Handler interface {
	List(ctx context.Context) ([]core.ConnStatus, error)
	Status(ctx context.Context, host string) (core.ConnStatus, error)
	Exec(ctx context.Context, req ExecRequest) (int, error)
	SFTPPut(ctx context.Context, host string, remotePath string, r io.Reader, mode os.FileMode) error
	SFTPGet(ctx context.Context, host string, remotePath string, w io.Writer) error
}

type frameConn struct {
	conn net.Conn
	r    *bufio.Reader
	wmu  sync.Mutex
	w    *bufio.Writer
}

func newFrameConn(c net.Conn) *frameConn {
	return &frameConn{
		conn: c,
		r:    bufio.NewReaderSize(c, 64*1024),
		w:    bufio.NewWriterSize(c, 64*1024),
	}
}

func (fc *frameConn) readFrame() (Frame, error) {
	line, err := fc.r.ReadBytes('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && len(line) > 0 {
			var f Frame
			if uerr := json.Unmarshal(line, &f); uerr == nil {
				return f, nil
			}
		}
		return Frame{}, err
	}
	var f Frame
	if err := json.Unmarshal(line, &f); err != nil {
		return Frame{}, fmt.Errorf("decode frame: %w", err)
	}
	return f, nil
}

func (fc *frameConn) writeFrame(f Frame) error {
	payload, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("encode frame: %w", err)
	}
	payload = append(payload, '\n')

	fc.wmu.Lock()
	defer fc.wmu.Unlock()
	if _, err := fc.w.Write(payload); err != nil {
		return err
	}
	return fc.w.Flush()
}

type streamFrameWriter struct {
	fc        *frameConn
	frameType string
}

func (w *streamFrameWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > streamChunkSize {
			n = streamChunkSize
		}
		chunk := make([]byte, n)
		copy(chunk, p[:n])
		if err := w.fc.writeFrame(Frame{
			Type: w.frameType,
			Data: chunk,
		}); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}
