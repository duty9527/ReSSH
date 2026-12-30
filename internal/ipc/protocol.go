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
	"time"

	"ssh-continue/internal/core"
)

const (
	// ProtocolVersion is the current local IPC protocol version supporting capability negotiation,
	// strict target verification, atomic safe transfers, recursive SFTP ops, and out-of-band cancel.
	ProtocolVersion = 2

	// MinSupportedClientProtocol is the minimum client protocol version required by the server
	// for operations that depend on strict target constraints and safe commit semantics.
	MinSupportedClientProtocol = 2
)

// Capability identifiers advertised by the IPC server in OpPing responses.
const (
	CapStrictTarget       = "strict_target"
	CapSafeCopy           = "safe_copy"
	CapRecursiveCopy      = "recursive_copy"
	CapConcurrencyControl = "concurrency_control"
	CapDoctorInfo         = "doctor_info"
	CapExecSemantics      = "exec_semantics"
	CapOutOfBandCancel    = "oob_cancel"
)

// AllCapabilities returns the full list of capabilities supported by this server build.
func AllCapabilities() []string {
	return []string{
		CapStrictTarget,
		CapSafeCopy,
		CapRecursiveCopy,
		CapConcurrencyControl,
		CapDoctorInfo,
		CapExecSemantics,
		CapOutOfBandCancel,
	}
}

// ServerInfo describes the running IPC server's version and advertised capabilities.
type ServerInfo struct {
	ProtocolVersion int      `json:"protocol_version"`
	Version         string   `json:"version,omitempty"`
	Commit          string   `json:"commit,omitempty"`
	BuildTime       string   `json:"build_time,omitempty"`
	Capabilities    []string `json:"capabilities,omitempty"`
}

// HasCapability reports whether info advertises cap.
func (s ServerInfo) HasCapability(cap string) bool {
	for _, c := range s.Capabilities {
		if c == cap {
			return true
		}
	}
	return false
}

// Op identifies an IPC RPC operation.
type Op string

const (
	OpPing      Op = "ping"
	OpList      Op = "list"
	OpStatus    Op = "status"
	OpExec      Op = "exec"
	OpCancel    Op = "cancel"
	OpSFTPPut   Op = "sftp_put"
	OpSFTPGet   Op = "sftp_get"
	OpSFTPStat  Op = "sftp_stat"
	OpSFTPList  Op = "sftp_list"
	OpSFTPMkdir Op = "sftp_mkdir"
)

const (
	frameReq      = "req"
	frameResp     = "resp"
	frameError    = "error"
	frameStdin    = "stdin"
	frameStdinEOF = "stdin_eof"
	frameResize   = "resize"
	frameCancel   = "cancel"
	frameStdout   = "stdout"
	frameStderr   = "stderr"
	frameExit     = "exit"
	frameData     = "data"
	frameEOF      = "eof"

	streamChunkSize = 32 * 1024
)

// SFTPEntry describes a single remote filesystem entry returned by Lstat or ReadDir.
type SFTPEntry struct {
	Name      string      `json:"name"`
	Path      string      `json:"path,omitempty"`
	Size      int64       `json:"size"`
	Mode      os.FileMode `json:"mode"`
	IsDir     bool        `json:"is_dir,omitempty"`
	IsSymlink bool        `json:"is_symlink,omitempty"`
	ModTime   time.Time   `json:"mod_time,omitempty"`
}

// Frame is a single NDJSON message exchanged over the local IPC transport.
// Byte slices are serialized as standard base64 by encoding/json.
type Frame struct {
	Type            string            `json:"type"`
	ProtocolVersion int               `json:"protocol_version,omitempty"`
	TaskID          string            `json:"task_id,omitempty"`
	Op              Op                `json:"op,omitempty"`
	Host            string            `json:"host,omitempty"`
	User            string            `json:"user,omitempty"`
	Port            int               `json:"port,omitempty"`
	Target          *TargetSpec       `json:"target,omitempty"`
	Command         string            `json:"command,omitempty"`
	Args            []string          `json:"args,omitempty"`
	RawCommand      bool              `json:"raw_command,omitempty"`
	NonInteractive  bool              `json:"non_interactive,omitempty"`
	TTY             bool              `json:"tty,omitempty"`
	Rows            int               `json:"rows,omitempty"`
	Cols            int               `json:"cols,omitempty"`
	Path            string            `json:"path,omitempty"`
	Mode            uint32            `json:"mode,omitempty"`
	HasMode         bool              `json:"has_mode,omitempty"`
	ExplicitMode    bool              `json:"explicit_mode,omitempty"`
	ExpectedSize    int64             `json:"expected_size,omitempty"`
	HasExpectedSize bool              `json:"has_expected_size,omitempty"`
	ExpectedSHA256  string            `json:"expected_sha256,omitempty"`
	RequireSHA256   bool              `json:"require_sha256,omitempty"`
	NoFollowSymlink bool              `json:"no_follow_symlink,omitempty"`
	Data            []byte            `json:"data,omitempty"`
	Size            int64             `json:"size,omitempty"`
	SourceSize      int64             `json:"source_size,omitempty"`
	HasSourceSize   bool              `json:"has_source_size,omitempty"`
	SHA256          string            `json:"sha256,omitempty"`
	Replaced        bool              `json:"replaced,omitempty"`
	Code            int               `json:"code,omitempty"`
	OK              bool              `json:"ok,omitempty"`
	Error           string            `json:"error,omitempty"`
	ErrorKind       ErrorKind         `json:"error_kind,omitempty"`
	Retryable       bool              `json:"retryable,omitempty"`
	ResultUnknown   bool              `json:"result_unknown,omitempty"`
	Candidates      []string          `json:"candidates,omitempty"`
	Hint            string            `json:"hint,omitempty"`
	Hosts           []core.ConnStatus `json:"hosts,omitempty"`
	Status          *core.ConnStatus  `json:"status,omitempty"`
	Entry           *SFTPEntry        `json:"entry,omitempty"`
	Entries         []SFTPEntry       `json:"entries,omitempty"`
	ServerVersion   string            `json:"server_version,omitempty"`
	ServerCommit    string            `json:"server_commit,omitempty"`
	BuildTime       string            `json:"build_time,omitempty"`
	Capabilities    []string          `json:"capabilities,omitempty"`
}

// StatusRequest queries connection readiness using unified target constraints.
type StatusRequest struct {
	Host   string
	Target TargetSpec
}

// ExecRequest describes a multiplexed remote command execution over IPC.
type ExecRequest struct {
	Host           string
	User           string
	Port           int
	Target         TargetSpec
	Command        string
	Args           []string
	RawCommand     bool
	NonInteractive bool
	TTY            bool
	Rows           int
	Cols           int
	ResizeCh       <-chan [2]int
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
}

// SFTPPutRequest describes a safe atomic SFTP file upload.
type SFTPPutRequest struct {
	Host            string
	Target          TargetSpec
	RemotePath      string
	Reader          io.Reader
	Mode            os.FileMode
	HasMode         bool
	ExplicitMode    bool
	ExpectedSize    int64
	HasExpectedSize bool
	ExpectedSHA256  string
	RequireSHA256   bool
	NoFollowSymlink bool
}

// SFTPPutResult reports verified upload outcome.
type SFTPPutResult struct {
	BytesWritten int64  `json:"bytes_written"`
	SHA256       string `json:"sha256"`
	Replaced     bool   `json:"replaced,omitempty"`
}

// SFTPGetRequest describes a safe SFTP file download.
type SFTPGetRequest struct {
	Host            string
	Target          TargetSpec
	RemotePath      string
	Writer          io.Writer
	RequireSHA256   bool
	NoFollowSymlink bool
}

// SFTPGetResult reports verified download metadata returned with EOF.
type SFTPGetResult struct {
	BytesRead     int64       `json:"bytes_read"`
	SourceSize    int64       `json:"source_size,omitempty"`
	HasSourceSize bool        `json:"has_source_size,omitempty"`
	SHA256        string      `json:"sha256"`
	Mode          os.FileMode `json:"mode"`
	HasMode       bool        `json:"has_mode,omitempty"`
}

// Handler serves incoming IPC operations.
type Handler interface {
	List(ctx context.Context) ([]core.ConnStatus, error)
	Status(ctx context.Context, req StatusRequest) (core.ConnStatus, error)
	Exec(ctx context.Context, req ExecRequest) (int, error)
	SFTPPut(ctx context.Context, req SFTPPutRequest) (SFTPPutResult, error)
	SFTPGet(ctx context.Context, req SFTPGetRequest) (SFTPGetResult, error)
	SFTPStat(ctx context.Context, target TargetSpec, remotePath string) (SFTPEntry, error)
	SFTPList(ctx context.Context, target TargetSpec, remotePath string) ([]SFTPEntry, error)
	SFTPMkdir(ctx context.Context, target TargetSpec, remotePath string, mode os.FileMode) error
}

func errorFrame(err error, defaultCode int) Frame {
	ce := ClassifyError(err)
	code := ce.Code
	if code == 0 {
		code = defaultCode
	}
	return Frame{
		Type:          frameError,
		Error:         ce.Error(),
		ErrorKind:     ce.Kind,
		Code:          code,
		Retryable:     ce.Retryable,
		ResultUnknown: ce.ResultUnknown,
		Candidates:    ce.Candidates,
		Hint:          ce.Hint,
	}
}

func codedErrorFromFrame(f Frame) *CodedError {
	kind := f.ErrorKind
	if kind == "" {
		kind = ErrInternal
	}
	code := f.Code
	if code == 0 {
		code = 1
	}
	return &CodedError{
		Kind:          kind,
		Message:       f.Error,
		Code:          code,
		Retryable:     f.Retryable,
		ResultUnknown: f.ResultUnknown,
		Candidates:    f.Candidates,
		Hint:          f.Hint,
	}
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
	ctx       context.Context
	fc        *frameConn
	frameType string
}

func (w *streamFrameWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		if w.ctx != nil {
			if err := w.ctx.Err(); err != nil {
				return total, err
			}
		}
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
			if w.ctx != nil && w.ctx.Err() != nil {
				return total, w.ctx.Err()
			}
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}
