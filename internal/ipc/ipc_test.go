package ipc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ssh-continue/internal/core"
)

type mockHandler struct {
	mu    sync.Mutex
	hosts map[string]core.ConnStatus
	files map[string][]byte
}

func newMockHandler() *mockHandler {
	return &mockHandler{
		hosts: map[string]core.ConnStatus{
			"web1": {
				Alias:       "web1",
				State:       core.StateConnected,
				Backend:     "gomux",
				ConnectedAt: time.Now().UTC(),
			},
		},
		files: make(map[string][]byte),
	}
}

func (m *mockHandler) List(ctx context.Context) ([]core.ConnStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]core.ConnStatus, 0, len(m.hosts))
	for _, st := range m.hosts {
		out = append(out, st)
	}
	return out, nil
}

func (m *mockHandler) Status(ctx context.Context, req StatusRequest) (core.ConnStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.hosts[req.Target.Host]; ok {
		return st, nil
	}
	if st, ok := m.hosts[req.Host]; ok {
		return st, nil
	}
	return core.ConnStatus{Alias: req.Host, State: core.StateDisconnected, Backend: "gomux"}, nil
}

func (m *mockHandler) Exec(ctx context.Context, req ExecRequest) (int, error) {
	switch req.Command {
	case "echo-stdin":
		in, err := io.ReadAll(req.Stdin)
		if err != nil {
			return 1, err
		}
		_, _ = req.Stdout.Write(in)
		_, _ = fmt.Fprintf(req.Stderr, "err:%s:%d", req.User, req.Port)
		return 0, nil
	case "exit42":
		_, _ = io.WriteString(req.Stderr, "failing\n")
		return 42, nil
	case "block":
		<-ctx.Done()
		return 130, ctx.Err()
	case "read-stdin-then-block":
		if _, err := io.ReadAll(req.Stdin); err != nil {
			return 1, err
		}
		_, _ = io.WriteString(req.Stdout, "eof-seen\n")
		<-ctx.Done()
		return 130, ctx.Err()
	case "large-output":
		chunk := bytes.Repeat([]byte("0123456789abcdef"), 64*1024) // 1MB
		_, _ = req.Stdout.Write(chunk)
		return 0, nil
	default:
		_, _ = fmt.Fprintf(req.Stdout, "cmd=%s args=%v raw=%v", req.Command, req.Args, req.RawCommand)
		return 0, nil
	}
}

func (m *mockHandler) SFTPPut(ctx context.Context, req SFTPPutRequest) (SFTPPutResult, error) {
	data, err := io.ReadAll(req.Reader)
	if err != nil {
		return SFTPPutResult{}, err
	}
	m.mu.Lock()
	m.files[req.Host+":"+req.RemotePath] = data
	m.mu.Unlock()
	return SFTPPutResult{BytesWritten: int64(len(data))}, nil
}

func (m *mockHandler) SFTPGet(ctx context.Context, req SFTPGetRequest) (SFTPGetResult, error) {
	m.mu.Lock()
	data, ok := m.files[req.Host+":"+req.RemotePath]
	m.mu.Unlock()
	if !ok {
		return SFTPGetResult{}, os.ErrNotExist
	}
	n, err := req.Writer.Write(data)
	return SFTPGetResult{BytesRead: int64(n), Mode: 0o644}, err
}

func (m *mockHandler) SFTPStat(ctx context.Context, target TargetSpec, remotePath string) (SFTPEntry, error) {
	m.mu.Lock()
	data, ok := m.files[target.Host+":"+remotePath]
	m.mu.Unlock()
	if !ok {
		return SFTPEntry{}, os.ErrNotExist
	}
	return SFTPEntry{Name: filepath.Base(remotePath), Path: remotePath, Size: int64(len(data)), Mode: 0o644}, nil
}

func (m *mockHandler) SFTPList(ctx context.Context, target TargetSpec, remotePath string) ([]SFTPEntry, error) {
	return nil, nil
}

func (m *mockHandler) SFTPMkdir(ctx context.Context, target TargetSpec, remotePath string, mode os.FileMode) error {
	return nil
}

var testIPCPipeSeq atomic.Uint64

func startTestServer(t *testing.T, h Handler) (string, *Client, func()) {
	t.Helper()
	var ep string
	if runtime.GOOS == "windows" {
		ep = fmt.Sprintf(`\\.\pipe\ssh-continue-test-%d-%d-%d`, os.Getpid(), time.Now().UnixNano(), testIPCPipeSeq.Add(1))
	} else {
		dir, err := os.MkdirTemp("/tmp", "sshc-ipc-*")
		if err != nil {
			t.Fatalf("MkdirTemp: %v", err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		ep = filepath.Join(dir, "s.sock")
	}
	ln, err := Listen(ep)
	if err != nil {
		t.Fatalf("Listen(%q): %v", ep, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := NewServer(h)
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ctx, ln)
	}()

	cleanup := func() {
		cancel()
		_ = srv.Close()
		<-errCh
	}
	return ep, NewClient(ep), cleanup
}

func TestUnixSocketPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix permissions test skipped on windows")
	}
	ep, client, cleanup := startTestServer(t, newMockHandler())
	defer cleanup()

	info, err := os.Stat(ep)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket perm = %o, want 0600", perm)
	}
	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}

func TestListStatusAndExec(t *testing.T) {
	_, client, cleanup := startTestServer(t, newMockHandler())
	defer cleanup()

	ctx := context.Background()
	hosts, err := client.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(hosts) != 1 || hosts[0].Alias != "web1" {
		t.Fatalf("unexpected List result: %+v", hosts)
	}

	st, err := client.Status(ctx, "web1")
	if err != nil || st.State != core.StateConnected {
		t.Fatalf("Status(web1) = %+v, err=%v", st, err)
	}
	st2, err := client.Status(ctx, "missing")
	if err != nil || st2.State != core.StateDisconnected {
		t.Fatalf("Status(missing) = %+v, err=%v", st2, err)
	}

	var stdout, stderr bytes.Buffer
	payload := bytes.Repeat([]byte("hello-ipc-stream-"), 5000) // >80KB spans multiple chunks
	code, err := client.Exec(ctx, ExecRequest{
		Host:    "web1",
		User:    "alice",
		Port:    2222,
		Command: "echo-stdin",
		Stdin:   bytes.NewReader(payload),
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		t.Fatalf("Exec(echo-stdin): %v", err)
	}
	if code != 0 {
		t.Fatalf("code = %d, want 0", code)
	}
	if !bytes.Equal(stdout.Bytes(), payload) {
		t.Fatalf("stdout mismatch: got %d bytes, want %d", stdout.Len(), len(payload))
	}
	if stderr.String() != "err:alice:2222" {
		t.Fatalf("stderr = %q, want %q", stderr.String(), "err:alice:2222")
	}

	stdout.Reset()
	stderr.Reset()
	code, err = client.Exec(ctx, ExecRequest{
		Host:    "web1",
		Command: "exit42",
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		t.Fatalf("Exec(exit42): %v", err)
	}
	if code != 42 {
		t.Fatalf("code = %d, want 42", code)
	}
	if stderr.String() != "failing\n" {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestExecCancelAndConcurrentStreams(t *testing.T) {
	_, client, cleanup := startTestServer(t, newMockHandler())
	defer cleanup()

	cancelCtx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	code, err := client.Exec(cancelCtx, ExecRequest{
		Host:    "web1",
		Command: "block",
	})
	if err == nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected cancellation error, got code=%d err=%v", code, err)
	}

	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out bytes.Buffer
			msg := fmt.Sprintf("worker-%02d", i)
			c, e := client.Exec(context.Background(), ExecRequest{
				Host:    "web1",
				Command: "echo-stdin",
				Stdin:   bytes.NewBufferString(msg),
				Stdout:  &out,
			})
			if e != nil || c != 0 || out.String() != msg {
				errs <- fmt.Errorf("i=%d code=%d err=%v out=%q", i, c, e, out.String())
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}

func TestSFTPPutAndGet(t *testing.T) {
	_, client, cleanup := startTestServer(t, newMockHandler())
	defer cleanup()

	ctx := context.Background()
	data := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef, '\n'}, 20000) // ~100KB
	if err := client.SFTPPut(ctx, "web1", "/tmp/blob.bin", bytes.NewReader(data), 0o640); err != nil {
		t.Fatalf("SFTPPut: %v", err)
	}

	var got bytes.Buffer
	if err := client.SFTPGet(ctx, "web1", "/tmp/blob.bin", &got); err != nil {
		t.Fatalf("SFTPGet: %v", err)
	}
	if !bytes.Equal(got.Bytes(), data) {
		t.Fatalf("SFTPGet mismatch: got %d bytes, want %d", got.Len(), len(data))
	}

	if err := client.SFTPGet(ctx, "web1", "/tmp/missing.bin", &got); err == nil {
		t.Fatalf("expected error for missing file")
	}
}

func TestExecCancelAfterStdinEOFAndRawCommandAndLargeOutput(t *testing.T) {
	_, client, cleanup := startTestServer(t, newMockHandler())
	defer cleanup()

	// Regression test for server.go handleExec bug:
	// Once stdin hits EOF, server MUST keep listening for frameCancel / disconnect
	// and cancel execCtx promptly instead of hanging.
	cancelCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	var out bytes.Buffer
	start := time.Now()
	code, err := client.Exec(cancelCtx, ExecRequest{
		Host:    "web1",
		Command: "read-stdin-then-block",
		Stdin:   bytes.NewBufferString("script-body\n"),
		Stdout:  &out,
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected cancellation error after stdin EOF, got code=%d err=nil", code)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("cancel after stdin EOF took too long (%v); server likely hung after frameStdinEOF", elapsed)
	}
	if out.String() != "eof-seen\n" {
		t.Fatalf("stdout = %q, want %q", out.String(), "eof-seen\n")
	}

	// Verify RawCommand flag propagates across IPC frame.
	out.Reset()
	code, err = client.Exec(context.Background(), ExecRequest{
		Host:       "web1",
		Command:    "  echo raw  ",
		RawCommand: true,
		Stdout:     &out,
	})
	if err != nil || code != 0 {
		t.Fatalf("Exec raw failed: code=%d err=%v", code, err)
	}
	if out.String() != "cmd=  echo raw   args=[] raw=true" {
		t.Fatalf("raw command output = %q", out.String())
	}

	// Verify >= 1MB output streaming over IPC.
	out.Reset()
	code, err = client.Exec(context.Background(), ExecRequest{
		Host:    "web1",
		Command: "large-output",
		Stdout:  &out,
	})
	if err != nil || code != 0 {
		t.Fatalf("large-output failed: code=%d err=%v", code, err)
	}
	if out.Len() != 1024*1024 {
		t.Fatalf("large-output len = %d, want %d", out.Len(), 1024*1024)
	}
}

type resizeCaptureHandler struct {
	mockHandler
	gotRows    int
	gotCols    int
	gotResizes [][2]int
	mu         sync.Mutex
}

func (h *resizeCaptureHandler) Exec(ctx context.Context, req ExecRequest) (int, error) {
	h.mu.Lock()
	h.gotRows = req.Rows
	h.gotCols = req.Cols
	h.mu.Unlock()
	select {
	case sz := <-req.ResizeCh:
		h.mu.Lock()
		h.gotResizes = append(h.gotResizes, sz)
		h.mu.Unlock()
	case <-time.After(time.Second):
		return 1, errors.New("timed out waiting for resize frame")
	case <-ctx.Done():
		return 130, ctx.Err()
	}
	return 0, nil
}

func TestExecTTYSizeAndResizeForwarding(t *testing.T) {
	h := &resizeCaptureHandler{mockHandler: *newMockHandler()}
	_, client, cleanup := startTestServer(t, h)
	defer cleanup()

	resizeCh := make(chan [2]int, 1)
	resizeCh <- [2]int{42, 132}

	code, err := client.Exec(context.Background(), ExecRequest{
		Host:     "web1",
		TTY:      true,
		Rows:     30,
		Cols:     120,
		ResizeCh: resizeCh,
	})
	if err != nil || code != 0 {
		t.Fatalf("Exec TTY resize failed: code=%d err=%v", code, err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.gotRows != 30 || h.gotCols != 120 {
		t.Fatalf("initial size = (%d,%d), want (30,120)", h.gotRows, h.gotCols)
	}
	if len(h.gotResizes) != 1 || h.gotResizes[0] != [2]int{42, 132} {
		t.Fatalf("resizes = %v, want [[42 132]]", h.gotResizes)
	}
}
