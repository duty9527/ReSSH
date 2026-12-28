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

func (m *mockHandler) Status(ctx context.Context, host string) (core.ConnStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.hosts[host]; ok {
		return st, nil
	}
	return core.ConnStatus{Alias: host, State: core.StateDisconnected, Backend: "gomux"}, nil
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
	default:
		_, _ = fmt.Fprintf(req.Stdout, "cmd=%s args=%v", req.Command, req.Args)
		return 0, nil
	}
}

func (m *mockHandler) SFTPPut(ctx context.Context, host, remotePath string, r io.Reader, mode os.FileMode) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.files[host+":"+remotePath] = data
	m.mu.Unlock()
	return nil
}

func (m *mockHandler) SFTPGet(ctx context.Context, host, remotePath string, w io.Writer) error {
	m.mu.Lock()
	data, ok := m.files[host+":"+remotePath]
	m.mu.Unlock()
	if !ok {
		return os.ErrNotExist
	}
	_, err := w.Write(data)
	return err
}

func startTestServer(t *testing.T, h Handler) (string, *Client, func()) {
	t.Helper()
	var ep string
	if runtime.GOOS == "windows" {
		ep = fmt.Sprintf(`\\.\pipe\ssh-continue-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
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
