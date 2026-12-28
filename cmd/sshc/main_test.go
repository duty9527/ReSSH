package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
)

type mockIPC struct {
	mu    sync.Mutex
	hosts map[string]core.ConnStatus
	files map[string][]byte
	last  ipc.ExecRequest
}

func newMockIPC() *mockIPC {
	return &mockIPC{
		hosts: map[string]core.ConnStatus{
			"prod": {
				Alias:       "prod",
				State:       core.StateConnected,
				Backend:     "gomux",
				ConnectedAt: time.Unix(1700000000, 0).UTC(),
			},
		},
		files: make(map[string][]byte),
	}
}

func (m *mockIPC) List(ctx context.Context) ([]core.ConnStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]core.ConnStatus, 0, len(m.hosts))
	for _, st := range m.hosts {
		out = append(out, st)
	}
	return out, nil
}

func (m *mockIPC) Status(ctx context.Context, host string) (core.ConnStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.hosts[host]; ok {
		return st, nil
	}
	return core.ConnStatus{Alias: host, State: core.StateDisconnected}, nil
}

func (m *mockIPC) Exec(ctx context.Context, req ipc.ExecRequest) (int, error) {
	m.mu.Lock()
	m.last = req
	m.mu.Unlock()

	if req.Command == "exit7" {
		_, _ = io.WriteString(req.Stderr, "err-msg\n")
		return 7, nil
	}
	in, _ := io.ReadAll(req.Stdin)
	_, _ = fmt.Fprintf(req.Stdout, "host=%s user=%s port=%d tty=%v cmd=%s args=%v stdin=%s",
		req.Host, req.User, req.Port, req.TTY, req.Command, req.Args, string(in))
	return 0, nil
}

func (m *mockIPC) SFTPPut(ctx context.Context, host, remotePath string, r io.Reader, mode os.FileMode) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.files[host+":"+remotePath] = data
	m.mu.Unlock()
	return nil
}

func (m *mockIPC) SFTPGet(ctx context.Context, host, remotePath string, w io.Writer) error {
	m.mu.Lock()
	data, ok := m.files[host+":"+remotePath]
	m.mu.Unlock()
	if !ok {
		return os.ErrNotExist
	}
	_, err := w.Write(data)
	return err
}

func startMockIPCServer(t *testing.T, h ipc.Handler) string {
	t.Helper()
	var ep string
	if runtime.GOOS == "windows" {
		ep = fmt.Sprintf(`\\.\pipe\ssh-continue-cli-%d-%d`, os.Getpid(), time.Now().UnixNano())
	} else {
		dir, err := os.MkdirTemp("/tmp", "sshc-cli-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		ep = filepath.Join(dir, "s.sock")
	}

	ln, err := ipc.Listen(ep)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := ipc.NewServer(h)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
	})
	return ep
}

func TestParseExecArgs(t *testing.T) {
	opts, err := parseExecArgs([]string{"-l", "alice", "-p2222", "-Tq", "--", "prod", "uname", "-a"})
	if err != nil {
		t.Fatalf("parseExecArgs: %v", err)
	}
	if opts.User != "alice" || opts.Port != 2222 || opts.TTY || !opts.Quiet || opts.Host != "prod" || opts.Command != "uname" {
		t.Fatalf("unexpected opts: %+v", opts)
	}
	if len(opts.Args) != 1 || opts.Args[0] != "-a" {
		t.Fatalf("unexpected args: %v", opts.Args)
	}

	opts2, err := parseExecArgs([]string{"-t", "bob@jump", "ls"})
	if err != nil {
		t.Fatalf("parseExecArgs 2: %v", err)
	}
	if opts2.User != "bob" || !opts2.TTY || opts2.Host != "bob@jump" || opts2.Command != "ls" {
		t.Fatalf("unexpected opts2: %+v", opts2)
	}
}

func TestSplitRemoteSpec(t *testing.T) {
	if h, p, ok := splitRemoteSpec("prod:/var/log/app.log"); !ok || h != "prod" || p != "/var/log/app.log" {
		t.Fatalf("unexpected: %q %q %v", h, p, ok)
	}
	if _, _, ok := splitRemoteSpec(`C:\Users\alice\file.txt`); ok {
		t.Fatalf("Windows path must not parse as remote")
	}
	if _, _, ok := splitRemoteSpec(`D:/data/file.txt`); ok {
		t.Fatalf("Windows forward-slash path must not parse as remote")
	}
	if _, _, ok := splitRemoteSpec("./local:file.txt"); ok {
		t.Fatalf("./ path must not parse as remote")
	}
}

func TestCLIEndToEnd(t *testing.T) {
	mock := newMockIPC()
	ep := startMockIPCServer(t, mock)
	env := func(k string) string {
		if k == ipc.EnvEndpoint {
			return ep
		}
		return ""
	}
	ctx := context.Background()

	// ls
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"ls"}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ls code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "prod\tconnected\tgomux") {
		t.Fatalf("unexpected ls output: %q", out.String())
	}

	// status connected vs disconnected
	if code := run(ctx, []string{"status", "prod"}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("status(prod) = %d, want 0", code)
	}
	if code := run(ctx, []string{"status", "down"}, env, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("status(down) = %d, want 1", code)
	}

	// exec via default syntax + --endpoint flag override
	out.Reset()
	errBuf.Reset()
	code := run(ctx, []string{"--endpoint", ep, "-l", "ops", "-p", "2200", "-T", "prod", "echo", "hi"},
		func(string) string { return "" },
		strings.NewReader("payload"), &out, &errBuf)
	if code != 0 {
		t.Fatalf("exec code=%d stderr=%s", code, errBuf.String())
	}
	want := "host=prod user=ops port=2200 tty=false cmd=echo args=[hi] stdin=payload"
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}

	// explicit exec subcommand + non-zero remote exit code
	out.Reset()
	errBuf.Reset()
	code = run(ctx, []string{"exec", "prod", "exit7"}, env, strings.NewReader(""), &out, &errBuf)
	if code != 7 {
		t.Fatalf("exec exit7 code=%d, want 7", code)
	}
	if errBuf.String() != "err-msg\n" {
		t.Fatalf("stderr = %q", errBuf.String())
	}

	// cp upload and download
	tmpDir := t.TempDir()
	localSrc := filepath.Join(tmpDir, "in.txt")
	if err := os.WriteFile(localSrc, []byte("hello-sftp-cli"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"cp", localSrc, "prod:/tmp/remote.txt"}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("cp put code=%d stderr=%s", code, errBuf.String())
	}
	localDst := filepath.Join(tmpDir, "out.txt")
	if code := run(ctx, []string{"cp", "prod:/tmp/remote.txt", localDst}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("cp get code=%d stderr=%s", code, errBuf.String())
	}
	gotBytes, err := os.ReadFile(localDst)
	if err != nil || string(gotBytes) != "hello-sftp-cli" {
		t.Fatalf("cp roundtrip got=%q err=%v", string(gotBytes), err)
	}

	// ps7-shim, ps7-install, ps7-uninstall
	out.Reset()
	if code := run(ctx, []string{"ps7-shim"}, env, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "function ssh") {
		t.Fatalf("ps7-shim failed: code=%d out=%q", code, out.String())
	}
	profile := filepath.Join(tmpDir, "profile.ps1")
	if code := run(ctx, []string{"ps7-install", "--profile", profile}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ps7-install failed: code=%d stderr=%s", code, errBuf.String())
	}
	profData, _ := os.ReadFile(profile)
	if !strings.Contains(string(profData), "# >>> ssh-continue >>>") {
		t.Fatalf("profile missing shim after install")
	}
	if code := run(ctx, []string{"ps7-uninstall", "--profile=" + profile}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ps7-uninstall failed: code=%d stderr=%s", code, errBuf.String())
	}
	profData2, _ := os.ReadFile(profile)
	if strings.Contains(string(profData2), "# >>> ssh-continue >>>") {
		t.Fatalf("profile still contains shim after uninstall")
	}

	// ai-rule, ai-skill, ai-install, ai-uninstall
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"ai-rule"}, env, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "sshc exec") {
		t.Fatalf("ai-rule failed: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run(ctx, []string{"ai-skill"}, env, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "name: ssh-continue") {
		t.Fatalf("ai-skill failed: code=%d out=%q", code, out.String())
	}
	skillRoot := filepath.Join(tmpDir, "skills")
	out.Reset()
	if code := run(ctx, []string{"ai-install", "--dry-run", "--dir", skillRoot}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ai-install --dry-run failed: code=%d stderr=%s", code, errBuf.String())
	}
	skillPath := filepath.Join(skillRoot, "ssh-continue", "SKILL.md")
	if _, err := os.Stat(skillPath); !os.IsNotExist(err) {
		t.Fatalf("ai-install --dry-run unexpectedly created %s", skillPath)
	}
	out.Reset()
	if code := run(ctx, []string{"ai-install", "--dir=" + skillRoot}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ai-install failed: code=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(skillPath); err != nil {
		t.Fatalf("ai-install did not create %s: %v", skillPath, err)
	}
	out.Reset()
	if code := run(ctx, []string{"ai-uninstall", "--dir", skillRoot}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ai-uninstall failed: code=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(skillPath); !os.IsNotExist(err) {
		t.Fatalf("ai-uninstall did not remove %s", skillPath)
	}
}
