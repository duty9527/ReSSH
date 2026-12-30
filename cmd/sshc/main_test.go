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
	"sync/atomic"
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

func (m *mockIPC) Status(ctx context.Context, req ipc.StatusRequest) (core.ConnStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.hosts[req.Target.Host]; ok {
		return st, nil
	}
	if st, ok := m.hosts[req.Host]; ok {
		return st, nil
	}
	return core.ConnStatus{Alias: req.Host, State: core.StateDisconnected}, nil
}

func (m *mockIPC) Exec(ctx context.Context, req ipc.ExecRequest) (int, error) {
	m.mu.Lock()
	m.last = req
	m.mu.Unlock()

	if req.Command == "exit7" {
		_, _ = io.WriteString(req.Stderr, "err-msg\n")
		return 7, nil
	}
	if req.Command == "block-after-stdin" {
		_, _ = io.ReadAll(req.Stdin)
		<-ctx.Done()
		return 130, ctx.Err()
	}
	if req.Command == "large-out" {
		_, _ = io.ReadAll(req.Stdin)
		_, _ = req.Stdout.Write(bytes.Repeat([]byte("A"), 1024*1024))
		return 0, nil
	}
	in, _ := io.ReadAll(req.Stdin)
	_, _ = fmt.Fprintf(req.Stdout, "host=%s user=%s port=%d tty=%v raw=%v cmd=%s args=%v stdin=%s",
		req.Host, req.User, req.Port, req.TTY, req.RawCommand, req.Command, req.Args, string(in))
	return 0, nil
}

func (m *mockIPC) SFTPPut(ctx context.Context, req ipc.SFTPPutRequest) (ipc.SFTPPutResult, error) {
	data, err := io.ReadAll(req.Reader)
	if err != nil {
		return ipc.SFTPPutResult{}, err
	}
	m.mu.Lock()
	m.files[req.Target.Host+":"+req.RemotePath] = data
	m.mu.Unlock()
	return ipc.SFTPPutResult{BytesWritten: int64(len(data)), SHA256: req.ExpectedSHA256}, nil
}

func (m *mockIPC) SFTPGet(ctx context.Context, req ipc.SFTPGetRequest) (ipc.SFTPGetResult, error) {
	m.mu.Lock()
	data, ok := m.files[req.Target.Host+":"+req.RemotePath]
	m.mu.Unlock()
	if !ok {
		return ipc.SFTPGetResult{}, os.ErrNotExist
	}
	n, err := req.Writer.Write(data)
	return ipc.SFTPGetResult{BytesRead: int64(n), Mode: 0o644}, err
}

func (m *mockIPC) SFTPStat(ctx context.Context, target ipc.TargetSpec, remotePath string) (ipc.SFTPEntry, error) {
	m.mu.Lock()
	data, ok := m.files[target.Host+":"+remotePath]
	m.mu.Unlock()
	if !ok {
		return ipc.SFTPEntry{}, os.ErrNotExist
	}
	return ipc.SFTPEntry{Name: filepath.Base(remotePath), Path: remotePath, Size: int64(len(data)), Mode: 0o644}, nil
}

func (m *mockIPC) SFTPList(ctx context.Context, target ipc.TargetSpec, remotePath string) ([]ipc.SFTPEntry, error) {
	return nil, nil
}

func (m *mockIPC) SFTPMkdir(ctx context.Context, target ipc.TargetSpec, remotePath string, mode os.FileMode) error {
	return nil
}

var testCLIEndpointSeq atomic.Uint64

func startMockIPCServer(t *testing.T, h ipc.Handler) string {
	t.Helper()
	var ep string
	if runtime.GOOS == "windows" {
		ep = fmt.Sprintf(`\\.\pipe\ssh-continue-cli-%d-%d-%d`, os.Getpid(), time.Now().UnixNano(), testCLIEndpointSeq.Add(1))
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

	// Host followed by '--' must skip the single '--' separator.
	opts3, err := parseExecArgs([]string{"prod", "--", "uname -a"})
	if err != nil {
		t.Fatalf("parseExecArgs 3: %v", err)
	}
	if opts3.Host != "prod" || opts3.Command != "uname -a" || len(opts3.Args) != 0 {
		t.Fatalf("unexpected opts3: %+v", opts3)
	}

	// Both pre-host '--' and post-host '--'.
	opts4, err := parseExecArgs([]string{"--", "-weird", "--", "uname -a"})
	if err != nil {
		t.Fatalf("parseExecArgs 4: %v", err)
	}
	if opts4.Host != "-weird" || opts4.Command != "uname -a" || len(opts4.Args) != 0 {
		t.Fatalf("unexpected opts4: %+v", opts4)
	}

	// Explicit --command before and after host.
	opts5, err := parseExecArgs([]string{"--command", "  echo  'hi'  ", "prod"})
	if err != nil {
		t.Fatalf("parseExecArgs 5: %v", err)
	}
	if !opts5.RawCommand || opts5.Command != "  echo  'hi'  " || opts5.Host != "prod" {
		t.Fatalf("unexpected opts5: %+v", opts5)
	}

	opts6, err := parseExecArgs([]string{"prod", "--command=echo $HOME | wc -c"})
	if err != nil {
		t.Fatalf("parseExecArgs 6: %v", err)
	}
	if !opts6.RawCommand || opts6.Command != "echo $HOME | wc -c" || opts6.Host != "prod" {
		t.Fatalf("unexpected opts6: %+v", opts6)
	}

	// Both --command and positional command must fail.
	if _, err := parseExecArgs([]string{"prod", "--command", "echo hi", "uname"}); err == nil {
		t.Fatalf("expected error when both --command and positional args provided")
	}
	if _, err := parseExecArgs([]string{"--command=echo", "prod", "--", "uname"}); err == nil {
		t.Fatalf("expected error when --command before host and positional args after host")
	}

	// Valid consistent target & SSH flags must not treat -J value as host.
	opts7, err := parseExecArgs([]string{"-J", "bastion", "--proxy-jump=bastion", "-o", "User=alice", "-v", "-4", "-a", "prod", "bash", "-c", `echo "a b"`})
	if err != nil {
		t.Fatalf("parseExecArgs 7: %v", err)
	}
	if opts7.Host != "prod" || opts7.ProxyJump != "bastion" || opts7.User != "alice" || opts7.Verbose != 1 || !opts7.IPv4 || !opts7.NoForwardAgent {
		t.Fatalf("unexpected opts7: %+v", opts7)
	}
	if opts7.Command != "bash" || len(opts7.Args) != 2 || opts7.Args[0] != "-c" || opts7.Args[1] != `echo "a b"` {
		t.Fatalf("unexpected command/args in opts7: %q %v", opts7.Command, opts7.Args)
	}

	// Conflicting or unsupported flags/-o options MUST fail explicitly (never silently ignored).
	for _, bad := range [][]string{
		{"-J", "bastion", "--proxy-jump=jump2", "prod", "uname"},
		{"-4", "-6", "prod", "uname"},
		{"-A", "-a", "prod", "uname"},
		{"-A", "prod", "uname"},
		{"-C", "prod", "uname"},
		{"-o", "ServerAliveInterval=15", "prod", "uname"},
		{"-l", "alice", "bob@prod", "uname"},
		{"-p", "2222", "prod:2200", "uname"},
	} {
		if _, err := parseExecArgs(bad); err == nil {
			t.Fatalf("expected parseExecArgs(%v) to reject conflicting/unsupported options", bad)
		}
	}
}

func TestExtractEndpointFlagPreservesRemoteEndpoint(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		wantEp   string
		wantRest []string
	}{
		{
			name:     "exec_after_host_not_swallowed",
			args:     []string{"exec", "prod", "curl", "--endpoint", "https://x"},
			wantEp:   "",
			wantRest: []string{"exec", "prod", "curl", "--endpoint", "https://x"},
		},
		{
			name:     "implicit_exec_after_host_not_swallowed",
			args:     []string{"prod", "curl", "--endpoint", "https://x"},
			wantEp:   "",
			wantRest: []string{"prod", "curl", "--endpoint", "https://x"},
		},
		{
			name:     "exec_before_host_and_after_host",
			args:     []string{"exec", "--endpoint", "/tmp/a.sock", "-J", "bastion", "prod", "curl", "--endpoint", "https://x"},
			wantEp:   "/tmp/a.sock",
			wantRest: []string{"exec", "-J", "bastion", "prod", "curl", "--endpoint", "https://x"},
		},
		{
			name:     "top_level_endpoint_equals",
			args:     []string{"--endpoint=/tmp/b.sock", "exec", "--", "prod", "--endpoint", "https://y"},
			wantEp:   "/tmp/b.sock",
			wantRest: []string{"exec", "--", "prod", "--endpoint", "https://y"},
		},
		{
			name:     "script_option_area_vs_script_args",
			args:     []string{"script", "--file", "a.sh", "--endpoint", "/tmp/c.sock", "prod", "--", "--endpoint", "https://z"},
			wantEp:   "/tmp/c.sock",
			wantRest: []string{"script", "--file", "a.sh", "prod", "--", "--endpoint", "https://z"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rest, ep, err := extractEndpointFlag(tc.args)
			if err != nil {
				t.Fatalf("extractEndpointFlag(%v): %v", tc.args, err)
			}
			if ep != tc.wantEp {
				t.Fatalf("endpoint = %q, want %q", ep, tc.wantEp)
			}
			if strings.Join(rest, "\x00") != strings.Join(tc.wantRest, "\x00") {
				t.Fatalf("rest = %v, want %v", rest, tc.wantRest)
			}
		})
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
	want := "host=prod user=ops port=2200 tty=false raw=false cmd=echo args=[hi] stdin=payload"
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}

	// exec with remote --endpoint must not swallow --endpoint
	out.Reset()
	errBuf.Reset()
	code = run(ctx, []string{"exec", "prod", "curl", "--endpoint", "https://x"}, env, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("exec remote --endpoint code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "cmd=curl args=[--endpoint https://x]") {
		t.Fatalf("remote --endpoint swallowed: %q", out.String())
	}

	// exec --command + positional args must return exit code 2
	out.Reset()
	errBuf.Reset()
	code = run(ctx, []string{"exec", "prod", "--command", "echo hi", "extra"}, env, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected exit 2 on conflicting --command + args, got %d", code)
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

	// --version
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"--version"}, env, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.HasPrefix(out.String(), "ressh ") {
		t.Fatalf("--version failed: code=%d out=%q", code, out.String())
	}

	// ai-rule, ai-skill, ai-install, ai-uninstall
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"ai-rule"}, env, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "ressh exec") {
		t.Fatalf("ai-rule failed: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run(ctx, []string{"ai-skill"}, env, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "name: ressh") {
		t.Fatalf("ai-skill failed: code=%d out=%q", code, out.String())
	}
	skillRoot := filepath.Join(tmpDir, "skills")
	out.Reset()
	if code := run(ctx, []string{"ai-install", "--dry-run", "--dir", skillRoot}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("ai-install --dry-run failed: code=%d stderr=%s", code, errBuf.String())
	}
	skillPath := filepath.Join(skillRoot, "ressh", "SKILL.md")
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

type chunkedReader struct {
	chunks [][]byte
	idx    int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	for c.idx < len(c.chunks) && len(c.chunks[c.idx]) == 0 {
		c.idx++
	}
	if c.idx >= len(c.chunks) {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[c.idx])
	c.chunks[c.idx] = c.chunks[c.idx][n:]
	return n, nil
}

func TestNormalizeScriptReader(t *testing.T) {
	// 1. UTF-8 BOM + CRLF split across chunk boundaries + standalone CR + UTF-8 Chinese.
	in := &chunkedReader{
		chunks: [][]byte{
			{0xEF, 0xBB},                   // partial BOM
			{0xBF},                         // rest of BOM
			[]byte("echo '你好'\r"),         // trailing CR at chunk boundary
			[]byte("\nprintf \"ok\"\r\n"),  // leading LF + CRLF
			[]byte("keep-cr\rhere\r\nend"), // standalone CR + CRLF
		},
	}
	got, err := io.ReadAll(normalizeScriptReader(in))
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	want := "echo '你好'\nprintf \"ok\"\nkeep-cr\rhere\nend"
	if string(got) != want {
		t.Fatalf("got %q, want %q", string(got), want)
	}

	// 2. 1-byte reads with BOM + CRLF.
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte("a\r\nb\r\n")...)
	nr := normalizeScriptReader(bytes.NewReader(raw))
	var oneByteOut bytes.Buffer
	one := make([]byte, 1)
	for {
		n, rerr := nr.Read(one)
		if n > 0 {
			oneByteOut.Write(one[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			t.Fatalf("1-byte Read: %v", rerr)
		}
	}
	if oneByteOut.String() != "a\nb\n" {
		t.Fatalf("1-byte out = %q, want %q", oneByteOut.String(), "a\nb\n")
	}

	// 3. Partial non-BOM header (<3 bytes) preserved.
	got2, err := io.ReadAll(normalizeScriptReader(bytes.NewReader([]byte{0xEF, 0xBB})))
	if err != nil || !bytes.Equal(got2, []byte{0xEF, 0xBB}) {
		t.Fatalf("partial non-BOM = %x, err=%v", got2, err)
	}
}

func TestParseScriptArgsAndBuildCommand(t *testing.T) {
	opts, err := parseScriptArgs([]string{"-l", "alice", "-p2222", "-q", "--file", "run.sh", "--interpreter", "python3 -", "--timeout", "5s", "--", "prod", "--", "arg1", "a'b", ""})
	if err != nil {
		t.Fatalf("parseScriptArgs 1: %v", err)
	}
	if opts.User != "alice" || opts.Port != 2222 || !opts.Quiet || opts.File != "run.sh" || opts.Interpreter != "python3 -" || opts.Timeout != 5*time.Second || opts.Host != "prod" {
		t.Fatalf("unexpected script opts: %+v", opts)
	}
	if cmd := buildScriptCommand(opts.Interpreter, opts.ScriptArgs); cmd != `python3 - 'arg1' 'a'\''b' ''` {
		t.Fatalf("buildScriptCommand(python3) = %q", cmd)
	}

	// Flags after <host> and before --
	opts2, err := parseScriptArgs([]string{"prod", "--file=local.sh", "--interpreter=sh -s", "--timeout=10s", "--", "--flag", "two words"})
	if err != nil {
		t.Fatalf("parseScriptArgs 2: %v", err)
	}
	if opts2.Host != "prod" || opts2.File != "local.sh" || opts2.Interpreter != "sh -s" || opts2.Timeout != 10*time.Second {
		t.Fatalf("unexpected script opts2: %+v", opts2)
	}
	if cmd := buildScriptCommand(opts2.Interpreter, opts2.ScriptArgs); cmd != `sh -s -- '--flag' 'two words'` {
		t.Fatalf("buildScriptCommand(sh -s) = %q", cmd)
	}

	// Default interpreter
	opts3, err := parseScriptArgs([]string{"prod"})
	if err != nil {
		t.Fatalf("parseScriptArgs 3: %v", err)
	}
	if opts3.Interpreter != "bash -s" || buildScriptCommand(opts3.Interpreter, []string{"x"}) != "bash -s -- 'x'" {
		t.Fatalf("unexpected default interpreter: %+v", opts3)
	}

	// Reject positional args after host without --
	if _, err := parseScriptArgs([]string{"prod", "arg1"}); err == nil {
		t.Fatalf("expected error for positional arg after host without --")
	}
}

func TestCLIScriptEndToEnd(t *testing.T) {
	mock := newMockIPC()
	ep := startMockIPCServer(t, mock)
	env := func(k string) string {
		if k == ipc.EnvEndpoint {
			return ep
		}
		return ""
	}
	ctx := context.Background()

	// 1. Stdin script with BOM + CRLF + Chinese + script args
	var out, errBuf bytes.Buffer
	scriptBytes := append([]byte{0xEF, 0xBB, 0xBF}, []byte("echo '你好'\r\necho \"$1\"\r\n")...)
	code := run(ctx, []string{"script", "prod", "--", "arg1", "a b"}, env, bytes.NewReader(scriptBytes), &out, &errBuf)
	if code != 0 {
		t.Fatalf("script stdin code=%d stderr=%s", code, errBuf.String())
	}
	want := "host=prod user= port=0 tty=false raw=true cmd=bash -s -- 'arg1' 'a b' args=[] stdin=echo '你好'\necho \"$1\"\n"
	if out.String() != want {
		t.Fatalf("script stdin out = %q, want %q", out.String(), want)
	}

	// 2. --file script with --interpreter "python3 -"
	scriptFile := filepath.Join(t.TempDir(), "test.py")
	fileContent := append([]byte{0xEF, 0xBB, 0xBF}, []byte("import sys\r\nprint(sys.argv[1])\r\n")...)
	if err := os.WriteFile(scriptFile, fileContent, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = run(ctx, []string{"script", "-f", scriptFile, "--interpreter", "python3 -", "prod", "--", "hello"}, env, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("script file code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "cmd=python3 - 'hello'") || !strings.Contains(out.String(), "stdin=import sys\nprint(sys.argv[1])\n") {
		t.Fatalf("unexpected script file output: %q", out.String())
	}

	// 3. Timeout cancellation after stdin EOF
	out.Reset()
	errBuf.Reset()
	start := time.Now()
	code = run(ctx, []string{"script", "--interpreter", "block-after-stdin", "--timeout", "100ms", "prod"}, env, strings.NewReader("echo hi\n"), &out, &errBuf)
	if code == 0 || time.Since(start) > 2*time.Second {
		t.Fatalf("script timeout failed: code=%d elapsed=%v stderr=%s", code, time.Since(start), errBuf.String())
	}

	// 4. Large output (>= 1MB)
	out.Reset()
	errBuf.Reset()
	code = run(ctx, []string{"script", "--interpreter", "large-out", "prod"}, env, strings.NewReader("ignored\n"), &out, &errBuf)
	if code != 0 || out.Len() != 1024*1024 {
		t.Fatalf("script large-out: code=%d len=%d stderr=%s", code, out.Len(), errBuf.String())
	}
}

func TestParseExecArgsTTYSetTracking(t *testing.T) {
	oDefault, err := parseExecArgs([]string{"prod"})
	if err != nil || oDefault.TTY || oDefault.TTYSet {
		t.Fatalf("default interactive opts: %+v err=%v", oDefault, err)
	}
	oForceTTY, err := parseExecArgs([]string{"-t", "prod"})
	if err != nil || !oForceTTY.TTY || !oForceTTY.TTYSet {
		t.Fatalf("-t opts: %+v err=%v", oForceTTY, err)
	}
	oDisableTTY, err := parseExecArgs([]string{"-T", "prod"})
	if err != nil || oDisableTTY.TTY || !oDisableTTY.TTYSet {
		t.Fatalf("-T opts: %+v err=%v", oDisableTTY, err)
	}
}
