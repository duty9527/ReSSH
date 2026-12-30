package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"ssh-continue/internal/backend/gomux"
	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
)

func TestSplitRemoteSpecComprehensiveMatrix(t *testing.T) {
	cases := []struct {
		spec       string
		wantRemote bool
		wantHost   string
		wantPath   string
	}{
		// Local paths: Windows drive letters, UNC, spaces, Chinese, relative/absolute
		{`C:\Users\alice\file.txt`, false, "", `C:\Users\alice\file.txt`},
		{`D:/data/file.txt`, false, "", `D:/data/file.txt`},
		{`C:\Users\张三\my folder\数据 文件.bin`, false, "", `C:\Users\张三\my folder\数据 文件.bin`},
		{`\\fileserver\share\dir with spaces\中文.txt`, false, "", `\\fileserver\share\dir with spaces\中文.txt`},
		{`\\?\C:\very\long\path\data.txt`, false, "", `\\?\C:\very\long\path\data.txt`},
		{`//fileserver/share/file.txt`, false, "", `//fileserver/share/file.txt`},
		{`./local:file.txt`, false, "", `./local:file.txt`},
		{`.\local:file.txt`, false, "", `.\local:file.txt`},
		{`/tmp/a:b.txt`, false, "", `/tmp/a:b.txt`},

		// Remote specs: standard, spaces, Chinese, single-char alias, host:port, bracketed IPv6
		{`prod:/var/log/app.log`, true, `prod`, `/var/log/app.log`},
		{`prod:/tmp/中文 目录/测试 文件.txt`, true, `prod`, `/tmp/中文 目录/测试 文件.txt`},
		{`a:file.txt`, true, `a`, `file.txt`},
		{`a:sub/中文 文件.txt`, true, `a`, `sub/中文 文件.txt`},
		{`alice@a:/tmp/data.bin`, true, `alice@a`, `/tmp/data.bin`},
		{`a:2222:/tmp/data.bin`, true, `a:2222`, `/tmp/data.bin`},
		{`127.0.0.1:2222:/tmp/a:b.txt`, true, `127.0.0.1:2222`, `/tmp/a:b.txt`},
		{`[::1]:/tmp/file.txt`, true, `[::1]`, `/tmp/file.txt`},
		{`alice@[::1]:/tmp/中文 路径/a.txt`, true, `alice@[::1]`, `/tmp/中文 路径/a.txt`},
		{`[2001:db8::1]:2222:/var/log/app.log`, true, `[2001:db8::1]:2222`, `/var/log/app.log`},
		{`alice@[2001:db8::1]:2222:rel/file.txt`, true, `alice@[2001:db8::1]:2222`, `rel/file.txt`},
	}

	for _, tc := range cases {
		h, p, ok := splitRemoteSpec(tc.spec)
		if ok != tc.wantRemote || h != tc.wantHost || p != tc.wantPath {
			t.Errorf("splitRemoteSpec(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.spec, h, p, ok, tc.wantHost, tc.wantPath, tc.wantRemote)
		}
	}
}

func TestNewFlagsDoNotSwallowRemoteSameNameFlags(t *testing.T) {
	mock := newMockIPC()
	ep := startMockIPCServer(t, mock)
	env := func(k string) string {
		if k == ipc.EnvEndpoint {
			return ep
		}
		return ""
	}
	ctx := context.Background()

	remoteArgs := []string{"mytool", "--endpoint", "https://api", "--timeout", "99s", "--non-interactive", "--json", "--checksum", "-r", "--command", "sub", "-l", "x", "-p", "8080", "-J", "hop"}
	cliArgs := append([]string{"exec", "--timeout", "10s", "--non-interactive", "prod"}, remoteArgs...)
	var out, errBuf bytes.Buffer
	code := run(ctx, cliArgs, env, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("exec failed code=%d stderr=%s", code, errBuf.String())
	}
	mock.mu.Lock()
	gotCmd := mock.last.Command
	gotArgs := mock.last.Args
	mock.mu.Unlock()
	if gotCmd != "mytool" {
		t.Fatalf("got Command=%q, want mytool", gotCmd)
	}
	wantArgs := remoteArgs[1:]
	if strings.Join(gotArgs, "\x00") != strings.Join(wantArgs, "\x00") {
		t.Fatalf("remote flags swallowed!\ngot:  %v\nwant: %v", gotArgs, wantArgs)
	}
}

func TestNonInteractiveAndTimeoutAndJSONOutputs(t *testing.T) {
	mock := newMockIPC()
	ep := startMockIPCServer(t, mock)
	env := func(k string) string {
		if k == ipc.EnvEndpoint {
			return ep
		}
		return ""
	}
	ctx := context.Background()

	// 1. --non-interactive without command MUST fail with exit 2 (refuse interactive shell).
	var out, errBuf bytes.Buffer
	if code := run(ctx, []string{"exec", "--non-interactive", "prod"}, env, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("--non-interactive without command: code=%d, want 2 (stderr=%s)", code, errBuf.String())
	}

	// 2. --non-interactive with -t MUST fail with exit 2.
	errBuf.Reset()
	if code := run(ctx, []string{"exec", "--non-interactive", "-t", "prod", "uname"}, env, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("--non-interactive with -t: code=%d, want 2 (stderr=%s)", code, errBuf.String())
	}

	// 3. --non-interactive with command + explicit stdin preserves stdin cleanly!
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"exec", "--non-interactive", "prod", "cat"}, env, strings.NewReader("biz-data"), &out, &errBuf); code != 0 {
		t.Fatalf("--non-interactive with stdin failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "stdin=biz-data") {
		t.Fatalf("expected explicit stdin preserved in --non-interactive, got %q", out.String())
	}

	// 4. exec binary stdin MUST NOT normalize BOM or CRLF or NUL bytes!
	binPayload := []byte{0xEF, 0xBB, 0xBF, 'A', '\r', '\n', 0x00, 0xFF, 0xFE}
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"exec", "prod", "cat"}, env, bytes.NewReader(binPayload), &out, &errBuf); code != 0 {
		t.Fatalf("exec binary stdin failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !bytes.Contains(out.Bytes(), binPayload) {
		t.Fatalf("exec binary stdin was altered! got=%x", out.Bytes())
	}

	// 5. exec --timeout cancels hanging command cleanly with exit 124.
	out.Reset()
	errBuf.Reset()
	start := time.Now()
	code := run(ctx, []string{"exec", "--timeout", "120ms", "prod", "block-after-stdin"}, env, strings.NewReader("hi"), &out, &errBuf)
	if code != 124 || time.Since(start) > 3*time.Second {
		t.Fatalf("exec --timeout: code=%d elapsed=%v stderr=%s", code, time.Since(start), errBuf.String())
	}

	// 6. ls --json, status --json, doctor --json all produce valid JSON with stable fields.
	for _, cmdArgs := range [][]string{
		{"ls", "--json"},
		{"status", "--json", "prod"},
		{"status", "--json", "down"},
		{"doctor", "--json"},
	} {
		out.Reset()
		errBuf.Reset()
		_ = run(ctx, cmdArgs, env, strings.NewReader(""), &out, &errBuf)
		var parsed map[string]any
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatalf("%v invalid JSON: %v\nraw:\n%s", cmdArgs, err, out.String())
		}
		for _, k := range []string{"protocol_version", "ready", "error_kind", "retryable", "next_action"} {
			if _, ok := parsed[k]; !ok {
				t.Fatalf("%v JSON missing key %q:\n%s", cmdArgs, k, out.String())
			}
		}
	}

	// 7. --version outputs version and protocol v2.
	out.Reset()
	if code := run(ctx, []string{"--version"}, env, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "protocol=v2") {
		t.Fatalf("--version failed: code=%d out=%q", code, out.String())
	}
}

// startRealGomuxTestEnv launches a real local Go SSH + SFTP server backed by gomux.Backend + IPC server.
func startRealGomuxTestEnv(t *testing.T, sftpDir string) (endpoint string, backend *gomux.Backend) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					_ = conn.Close()
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range chReqs {
							switch req.Type {
							case "exec":
								var pl struct{ Command string }
								_ = ssh.Unmarshal(req.Payload, &pl)
								_ = req.Reply(true, nil)
								var code uint32
								switch {
								case strings.HasPrefix(pl.Command, "NONPOSIX:"):
									_, _ = fmt.Fprintf(ch, "RAW=%s\n", strings.TrimPrefix(pl.Command, "NONPOSIX:"))
								case strings.HasPrefix(pl.Command, "missing-interp"):
									_, _ = io.WriteString(ch.Stderr(), "sh: missing-interp: command not found\n")
									code = 127
								default:
									if shPath, err := exec.LookPath("sh"); err == nil {
										cmd := exec.Command(shPath, "-c", pl.Command)
										cmd.Stdin = ch
										cmd.Stdout = ch
										cmd.Stderr = ch.Stderr()
										if err := cmd.Run(); err != nil {
											if ee, ok := err.(*exec.ExitError); ok {
												code = uint32(ee.ExitCode())
											} else {
												code = 1
											}
										}
									}
								}
								var status [4]byte
								binary.BigEndian.PutUint32(status[:], code)
								_, _ = ch.SendRequest("exit-status", false, status[:])
								return
							case "subsystem":
								var pl struct{ Name string }
								_ = ssh.Unmarshal(req.Payload, &pl)
								if pl.Name != "sftp" {
									_ = req.Reply(false, nil)
									continue
								}
								_ = req.Reply(true, nil)
								srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(sftpDir))
								if err == nil {
									_ = srv.Serve()
									_ = srv.Close()
								}
								return
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}()
				}
			}(c)
		}
	}()

	var ep string
	if runtime.GOOS == "windows" {
		ep = fmt.Sprintf(`\\.\pipe\ssh-continue-e2e-%d-%d-%d`, os.Getpid(), time.Now().UnixNano(), testCLIEndpointSeq.Add(1))
	} else {
		dir, err := os.MkdirTemp("/tmp", "sshc-e2e-*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		ep = filepath.Join(dir, "e.sock")
	}

	b := gomux.NewBackend(gomux.Options{
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
		Endpoint:       ep,
		ServerInfo: ipc.ServerInfo{
			ProtocolVersion: ipc.ProtocolVersion,
			Version:         "0.2.0-test",
			Commit:          "test",
			Capabilities:    ipc.AllCapabilities(),
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := b.StartServer(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.Connect(ctx, core.HostEntry{Alias: "dev", HostName: h, User: "ops", Port: port}, &autoApprovePrompter{}, nil); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		cancel()
		_ = b.CloseAll(context.Background())
		_ = b.StopServer()
		_ = ln.Close()
		wg.Wait()
	})
	return ep, b
}

type autoApprovePrompter struct{}

func (autoApprovePrompter) Prompt(context.Context, core.AuthRequest) (core.AuthResponse, error) {
	return core.AuthResponse{Approved: true}, nil
}
func (autoApprovePrompter) Notify(string, core.AuthKind, string, string) {}

func fileSHA256(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestP02CLIDownloadPreservesOriginalAndRecursiveTransfer(t *testing.T) {
	remoteDir := t.TempDir()
	ep, _ := startRealGomuxTestEnv(t, remoteDir)
	env := func(k string) string {
		if k == ipc.EnvEndpoint {
			return ep
		}
		return ""
	}
	ctx := context.Background()

	// 1. Pre-existing local target MUST survive: nonexistent pipe, missing remote file, wrong user!
	localDir := t.TempDir()
	existingFile := filepath.Join(localDir, "important.txt")
	origBytes := []byte("DO-NOT-DELETE-OR-TRUNCATE-ORIGINAL-FILE\n")
	if err := os.WriteFile(existingFile, origBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	origHash := fileSHA256(t, existingFile)

	assertExistingIntact := func(label string) {
		t.Helper()
		if gotHash := fileSHA256(t, existingFile); gotHash != origHash {
			t.Fatalf("%s: existing local file corrupted or deleted!", label)
		}
		entries, _ := os.ReadDir(localDir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".sshc-download-") {
				t.Fatalf("%s: leftover download temp file %s", label, e.Name())
			}
		}
	}

	var out, errBuf bytes.Buffer
	// Case A: nonexistent pipe
	badEp := filepath.Join(t.TempDir(), "nonexistent.sock")
	if runtime.GOOS == "windows" {
		badEp = `\\.\pipe\ssh-continue-does-not-exist-test-999`
	}
	if code := run(ctx, []string{"--endpoint", badEp, "cp", "dev:remote.txt", existingFile}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatal("expected cp against nonexistent endpoint to fail")
	}
	assertExistingIntact("nonexistent_endpoint")

	// Case B: missing remote file
	if code := run(ctx, []string{"cp", "dev:does-not-exist.txt", existingFile}, env, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatal("expected cp of missing remote file to fail")
	}
	assertExistingIntact("missing_remote_file")

	// Case C: wrong user target mismatch
	if code := run(ctx, []string{"cp", "-l", "wronguser", "dev:does-not-exist.txt", existingFile}, env, strings.NewReader(""), &out, &errBuf); code != 3 {
		t.Fatalf("expected exit 3 on wrong user, got %d stderr=%s", code, errBuf.String())
	}
	assertExistingIntact("wrong_user_mismatch")

	// Case D (Windows): read-only existing target file must fail atomic replace WITHOUT destroying original or leaving temp files!
	if runtime.GOOS == "windows" {
		roRemote := filepath.Join(remoteDir, "ro-src.txt")
		if err := os.WriteFile(roRemote, []byte("NEW-DATA-OVER-READONLY"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(existingFile, 0o444); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		code := run(ctx, []string{"cp", "dev:ro-src.txt", existingFile}, env, strings.NewReader(""), &out, &errBuf)
		_ = os.Chmod(existingFile, 0o600)
		if code == 0 {
			t.Fatal("expected Windows read-only target replace to fail")
		}
		assertExistingIntact("windows_readonly_target")

		// Also verify locked open file on Windows fails cleanly without corrupting original.
		lockedHandle, lerr := os.OpenFile(existingFile, os.O_RDWR, 0)
		if lerr != nil {
			t.Fatal(lerr)
		}
		out.Reset()
		errBuf.Reset()
		code = run(ctx, []string{"cp", "dev:ro-src.txt", existingFile}, env, strings.NewReader(""), &out, &errBuf)
		_ = lockedHandle.Close()
		if code == 0 {
			t.Fatal("expected Windows locked target replace to fail")
		}
		assertExistingIntact("windows_locked_target")
	}

	// 2. Concurrent downloads to same local target + checksum output
	remoteBin := filepath.Join(remoteDir, "payload.bin")
	payload := make([]byte, 512*1024)
	_, _ = rand.Read(payload)
	if err := os.WriteFile(remoteBin, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	wantPayloadHash := fileSHA256(t, remoteBin)

	var wg sync.WaitGroup
	dlErrs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var o, e bytes.Buffer
			c := run(ctx, []string{"cp", "--checksum", "dev:payload.bin", existingFile}, env, strings.NewReader(""), &o, &e)
			if c != 0 {
				dlErrs <- fmt.Errorf("concurrent cp failed: code=%d stderr=%s", c, e.String())
			}
		}()
	}
	wg.Wait()
	close(dlErrs)
	for e := range dlErrs {
		t.Fatal(e)
	}
	if gotHash := fileSHA256(t, existingFile); gotHash != wantPayloadHash {
		t.Fatalf("concurrent download SHA mismatch: got=%s want=%s", gotHash, wantPayloadHash)
	}
	entries, _ := os.ReadDir(localDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".sshc-download-") {
			t.Fatalf("leftover temp file after concurrent downloads: %s", e.Name())
		}
	}

	// 3. Recursive directory upload (-r) with nested dirs, empty dir, Chinese+space filenames, and symlink skipped!
	srcTree := filepath.Join(t.TempDir(), "src-tree")
	if err := os.MkdirAll(filepath.Join(srcTree, "nested", "中文 目录"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcTree, "empty-dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	f1 := filepath.Join(srcTree, "root.txt")
	f2 := filepath.Join(srcTree, "nested", "中文 目录", "报告 文件.bin")
	if err := os.WriteFile(f1, []byte("root-content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte{0x00, 0x01, 0x02, 0xFF, '\r', '\n'}, 0o640); err != nil {
		t.Fatal(err)
	}
	outsideSecret := filepath.Join(t.TempDir(), "outside-secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("TOP-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	hasSymlink := false
	if runtime.GOOS != "windows" {
		if err := os.Symlink(outsideSecret, filepath.Join(srcTree, "escape-link.txt")); err == nil {
			hasSymlink = true
		}
	}

	// Without -r, directory upload MUST fail with exit 2!
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"cp", srcTree, "dev:uploaded-tree"}, env, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 for dir upload without -r, got %d stderr=%s", code, errBuf.String())
	}

	// With -r --json, uploads all regular files + empty dir and skips symlink without following!
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"cp", "-r", "--json", srcTree, "dev:uploaded-tree"}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("recursive upload failed: code=%d out=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var upRep copyReport
	if err := json.Unmarshal(out.Bytes(), &upRep); err != nil {
		t.Fatalf("unmarshal upload copyReport: %v\n%s", err, out.String())
	}
	if !upRep.Ready || len(upRep.Completed) != 2 {
		t.Fatalf("unexpected upload report: %+v", upRep)
	}
	if hasSymlink {
		if len(upRep.SkippedSymlinks) != 1 || upRep.SkippedSymlinks[0] != "escape-link.txt" {
			t.Fatalf("expected symlink skipped in report, got: %+v", upRep.SkippedSymlinks)
		}
		if _, err := os.Stat(filepath.Join(remoteDir, "uploaded-tree", "escape-link.txt")); !os.IsNotExist(err) {
			t.Fatalf("symlink MUST NOT be copied onto remote!")
		}
	}
	if fi, err := os.Stat(filepath.Join(remoteDir, "uploaded-tree", "empty-dir")); err != nil || !fi.IsDir() {
		t.Fatalf("empty directory was not preserved on upload: err=%v", err)
	}
	if fileSHA256(t, filepath.Join(remoteDir, "uploaded-tree", "nested", "中文 目录", "报告 文件.bin")) != fileSHA256(t, f2) {
		t.Fatal("uploaded binary Chinese file SHA mismatch")
	}

	// 4. Recursive directory download (-r) back to a fresh local dir
	dstTree := filepath.Join(t.TempDir(), "downloaded-tree")
	out.Reset()
	errBuf.Reset()
	if code := run(ctx, []string{"cp", "-r", "--json", "dev:uploaded-tree", dstTree}, env, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("recursive download failed: code=%d out=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if fi, err := os.Stat(filepath.Join(dstTree, "empty-dir")); err != nil || !fi.IsDir() {
		t.Fatalf("empty directory was not preserved on download: err=%v", err)
	}
	if fileSHA256(t, filepath.Join(dstTree, "root.txt")) != fileSHA256(t, f1) {
		t.Fatal("downloaded root.txt SHA mismatch")
	}
	if fileSHA256(t, filepath.Join(dstTree, "nested", "中文 目录", "报告 文件.bin")) != fileSHA256(t, f2) {
		t.Fatal("downloaded binary Chinese file SHA mismatch")
	}
}

type maliciousEscapeHandler struct {
	*mockIPC
	failSecond bool
}

func (m *maliciousEscapeHandler) SFTPStat(ctx context.Context, target ipc.TargetSpec, remotePath string) (ipc.SFTPEntry, error) {
	if remotePath == "/remote-dir" {
		return ipc.SFTPEntry{Name: "remote-dir", Path: remotePath, IsDir: true, Mode: os.ModeDir | 0o755}, nil
	}
	return m.mockIPC.SFTPStat(ctx, target, remotePath)
}

func (m *maliciousEscapeHandler) SFTPList(ctx context.Context, target ipc.TargetSpec, remotePath string) ([]ipc.SFTPEntry, error) {
	if m.failSecond {
		return []ipc.SFTPEntry{
			{Name: "a-ok.txt", Path: "/remote-dir/a-ok.txt", Size: 2, Mode: 0o644},
			{Name: "b-missing.txt", Path: "/remote-dir/b-missing.txt", Size: 5, Mode: 0o644},
		}, nil
	}
	return []ipc.SFTPEntry{
		{Name: "../escaped.txt", Path: "/remote-dir/../escaped.txt", Size: 4, Mode: 0o644},
	}, nil
}

func TestRecursiveDownloadRejectsPathEscapeAndReportsPartialCompletion(t *testing.T) {
	ctx := context.Background()

	// 1. Path traversal entry "../escaped.txt" MUST be rejected with ErrPathEscape!
	hEsc := &maliciousEscapeHandler{mockIPC: newMockIPC()}
	epEsc := startMockIPCServer(t, hEsc)
	baseDir := t.TempDir()
	dstDir := filepath.Join(baseDir, "safe-dst")
	var out, errBuf bytes.Buffer
	code := run(ctx, []string{"--endpoint", epEsc, "cp", "-r", "--json", "prod:/remote-dir", dstDir}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected path escape rejection, got exit 0: %s", out.String())
	}
	var rep copyReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json: %v\n%s", err, out.String())
	}
	if rep.ErrorKind != ipc.ErrPathEscape {
		t.Fatalf("expected ErrPathEscape, got %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(baseDir, "escaped.txt")); !os.IsNotExist(err) {
		t.Fatal("malicious ../escaped.txt was written outside destination root!")
	}

	// 2. Mid-transfer failure commits first file and emits partial completion manifest!
	hPart := &maliciousEscapeHandler{mockIPC: newMockIPC(), failSecond: true}
	hPart.files["prod:/remote-dir/a-ok.txt"] = []byte("OK")
	epPart := startMockIPCServer(t, hPart)
	dstPart := filepath.Join(t.TempDir(), "partial-dst")
	out.Reset()
	errBuf.Reset()
	code = run(ctx, []string{"--endpoint", epPart, "cp", "-r", "--json", "prod:/remote-dir", dstPart}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected partial failure exit code != 0, got 0")
	}
	var partRep copyReport
	if err := json.Unmarshal(out.Bytes(), &partRep); err != nil {
		t.Fatalf("invalid partial report json: %v\n%s", err, out.String())
	}
	if len(partRep.Completed) != 1 || partRep.Completed[0].Path != "a-ok.txt" || len(partRep.Failed) != 1 || partRep.Failed[0].Path != "b-missing.txt" {
		t.Fatalf("unexpected partial completion manifest: %+v", partRep)
	}
}

func TestP11ScriptEncodingShellMatrixAndMissingInterpreterHint(t *testing.T) {
	remoteDir := t.TempDir()
	ep, _ := startRealGomuxTestEnv(t, remoteDir)
	env := func(k string) string {
		if k == ipc.EnvEndpoint {
			return ep
		}
		return ""
	}
	ctx := context.Background()

	// 1. Missing remote interpreter (exit 127) returns 127 + hint without auto-switching shells.
	var out, errBuf bytes.Buffer
	code := run(ctx, []string{"script", "--interpreter", "missing-interp", "dev"}, env, strings.NewReader("echo hi\n"), &out, &errBuf)
	if code != 127 || !strings.Contains(errBuf.String(), "--interpreter") {
		t.Fatalf("missing interpreter: code=%d stderr=%q", code, errBuf.String())
	}

	// 2. Non-POSIX remote command via --command preserves raw string verbatim (PowerShell / cmd.exe boundary).
	out.Reset()
	errBuf.Reset()
	rawWinCmd := `NONPOSIX:powershell.exe -NoProfile -Command "Write-Output '你好 $env:USERNAME'"`
	code = run(ctx, []string{"exec", "--non-interactive", "dev", "--command", rawWinCmd}, env, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), `RAW=powershell.exe -NoProfile -Command "Write-Output '你好 $env:USERNAME'"`) {
		t.Fatalf("non-POSIX --command passthrough failed: code=%d out=%q stderr=%q", code, out.String(), errBuf.String())
	}

	// 3. UTF-8 Chinese script via --file (with BOM + CRLF + Chinese path + awk + pipe + stderr + exit code)
	if _, err := exec.LookPath("sh"); err == nil {
		scriptDir := filepath.Join(t.TempDir(), "中文 目录")
		if err := os.MkdirAll(scriptDir, 0o755); err != nil {
			t.Fatal(err)
		}
		scriptFile := filepath.Join(scriptDir, "检查 脚本.sh")
		body := append([]byte{0xEF, 0xBB, 0xBF}, []byte("printf 'hello:%s|%s\\n' \"$1\" \"$2\"\r\nprintf 'err:中文错误\\n' >&2\r\nexit 19\r\n")...)
		if err := os.WriteFile(scriptFile, body, 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		code = run(ctx, []string{"script", "--file", scriptFile, "--interpreter", "sh -s", "--timeout", "10s", "dev", "--", "中文参数", ""}, env, strings.NewReader(""), &out, &errBuf)
		if code != 19 || out.String() != "hello:中文参数|\n" || errBuf.String() != "err:中文错误\n" {
			t.Fatalf("UTF-8 file script failed: code=%d out=%q stderr=%q", code, out.String(), errBuf.String())
		}
	}
}

type customTreeHandler struct {
	*mockIPC
	dirs     map[string][]ipc.SFTPEntry
	getCalls int
	muTree   sync.Mutex
}

func (m *customTreeHandler) SFTPStat(ctx context.Context, target ipc.TargetSpec, remotePath string) (ipc.SFTPEntry, error) {
	if _, ok := m.dirs[remotePath]; ok {
		return ipc.SFTPEntry{Name: filepath.Base(remotePath), Path: remotePath, IsDir: true, Mode: os.ModeDir | 0o755}, nil
	}
	return m.mockIPC.SFTPStat(ctx, target, remotePath)
}

func (m *customTreeHandler) SFTPList(ctx context.Context, target ipc.TargetSpec, remotePath string) ([]ipc.SFTPEntry, error) {
	if entries, ok := m.dirs[remotePath]; ok {
		return entries, nil
	}
	return nil, os.ErrNotExist
}

func (m *customTreeHandler) SFTPGet(ctx context.Context, req ipc.SFTPGetRequest) (ipc.SFTPGetResult, error) {
	m.muTree.Lock()
	m.getCalls++
	m.muTree.Unlock()
	return m.mockIPC.SFTPGet(ctx, req)
}

func TestR1RecursiveDownloadPreflightCollisionsAndPreservesExisting(t *testing.T) {
	ctx := context.Background()

	// 1. Live OS reproducer (Windows NTFS & default macOS APFS): Foo.txt="A" vs foo.txt="B" MUST fail non-zero,
	// list BOTH paths, download ZERO files, and keep pre-existing local file intact!
	t.Run("live_fs_case_collision_Foo_vs_foo", func(t *testing.T) {
		h := &customTreeHandler{
			mockIPC: newMockIPC(),
			dirs: map[string][]ipc.SFTPEntry{
				"/remote-case": {
					{Name: "Foo.txt", Path: "/remote-case/Foo.txt", Size: 1, Mode: 0o644},
					{Name: "foo.txt", Path: "/remote-case/foo.txt", Size: 1, Mode: 0o644},
					{Name: "existing.txt", Path: "/remote-case/existing.txt", Size: 9, Mode: 0o644},
				},
			},
		}
		h.files["prod:/remote-case/Foo.txt"] = []byte("A")
		h.files["prod:/remote-case/foo.txt"] = []byte("B")
		h.files["prod:/remote-case/existing.txt"] = []byte("OVERWRITE")
		ep := startMockIPCServer(t, h)

		dstParent := t.TempDir()
		dstDir := filepath.Join(dstParent, "remote-case")
		if err := os.MkdirAll(dstDir, 0o755); err != nil {
			t.Fatal(err)
		}
		existingPath := filepath.Join(dstDir, "existing.txt")
		if err := os.WriteFile(existingPath, []byte("KEEP-ORIG"), 0o644); err != nil {
			t.Fatal(err)
		}

		pol := detectLocalFSPolicy(dstDir)
		if !pol.CaseInsensitive {
			if runtime.GOOS == "windows" {
				t.Fatalf("detectLocalFSPolicy(%q) reported CaseInsensitive=false on Windows NTFS!", dstDir)
			}
			// On a case-sensitive Linux/macOS volume, still exercise the real path via policy override below.
			t.Skip("host test volume is case-sensitive; covered by cross-platform policy matrix subtest")
		}

		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"--endpoint", ep, "cp", "-r", "--json", "prod:/remote-case", dstParent}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero failure on Foo.txt vs foo.txt collision, got exit 0:\n%s", out.String())
		}
		var rep copyReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("invalid json: %v\n%s", err, out.String())
		}
		if rep.ErrorKind != ipc.ErrPathConflict {
			t.Fatalf("expected ErrPathConflict, got %+v", rep)
		}
		if !strings.Contains(rep.Error, "Foo.txt") || !strings.Contains(rep.Error, "foo.txt") {
			t.Fatalf("conflict error must list BOTH colliding paths, got: %s", rep.Error)
		}
		if h.getCalls != 0 {
			t.Fatalf("preflight must fail BEFORE downloading any file, saw %d SFTPGet calls", h.getCalls)
		}
		gotOrig, err := os.ReadFile(existingPath)
		if err != nil || string(gotOrig) != "KEEP-ORIG" {
			t.Fatalf("pre-existing local file was altered: got=%q err=%v", string(gotOrig), err)
		}
		if _, err := os.Lstat(filepath.Join(dstDir, "Foo.txt")); !os.IsNotExist(err) {
			t.Fatal("colliding Foo.txt/foo.txt should never be written")
		}
	})

	// 2. Live macOS Unicode NFC/NFD collision test (when host volume normalizes Unicode).
	t.Run("live_fs_unicode_nfc_nfd_collision", func(t *testing.T) {
		dst := t.TempDir()
		pol := detectLocalFSPolicy(dst)
		if !pol.NormalizeUnicode {
			t.Skip("host test volume is not Unicode-normalizing; covered by policy matrix below")
		}
		nfc := "caf\u00e9.txt"
		nfd := "cafe\u0301.txt"
		h := &customTreeHandler{
			mockIPC: newMockIPC(),
			dirs: map[string][]ipc.SFTPEntry{
				"/remote-uni": {
					{Name: nfc, Path: "/remote-uni/" + nfc, Size: 1, Mode: 0o644},
					{Name: nfd, Path: "/remote-uni/" + nfd, Size: 1, Mode: 0o644},
				},
			},
		}
		ep := startMockIPCServer(t, h)
		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"--endpoint", ep, "cp", "-r", "--json", "prod:/remote-uni", filepath.Join(dst, "out")}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected Unicode NFC/NFD collision failure, got 0: %s", out.String())
		}
		var rep copyReport
		_ = json.Unmarshal(out.Bytes(), &rep)
		if rep.ErrorKind != ipc.ErrPathConflict || !strings.Contains(rep.Error, nfc) || !strings.Contains(rep.Error, nfd) {
			t.Fatalf("expected ErrPathConflict listing both NFC & NFD paths, got %+v", rep)
		}
	})

	// 3. Complete cross-platform policy matrix (runs on macOS, Windows, AND Linux!).
	t.Run("cross_platform_preflight_policy_matrix", func(t *testing.T) {
		root := t.TempDir()
		// Pre-create a local file and local dir to test local-vs-remote conflicts too.
		if err := os.WriteFile(filepath.Join(root, "local-file"), []byte("KEEP"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, "local-dir"), 0o755); err != nil {
			t.Fatal(err)
		}

		macPol := localFSPolicy{CaseInsensitive: true, NormalizeUnicode: true, WindowsNames: false}
		winPol := localFSPolicy{CaseInsensitive: true, NormalizeUnicode: false, WindowsNames: true}

		cases := []struct {
			name     string
			policy   localFSPolicy
			entries  []plannedDownloadEntry
			wantSub1 string
			wantSub2 string
		}{
			{
				name:   "exact_duplicate_entry",
				policy: localFSPolicy{},
				entries: []plannedDownloadEntry{
					{RelPath: "dup.txt", Name: "dup.txt"},
					{RelPath: "dup.txt", Name: "dup.txt"},
				},
				wantSub1: "dup.txt",
				wantSub2: "duplicate",
			},
			{
				name:   "case_collision_nested_dirs",
				policy: winPol,
				entries: []plannedDownloadEntry{
					{RelPath: "Sub", Name: "Sub", IsDir: true},
					{RelPath: "Sub/a.txt", Name: "a.txt"},
					{RelPath: "sub", Name: "sub", IsDir: true},
					{RelPath: "sub/b.txt", Name: "b.txt"},
				},
				wantSub1: "Sub",
				wantSub2: "sub",
			},
			{
				name:   "file_vs_directory_conflict",
				policy: macPol,
				entries: []plannedDownloadEntry{
					{RelPath: "item", Name: "item", IsDir: false},
					{RelPath: "Item", Name: "Item", IsDir: true},
					{RelPath: "Item/child.txt", Name: "child.txt"},
				},
				wantSub1: "item",
				wantSub2: "Item",
			},
			{
				name:   "unicode_nfc_vs_nfd_case_mix",
				policy: macPol,
				entries: []plannedDownloadEntry{
					{RelPath: "CAF\u00c9.txt", Name: "CAF\u00c9.txt"},
					{RelPath: "cafe\u0301.txt", Name: "cafe\u0301.txt"},
				},
				wantSub1: "CAF\u00c9.txt",
				wantSub2: "cafe\u0301.txt",
			},
			{
				name:     "windows_reserved_CON_with_ext",
				policy:   winPol,
				entries:  []plannedDownloadEntry{{RelPath: "dir/con.txt", Name: "con.txt"}},
				wantSub1: "dir/con.txt",
				wantSub2: "reserved",
			},
			{
				name:     "windows_reserved_NUL",
				policy:   winPol,
				entries:  []plannedDownloadEntry{{RelPath: "NUL", Name: "NUL"}},
				wantSub1: "NUL",
				wantSub2: "reserved",
			},
			{
				name:     "windows_reserved_COM1_LPT9",
				policy:   winPol,
				entries:  []plannedDownloadEntry{{RelPath: "LPT9.log", Name: "LPT9.log"}},
				wantSub1: "LPT9.log",
				wantSub2: "reserved",
			},
			{
				name:     "windows_illegal_chars",
				policy:   winPol,
				entries:  []plannedDownloadEntry{{RelPath: "bad:name.txt", Name: "bad:name.txt"}},
				wantSub1: "bad:name.txt",
				wantSub2: "illegal",
			},
			{
				name:     "windows_trailing_dot",
				policy:   winPol,
				entries:  []plannedDownloadEntry{{RelPath: "report.", Name: "report."}},
				wantSub1: "report.",
				wantSub2: "trailing",
			},
			{
				name:     "windows_trailing_space",
				policy:   winPol,
				entries:  []plannedDownloadEntry{{RelPath: "sub /a.txt", Name: "a.txt"}},
				wantSub1: "sub /a.txt",
				wantSub2: "trailing",
			},
			{
				name:     "remote_dir_vs_existing_local_file",
				policy:   macPol,
				entries:  []plannedDownloadEntry{{RelPath: "local-file", Name: "local-file", IsDir: true}},
				wantSub1: "local-file",
				wantSub2: "existing local file",
			},
			{
				name:     "remote_file_vs_existing_local_dir",
				policy:   macPol,
				entries:  []plannedDownloadEntry{{RelPath: "local-dir", Name: "local-dir", IsDir: false}},
				wantSub1: "local-dir",
				wantSub2: "existing local directory",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				fails := validateDownloadPlan(root, downloadPlan{Entries: tc.entries}, tc.policy)
				if len(fails) == 0 {
					t.Fatalf("expected preflight failure for %s, got 0", tc.name)
				}
				var combined strings.Builder
				for _, f := range fails {
					if f.ErrorKind != ipc.ErrPathConflict {
						t.Fatalf("expected ErrPathConflict, got %+v", f)
					}
					combined.WriteString(f.Error)
					combined.WriteByte('\n')
				}
				msg := combined.String()
				if !strings.Contains(msg, tc.wantSub1) || !strings.Contains(msg, tc.wantSub2) {
					t.Fatalf("error %q missing expected substrings (%q, %q)", msg, tc.wantSub1, tc.wantSub2)
				}
			})
		}
	})
}

type truncatedNoHashHandler struct {
	*mockIPC
	statSize      int64
	sendBytes     []byte
	getSHA256     string
	putSHA256     string
	getMode       os.FileMode
	getHasMode    bool
	getSourceSize int64
	getHasSrcSize bool
}

func (m *truncatedNoHashHandler) SFTPStat(ctx context.Context, target ipc.TargetSpec, remotePath string) (ipc.SFTPEntry, error) {
	return ipc.SFTPEntry{
		Name: filepath.Base(remotePath),
		Path: remotePath,
		Size: m.statSize,
		Mode: m.getMode,
	}, nil
}

func (m *truncatedNoHashHandler) SFTPGet(ctx context.Context, req ipc.SFTPGetRequest) (ipc.SFTPGetResult, error) {
	n, err := req.Writer.Write(m.sendBytes)
	return ipc.SFTPGetResult{
		BytesRead:     int64(n),
		SourceSize:    m.getSourceSize,
		HasSourceSize: m.getHasSrcSize,
		SHA256:        m.getSHA256,
		Mode:          m.getMode,
		HasMode:       m.getHasMode,
	}, err
}

func (m *truncatedNoHashHandler) SFTPPut(ctx context.Context, req ipc.SFTPPutRequest) (ipc.SFTPPutResult, error) {
	data, err := io.ReadAll(req.Reader)
	if err != nil {
		return ipc.SFTPPutResult{}, err
	}
	return ipc.SFTPPutResult{
		BytesWritten: int64(len(data)),
		SHA256:       m.putSHA256,
	}, nil
}

func TestR2DownloadTruncationChecksumAndSourceMutation(t *testing.T) {
	ctx := context.Background()

	// 1. Exact review reproducer: SFTPStat declares 500 bytes, SFTPGet transmits 1 byte and NO hash ->
	// BOTH `cp --checksum` AND plain `cp` MUST fail non-zero and preserve original file!
	t.Run("stat_500_actual_1_no_hash_rejected", func(t *testing.T) {
		h := &truncatedNoHashHandler{
			mockIPC:   newMockIPC(),
			statSize:  500,
			sendBytes: []byte("X"),
			getSHA256: "",
			getMode:   0o644,
		}
		ep := startMockIPCServer(t, h)

		dir := t.TempDir()
		target := filepath.Join(dir, "keep.bin")
		if err := os.WriteFile(target, []byte("ORIGINAL-CONTENT"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, args := range [][]string{
			{"--endpoint", ep, "cp", "--checksum", "--json", "prod:/trunc.bin", target},
			{"--endpoint", ep, "cp", "--json", "prod:/trunc.bin", target},
		} {
			var out, errBuf bytes.Buffer
			code := run(ctx, args, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
			if code == 0 {
				t.Fatalf("args=%v: expected non-zero on truncated download, got 0:\n%s", args, out.String())
			}
			var rep copyReport
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("invalid json: %v\n%s", err, out.String())
			}
			if rep.ErrorKind != ipc.ErrChecksumMismatch {
				t.Fatalf("args=%v: expected ErrChecksumMismatch, got %+v", args, rep)
			}
			got, _ := os.ReadFile(target)
			if string(got) != "ORIGINAL-CONTENT" {
				t.Fatalf("original file overwritten on failed download: %q", string(got))
			}
			entries, _ := os.ReadDir(dir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".sshc-download-") {
					t.Fatalf("leftover temp file: %s", e.Name())
				}
			}
		}
	})

	// 2. Strict checksum (--checksum) with matching length but missing server SHA-256 MUST fail!
	t.Run("strict_checksum_missing_hash_rejected", func(t *testing.T) {
		h := &truncatedNoHashHandler{
			mockIPC:   newMockIPC(),
			statSize:  5,
			sendBytes: []byte("HELLO"),
			getSHA256: "",
			getMode:   0o644,
		}
		ep := startMockIPCServer(t, h)
		target := filepath.Join(t.TempDir(), "strict.bin")
		if err := os.WriteFile(target, []byte("KEEP"), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"--endpoint", ep, "cp", "--checksum", "--json", "prod:/nohash.bin", target}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero on missing SHA-256 in strict checksum mode, got 0:\n%s", out.String())
		}
		var rep copyReport
		_ = json.Unmarshal(out.Bytes(), &rep)
		if rep.ErrorKind != ipc.ErrChecksumMismatch {
			t.Fatalf("expected ErrChecksumMismatch, got %+v", rep)
		}
		if got, _ := os.ReadFile(target); string(got) != "KEEP" {
			t.Fatalf("original altered: %q", string(got))
		}
	})

	// 3. Upload strict checksum (--checksum) when server returns empty SHA-256 MUST fail!
	t.Run("upload_strict_checksum_missing_hash_rejected", func(t *testing.T) {
		h := &truncatedNoHashHandler{
			mockIPC:   newMockIPC(),
			putSHA256: "",
		}
		ep := startMockIPCServer(t, h)
		src := filepath.Join(t.TempDir(), "up.txt")
		if err := os.WriteFile(src, []byte("hello"), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"--endpoint", ep, "cp", "--checksum", "--json", src, "prod:/up.txt"}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected upload --checksum with empty server hash to fail, got 0")
		}
	})

	// 4. Empty file (0 bytes) with --checksum succeeds cleanly!
	t.Run("empty_file_strict_checksum_passes", func(t *testing.T) {
		emptySum := sha256.Sum256(nil)
		emptyHex := hex.EncodeToString(emptySum[:])
		h := &truncatedNoHashHandler{
			mockIPC:       newMockIPC(),
			statSize:      0,
			sendBytes:     nil,
			getSHA256:     emptyHex,
			getSourceSize: 0,
			getHasSrcSize: true,
			getMode:       0o644,
			getHasMode:    true,
		}
		ep := startMockIPCServer(t, h)
		target := filepath.Join(t.TempDir(), "empty.bin")
		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"--endpoint", ep, "cp", "--checksum", "--json", "prod:/empty.bin", target}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("empty file --checksum failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		b, err := os.ReadFile(target)
		if err != nil || len(b) != 0 {
			t.Fatalf("expected 0-byte file, got len=%d err=%v", len(b), err)
		}
	})
}

type failingScriptReader struct {
	step   int
	chunks []struct {
		data []byte
		err  error
	}
}

func (r *failingScriptReader) Read(p []byte) (int, error) {
	if r.step >= len(r.chunks) {
		return 0, io.EOF
	}
	c := r.chunks[r.step]
	r.step++
	n := copy(p, c.data)
	return n, c.err
}

type scriptTrackingHandler struct {
	*mockIPC
	mu        sync.Mutex
	execCount int
	stdinBody string
}

func (h *scriptTrackingHandler) Exec(ctx context.Context, req ipc.ExecRequest) (int, error) {
	h.mu.Lock()
	h.execCount++
	h.mu.Unlock()
	b, err := io.ReadAll(req.Stdin)
	h.mu.Lock()
	h.stdinBody += string(b)
	h.mu.Unlock()
	if err != nil {
		// Even if a faulty remote returned exit 0 on truncated stdin, CLI must fail!
		return 0, nil
	}
	return 0, nil
}

func TestR3ScriptInputFailureAndDirectoryRejection(t *testing.T) {
	ctx := context.Background()

	// 1. script --file pointing at a directory MUST fail BEFORE contacting remote (0 execs)!
	t.Run("script_file_directory_rejected_before_remote", func(t *testing.T) {
		h := &scriptTrackingHandler{mockIPC: newMockIPC()}
		ep := startMockIPCServer(t, h)
		dir := t.TempDir()
		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"--endpoint", ep, "script", "--file", dir, "prod"}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 for directory --file, got %d stderr=%s", code, errBuf.String())
		}
		if h.execCount != 0 {
			t.Fatalf("remote must NOT be invoked for directory --file, got %d calls", h.execCount)
		}
	})

	// 2. Reader returns partial bytes + io.ErrUnexpectedEOF on first read ->
	// normalizeScriptReader + ipc client MUST discard partial bytes, cancel, and return non-zero (NOT 0)!
	t.Run("partial_data_with_unexpected_eof_first_chunk", func(t *testing.T) {
		h := &scriptTrackingHandler{mockIPC: newMockIPC()}
		ep := startMockIPCServer(t, h)
		r := &failingScriptReader{
			chunks: []struct {
				data []byte
				err  error
			}{
				{data: []byte("echo partial-evil\n"), err: io.ErrUnexpectedEOF},
			},
		}
		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"--endpoint", ep, "script", "prod"}, func(string) string { return "" }, r, &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit when stdin fails with ErrUnexpectedEOF, got 0 (stderr=%s)", errBuf.String())
		}
		h.mu.Lock()
		body := h.stdinBody
		cnt := h.execCount
		h.mu.Unlock()
		if strings.Contains(body, "partial-evil") {
			t.Fatalf("broken partial script was transmitted to remote: %q", body)
		}
		if cnt != 1 {
			t.Fatalf("must not replay script, execCount=%d", cnt)
		}
	})

	// 3. Second chunk fails after first chunk sent -> non-zero, broken chunk never sent, no replay!
	t.Run("partial_data_with_unexpected_eof_second_chunk", func(t *testing.T) {
		h := &scriptTrackingHandler{mockIPC: newMockIPC()}
		ep := startMockIPCServer(t, h)
		r := &failingScriptReader{
			chunks: []struct {
				data []byte
				err  error
			}{
				{data: []byte("echo ok-first\n"), err: nil},
				{data: []byte("rm -rf /truncated"), err: io.ErrUnexpectedEOF},
			},
		}
		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"--endpoint", ep, "script", "prod"}, func(string) string { return "" }, r, &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit on second-chunk ErrUnexpectedEOF, got 0 (stderr=%s)", errBuf.String())
		}
		h.mu.Lock()
		body := h.stdinBody
		cnt := h.execCount
		h.mu.Unlock()
		if strings.Contains(body, "rm -rf") {
			t.Fatalf("corrupted second chunk leaked to remote: %q", body)
		}
		if cnt != 1 {
			t.Fatalf("must not replay script, execCount=%d", cnt)
		}
	})

	// 4. Empty regular script file (0 bytes) is valid (normal EOF) and succeeds!
	t.Run("empty_regular_file_valid_eof", func(t *testing.T) {
		h := &scriptTrackingHandler{mockIPC: newMockIPC()}
		ep := startMockIPCServer(t, h)
		emptyFile := filepath.Join(t.TempDir(), "empty.sh")
		if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"--endpoint", ep, "script", "--file", emptyFile, "prod"}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("empty regular script file failed: code=%d stderr=%s", code, errBuf.String())
		}
	})
}

func TestR6DownloadPreservesZeroZeroZeroPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX 000 permission bits are Unix-only")
	}
	ctx := context.Background()
	payload := []byte("UPDATED-SECRET-000\n")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	h := &truncatedNoHashHandler{
		mockIPC:       newMockIPC(),
		statSize:      int64(len(payload)),
		sendBytes:     payload,
		getSHA256:     hexSum,
		getSourceSize: int64(len(payload)),
		getHasSrcSize: true,
		getMode:       0o644,
		getHasMode:    true,
	}
	ep := startMockIPCServer(t, h)

	// 1. Overwriting existing 000 local file MUST keep 000 (NOT widen to 0644)!
	dir := t.TempDir()
	existing := filepath.Join(dir, "locked.conf")
	if err := os.WriteFile(existing, []byte("OLD"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(existing, 0o600) })

	var out, errBuf bytes.Buffer
	code := run(ctx, []string{"--endpoint", ep, "cp", "--checksum", "prod:/secret.conf", existing}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("download overwrite of 000 file failed: code=%d stderr=%s", code, errBuf.String())
	}
	fi, err := os.Lstat(existing)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o000 {
		t.Fatalf("download widened existing 000 file to %04o (want 0000)", fi.Mode().Perm())
	}
	_ = os.Chmod(existing, 0o600)
	got, _ := os.ReadFile(existing)
	if string(got) != string(payload) {
		t.Fatalf("content mismatch: got=%q want=%q", string(got), string(payload))
	}

	// 2. Downloading a NEW file whose remote mode is 000 (HasMode=true) preserves 000!
	h.getMode = 0o000
	newFile := filepath.Join(dir, "new-zero.conf")
	t.Cleanup(func() { _ = os.Chmod(newFile, 0o600) })
	out.Reset()
	errBuf.Reset()
	code = run(ctx, []string{"--endpoint", ep, "cp", "--checksum", "prod:/zero.conf", newFile}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("download of remote 000 file failed: code=%d stderr=%s", code, errBuf.String())
	}
	fi2, err := os.Lstat(newFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi2.Mode().Perm() != 0o000 {
		t.Fatalf("download widened remote 000 file to %04o (want 0000)", fi2.Mode().Perm())
	}
}

type slowChunkReader struct {
	remaining int
}

func (s *slowChunkReader) Read(p []byte) (int, error) {
	if s.remaining <= 0 {
		return 0, io.EOF
	}
	time.Sleep(40 * time.Millisecond)
	n := len(p)
	if n > s.remaining {
		n = s.remaining
	}
	for i := 0; i < n; i++ {
		p[i] = 'a'
	}
	s.remaining -= n
	return n, nil
}

func TestR7PreHashCancelPreReplaceCancelAndNonInteractiveTTY(t *testing.T) {
	// 1. copyWithContext cancels promptly mid-pre-hash!
	t.Run("upload_prehash_cancel", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := copyWithContext(ctx, io.Discard, &slowChunkReader{remaining: 10 * 1024 * 1024})
		if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrTimeout || ce.ResultUnknown {
			t.Fatalf("expected ErrTimeout(ResultUnknown=false) during pre-hash, got %v", err)
		}
		if time.Since(start) > 1*time.Second {
			t.Fatalf("pre-hash cancel took too long: %v", time.Since(start))
		}
	})

	// 2. Cancel right before final local atomic replacement MUST abort, preserve original, and delete temp file!
	t.Run("download_cancel_before_atomic_replace", func(t *testing.T) {
		payload := []byte("NEW-DATA-SHOULD-NOT-COMMIT")
		sum := sha256.Sum256(payload)
		h := &truncatedNoHashHandler{
			mockIPC:       newMockIPC(),
			statSize:      int64(len(payload)),
			sendBytes:     payload,
			getSHA256:     hex.EncodeToString(sum[:]),
			getSourceSize: int64(len(payload)),
			getHasSrcSize: true,
			getMode:       0o644,
			getHasMode:    true,
		}
		ep := startMockIPCServer(t, h)
		dir := t.TempDir()
		target := filepath.Join(dir, "preserve.txt")
		if err := os.WriteFile(target, []byte("KEEP-ME"), 0o600); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		prevHook := beforeDownloadReplaceHook
		beforeDownloadReplaceHook = func(context.Context) {
			cancel()
		}
		t.Cleanup(func() { beforeDownloadReplaceHook = prevHook })

		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"--endpoint", ep, "cp", "--checksum", "prod:/file.txt", target}, func(string) string { return "" }, strings.NewReader(""), &out, &errBuf)
		if code == 0 {
			t.Fatal("expected cancel error right before atomic replace")
		}
		if got, _ := os.ReadFile(target); string(got) != "KEEP-ME" {
			t.Fatalf("original file overwritten despite pre-replace cancel: %q", string(got))
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".sshc-download-") {
				t.Fatalf("temp file leaked after pre-replace cancel: %s", e.Name())
			}
		}
	})

	// 3. Non-interactive mode MUST NOT hang waiting on interactive TTY stdin, while preserving piped stdin & script files!
	t.Run("non_interactive_ignores_tty_stdin_but_preserves_pipe_and_file", func(t *testing.T) {
		mock := newMockIPC()
		ep := startMockIPCServer(t, mock)
		env := func(k string) string {
			if k == ipc.EnvEndpoint {
				return ep
			}
			return ""
		}

		pr, pw := io.Pipe()
		defer pw.Close()
		defer pr.Close()

		origCheck := isTerminalReaderFunc
		isTerminalReaderFunc = func(r io.Reader) (*os.File, bool) {
			if r == pr {
				return nil, true // simulate interactive terminal that never receives user input
			}
			return nil, false
		}
		t.Cleanup(func() { isTerminalReaderFunc = origCheck })

		// 3a. exec --non-interactive with simulated TTY blocking stdin finishes immediately with empty stdin!
		var out, errBuf bytes.Buffer
		start := time.Now()
		code := run(context.Background(), []string{"exec", "--non-interactive", "prod", "cat"}, env, pr, &out, &errBuf)
		if code != 0 || time.Since(start) > 2*time.Second || !strings.Contains(out.String(), "stdin=") {
			t.Fatalf("non-interactive exec on TTY stdin failed/hung: code=%d elapsed=%v out=%q err=%q", code, time.Since(start), out.String(), errBuf.String())
		}

		// 3b. exec --non-interactive with explicit pipe (non-TTY) preserves piped data!
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{"exec", "--non-interactive", "prod", "cat"}, env, strings.NewReader("explicit-pipe-data"), &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), "stdin=explicit-pipe-data") {
			t.Fatalf("non-interactive exec dropped piped stdin: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}

		// 3c. script --non-interactive with simulated TTY stdin and no --file rejects immediately (exit 2)!
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{"script", "--non-interactive", "prod"}, env, pr, &out, &errBuf)
		if code != 2 {
			t.Fatalf("script --non-interactive on TTY without --file: code=%d, want 2 (err=%s)", code, errBuf.String())
		}

		// 3d. script --non-interactive --file <file> succeeds even when stdin is a simulated TTY!
		scriptFile := filepath.Join(t.TempDir(), "ok.sh")
		if err := os.WriteFile(scriptFile, []byte("echo ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		code = run(context.Background(), []string{"script", "--non-interactive", "--file", scriptFile, "prod"}, env, pr, &out, &errBuf)
		if code != 0 || !strings.Contains(out.String(), "stdin=echo ok\n") {
			t.Fatalf("script --non-interactive --file failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	})
}

type uploadCaptureHandler struct {
	*mockIPC
	muUp    sync.Mutex
	puts    []ipc.SFTPPutRequest
	mkdirs  []struct {
		path string
		mode os.FileMode
	}
}

func (u *uploadCaptureHandler) SFTPPut(ctx context.Context, req ipc.SFTPPutRequest) (ipc.SFTPPutResult, error) {
	data, err := io.ReadAll(req.Reader)
	if err != nil {
		return ipc.SFTPPutResult{}, err
	}
	sum := sha256.Sum256(data)
	u.muUp.Lock()
	u.puts = append(u.puts, req)
	u.muUp.Unlock()
	return ipc.SFTPPutResult{BytesWritten: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}, nil
}

func (u *uploadCaptureHandler) SFTPMkdir(ctx context.Context, target ipc.TargetSpec, remotePath string, mode os.FileMode) error {
	u.muUp.Lock()
	u.mkdirs = append(u.mkdirs, struct {
		path string
		mode os.FileMode
	}{path: remotePath, mode: mode})
	u.muUp.Unlock()
	return nil
}

func TestR9WindowsUploadPermissionsAndRootRecursivePath(t *testing.T) {
	// 1. Cross-platform permission mapping policy matrix (runs on macOS, Linux, AND Windows).
	t.Run("upload_mode_policy_matrix", func(t *testing.T) {
		if got := resolveLocalUploadFileMode("windows", 0o666, uploadModePolicy{}); got != 0o644 {
			t.Fatalf("windows synthetic 0666 file must map to 0644, got %04o", got)
		}
		if got := resolveLocalUploadFileMode("windows", 0o600, uploadModePolicy{}); got != 0o644 {
			t.Fatalf("windows default new file must map to 0644, got %04o", got)
		}
		if got := resolveLocalUploadFileMode("windows", 0o666, uploadModePolicy{Explicit: true, Mode: 0o600}); got != 0o600 {
			t.Fatalf("windows explicit --mode 0600 must be honored, got %04o", got)
		}
		if got := resolveLocalUploadDirMode("windows", 0o777); got != 0o755 {
			t.Fatalf("windows synthetic 0777 dir must map to 0755, got %04o", got)
		}
		if got := resolveLocalUploadFileMode("linux", 0o600, uploadModePolicy{}); got != 0o600 {
			t.Fatalf("unix 0600 file must be preserved, got %04o", got)
		}
		if got := resolveLocalUploadFileMode("darwin", 0o000, uploadModePolicy{}); got != 0o000 {
			t.Fatalf("unix 000 file must be preserved, got %04o", got)
		}
		if got := resolveLocalUploadDirMode("linux", 0o700); got != 0o700 {
			t.Fatalf("unix 0700 dir must be preserved, got %04o", got)
		}
	})

	// 2. Live CLI capture: recursive upload to root ("prod:/"), multi-slash ("prod:///"),
	//    subdir ("prod:/tmp/"), single file to root ("prod:/"), Windows safe permissions, and --mode 0600.
	t.Run("recursive_upload_root_path_and_live_permissions", func(t *testing.T) {
		ctx := context.Background()
		h := &uploadCaptureHandler{mockIPC: newMockIPC()}
		ep := startMockIPCServer(t, h)
		env := func(k string) string {
			if k == ipc.EnvEndpoint {
				return ep
			}
			return ""
		}

		srcBase := t.TempDir()
		myDir := filepath.Join(srcBase, "mydir")
		if err := os.MkdirAll(myDir, 0o700); err != nil {
			t.Fatal(err)
		}
		myFile := filepath.Join(myDir, "database.conf")
		if err := os.WriteFile(myFile, []byte("secret=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Case A: cp -r mydir prod:/ -> MUST upload to /mydir and /mydir/database.conf (NOT mydir/database.conf!)
		var out, errBuf bytes.Buffer
		code := run(ctx, []string{"cp", "-r", myDir, "prod:/"}, env, strings.NewReader(""), &out, &errBuf)
		if code != 0 {
			t.Fatalf("cp -r mydir prod:/ failed: code=%d stderr=%s", code, errBuf.String())
		}
		if len(h.mkdirs) != 1 || h.mkdirs[0].path != "/mydir" {
			t.Fatalf("expected SFTPMkdir('/mydir'), got %+v", h.mkdirs)
		}
		if len(h.puts) != 1 || h.puts[0].RemotePath != "/mydir/database.conf" {
			t.Fatalf("expected SFTPPut('/mydir/database.conf'), got %+v", h.puts)
		}
		if runtime.GOOS == "windows" {
			if h.mkdirs[0].mode != 0o755 {
				t.Fatalf("Windows dir upload sent mode %04o, want safe 0755 (never 0777)", h.mkdirs[0].mode)
			}
			if h.puts[0].Mode != 0o644 {
				t.Fatalf("Windows file upload sent mode %04o, want safe 0644 (never 0666)", h.puts[0].Mode)
			}
		} else {
			if h.mkdirs[0].mode != 0o700 || h.puts[0].Mode != 0o600 {
				t.Fatalf("Unix upload did not preserve 0700/0600: dir=%04o file=%04o", h.mkdirs[0].mode, h.puts[0].Mode)
			}
		}

		// Case B: cp -r mydir prod:/// -> also resolves cleanly to /mydir/database.conf
		h.mkdirs = nil
		h.puts = nil
		code = run(ctx, []string{"cp", "-r", myDir, "prod:///"}, env, strings.NewReader(""), &out, &errBuf)
		if code != 0 || len(h.mkdirs) != 1 || h.mkdirs[0].path != "/mydir" || len(h.puts) != 1 || h.puts[0].RemotePath != "/mydir/database.conf" {
			t.Fatalf("cp -r mydir prod:/// mismatch: code=%d mkdirs=%+v puts=%+v", code, h.mkdirs, h.puts)
		}

		// Case C: cp -r mydir prod:/tmp/ -> /tmp/mydir/database.conf
		h.mkdirs = nil
		h.puts = nil
		code = run(ctx, []string{"cp", "-r", myDir, "prod:/tmp/"}, env, strings.NewReader(""), &out, &errBuf)
		if code != 0 || len(h.mkdirs) != 1 || h.mkdirs[0].path != "/tmp/mydir" || len(h.puts) != 1 || h.puts[0].RemotePath != "/tmp/mydir/database.conf" {
			t.Fatalf("cp -r mydir prod:/tmp/ mismatch: code=%d mkdirs=%+v puts=%+v", code, h.mkdirs, h.puts)
		}

		// Case D: explicit --mode 0600 on single-file upload to root prod:/ -> /database.conf with Mode=0600 & ExplicitMode=true
		h.puts = nil
		code = run(ctx, []string{"cp", "--mode", "0600", myFile, "prod:/"}, env, strings.NewReader(""), &out, &errBuf)
		if code != 0 || len(h.puts) != 1 || h.puts[0].RemotePath != "/database.conf" || h.puts[0].Mode != 0o600 || !h.puts[0].ExplicitMode {
			t.Fatalf("cp --mode 0600 myFile prod:/ mismatch: code=%d puts=%+v stderr=%s", code, h.puts, errBuf.String())
		}
	})
}

func TestR10ScriptFileOpenTimeoutCoversSlowBlockingOpen(t *testing.T) {
	h := &scriptTrackingHandler{mockIPC: newMockIPC()}
	ep := startMockIPCServer(t, h)

	releaseOpen := make(chan struct{})
	origOpen := scriptOpenFileFunc
	scriptOpenFileFunc = func(path string) (*os.File, int, error) {
		<-releaseOpen
		return nil, 1, os.ErrNotExist
	}
	t.Cleanup(func() {
		scriptOpenFileFunc = origOpen
		close(releaseOpen)
	})

	var out, errBuf bytes.Buffer
	start := time.Now()
	code := run(
		context.Background(),
		[]string{"--endpoint", ep, "script", "prod", "--file", `\\192.0.2.1\unreachable\check.sh`, "--timeout", "100ms"},
		func(string) string { return "" },
		strings.NewReader(""),
		&out,
		&errBuf,
	)
	elapsed := time.Since(start)
	if code != 124 {
		t.Fatalf("expected timeout exit code 124 when file open hangs, got %d (elapsed=%v stderr=%s)", code, elapsed, errBuf.String())
	}
	if elapsed > 1*time.Second {
		t.Fatalf("script file open timeout exceeded budget: %v", elapsed)
	}
	if h.execCount != 0 {
		t.Fatalf("remote must NOT execute when script open times out, got %d calls", h.execCount)
	}
}
