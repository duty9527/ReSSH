package gomux

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
)

type instrumentedSSHServer struct {
	addr         string
	host         string
	port         int
	tag          string
	sftpDir      string
	maxSessions  int // 0 = unlimited
	rejectPolicy bool

	mu           sync.Mutex
	activeSess   int
	execCount    atomic.Int32
	sftpCount    atomic.Int32
	channelLimit atomic.Int32
	lastCmds     []string

	ln net.Listener
	wg sync.WaitGroup
}

func startInstrumentedSSHServer(
	t *testing.T,
	tag string,
	allowedUsers map[string]bool,
	sftpDir string,
	maxSessions int,
	rejectPolicy bool,
) *instrumentedSSHServer {
	t.Helper()
	_, hostSigner := generateED25519Key(t)
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if len(allowedUsers) == 0 || allowedUsers[c.User()] {
				return &ssh.Permissions{Extensions: map[string]string{"user": c.User()}}, nil
			}
			return nil, fmt.Errorf("user %q denied", c.User())
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	h, portStr, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(portStr)

	srv := &instrumentedSSHServer{
		addr:         ln.Addr().String(),
		host:         h,
		port:         p,
		tag:          tag,
		sftpDir:      sftpDir,
		maxSessions:  maxSessions,
		rejectPolicy: rejectPolicy,
		ln:           ln,
	}

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func(conn net.Conn) {
				defer srv.wg.Done()
				srv.handleConn(conn, cfg)
			}(c)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		srv.wg.Wait()
	})
	return srv
}

func (s *instrumentedSSHServer) handleConn(raw net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		_ = raw.Close()
		return
	}
	defer sc.Close()
	user := sc.User()

	go func() {
		for req := range reqs {
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		}
	}()

	for newCh := range chans {
		switch newCh.ChannelType() {
		case "session":
			if s.rejectPolicy {
				_ = newCh.Reject(ssh.Prohibited, "session disabled by policy")
				continue
			}
			s.mu.Lock()
			if s.maxSessions > 0 && s.activeSess >= s.maxSessions {
				s.mu.Unlock()
				s.channelLimit.Add(1)
				_ = newCh.Reject(ssh.ResourceShortage, "MaxSessions limit reached")
				continue
			}
			s.activeSess++
			s.mu.Unlock()

			ch, chReqs, err := newCh.Accept()
			if err != nil {
				s.mu.Lock()
				s.activeSess--
				s.mu.Unlock()
				continue
			}
			go func() {
				defer func() {
					_ = ch.Close()
					s.mu.Lock()
					s.activeSess--
					s.mu.Unlock()
				}()
				s.handleSession(user, ch, chReqs)
			}()
		case "direct-tcpip":
			s.handleDirectTCPIP(newCh)
		default:
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
		}
	}
}

func (s *instrumentedSSHServer) handleDirectTCPIP(newCh ssh.NewChannel) {
	var msg struct {
		DestHost string
		DestPort uint32
		OrigHost string
		OrigPort uint32
	}
	if err := ssh.Unmarshal(newCh.ExtraData(), &msg); err != nil {
		_ = newCh.Reject(ssh.Prohibited, err.Error())
		return
	}
	target := net.JoinHostPort(msg.DestHost, strconv.Itoa(int(msg.DestPort)))
	remote, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := newCh.Accept()
	if err != nil {
		_ = remote.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, ch)
		if tc, ok := remote.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, remote)
		_ = ch.CloseWrite()
	}()
	go func() {
		wg.Wait()
		_ = ch.Close()
		_ = remote.Close()
	}()
}

func (s *instrumentedSSHServer) handleSession(user string, ch ssh.Channel, reqs <-chan *ssh.Request) {
	sigCh := make(chan string, 4)
	for req := range reqs {
		switch req.Type {
		case "exec":
			var payload struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			_ = req.Reply(true, nil)
			s.execCount.Add(1)
			s.mu.Lock()
			s.lastCmds = append(s.lastCmds, payload.Command)
			s.mu.Unlock()

			// Run command async so we can keep reading signal requests (SIGTERM) on reqs!
			go func(cmd string) {
				var exitCode uint32
				switch {
				case cmd == "whoami":
					_, _ = fmt.Fprintf(ch, "%s:%s:%d\n", s.tag, user, s.port)
				case strings.HasPrefix(cmd, "sleep-ms:"):
					ms, _ := strconv.Atoi(strings.TrimPrefix(cmd, "sleep-ms:"))
					select {
					case <-time.After(time.Duration(ms) * time.Millisecond):
						_, _ = fmt.Fprintf(ch, "done:%s:%dms\n", s.tag, ms)
					case <-sigCh:
						exitCode = 143
					}
				case cmd == "block-ignore-stdin":
					// Do not read stdin; wait until channel closes or signal arrives.
					select {
					case <-sigCh:
						exitCode = 143
					case <-time.After(15 * time.Second):
						exitCode = 1
					}
				case strings.HasPrefix(cmd, "order:"):
					id := strings.TrimPrefix(cmd, "order:")
					_, _ = fmt.Fprintf(ch, "start:%s\n", id)
					time.Sleep(120 * time.Millisecond)
					_, _ = fmt.Fprintf(ch, "end:%s\n", id)
				default:
					_, _ = fmt.Fprintf(ch, "%s:%s:%s\n", s.tag, user, cmd)
				}
				var status [4]byte
				binary.BigEndian.PutUint32(status[:], exitCode)
				_, _ = ch.SendRequest("exit-status", false, status[:])
				_ = ch.Close()
			}(payload.Command)

		case "signal":
			select {
			case sigCh <- "TERM":
			default:
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}

		case "subsystem":
			var payload struct{ Name string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			if payload.Name != "sftp" || s.sftpDir == "" {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
			s.sftpCount.Add(1)
			srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(s.sftpDir))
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
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestP01StrictTargetSelectionZeroMismatchZeroAmbiguity(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	srvA := startInstrumentedSSHServer(t, "srvA", map[string]bool{"alice": true, "bob": true}, dirA, 0, false)
	srvB := startInstrumentedSSHServer(t, "srvB", map[string]bool{"alice": true}, dirB, 0, false)
	jump1 := startInstrumentedSSHServer(t, "jump1", nil, "", 0, false)
	jump2 := startInstrumentedSSHServer(t, "jump2", nil, "", 0, false)

	jumpHosts := map[string]core.HostEntry{
		"jump1": {Alias: "jump1", HostName: jump1.host, User: "j1", Port: jump1.port},
		"jump2": {Alias: "jump2", HostName: jump2.host, User: "j2", Port: jump2.port},
	}

	ep := testIPCEndpoint(t)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	b := NewBackend(Options{
		KnownHostsPath: kh,
		Endpoint:       ep,
		ResolveHost: func(alias string) (core.HostEntry, error) {
			if h, ok := jumpHosts[alias]; ok {
				return h, nil
			}
			return core.HostEntry{}, fmt.Errorf("unknown hop %s", alias)
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.StartServer(ctx); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer b.StopServer()
	defer b.CloseAll(ctx)

	prompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			return core.AuthResponse{Approved: true, Value: "pw"}, nil
		},
	}

	// Connect 5 distinct sessions sharing 127.0.0.1:
	// 1) a-alice: 127.0.0.1:portA user=alice (direct)
	// 2) a-bob:   127.0.0.1:portA user=bob   (direct)
	// 3) b-alice: 127.0.0.1:portB user=alice (direct)
	// 4) a-via-j1: 127.0.0.1:portA user=alice via jump1
	// 5) a-via-j2: 127.0.0.1:portA user=alice via jump2
	sessions := []core.HostEntry{
		{Alias: "a-alice", HostName: srvA.host, User: "alice", Port: srvA.port},
		{Alias: "a-bob", HostName: srvA.host, User: "bob", Port: srvA.port},
		{Alias: "b-alice", HostName: srvB.host, User: "alice", Port: srvB.port},
		{Alias: "a-via-j1", HostName: srvA.host, User: "alice", Port: srvA.port, ProxyJump: "jump1"},
		{Alias: "a-via-j2", HostName: srvA.host, User: "alice", Port: srvA.port, ProxyJump: "jump2"},
	}
	for _, h := range sessions {
		if err := b.Connect(ctx, h, prompter, nil); err != nil {
			t.Fatalf("Connect(%s): %v", h.Alias, err)
		}
	}

	client := ipc.NewClient(ep)

	// 1. Exact alias hits ONLY that session (exact remote exec count = 1).
	var out bytes.Buffer
	code, err := client.Exec(ctx, ipc.ExecRequest{Host: "a-bob", Command: "whoami", Stdout: &out})
	if err != nil || code != 0 || strings.TrimSpace(out.String()) != fmt.Sprintf("srvA:bob:%d", srvA.port) {
		t.Fatalf("exact alias a-bob failed: code=%d err=%v out=%q", code, err, out.String())
	}
	if srvA.execCount.Load() != 1 || srvB.execCount.Load() != 0 {
		t.Fatalf("unexpected counts after a-bob: srvA=%d srvB=%d", srvA.execCount.Load(), srvB.execCount.Load())
	}

	// Reset counters before negative/mismatch/ambiguity suite.
	srvA.execCount.Store(0)
	srvB.execCount.Store(0)
	srvA.sftpCount.Store(0)
	srvB.sftpCount.Store(0)

	// 2. All mismatches & ambiguities MUST produce ZERO remote executions and ZERO SFTP writes!
	badCases := []struct {
		name           string
		target         ipc.TargetSpec
		wantKind       ipc.ErrorKind
		wantCandidates []string
	}{
		{
			name:     "alias_wrong_user_never_falls_back_to_a_bob",
			target:   ipc.TargetSpec{RawHost: "a-alice", Host: "a-alice", User: "bob", ExplicitUser: true},
			wantKind: ipc.ErrTargetMismatch,
		},
		{
			name:     "alias_wrong_port",
			target:   ipc.TargetSpec{RawHost: "a-alice", Host: "a-alice", Port: srvB.port, ExplicitPort: true},
			wantKind: ipc.ErrTargetMismatch,
		},
		{
			name:     "direct_alias_wrong_proxyjump",
			target:   ipc.TargetSpec{RawHost: "a-alice", Host: "a-alice", ProxyJump: "jump1", ExplicitProxy: true},
			wantKind: ipc.ErrTargetMismatch,
		},
		{
			name:     "proxied_alias_wrong_jump",
			target:   ipc.TargetSpec{RawHost: "a-via-j1", Host: "a-via-j1", ProxyJump: "jump2", ExplicitProxy: true},
			wantKind: ipc.ErrTargetMismatch,
		},
		{
			name:     "proxied_alias_explicit_none",
			target:   ipc.TargetSpec{RawHost: "a-via-j1", Host: "a-via-j1", ProxyJump: "none", ExplicitProxy: true},
			wantKind: ipc.ErrTargetMismatch,
		},
		{
			name:     "ipv6_flag_on_ipv4_session",
			target:   ipc.TargetSpec{RawHost: "a-alice", Host: "a-alice", IPFamily: "6"},
			wantKind: ipc.ErrTargetMismatch,
		},
		{
			name:           "bare_address_ambiguous_lists_all_candidates_only",
			target:         ipc.TargetSpec{RawHost: "127.0.0.1", Host: "127.0.0.1"},
			wantKind:       ipc.ErrTargetAmbiguous,
			wantCandidates: []string{"a-alice", "a-bob", "a-via-j1", "a-via-j2", "b-alice"},
		},
		{
			name:           "address_user_port_still_ambiguous_across_proxies",
			target:         ipc.TargetSpec{RawHost: "alice@127.0.0.1", Host: "127.0.0.1", User: "alice", ExplicitUser: true, Port: srvA.port, ExplicitPort: true},
			wantKind:       ipc.ErrTargetAmbiguous,
			wantCandidates: []string{"a-alice", "a-via-j1", "a-via-j2"},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			// Check Status, Exec, AND SFTPPut all reject consistently!
			_, stErr := client.StatusTarget(ctx, tc.target)
			if stErr == nil {
				t.Fatalf("StatusTarget(%s) unexpectedly succeeded", tc.name)
			}
			if ce, ok := ipc.AsCodedError(stErr); !ok || ce.Kind != tc.wantKind {
				t.Fatalf("StatusTarget(%s) err=%v, want kind %s", tc.name, stErr, tc.wantKind)
			} else if len(tc.wantCandidates) > 0 && !reflect.DeepEqual(ce.Candidates, tc.wantCandidates) {
				t.Fatalf("StatusTarget(%s) candidates=%v, want %v", tc.name, ce.Candidates, tc.wantCandidates)
			}

			_, exErr := client.Exec(ctx, ipc.ExecRequest{Target: tc.target, Command: "whoami"})
			if ce, ok := ipc.AsCodedError(exErr); !ok || ce.Kind != tc.wantKind {
				t.Fatalf("Exec(%s) err=%v, want kind %s", tc.name, exErr, tc.wantKind)
			}

			_, putErr := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
				Target:     tc.target,
				RemotePath: "should-not-exist.txt",
				Reader:     strings.NewReader("nope"),
			})
			if ce, ok := ipc.AsCodedError(putErr); !ok || ce.Kind != tc.wantKind {
				t.Fatalf("SFTPPutSafe(%s) err=%v, want kind %s", tc.name, putErr, tc.wantKind)
			}
		})
	}

	if srvA.execCount.Load() != 0 || srvB.execCount.Load() != 0 || srvA.sftpCount.Load() != 0 || srvB.sftpCount.Load() != 0 {
		t.Fatalf("ZERO remote exec/sftp required on mismatch/ambiguity! got exec=(%d,%d) sftp=(%d,%d)",
			srvA.execCount.Load(), srvB.execCount.Load(), srvA.sftpCount.Load(), srvB.sftpCount.Load())
	}

	// 3. Disambiguated address fallback (address + user + port + proxyjump=jump2) uniquely hits a-via-j2!
	out.Reset()
	uniqueTarget := ipc.TargetSpec{
		RawHost:       "alice@127.0.0.1",
		Host:          "127.0.0.1",
		User:          "alice",
		ExplicitUser:  true,
		Port:          srvA.port,
		ExplicitPort:  true,
		ProxyJump:     "jump2",
		ExplicitProxy: true,
		IPFamily:      "4",
	}
	st, err := client.StatusTarget(ctx, uniqueTarget)
	if err != nil || st.State != core.StateConnected || st.Alias != "a-via-j2" {
		t.Fatalf("disambiguated StatusTarget = (%+v, %v), want a-via-j2", st, err)
	}
	code, err = client.Exec(ctx, ipc.ExecRequest{Target: uniqueTarget, Command: "whoami", Stdout: &out})
	if err != nil || code != 0 || srvA.execCount.Load() != 1 {
		t.Fatalf("disambiguated Exec failed: code=%d err=%v execCount=%d", code, err, srvA.execCount.Load())
	}
}

func TestP02SafeUploadFaultInjectionPreservesOriginal(t *testing.T) {
	sftpDir := t.TempDir()
	srv := startInstrumentedSSHServer(t, "sftpbox", nil, sftpDir, 0, false)
	ep := testIPCEndpoint(t)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	b := NewBackend(Options{KnownHostsPath: kh, Endpoint: ep})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.StartServer(ctx); err != nil {
		t.Fatal(err)
	}
	defer b.StopServer()
	defer b.CloseAll(ctx)

	prompter := &mockPrompter{handler: func(core.AuthRequest) (core.AuthResponse, error) {
		return core.AuthResponse{Approved: true}, nil
	}}
	if err := b.Connect(ctx, core.HostEntry{Alias: "box", HostName: srv.host, User: "ops", Port: srv.port}, prompter, nil); err != nil {
		t.Fatal(err)
	}
	client := ipc.NewClient(ep)

	origData := []byte("ORIGINAL-CRITICAL-DATA-DO-NOT-CORRUPT\n")
	origSHA := sha256Hex(origData)
	targetFile := filepath.Join(sftpDir, "target.conf")
	if err := os.WriteFile(targetFile, origData, 0o600); err != nil {
		t.Fatal(err)
	}

	assertOriginalIntactAndNoTemps := func(t *testing.T, label string) {
		t.Helper()
		got, err := os.ReadFile(targetFile)
		if err != nil {
			t.Fatalf("%s: original file missing: %v", label, err)
		}
		if sha256Hex(got) != origSHA {
			t.Fatalf("%s: original file corrupted! got=%q want=%q", label, string(got), string(origData))
		}
		if runtime.GOOS != "windows" {
			info, _ := os.Stat(targetFile)
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s: original file perm changed to %o, want 0600", label, info.Mode().Perm())
			}
		}
		entries, _ := os.ReadDir(sftpDir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".sshc-upload-") {
				t.Fatalf("%s: leftover temp file found: %s", label, e.Name())
			}
		}
	}

	// Fault 1: mid-stream write error (e.g., disk full)
	b.faultHooks = &transferFaultHooks{afterBytes: 1024, injectWriteErr: errors.New("no space left on device")}
	if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Host:            "box",
		RemotePath:      "target.conf",
		Reader:          bytes.NewReader(bytes.Repeat([]byte("Z"), 64*1024)),
		Mode:            0o644,
		NoFollowSymlink: true,
	}); err == nil {
		t.Fatal("expected write fault error")
	}
	b.faultHooks = nil
	assertOriginalIntactAndNoTemps(t, "mid_stream_write_fault")

	// Fault 2: expected SHA-256 mismatch
	if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Host:            "box",
		RemotePath:      "target.conf",
		Reader:          strings.NewReader("new-content"),
		ExpectedSHA256:  "0000000000000000000000000000000000000000000000000000000000000000",
		NoFollowSymlink: true,
	}); err == nil {
		t.Fatal("expected checksum mismatch error")
	} else if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrChecksumMismatch {
		t.Fatalf("got err=%v, want ErrChecksumMismatch", err)
	}
	assertOriginalIntactAndNoTemps(t, "sha256_mismatch")

	// Fault 3: chmod error
	b.faultHooks = &transferFaultHooks{injectChmodErr: os.ErrPermission}
	if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Host:            "box",
		RemotePath:      "target.conf",
		Reader:          strings.NewReader("new-content"),
		NoFollowSymlink: true,
	}); err == nil {
		t.Fatal("expected chmod error")
	}
	b.faultHooks = nil
	assertOriginalIntactAndNoTemps(t, "chmod_fault")

	// Fault 4: close error
	b.faultHooks = &transferFaultHooks{injectCloseErr: errors.New("i/o error on close")}
	if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Host:            "box",
		RemotePath:      "target.conf",
		Reader:          strings.NewReader("new-content"),
		NoFollowSymlink: true,
	}); err == nil {
		t.Fatal("expected close error")
	}
	b.faultHooks = nil
	assertOriginalIntactAndNoTemps(t, "close_fault")

	// Fault 5: rename failure
	b.faultHooks = &transferFaultHooks{injectRenameErr: errors.New("rename failed")}
	if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Host:            "box",
		RemotePath:      "target.conf",
		Reader:          strings.NewReader("new-content"),
		NoFollowSymlink: true,
	}); err == nil {
		t.Fatal("expected rename error")
	}
	b.faultHooks = nil
	assertOriginalIntactAndNoTemps(t, "rename_fault")

	// Fault 6: SFTP server without posix-rename@openssh.com MUST refuse delete-then-rename on existing file!
	b.faultHooks = &transferFaultHooks{disablePosixRename: true}
	if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Host:            "box",
		RemotePath:      "target.conf",
		Reader:          strings.NewReader("new-content"),
		NoFollowSymlink: true,
	}); err == nil {
		t.Fatal("expected ErrFileExists when posix-rename unsupported and target exists")
	} else if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrFileExists {
		t.Fatalf("got err=%v, want ErrFileExists", err)
	}
	b.faultHooks = nil
	assertOriginalIntactAndNoTemps(t, "no_posix_rename_existing")

	// Fault 7: symlink target overwrite rejected!
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "outside.txt")
		if err := os.WriteFile(outside, []byte("SECRET"), 0o600); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(sftpDir, "sym.conf")
		if err := os.Symlink(outside, linkPath); err != nil {
			t.Fatal(err)
		}
		if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
			Host:            "box",
			RemotePath:      "sym.conf",
			Reader:          strings.NewReader("evil"),
			NoFollowSymlink: true,
		}); err == nil {
			t.Fatal("expected symlink overwrite rejected")
		} else if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrSymlinkRejected {
			t.Fatalf("got err=%v, want ErrSymlinkRejected", err)
		}
		outBytes, _ := os.ReadFile(outside)
		if string(outBytes) != "SECRET" {
			t.Fatalf("symlink target modified: %q", string(outBytes))
		}
	}

	// Success 1: Atomic overwrite via PosixRename preserves 0600 permissions (no widening from 0644!) and matches SHA-256.
	newData := []byte("UPDATED-SAFE-CONTENT-UTF8-中文\n")
	newSHA := sha256Hex(newData)
	res, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Host:            "box",
		RemotePath:      "target.conf",
		Reader:          bytes.NewReader(newData),
		Mode:            0o644,
		ExpectedSize:    int64(len(newData)),
		HasExpectedSize: true,
		ExpectedSHA256:  newSHA,
		NoFollowSymlink: true,
	})
	if err != nil || !res.Replaced || res.SHA256 != newSHA || res.BytesWritten != int64(len(newData)) {
		t.Fatalf("atomic overwrite failed: res=%+v err=%v", res, err)
	}
	diskData, _ := os.ReadFile(targetFile)
	if sha256Hex(diskData) != newSHA {
		t.Fatalf("disk SHA mismatch after atomic overwrite")
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(targetFile)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("overwritten file widened permissions to %o, want preserved 0600", info.Mode().Perm())
		}
	}

	// Fault 8: commit response lost -> ResultUnknown=true, Retryable=false!
	b.faultHooks = &transferFaultHooks{commitResponseLost: true}
	if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Host:            "box",
		RemotePath:      "target.conf",
		Reader:          strings.NewReader("commit-lost-data"),
		NoFollowSymlink: true,
	}); err == nil {
		t.Fatal("expected commitResponseLost error")
	} else if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrResultUnknown || !ce.ResultUnknown || ce.Retryable {
		t.Fatalf("expected ErrResultUnknown + ResultUnknown=true + Retryable=false, got %+v", ce)
	}
	b.faultHooks = nil

	// Success 2: Empty file (0B), Binary file, and Large file (1.5MB) roundtrip SHA-256 verification.
	randBin := make([]byte, 1500*1024)
	_, _ = rand.Read(randBin)
	randBin[0], randBin[1], randBin[2] = 0xEF, 0xBB, 0xBF
	randBin[3], randBin[4], randBin[5] = '\r', '\n', 0x00

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty.bin", []byte{}},
		{"binary.bin", []byte{0xEF, 0xBB, 0xBF, 0x00, 0xFF, '\r', '\n', 0xFE}},
		{"large.bin", randBin},
	} {
		wantSHA := sha256Hex(tc.data)
		putRes, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
			Host:            "box",
			RemotePath:      tc.name,
			Reader:          bytes.NewReader(tc.data),
			Mode:            0o640,
			ExpectedSize:    int64(len(tc.data)),
			HasExpectedSize: true,
			ExpectedSHA256:  wantSHA,
			NoFollowSymlink: true,
		})
		if err != nil || putRes.SHA256 != wantSHA {
			t.Fatalf("upload %s failed: res=%+v err=%v", tc.name, putRes, err)
		}
		var dlBuf bytes.Buffer
		getRes, err := client.SFTPGetSafe(ctx, ipc.SFTPGetRequest{
			Host:            "box",
			RemotePath:      tc.name,
			Writer:          &dlBuf,
			NoFollowSymlink: true,
		})
		if err != nil || getRes.BytesRead != int64(len(tc.data)) || getRes.SHA256 != wantSHA || sha256Hex(dlBuf.Bytes()) != wantSHA {
			t.Fatalf("download %s mismatch: res=%+v err=%v", tc.name, getRes, err)
		}
	}
}

func TestP12ConcurrencyQuotaQueueCancelAndHealthyMasterPreservation(t *testing.T) {
	// Server 1: strict remote MaxSessions = 2
	srvQuota := startInstrumentedSSHServer(t, "quota", nil, "", 2, false)
	// Server 2: second independent host
	srvTwo := startInstrumentedSSHServer(t, "host2", nil, "", 4, false)
	// Server 3: rejects all session opens with ssh.Prohibited
	srvPolicy := startInstrumentedSSHServer(t, "policy", nil, "", 0, true)

	prompter := &mockPrompter{handler: func(core.AuthRequest) (core.AuthResponse, error) {
		return core.AuthResponse{Approved: true}, nil
	}}

	// Part A: Persistent remote saturation exceeds QuotaRetryBudget -> returns ErrChannelLimit(retryable=true)
	// and preserves healthy master; transient saturation backs off before command start and succeeds with 0 replays;
	// policy rejection (ssh.Prohibited) fails immediately without retrying and preserves master!
	t.Run("remote_channel_limit_and_policy_reject_preserve_master", func(t *testing.T) {
		ep := testIPCEndpoint(t)
		kh := filepath.Join(t.TempDir(), "known_hosts")
		b := NewBackend(Options{
			KnownHostsPath:     kh,
			Endpoint:           ep,
			MaxSessionsPerConn: 5,
			QuotaRetryBudget:   80 * time.Millisecond,
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := b.StartServer(ctx); err != nil {
			t.Fatal(err)
		}
		defer b.StopServer()
		defer b.CloseAll(ctx)

		hostQ := core.HostEntry{Alias: "qhost", HostName: srvQuota.host, User: "ops", Port: srvQuota.port}
		hostP := core.HostEntry{Alias: "phost", HostName: srvPolicy.host, User: "ops", Port: srvPolicy.port}
		if err := b.Connect(ctx, hostQ, prompter, nil); err != nil {
			t.Fatal(err)
		}
		if err := b.Connect(ctx, hostP, prompter, nil); err != nil {
			t.Fatal(err)
		}

		client := ipc.NewClient(ep)

		// 1. Occupy both remote slots on srvQuota (2 simultaneous 350ms sleeps > 80ms budget) then launch a 3rd.
		srvQuota.execCount.Store(0)
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var out bytes.Buffer
				_, _ = client.Exec(ctx, ipc.ExecRequest{Host: "qhost", Command: "sleep-ms:350", Stdout: &out})
			}()
		}
		deadline := time.Now().Add(2 * time.Second)
		for srvQuota.execCount.Load() < 2 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}

		_, limitErr := client.Exec(ctx, ipc.ExecRequest{Host: "qhost", Command: "whoami"})
		if ce, ok := ipc.AsCodedError(limitErr); !ok || ce.Kind != ipc.ErrChannelLimit || !ce.Retryable {
			t.Fatalf("expected ErrChannelLimit(retryable=true), got %v", limitErr)
		}
		// Master connection MUST STILL BE CONNECTED and dynamic effectiveLimit lowered!
		st, err := b.Check(ctx, hostQ)
		if err != nil || st.State != core.StateConnected {
			t.Fatalf("healthy master was evicted on ResourceShortage! state=%+v", st)
		}
		wg.Wait()

		// 2. Subsequent command on the preserved master succeeds!
		var out bytes.Buffer
		code, err := client.Exec(ctx, ipc.ExecRequest{Host: "qhost", Command: "whoami", Stdout: &out})
		if err != nil || code != 0 || !strings.Contains(out.String(), "quota:ops") {
			t.Fatalf("preserved master failed subsequent command: code=%d err=%v out=%q", code, err, out.String())
		}

		// 3. Policy rejection (ssh.Prohibited) returns ErrChannelRejected immediately and preserves master!
		_, polErr := client.Exec(ctx, ipc.ExecRequest{Host: "phost", Command: "whoami"})
		if ce, ok := ipc.AsCodedError(polErr); !ok || ce.Kind != ipc.ErrChannelRejected || ce.Retryable {
			t.Fatalf("expected non-retryable ErrChannelRejected, got %v", polErr)
		}
		stP, _ := b.Check(ctx, hostP)
		if stP.State != core.StateConnected {
			t.Fatalf("master was evicted on ssh.Prohibited! state=%+v", stP)
		}
	})

	// Part B: Deterministic FIFO ordering check + MaxSessions=2 concurrent stress with single-task
	// cancellation + bounded pre-exec quota backoff + zero client errors + zero command replays!
	t.Run("queue_fairness_cancel_one_keeps_siblings_and_reconnect_no_replay", func(t *testing.T) {
		ep := testIPCEndpoint(t)
		kh := filepath.Join(t.TempDir(), "known_hosts")
		b := NewBackend(Options{KnownHostsPath: kh, Endpoint: ep, MaxSessionsPerConn: 2})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := b.StartServer(ctx); err != nil {
			t.Fatal(err)
		}
		defer b.StopServer()
		defer b.CloseAll(ctx)

		h1 := core.HostEntry{Alias: "h1", HostName: srvQuota.host, User: "ops", Port: srvQuota.port}
		h2 := core.HostEntry{Alias: "h2", HostName: srvTwo.host, User: "ops", Port: srvTwo.port}
		if err := b.Connect(ctx, h1, prompter, nil); err != nil {
			t.Fatal(err)
		}
		if err := b.Connect(ctx, h2, prompter, nil); err != nil {
			t.Fatal(err)
		}

		client := ipc.NewClient(ep)

		// B.1: Strict FIFO fairness verification on limiter using observable queued count (no blind sleep).
		lim := newSessionLimiter(1)
		holdRelease, err := lim.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var orderMu sync.Mutex
		var grantOrder []int
		var fifoWg sync.WaitGroup
		for i := 0; i < 4; i++ {
			id := i
			fifoWg.Add(1)
			go func() {
				defer fifoWg.Done()
				rel, aerr := lim.Acquire(ctx)
				if aerr != nil {
					t.Errorf("fifo Acquire(%d): %v", id, aerr)
					return
				}
				orderMu.Lock()
				grantOrder = append(grantOrder, id)
				orderMu.Unlock()
				rel()
			}()
			waitDeadline := time.Now().Add(2 * time.Second)
			for {
				_, q, _ := lim.stats()
				if q == i+1 || time.Now().After(waitDeadline) {
					break
				}
				time.Sleep(1 * time.Millisecond)
			}
		}
		holdRelease()
		fifoWg.Wait()
		if !reflect.DeepEqual(grantOrder, []int{0, 1, 2, 3}) {
			t.Fatalf("FIFO fairness violated: got %v, want [0 1 2 3]", grantOrder)
		}

		// B.2: Concurrent stress on h1 (remote MaxSessions=2) + h2 + single-task cancellation.
		// Bounded pre-exec quota backoff absorbs async SSH_MSG_CHANNEL_CLOSE server drain races
		// WITHOUT ever retrying started commands or breaking healthy master/siblings.
		srvQuota.execCount.Store(0)
		cancelLongCtx, cancelLong := context.WithCancel(ctx)
		longDone := make(chan error, 1)
		go func() {
			_, err := client.Exec(cancelLongCtx, ipc.ExecRequest{Host: "h1", Command: "sleep-ms:5000"})
			longDone <- err
		}()
		waitStart := time.Now().Add(2 * time.Second)
		for srvQuota.execCount.Load() < 1 && time.Now().Before(waitStart) {
			time.Sleep(2 * time.Millisecond)
		}

		var wg sync.WaitGroup
		errs := make(chan error, 12)
		for i := 0; i < 6; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				var out bytes.Buffer
				c, e := client.Exec(ctx, ipc.ExecRequest{Host: "h1", Command: "sleep-ms:60", Stdout: &out})
				if e != nil || c != 0 || strings.TrimSpace(out.String()) != "done:quota:60ms" {
					errs <- fmt.Errorf("h1[%d]: code=%d err=%v out=%q", i, c, e, out.String())
				}
			}()
		}
		for i := 0; i < 4; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				var out bytes.Buffer
				c, e := client.Exec(ctx, ipc.ExecRequest{Host: "h2", Command: "whoami", Stdout: &out})
				if e != nil || c != 0 || !strings.Contains(out.String(), "host2:ops") {
					errs <- fmt.Errorf("h2[%d]: code=%d err=%v out=%q", i, c, e, out.String())
				}
			}()
		}

		// Cancel ONLY the long task mid-stress once sibling tasks are queued/running.
		waitSib := time.Now().Add(2 * time.Second)
		for srvQuota.execCount.Load() < 2 && time.Now().Before(waitSib) {
			time.Sleep(2 * time.Millisecond)
		}
		cancelLong()

		select {
		case lerr := <-longDone:
			if ce, ok := ipc.AsCodedError(lerr); !ok || ce.Kind != ipc.ErrCanceled || !ce.ResultUnknown {
				t.Fatalf("expected canceled + ResultUnknown on long task, got %v", lerr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("long task did not cancel promptly")
		}

		wg.Wait()
		close(errs)
		for e := range errs {
			t.Fatal(e)
		}
		// Exact execution count MUST be 7 (1 canceled long task + 6 sibling tasks) — ZERO command replays!
		if gotExec := srvQuota.execCount.Load(); gotExec != 7 {
			t.Fatalf("expected exact 7 execs on h1 (zero replays), got %d", gotExec)
		}
		if st1, serr := b.Check(ctx, h1); serr != nil || st1.State != core.StateConnected {
			t.Fatalf("healthy master h1 lost during stress/cancel: st=%+v err=%v", st1, serr)
		}

		// Disconnect and reconnect h1: verify NO historical commands replay!
		beforeCount := srvQuota.execCount.Load()
		if err := b.Disconnect(ctx, h1); err != nil {
			t.Fatal(err)
		}
		if err := b.Connect(ctx, h1, prompter, nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		if afterCount := srvQuota.execCount.Load(); afterCount != beforeCount {
			t.Fatalf("reconnect unexpectedly replayed commands: before=%d after=%d", beforeCount, afterCount)
		}
	})

	// Part C: Old session eviction MUST NOT evict a newly reconnected session for the same alias!
	t.Run("old_session_error_never_evicts_new_session", func(t *testing.T) {
		kh := filepath.Join(t.TempDir(), "known_hosts")
		b := NewBackend(Options{KnownHostsPath: kh})
		ctx := context.Background()
		h := core.HostEntry{Alias: "swap", HostName: srvTwo.host, User: "ops", Port: srvTwo.port}
		if err := b.Connect(ctx, h, prompter, nil); err != nil {
			t.Fatal(err)
		}
		b.mu.RLock()
		oldSess := b.sessions["swap"]
		b.mu.RUnlock()

		// Disconnect and reconnect -> new session instance with different ID.
		if err := b.Disconnect(ctx, h); err != nil {
			t.Fatal(err)
		}
		if err := b.Connect(ctx, h, prompter, nil); err != nil {
			t.Fatal(err)
		}
		defer b.CloseAll(ctx)

		// Attempt to evict oldSess -> MUST leave the new session intact!
		b.evictSession(oldSess)
		st, err := b.Check(ctx, h)
		if err != nil || st.State != core.StateConnected {
			t.Fatalf("evicting old session accidentally removed new session! st=%+v", st)
		}
	})
}

func TestR2SFTPGetShortReadSourceMutationAndEmptyFile(t *testing.T) {
	sftpDir := t.TempDir()
	srv := startInstrumentedSSHServer(t, "getbox", nil, sftpDir, 0, false)
	ep := testIPCEndpoint(t)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	b := NewBackend(Options{KnownHostsPath: kh, Endpoint: ep})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.StartServer(ctx); err != nil {
		t.Fatal(err)
	}
	defer b.StopServer()
	defer b.CloseAll(ctx)

	prompter := &mockPrompter{handler: func(core.AuthRequest) (core.AuthResponse, error) {
		return core.AuthResponse{Approved: true}, nil
	}}
	if err := b.Connect(ctx, core.HostEntry{Alias: "gbox", HostName: srv.host, User: "ops", Port: srv.port}, prompter, nil); err != nil {
		t.Fatal(err)
	}
	client := ipc.NewClient(ep)

	// 1. Short read (500-byte source truncated to 1 byte) MUST fail with ErrChecksumMismatch.
	fullPath := filepath.Join(sftpDir, "fivehundred.bin")
	if err := os.WriteFile(fullPath, bytes.Repeat([]byte("A"), 500), 0o644); err != nil {
		t.Fatal(err)
	}
	b.faultHooks = &transferFaultHooks{injectGetShortRead: 1}
	var sink bytes.Buffer
	_, err := client.SFTPGetSafe(ctx, ipc.SFTPGetRequest{
		Host:            "gbox",
		RemotePath:      "fivehundred.bin",
		Writer:          &sink,
		RequireSHA256:   true,
		NoFollowSymlink: true,
	})
	b.faultHooks = nil
	if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrChecksumMismatch {
		t.Fatalf("expected ErrChecksumMismatch on short read, got %v", err)
	}

	// 2. Source mutated mid-download (size/mtime changed) MUST fail with ErrChecksumMismatch.
	bigPath := filepath.Join(sftpDir, "mutating.bin")
	if err := os.WriteFile(bigPath, bytes.Repeat([]byte("M"), 128*1024), 0o644); err != nil {
		t.Fatal(err)
	}
	var mutated atomic.Bool
	b.faultHooks = &transferFaultHooks{
		onGetChunk: func(readSoFar int64) {
			if mutated.CompareAndSwap(false, true) {
				_ = os.WriteFile(bigPath, bytes.Repeat([]byte("X"), 64*1024), 0o644)
			}
		},
	}
	sink.Reset()
	_, err = client.SFTPGetSafe(ctx, ipc.SFTPGetRequest{
		Host:            "gbox",
		RemotePath:      "mutating.bin",
		Writer:          &sink,
		RequireSHA256:   true,
		NoFollowSymlink: true,
	})
	b.faultHooks = nil
	if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrChecksumMismatch {
		t.Fatalf("expected ErrChecksumMismatch on mid-download source mutation, got %v", err)
	}

	// 3. Empty file (0 bytes) succeeds with strict SHA-256 and HasSourceSize=true.
	emptyPath := filepath.Join(sftpDir, "empty.bin")
	if err := os.WriteFile(emptyPath, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	sink.Reset()
	res, err := client.SFTPGetSafe(ctx, ipc.SFTPGetRequest{
		Host:            "gbox",
		RemotePath:      "empty.bin",
		Writer:          &sink,
		RequireSHA256:   true,
		NoFollowSymlink: true,
	})
	if err != nil {
		t.Fatalf("empty file download failed: %v", err)
	}
	if res.BytesRead != 0 || !res.HasSourceSize || res.SourceSize != 0 || res.SHA256 != sha256Hex(nil) {
		t.Fatalf("unexpected empty file SFTPGetResult: %+v", res)
	}
}

func TestR5WindowsProxyCmdLineQuoting(t *testing.T) {
	cmdExe := `C:\Windows\System32\cmd.exe`
	cases := []struct {
		name     string
		expanded string
		want     string
	}{
		{
			name:     "quoted_path_with_spaces_and_args",
			expanded: `"C:\Program Files\My Proxy\relay.exe" --host "10.0.0.1" -test.run=^$`,
			want:     `"C:\Windows\System32\cmd.exe" /S /C ""C:\Program Files\My Proxy\relay.exe" --host "10.0.0.1" -test.run=^$"`,
		},
		{
			name:     "quoted_path_and_trailing_quoted_arg",
			expanded: `"C:\Program Files\My Proxy\relay.exe" -test.run="^$"`,
			want:     `"C:\Windows\System32\cmd.exe" /S /C ""C:\Program Files\My Proxy\relay.exe" -test.run="^$""`,
		},
		{
			name:     "quoted_unc_path_with_spaces",
			expanded: `"\\fileserver\tools dir\proxy relay.exe" -W 10.0.0.5:22`,
			want:     `"C:\Windows\System32\cmd.exe" /S /C ""\\fileserver\tools dir\proxy relay.exe" -W 10.0.0.5:22"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildWindowsProxyCmdLine(cmdExe, tc.expanded)
			if err != nil {
				t.Fatalf("buildWindowsProxyCmdLine error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got:\n  %s\nwant:\n  %s", got, tc.want)
			}
		})
	}

	for _, bad := range []string{"echo hi\ncalc", "echo hi\rcalc", "echo hi\x00calc"} {
		if _, err := buildWindowsProxyCmdLine(cmdExe, bad); err == nil {
			t.Fatalf("expected error for control char in %q", bad)
		}
	}
}

func TestR6UploadPreserves000AndChecksChmodErrors(t *testing.T) {
	sftpDir := t.TempDir()
	srv := startInstrumentedSSHServer(t, "permbox", nil, sftpDir, 0, false)
	ep := testIPCEndpoint(t)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	b := NewBackend(Options{KnownHostsPath: kh, Endpoint: ep})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.StartServer(ctx); err != nil {
		t.Fatal(err)
	}
	defer b.StopServer()
	defer b.CloseAll(ctx)

	prompter := &mockPrompter{handler: func(core.AuthRequest) (core.AuthResponse, error) {
		return core.AuthResponse{Approved: true}, nil
	}}
	if err := b.Connect(ctx, core.HostEntry{Alias: "pbox", HostName: srv.host, User: "ops", Port: srv.port}, prompter, nil); err != nil {
		t.Fatal(err)
	}
	client := ipc.NewClient(ep)

	// 1. Temp file Chmod(0600) failure MUST reject upload, preserve original, and clean temp file!
	targetFile := filepath.Join(sftpDir, "secret.conf")
	if err := os.WriteFile(targetFile, []byte("ORIG"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.faultHooks = &transferFaultHooks{injectTmpChmodErr: os.ErrPermission}
	if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Host:            "pbox",
		RemotePath:      "secret.conf",
		Reader:          strings.NewReader("NEW"),
		Mode:            0o600,
		HasMode:         true,
		NoFollowSymlink: true,
	}); err == nil {
		t.Fatal("expected temp Chmod(0600) failure to abort upload")
	} else if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrPermissionDenied {
		t.Fatalf("got err=%v, want ErrPermissionDenied", err)
	}
	b.faultHooks = nil
	if got, _ := os.ReadFile(targetFile); string(got) != "ORIG" {
		t.Fatalf("original modified on temp chmod error: %q", string(got))
	}

	// 2. Final Chmod returns OpUnsupported when temp file is wider (0600 > 0000) -> MUST refuse widening!
	if runtime.GOOS != "windows" {
		zeroFile := filepath.Join(sftpDir, "zero.conf")
		if err := os.WriteFile(zeroFile, []byte("ZERO-ORIG"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(zeroFile, 0o600) })

		// 2a. With OpUnsupported on final chmod: staged temp is 0600 which is wider than existing 0000 -> MUST reject!
		b.faultHooks = &transferFaultHooks{injectChmodErr: sftp.ErrSSHFxOpUnsupported}
		_, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
			Host:            "pbox",
			RemotePath:      "zero.conf",
			Reader:          strings.NewReader("SHOULD-NOT-WIDEN"),
			Mode:            0o644,
			HasMode:         true,
			NoFollowSymlink: true,
		})
		b.faultHooks = nil
		if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrPermissionDenied {
			t.Fatalf("expected ErrPermissionDenied when OpUnsupported would widen 000->0600, got %v", err)
		}
		if fi, serr := os.Lstat(zeroFile); serr != nil || fi.Mode().Perm() != 0o000 {
			t.Fatalf("existing 000 file mode changed on rejected upload: fi=%v err=%v", fi, serr)
		}

		// 2b. Normal atomic overwrite of existing 000 file MUST preserve 000 (NOT widen to 0644)!
		newPayload := []byte("ZERO-UPDATED")
		res, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
			Host:            "pbox",
			RemotePath:      "zero.conf",
			Reader:          bytes.NewReader(newPayload),
			Mode:            0o644,
			HasMode:         true,
			ExpectedSize:    int64(len(newPayload)),
			HasExpectedSize: true,
			ExpectedSHA256:  sha256Hex(newPayload),
			RequireSHA256:   true,
			NoFollowSymlink: true,
		})
		if err != nil || !res.Replaced {
			t.Fatalf("overwrite of 000 file failed: res=%+v err=%v", res, err)
		}
		fi, err := os.Lstat(zeroFile)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o000 {
			t.Fatalf("overwrite widened 000 remote file to %04o!", fi.Mode().Perm())
		}
	}
}

func TestR7CancelDuringNewSessionPreservesMasterAndSiblings(t *testing.T) {
	// Custom SSH server that stalls opening the 1st session channel while serving the 2nd immediately.
	_, hostSigner := generateED25519Key(t)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	releaseStall := make(chan struct{})
	var openSeq atomic.Int32
	var srvWg sync.WaitGroup
	srvWg.Add(1)
	go func() {
		defer srvWg.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			srvWg.Add(1)
			go func(conn net.Conn) {
				defer srvWg.Done()
				sc, chans, reqs, herr := ssh.NewServerConn(conn, cfg)
				if herr != nil {
					_ = conn.Close()
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					seq := openSeq.Add(1)
					go func(nc ssh.NewChannel, id int32) {
						if id == 1 {
							select {
							case <-releaseStall:
							case <-time.After(5 * time.Second):
							}
						}
						ch, chReqs, cerr := nc.Accept()
						if cerr != nil {
							return
						}
						defer ch.Close()
						for req := range chReqs {
							if req.Type == "exec" {
								_ = req.Reply(true, nil)
								_, _ = fmt.Fprintf(ch, "ok-%d\n", id)
								var st [4]byte
								_, _ = ch.SendRequest("exit-status", false, st[:])
								return
							}
							if req.WantReply {
								_ = req.Reply(false, nil)
							}
						}
					}(newCh, seq)
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		select {
		case <-releaseStall:
		default:
			close(releaseStall)
		}
		_ = ln.Close()
		srvWg.Wait()
	})

	ep := testIPCEndpoint(t)
	b := NewBackend(Options{KnownHostsPath: filepath.Join(t.TempDir(), "kh"), Endpoint: ep, MaxSessionsPerConn: 4})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.StartServer(ctx); err != nil {
		t.Fatal(err)
	}
	defer b.StopServer()
	defer b.CloseAll(ctx)

	entry := core.HostEntry{Alias: "stallbox", HostName: h, User: "ops", Port: port}
	if err := b.Connect(ctx, entry, &mockPrompter{handler: func(core.AuthRequest) (core.AuthResponse, error) {
		return core.AuthResponse{Approved: true}, nil
	}}, nil); err != nil {
		t.Fatal(err)
	}

	client := ipc.NewClient(ep)
	stallCtx, cancelStall := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancelStall()

	start := time.Now()
	code, err := client.Exec(stallCtx, ipc.ExecRequest{Host: "stallbox", Command: "whoami"})
	if code != 124 || err == nil {
		t.Fatalf("expected timeout code 124 during NewSession stall, got code=%d err=%v", code, err)
	}
	if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrTimeout || ce.ResultUnknown {
		t.Fatalf("pre-start NewSession cancel must have ResultUnknown=false, got %+v", ce)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("NewSession timeout took too long: %v", time.Since(start))
	}

	// Sibling exec on the SAME master MUST succeed cleanly!
	var out bytes.Buffer
	code, err = client.Exec(ctx, ipc.ExecRequest{Host: "stallbox", Command: "whoami", Stdout: &out})
	if err != nil || code != 0 || !strings.Contains(out.String(), "ok-2") {
		t.Fatalf("sibling exec failed after NewSession cancel: code=%d err=%v out=%q", code, err, out.String())
	}
	close(releaseStall)
}

func TestR9SFTPMkdirChmodErrorsAndExplicitMode(t *testing.T) {
	sftpDir := t.TempDir()
	srv := startInstrumentedSSHServer(t, "mkdirbox", nil, sftpDir, 0, false)
	ep := testIPCEndpoint(t)
	kh := filepath.Join(t.TempDir(), "known_hosts")
	b := NewBackend(Options{KnownHostsPath: kh, Endpoint: ep})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.StartServer(ctx); err != nil {
		t.Fatal(err)
	}
	defer b.StopServer()
	defer b.CloseAll(ctx)

	prompter := &mockPrompter{handler: func(core.AuthRequest) (core.AuthResponse, error) {
		return core.AuthResponse{Approved: true}, nil
	}}
	if err := b.Connect(ctx, core.HostEntry{Alias: "mbox", HostName: srv.host, User: "ops", Port: srv.port}, prompter, nil); err != nil {
		t.Fatal(err)
	}
	client := ipc.NewClient(ep)
	target := ipc.TargetSpec{RawHost: "mbox", Host: "mbox"}

	// 1. SFTPMkdir MUST NOT ignore Chmod permission error (and cleans up newly created dir).
	b.faultHooks = &transferFaultHooks{injectMkdirChmodErr: os.ErrPermission}
	err := client.SFTPMkdir(ctx, target, "strict-dir", 0o700)
	b.faultHooks = nil
	if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrPermissionDenied {
		t.Fatalf("expected ErrPermissionDenied when SFTPMkdir Chmod fails, got %v", err)
	}
	if _, serr := os.Stat(filepath.Join(sftpDir, "strict-dir")); !os.IsNotExist(serr) {
		t.Fatalf("failed SFTPMkdir should clean up newly created directory")
	}

	// 2. SFTPMkdir with OpUnsupported when actual mode is wider than want (0755/0777 > 0700) MUST reject!
	b.faultHooks = &transferFaultHooks{injectMkdirChmodErr: sftp.ErrSSHFxOpUnsupported}
	err = client.SFTPMkdir(ctx, target, "wide-dir", 0o700)
	b.faultHooks = nil
	if ce, ok := ipc.AsCodedError(err); !ok || ce.Kind != ipc.ErrPermissionDenied {
		t.Fatalf("expected ErrPermissionDenied when OpUnsupported widens dir mode, got %v", err)
	}

	// 3. Existing remote file preserves mode by default, while ExplicitMode overrides when requested.
	if runtime.GOOS != "windows" {
		targetFile := filepath.Join(sftpDir, "cfg.conf")
		if err := os.WriteFile(targetFile, []byte("OLD"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Default (ExplicitMode=false): preserves 0600 even if caller sends 0644.
		if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
			Host:            "mbox",
			RemotePath:      "cfg.conf",
			Reader:          strings.NewReader("V2"),
			Mode:            0o644,
			HasMode:         true,
			ExplicitMode:    false,
			NoFollowSymlink: true,
		}); err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Lstat(targetFile); fi.Mode().Perm() != 0o600 {
			t.Fatalf("default overwrite changed 0600 to %04o", fi.Mode().Perm())
		}
		// ExplicitMode=true: honors user-specified 0640.
		if _, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
			Host:            "mbox",
			RemotePath:      "cfg.conf",
			Reader:          strings.NewReader("V3"),
			Mode:            0o640,
			HasMode:         true,
			ExplicitMode:    true,
			NoFollowSymlink: true,
		}); err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Lstat(targetFile); fi.Mode().Perm() != 0o640 {
			t.Fatalf("explicit --mode 0640 not applied: got %04o", fi.Mode().Perm())
		}
	}
}
