package gomux

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
)

// TestMain supports the self-reexec ProxyCommand stdio forwarder in tests.
func TestMain(m *testing.M) {
	if target := os.Getenv("GOMUX_TEST_PROXY_TARGET"); target != "" {
		conn, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		defer conn.Close()
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(conn, os.Stdin)
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			close(done)
		}()
		_, _ = io.Copy(os.Stdout, conn)
		<-done
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type memCredStore struct {
	mu   sync.Mutex
	data map[string]map[core.CredKind]string
}

func newMemCredStore() *memCredStore {
	return &memCredStore{data: make(map[string]map[core.CredKind]string)}
}

func (m *memCredStore) Get(alias string, kind core.CredKind) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[alias][kind]
	return v, ok, nil
}

func (m *memCredStore) Set(alias string, kind core.CredKind, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.data[alias] == nil {
		m.data[alias] = make(map[core.CredKind]string)
	}
	m.data[alias][kind] = value
	return nil
}

func (m *memCredStore) Delete(alias string, kind core.CredKind) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data[alias], kind)
	return nil
}

func (m *memCredStore) DeleteAll(alias string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, alias)
	return nil
}

func (m *memCredStore) Has(alias string, kind core.CredKind) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.data[alias][kind]
	return ok
}

type mockPrompter struct {
	mu      sync.Mutex
	reqs    []core.AuthRequest
	handler func(req core.AuthRequest) (core.AuthResponse, error)
}

func (p *mockPrompter) Prompt(ctx context.Context, req core.AuthRequest) (core.AuthResponse, error) {
	p.mu.Lock()
	p.reqs = append(p.reqs, req)
	fn := p.handler
	p.mu.Unlock()
	if fn != nil {
		return fn(req)
	}
	return core.AuthResponse{Approved: false}, nil
}

func (p *mockPrompter) Notify(hostAlias string, kind core.AuthKind, message string, url string) {}

func (p *mockPrompter) requests() []core.AuthRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]core.AuthRequest, len(p.reqs))
	copy(out, p.reqs)
	return out
}

type testSSHServer struct {
	addr    string
	host    string
	port    int
	hostKey ssh.Signer
	sftpDir string
	ln      net.Listener
	wg      sync.WaitGroup
}

func generateED25519Key(t *testing.T) (ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return priv, signer
}

func startTestSSHServer(t *testing.T, cfg *ssh.ServerConfig, sftpDir string) *testSSHServer {
	t.Helper()
	_, hostSigner := generateED25519Key(t)
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	srv := &testSSHServer{
		addr:    ln.Addr().String(),
		host:    host,
		port:    port,
		hostKey: hostSigner,
		sftpDir: sftpDir,
		ln:      ln,
	}

	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				srv.handleConn(c, cfg)
			}(conn)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		srv.wg.Wait()
	})
	return srv
}

func (s *testSSHServer) handleConn(raw net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		_ = raw.Close()
		return
	}
	defer sc.Close()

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
			ch, chReqs, err := newCh.Accept()
			if err != nil {
				continue
			}
			go s.handleSession(ch, chReqs)
		case "direct-tcpip":
			s.handleDirectTCPIP(newCh)
		default:
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported channel type")
		}
	}
}

func (s *testSSHServer) handleDirectTCPIP(newCh ssh.NewChannel) {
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

func (s *testSSHServer) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		switch req.Type {
		case "exec":
			var payload struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			_ = req.Reply(true, nil)

			exitCode := uint32(0)
			switch {
			case strings.HasPrefix(payload.Command, "REAL_SH:"):
				shCmd := strings.TrimPrefix(payload.Command, "REAL_SH:")
				exitCode = runLocalShellForTest(shCmd, ch)
			case strings.HasPrefix(payload.Command, "'") || strings.Contains(payload.Command, "bash -s") || strings.HasPrefix(payload.Command, "sh -s") || strings.Contains(payload.Command, "python3 -") || strings.Contains(payload.Command, "FOO=bar") || strings.Contains(payload.Command, "|") || strings.Contains(payload.Command, ">") || strings.Contains(payload.Command, "\n") || strings.HasPrefix(payload.Command, "  "):
				exitCode = runLocalShellForTest(payload.Command, ch)
			case strings.HasPrefix(payload.Command, "echo "):
				_, _ = io.WriteString(ch, strings.TrimPrefix(payload.Command, "echo ")+"\n")
			case payload.Command == "cat-stdin":
				_, _ = io.Copy(ch, ch)
			case payload.Command == "stderr-and-42":
				_, _ = io.WriteString(ch.Stderr(), "boom\n")
				exitCode = 42
			default:
				_, _ = fmt.Fprintf(ch, "ran:%s", payload.Command)
			}
			var status [4]byte
			binary.BigEndian.PutUint32(status[:], exitCode)
			_, _ = ch.SendRequest("exit-status", false, status[:])
			return

		case "subsystem":
			var payload struct{ Name string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			if payload.Name != "sftp" || s.sftpDir == "" {
				_ = req.Reply(false, nil)
				continue
			}
			_ = req.Reply(true, nil)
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

func testIPCEndpoint(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return fmt.Sprintf(`\\.\pipe\ssh-continue-gomux-%d-%d`, os.Getpid(), time.Now().UnixNano())
	}
	dir, err := os.MkdirTemp("/tmp", "gomux-ipc-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s.sock")
}

func TestPasswordAuthAndRememberedCred(t *testing.T) {
	srv := startTestSSHServer(t, &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "alice" && string(pass) == "secret123" {
				return nil, nil
			}
			return nil, fmt.Errorf("invalid password")
		},
	}, "")

	kh := filepath.Join(t.TempDir(), "known_hosts")
	creds := newMemCredStore()
	prompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			switch req.Kind {
			case core.AuthHostKeyConfirm:
				return core.AuthResponse{Approved: true}, nil
			case core.AuthPassword:
				return core.AuthResponse{Approved: true, Value: "secret123", Remember: true}, nil
			default:
				return core.AuthResponse{Approved: false}, nil
			}
		},
	}

	b := NewBackend(Options{KnownHostsPath: kh, KeepaliveInterval: 5 * time.Second})
	host := core.HostEntry{Alias: "pwbox", HostName: srv.host, User: "alice", Port: srv.port}

	ctx := context.Background()
	if err := b.Connect(ctx, host, prompter, creds); err != nil {
		t.Fatalf("Connect 1: %v", err)
	}
	st, err := b.Check(ctx, host)
	if err != nil || st.State != core.StateConnected {
		t.Fatalf("Check after Connect = %+v, err=%v", st, err)
	}
	if err := b.Disconnect(ctx, host); err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	st, _ = b.Check(ctx, host)
	if st.State != core.StateDisconnected {
		t.Fatalf("Check after Disconnect = %+v", st)
	}

	// Second connect should use saved known_hosts and saved password without prompting.
	noPrompt := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			return core.AuthResponse{}, fmt.Errorf("unexpected prompt %+v", req)
		},
	}
	if err := b.Connect(ctx, host, noPrompt, creds); err != nil {
		t.Fatalf("Connect 2 with saved creds: %v", err)
	}
	_ = b.CloseAll(ctx)
}

func TestEncryptedKeyAndPassphraseAuth(t *testing.T) {
	priv, signer := generateED25519Key(t)
	pubAuth := signer.PublicKey()

	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte("keypass!"))
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := startTestSSHServer(t, &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), pubAuth.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("unknown public key")
		},
	}, "")

	kh := filepath.Join(t.TempDir(), "known_hosts")
	creds := newMemCredStore()
	prompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			switch req.Kind {
			case core.AuthHostKeyConfirm:
				return core.AuthResponse{Approved: true}, nil
			case core.AuthPassphrase:
				return core.AuthResponse{Approved: true, Value: "keypass!", Remember: true}, nil
			default:
				return core.AuthResponse{Approved: false}, nil
			}
		},
	}

	b := NewBackend(Options{KnownHostsPath: kh})
	host := core.HostEntry{
		Alias:         "keybox",
		HostName:      srv.host,
		User:          "bob",
		Port:          srv.port,
		IdentityFiles: []string{keyPath},
	}

	if err := b.Connect(context.Background(), host, prompter, creds); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if !creds.Has("keybox", core.CredPassphrase) {
		t.Fatalf("expected CredPassphrase to be saved")
	}
	_ = b.Disconnect(context.Background(), host)

	// Reconnect without prompter: saved passphrase + known_hosts must suffice.
	if err := b.Connect(context.Background(), host, nil, creds); err != nil {
		t.Fatalf("Reconnect with saved passphrase: %v", err)
	}
	_ = b.CloseAll(context.Background())
}

func TestKeyboardInteractive2FAAndTOTP(t *testing.T) {
	srv := startTestSSHServer(t, &ssh.ServerConfig{
		KeyboardInteractiveCallback: func(conn ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			// Round 1: Password
			ans1, err := client("", "", []string{"Password:"}, []bool{false})
			if err != nil || len(ans1) != 1 || ans1[0] != "pw-2fa" {
				return nil, fmt.Errorf("bad password")
			}
			// Round 2: OTP with echo=true
			ans2, err := client("2FA", "Enter TOTP", []string{"Verification code:"}, []bool{true})
			if err != nil || len(ans2) != 1 || ans2[0] != "654321" {
				return nil, fmt.Errorf("bad otp")
			}
			return nil, nil
		},
	}, "")

	kh := filepath.Join(t.TempDir(), "known_hosts")
	creds := newMemCredStore()
	_ = creds.Set("2fabox", core.CredTOTPSecret, "JBSWY3DPEHPK3PXP")

	prompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			switch req.Kind {
			case core.AuthHostKeyConfirm:
				return core.AuthResponse{Approved: true}, nil
			case core.AuthKeyboardInteractive:
				if req.Prompt != "Password:" || req.Echo {
					return core.AuthResponse{}, fmt.Errorf("unexpected kbd req: %+v", req)
				}
				return core.AuthResponse{Approved: true, Value: "pw-2fa"}, nil
			default:
				return core.AuthResponse{}, fmt.Errorf("unexpected prompt kind %q", req.Kind)
			}
		},
	}

	b := NewBackend(Options{
		KnownHostsPath: kh,
		GenerateTOTP: func(secret string) (string, error) {
			if secret != "JBSWY3DPEHPK3PXP" {
				return "", fmt.Errorf("unexpected secret %q", secret)
			}
			return "654321", nil
		},
	})
	host := core.HostEntry{Alias: "2fabox", HostName: srv.host, User: "carol", Port: srv.port}
	if err := b.Connect(context.Background(), host, prompter, creds); err != nil {
		t.Fatalf("Connect 2FA with auto TOTP: %v", err)
	}
	_ = b.CloseAll(context.Background())

	// Also verify interactive OTP prompt preserves Echo=true and exact question text when no secret saved.
	_ = creds.DeleteAll("2fabox")
	var gotOTPReq core.AuthRequest
	prompter2 := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			switch req.Kind {
			case core.AuthKeyboardInteractive:
				return core.AuthResponse{Approved: true, Value: "pw-2fa"}, nil
			case core.AuthOTP:
				gotOTPReq = req
				return core.AuthResponse{Approved: true, Value: "654321"}, nil
			default:
				return core.AuthResponse{Approved: false}, nil
			}
		},
	}
	if err := b.Connect(context.Background(), host, prompter2, creds); err != nil {
		t.Fatalf("Connect 2FA interactive: %v", err)
	}
	if gotOTPReq.Prompt != "Verification code:" || !gotOTPReq.Echo {
		t.Fatalf("OTP request mismatch: %+v", gotOTPReq)
	}
	_ = b.CloseAll(context.Background())
}

func TestHostKeyConfirmAndMismatchRejection(t *testing.T) {
	srv1 := startTestSSHServer(t, &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}, "")

	kh := filepath.Join(t.TempDir(), "known_hosts")
	b := NewBackend(Options{KnownHostsPath: kh})

	// Reject unknown key first.
	rejectPrompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			return core.AuthResponse{Approved: false}, nil
		},
	}
	host := core.HostEntry{Alias: "hkbox", HostName: srv1.host, User: "u", Port: srv1.port}
	if err := b.Connect(context.Background(), host, rejectPrompter, nil); err == nil {
		t.Fatalf("expected connection failure when host key rejected")
	}

	// Approve unknown key.
	approvePrompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			return core.AuthResponse{Approved: true}, nil
		},
	}
	if err := b.Connect(context.Background(), host, approvePrompter, nil); err != nil {
		t.Fatalf("Connect after approval: %v", err)
	}
	_ = b.Disconnect(context.Background(), host)

	// Start a second server with a DIFFERENT host key on a port, rewrite known_hosts line to point to srv2's addr
	// (simulating MITM key change on the same host:port).
	srv2 := startTestSSHServer(t, &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}, "")
	khBytes, err := os.ReadFile(kh)
	if err != nil {
		t.Fatal(err)
	}
	oldAddr := fmt.Sprintf("[%s]:%d", srv1.host, srv1.port)
	newAddr := fmt.Sprintf("[%s]:%d", srv2.host, srv2.port)
	if err := os.WriteFile(kh, []byte(strings.ReplaceAll(string(khBytes), oldAddr, newAddr)), 0o600); err != nil {
		t.Fatal(err)
	}

	mitmPrompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			return core.AuthResponse{Approved: true}, nil
		},
	}
	host2 := core.HostEntry{Alias: "hkbox2", HostName: srv2.host, User: "u", Port: srv2.port}
	err = b.Connect(context.Background(), host2, mitmPrompter, nil)
	if err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected host key mismatch error, got: %v", err)
	}
	for _, r := range mitmPrompter.requests() {
		if r.Kind == core.AuthHostKeyConfirm {
			t.Fatalf("must never prompt AuthHostKeyConfirm on key mismatch!")
		}
	}
}

func TestTwoHopProxyJumpAndProxyCommand(t *testing.T) {
	noAuth := func() *ssh.ServerConfig {
		return &ssh.ServerConfig{
			PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
				return nil, nil
			},
		}
	}
	jump1 := startTestSSHServer(t, noAuth(), "")
	jump2 := startTestSSHServer(t, noAuth(), "")
	target := startTestSSHServer(t, noAuth(), "")

	hosts := map[string]core.HostEntry{
		"jump1": {Alias: "jump1", HostName: jump1.host, User: "j1", Port: jump1.port},
		"jump2": {Alias: "jump2", HostName: jump2.host, User: "j2", Port: jump2.port},
	}

	kh := filepath.Join(t.TempDir(), "known_hosts")
	ep := testIPCEndpoint(t)
	b := NewBackend(Options{
		KnownHostsPath: kh,
		Endpoint:       ep,
		ResolveHost: func(alias string) (core.HostEntry, error) {
			if h, ok := hosts[alias]; ok {
				return h, nil
			}
			return core.HostEntry{}, fmt.Errorf("not found: %s", alias)
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.StartServer(ctx); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer b.StopServer()

	prompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			return core.AuthResponse{Approved: true}, nil
		},
	}

	targetEntry := core.HostEntry{
		Alias:     "app",
		HostName:  target.host,
		User:      "deploy",
		Port:      target.port,
		ProxyJump: "jump1,jump2",
	}
	if err := b.Connect(ctx, targetEntry, prompter, nil); err != nil {
		t.Fatalf("Connect via 2-hop ProxyJump: %v", err)
	}

	client := ipc.NewClient(ep)
	var out bytes.Buffer
	code, err := client.Exec(ctx, ipc.ExecRequest{
		Host:    "app",
		Command: "echo via-jump",
		Stdout:  &out,
	})
	if err != nil || code != 0 || strings.TrimSpace(out.String()) != "via-jump" {
		t.Fatalf("Exec via ProxyJump failed: code=%d err=%v out=%q", code, err, out.String())
	}
	_ = b.Disconnect(ctx, targetEntry)

	// Test ProxyCommand using self-reexec stdio relay.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOMUX_TEST_PROXY_TARGET", target.addr)
	proxyCmd := fmt.Sprintf("%q -test.run=^$", exe)
	if runtime.GOOS == "windows" {
		proxyCmd = fmt.Sprintf("\"%s\" -test.run=^$", exe)
	}
	pcEntry := core.HostEntry{
		Alias:        "pcbox",
		HostName:     target.host,
		User:         "deploy",
		Port:         target.port,
		ProxyCommand: proxyCmd,
	}
	if err := b.Connect(ctx, pcEntry, prompter, nil); err != nil {
		t.Fatalf("Connect via ProxyCommand: %v", err)
	}
	out.Reset()
	code, err = client.Exec(ctx, ipc.ExecRequest{
		Host:    "pcbox",
		Command: "echo via-proxycmd",
		Stdout:  &out,
	})
	if err != nil || code != 0 || strings.TrimSpace(out.String()) != "via-proxycmd" {
		t.Fatalf("Exec via ProxyCommand failed: code=%d err=%v out=%q", code, err, out.String())
	}
	_ = b.Disconnect(ctx, pcEntry)

	// R5: Also test ProxyCommand when executable path contains spaces AND quoted arguments!
	spacedDir := filepath.Join(t.TempDir(), "proxy dir with spaces")
	if err := os.MkdirAll(spacedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	spacedExe := filepath.Join(spacedDir, filepath.Base(exe))
	exeBytes, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spacedExe, exeBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	spacedCmd := fmt.Sprintf("%q -test.run=\"^$\"", spacedExe)
	if runtime.GOOS == "windows" {
		spacedCmd = fmt.Sprintf("\"%s\" -test.run=\"^$\"", spacedExe)
	}
	pcSpaced := core.HostEntry{
		Alias:        "pcspaced",
		HostName:     target.host,
		User:         "deploy",
		Port:         target.port,
		ProxyCommand: spacedCmd,
	}
	if err := b.Connect(ctx, pcSpaced, prompter, nil); err != nil {
		t.Fatalf("Connect via spaced/quoted ProxyCommand (%s): %v", spacedCmd, err)
	}
	out.Reset()
	code, err = client.Exec(ctx, ipc.ExecRequest{
		Host:    "pcspaced",
		Command: "echo via-spaced-proxycmd",
		Stdout:  &out,
	})
	if err != nil || code != 0 || strings.TrimSpace(out.String()) != "via-spaced-proxycmd" {
		t.Fatalf("Exec via spaced ProxyCommand failed: code=%d err=%v out=%q", code, err, out.String())
	}
	_ = b.CloseAll(ctx)
}

func TestMultiplexedExecAndSFTPAndCloseAll(t *testing.T) {
	sftpRoot := t.TempDir()
	srv := startTestSSHServer(t, &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}, sftpRoot)

	kh := filepath.Join(t.TempDir(), "known_hosts")
	ep := testIPCEndpoint(t)
	b := NewBackend(Options{KnownHostsPath: kh, Endpoint: ep})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.StartServer(ctx); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer b.StopServer()

	prompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			return core.AuthResponse{Approved: true}, nil
		},
	}

	host := core.HostEntry{Alias: "mux", HostName: srv.host, User: "ops", Port: srv.port}
	if err := b.Connect(ctx, host, prompter, nil); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	client := ipc.NewClient(ep)

	// Concurrent multiplexed execs.
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	for i := 0; i < 10; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			var stdout, stderr bytes.Buffer
			if i%2 == 0 {
				msg := fmt.Sprintf("msg-%d", i)
				code, err := client.Exec(ctx, ipc.ExecRequest{
					Host:    "mux",
					Command: "cat-stdin",
					Stdin:   strings.NewReader(msg),
					Stdout:  &stdout,
					Stderr:  &stderr,
				})
				if err != nil || code != 0 || stdout.String() != msg {
					errs <- fmt.Errorf("exec %d: code=%d err=%v out=%q", i, code, err, stdout.String())
				}
			} else {
				code, err := client.Exec(ctx, ipc.ExecRequest{
					Host:    "mux",
					Command: "stderr-and-42",
					Stdout:  &stdout,
					Stderr:  &stderr,
				})
				if err != nil || code != 42 || stderr.String() != "boom\n" {
					errs <- fmt.Errorf("exec42 %d: code=%d err=%v errOut=%q", i, code, err, stderr.String())
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}

	// SFTP Put & Get over multiplexed SSH client.
	blob := bytes.Repeat([]byte("sftp-payload-12345\n"), 4000)
	remoteRel := "upload.bin"
	if err := client.SFTPPut(ctx, "mux", remoteRel, bytes.NewReader(blob), 0o640); err != nil {
		t.Fatalf("SFTPPut: %v", err)
	}
	var got bytes.Buffer
	if err := client.SFTPGet(ctx, "mux", remoteRel, &got); err != nil {
		t.Fatalf("SFTPGet: %v", err)
	}
	if !bytes.Equal(got.Bytes(), blob) {
		t.Fatalf("SFTP roundtrip mismatch: got %d, want %d", got.Len(), len(blob))
	}

	// List & Status via IPC.
	list, err := client.List(ctx)
	if err != nil || len(list) != 1 || list[0].Alias != "mux" {
		t.Fatalf("List = %+v, err=%v", list, err)
	}
	st, err := client.Status(ctx, "mux")
	if err != nil || st.State != core.StateConnected {
		t.Fatalf("Status = %+v, err=%v", st, err)
	}

	if err := b.CloseAll(ctx); err != nil {
		t.Fatalf("CloseAll: %v", err)
	}
	stAfter, err := client.Status(ctx, "mux")
	if err != nil || stAfter.State != core.StateDisconnected {
		t.Fatalf("Status after CloseAll = %+v, err=%v", stAfter, err)
	}
}

func TestExpandProxyCommandAndKeepaliveEviction(t *testing.T) {
	got, err := expandProxyCommand("nc -X connect -x proxy:1080 %h %p %% %r", core.HostEntry{
		Alias:    "db",
		HostName: "10.0.0.5",
		Port:     2222,
	}, "deploy")
	if err != nil {
		t.Fatalf("expandProxyCommand: %v", err)
	}
	want := "nc -X connect -x proxy:1080 10.0.0.5 2222 % deploy"
	if got != want {
		t.Fatalf("expandProxyCommand = %q, want %q", got, want)
	}

	// Shell injection rejection tests for ProxyCommand %h and %r.
	unsafeCases := []struct {
		name string
		host core.HostEntry
		user string
	}{
		{"semicolon host", core.HostEntry{Alias: "x", HostName: "10.0.0.1;id"}, "alice"},
		{"subshell host", core.HostEntry{Alias: "x", HostName: "$(whoami)"}, "alice"},
		{"backtick user", core.HostEntry{Alias: "x", HostName: "10.0.0.1"}, "alice`id`"},
		{"pipe user", core.HostEntry{Alias: "x", HostName: "10.0.0.1"}, "alice|sh"},
		{"leading dash host", core.HostEntry{Alias: "x", HostName: "-oProxyCommand=id"}, "alice"},
		{"whitespace host", core.HostEntry{Alias: "x", HostName: "10.0.0.1 evil"}, "alice"},
	}
	for _, tc := range unsafeCases {
		if _, err := expandProxyCommand("nc %h %p %r", tc.host, tc.user); err == nil {
			t.Fatalf("%s: expected error for unsafe token, got nil", tc.name)
		}
		if _, err := dialProxyCommand("nc %h %p %r", tc.host, tc.user); err == nil {
			t.Fatalf("%s: dialProxyCommand must reject unsafe token", tc.name)
		}
	}

	// Verify resolveHop parses user@alias:port even when ResolveHost returns fallback for unknown spec.
	bRes := NewBackend(Options{
		ResolveHost: func(alias string) (core.HostEntry, error) {
			if alias == "bastion" {
				return core.HostEntry{
					Alias:         "bastion",
					HostName:      "192.0.2.10",
					User:          "defaultuser",
					Port:          2222,
					IdentityFiles: []string{"/tmp/bastion_key"},
				}, nil
			}
			// Mimic sshcfg.Loader.Resolve fallback when alias is not in ssh_config.
			return core.HostEntry{Alias: alias, HostName: alias, Port: 22}, nil
		},
	})
	hop, err := bRes.resolveHop("alice@bastion:2022")
	if err != nil {
		t.Fatalf("resolveHop: %v", err)
	}
	if hop.HostName != "192.0.2.10" || hop.User != "alice" || hop.Port != 2022 || len(hop.IdentityFiles) != 1 {
		t.Fatalf("unexpected resolved hop: %+v", hop)
	}

	// Verify keepalive / dropped connection detection evicts the session and closes jump clients.
	srv := startTestSSHServer(t, &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}, "")
	jumpSrv := startTestSSHServer(t, &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}, "")
	kh := filepath.Join(t.TempDir(), "known_hosts")
	b := NewBackend(Options{
		KnownHostsPath:    kh,
		KeepaliveInterval: 30 * time.Millisecond,
		ResolveHost: func(alias string) (core.HostEntry, error) {
			if alias == "j1" {
				return core.HostEntry{Alias: "j1", HostName: jumpSrv.host, User: "u", Port: jumpSrv.port}, nil
			}
			return core.HostEntry{}, fmt.Errorf("not found")
		},
	})
	prompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			return core.AuthResponse{Approved: true}, nil
		},
	}
	host := core.HostEntry{Alias: "drop", HostName: srv.host, User: "u", Port: srv.port, ProxyJump: "j1"}
	if err := b.Connect(context.Background(), host, prompter, nil); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// Force-close active underlying ssh.Client transport to simulate target drop.
	b.mu.RLock()
	sess := b.sessions["drop"]
	b.mu.RUnlock()
	_ = sess.client.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, err := b.Check(context.Background(), host)
		if err == nil && st.State == core.StateDisconnected {
			// Verify jump client was also closed on eviction.
			if _, _, err := sess.jumpClients[0].SendRequest("keepalive@openssh.com", true, nil); err == nil {
				t.Fatalf("expected jump client to be closed when target dropped")
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("session was not evicted after drop")
}

func TestProxyJumpCycleRejected(t *testing.T) {
	hosts := map[string]core.HostEntry{
		"a": {Alias: "a", HostName: "127.0.0.1", User: "u", Port: 22, ProxyJump: "b"},
		"b": {Alias: "b", HostName: "127.0.0.1", User: "u", Port: 22, ProxyJump: "a"},
	}
	b := NewBackend(Options{
		KnownHostsPath: filepath.Join(t.TempDir(), "known_hosts"),
		ResolveHost: func(alias string) (core.HostEntry, error) {
			if h, ok := hosts[alias]; ok {
				return h, nil
			}
			return core.HostEntry{}, fmt.Errorf("not found")
		},
	})
	err := b.Connect(context.Background(), hosts["a"], nil, nil)
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected proxyjump cycle error, got %v", err)
	}
}

func TestLookupSessionMatchesUserAtHostTarget(t *testing.T) {
	b := NewBackend(Options{})
	b.sessions["gpu"] = &activeSession{
		alias: "gpu",
		user:  "gpu",
		host:  core.HostEntry{Alias: "gpu", HostName: "192.168.65.139", User: "gpu", Port: 22},
	}
	for _, query := range []string{"gpu", "gpu@gpu", "gpu@192.168.65.139", "gpu@192.168.65.139:22", "192.168.65.139"} {
		if s, ok := b.lookupSession(query); !ok || s.alias != "gpu" {
			t.Fatalf("lookupSession(%q) = (%v, %v), want gpu", query, s, ok)
		}
	}
	if _, ok := b.lookupSession("root@192.168.65.139"); ok {
		t.Fatal("expected mismatched user root@192.168.65.139 not to match gpu session")
	}
	if _, ok := b.lookupSession("gpu@192.168.65.139:2222"); ok {
		t.Fatal("expected mismatched port 2222 not to match port 22 session")
	}
}

func runLocalShellForTest(command string, ch ssh.Channel) uint32 {
	shPath, err := exec.LookPath("sh")
	if err != nil {
		_, _ = fmt.Fprintf(ch.Stderr(), "sh not found: %v\n", err)
		return 127
	}
	cmd := exec.Command(shPath, "-c", command)
	cmd.Stdin = ch
	cmd.Stdout = ch
	cmd.Stderr = ch.Stderr()
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return uint32(ee.ExitCode())
		}
		return 1
	}
	return 0
}

func TestBuildExecCommandSemantics(t *testing.T) {
	// 1. Empty command + args -> interactive shell
	if cmd, shell := buildExecCommand(ipc.ExecRequest{}); !shell || cmd != "" {
		t.Fatalf("empty request: got (%q, %v), want (\"\", true)", cmd, shell)
	}

	// 2. RawCommand preserves leading/trailing spaces and multiline without TrimSpace
	raw := "  line1\n  line2  "
	if cmd, shell := buildExecCommand(ipc.ExecRequest{Command: raw, RawCommand: true}); shell || cmd != raw {
		t.Fatalf("RawCommand: got (%q, %v), want (%q, false)", cmd, shell, raw)
	}

	// 3. Historical single raw string (len(Args)==0 && Command!="") also preserved verbatim
	if cmd, shell := buildExecCommand(ipc.ExecRequest{Command: "  uname -a  "}); shell || cmd != "  uname -a  " {
		t.Fatalf("single command: got (%q, %v)", cmd, shell)
	}

	// 4. Argv mode strictly POSIX-single-quotes every token including empty string ""
	cmd, shell := buildExecCommand(ipc.ExecRequest{
		Command: "printf",
		Args:    []string{`[%s]\n`, "", "a'b", "$HOME", `a "b" c`},
	})
	if shell {
		t.Fatalf("argv mode must not open interactive shell")
	}
	want := `'printf' '[%s]\n' '' 'a'\''b' '$HOME' 'a "b" c'`
	if cmd != want {
		t.Fatalf("buildExecCommand argv = %q, want %q", cmd, want)
	}
}

func TestRealShellExecMatrixAndScriptStreaming(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("POSIX sh not available")
	}

	srv := startTestSSHServer(t, &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}, "")

	kh := filepath.Join(t.TempDir(), "known_hosts")
	ep := testIPCEndpoint(t)
	b := NewBackend(Options{KnownHostsPath: kh, Endpoint: ep})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := b.StartServer(ctx); err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer b.StopServer()

	prompter := &mockPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			return core.AuthResponse{Approved: true}, nil
		},
	}
	host := core.HostEntry{Alias: "shbox", HostName: srv.host, User: "ops", Port: srv.port}
	if err := b.Connect(ctx, host, prompter, nil); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer b.CloseAll(ctx)

	client := ipc.NewClient(ep)

	// Matrix 1: Argv mode (bash -c, empty "", spaces, nested quotes, $VAR, special chars)
	if _, err := exec.LookPath("bash"); err == nil {
		var out bytes.Buffer
		code, err := client.Exec(ctx, ipc.ExecRequest{
			Host:    "shbox",
			Command: "bash",
			Args:    []string{"-c", `echo "a b"`},
			Stdout:  &out,
		})
		if err != nil || code != 0 || out.String() != "a b\n" {
			t.Fatalf("bash -c failed: code=%d err=%v out=%q", code, err, out.String())
		}
	}

	t.Run("argv_empty_quotes_spaces_vars", func(t *testing.T) {
		var out bytes.Buffer
		code, err := client.Exec(ctx, ipc.ExecRequest{
			Host:    "shbox",
			Command: "printf",
			Args:    []string{"[%s]\n", "", "a'b", "/tmp/my dir", "$NO_EXPAND", "`notcmd`", "a|b>c;d&e*?(f)\\#~\nend"},
			Stdout:  &out,
		})
		want := "[]\n[a'b]\n[/tmp/my dir]\n[$NO_EXPAND]\n[`notcmd`]\n[a|b>c;d&e*?(f)\\#~\nend]\n"
		if err != nil || code != 0 || out.String() != want {
			t.Fatalf("argv matrix: code=%d err=%v\ngot:  %q\nwant: %q", code, err, out.String(), want)
		}
	})

	t.Run("argv_awk_print_first_column", func(t *testing.T) {
		if _, err := exec.LookPath("awk"); err != nil {
			t.Skip("awk not installed")
		}
		var out bytes.Buffer
		code, err := client.Exec(ctx, ipc.ExecRequest{
			Host:    "shbox",
			Command: "awk",
			Args:    []string{`{print $1}`},
			Stdin:   strings.NewReader("alpha beta\ngamma delta\n"),
			Stdout:  &out,
		})
		if err != nil || code != 0 || out.String() != "alpha\ngamma\n" {
			t.Fatalf("awk argv failed: code=%d err=%v out=%q", code, err, out.String())
		}
	})

	t.Run("raw_shell_pipe_redirect_vars_multiline", func(t *testing.T) {
		tmpOut := filepath.Join(t.TempDir(), "redir.txt")
		rawScript := fmt.Sprintf("  FOO=hello_world\nprintf '%%s\\n' \"$FOO\" | tr a-z A-Z > %q\ncat %q  ", tmpOut, tmpOut)
		var out bytes.Buffer
		code, err := client.Exec(ctx, ipc.ExecRequest{
			Host:       "shbox",
			Command:    rawScript,
			RawCommand: true,
			Stdout:     &out,
		})
		if err != nil || code != 0 || out.String() != "HELLO_WORLD\n" {
			t.Fatalf("raw multiline failed: code=%d err=%v out=%q", code, err, out.String())
		}
	})

	t.Run("script_bash_s_streaming_args_stderr_exitcode", func(t *testing.T) {
		if _, err := exec.LookPath("bash"); err != nil {
			t.Skip("bash not installed")
		}
		var out, errBuf bytes.Buffer
		script := "echo \"args:$1|$2\"\necho \"err-line\" >&2\nexit 17\n"
		code, err := client.Exec(ctx, ipc.ExecRequest{
			Host:       "shbox",
			Command:    "bash -s -- 'first arg' ''",
			RawCommand: true,
			Stdin:      strings.NewReader(script),
			Stdout:     &out,
			Stderr:     &errBuf,
		})
		if err != nil || code != 17 || out.String() != "args:first arg|\n" || errBuf.String() != "err-line\n" {
			t.Fatalf("script bash -s failed: code=%d err=%v out=%q stderr=%q", code, err, out.String(), errBuf.String())
		}
	})

	t.Run("script_python3_streaming", func(t *testing.T) {
		shPath, err := exec.LookPath("sh")
		if err != nil {
			t.Skip("POSIX sh not installed")
		}
		if exec.Command(shPath, "-c", "python3 --version").Run() != nil {
			t.Skip("working python3 not installed")
		}
		var out, errBuf bytes.Buffer
		script := "import sys\nif hasattr(sys.stdout, 'reconfigure'):\n    sys.stdout.reconfigure(encoding='utf-8', newline='\\n')\nprint('|'.join(sys.argv[1:]))\nprint(sys.stdin.isatty())\n"
		code, err := client.Exec(ctx, ipc.ExecRequest{
			Host:       "shbox",
			Command:    "PYTHONUTF8=1 PYTHONIOENCODING=utf-8 python3 - '你好' 'two words'",
			RawCommand: true,
			Stdin:      strings.NewReader(script),
			Stdout:     &out,
			Stderr:     &errBuf,
		})
		if err != nil || code != 0 || out.String() != "你好|two words\nFalse\n" {
			t.Fatalf("script python3 failed: code=%d err=%v out=%q stderr=%q", code, err, out.String(), errBuf.String())
		}
	})

	t.Run("script_large_output_and_concurrent_and_cancel_after_stdin_eof", func(t *testing.T) {
		// Large output >= 1MB
		var bigOut bytes.Buffer
		code, err := client.Exec(ctx, ipc.ExecRequest{
			Host:       "shbox",
			Command:    "sh -s",
			RawCommand: true,
			Stdin:      strings.NewReader("head -c 1048576 /dev/zero | tr '\\0' 'X'\n"),
			Stdout:     &bigOut,
		})
		if err != nil || code != 0 || bigOut.Len() != 1048576 {
			t.Fatalf("large script output: code=%d err=%v len=%d", code, err, bigOut.Len())
		}

		// Cancel after stdin EOF
		cancelCtx, cxl := context.WithTimeout(ctx, 150*time.Millisecond)
		defer cxl()
		start := time.Now()
		code, err = client.Exec(cancelCtx, ipc.ExecRequest{
			Host:       "shbox",
			Command:    "sh -s",
			RawCommand: true,
			Stdin:      strings.NewReader("sleep 10\n"),
		})
		if err == nil || time.Since(start) > 2*time.Second {
			t.Fatalf("cancel after stdin EOF failed: code=%d err=%v elapsed=%v", code, err, time.Since(start))
		}

		// Concurrent script executions
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for i := 0; i < 8; i++ {
			i := i
			wg.Add(1)
			go func() {
				defer wg.Done()
				var out bytes.Buffer
				c, e := client.Exec(ctx, ipc.ExecRequest{
					Host:       "shbox",
					Command:    fmt.Sprintf("sh -s -- 'w-%d'", i),
					RawCommand: true,
					Stdin:      strings.NewReader("printf '%s' \"$1\"\n"),
					Stdout:     &out,
				})
				want := fmt.Sprintf("w-%d", i)
				if e != nil || c != 0 || out.String() != want {
					errs <- fmt.Errorf("worker %d: code=%d err=%v out=%q", i, c, e, out.String())
				}
			}()
		}
		wg.Wait()
		close(errs)
		for e := range errs {
			t.Fatal(e)
		}
	})
}

func TestHostKeyAlgorithmPrioritizationFromKnownHosts(t *testing.T) {
	// Simulate a standard Linux sshd offering ECDSA + RSA + Ed25519 host keys simultaneously.
	// Note x/crypto/ssh's default HostKeyAlgorithms requests ecdsa-sha2-nistp256 BEFORE ssh-ed25519,
	// whereas OpenSSH stores ssh-ed25519 first in known_hosts.
	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	ecdsaSigner, err := ssh.NewSignerFromKey(ecdsaPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey(ecdsa): %v", err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey(rsa): %v", err)
	}
	_, edSigner := generateED25519Key(t)

	cfg := &ssh.ServerConfig{
		NoClientAuth: true,
	}
	cfg.AddHostKey(ecdsaSigner)
	cfg.AddHostKey(rsaSigner)
	cfg.AddHostKey(edSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	hostStr, portStr, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portStr)
	srv := &testSSHServer{addr: ln.Addr().String(), host: hostStr, port: portNum, ln: ln}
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

	entry := core.HostEntry{Alias: "multikey", HostName: srv.host, User: "u", Port: srv.port}
	norm := knownhosts.Normalize(srv.addr)

	cases := []struct {
		name string
		line string
	}{
		{
			name: "ed25519_only_in_known_hosts",
			line: knownhosts.Line([]string{norm}, edSigner.PublicKey()),
		},
		{
			name: "rsa_only_in_known_hosts",
			line: knownhosts.Line([]string{norm}, rsaSigner.PublicKey()),
		},
		{
			name: "ecdsa_only_in_known_hosts",
			line: knownhosts.Line([]string{norm}, ecdsaSigner.PublicKey()),
		},
		{
			name: "hashed_ed25519_in_known_hosts",
			line: knownhosts.Line([]string{knownhosts.HashHostname(norm)}, edSigner.PublicKey()),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kh := filepath.Join(t.TempDir(), "known_hosts")
			if err := os.WriteFile(kh, []byte(tc.line+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			b := NewBackend(Options{KnownHostsPath: kh})
			// No prompter needed because the host key is already trusted.
			if err := b.Connect(context.Background(), entry, nil, nil); err != nil {
				t.Fatalf("Connect with %s failed: %v", tc.name, err)
			}
			_ = b.CloseAll(context.Background())
		})
	}

	t.Run("genuine_mismatch_still_rejected_with_remediation", func(t *testing.T) {
		_, wrongEdSigner := generateED25519Key(t)
		kh := filepath.Join(t.TempDir(), "known_hosts")
		line := knownhosts.Line([]string{norm}, wrongEdSigner.PublicKey()) + "\n"
		if err := os.WriteFile(kh, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		b := NewBackend(Options{KnownHostsPath: kh})
		prompter := &mockPrompter{
			handler: func(req core.AuthRequest) (core.AuthResponse, error) {
				return core.AuthResponse{Approved: true}, nil
			},
		}
		err := b.Connect(context.Background(), entry, prompter, nil)
		if err == nil {
			t.Fatal("expected mismatch error for wrong ed25519 key")
		}
		msg := err.Error()
		if !strings.Contains(msg, "host key mismatch") || !strings.Contains(msg, "ssh-keygen -R") || !strings.Contains(msg, "known_hosts:1") {
			t.Fatalf("unexpected mismatch message: %q", msg)
		}
		for _, r := range prompter.requests() {
			if r.Kind == core.AuthHostKeyConfirm {
				t.Fatal("must never prompt AuthHostKeyConfirm on genuine mismatch")
			}
		}
	})
}

func TestDefaultIdentityFilesForOS(t *testing.T) {
	win := defaultIdentityFilesForOS("windows", `C:\Users\Fallback`, `C:\Users\Alice`, `D:\Home\Alice`)
	wantWin := []string{
		`C:\Users\Alice\.ssh\id_ed25519`,
		`C:\Users\Alice\.ssh\id_ecdsa`,
		`C:\Users\Alice\.ssh\id_rsa`,
		`C:\Users\Alice\.ssh\id_ed25519_sk`,
		`C:\Users\Alice\.ssh\id_ecdsa_sk`,
		`D:\Home\Alice\.ssh\id_ed25519`,
		`D:\Home\Alice\.ssh\id_ecdsa`,
		`D:\Home\Alice\.ssh\id_rsa`,
		`D:\Home\Alice\.ssh\id_ed25519_sk`,
		`D:\Home\Alice\.ssh\id_ecdsa_sk`,
	}
	if !reflect.DeepEqual(win, wantWin) {
		t.Fatalf("windows defaultIdentityFilesForOS = %v, want %v", win, wantWin)
	}

	// Deduplicate when HOME matches USERPROFILE case-insensitively.
	winDedup := defaultIdentityFilesForOS("windows", `C:\Users\Alice`, `C:\Users\Alice`, `c:\users\alice\`)
	if len(winDedup) != 5 {
		t.Fatalf("expected 5 deduplicated windows paths, got %d: %v", len(winDedup), winDedup)
	}

	unix := defaultIdentityFilesForOS("darwin", "/Users/alice", "", "/Users/other")
	wantUnix := []string{
		"/Users/alice/.ssh/id_ed25519",
		"/Users/alice/.ssh/id_ecdsa",
		"/Users/alice/.ssh/id_rsa",
		"/Users/alice/.ssh/id_ed25519_sk",
		"/Users/alice/.ssh/id_ecdsa_sk",
	}
	if !reflect.DeepEqual(unix, wantUnix) {
		t.Fatalf("unix defaultIdentityFilesForOS = %v, want %v", unix, wantUnix)
	}
}

func TestGomuxResilientKeyAuthAndDiagnostics(t *testing.T) {
	priv, signer := generateED25519Key(t)
	pubAuth := signer.PublicKey()
	privBlock, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	privPEM := pem.EncodeToMemory(privBlock)
	pubAuthorized := ssh.MarshalAuthorizedKey(pubAuth)

	_, otherSigner := generateED25519Key(t)

	// Server accepts ONLY pubAuth and rejects password auth (publickey only).
	srv := startTestSSHServer(t, &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), pubAuth.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("rejected key")
		},
	}, "")

	norm := knownhosts.Normalize(srv.addr)
	writeKH := func(t *testing.T) string {
		t.Helper()
		kh := filepath.Join(t.TempDir(), "known_hosts")
		line := knownhosts.Line([]string{norm}, srv.hostKey.PublicKey()) + "\n"
		if err := os.WriteFile(kh, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		return kh
	}

	// 1. Missing explicit key still falls back to default ~/.ssh/id_ed25519 and succeeds!
	t.Run("missing_explicit_falls_back_to_default_key", func(t *testing.T) {
		tmpHome := t.TempDir()
		t.Setenv("HOME", tmpHome)
		t.Setenv("USERPROFILE", tmpHome)
		t.Setenv("SSH_AUTH_SOCK", "")

		sshDir := filepath.Join(tmpHome, ".ssh")
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sshDir, "id_ed25519"), privPEM, 0o600); err != nil {
			t.Fatal(err)
		}

		b := NewBackend(Options{KnownHostsPath: writeKH(t)})
		host := core.HostEntry{
			Alias:         "fallback-ok",
			HostName:      srv.host,
			User:          "alice",
			Port:          srv.port,
			IdentityFiles: []string{filepath.Join(tmpHome, "nonexistent_key")},
		}
		if err := b.Connect(context.Background(), host, nil, nil); err != nil {
			t.Fatalf("expected fallback to default key to succeed, got: %v", err)
		}
		_ = b.CloseAll(context.Background())
	})

	// 2. Explicit .pub key seamlessly loads corresponding private key if present.
	t.Run("explicit_pub_resolves_sibling_private_key", func(t *testing.T) {
		tmpHome := t.TempDir()
		t.Setenv("HOME", tmpHome)
		t.Setenv("USERPROFILE", tmpHome)
		t.Setenv("SSH_AUTH_SOCK", "")

		keyDir := t.TempDir()
		privPath := filepath.Join(keyDir, "my_key")
		pubPath := privPath + ".pub"
		if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pubPath, pubAuthorized, 0o644); err != nil {
			t.Fatal(err)
		}

		b := NewBackend(Options{KnownHostsPath: writeKH(t)})
		host := core.HostEntry{
			Alias:         "pub-resolve",
			HostName:      srv.host,
			User:          "alice",
			Port:          srv.port,
			IdentityFiles: []string{pubPath},
		}
		if err := b.Connect(context.Background(), host, nil, nil); err != nil {
			t.Fatalf("expected .pub sibling private key load to succeed, got: %v", err)
		}
		_ = b.CloseAll(context.Background())
	})

	// 3. Diagnostic cases on auth failure.
	diagCases := []struct {
		name     string
		setup    func(t *testing.T, home string) (keys []string, prompter core.AuthPrompter)
		wantSubs []string
	}{
		{
			name: "missing_explicit_key",
			setup: func(t *testing.T, home string) ([]string, core.AuthPrompter) {
				return []string{filepath.Join(home, "missing_id")}, nil
			},
			wantSubs: []string{"SSH 密钥加载失败", "私钥文件不存在:"},
		},
		{
			name: "pub_without_private_key",
			setup: func(t *testing.T, home string) ([]string, core.AuthPrompter) {
				pubOnly := filepath.Join(home, "only.pub")
				_ = os.WriteFile(pubOnly, pubAuthorized, 0o644)
				return []string{pubOnly}, nil
			},
			wantSubs: []string{"SSH 密钥加载失败", "配置了公钥文件(.pub)"},
		},
		{
			name: "putty_ppk_rejected",
			setup: func(t *testing.T, home string) ([]string, core.AuthPrompter) {
				ppk := filepath.Join(home, "legacy.ppk")
				_ = os.WriteFile(ppk, []byte("PuTTY-User-Key-File-2: ssh-rsa\n"), 0o600)
				return []string{ppk}, nil
			},
			wantSubs: []string{"SSH 密钥加载失败", "不支持 PuTTY .ppk 格式私钥"},
		},
		{
			name: "passphrase_wrong_or_canceled",
			setup: func(t *testing.T, home string) ([]string, core.AuthPrompter) {
				encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte("real-pass"))
				if err != nil {
					t.Fatal(err)
				}
				encPath := filepath.Join(home, "enc_id")
				_ = os.WriteFile(encPath, pem.EncodeToMemory(encBlock), 0o600)
				return []string{encPath}, &mockPrompter{
					handler: func(req core.AuthRequest) (core.AuthResponse, error) {
						return core.AuthResponse{Approved: false}, nil
					},
				}
			},
			wantSubs: []string{"SSH 密钥加载失败", "私钥口令错误或已取消:"},
		},
		{
			name: "corrupt_key_parse_error",
			setup: func(t *testing.T, home string) ([]string, core.AuthPrompter) {
				bad := filepath.Join(home, "bad_id")
				_ = os.WriteFile(bad, []byte("not-a-valid-openssh-key"), 0o600)
				return []string{bad}, nil
			},
			wantSubs: []string{"SSH 密钥加载失败", "私钥加载失败:"},
		},
		{
			name: "zero_signers_available",
			setup: func(t *testing.T, home string) ([]string, core.AuthPrompter) {
				return nil, nil
			},
			wantSubs: []string{"未找到可用 SSH 私钥", "原始错误:"},
		},
		{
			name: "rejected_signers_count_and_user",
			setup: func(t *testing.T, home string) ([]string, core.AuthPrompter) {
				_, wrongPriv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				_ = otherSigner
				wb, err := ssh.MarshalPrivateKey(wrongPriv, "wrong")
				if err != nil {
					t.Fatal(err)
				}
				wrongPath := filepath.Join(home, "wrong_id")
				_ = os.WriteFile(wrongPath, pem.EncodeToMemory(wb), 0o600)
				return []string{wrongPath}, nil
			},
			wantSubs: []string{"已尝试 1 个私钥均被服务端拒绝", "用户名 alice", "原始错误:"},
		},
	}

	for _, tc := range diagCases {
		t.Run(tc.name, func(t *testing.T) {
			tmpHome := t.TempDir()
			t.Setenv("HOME", tmpHome)
			t.Setenv("USERPROFILE", tmpHome)
			t.Setenv("SSH_AUTH_SOCK", "")

			keys, prompter := tc.setup(t, tmpHome)
			b := NewBackend(Options{KnownHostsPath: writeKH(t)})
			host := core.HostEntry{
				Alias:         "diag-" + tc.name,
				HostName:      srv.host,
				User:          "alice",
				Port:          srv.port,
				IdentityFiles: keys,
			}
			err := b.Connect(context.Background(), host, prompter, nil)
			if err == nil {
				_ = b.CloseAll(context.Background())
				t.Fatal("expected auth error, got nil")
			}
			for _, sub := range tc.wantSubs {
				if !strings.Contains(err.Error(), sub) {
					t.Fatalf("error %q missing expected diagnostic %q", err.Error(), sub)
				}
			}
		})
	}

	t.Run("context_canceled_during_passphrase_prompt_preserves_canceled", func(t *testing.T) {
		tmpHome := t.TempDir()
		t.Setenv("HOME", tmpHome)
		t.Setenv("USERPROFILE", tmpHome)
		t.Setenv("SSH_AUTH_SOCK", "")

		encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte("real-pass"))
		if err != nil {
			t.Fatal(err)
		}
		encPath := filepath.Join(tmpHome, "enc_cancel_id")
		if err := os.WriteFile(encPath, pem.EncodeToMemory(encBlock), 0o600); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		prompter := &mockPrompter{
			handler: func(req core.AuthRequest) (core.AuthResponse, error) {
				cancel()
				return core.AuthResponse{Approved: false}, ctx.Err()
			},
		}

		b := NewBackend(Options{KnownHostsPath: writeKH(t)})
		host := core.HostEntry{
			Alias:         "cancel-passphrase",
			HostName:      srv.host,
			User:          "alice",
			Port:          srv.port,
			IdentityFiles: []string{encPath},
		}
		connErr := b.Connect(ctx, host, prompter, nil)
		if !errors.Is(connErr, context.Canceled) {
			t.Fatalf("expected errors.Is(err, context.Canceled) to be true, got %v", connErr)
		}
	})
}
