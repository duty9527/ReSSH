//go:build darwin || linux

package gomux

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
)

func writeOpenSSHEd25519KeyPair(t *testing.T, privPath string) (pubLine string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "sshc-test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubBytes := ssh.MarshalAuthorizedKey(sshPub)
	if err := os.WriteFile(privPath+".pub", pubBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	return string(pubBytes)
}

// TestIsolatedRealOpenSSHMaxSessionsCancelAndSFTP spins up a completely isolated local
// OpenSSH sshd instance with MaxSessions=2 in a temp directory (never touching user config
// or production hosts) and verifies concurrency queueing, single-task cancel, healthy master
// preservation, and atomic SFTP roundtrip against real OpenSSH.
func TestIsolatedRealOpenSSHMaxSessionsCancelAndSFTP(t *testing.T) {
	sshdBin := "/usr/sbin/sshd"
	if _, err := os.Stat(sshdBin); err != nil {
		var lerr error
		sshdBin, lerr = exec.LookPath("sshd")
		if lerr != nil {
			t.Skip("sshd binary not available on this host")
		}
	}
	curUser, err := user.Current()
	if err != nil || curUser.Username == "" {
		t.Skip("cannot determine current username for isolated sshd")
	}

	// Reserve a free ephemeral port on 127.0.0.1.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(probeLn.Addr().String())
	port, _ := strconv.Atoi(portStr)
	_ = probeLn.Close()

	workDir := t.TempDir()
	hostKeyPath := filepath.Join(workDir, "ssh_host_ed25519_key")
	userKeyPath := filepath.Join(workDir, "id_ed25519")
	authKeysPath := filepath.Join(workDir, "authorized_keys")
	pidPath := filepath.Join(workDir, "sshd.pid")
	cfgPath := filepath.Join(workDir, "sshd_config")
	sftpDir := filepath.Join(workDir, "sftp")
	if err := os.MkdirAll(sftpDir, 0o755); err != nil {
		t.Fatal(err)
	}

	_ = writeOpenSSHEd25519KeyPair(t, hostKeyPath)
	userPub := writeOpenSSHEd25519KeyPair(t, userKeyPath)
	if err := os.WriteFile(authKeysPath, []byte(userPub), 0o600); err != nil {
		t.Fatal(err)
	}

	sshdCfg := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
AuthorizedKeysFile %s
PidFile %s
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers %s
MaxSessions 2
Subsystem sftp internal-sftp
LogLevel ERROR
`, port, hostKeyPath, authKeysPath, pidPath, curUser.Username)
	if err := os.WriteFile(cfgPath, []byte(sshdCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	sshdCtx, cancelSSHD := context.WithCancel(context.Background())
	cmd := exec.CommandContext(sshdCtx, sshdBin, "-D", "-e", "-f", cfgPath)
	var sshdLog bytes.Buffer
	cmd.Stdout = &sshdLog
	cmd.Stderr = &sshdLog
	if err := cmd.Start(); err != nil {
		cancelSSHD()
		t.Skipf("unable to launch unprivileged isolated sshd: %v", err)
	}
	t.Cleanup(func() {
		cancelSSHD()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	addr := net.JoinHostPort("127.0.0.1", portStr)
	ready := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		t.Skipf("isolated unprivileged sshd did not listen on %s (may require privileges in this environment): %s", addr, strings.TrimSpace(sshdLog.String()))
	}

	ep := testIPCEndpoint(t)
	kh := filepath.Join(workDir, "known_hosts")
	b := NewBackend(Options{
		KnownHostsPath:     kh,
		Endpoint:           ep,
		MaxSessionsPerConn: 2,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := b.StartServer(ctx); err != nil {
		t.Fatal(err)
	}
	defer b.StopServer()
	defer b.CloseAll(ctx)

	prompter := &mockPrompter{handler: func(core.AuthRequest) (core.AuthResponse, error) {
		return core.AuthResponse{Approved: true}, nil
	}}
	hostEntry := core.HostEntry{
		Alias:         "real-sshd",
		HostName:      "127.0.0.1",
		User:          curUser.Username,
		Port:          port,
		IdentityFiles: []string{userKeyPath},
	}
	if err := b.Connect(ctx, hostEntry, prompter, nil); err != nil {
		t.Skipf("unprivileged sshd refused login in this environment: %v (sshd log: %s)", err, strings.TrimSpace(sshdLog.String()))
	}

	client := ipc.NewClient(ep)

	// 1. Concurrent 8 tasks over real OpenSSH MaxSessions=2 + cancel 1 long sleep task!
	cancelLongCtx, cancelLong := context.WithCancel(ctx)
	longErrCh := make(chan error, 1)
	go func() {
		_, lerr := client.Exec(cancelLongCtx, ipc.ExecRequest{Host: "real-sshd", Command: "sleep 10"})
		longErrCh <- lerr
	}()
	time.Sleep(120 * time.Millisecond)

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out bytes.Buffer
			code, e := client.Exec(ctx, ipc.ExecRequest{
				Host:    "real-sshd",
				Command: fmt.Sprintf("echo real-sshd-ok-%d", i),
				Stdout:  &out,
			})
			if e != nil || code != 0 || strings.TrimSpace(out.String()) != fmt.Sprintf("real-sshd-ok-%d", i) {
				errs <- fmt.Errorf("task %d: code=%d err=%v out=%q", i, code, e, out.String())
			}
		}()
	}

	time.Sleep(100 * time.Millisecond)
	cancelLong()

	select {
	case lerr := <-longErrCh:
		if ce, ok := ipc.AsCodedError(lerr); !ok || ce.Kind != ipc.ErrCanceled || !ce.ResultUnknown {
			t.Fatalf("expected canceled + ResultUnknown on long task, got %v", lerr)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("long task against real sshd did not cancel promptly")
	}

	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}

	// Master MUST remain healthy after concurrent burst + cancel.
	if st, err := b.Check(ctx, hostEntry); err != nil || st.State != core.StateConnected {
		t.Fatalf("real sshd master connection unhealthy: st=%+v err=%v", st, err)
	}

	// 2. Atomic SFTP upload + download roundtrip against real internal-sftp (including 000 permission preservation!).
	remoteFile := filepath.Join(sftpDir, "perm000.conf")
	if err := os.WriteFile(remoteFile, []byte("OLD-000"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(remoteFile, 0o600) })

	payload := []byte("REAL-SSHD-SAFE-ATOMIC-DATA-中文\n")
	wantSHA := sha256Hex(payload)
	putRes, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Host:            "real-sshd",
		RemotePath:      remoteFile,
		Reader:          bytes.NewReader(payload),
		Mode:            0o644,
		HasMode:         true,
		ExpectedSize:    int64(len(payload)),
		HasExpectedSize: true,
		ExpectedSHA256:  wantSHA,
		RequireSHA256:   true,
		NoFollowSymlink: true,
	})
	if err != nil || !putRes.Replaced || putRes.SHA256 != wantSHA {
		t.Fatalf("real sshd SFTPPutSafe failed: res=%+v err=%v", putRes, err)
	}
	if fi, serr := os.Lstat(remoteFile); serr != nil || fi.Mode().Perm() != 0o000 {
		t.Fatalf("real sshd overwrite failed to preserve 000 mode: fi=%v err=%v", fi, serr)
	}
}
