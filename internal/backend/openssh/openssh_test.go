package openssh

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ssh-continue/internal/core"
	"ssh-continue/internal/cred"
)

type recordingPrompter struct {
	mu      sync.Mutex
	prompts []core.AuthRequest
	notices []recordedNotice
	handler func(req core.AuthRequest) (core.AuthResponse, error)
}

type recordedNotice struct {
	alias   string
	kind    core.AuthKind
	message string
	url     string
}

func (p *recordingPrompter) Prompt(_ context.Context, req core.AuthRequest) (core.AuthResponse, error) {
	p.mu.Lock()
	p.prompts = append(p.prompts, req)
	fn := p.handler
	p.mu.Unlock()
	if fn == nil {
		return core.AuthResponse{Approved: false}, nil
	}
	return fn(req)
}

func (p *recordingPrompter) Notify(hostAlias string, kind core.AuthKind, message string, url string) {
	p.mu.Lock()
	p.notices = append(p.notices, recordedNotice{
		alias:   hostAlias,
		kind:    kind,
		message: message,
		url:     url,
	})
	p.mu.Unlock()
}

func TestClassifyPrompt(t *testing.T) {
	cases := []struct {
		name       string
		prompt     string
		promptType string
		want       core.AuthKind
	}{
		{
			name:       "fido2 touch notice via SSH_ASKPASS_PROMPT=none",
			prompt:     "Confirm user presence for key ED25519-SK SHA256:abcdef",
			promptType: "none",
			want:       core.AuthNotice,
		},
		{
			name:       "hostkey confirm via SSH_ASKPASS_PROMPT=confirm",
			prompt:     "The authenticity of host '10.0.0.1' can't be established.",
			promptType: "confirm",
			want:       core.AuthHostKeyConfirm,
		},
		{
			name:       "hostkey confirm via continue connecting text",
			prompt:     "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
			promptType: "",
			want:       core.AuthHostKeyConfirm,
		},
		{
			name:       "private key passphrase",
			prompt:     "Enter passphrase for key '/home/alice/.ssh/id_ed25519': ",
			promptType: "",
			want:       core.AuthPassphrase,
		},
		{
			name:       "verification code OTP",
			prompt:     "Verification code: ",
			promptType: "",
			want:       core.AuthOTP,
		},
		{
			name:       "duo passcode prompt",
			prompt:     "Duo two-factor login for alice\nPasscode or option (1-2): ",
			promptType: "",
			want:       core.AuthOTP,
		},
		{
			name:       "one-time password classified as OTP before password",
			prompt:     "One-time password: ",
			promptType: "",
			want:       core.AuthOTP,
		},
		{
			name:       "enter OTP word boundary",
			prompt:     "Enter OTP: ",
			promptType: "",
			want:       core.AuthOTP,
		},
		{
			name:       "standard OpenSSH password even when hostname contains duo or otp",
			prompt:     "alice@duo-otp-gateway.example.com's password: ",
			promptType: "",
			want:       core.AuthPassword,
		},
		{
			name:       "generic PAM password",
			prompt:     "Password: ",
			promptType: "",
			want:       core.AuthPassword,
		},
		{
			name:       "hostname hotspot does not false-positive OTP",
			prompt:     "hotspot-login challenge: ",
			promptType: "",
			want:       core.AuthKeyboardInteractive,
		},
		{
			name:       "fallback keyboard interactive",
			prompt:     "Challenge response [hardware-pin]: ",
			promptType: "",
			want:       core.AuthKeyboardInteractive,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyPrompt(tc.prompt, tc.promptType)
			if got != tc.want {
				t.Fatalf("ClassifyPrompt(%q, %q) = %q, want %q", tc.prompt, tc.promptType, got, tc.want)
			}
		})
	}
}

func TestExtractSSOURL(t *testing.T) {
	cases := []struct {
		line string
		want string
	}{
		{
			line: "Authenticate at https://sso.corp.example.com/login?device_code=ABCD-1234 to continue.",
			want: "https://sso.corp.example.com/login?device_code=ABCD-1234",
		},
		{
			line: "Open browser (http://127.0.0.1:54321/auth/callback?state=xyz).",
			want: "http://127.0.0.1:54321/auth/callback?state=xyz",
		},
		{
			line: "Visit <https://idp.example.org/oidc/authorize?id=99>",
			want: "https://idp.example.org/oidc/authorize?id=99",
		},
		{
			line: "debug1: Authentications that can continue: publickey,keyboard-interactive",
			want: "",
		},
	}

	for _, tc := range cases {
		if got := ExtractSSOURL(tc.line); got != tc.want {
			t.Errorf("ExtractSSOURL(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestControlPathLengthSegmentationAndHonoringExplicit(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	b := NewBackend(Options{})

	// 1. Honor explicit ControlPath when set and not "none".
	explicitHost := core.HostEntry{
		Alias:       "custom-cp",
		HostName:    "10.0.0.10",
		User:        "ops",
		ControlPath: "~/.ssh/custom_cm/my_sock",
	}
	cpExplicit, err := b.ControlPath(explicitHost)
	if err != nil {
		t.Fatalf("ControlPath(explicit) error: %v", err)
	}
	wantExplicit := filepath.Join(tmpHome, ".ssh", "custom_cm", "my_sock")
	if cpExplicit != wantExplicit {
		t.Fatalf("ControlPath(explicit) = %q, want %q", cpExplicit, wantExplicit)
	}

	// 2. Allocate short hashed socket under ~/.ssh/cm when ControlPath is unset or "none".
	hostAlice := core.HostEntry{
		Alias:       "srv-a",
		HostName:    "very-long-internal-service-hostname.region-1.production.corp.example.com",
		User:        "alice",
		Port:        22,
		ControlPath: "none",
	}
	hostBob := core.HostEntry{
		Alias:    "srv-b",
		HostName: "very-long-internal-service-hostname.region-1.production.corp.example.com",
		User:     "bob",
		Port:     22,
	}
	hostAlicePort2222 := core.HostEntry{
		Alias:    "srv-a-2222",
		HostName: "very-long-internal-service-hostname.region-1.production.corp.example.com",
		User:     "alice",
		Port:     2222,
	}

	cpAlice, err := b.ControlPath(hostAlice)
	if err != nil {
		t.Fatalf("ControlPath(alice) error: %v", err)
	}
	cpBob, err := b.ControlPath(hostBob)
	if err != nil {
		t.Fatalf("ControlPath(bob) error: %v", err)
	}
	cpAlice2222, err := b.ControlPath(hostAlicePort2222)
	if err != nil {
		t.Fatalf("ControlPath(alice:2222) error: %v", err)
	}

	if len(cpAlice) >= 104 {
		t.Fatalf("ControlPath length %d >= 104 bytes: %q", len(cpAlice), cpAlice)
	}
	if !strings.HasPrefix(filepath.Base(cpAlice), "sc-") || len(filepath.Base(cpAlice)) != 19 {
		t.Fatalf("unexpected hashed socket filename: %q", filepath.Base(cpAlice))
	}
	if cpAlice == cpBob {
		t.Fatalf("different users collided on ControlPath: %q", cpAlice)
	}
	if cpAlice == cpAlice2222 {
		t.Fatalf("different ports collided on ControlPath: %q", cpAlice)
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Dir(cpAlice))
		if err != nil {
			t.Fatalf("stat cm dir: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o700 {
			t.Fatalf("cm dir permissions = %#o, want 0700", perm)
		}
	}

	// 3. Pathological >110-byte ControlDir still stays strictly < 104 bytes via short fallback dir.
	longDir := filepath.Join(tmpHome, strings.Repeat("deep-directory-segment-", 6), "cm")
	bLong := NewBackend(Options{ControlDir: longDir})
	cpFallback, err := bLong.ControlPath(hostAlice)
	if err != nil {
		t.Fatalf("ControlPath(longDir) error: %v", err)
	}
	if len(cpFallback) >= 104 {
		t.Fatalf("fallback ControlPath length %d >= 104: %q", len(cpFallback), cpFallback)
	}
}

func TestAskpassIPCRoundtripTokenRejectionAndCredPersistence(t *testing.T) {
	creds := cred.NewMemoryStore()
	// Pre-populate TOTP secret to verify automatic RFC 6238 code generation on OTP prompt.
	const rfcSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if err := creds.Set("prod-bastion", core.CredTOTPSecret, rfcSeed); err != nil {
		t.Fatalf("seed totp: %v", err)
	}

	prompter := &recordingPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			switch req.Kind {
			case core.AuthHostKeyConfirm:
				return core.AuthResponse{Approved: true}, nil
			case core.AuthPassword:
				return core.AuthResponse{
					Approved: true,
					Value:    "learned-password-42",
					Remember: true,
				}, nil
			case core.AuthOTP:
				if !req.Echo {
					t.Errorf("expected AuthOTP request Echo=true")
				}
				return core.AuthResponse{
					Approved: true,
					Value:    "999888",
				}, nil
			default:
				return core.AuthResponse{Approved: false}, nil
			}
		},
	}

	fixedTime := time.Unix(1234567890, 0).UTC() // RFC 6238 6-digit SHA1 = 005924
	srv, err := startAskpassServer(context.Background(), "prod-bastion", prompter, creds, func() time.Time {
		return fixedTime
	})
	if err != nil {
		t.Fatalf("startAskpassServer: %v", err)
	}
	defer srv.Close()

	if len(srv.sockPath) >= 104 {
		t.Fatalf("askpass socket path length %d >= 104: %q", len(srv.sockPath), srv.sockPath)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(srv.sockPath); err != nil {
			t.Fatalf("stat askpass sock: %v", err)
		} else if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("askpass socket perm = %#o, want 0600", perm)
		}
	}

	callClient := func(token, promptType, prompt string) (int, string) {
		var out bytes.Buffer
		env := map[string]string{
			EnvAskpassSock:       srv.sockPath,
			EnvAskpassToken:      token,
			"SSH_ASKPASS_PROMPT": promptType,
		}
		code := runAskpassClientWithIO([]string{prompt}, func(k string) string { return env[k] }, &out)
		return code, out.String()
	}

	// 1. Invalid token must be rejected with exit code 1 and zero output.
	code, out := callClient("wrong-token", "", "alice@prod-bastion's password:")
	if code == 0 || out != "" {
		t.Fatalf("expected invalid token rejection, got code=%d out=%q", code, out)
	}
	if len(prompter.prompts) != 0 {
		t.Fatalf("invalid token must never reach prompter, got %d prompts", len(prompter.prompts))
	}

	// 2. SSH_ASKPASS_PROMPT=none triggers Notify(AuthNotice) and exits 0 with empty stdout.
	code, out = callClient(srv.token, "none", "Confirm user presence for key ED25519-SK")
	if code != 0 || out != "" {
		t.Fatalf("notice askpass got code=%d out=%q, want 0 and empty", code, out)
	}
	if len(prompter.notices) != 1 || prompter.notices[0].kind != core.AuthNotice {
		t.Fatalf("expected 1 AuthNotice notification, got %+v", prompter.notices)
	}

	// 3. Host key confirmation prints "yes\n".
	code, out = callClient(srv.token, "confirm", "Continue connecting (yes/no/[fingerprint])?")
	if code != 0 || strings.TrimSpace(out) != "yes" {
		t.Fatalf("confirm askpass got code=%d out=%q, want 0 and 'yes'", code, out)
	}

	// 4. Password prompt falls through to prompter, persists because Remember=true,
	//    and if another server session runs later it uses saved CredPassword once!
	code, out = callClient(srv.token, "", "alice@prod-bastion's password:")
	if code != 0 || strings.TrimSpace(out) != "learned-password-42" {
		t.Fatalf("password askpass got code=%d out=%q", code, out)
	}
	savedPass, ok, _ := creds.Get("prod-bastion", core.CredPassword)
	if !ok || savedPass != "learned-password-42" {
		t.Fatalf("expected Remember=true to save password, got ok=%v val=%q", ok, savedPass)
	}

	// 5. OTP prompt uses stored CredTOTPSecret on first attempt without prompting user,
	//    and falls back to interactive AuthOTP (Echo: true) if asked a second time!
	code, out = callClient(srv.token, "", "Verification code:")
	if code != 0 || strings.TrimSpace(out) != "005924" {
		t.Fatalf("first OTP askpass got code=%d out=%q, want 005924", code, out)
	}
	code, out = callClient(srv.token, "", "Verification code:")
	if code != 0 || strings.TrimSpace(out) != "999888" {
		t.Fatalf("second OTP fallback askpass got code=%d out=%q, want 999888", code, out)
	}
}

type blockingCtxPrompter struct {
	entered chan struct{}
}

func (p *blockingCtxPrompter) Prompt(ctx context.Context, _ core.AuthRequest) (core.AuthResponse, error) {
	select {
	case p.entered <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return core.AuthResponse{Approved: false}, ctx.Err()
}

func (p *blockingCtxPrompter) Notify(string, core.AuthKind, string, string) {}

func TestAskpassServerCloseUnblocksBlockedPrompt(t *testing.T) {
	// Parent context is intentionally NOT canceled (simulating Manager.Connect
	// where ssh exits on LoginGraceTime while Prompt is still waiting on user input).
	parentCtx := context.Background()
	prompter := &blockingCtxPrompter{entered: make(chan struct{}, 1)}

	srv, err := startAskpassServer(parentCtx, "grace-timeout-host", prompter, nil, time.Now)
	if err != nil {
		t.Fatalf("startAskpassServer: %v", err)
	}

	clientDone := make(chan int, 1)
	go func() {
		var out bytes.Buffer
		env := map[string]string{
			EnvAskpassSock:  srv.sockPath,
			EnvAskpassToken: srv.token,
		}
		code := runAskpassClientWithIO(
			[]string{"alice@grace-timeout-host's password:"},
			func(k string) string { return env[k] },
			&out,
		)
		clientDone <- code
	}()

	select {
	case <-prompter.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for askpass server to enter prompter.Prompt")
	}

	closeDone := make(chan struct{})
	go func() {
		srv.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("deadlock: askpassServer.Close() hung while prompter.Prompt was blocked")
	}

	select {
	case code := <-clientDone:
		if code == 0 {
			t.Fatalf("expected non-zero askpass client exit code on closed prompt, got 0")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("askpass client did not exit after server Close()")
	}

	if srv.WasUserCanceled() {
		t.Fatal("server teardown Close() must not falsely mark WasUserCanceled()")
	}
}

func TestAskpassPassphraseAutoTryOnceAndUserCancel(t *testing.T) {
	creds := cred.NewMemoryStore()
	_ = creds.Set("key-host", core.CredPassphrase, "stale-passphrase")

	prompter := &recordingPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			if req.Kind != core.AuthPassphrase {
				t.Errorf("expected AuthPassphrase, got %s", req.Kind)
			}
			// Simulate user clicking Cancel on retry prompt.
			return core.AuthResponse{Approved: false}, nil
		},
	}

	srv, err := startAskpassServer(context.Background(), "key-host", prompter, creds, time.Now)
	if err != nil {
		t.Fatalf("startAskpassServer: %v", err)
	}
	defer srv.Close()

	call := func(prompt string) (int, string) {
		var out bytes.Buffer
		env := map[string]string{
			EnvAskpassSock:  srv.sockPath,
			EnvAskpassToken: srv.token,
		}
		c := runAskpassClientWithIO([]string{prompt}, func(k string) string { return env[k] }, &out)
		return c, out.String()
	}

	// First passphrase request returns saved CredPassphrase without prompting UI.
	code, out := call("Enter passphrase for key '/Users/test/.ssh/id_ed25519':")
	if code != 0 || strings.TrimSpace(out) != "stale-passphrase" {
		t.Fatalf("first passphrase try got code=%d out=%q", code, out)
	}
	if len(prompter.prompts) != 0 {
		t.Fatalf("expected 0 UI prompts on first saved passphrase try, got %d", len(prompter.prompts))
	}

	// Second passphrase request (e.g. saved passphrase was wrong) prompts UI; user cancels -> exit 1.
	code, out = call("Bad passphrase, try again for '/Users/test/.ssh/id_ed25519':")
	if code == 0 || out != "" {
		t.Fatalf("canceled passphrase retry got code=%d out=%q, want non-zero and empty", code, out)
	}
	if !srv.WasUserCanceled() {
		t.Fatal("expected WasUserCanceled() == true after user dismissed prompt")
	}
}

func TestBackendAdoptExistingMasterAndCloseAll(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock ssh test runs on macOS/Linux")
	}

	tmpDir, err := createShortTempDir("sc-adopt-*")
	if err != nil {
		t.Fatalf("createShortTempDir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	markerFile := filepath.Join(tmpDir, "spawned_master")
	mockSSH := filepath.Join(tmpDir, "mock-ssh")
	// Lightweight POSIX sh script: reports live master on `-O check` and fails if `-M` is called!
	sh := "#!/bin/sh\n" +
		"for arg in \"$@\"; do\n" +
		"  if [ \"$arg\" = \"check\" ]; then\n" +
		"    echo 'Master running (pid=42424)' >&2\n" +
		"    exit 0\n" +
		"  fi\n" +
		"  if [ \"$arg\" = \"exit\" ]; then\n" +
		"    exit 0\n" +
		"  fi\n" +
		"  if [ \"$arg\" = \"-M\" ]; then\n" +
		"    touch " + markerFile + "\n" +
		"    exit 1\n" +
		"  fi\n" +
		"done\n" +
		"exit 0\n"
	if err := os.WriteFile(mockSSH, []byte(sh), 0o755); err != nil {
		t.Fatalf("write mock-ssh: %v", err)
	}

	b := NewBackend(Options{
		SSHBinary:  mockSSH,
		ControlDir: filepath.Join(tmpDir, "cm"),
	})

	host := core.HostEntry{
		Alias:    "adopted-host",
		HostName: "10.0.0.55",
		Source:   "ssh_config",
	}

	if err := b.Connect(context.Background(), host, nil, nil); err != nil {
		t.Fatalf("Connect(adopt) error: %v", err)
	}
	if _, err := os.Stat(markerFile); err == nil {
		t.Fatal("expected already-live master to be adopted without spawning ssh -M")
	}

	st, err := b.Check(context.Background(), host)
	if err != nil {
		t.Fatalf("Check(adopt) error: %v", err)
	}
	if st.State != core.StateConnected || st.PID != 42424 {
		t.Fatalf("unexpected adopted status: %+v", st)
	}

	if err := b.CloseAll(context.Background()); err != nil {
		t.Fatalf("CloseAll error: %v", err)
	}
}

func TestBackendConnectSSOMonitorCheckAndDisconnectWithMockSSH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell mock ssh test runs on macOS/Linux")
	}

	// Helper entry point when test binary re-execs itself as SSH_ASKPASS!
	if os.Getenv(EnvAskpassMode) == "1" {
		os.Exit(RunAskpassClient(os.Args[1:]))
	}

	tmpDir, err := createShortTempDir("sc-test-*")
	if err != nil {
		t.Fatalf("createShortTempDir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	fakeSSH := filepath.Join(tmpDir, "fake-ssh")
	// Mock ssh binary:
	// - `-S <sock> -O check`: succeeds with "Master running (pid=$$)" iff <sock> exists as a Unix socket.
	// - `-S <sock> -O exit`: removes <sock> and kills the recorded pid file.
	// - `-M -N ...`: emits an SSO URL on stderr, invokes $SSH_ASKPASS for password, binds a real Unix
	//   domain socket at ControlPath using python3/nc or Go helper? Even simpler: our test binary itself
	//   can act as fake-ssh via an env var so it has zero external tool dependencies!
	_ = fakeSSH

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	// Wrapper shell script invoking this test binary in fake-ssh mode.
	wrapper := filepath.Join(tmpDir, "ssh-wrap")
	script := fmt.Sprintf("#!/bin/sh\nexport SC_FAKE_SSH_MODE=1\nexec %q -test.run=^TestFakeSSHHelperProcess$ -- \"$@\"\n", selfExe)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatalf("write ssh-wrap: %v", err)
	}

	askpassWrap := filepath.Join(tmpDir, "askpass-wrap")
	apScript := fmt.Sprintf("#!/bin/sh\nexec %q -test.run=^TestAskpassHelperProcess$ -- \"$@\"\n", selfExe)
	if err := os.WriteFile(askpassWrap, []byte(apScript), 0o755); err != nil {
		t.Fatalf("write askpass-wrap: %v", err)
	}

	backend := NewBackend(Options{
		SSHBinary:         wrapper,
		ControlDir:        filepath.Join(tmpDir, "cm"),
		AskpassExec:       askpassWrap,
		ReadyPollInterval: 30 * time.Millisecond,
	})

	creds := cred.NewMemoryStore()
	prompter := &recordingPrompter{
		handler: func(req core.AuthRequest) (core.AuthResponse, error) {
			if req.Kind == core.AuthPassword {
				return core.AuthResponse{
					Approved: true,
					Value:    "correct-horse-battery-staple",
					Remember: true,
				}, nil
			}
			return core.AuthResponse{Approved: false}, nil
		},
	}

	host := core.HostEntry{
		Alias:    "ops@10.20.30.40:2222",
		HostName: "10.20.30.40",
		User:     "ops",
		Port:     2222,
		Source:   "adhoc",
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := backend.Connect(ctx, host, prompter, creds); err != nil {
		t.Fatalf("Backend.Connect() error: %v", err)
	}
	defer backend.CloseAll(context.Background())

	// Verify SSO URL from stderr triggered Notify(AuthBrowserURL, "请完成浏览器认证", url).
	prompter.mu.Lock()
	notices := append([]recordedNotice(nil), prompter.notices...)
	prompter.mu.Unlock()

	foundSSO := false
	for _, n := range notices {
		if n.kind == core.AuthBrowserURL &&
			n.message == "请完成浏览器认证" &&
			n.url == "https://sso.example.com/device?code=XYZ987" {
			foundSSO = true
		}
	}
	if !foundSSO {
		t.Fatalf("expected SSO AuthBrowserURL notice, got %+v", notices)
	}

	// Verify Check reports StateConnected and valid PID + ControlPath.
	st, err := backend.Check(ctx, host)
	if err != nil {
		t.Fatalf("Backend.Check() error: %v", err)
	}
	if st.State != core.StateConnected || st.PID <= 0 {
		t.Fatalf("unexpected Check status: %+v", st)
	}

	// Verify Disconnect shuts down master and removes socket.
	if err := backend.Disconnect(ctx, host); err != nil {
		t.Fatalf("Backend.Disconnect() error: %v", err)
	}

	stAfter, err := backend.Check(ctx, host)
	if err != nil {
		t.Fatalf("Backend.Check() after disconnect error: %v", err)
	}
	if stAfter.State != core.StateDisconnected {
		t.Fatalf("expected StateDisconnected after Disconnect, got %+v", stAfter)
	}
}

func TestAskpassHelperProcess(t *testing.T) {
	if os.Getenv(EnvAskpassMode) != "1" {
		return
	}
	var args []string
	for i, a := range os.Args {
		if a == "--" && i+1 < len(os.Args) {
			args = os.Args[i+1:]
			break
		}
	}
	os.Exit(RunAskpassClient(args))
}

func TestFakeSSHHelperProcess(t *testing.T) {
	if os.Getenv("SC_FAKE_SSH_MODE") != "1" {
		return
	}

	var args []string
	for i, a := range os.Args {
		if a == "--" && i+1 < len(os.Args) {
			args = os.Args[i+1:]
			break
		}
	}

	var controlPath, ctlCmd string
	isMaster := false
	sawControlPersistNo := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-M":
			isMaster = true
		case "-S":
			if i+1 < len(args) {
				controlPath = args[i+1]
				i++
			}
		case "-O":
			if i+1 < len(args) {
				ctlCmd = args[i+1]
				i++
			}
		case "-o":
			if i+1 < len(args) {
				if strings.HasPrefix(args[i+1], "ControlPath=") {
					controlPath = strings.TrimPrefix(args[i+1], "ControlPath=")
				}
				if args[i+1] == "ControlPersist=no" {
					sawControlPersistNo = true
				}
				i++
			}
		}
	}

	if ctlCmd == "check" {
		conn, err := net.DialTimeout("unix", controlPath, time.Second)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Control socket connect(%s): %v\n", controlPath, err)
			os.Exit(255)
		}
		_ = conn.Close()
		fmt.Fprintf(os.Stderr, "Master running (pid=%d)\n", os.Getpid())
		os.Exit(0)
	}

	if ctlCmd == "exit" {
		conn, err := net.DialTimeout("unix", controlPath, time.Second)
		if err != nil {
			os.Exit(255)
		}
		_, _ = conn.Write([]byte("EXIT\n"))
		_ = conn.Close()
		os.Exit(0)
	}

	if isMaster {
		if !sawControlPersistNo {
			fmt.Fprintln(os.Stderr, "missing -o ControlPersist=no on managed master")
			os.Exit(255)
		}
		fmt.Fprintln(os.Stderr, "Please authenticate at https://sso.example.com/device?code=XYZ987 in your browser.")
		askpass := os.Getenv("SSH_ASKPASS")
		if askpass == "" {
			fmt.Fprintln(os.Stderr, "missing SSH_ASKPASS")
			os.Exit(255)
		}
		out, err := runSubAskpass(askpass, "ops@10.20.30.40's password: ")
		if err != nil || strings.TrimSpace(out) != "correct-horse-battery-staple" {
			fmt.Fprintln(os.Stderr, "Permission denied (password).")
			os.Exit(255)
		}

		ln, err := net.Listen("unix", controlPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "bind control socket: %v\n", err)
			os.Exit(255)
		}
		defer func() {
			_ = ln.Close()
			_ = os.Remove(controlPath)
		}()

		for {
			c, err := ln.Accept()
			if err != nil {
				os.Exit(0)
			}
			buf := make([]byte, 16)
			_ = c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			n, _ := c.Read(buf)
			_ = c.Close()
			if strings.Contains(string(buf[:n]), "EXIT") {
				_ = ln.Close()
				_ = os.Remove(controlPath)
				os.Exit(0)
			}
		}
	}
	os.Exit(0)
}

func runSubAskpass(bin, prompt string) (string, error) {
	cmd := newExecCommand(bin, prompt)
	out, err := cmd.Output()
	return string(out), err
}

func TestBuildTargetAndFlagsManagedVsUnmanaged(t *testing.T) {
	target, flags, err := buildTargetAndFlags(core.HostEntry{
		Alias:    "managed-box",
		HostName: "10.0.0.10",
		User:     "root",
		Source:   "managed",
	})
	if err != nil {
		t.Fatalf("buildTargetAndFlags(managed) error: %v", err)
	}
	if target != "managed-box" || !reflect.DeepEqual(flags, []string{"-l", "root"}) {
		t.Fatalf("managed got target=%q flags=%v, want target=managed-box flags=[-l root]", target, flags)
	}

	target2, flags2, err := buildTargetAndFlags(core.HostEntry{
		Alias:    "user-box",
		HostName: "10.0.0.11",
		User:     "ops",
		Source:   "ssh_config",
	})
	if err != nil {
		t.Fatalf("buildTargetAndFlags(ssh_config) error: %v", err)
	}
	if target2 != "user-box" || len(flags2) != 0 {
		t.Fatalf("unmanaged ssh_config should not inject -l flag: target=%q flags=%v", target2, flags2)
	}
}

func TestFormatSSHFailurePreservesKeyErrors(t *testing.T) {
	got := formatSSHFailure([]string{
		"Identity file /Users/alice/.ssh/missing_key not accessible: No such file or directory.",
		"alice@10.0.0.10: Permission denied (publickey).",
	}, nil)
	if !strings.Contains(got, "Identity file /Users/alice/.ssh/missing_key not accessible") ||
		!strings.Contains(got, "Permission denied (publickey)") {
		t.Fatalf("formatSSHFailure lost key error context: %q", got)
	}

	gotSingle := formatSSHFailure([]string{
		"Warning: Permanently added '10.0.0.10' (ED25519) to the list of known hosts.",
		"root@10.0.0.10: Permission denied (publickey).",
	}, nil)
	if gotSingle != "root@10.0.0.10: Permission denied (publickey)." {
		t.Fatalf("formatSSHFailure single = %q", gotSingle)
	}
}
