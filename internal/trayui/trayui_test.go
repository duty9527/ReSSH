package trayui

import (
	"bytes"
	"context"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/core"
)

// --- Fake test doubles for core interfaces ---

type fakeLoader struct {
	mu    sync.Mutex
	hosts []core.HostEntry
}

func (l *fakeLoader) LoadHosts() ([]core.HostEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.hosts), nil
}

func (l *fakeLoader) Resolve(alias string) (core.HostEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, h := range l.hosts {
		if h.Alias == alias {
			return h, nil
		}
	}
	return core.HostEntry{}, errors.New("host not found")
}

type fakeCredStore struct {
	mu   sync.RWMutex
	data map[string]map[core.CredKind]string
}

func newFakeCredStore() *fakeCredStore {
	return &fakeCredStore{data: make(map[string]map[core.CredKind]string)}
}

func (s *fakeCredStore) Get(alias string, kind core.CredKind) (string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if m, ok := s.data[alias]; ok {
		v, exists := m[kind]
		return v, exists, nil
	}
	return "", false, nil
}

func (s *fakeCredStore) Set(alias string, kind core.CredKind, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data[alias] == nil {
		s.data[alias] = make(map[core.CredKind]string)
	}
	s.data[alias][kind] = value
	return nil
}

func (s *fakeCredStore) Delete(alias string, kind core.CredKind) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.data[alias]; ok {
		delete(m, kind)
	}
	return nil
}

func (s *fakeCredStore) DeleteAll(alias string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, alias)
	return nil
}

func (s *fakeCredStore) Has(alias string, kind core.CredKind) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if m, ok := s.data[alias]; ok {
		_, exists := m[kind]
		return exists
	}
	return false
}

type fakeBackend struct {
	mu        sync.Mutex
	connected map[string]bool
	connectFn func(ctx context.Context, host core.HostEntry, prompter core.AuthPrompter, creds core.CredStore) error
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{connected: make(map[string]bool)}
}

func (b *fakeBackend) Name() string { return "fake" }

func (b *fakeBackend) Connect(ctx context.Context, host core.HostEntry, prompter core.AuthPrompter, creds core.CredStore) error {
	b.mu.Lock()
	fn := b.connectFn
	b.mu.Unlock()

	if fn != nil {
		if err := fn(ctx, host, prompter, creds); err != nil {
			return err
		}
	}
	b.mu.Lock()
	b.connected[host.Alias] = true
	b.mu.Unlock()
	return nil
}

func (b *fakeBackend) Disconnect(_ context.Context, host core.HostEntry) error {
	b.mu.Lock()
	delete(b.connected, host.Alias)
	b.mu.Unlock()
	return nil
}

func (b *fakeBackend) Check(_ context.Context, host core.HostEntry) (core.ConnStatus, error) {
	b.mu.Lock()
	active := b.connected[host.Alias]
	b.mu.Unlock()
	state := core.StateDisconnected
	if active {
		state = core.StateConnected
	}
	return core.ConnStatus{
		Alias:   host.Alias,
		State:   state,
		Backend: b.Name(),
	}, nil
}

func (b *fakeBackend) CloseAll(_ context.Context) error {
	b.mu.Lock()
	clear(b.connected)
	b.mu.Unlock()
	return nil
}

func waitForUI(t *testing.T, tt *ui.Tester, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	tt.Frame()
	if !cond() {
		t.Fatalf("condition not satisfied; visible texts: %q", tt.Texts())
	}
}

func assertCleanReactivity(t *testing.T, tt *ui.Tester) {
	t.Helper()
	if u := tt.Untracked(); len(u) > 0 {
		t.Fatalf("untracked signal reads: %v", u)
	}
	if ow := tt.OwnedWrites(); len(ow) > 0 {
		t.Fatalf("owned signal writes in view/effect/memo: %v", ow)
	}
	if dm := tt.DisposedMemos(); len(dm) > 0 {
		t.Fatalf("disposed memos read: %v", dm)
	}
}

func TestHostListRenderingAndSearchFiltering(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "prod-web", HostName: "10.0.1.10", User: "deploy", Port: 22, Source: "ssh_config"},
			{Alias: "staging-db", HostName: "10.0.2.20", User: "postgres", Port: 2222, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	backend.connected["prod-web"] = true
	creds := newFakeCredStore()
	mgr := core.NewManager(loader, backend, creds, nil)
	if err := mgr.RefreshHosts(); err != nil {
		t.Fatal(err)
	}
	mgr.RefreshStatuses(context.Background())

	app := NewWithConfig(Config{
		AppName: "SSH Continue",
		Manager: mgr,
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, defaultPopoverHeight)
	defer tt.Close()

	if !tt.HasText("SSH 复用") {
		t.Fatalf("missing header title, texts: %q", tt.Texts())
	}
	if !tt.HasExactText("1") {
		t.Fatalf("expected connected count badge 1, texts: %q", tt.Texts())
	}
	if !tt.HasText("已连") || !tt.HasText("prod-web") || !tt.HasText("deploy@10.0.1.10:22") {
		t.Fatalf("missing prod-web row details, texts: %q", tt.Texts())
	}
	if !tt.HasText("主机") || !tt.HasText("staging-db") || !tt.HasText("postgres@10.0.2.20:2222") {
		t.Fatalf("missing staging-db row details, texts: %q", tt.Texts())
	}

	// Filter via search bar
	if err := tt.Click("搜索"); err != nil {
		t.Fatal(err)
	}
	tt.Type("staging")
	if tt.HasText("prod-web") || !tt.HasText("staging-db") {
		t.Fatalf("search filter failed for 'staging', texts: %q", tt.Texts())
	}

	// Non-matching query shows compact empty message
	tt.Type("-nomatch")
	if !tt.HasText("无匹配项") {
		t.Fatalf("expected 无匹配项 on empty search result, texts: %q", tt.Texts())
	}

	// Escape clears SearchField text and restores all hosts
	tt.Key(0, ui.KeyEscape)
	if !tt.HasText("prod-web") || !tt.HasText("staging-db") {
		t.Fatalf("clearing search did not restore hosts, texts: %q", tt.Texts())
	}

	assertCleanReactivity(t, tt)
}

func TestConnectDisconnectAndSecondaryActions(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "bastion", HostName: "bastion.example.com", User: "admin", Port: 22, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	creds := newFakeCredStore()
	_ = creds.Set("bastion", core.CredPassword, "saved-secret")

	var termMu sync.Mutex
	var openedTerms []string

	mgr := core.NewManager(loader, backend, creds, nil)
	if err := mgr.RefreshHosts(); err != nil {
		t.Fatal(err)
	}

	app := NewWithConfig(Config{
		Manager: mgr,
		OpenTerminal: func(alias string) error {
			termMu.Lock()
			openedTerms = append(openedTerms, alias)
			termMu.Unlock()
			return nil
		},
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, defaultPopoverHeight)
	defer tt.Close()

	// Saved credential exposes icon button labeled "清凭据"
	if err := tt.Click("清凭据"); err != nil {
		t.Fatal(err)
	}
	if creds.Has("bastion", core.CredPassword) {
		t.Fatalf("expected saved credential cleared")
	}
	if err := tt.Click("清凭据"); err == nil {
		t.Fatalf("expected 清凭据 action hidden after clearing credentials")
	}

	// Click "终端"
	if err := tt.Click("终端"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		termMu.Lock()
		defer termMu.Unlock()
		return len(openedTerms) == 1 && openedTerms[0] == "bastion"
	})

	// Toggle switch "连接" -> transitions to connected ("已连" group + count 1)
	if err := tt.Click("连接"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("已连") && tt.HasExactText("1")
	})

	// Toggle switch "断开" -> transitions back to disconnected (count 0)
	if err := tt.Click("断开"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("主机") && tt.HasExactText("0")
	})

	// Simulate SSO browser auth URL during connection
	ssoGate := make(chan struct{})
	backend.mu.Lock()
	backend.connectFn = func(ctx context.Context, host core.HostEntry, prompter core.AuthPrompter, _ core.CredStore) error {
		prompter.Notify(host.Alias, core.AuthBrowserURL, "请完成浏览器认证", "https://sso.example.com/device")
		select {
		case <-ssoGate:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	backend.mu.Unlock()

	if err := tt.Click("连接"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("打开链接") && tt.HasText("请完成浏览器认证")
	})
	if err := tt.Click("打开链接"); err != nil {
		t.Fatal(err)
	}
	if got := tt.OpenedURLs(); !slices.Equal(got, []string{"https://sso.example.com/device"}) {
		t.Fatalf("expected SSO URL opened, got %v", got)
	}
	close(ssoGate)
	waitForUI(t, tt, func() bool {
		return tt.HasText("已连") && tt.HasExactText("1")
	})

	assertCleanReactivity(t, tt)
}

func TestAdhocHostCreationAndRemoval(t *testing.T) {
	loader := &fakeLoader{}
	backend := newFakeBackend()
	creds := newFakeCredStore()
	mgr := core.NewManager(loader, backend, creds, nil)

	app := NewWithConfig(Config{Manager: mgr})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, defaultPopoverHeight)
	defer tt.Close()

	if !tt.HasText("暂无主机") {
		t.Fatalf("expected 暂无主机 initially, texts: %q", tt.Texts())
	}

	// Open Ad-hoc view
	if err := tt.Click("临时"); err != nil {
		t.Fatal(err)
	}

	// Empty submit displays validation message
	if err := tt.Click("连接"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("主机地址不能为空") {
		t.Fatalf("expected validation error for empty ad-hoc host, texts: %q", tt.Texts())
	}

	// Enter valid user@host:port and connect
	if err := tt.Click("主机"); err != nil {
		t.Fatal(err)
	}
	tt.Type("ops@192.168.50.9:2222")
	if err := tt.Click("连接"); err != nil {
		t.Fatal(err)
	}

	waitForUI(t, tt, func() bool {
		return tt.HasText("ops@192.168.50.9:2222") && tt.HasText("已连") && tt.HasExactText("1")
	})

	// Remove ad-hoc host
	if err := tt.Click("移除"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("暂无主机") && !tt.HasText("ops@192.168.50.9:2222")
	})

	assertCleanReactivity(t, tt)
}

func TestInteractiveAuthPromptSubmitAndCancel(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "secure-box", HostName: "10.9.0.1", User: "root", Port: 22, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	creds := newFakeCredStore()
	mgr := core.NewManager(loader, backend, creds, nil)
	if err := mgr.RefreshHosts(); err != nil {
		t.Fatal(err)
	}

	app := NewWithConfig(Config{Manager: mgr})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, defaultPopoverHeight)
	defer tt.Close()

	// 1. Test password prompt submit with Remember=true
	var gotResp core.AuthResponse
	backend.mu.Lock()
	backend.connectFn = func(ctx context.Context, host core.HostEntry, prompter core.AuthPrompter, store core.CredStore) error {
		resp, err := prompter.Prompt(ctx, core.AuthRequest{
			HostAlias:   host.Alias,
			Prompt:      "root@10.9.0.1's password:",
			Kind:        core.AuthPassword,
			Echo:        false,
			AllowSave:   true,
			SaveKeyHint: core.CredPassword,
		})
		if err != nil {
			return err
		}
		gotResp = resp
		if !resp.Approved {
			return errors.New("已取消验证")
		}
		if resp.Remember && store != nil {
			_ = store.Set(host.Alias, core.CredPassword, resp.Value)
		}
		return nil
	}
	backend.mu.Unlock()

	if err := tt.Click("连接"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("密码") && tt.HasText("记住凭据") && tt.HasText("确认")
	})

	// Input field is auto-focused on dialog open; type password, check Remember, and submit
	tt.Type("MySup3rSecret!")
	if err := tt.Click("记住凭据"); err != nil {
		t.Fatal(err)
	}
	if !tt.Checked("记住凭据") {
		t.Fatal("expected 记住凭据 checkbox to be checked")
	}
	if err := tt.Click("确认"); err != nil {
		t.Fatal(err)
	}

	waitForUI(t, tt, func() bool {
		return tt.HasText("已连") && tt.HasExactText("1")
	})
	if !gotResp.Approved || gotResp.Value != "MySup3rSecret!" || !gotResp.Remember {
		t.Fatalf("unexpected auth response: %+v", gotResp)
	}
	if v, ok, _ := creds.Get("secure-box", core.CredPassword); !ok || v != "MySup3rSecret!" {
		t.Fatalf("expected remembered password stored, got ok=%v val=%q", ok, v)
	}

	// Disconnect before testing cancel flows
	if err := tt.Click("断开"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool { return tt.HasExactText("0") })

	// 2. Test prompt cancel via Escape key
	type promptOutcome struct {
		resp core.AuthResponse
		err  error
	}
	ch := make(chan promptOutcome, 1)
	go func() {
		r, err := app.Prompt(context.Background(), core.AuthRequest{
			HostAlias: "secure-box",
			Prompt:    "Verification code:",
			Kind:      core.AuthOTP,
			Echo:      true,
			AllowSave: false,
		})
		ch <- promptOutcome{resp: r, err: err}
	}()

	waitForUI(t, tt, func() bool {
		return tt.HasText("验证码") && tt.HasText("Verification code:")
	})
	tt.Key(0, ui.KeyEscape)

	select {
	case out := <-ch:
		if out.err != nil || out.resp.Approved {
			t.Fatalf("expected canceled prompt Approved=false err=nil, got %+v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Escape cancel")
	}

	// 3. Test AuthHostKeyConfirm ("信任" and "取消")
	chHostKey := make(chan promptOutcome, 1)
	go func() {
		r, err := app.Prompt(context.Background(), core.AuthRequest{
			HostAlias: "secure-box",
			Prompt:    "ED25519 SHA256:abcdef1234567890",
			Kind:      core.AuthHostKeyConfirm,
		})
		chHostKey <- promptOutcome{resp: r, err: err}
	}()

	waitForUI(t, tt, func() bool {
		return tt.HasText("主机校验") && tt.HasText("信任")
	})
	if err := tt.Click("信任"); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-chHostKey:
		if out.err != nil || !out.resp.Approved {
			t.Fatalf("expected hostkey approved, got %+v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for hostkey confirm")
	}

	// 4. Test cancel button ("取消")
	chCancelBtn := make(chan promptOutcome, 1)
	go func() {
		r, err := app.Prompt(context.Background(), core.AuthRequest{
			HostAlias: "secure-box",
			Prompt:    "Enter passphrase:",
			Kind:      core.AuthPassphrase,
			Echo:      false,
			AllowSave: true,
		})
		chCancelBtn <- promptOutcome{resp: r, err: err}
	}()

	waitForUI(t, tt, func() bool {
		return tt.HasText("密钥口令") && tt.HasText("取消")
	})
	if err := tt.Click("取消"); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-chCancelBtn:
		if out.err != nil || out.resp.Approved {
			t.Fatalf("expected cancel button Approved=false, got %+v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for cancel button")
	}

	// 5. Test concurrent queued prompts + Enter key submit
	chQ1 := make(chan promptOutcome, 1)
	chQ2 := make(chan promptOutcome, 1)
	go func() {
		r, err := app.Prompt(context.Background(), core.AuthRequest{
			HostAlias: "host-a",
			Prompt:    "OTP A:",
			Kind:      core.AuthOTP,
			Echo:      true,
		})
		chQ1 <- promptOutcome{resp: r, err: err}
	}()
	waitForUI(t, tt, func() bool { return tt.HasText("OTP A:") })

	go func() {
		r, err := app.Prompt(context.Background(), core.AuthRequest{
			HostAlias: "host-b",
			Prompt:    "OTP B:",
			Kind:      core.AuthOTP,
			Echo:      true,
		})
		chQ2 <- promptOutcome{resp: r, err: err}
	}()

	tt.Type("123456")
	tt.Key(0, ui.KeyEnter)
	select {
	case out := <-chQ1:
		if !out.resp.Approved || out.resp.Value != "123456" {
			t.Fatalf("expected Enter submit 123456, got %+v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for queued prompt 1")
	}

	waitForUI(t, tt, func() bool { return tt.HasText("OTP B:") })
	tt.Type("654321")
	tt.Key(0, ui.KeyEnter)
	select {
	case out := <-chQ2:
		if !out.resp.Approved || out.resp.Value != "654321" {
			t.Fatalf("expected Enter submit 654321, got %+v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for queued prompt 2")
	}

	assertCleanReactivity(t, tt)
}

func TestSettingsTOTPAndPS7(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "corp-jump", HostName: "jump.corp.internal", User: "dev", Port: 22, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	backend.connected["corp-jump"] = true
	creds := newFakeCredStore()
	mgr := core.NewManager(loader, backend, creds, nil)
	_ = mgr.RefreshHosts()
	mgr.RefreshStatuses(context.Background())

	installed := false
	quitCalled := false

	app := NewWithConfig(Config{
		Manager: mgr,
		AIRuleSnippet: func() string {
			return "## Windows SSH\nUse sshc exec <host> -- <cmd>"
		},
		PS7ShimSnippet: func() string {
			return "# >>> ssh-continue >>>\nfunction ssh { sshc @args }\n# <<< ssh-continue <<<"
		},
		InstallPS7Shim: func() (string, error) {
			installed = true
			return `C:\Users\dev\Documents\PowerShell\Microsoft.PowerShell_profile.ps1`, nil
		},
		IsWindows: true,
	})
	app.onQuit = func() { quitCalled = true }
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, defaultPopoverHeight)
	defer tt.Close()

	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}

	// Bind TOTP secret
	if err := tt.Click("主机"); err != nil {
		t.Fatal(err)
	}
	tt.Type("corp-jump")
	if err := tt.Click("密钥"); err != nil {
		t.Fatal(err)
	}
	tt.Type("JBSWY3DPEHPK3PXP")
	if err := tt.Click("保存"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已保存") {
		t.Fatalf("expected 已保存 feedback, texts: %q", tt.Texts())
	}
	if got, ok, _ := creds.Get("corp-jump", core.CredTOTPSecret); !ok || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("expected TOTP secret saved, got ok=%v secret=%q", ok, got)
	}

	// Copy AI rule snippet (visible when IsWindows=true)
	if err := tt.Click("复制规则"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已复制") || tt.Clipboard() == "" {
		t.Fatalf("expected AI rule copied to clipboard, got %q", tt.Clipboard())
	}

	// Copy PS7 shim
	if err := tt.Click("复制脚本"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已复制") || tt.Clipboard() == "" {
		t.Fatalf("expected PS7 snippet copied to clipboard, got %q", tt.Clipboard())
	}

	// Install PS7 shim (visible when IsWindows=true)
	if err := tt.Click("安装脚本"); err != nil {
		t.Fatal(err)
	}
	if !installed || !tt.HasText("已安装") {
		t.Fatalf("expected InstallPS7Shim invoked, installed=%v texts=%q", installed, tt.Texts())
	}

	// Disconnect all & Quit hooks
	if err := tt.Click("全部断开"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("退出"); err != nil {
		t.Fatal(err)
	}
	if !quitCalled {
		t.Fatal("expected quit hook called")
	}

	// Return to main list and verify disconnected + saved TOTP badge action
	if err := tt.Click("返回"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasExactText("0") && tt.HasText("corp-jump")
	})
	if err := tt.Click("清凭据"); err != nil {
		t.Fatalf("expected 清凭据 available for saved TOTP secret: %v", err)
	}

	assertCleanReactivity(t, tt)
}

func TestPopoverPositioningAndIcons(t *testing.T) {
	win := mygo.Rectangle{Width: 380, Height: 480}
	work := mygo.Rectangle{X: 0, Y: 25, Width: 1440, Height: 875}

	// 1. Empty bounds -> centered fallback
	if _, _, centered := computePopoverPosition(mygo.Rectangle{}, win, work); !centered {
		t.Fatal("expected centered fallback when tray bounds are empty")
	}

	// 2. Top macOS menu bar
	x, y, centered := computePopoverPosition(mygo.Rectangle{X: 1200, Y: 0, Width: 28, Height: 24}, win, work)
	if centered || y != 30 || x+win.Width > work.X+work.Width {
		t.Fatalf("unexpected macOS menu bar position: x=%d y=%d centered=%v", x, y, centered)
	}

	// 3. Bottom Windows taskbar
	winWork := mygo.Rectangle{X: 0, Y: 0, Width: 1920, Height: 1032}
	bx, by, centered := computePopoverPosition(mygo.Rectangle{X: 1750, Y: 1032, Width: 24, Height: 48}, win, winWork)
	if centered || by != 1032-480-popoverGap || bx+win.Width > winWork.Width {
		t.Fatalf("unexpected bottom taskbar position: x=%d y=%d centered=%v", bx, by, centered)
	}

	// 4. Right vertical taskbar
	rightWork := mygo.Rectangle{X: 0, Y: 0, Width: 1860, Height: 1080}
	rx, ry, centered := computePopoverPosition(mygo.Rectangle{X: 1860, Y: 500, Width: 60, Height: 32}, win, rightWork)
	if centered || rx != 1860-380-popoverGap || ry < 0 {
		t.Fatalf("unexpected right taskbar position: x=%d y=%d centered=%v", rx, ry, centered)
	}

	// 5. Programmatic tray icons (template & colored, idle & active)
	for _, tc := range []struct {
		template bool
		active   bool
	}{
		{true, false},
		{true, true},
		{false, false},
		{false, true},
	} {
		raw := TrayIconPNG(tc.template, tc.active)
		img, err := png.Decode(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("TrayIconPNG(%v, %v) invalid PNG: %v", tc.template, tc.active, err)
		}
		if img.Bounds().Dx() != 32 || img.Bounds().Dy() != 32 {
			t.Fatalf("unexpected tray icon bounds: %v", img.Bounds())
		}
	}

	// 6. Verify 1024x1024 resources/icon.png
	iconPath := filepath.Join("..", "..", "resources", "icon.png")
	data, err := os.ReadFile(iconPath)
	if err != nil {
		t.Fatalf("failed reading %s: %v", iconPath, err)
	}
	appImg, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("resources/icon.png invalid PNG: %v", err)
	}
	if appImg.Bounds().Dx() != 1024 || appImg.Bounds().Dy() != 1024 {
		t.Fatalf("expected 1024x1024 resources/icon.png, got %v", appImg.Bounds())
	}
}
