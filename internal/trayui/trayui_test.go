package trayui

import (
	"bytes"
	"context"
	"errors"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/core"
	"ssh-continue/internal/importer"
	"ssh-continue/internal/ipc"
	"ssh-continue/internal/platform"
	"ssh-continue/internal/sshcfg"
	"ssh-continue/internal/updater"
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

func (l *fakeLoader) SaveHost(entry core.HostEntry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if entry.HostName == "" {
		return errors.New("主机地址不能为空")
	}
	if entry.Alias == "" {
		if parsed, err := core.ParseAdhocSpec(entry.HostName); err == nil {
			entry.Alias = parsed.HostName
			entry.HostName = parsed.HostName
			if entry.User == "" {
				entry.User = parsed.User
			}
			if entry.Port == 0 {
				entry.Port = parsed.Port
			}
		} else {
			entry.Alias = entry.HostName
		}
	}
	entry.Source = "managed"
	for i := range l.hosts {
		if l.hosts[i].Alias == entry.Alias {
			l.hosts[i] = entry
			return nil
		}
	}
	l.hosts = append(l.hosts, entry)
	return nil
}

func (l *fakeLoader) DeleteHost(alias string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	filtered := l.hosts[:0]
	for _, h := range l.hosts {
		if h.Alias != alias {
			filtered = append(filtered, h)
		}
	}
	l.hosts = filtered
	return nil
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
		AppName:   "常连",
		AppSlogan: "一次认证，处处复用。",
		Manager:   mgr,
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, defaultPopoverHeight)
	defer tt.Close()

	if !tt.HasText("常连") {
		t.Fatalf("missing header brand title 常连, texts: %q", tt.Texts())
	}
	if _, ok := tt.AccessNamed("刷新"); ok {
		t.Fatalf("main header must NOT show removed 刷新 button")
	}
	for _, wantBtn := range []string{"置顶", "新建", "设置"} {
		if _, ok := tt.AccessNamed(wantBtn); !ok {
			t.Fatalf("main header missing expected button %q", wantBtn)
		}
	}
	if !tt.HasText("已连接") || !tt.HasExactText("1") || !tt.HasText("prod-web") || !tt.HasText("deploy@10.0.1.10:22") {
		t.Fatalf("missing prod-web row details, texts: %q", tt.Texts())
	}
	if !tt.HasText("主机") || !tt.HasText("staging-db") || !tt.HasText("postgres@10.0.2.20:2222") {
		t.Fatalf("missing staging-db row details, texts: %q", tt.Texts())
	}

	// Cmd+F focuses search bar ("搜索主机") and filters
	tt.Key(ui.Cmd, ui.KeyF)
	if !tt.Focused("搜索主机") {
		t.Fatalf("expected Cmd+F to focus 搜索主机")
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

	// Toggle switch "连接" -> transitions to connected ("已连接" group + count 1)
	if err := tt.Click("连接"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("已连接") && tt.HasExactText("1")
	})

	// Toggle switch "断开" -> transitions back to disconnected ("主机" group, no "已连接")
	if err := tt.Click("断开"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("主机") && !tt.HasText("已连接")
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
		return tt.HasText("已连接") && tt.HasExactText("1") && !tt.HasText("等待验证") && !tt.HasText("请完成浏览器认证")
	})

	assertCleanReactivity(t, tt)
}

func TestManagedHostCreateEditAndDelete(t *testing.T) {
	loader := &fakeLoader{}
	backend := newFakeBackend()
	creds := newFakeCredStore()
	mgr := core.NewManager(loader, backend, creds, nil)
	mgr.SetHostStore(loader)

	app := NewWithConfig(Config{Manager: mgr})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, defaultPopoverHeight)
	defer tt.Close()

	if !tt.HasText("暂无主机") {
		t.Fatalf("expected 暂无主机 initially, texts: %q", tt.Texts())
	}

	// Open "新建主机" form
	if err := tt.Click("新建"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("新建主机") {
		t.Fatalf("expected 新建主机 header, texts: %q", tt.Texts())
	}

	// Empty submit displays validation message
	if err := tt.Click("保存并连接"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("主机地址不能为空") {
		t.Fatalf("expected validation error for empty host, texts: %q", tt.Texts())
	}

	// Enter valid user@host:port and save+connect
	if err := tt.Click("地址"); err != nil {
		t.Fatal(err)
	}
	tt.Type("ops@192.168.50.9:2222")
	if err := tt.Click("保存并连接"); err != nil {
		t.Fatal(err)
	}

	waitForUI(t, tt, func() bool {
		return tt.HasText("192.168.50.9") && tt.HasText("ops@192.168.50.9:2222") && tt.HasText("已连接") && tt.HasExactText("1") && !tt.HasText("连接中")
	})

	// Edit managed host
	if err := tt.Click("编辑"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("编辑主机") {
		t.Fatalf("expected 编辑主机 header, texts: %q", tt.Texts())
	}
	if err := tt.Click("保存"); err != nil {
		t.Fatal(err)
	}

	// Delete managed host
	if err := tt.Click("删除"); err != nil {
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
	respCh := make(chan core.AuthResponse, 1)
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
		if !resp.Approved {
			respCh <- resp
			return errors.New("已取消验证")
		}
		if resp.Remember && store != nil {
			_ = store.Set(host.Alias, core.CredPassword, resp.Value)
		}
		respCh <- resp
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

	var gotResp core.AuthResponse
	select {
	case gotResp = <-respCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for auth prompt completion")
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("已连接") && tt.HasExactText("1") && !tt.HasText("等待验证") && !tt.HasText("密码")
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
	waitForUI(t, tt, func() bool { return !tt.HasText("已连接") && tt.HasText("主机") })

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
	ps7State := ipc.PS7NotInstalled
	quitCalled := false
	var savedTermCfg platform.TerminalConfig

	app := NewWithConfig(Config{
		AppName:   "常连",
		AppSlogan: "一次认证，处处复用。",
		Manager:   mgr,
		TerminalOptions: func() []platform.TerminalOption {
			return []platform.TerminalOption{
				{ID: platform.TerminalAuto, Name: "自动"},
				{ID: "ghostty", Name: "Ghostty", Path: "/Applications/Ghostty.app"},
				{ID: platform.TerminalCustom, Name: "自定义"},
			}
		},
		LoadTerminalConfig: func() (platform.TerminalConfig, error) {
			return platform.TerminalConfig{AppID: platform.TerminalCustom, CustomPath: ""}, nil
		},
		SaveTerminalConfig: func(cfg platform.TerminalConfig) error {
			savedTermCfg = cfg
			return nil
		},
		AIRuleSnippet: func() string {
			return "## Windows SSH\nUse ressh exec <host> -- <cmd>"
		},
		PS7ShimSnippet: func() string {
			return "# >>> ssh-continue >>>\nfunction ssh { ressh @args }\n# <<< ssh-continue <<<"
		},
		DetectCompat: func() ipc.CompatReport {
			rep := defaultFallbackCompat()
			rep.PS7Found = true
			rep.PS7State = ps7State
			return rep
		},
		InstallPS7Shim: func() (string, error) {
			installed = true
			ps7State = ipc.PS7Installed
			return `C:\Users\dev\Documents\PowerShell\Microsoft.PowerShell_profile.ps1`, nil
		},
		UninstallPS7Shim: func() (string, error) {
			ps7State = ipc.PS7NotInstalled
			return `C:\Users\dev\Documents\PowerShell\Microsoft.PowerShell_profile.ps1`, nil
		},
		IsWindows: true,
	})
	app.onQuit = func() { quitCalled = true }
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, float32(computePopoverHeight(pageSettings, 1, 0, false, true, true, false)))
	defer tt.Close()

	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}

	// Save custom terminal path (scroll down to terminal & TOTP cards inside Windows Settings ScrollView)
	tt.Scroll(ui.Point{X: 180, Y: 280}, 0, 260)
	if err := tt.Click("终端路径"); err != nil {
		t.Fatal(err)
	}
	tt.Type("/Applications/Ghostty.app")
	if err := tt.Click("保存路径"); err != nil {
		t.Fatal(err)
	}
	if savedTermCfg.AppID != platform.TerminalCustom || savedTermCfg.CustomPath != "/Applications/Ghostty.app" {
		t.Fatalf("unexpected saved terminal config: %+v", savedTermCfg)
	}

	// Settings must no longer expose the misplaced global TOTP form.
	if tt.HasText("动态码") {
		t.Fatalf("Settings should not contain per-host 动态码 card, texts: %q", tt.Texts())
	}

	// Scroll back to top of Windows Settings, expand Agent 配置, open 更多 -> 规则 preview modal, and copy AI rule snippet
	tt.Scroll(ui.Point{X: 180, Y: 280}, 0, -260)
	if err := tt.Click("Agent 配置"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("更多"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("规则"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("复制"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已复制") || tt.Clipboard() == "" {
		t.Fatalf("expected AI rule copied to clipboard, got %q", tt.Clipboard())
	}
	if err := tt.Click("关闭"); err != nil {
		t.Fatal(err)
	}

	// Scroll down if needed to reach PS7 card after expanding Agent 配置
	tt.Scroll(ui.Point{X: 180, Y: 280}, 0, 180)

	// Copy PS7 shim
	if err := tt.Click("复制脚本"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已复制") || tt.Clipboard() == "" {
		t.Fatalf("expected PS7 snippet copied to clipboard, got %q", tt.Clipboard())
	}

	// Configure PS7 shim (mutually exclusive 配置 -> 取消配置, no legacy 安装脚本/卸载脚本)
	if tt.HasText("安装脚本") || tt.HasText("卸载脚本") || tt.HasExactText("取消配置") {
		t.Fatalf("unexpected legacy PS7 buttons: %q", tt.Texts())
	}
	if err := tt.Click("配置 PS7"); err != nil {
		t.Fatal(err)
	}
	if !installed || !tt.HasText("已配置") || !tt.HasExactText("取消配置") {
		t.Fatalf("expected InstallPS7Shim invoked and switched to 取消配置, installed=%v texts=%q", installed, tt.Texts())
	}
	if _, ok := tt.AccessNamed("配置 PS7"); ok {
		t.Fatalf("expected 配置 PS7 button replaced by 取消配置 PS7 once PS7Installed")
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

	// Return to main list and configure TOTP directly on read-only ssh_config host corp-jump.
	if err := tt.Click("返回"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return !tt.HasText("已连接") && tt.HasText("corp-jump")
	})
	_ = creds.Set("corp-jump", core.CredPassword, "keep-pass")
	if err := tt.Click("动态码"); err != nil {
		t.Fatalf("expected per-host 动态码 button on ssh_config host: %v", err)
	}
	if !tt.HasText("corp-jump") {
		t.Fatalf("expected corp-jump pill in TOTP dialog, texts: %q", tt.Texts())
	}
	tt.Type("JBSWY3DPEHPK3PXP")
	if err := tt.Click("保存"); err != nil {
		t.Fatal(err)
	}
	if got, ok, _ := creds.Get("corp-jump", core.CredTOTPSecret); !ok || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("expected TOTP secret saved, got ok=%v secret=%q", ok, got)
	}

	// Re-open TOTP dialog -> shows 已配置 and 清除 removes ONLY TOTP (keeps password intact).
	if err := tt.Click("动态码"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已配置") || !tt.HasText("清除") {
		t.Fatalf("expected 已配置 + 清除 in TOTP dialog, texts: %q", tt.Texts())
	}
	if err := tt.Click("清除"); err != nil {
		t.Fatal(err)
	}
	if creds.Has("corp-jump", core.CredTOTPSecret) {
		t.Fatal("expected TOTP secret deleted after 清除")
	}
	if !creds.Has("corp-jump", core.CredPassword) {
		t.Fatal("expected password preserved when clearing TOTP only")
	}

	if err := tt.Click("清凭据"); err != nil {
		t.Fatalf("expected 清凭据 still available for remaining password: %v", err)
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
	// Outer corners outside the pearl-white squircle base must be transparent.
	for _, pt := range [][2]int{{0, 0}, {1023, 0}, {0, 1023}, {1023, 1023}} {
		_, _, _, a := appImg.At(pt[0], pt[1]).RGBA()
		if a != 0 {
			t.Fatalf("expected transparent corner at (%d,%d), got alpha=%d", pt[0], pt[1], a)
		}
	}
}

func TestWindowsLayoutShortcutAndAdaptiveHeight(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "github.com", HostName: "ssh.github.com", User: "git", Port: 443, Source: "ssh_config"},
			{Alias: "201", HostName: "192.168.210.201", User: "root", Port: 2222, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	mgr := core.NewManager(loader, backend, newFakeCredStore(), nil)
	_ = mgr.RefreshHosts()
	_, _ = mgr.AddAdhoc("root@192.168.210.126")
	_ = mgr.Connect(context.Background(), "root@192.168.210.126")

	var resizedHeights []int
	app := NewWithConfig(Config{
		Manager:      mgr,
		OpenTerminal: func(string) error { return nil },
		IsWindows:    true,
	})
	app.onResize = func(_, h int) {
		resizedHeights = append(resizedHeights, h)
	}
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, defaultPopoverHeight)
	defer tt.Close()

	if !tt.HasText("Ctrl + F") {
		t.Fatalf("expected Windows Ctrl + F search hint, texts: %q", tt.Texts())
	}
	if !tt.HasText("已连接") || !tt.HasText("192.168.210.126") || !tt.HasText("root@192.168.210.126:22") {
		t.Fatalf("expected ad-hoc title/subtitle without duplicated user, texts: %q", tt.Texts())
	}
	if !tt.HasText("主机") || !tt.HasExactText("2") || !tt.HasText("git@ssh.github.com:443") {
		t.Fatalf("expected idle host group count 2 and github entry, texts: %q", tt.Texts())
	}

	// Ctrl+F focuses search on Windows
	tt.Key(ui.Ctrl, ui.KeyF)
	if !tt.Focused("搜索主机") {
		t.Fatalf("expected Ctrl+F to focus 搜索主机 in Windows mode")
	}

	if len(resizedHeights) == 0 {
		t.Fatalf("expected adaptive height callback to fire")
	}
	smallH := computePopoverHeight(pageMain, 0, 1, false, true, false, false)
	medH := computePopoverHeight(pageMain, 1, 2, false, true, false, false)
	manyH := computePopoverHeight(pageMain, 4, 12, false, true, false, false)
	if !(smallH < medH && medH < manyH && manyH == maxPopoverHeight) {
		t.Fatalf("unexpected adaptive heights: small=%d med=%d many=%d max=%d", smallH, medH, manyH, maxPopoverHeight)
	}

	assertCleanReactivity(t, tt)
}

func TestMacSSHMuxDetectionAndOneClickEnable(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "prod", HostName: "10.0.1.5", User: "ops", Port: 22, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	mgr := core.NewManager(loader, backend, newFakeCredStore(), nil)
	_ = mgr.RefreshHosts()

	var mu sync.Mutex
	muxState := sshcfg.MuxStatus{Enabled: false, Managed: false}

	app := NewWithConfig(Config{
		Manager: mgr,
		CheckSSHMux: func() sshcfg.MuxStatus {
			mu.Lock()
			defer mu.Unlock()
			return muxState
		},
		EnableSSHMux: func() error {
			mu.Lock()
			muxState = sshcfg.MuxStatus{
				Enabled:       true,
				Managed:       true,
				ControlMaster: "auto",
				ControlPath:   "~/.ssh/cm/%C",
			}
			mu.Unlock()
			return nil
		},
		DisableSSHMux: func() error {
			mu.Lock()
			muxState = sshcfg.MuxStatus{Enabled: false, Managed: false}
			mu.Unlock()
			return nil
		},
		IsWindows: false,
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, float32(computePopoverHeight(pageSettings, 0, 1, false, false, false, true)))
	defer tt.Close()

	// 1. Main view surfaces compact one-click bar when mux is disabled
	if !tt.HasText("未开启复用") || !tt.HasText("一键开启") {
		t.Fatalf("expected 未开启复用 + 一键开启 on main panel, texts: %q", tt.Texts())
	}

	// 2. Clicking 一键开启 enables mux and hides the bar
	if err := tt.Click("一键开启"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return !tt.HasText("未开启复用")
	})

	// 3. Settings displays SSH 复用 已开启 + ControlPath + 移除配置
	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("SSH 复用") || !tt.HasText("已开启") || !tt.HasText("~/.ssh/cm/%C") || !tt.HasText("移除配置") {
		t.Fatalf("expected enabled SSH mux card in Settings, texts: %q", tt.Texts())
	}

	// 4. Removing managed mux config transitions back to 未开启 + 开启复用
	if err := tt.Click("移除配置"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("未开启") && tt.HasText("开启复用")
	})

	// 5. Enabling from Settings works cleanly
	if err := tt.Click("开启复用"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("已开启") && tt.HasText("~/.ssh/cm/%C")
	})

	assertCleanReactivity(t, tt)
}

func TestProxySessionDropdownCreateEditAndCycleProtection(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	cfgPath := sshcfg.DefaultConfigPath()
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(`
Host jump-offline
    HostName 10.0.0.11
    User bastion

Host jump-online
    HostName 10.0.0.12
    User ops
`), 0o600); err != nil {
		t.Fatal(err)
	}

	loader := sshcfg.NewLoader(cfgPath)
	if err := loader.SaveHost(core.HostEntry{
		Alias:     "legacy-box",
		HostName:  "10.0.0.99",
		User:      "root",
		ProxyJump: "legacy-a,legacy-b",
	}); err != nil {
		t.Fatal(err)
	}

	var connMu sync.Mutex
	connectedHosts := make(map[string]core.HostEntry)
	backend := newFakeBackend()
	backend.connected["jump-online"] = true
	backend.connectFn = func(_ context.Context, host core.HostEntry, _ core.AuthPrompter, _ core.CredStore) error {
		connMu.Lock()
		connectedHosts[host.Alias] = host
		connMu.Unlock()
		return nil
	}

	mgr := core.NewManager(loader, backend, newFakeCredStore(), nil)
	mgr.SetHostStore(loader)
	if err := mgr.RefreshHosts(); err != nil {
		t.Fatal(err)
	}
	mgr.RefreshStatuses(context.Background())

	// Verify buildProxySelectOptions includes disconnected sessions, excludes self/cycles, and preserves legacy values.
	snap := mgr.Snapshot()
	optsNew := buildProxySelectOptions(snap, "", "")
	if !slices.Contains(optsNew, noProxyLabel) || !slices.Contains(optsNew, "jump-offline") || !slices.Contains(optsNew, "jump-online") {
		t.Fatalf("expected all saved sessions (including disconnected) in proxy options, got %v", optsNew)
	}
	optsLegacy := buildProxySelectOptions(snap, "legacy-box", "legacy-a,legacy-b")
	if slices.Contains(optsLegacy, "legacy-box") {
		t.Fatalf("self alias must be excluded from proxy options: %v", optsLegacy)
	}
	if !slices.Contains(optsLegacy, "legacy-a,legacy-b") {
		t.Fatalf("expected preserved legacy ProxyJump in edit options, got %v", optsLegacy)
	}

	app := NewWithConfig(Config{Manager: mgr})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, 480)
	defer tt.Close()

	// 1. Create a new host: Advanced section ("高级配置") is collapsed by default; expand it to select proxy.
	if err := tt.Click("新建"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("代理") || tt.HasText(noProxyLabel) {
		t.Fatalf("expected 代理 collapsed by default under 高级配置, texts: %q", tt.Texts())
	}
	if err := tt.Click("高级配置"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText(noProxyLabel) {
		t.Fatalf("expected default %q after expanding 高级配置, texts: %q", noProxyLabel, tt.Texts())
	}
	if err := tt.Click("名称"); err != nil {
		t.Fatal(err)
	}
	tt.Type("inner-db")
	if err := tt.Click("地址"); err != nil {
		t.Fatal(err)
	}
	tt.Type("10.0.9.5")
	if err := tt.Click("代理"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("jump-offline"); err != nil {
		t.Fatalf("failed selecting disconnected session jump-offline: %v", err)
	}
	if err := tt.Click("保存并连接"); err != nil {
		t.Fatal(err)
	}

	waitForUI(t, tt, func() bool {
		connMu.Lock()
		h, ok := connectedHosts["inner-db"]
		connMu.Unlock()
		return ok && h.ProxyJump == "jump-offline" && tt.HasText("inner-db")
	})

	// 2. Verify saved host persists ProxyJump and cycle helper excludes inner-db when editing jump-offline.
	resolved, err := loader.Resolve("inner-db")
	if err != nil || resolved.ProxyJump != "jump-offline" {
		t.Fatalf("expected persisted ProxyJump=jump-offline, got %+v err=%v", resolved, err)
	}
	optsCycle := buildProxySelectOptions(mgr.Snapshot(), "jump-offline", "")
	if slices.Contains(optsCycle, "jump-offline") || slices.Contains(optsCycle, "inner-db") {
		t.Fatalf("cycle-forming host inner-db must be excluded when editing jump-offline, got %v", optsCycle)
	}

	// 3. Re-open edit form for inner-db: collapsed by default with 已配置 badge; expand to echo & clear proxy.
	if err := tt.Click("搜索主机"); err != nil {
		t.Fatal(err)
	}
	tt.Type("inner-db")
	if err := tt.Click("编辑"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("高级配置") || !tt.HasText("已配置") || tt.HasText("jump-offline") {
		t.Fatalf("expected collapsed 高级配置 with 已配置 badge on edit, texts: %q", tt.Texts())
	}
	if err := tt.Click("高级配置"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("jump-offline") {
		t.Fatalf("expected edit form to echo ProxyJump jump-offline after expanding, texts: %q", tt.Texts())
	}
	if err := tt.Click("代理"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click(noProxyLabel); err != nil {
		t.Fatalf("failed switching back to %s: %v", noProxyLabel, err)
	}
	if err := tt.Click("保存"); err != nil {
		t.Fatal(err)
	}

	resolvedCleared, err := loader.Resolve("inner-db")
	if err != nil || resolvedCleared.ProxyJump != "" {
		t.Fatalf("expected ProxyJump cleared to empty after selecting %s, got %+v err=%v", noProxyLabel, resolvedCleared, err)
	}

	assertCleanReactivity(t, tt)
}

func TestSubtitleAvoidsDuplicateUsernameAndGitHubDetection(t *testing.T) {
	// 1. Ad-hoc user@host -> clean host title + single user@host:port subtitle
	h1 := core.HostEntry{Alias: "root@192.168.210.126", HostName: "192.168.210.126", User: "root", Port: 22, Source: "adhoc"}
	t1 := displayHostTitle(h1)
	if t1 != "192.168.210.126" || formatHostSubtitle(h1, t1) != "root@192.168.210.126:22" {
		t.Fatalf("adhoc formatting got title=%q sub=%q", t1, formatHostSubtitle(h1, t1))
	}

	// 2. Config alias already starting with user@ -> subtitle omits repeated user@
	h2 := core.HostEntry{Alias: "admin@box", HostName: "10.0.0.5", User: "admin", Port: 2222, Source: "ssh_config"}
	t2 := displayHostTitle(h2)
	if t2 != "admin@box" || formatHostSubtitle(h2, t2) != "10.0.0.5:2222" {
		t.Fatalf("alias-with-user formatting got title=%q sub=%q", t2, formatHostSubtitle(h2, t2))
	}

	// 3. HostName itself containing user@ -> never produces user@user@host
	h3 := core.HostEntry{Alias: "srv", HostName: "ops@10.0.0.8", User: "ops", Port: 22, Source: "ssh_config"}
	if got := formatHostSubtitle(h3, displayHostTitle(h3)); got != "ops@10.0.0.8:22" {
		t.Fatalf("duplicate user in HostName got %q", got)
	}

	// 4. GitHub host detection
	if !isGitHubHost(core.HostEntry{Alias: "github.com", HostName: "ssh.github.com"}) {
		t.Fatal("expected github.com detected")
	}
	if !isGitHubHost(core.HostEntry{Alias: "work-gh", HostName: "ssh.github.com"}) {
		t.Fatal("expected ssh.github.com detected")
	}
	if isGitHubHost(core.HostEntry{Alias: "201", HostName: "192.168.210.201"}) {
		t.Fatal("unexpected GitHub match for IP host")
	}
}

func TestWindowsAgentSetupAndCompatChecks(t *testing.T) {
	tmpHome := t.TempDir()
	execDir := filepath.Join(t.TempDir(), "appdir")
	pathDir := filepath.Join(t.TempDir(), "pathdir")
	profilePath := filepath.Join(tmpHome, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1")
	if err := os.MkdirAll(execDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pathDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Put ressh.exe in execDir/bin (not yet in pathDir -> CLI: 正常, PATH: 缺失).
	binDir := filepath.Join(execDir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ressh.exe"), []byte("exe"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Seed mixed agent states in isolated tmpHome:
	// - Codex: configured & up-to-date
	// - Claude Code: outdated rule block
	// - Antigravity: detected directory, unconfigured
	// - Cursor: not detected
	var envMu sync.Mutex
	curPathEnv := pathDir
	serviceUp := true
	ps7Found := false

	makeEnv := func() ipc.AgentEnv {
		envMu.Lock()
		pe := curPathEnv
		up := serviceUp
		envMu.Unlock()
		return ipc.AgentEnv{
			HomeDir:     tmpHome,
			PathEnv:     pe,
			ExecDir:     execDir,
			ProfilePath: profilePath,
			Endpoint:    `\\.\pipe\ssh-continue-ui-test`,
			PingFn: func(context.Context) error {
				if up {
					return nil
				}
				return errors.New("offline")
			},
		}
	}

	if _, err := ipc.ConfigureAgent(makeEnv(), ipc.AgentCodex); err != nil {
		t.Fatal(err)
	}
	if _, err := ipc.ConfigureAgent(makeEnv(), ipc.AgentClaude); err != nil {
		t.Fatal(err)
	}
	claudeRulePath := filepath.Join(tmpHome, ".claude", "CLAUDE.md")
	if err := os.WriteFile(claudeRulePath, []byte("# User Note\n\n# >>> ssh-continue >>>\nstale v0\n# <<< ssh-continue <<<\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmpHome, ".gemini", "config"), 0o755); err != nil {
		t.Fatal(err)
	}

	var configuredCalls []string
	var configuredMu sync.Mutex

	mgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)
	uiCfg := Config{
		Manager:        mgr,
		AIRuleSnippet:  ipc.AIRuleSnippet,
		PS7ShimSnippet: ipc.PS7ShimSnippet,
		InstallPS7Shim: func() (string, error) {
			return profilePath, ipc.InstallPS7Shim(profilePath)
		},
		UninstallPS7Shim: func() (string, error) {
			return profilePath, ipc.UninstallPS7Shim(profilePath)
		},
		DetectCompat: func() ipc.CompatReport {
			rep := ipc.CheckWindowsCompat(context.Background(), makeEnv())
			envMu.Lock()
			rep.PS7Found = ps7Found
			envMu.Unlock()
			return rep
		},
		ConfigureAgent: func(id string) error {
			configuredMu.Lock()
			configuredCalls = append(configuredCalls, id)
			configuredMu.Unlock()
			_, err := ipc.ConfigureAgent(makeEnv(), id)
			return err
		},
		ConfigureAllAgents: func() error {
			_, err := ipc.ConfigureAllAgents(makeEnv())
			return err
		},
		RestoreAgent: func(id string) error {
			return ipc.RestoreAgent(makeEnv(), id)
		},
		RestoreAllAgents: func() error {
			_, err := ipc.RestoreAllAgents(makeEnv())
			return err
		},
		IsWindows: true,
	}

	// Optional PNG render hook for visual verification without leaving temp test files.
	if outPNG := strings.TrimSpace(os.Getenv("SSH_CONTINUE_SCREENSHOT_OUT")); outPNG != "" {
		_ = ipc.InstallPS7Shim(profilePath)
		envMu.Lock()
		curPathEnv = pathDir + string(filepath.ListSeparator) + execDir
		envMu.Unlock()

		previewApp := NewWithConfig(uiCfg)
		previewApp.initialMode = pageSettings
		img := ui.Render(previewApp.View, defaultPopoverWidth, maxPopoverHeight, 2)
		previewApp.Close()

		if err := os.MkdirAll(filepath.Dir(outPNG), 0o755); err != nil {
			t.Fatalf("mkdir screenshot dir: %v", err)
		}
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			t.Fatalf("encode screenshot png: %v", err)
		}
		if err := os.WriteFile(outPNG, buf.Bytes(), 0o644); err != nil {
			t.Fatalf("write screenshot png: %v", err)
		}

		// Reset PATH & PS7 back to initial test setup before interactive assertions below.
		_ = ipc.UninstallPS7Shim(profilePath)
		envMu.Lock()
		curPathEnv = pathDir
		envMu.Unlock()
	}

	// Verify Windows Settings popover height grows when Agent 配置 expands.
	winCollapsedH := computePopoverHeight(pageSettings, 0, 0, false, true, false, false, false)
	winExpandedH := computePopoverHeight(pageSettings, 0, 0, false, true, false, false, true)
	if !(winCollapsedH < winExpandedH && winExpandedH == maxPopoverHeight) {
		t.Fatalf("expected Windows Settings height to grow on expand: collapsed=%d expanded=%d max=%d", winCollapsedH, winExpandedH, maxPopoverHeight)
	}

	app := NewWithConfig(uiCfg)
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, maxPopoverHeight)
	defer tt.Close()

	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}

	// 1. Agent 配置 is collapsed by default with compact summary badge ("待更新") and hides rows/action bar.
	if !tt.HasText("Agent 配置") || !tt.HasText("待更新") {
		t.Fatalf("expected collapsed Agent 配置 header with 待更新 badge; texts: %q", tt.Texts())
	}
	for _, hidden := range []string{"一键配置", "全部恢复", "复制规则", "Codex", "Claude Code", "Antigravity", "Cursor", "WorkBuddy AI", "TRAE", "Qoder"} {
		if tt.HasText(hidden) {
			t.Fatalf("expected %q hidden while Agent 配置 is collapsed; texts: %q", hidden, tt.Texts())
		}
	}
	if tt.HasText("窗口") {
		t.Fatalf("Settings must not render removed 窗口 card; texts: %q", tt.Texts())
	}

	// Expand Agent 配置 and verify detected agents shown in main list, undetected folded in 未检测 (4).
	if err := tt.Click("Agent 配置"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Agent 配置", "一键配置", "全部更新", "更多",
		"Codex", "Claude Code", "Antigravity", "未检测 (4)",
		"已配置", "待更新", "未配置",
		"环境检测", "CLI", "PATH", "复用服务", "PS7",
		"正常", "缺失", "运行中",
	} {
		if !tt.HasText(want) {
			t.Fatalf("missing expected Windows Settings label %q; visible texts: %q", want, tt.Texts())
		}
	}
	for _, removed := range []string{"重新检测", "安装脚本", "卸载脚本", "已检测", "未检测 (0)"} {
		if tt.HasText(removed) {
			t.Fatalf("unexpected legacy/removed label %q; visible texts: %q", removed, tt.Texts())
		}
	}
	// Undetected agents are collapsed by default.
	for _, hidden := range []string{"Cursor", "WorkBuddy AI", "TRAE", "Qoder"} {
		if tt.HasText(hidden) {
			t.Fatalf("undetected agent %q should be collapsed under 未检测 (4) by default", hidden)
		}
	}

	// Expand 未检测 (4) and verify undetected agents render below detected agents with disabled 配置 buttons.
	if err := tt.Click("未检测 (4)"); err != nil {
		t.Fatal(err)
	}
	installedOrder := []string{"Codex", "Claude Code", "Antigravity"}
	uninstalledOrder := []string{"Cursor", "WorkBuddy AI", "TRAE", "Qoder"}
	var maxInstalledY float32
	for _, name := range installedOrder {
		r, ok := tt.Find(name)
		if !ok {
			t.Fatalf("missing detected agent %q", name)
		}
		if r.Y > maxInstalledY {
			maxInstalledY = r.Y
		}
	}
	for _, name := range uninstalledOrder {
		r, ok := tt.Find(name)
		if !ok {
			t.Fatalf("missing undetected agent %q", name)
		}
		if r.Y <= maxInstalledY {
			t.Fatalf("expected undetected agent %q (Y=%.1f) below detected agents (maxY=%.1f)", name, r.Y, maxInstalledY)
		}
		btnLabel := "配置 " + name
		info, ok := tt.AccessNamed(btnLabel)
		if !ok || !info.Disabled {
			t.Fatalf("expected %q button disabled for undetected agent, got ok=%v disabled=%v", btnLabel, ok, info.Disabled)
		}
	}

	// Clicking an undetected agent's disabled 配置 button must NOT invoke ConfigureAgent.
	_ = tt.Click("配置 Cursor")
	configuredMu.Lock()
	callsAfterDisabledClick := len(configuredCalls)
	configuredMu.Unlock()
	if callsAfterDisabledClick != 0 {
		t.Fatalf("disabled 配置 Cursor must not trigger ConfigureAgent, calls=%v", configuredCalls)
	}
	// Collapse 未检测 (4) back.
	if err := tt.Click("未检测 (4)"); err != nil {
		t.Fatal(err)
	}

	// 2. Update outdated Claude Code -> transitions away from 待更新 while keeping # User Note.
	if err := tt.Click("更新 Claude Code"); err != nil {
		t.Fatalf("click 更新 Claude Code failed: %v", err)
	}
	if tt.HasText("待更新") || !tt.HasText("已更新") {
		t.Fatalf("expected Claude Code updated cleanly, texts: %q", tt.Texts())
	}

	// 3. Configure detected Antigravity -> transitions immediately to 已配置.
	if err := tt.Click("配置 Antigravity"); err != nil {
		t.Fatalf("click 配置 Antigravity failed: %v", err)
	}
	if !tt.HasText("已配置") {
		t.Fatalf("expected Antigravity transitioned to 已配置, texts: %q", tt.Texts())
	}

	// 4. One-click 一键配置 configures detected agents without polluting undetected ones.
	if err := tt.Click("一键配置"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("待更新") || !tt.HasText("未检测 (4)") {
		t.Fatalf("expected undetected agents to stay folded after 一键配置, texts: %q", tt.Texts())
	}

	// Scroll down to interact with PS7 & 环境检测 cards while Agent 配置 is expanded.
	tt.Scroll(ui.Point{X: 180, Y: 280}, 0, 260)

	// 5. PS7 3-state & outdated tests:
	// 5a. !PS7Found & PS7NotInstalled -> badge 未安装, button 配置 is disabled!
	if ps7Btn, ok := tt.AccessNamed("配置 PS7"); !ok || !ps7Btn.Disabled {
		t.Fatalf("expected PS7 配置 button disabled when !PS7Found, got ok=%v disabled=%v", ok, ps7Btn.Disabled)
	}
	if _, ok := tt.AccessNamed("取消配置 PS7"); ok {
		t.Fatalf("expected 取消配置 hidden when PS7NotInstalled, texts: %q", tt.Texts())
	}

	// 5b. Re-enter Settings with PS7Found=true -> auto-refreshes -> badge 未配置, button 配置 enabled!
	envMu.Lock()
	ps7Found = true
	envMu.Unlock()
	if err := tt.Click("返回"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("未配置") {
		t.Fatalf("expected 未配置 badge when PS7Found && PS7NotInstalled, texts: %q", tt.Texts())
	}
	if ps7Btn, ok := tt.AccessNamed("配置 PS7"); !ok || ps7Btn.Disabled {
		t.Fatalf("expected PS7 配置 button enabled when PS7Found, got ok=%v disabled=%v", ok, ps7Btn.Disabled)
	}

	// 5c. Click 配置 PS7 -> installs PS7 shim -> badge 已配置, ONLY 取消配置 button shown (no 配置)!
	if err := tt.Click("配置 PS7"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已配置") || !tt.HasExactText("取消配置") {
		t.Fatalf("expected 已配置 + 取消配置 after configuring PS7, texts: %q", tt.Texts())
	}
	if _, ok := tt.AccessNamed("配置 PS7"); ok {
		t.Fatalf("expected 配置 PS7 button hidden when PS7Installed")
	}

	// 5d. Click 取消配置 PS7 -> uninstalls PS7 shim -> badge 未配置, button reverts to 配置 (no 取消配置)!
	if err := tt.Click("取消配置 PS7"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("未配置") || tt.HasExactText("取消配置") {
		t.Fatalf("expected 未配置 and hidden 取消配置 button after uninstalling PS7, texts: %q", tt.Texts())
	}
	if _, ok := tt.AccessNamed("取消配置 PS7"); ok {
		t.Fatalf("expected 取消配置 PS7 button hidden after uninstalling PS7")
	}
	if ps7Btn, ok := tt.AccessNamed("配置 PS7"); !ok || ps7Btn.Disabled {
		t.Fatalf("expected enabled 配置 PS7 button restored after 取消配置, ok=%v disabled=%v", ok, ps7Btn.Disabled)
	}

	// 5e. Outdated PS7 shim -> re-enter Settings auto-refreshes -> shows 待更新 + 更新配置 + 取消配置!
	if err := os.MkdirAll(filepath.Dir(profilePath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profilePath, []byte("# >>> ssh-continue >>>\nfunction ssh { sshc @args }\n# <<< ssh-continue <<<\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("返回"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("待更新") || !tt.HasExactText("更新配置") || !tt.HasExactText("取消配置") {
		t.Fatalf("expected 待更新 + 更新配置 + 取消配置 for outdated PS7, texts: %q", tt.Texts())
	}
	if err := tt.Click("更新配置 PS7"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已配置") || tt.HasExactText("更新配置") || !tt.HasExactText("取消配置") {
		t.Fatalf("expected 更新配置 to transition to 已配置 with only 取消配置, texts: %q", tt.Texts())
	}

	// 6. Add binDir to PATH & toggle service offline -> re-enter Settings auto-refreshes 2x2 grid (no manual 重新检测)!
	envMu.Lock()
	curPathEnv = pathDir + string(filepath.ListSeparator) + binDir
	serviceUp = false
	envMu.Unlock()
	if err := tt.Click("返回"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("缺失") || !tt.HasText("未连接") {
		t.Fatalf("expected PATH=正常 and 复用服务=未连接 on Settings auto-refresh, texts: %q", tt.Texts())
	}

	// 7. Expand Agent 配置 -> 更多 -> 全部恢复 -> removes managed skills/rules while preserving # User Note in CLAUDE.md.
	if err := tt.Click("Agent 配置"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("更多"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("全部恢复"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已恢复") {
		t.Fatalf("expected 已恢复 feedback, texts: %q", tt.Texts())
	}
	tt.Advance(2600 * time.Millisecond)
	if tt.HasText("已恢复") {
		t.Fatalf("expected transient 已恢复 feedback to auto-clear after 2.5s, texts: %q", tt.Texts())
	}
	claudeAfterRestore, err := os.ReadFile(claudeRulePath)
	if err != nil || string(claudeAfterRestore) != "# User Note\n" {
		t.Fatalf("expected user CLAUDE.md preserved as %q, got %q (err=%v)", "# User Note\n", string(claudeAfterRestore), err)
	}
	if err := tt.Click("更多"); err != nil {
		t.Fatal(err)
	}
	if restoreInfo, ok := tt.AccessNamed("全部恢复"); !ok || !restoreInfo.Disabled {
		t.Fatalf("expected 全部恢复 disabled when 0 agents are configured, got ok=%v disabled=%v", ok, restoreInfo.Disabled)
	}

	assertCleanReactivity(t, tt)

	// 8. Verify macOS Settings (IsWindows=false) never shows Windows Agent/Compat/PS7 cards.
	macApp := NewWithConfig(Config{
		Manager:   mgr,
		IsWindows: false,
	})
	defer macApp.Close()
	macTT := ui.NewTester(macApp.View, defaultPopoverWidth, defaultPopoverHeight)
	defer macTT.Close()
	if err := macTT.Click("设置"); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"Agent 配置", "环境检测", "PS7", "窗口"} {
		if macTT.HasText(forbidden) {
			t.Fatalf("macOS Settings must not render %q; texts: %q", forbidden, macTT.Texts())
		}
	}
	assertCleanReactivity(t, macTT)
}

func TestWindowsAgentAllUninstalledDisablesOneClickAndSortOrder(t *testing.T) {
	mgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)
	oneClickCalled := 0

	// 1. All 7 agents undetected -> header badge is 未检测, 一键配置 & 全部更新 & 全部恢复 disabled, 更多 -> 规则 enabled.
	appNone := NewWithConfig(Config{
		Manager:       mgr,
		IsWindows:     true,
		AIRuleSnippet: func() string { return "rule-snippet" },
		DetectCompat: func() ipc.CompatReport {
			return defaultFallbackCompat()
		},
		ConfigureAllAgents: func() error {
			oneClickCalled++
			return nil
		},
	})
	defer appNone.Close()

	ttNone := ui.NewTester(appNone.View, defaultPopoverWidth, maxPopoverHeight)
	defer ttNone.Close()
	if err := ttNone.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if !ttNone.HasText("Agent 配置") || !ttNone.HasText("未检测") {
		t.Fatalf("expected collapsed header with 未检测 badge, texts: %q", ttNone.Texts())
	}
	if err := ttNone.Click("Agent 配置"); err != nil {
		t.Fatal(err)
	}
	if info, ok := ttNone.AccessNamed("一键配置"); !ok || !info.Disabled {
		t.Fatalf("expected 一键配置 disabled when 0 agents detected, got ok=%v disabled=%v", ok, info.Disabled)
	}
	if info, ok := ttNone.AccessNamed("全部更新"); !ok || !info.Disabled {
		t.Fatalf("expected 全部更新 disabled when 0 agents updatable, got ok=%v disabled=%v", ok, info.Disabled)
	}
	_ = ttNone.Click("一键配置")
	if oneClickCalled != 0 {
		t.Fatalf("disabled 一键配置 must not fire ConfigureAllAgents, called=%d", oneClickCalled)
	}
	if err := ttNone.Click("更多"); err != nil {
		t.Fatal(err)
	}
	if info, ok := ttNone.AccessNamed("全部恢复"); !ok || !info.Disabled {
		t.Fatalf("expected 全部恢复 disabled when 0 agents configured, got ok=%v disabled=%v", ok, info.Disabled)
	}
	if err := ttNone.Click("规则"); err != nil {
		t.Fatalf("更多 -> 规则 must stay enabled even when 0 agents detected: %v", err)
	}
	if err := ttNone.Click("复制"); err != nil {
		t.Fatal(err)
	}
	if ttNone.Clipboard() != "rule-snippet" {
		t.Fatalf("expected rule-snippet copied, got %q", ttNone.Clipboard())
	}
	if err := ttNone.Click("关闭"); err != nil {
		t.Fatal(err)
	}
	assertCleanReactivity(t, ttNone)

	// 2. Stable sort: TRAE & Qoder detected while earlier agents undetected -> TRAE & Qoder appear first, others folded in 未检测 (5).
	appMixed := NewWithConfig(Config{
		Manager:   mgr,
		IsWindows: true,
		DetectCompat: func() ipc.CompatReport {
			rep := defaultFallbackCompat()
			for i := range rep.Agents {
				switch rep.Agents[i].ID {
				case ipc.AgentTrae:
					rep.Agents[i].Detected = true
				case ipc.AgentQoder:
					rep.Agents[i].Detected = true
					rep.Agents[i].Configured = true
				}
			}
			return rep
		},
	})
	defer appMixed.Close()

	ttMixed := ui.NewTester(appMixed.View, defaultPopoverWidth, maxPopoverHeight)
	defer ttMixed.Close()
	if err := ttMixed.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if !ttMixed.HasText("已配置 1") {
		t.Fatalf("expected collapsed summary badge 已配置 1, texts: %q", ttMixed.Texts())
	}
	if err := ttMixed.Click("Agent 配置"); err != nil {
		t.Fatal(err)
	}
	if err := ttMixed.Click("未检测 (5)"); err != nil {
		t.Fatal(err)
	}
	traeR, okT := ttMixed.Find("TRAE")
	qoderR, okQ := ttMixed.Find("Qoder")
	codexR, okC := ttMixed.Find("Codex")
	workR, okW := ttMixed.Find("WorkBuddy AI")
	if !okT || !okQ || !okC || !okW {
		t.Fatalf("missing expected agents: trae=%v qoder=%v codex=%v workbuddy=%v", okT, okQ, okC, okW)
	}
	if !(traeR.Y < qoderR.Y && qoderR.Y < codexR.Y && codexR.Y < workR.Y) {
		t.Fatalf("expected detected TRAE(%.1f) < Qoder(%.1f) < undetected Codex(%.1f) < WorkBuddy(%.1f)", traeR.Y, qoderR.Y, codexR.Y, workR.Y)
	}
	assertCleanReactivity(t, ttMixed)
}

func TestConnectionErrorSummaryAndDetailDialog(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "201", HostName: "192.168.1.201", User: "root", Port: 2222, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	fullErr := `ssh: handshake failed: host key mismatch for 192.168.1.201:2222: remote ssh-ed25519 SHA256:newKeyFingerprint does not match C:\Users\demo\.ssh\known_hosts (known_hosts:14 expects ssh-ed25519 SHA256:oldKeyFingerprint); refusing connection (run: ssh-keygen -R "[192.168.1.201]:2222")`
	attempts := 0
	var attemptsMu sync.Mutex
	backend.connectFn = func(ctx context.Context, host core.HostEntry, prompter core.AuthPrompter, creds core.CredStore) error {
		attemptsMu.Lock()
		attempts++
		n := attempts
		attemptsMu.Unlock()
		if n == 1 {
			return errors.New(fullErr)
		}
		return nil
	}

	creds := newFakeCredStore()
	mgr := core.NewManager(loader, backend, creds, nil)
	if err := mgr.RefreshHosts(); err != nil {
		t.Fatal(err)
	}

	app := NewWithConfig(Config{
		Manager:   mgr,
		IsWindows: true,
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, defaultPopoverHeight)
	defer tt.Close()

	// Trigger failed connection.
	if err := tt.Click("连接"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("失败") && tt.HasText("主机密钥不匹配") && tt.HasText("详情")
	})

	// Open full error modal via "报错详情 201".
	if err := tt.Click("报错详情 201"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("连接失败") || !tt.HasText(fullErr) || !tt.HasText(`ssh-keygen -R "[192.168.1.201]:2222"`) {
		t.Fatalf("expected full error text and fix command in modal, texts: %q", tt.Texts())
	}

	// Copy fix command.
	if err := tt.Click("复制命令"); err != nil {
		t.Fatal(err)
	}
	if got := tt.Clipboard(); got != `ssh-keygen -R "[192.168.1.201]:2222"` {
		t.Fatalf("clipboard after 复制命令 = %q", got)
	}
	if !tt.HasText("已复制") {
		t.Fatalf("expected 已复制 indicator, texts: %q", tt.Texts())
	}

	// Copy full raw error.
	if err := tt.Click("复制"); err != nil {
		t.Fatal(err)
	}
	if got := tt.Clipboard(); got != fullErr {
		t.Fatalf("clipboard after 复制 = %q, want %q", got, fullErr)
	}

	// Close modal via 关闭 button.
	if err := tt.Click("关闭"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("连接失败") {
		t.Fatalf("expected modal closed after 关闭, texts: %q", tt.Texts())
	}

	// Re-open by clicking the red error summary text directly, then dismiss via Escape.
	if err := tt.Click("主机密钥不匹配"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("连接失败") {
		t.Fatalf("expected modal opened when clicking error summary, texts: %q", tt.Texts())
	}
	tt.Key(0, ui.KeyEscape)
	if tt.HasText("连接失败") {
		t.Fatalf("expected modal dismissed by Escape, texts: %q", tt.Texts())
	}

	// Re-open and click 重试 -> closes modal and connects cleanly on attempt 2.
	if err := tt.Click("报错详情 201"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("重试"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return !tt.HasText("连接失败") && tt.HasText("已连接") && !tt.HasText("失败")
	})

	assertCleanReactivity(t, tt)
}

func TestWindowModesPinStandaloneSettingsEscapeAndDrag(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "edge-gw", HostName: "10.8.0.1", User: "ops", Port: 22, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	mgr := core.NewManager(loader, backend, newFakeCredStore(), nil)
	if err := mgr.RefreshHosts(); err != nil {
		t.Fatal(err)
	}

	var (
		cfgMu      sync.Mutex
		persisted  = platform.WindowConfig{Mode: platform.WindowModePopover}
		saveEvents []platform.WindowConfig
		hideCount  int
	)

	app := NewWithConfig(Config{
		Manager: mgr,
		LoadWindowConfig: func() (platform.WindowConfig, error) {
			cfgMu.Lock()
			defer cfgMu.Unlock()
			return persisted, nil
		},
		SaveWindowConfig: func(cfg platform.WindowConfig) error {
			cfgMu.Lock()
			persisted = cfg
			saveEvents = append(saveEvents, cfg)
			cfgMu.Unlock()
			return nil
		},
	})
	app.onHide = func() {
		hideCount++
	}
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, 480)
	defer tt.Close()

	// Secondary session to verify cross-session windowModeSig synchronization.
	ttPeer := ui.NewTester(app.View, defaultPopoverWidth, 480)
	defer ttPeer.Close()

	// 1. Default mode is popover: 置顶 exists and is unchecked; 独立 button is removed.
	if tt.Checked("置顶") {
		t.Fatal("expected 置顶 unchecked in default popover mode")
	}
	if _, ok := tt.Find("独立"); ok {
		t.Fatal("expected 独立 button removed from main header")
	}
	if err := tt.Click("独立"); err == nil {
		t.Fatal("expected clicking removed 独立 button to fail")
	}
	if !app.shouldHideOnBlur() {
		t.Fatal("expected shouldHideOnBlur() == true in popover mode without prompts/modals")
	}
	// Main header empty spacer area must be a window drag handle.
	if !tt.DragRegionAt(ui.Point{X: 150, Y: 28}) {
		t.Fatal("expected main header spacer region to be draggable (.DragWindow)")
	}

	tt.Key(0, ui.KeyEscape)
	if hideCount != 1 {
		t.Fatalf("expected Escape in popover mode to hide window once, hideCount=%d", hideCount)
	}

	// 2. Click 置顶 -> enters pinned mode, persists, syncs peer session, suppresses blur & main-page Escape hide.
	if err := tt.Click("置顶"); err != nil {
		t.Fatal(err)
	}
	if !tt.Checked("置顶") {
		t.Fatal("expected 置顶 checked in pinned mode")
	}
	if pinInfo, ok := tt.AccessNamed("置顶"); !ok || pinInfo.Description != "取消置顶" {
		t.Fatalf("expected active pin tooltip 取消置顶, got ok=%v desc=%q", ok, pinInfo.Description)
	}
	waitForUI(t, ttPeer, func() bool {
		return ttPeer.Checked("置顶")
	})
	if app.shouldHideOnBlur() {
		t.Fatal("expected shouldHideOnBlur() == false in pinned mode")
	}
	cfgMu.Lock()
	gotMode := persisted.Mode
	cfgMu.Unlock()
	if gotMode != platform.WindowModePinned {
		t.Fatalf("persisted mode = %q, want %q", gotMode, platform.WindowModePinned)
	}

	// Escape on main page in pinned mode must NOT hide window; Escape with search text still clears search.
	tt.Key(0, ui.KeyEscape)
	if hideCount != 1 {
		t.Fatalf("expected Escape in pinned mode NOT to hide window, hideCount=%d", hideCount)
	}
	if err := tt.Click("搜索主机"); err != nil {
		t.Fatal(err)
	}
	tt.Type("edge")
	tt.Key(0, ui.KeyEscape)
	if hideCount != 1 {
		t.Fatalf("clearing search via Escape in pinned mode must not hide window, hideCount=%d", hideCount)
	}

	// Record a user drag move while pinned and verify position is remembered.
	app.recordWindowMove(340, 190)
	if wcfg := app.currentWindowConfig(); !wcfg.HasPos || wcfg.X != 340 || wcfg.Y != 190 {
		t.Fatalf("expected pinned drag move recorded, got %+v", wcfg)
	}

	// 3. Verify subpage headers (新建主机 & 设置) are draggable and Settings no longer has 窗口 card.
	if err := tt.Click("新建"); err != nil {
		t.Fatal(err)
	}
	if !tt.DragRegionAt(ui.Point{X: 220, Y: 28}) {
		t.Fatal("expected 新建主机 header row to be draggable (.DragWindow)")
	}
	tt.Key(0, ui.KeyEscape)
	if !tt.HasText(app.appName()) || hideCount != 1 {
		t.Fatalf("expected Escape on subpage to return to main without hiding, hideCount=%d", hideCount)
	}

	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if !tt.DragRegionAt(ui.Point{X: 220, Y: 28}) {
		t.Fatal("expected 设置 header row to be draggable (.DragWindow)")
	}
	for _, removed := range []string{"窗口", "独立窗口", "置顶固定", "托盘浮窗"} {
		if tt.HasText(removed) {
			t.Fatalf("Settings must not display removed window mode option %q; texts: %q", removed, tt.Texts())
		}
	}
	if err := tt.Click("返回"); err != nil {
		t.Fatal(err)
	}

	// 4. Toggle 置顶 off -> returns to popover mode, syncs peer, Escape hides window again.
	if err := tt.Click("置顶"); err != nil {
		t.Fatal(err)
	}
	if tt.Checked("置顶") || app.currentWindowMode() != platform.WindowModePopover {
		t.Fatalf("expected 置顶 unchecked and popover mode restored, mode=%q", app.currentWindowMode())
	}
	waitForUI(t, ttPeer, func() bool {
		return !ttPeer.Checked("置顶")
	})

	// Back in popover mode, moves are not recorded as user pos and Escape hides window again.
	app.recordWindowMove(999, 888)
	if wcfg := app.currentWindowConfig(); wcfg.X == 999 || wcfg.Y == 888 {
		t.Fatalf("popover mode must not overwrite saved user position: %+v", wcfg)
	}
	tt.Key(0, ui.KeyEscape)
	if hideCount != 2 {
		t.Fatalf("expected Escape in popover mode to hide window again, hideCount=%d", hideCount)
	}

	// 5. Verify Bind() normalizes legacy persisted standalone mode back to popover.
	legacyApp := NewWithConfig(Config{
		Manager: mgr,
		LoadWindowConfig: func() (platform.WindowConfig, error) {
			return platform.WindowConfig{Mode: platform.WindowModeStandalone, X: 100, Y: 100, HasPos: true}, nil
		},
	})
	if got := legacyApp.currentWindowMode(); got != platform.WindowModePopover {
		legacyApp.Close()
		t.Fatalf("expected legacy persisted standalone mode normalized to popover, got %q", got)
	}
	legacyApp.Close()

	// 5. Verify smart tray toggle decisions & workArea clamping + flush pending move save on Close.
	if act := decideTrayToggleAction(platform.WindowModeStandalone, true, false); act != trayActionFocus {
		t.Fatalf("unfocused visible standalone window on tray click = %v, want trayActionFocus", act)
	}
	if act := decideTrayToggleAction(platform.WindowModeStandalone, true, true); act != trayActionHide {
		t.Fatalf("focused visible standalone window on tray click = %v, want trayActionHide", act)
	}
	if act := decideTrayToggleAction(platform.WindowModePopover, true, false); act != trayActionHide {
		t.Fatalf("visible popover on tray click = %v, want trayActionHide", act)
	}
	if act := decideTrayToggleAction(platform.WindowModePinned, false, false); act != trayActionShow {
		t.Fatalf("hidden pinned window on tray click = %v, want trayActionShow", act)
	}
	work := mygo.Rectangle{X: 0, Y: 25, Width: 1440, Height: 875}
	if cx, cy := clampWindowPosition(-50, 990, 360, 408, work); cx != 0 || cy != 25+875-408 {
		t.Fatalf("unexpected clamped window position: (%d, %d)", cx, cy)
	}

	_ = app.applyWindowMode(platform.WindowModePinned, true)
	app.recordWindowMove(512, 256)
	app.Close()
	cfgMu.Lock()
	finalCfg := persisted
	totalSaves := len(saveEvents)
	cfgMu.Unlock()
	if !finalCfg.HasPos || finalCfg.X != 512 || finalCfg.Y != 256 || totalSaves == 0 {
		t.Fatalf("expected pending debounced move flushed on Close(), got %+v (saves=%d)", finalCfg, totalSaves)
	}

	assertCleanReactivity(t, tt)
	assertCleanReactivity(t, ttPeer)
}

func TestHostFormIdentityPickerPlaceholderAndDefaultRootUser(t *testing.T) {
	tmpDir := t.TempDir()
	pairPriv := filepath.Join(tmpDir, "id_ed25519")
	pairPub := pairPriv + ".pub"
	orphanPub := filepath.Join(tmpDir, "orphan_rsa.pub")
	directPriv := filepath.Join(tmpDir, "deploy_key")
	for _, p := range []string{pairPriv, pairPub, orphanPub, directPriv} {
		if err := os.WriteFile(p, []byte("test-key-data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	findKeyInput := func(tt *ui.Tester) (ui.AccessInfo, bool) {
		for _, info := range tt.AccessAll() {
			if info.Name == "私钥" && info.Placeholder != "" {
				return info, true
			}
		}
		return ui.AccessInfo{}, false
	}

	// 1. Verify Windows private key placeholder (%USERPROFILE%\.ssh\id_ed25519).
	winMgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)
	winApp := NewWithConfig(Config{
		Manager:   winMgr,
		IsWindows: true,
	})
	defer winApp.Close()
	winTT := ui.NewTester(winApp.View, defaultPopoverWidth, 420)
	defer winTT.Close()
	if err := winTT.Click("新建"); err != nil {
		t.Fatal(err)
	}
	if info, ok := findKeyInput(winTT); !ok || info.Placeholder != `%USERPROFILE%\.ssh\id_ed25519` {
		t.Fatalf("Windows 私钥 placeholder = (%q, %v), want %%USERPROFILE%%\\.ssh\\id_ed25519", info.Placeholder, ok)
	}
	assertCleanReactivity(t, winTT)

	// 2. Verify Unix placeholder (~/.ssh/id_ed25519), modalLockCount blur lock, .pub handling, and default root user.
	loader := &fakeLoader{}
	mgr := core.NewManager(loader, newFakeBackend(), newFakeCredStore(), nil)
	mgr.SetHostStore(loader)

	var (
		pickMu   sync.Mutex
		pickFn   func() (string, error)
	)
	app := NewWithConfig(Config{
		Manager:   mgr,
		IsWindows: false,
		PickIdentityFile: func() (string, error) {
			pickMu.Lock()
			fn := pickFn
			pickMu.Unlock()
			if fn != nil {
				return fn()
			}
			return "", nil
		},
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, 420)
	defer tt.Close()

	if err := tt.Click("新建"); err != nil {
		t.Fatal(err)
	}
	if info, ok := findKeyInput(tt); !ok || info.Placeholder != "~/.ssh/id_ed25519" {
		t.Fatalf("Unix 私钥 placeholder = (%q, %v), want ~/.ssh/id_ed25519", info.Placeholder, ok)
	}

	// Case A: While native file dialog is open, modalLockCount > 0 prevents OnBlur from hiding popover.
	enteredPicker := make(chan struct{})
	releasePicker := make(chan struct{})
	pickMu.Lock()
	pickFn = func() (string, error) {
		close(enteredPicker)
		<-releasePicker
		return directPriv, nil
	}
	pickMu.Unlock()

	if err := tt.Click("选择私钥"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-enteredPicker:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PickIdentityFile goroutine")
	}
	if app.modalLockCount.Load() != 1 || app.shouldHideOnBlur() {
		t.Fatalf("expected modalLockCount=1 and shouldHideOnBlur=false while picker open, count=%d", app.modalLockCount.Load())
	}
	close(releasePicker)
	waitForUI(t, tt, func() bool {
		info, ok := findKeyInput(tt)
		return ok && info.Value == directPriv && app.modalLockCount.Load() == 0
	})
	if !app.shouldHideOnBlur() {
		t.Fatal("expected shouldHideOnBlur() restored to true after picker closes in popover mode")
	}

	// Case B: Picking orphan .pub without sibling private key shows "请选择私钥" and preserves previous key input.
	pickMu.Lock()
	pickFn = func() (string, error) { return orphanPub, nil }
	pickMu.Unlock()
	if err := tt.Click("选择私钥"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("请选择私钥")
	})
	if info, ok := findKeyInput(tt); !ok || info.Value != directPriv {
		t.Fatalf("expected orphan .pub rejected without clobbering input, got %q", info.Value)
	}

	// Case C: Picking id_ed25519.pub when sibling id_ed25519 exists auto-resolves to id_ed25519 and clears error!
	pickMu.Lock()
	pickFn = func() (string, error) { return pairPub, nil }
	pickMu.Unlock()
	if err := tt.Click("选择私钥"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		info, ok := findKeyInput(tt)
		return ok && info.Value == pairPriv && !tt.HasText("请选择私钥")
	})

	// Case D: Blank 用户 + bare 地址 (no user@) defaults entry.User to "root" on save.
	if err := tt.Click("名称"); err != nil {
		t.Fatal(err)
	}
	tt.Type("bare-srv")
	if err := tt.Click("地址"); err != nil {
		t.Fatal(err)
	}
	tt.Type("10.30.40.50")
	if err := tt.Click("保存"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("bare-srv") && tt.HasText("root@10.30.40.50:22")
	})
	savedBare, err := loader.Resolve("bare-srv")
	if err != nil || savedBare.User != "root" || !slices.Equal(savedBare.IdentityFiles, []string{pairPriv}) {
		t.Fatalf("unexpected saved bare-srv entry: %+v err=%v", savedBare, err)
	}

	// Case E: Blank 用户 + user@host 地址 keeps explicit user from 地址 instead of forcing root.
	if err := tt.Click("新建"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("地址"); err != nil {
		t.Fatal(err)
	}
	tt.Type("alpine@10.30.40.51:2222")
	if err := tt.Click("保存"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("alpine@10.30.40.51:2222")
	})
	savedExplicit, err := loader.Resolve("10.30.40.51")
	if err != nil || savedExplicit.User != "alpine" {
		t.Fatalf("expected explicit user@ preserved as alpine, got %+v err=%v", savedExplicit, err)
	}

	assertCleanReactivity(t, tt)
}

func TestKeyErrorClassificationAndConfigureKeyJump(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"SSH 密钥加载失败（私钥文件不存在: /tmp/missing_ed25519）", "密钥缺失"},
		{"未找到可用 SSH 私钥（已检查默认路径与 ssh-agent）", "密钥缺失"},
		{"Warning: Identity file ~/.ssh/id_ed25519 not accessible: No such file or directory.; ops@host: Permission denied (publickey).", "密钥缺失"},
		{"SSH 密钥加载失败（配置了公钥文件(.pub)，请改选对应私钥: ~/.ssh/id_ed25519.pub）", "密钥无效"},
		{"不支持 PuTTY .ppk 格式私钥，请转换为 OpenSSH 格式: key.ppk", "密钥无效"},
		{"私钥加载失败: invalid private key format", "密钥无效"},
		{"私钥口令错误或已取消: ~/.ssh/id_ed25519", "密钥无效"},
		{"服务端拒绝公钥", "公钥被拒"},
		{"已尝试 2 个私钥均被服务端拒绝；原始错误: ssh: unable to authenticate", "公钥被拒"},
		{"ops@10.0.0.9: Permission denied (publickey).", "公钥被拒"},
	}
	for _, tc := range cases {
		got, _ := summarizeConnError(tc.raw)
		if got != tc.want {
			t.Fatalf("summarizeConnError(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	validKeyPath := filepath.Join(t.TempDir(), "prod_ed25519")
	if err := os.WriteFile(validKeyPath, []byte("private-key"), 0o600); err != nil {
		t.Fatal(err)
	}

	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "prod-app", HostName: "10.50.0.10", User: "root", Port: 22, Source: "managed"},
			{Alias: "cfg-ro", HostName: "10.50.0.11", User: "ops", Port: 22, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	backend.connectFn = func(_ context.Context, host core.HostEntry, _ core.AuthPrompter, _ core.CredStore) error {
		if host.Alias == "cfg-ro" {
			return errors.New("ops@10.50.0.11: Permission denied (publickey).")
		}
		if len(host.IdentityFiles) == 0 {
			return errors.New("未找到可用 SSH 私钥（已检查默认路径与 ssh-agent），请在「编辑主机」中配置私钥")
		}
		return nil
	}

	mgr := core.NewManager(loader, backend, newFakeCredStore(), nil)
	mgr.SetHostStore(loader)
	if err := mgr.RefreshHosts(); err != nil {
		t.Fatal(err)
	}

	app := NewWithConfig(Config{
		Manager: mgr,
		PickIdentityFile: func() (string, error) {
			return validKeyPath, nil
		},
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, 440)
	defer tt.Close()

	// Trigger key errors on both managed and ssh_config hosts.
	_ = mgr.Connect(context.Background(), "prod-app")
	_ = mgr.Connect(context.Background(), "cfg-ro")
	waitForUI(t, tt, func() bool {
		return tt.HasText("密钥缺失") && tt.HasText("公钥被拒")
	})

	// Non-managed ssh_config host error dialog must NOT show 配置私钥 button.
	if err := tt.Click("报错详情 cfg-ro"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("连接失败") || !tt.HasText("公钥被拒") {
		t.Fatalf("expected 公钥被拒 error modal for cfg-ro, texts: %q", tt.Texts())
	}
	if tt.HasText("配置私钥") {
		t.Fatalf("non-managed host must not display 配置私钥 button, texts: %q", tt.Texts())
	}
	if err := tt.Click("关闭"); err != nil {
		t.Fatal(err)
	}

	// Managed host error dialog MUST show 配置私钥 button and jump directly to 编辑主机!
	if err := tt.Click("报错详情 prod-app"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("连接失败") || !tt.HasText("密钥缺失") || !tt.HasText("配置私钥") {
		t.Fatalf("expected 配置私钥 button in managed key-error modal, texts: %q", tt.Texts())
	}

	// Optional visual verification screenshot capture when SSH_CONTINUE_SCREENSHOT_DIR is set.
	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_SCREENSHOT_DIR")); shotDir != "" {
		writeShot := func(name string, img *ui.Tester) {
			if err := os.MkdirAll(shotDir, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", shotDir, err)
			}
			var buf bytes.Buffer
			if err := png.Encode(&buf, img.Image()); err != nil {
				t.Fatalf("encode %s: %v", name, err)
			}
			if err := os.WriteFile(filepath.Join(shotDir, name), buf.Bytes(), 0o644); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}
		tt.SetScale(2)
		tt.Frame()
		writeShot("key_error_configure_dialog.png", tt)
	}

	if err := tt.Click("配置私钥"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("连接失败") || !tt.HasText("编辑主机") {
		t.Fatalf("expected 配置私钥 to dismiss dialog and open 编辑主机, texts: %q", tt.Texts())
	}

	// Pick valid private key via 选择私钥 and Save & Connect -> host transitions to 已连接!
	if err := tt.Click("选择私钥"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		for _, info := range tt.AccessAll() {
			if info.Name == "私钥" && info.Value == validKeyPath {
				return true
			}
		}
		return false
	})
	if err := tt.Click("保存并连接"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("已连接") && !tt.HasText("密钥缺失")
	})

	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_SCREENSHOT_DIR")); shotDir != "" {
		savePNG := func(name string, viewFn func(), w, h float32, setup func(*ui.Tester)) {
			st := ui.NewTester(viewFn, w, h)
			defer st.Close()
			st.SetScale(2)
			st.Frame()
			if setup != nil {
				setup(st)
				st.Frame()
			}
			var buf bytes.Buffer
			if err := png.Encode(&buf, st.Image()); err != nil {
				t.Fatalf("encode %s: %v", name, err)
			}
			if err := os.WriteFile(filepath.Join(shotDir, name), buf.Bytes(), 0o644); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}

		// 1. Main panel with Pin toggled active + Standalone button + connected & key-error hosts
		_ = app.applyWindowMode(platform.WindowModePinned, false)
		savePNG("main_panel_window_modes.png", app.View, defaultPopoverWidth, 420, nil)
		_ = app.applyWindowMode(platform.WindowModePopover, false)

		// 2. macOS Host Form (with ~/.ssh/id_ed25519 placeholder & folder picker button)
		savePNG("host_form_macos_key_picker.png", app.View, defaultPopoverWidth, 400, func(st *ui.Tester) {
			_ = st.Click("新建")
		})

		// 3. Windows Host Form (with %USERPROFILE%\.ssh\id_ed25519 placeholder & folder picker button)
		winPreview := NewWithConfig(Config{Manager: mgr, IsWindows: true})
		savePNG("host_form_windows_key_picker.png", winPreview.View, defaultPopoverWidth, 400, func(st *ui.Tester) {
			_ = st.Click("新建")
		})
		winPreview.Close()

		// 4. Settings view with 窗口 selector card
		_ = app.applyWindowMode(platform.WindowModePinned, false)
		savePNG("settings_window_mode.png", app.View, defaultPopoverWidth, 476, func(st *ui.Tester) {
			_ = st.Click("设置")
		})
		_ = app.applyWindowMode(platform.WindowModePopover, false)
	}

	assertCleanReactivity(t, tt)
}

func TestHostFormAdvancedTOTPAndAliasRename(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	loader := sshcfg.NewLoader(filepath.Join(tmpHome, ".ssh", "config"))
	backend := newFakeBackend()
	creds := newFakeCredStore()
	mgr := core.NewManager(loader, backend, creds, nil)
	mgr.SetHostStore(loader)

	app := NewWithConfig(Config{Manager: mgr})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, 480)
	defer tt.Close()

	// 1. Create managed host with TOTP inside collapsible 高级配置 (collapsed by default).
	if err := tt.Click("新建"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("动态码") || tt.HasText("代理") {
		t.Fatalf("expected 高级配置 collapsed by default, texts: %q", tt.Texts())
	}
	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_SCREENSHOT_DIR")); shotDir != "" {
		_ = os.MkdirAll(shotDir, 0o755)
		st := ui.NewTester(app.View, defaultPopoverWidth, 352)
		st.SetScale(2)
		_ = st.Click("新建")
		st.Frame()
		var buf bytes.Buffer
		_ = png.Encode(&buf, st.Image())
		_ = os.WriteFile(filepath.Join(shotDir, "host_form_collapsed.png"), buf.Bytes(), 0o644)
		st.Close()
	}

	if err := tt.Click("名称"); err != nil {
		t.Fatal(err)
	}
	tt.Type("box-old")
	if err := tt.Click("地址"); err != nil {
		t.Fatal(err)
	}
	tt.Type("10.10.0.1")

	if err := tt.Click("高级配置"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("动态码"); err != nil {
		t.Fatal(err)
	}
	tt.Type("otpauth://totp/Ops:box?secret=JBSWY3DPEHPK3PXP&issuer=Ops")
	if err := tt.Click("保存"); err != nil {
		t.Fatal(err)
	}

	waitForUI(t, tt, func() bool {
		return tt.HasText("box-old")
	})
	if got, ok, _ := creds.Get("box-old", core.CredTOTPSecret); !ok || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("expected normalized TOTP stored for box-old, got ok=%v val=%q", ok, got)
	}
	// Also save a password for box-old so we verify alias rename migrates BOTH password and TOTP.
	_ = creds.Set("box-old", core.CredPassword, "secret-pw")

	// 2. Edit box-old: verify alias input is editable (not ReadOnly) and rename box-old -> box-new.
	if err := tt.Click("编辑"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("高级配置") || !tt.HasText("已配置") || tt.HasText("动态码") {
		t.Fatalf("expected 高级配置 collapsed with 已配置 badge on edit, texts: %q", tt.Texts())
	}
	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_SCREENSHOT_DIR")); shotDir != "" {
		st := ui.NewTester(app.View, defaultPopoverWidth, 472)
		st.SetScale(2)
		_ = st.Click("编辑")
		_ = st.Click("高级配置")
		st.Frame()
		var buf bytes.Buffer
		_ = png.Encode(&buf, st.Image())
		_ = os.WriteFile(filepath.Join(shotDir, "host_form_expanded_edit.png"), buf.Bytes(), 0o644)
		st.Close()
	}

	if err := tt.Click("名称"); err != nil {
		t.Fatal(err)
	}
	tt.Key(ui.Cmd, ui.KeyA)
	tt.Type("box-new")
	if err := tt.Click("保存"); err != nil {
		t.Fatal(err)
	}

	waitForUI(t, tt, func() bool {
		return tt.HasText("box-new") && !tt.HasText("box-old")
	})
	if pw, ok, _ := creds.Get("box-new", core.CredPassword); !ok || pw != "secret-pw" {
		t.Fatalf("expected password migrated to box-new, got ok=%v pw=%q", ok, pw)
	}
	if totp, ok, _ := creds.Get("box-new", core.CredTOTPSecret); !ok || totp != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("expected TOTP migrated to box-new, got ok=%v totp=%q", ok, totp)
	}
	if creds.Has("box-old", core.CredPassword) || creds.Has("box-old", core.CredTOTPSecret) {
		t.Fatal("expected old alias credentials cleaned up after rename migration")
	}

	// 3. Edit box-new, expand 高级配置, clear ONLY TOTP, save -> password preserved!
	if err := tt.Click("编辑"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("高级配置"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("清除"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("保存"); err != nil {
		t.Fatal(err)
	}
	if creds.Has("box-new", core.CredTOTPSecret) {
		t.Fatal("expected TOTP cleared for box-new")
	}
	if !creds.Has("box-new", core.CredPassword) {
		t.Fatal("expected password preserved after clearing TOTP")
	}

	// 4. Verify outer edges and empty background are window-draggable while controls stay clickable.
	for _, pt := range []struct {
		name string
		p    ui.Point
	}{
		{"top edge padding", ui.Point{X: 180, Y: 6}},
		{"left edge padding", ui.Point{X: 6, Y: 200}},
		{"right edge padding", ui.Point{X: 354, Y: 200}},
		{"bottom edge padding", ui.Point{X: 180, Y: 474}},
	} {
		if !tt.DragRegionAt(pt.p) {
			t.Fatalf("expected %s (%+v) to be a window drag region", pt.name, pt.p)
		}
	}
	if rect, ok := tt.Find("新建"); !ok {
		t.Fatal("expected 新建 button present")
	} else if tt.DragRegionAt(ui.Point{X: rect.X + rect.W/2, Y: rect.Y + rect.H/2}) {
		t.Fatal("expected 新建 button NOT to be swallowed as drag region")
	}

	assertCleanReactivity(t, tt)
}

func TestButtonClickAnimationAndGlow(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "prod-web", HostName: "10.0.1.10", User: "deploy", Port: 22, Source: "managed"},
			{Alias: "staging-db", HostName: "10.0.2.20", User: "postgres", Port: 2222, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	backend.connected["prod-web"] = true
	mgr := core.NewManager(loader, backend, newFakeCredStore(), nil)
	_ = mgr.RefreshHosts()
	mgr.RefreshStatuses(context.Background())

	mockReport := ipc.CompatReport{
		CLIFound:           true,
		CLIInPath:          true,
		ServiceOnline:      true,
		ProtocolCompatible: true,
		PS7State:           ipc.PS7Installed,
		Agents: []ipc.AgentStatus{
			{ID: ipc.AgentCodex, Name: "Codex", Detected: true, Configured: true},
			{ID: ipc.AgentClaude, Name: "Claude Code", Detected: true, Outdated: true},
			{ID: ipc.AgentAntigravity, Name: "Antigravity", Detected: true},
			{ID: ipc.AgentCursor, Name: "Cursor"},
			{ID: ipc.AgentWorkBuddy, Name: "WorkBuddy AI"},
			{ID: ipc.AgentTrae, Name: "TRAE", Detected: true},
			{ID: ipc.AgentQoder, Name: "Qoder"},
		},
	}

	app := NewWithConfig(Config{
		Manager:        mgr,
		OpenTerminal:   func(string) error { return nil },
		AIRuleSnippet:  func() string { return "use sshc" },
		PS7ShimSnippet: func() string { return "function ssh { sshc @args }" },
		DetectCompat:   func() ipc.CompatReport { return mockReport },
		ConfigureAllAgents: func() error {
			return nil
		},
		IsWindows: true,
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, maxPopoverHeight)
	defer tt.Close()
	tt.SetScale(2)
	tt.Frame()

	diffPixelsInRect := func(a, b []uint8, stride int, rect ui.Rect, scale float32) int {
		x0 := max(0, int(rect.X*scale))
		y0 := max(0, int(rect.Y*scale))
		x1 := int((rect.X + rect.W) * scale)
		y1 := int((rect.Y + rect.H) * scale)
		changed := 0
		for y := y0; y < y1; y++ {
			rowOff := y * stride
			if rowOff < 0 || rowOff >= len(a) || rowOff >= len(b) {
				continue
			}
			for x := x0; x < x1; x++ {
				i := rowOff + x*4
				if i+3 >= len(a) || i+3 >= len(b) {
					continue
				}
				if a[i] != b[i] || a[i+1] != b[i+1] || a[i+2] != b[i+2] || a[i+3] != b[i+3] {
					changed++
				}
			}
		}
		return changed
	}

	// Open Settings and expand Agent 配置.
	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("Agent 配置"); err != nil {
		t.Fatal(err)
	}
	// Let open animation settle.
	tt.Advance(400 * time.Millisecond)

	// 1. Clicking enabled primary button ("一键配置") triggers luminous glow & spring animation at 60ms.
	btnRect, ok := tt.Find("一键配置")
	if !ok {
		t.Fatal("missing 一键配置 button")
	}
	beforeImg := tt.Image()
	beforePix := slices.Clone(beforeImg.Pix)

	if err := tt.Click("一键配置"); err != nil {
		t.Fatal(err)
	}
	tt.Advance(60 * time.Millisecond)
	glowImg := tt.Image()
	changed := diffPixelsInRect(beforePix, glowImg.Pix, glowImg.Stride, btnRect, 2)
	if changed < 40 {
		t.Fatalf("expected visible click glow pixels on 一键配置 at 60ms, got only %d changed pixels", changed)
	}
	if !tt.Animating() {
		t.Fatal("expected click glow animation still active at 60ms")
	}

	// After 400ms click animation finishes cleanly.
	tt.MoveTo(ui.Point{X: 4, Y: 4})
	tt.Advance(400 * time.Millisecond)
	if tt.Animating() {
		t.Fatal("expected click glow animation settled after 400ms")
	}

	// 2. Clicking disabled button ("配置 Cursor" inside 未检测 (3)) produces zero glow / zero animation.
	if err := tt.Click("未检测 (3)"); err != nil {
		t.Fatal(err)
	}
	tt.MoveTo(ui.Point{X: 4, Y: 4})
	tt.Advance(1200 * time.Millisecond)
	disRect, ok := tt.Find("配置 Cursor")
	if !ok {
		t.Fatal("missing disabled 配置 Cursor button")
	}
	// Hover over button before snapshot so pointer move inside tt.Click does not alter scrollbar/row state.
	tt.MoveTo(ui.Point{X: disRect.X + disRect.W/2, Y: disRect.Y + disRect.H/2})
	tt.Frame()
	disBefore := slices.Clone(tt.Image().Pix)
	_ = tt.Click("配置 Cursor")
	tt.Advance(60 * time.Millisecond)
	disAfter := tt.Image()
	if diff := diffPixelsInRect(disBefore, disAfter.Pix, disAfter.Stride, disRect, 2); diff != 0 {
		t.Fatalf("disabled button must not play click animation or glow, got %d changed pixels", diff)
	}
	if tt.Animating() {
		t.Fatal("disabled button must not start animations")
	}

	assertCleanReactivity(t, tt)

	// Optional 2x delivery screenshot generator (produces zero temporary source files).
	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_DELIVERY_SHOT_DIR")); shotDir != "" {
		if err := os.MkdirAll(shotDir, 0o755); err != nil {
			t.Fatalf("mkdir shotDir: %v", err)
		}
		writePNG := func(name string, tester *ui.Tester) {
			var buf bytes.Buffer
			if err := png.Encode(&buf, tester.Image()); err != nil {
				t.Fatalf("encode %s: %v", name, err)
			}
			if err := os.WriteFile(filepath.Join(shotDir, name), buf.Bytes(), 0o644); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}

		// 1. main_panel.png: 主面板（保留置顶、无独立按钮）
		mainTester := ui.NewTester(app.View, defaultPopoverWidth, 380)
		mainTester.SetScale(2)
		mainTester.Frame()
		writePNG("main_panel.png", mainTester)
		mainTester.Close()

		// 2. win_settings_collapsed.png: Windows 设置页默认收起
		collapsedH := float32(computePopoverHeight(pageSettings, 1, 1, false, true, false, false, false))
		colTester := ui.NewTester(app.View, defaultPopoverWidth, collapsedH)
		colTester.SetScale(2)
		_ = colTester.Click("设置")
		colTester.Advance(400 * time.Millisecond)
		writePNG("win_settings_collapsed.png", colTester)
		colTester.Close()

		// 3. win_settings_expanded.png: Windows 设置页展开 Agent 配置
		expTester := ui.NewTester(app.View, defaultPopoverWidth, maxPopoverHeight)
		expTester.SetScale(2)
		_ = expTester.Click("设置")
		_ = expTester.Click("Agent 配置")
		expTester.Advance(400 * time.Millisecond)
		writePNG("win_settings_expanded.png", expTester)

		// 4. button_click_glow.png: 点击「一键配置」后 60ms 帧光效实拍
		_ = expTester.Click("一键配置")
		expTester.Advance(60 * time.Millisecond)
		writePNG("button_click_glow.png", expTester)
		expTester.Close()
	}
}

func TestWindowsSettingsPathFixAndAgentRestart(t *testing.T) {
	mgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)

	var mu sync.Mutex
	pathFixed := false
	var restarted []string
	gate := make(chan struct{})

	makeReport := func() ipc.CompatReport {
		mu.Lock()
		fixed := pathFixed
		mu.Unlock()
		return ipc.CompatReport{
			CLIFound:           true,
			CLIInPath:          false,
			RegisteredInPath:   fixed,
			ServiceOnline:      true,
			ProtocolVersion:    ipc.ProtocolVersion,
			ProtocolCompatible: true,
			PS7Found:           true,
			PS7State:           ipc.PS7NotInstalled,
			Agents: []ipc.AgentStatus{
				{ID: ipc.AgentCodex, Name: "Codex", Detected: true, Configured: true, Running: true, CanRestart: false},
				{ID: ipc.AgentCursor, Name: "Cursor", Detected: true, Configured: true, Running: true, CanRestart: true},
				{ID: ipc.AgentAntigravity, Name: "Antigravity", Detected: true, Configured: false, Running: true, CanRestart: true},
				{ID: ipc.AgentWorkBuddy, Name: "WorkBuddy AI", CanRestart: true},
				{ID: ipc.AgentTrae, Name: "TRAE", CanRestart: true},
				{ID: ipc.AgentQoder, Name: "Qoder", CanRestart: true},
				{ID: ipc.AgentClaude, Name: "Claude Code", CanRestart: false},
			},
		}
	}

	app := NewWithConfig(Config{
		Manager:      mgr,
		OS:           "windows",
		IsWindows:    true,
		DetectCompat: makeReport,
		EnsureCLIPath: func() (string, error) {
			mu.Lock()
			pathFixed = true
			mu.Unlock()
			return `C:\Program Files\SSH Continue`, nil
		},
		RestartAgent: func(ctx context.Context, id string) error {
			select {
			case <-gate:
			case <-ctx.Done():
				return ctx.Err()
			}
			mu.Lock()
			restarted = append(restarted, id)
			mu.Unlock()
			return nil
		},
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, maxPopoverHeight)
	defer tt.Close()

	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}

	// 1. 环境检测 card shows 修复 button when PATH missing + CLIFound + EnsureCLIPath wired.
	if !tt.HasText("修复") {
		t.Fatalf("expected 修复 button in 环境检测 card, texts: %q", tt.Texts())
	}
	if err := tt.Click("修复"); err != nil {
		t.Fatal(err)
	}
	if _, ok := tt.AccessNamed("修复"); ok || !tt.HasText("待重开") || !tt.HasText("已修复") {
		t.Fatalf("expected PATH updated to 待重开 and 修复 hidden, texts: %q", tt.Texts())
	}

	// 2. Agent 配置 card shows 运行中 badges; expanding 更多 Cursor reveals 重启 Cursor for running desktop IDE.
	if err := tt.Click("Agent 配置"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("运行中") {
		t.Fatalf("expected 运行中 badge on running agents, texts: %q", tt.Texts())
	}
	if err := tt.Click("更多 Cursor"); err != nil {
		t.Fatal(err)
	}
	if _, ok := tt.AccessNamed("重启 Cursor"); !ok {
		t.Fatalf("expected 重启 Cursor button for running configured desktop IDE, texts: %q", tt.Texts())
	}
	if _, ok := tt.AccessNamed("重启 Codex"); ok {
		t.Fatal("CLI agent Codex must not show 重启 button")
	}

	// Inline confirmation + cancel.
	if err := tt.Click("重启 Cursor"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("确认重启 Cursor？") {
		t.Fatalf("expected inline confirmation bar in Settings, texts: %q", tt.Texts())
	}
	if err := tt.Click("取消"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("确认重启 Cursor？") {
		t.Fatalf("expected confirmation bar closed on 取消, texts: %q", tt.Texts())
	}

	// Confirm restart -> async goroutine completes cleanly and updates feedback.
	if err := tt.Click("重启 Cursor"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("确认重启"); err != nil {
		t.Fatal(err)
	}
	close(gate)
	waitForUI(t, tt, func() bool {
		return tt.HasText("已重启")
	})
	mu.Lock()
	gotRestarted := slices.Clone(restarted)
	mu.Unlock()
	if !slices.Equal(gotRestarted, []string{ipc.AgentCursor}) {
		t.Fatalf("expected Cursor restarted from Settings, got %v", gotRestarted)
	}

	assertCleanReactivity(t, tt)
}

func TestSettingsImportPageAndStrictEntryConstraints(t *testing.T) {
	loader := &fakeLoader{}
	backend := newFakeBackend()
	creds := newFakeCredStore()
	mgr := core.NewManager(loader, backend, creds, nil)
	mgr.SetHostStore(loader)

	var (
		mu          sync.Mutex
		importedSet = map[string]bool{}
		pickFn      func() (string, error)
		rescanCount int
	)

	scanFn := func() importer.ScanResult {
		mu.Lock()
		defer mu.Unlock()
		rescanCount++
		return importer.ScanResult{
			Candidates: []importer.Candidate{
				{
					ID:         "xshell-prod",
					Source:     importer.SourceXshell,
					SourceName: "Xshell",
					OriginName: "prod-api",
					Entry:      core.HostEntry{Alias: "prod-api", HostName: "10.0.1.10", User: "deploy", Port: 22},
					Conflict:   importedSet["prod-api"],
				},
				{
					ID:         "xshell-web",
					Source:     importer.SourceXshell,
					SourceName: "Xshell",
					OriginName: "prod-web",
					Entry:      core.HostEntry{Alias: "prod-web", HostName: "10.0.1.11", User: "deploy", Port: 22},
					Conflict:   importedSet["prod-web"],
				},
				{
					ID:         "putty-db",
					Source:     importer.SourcePuTTY,
					SourceName: "PuTTY",
					OriginName: "staging-db",
					Entry:      core.HostEntry{Alias: "staging-db", HostName: "10.0.2.20", User: "ops", Port: 2222},
					SkippedKey: true,
					Warning:    "已跳过 .ppk 私钥",
					Conflict:   importedSet["staging-db"],
				},
				{
					ID:           "tabby-dup",
					Source:       importer.SourceTabby,
					SourceName:   "Tabby",
					OriginName:   "existing-box",
					Entry:        core.HostEntry{Alias: "existing-box", HostName: "10.0.9.9", User: "root", Port: 22},
					Duplicate:    true,
					ConflictNote: "主机已存在",
				},
			},
		}
	}

	app := NewWithConfig(Config{
		AppName:         "常连",
		AppSlogan:       "一次认证，处处复用。",
		Manager:         mgr,
		OS:              "darwin",
		ScanImportHosts: scanFn,
		PickImportFile: func() (string, error) {
			mu.Lock()
			fn := pickFn
			mu.Unlock()
			if fn != nil {
				return fn()
			}
			return "", nil
		},
		ParseImportFile: func(path string) (importer.ScanResult, error) {
			return importer.ScanResult{
				Candidates: []importer.Candidate{
					{
						ID:         "file-edge",
						Source:     importer.SourceOpenSSH,
						SourceName: "SSH Config",
						OriginName: "edge-gw",
						OriginPath: path,
						Entry:      core.HostEntry{Alias: "edge-gw", HostName: "198.51.100.12", User: "ubuntu", Port: 22},
					},
				},
			}, nil
		},
		ImportHosts: func(entries []core.HostEntry) (sshcfg.ImportReport, error) {
			mu.Lock()
			var rep sshcfg.ImportReport
			for _, e := range entries {
				if importedSet[e.Alias] {
					rep.Skipped = append(rep.Skipped, e.Alias)
					continue
				}
				importedSet[e.Alias] = true
				rep.Imported = append(rep.Imported, e.Alias)
				_ = loader.SaveHost(e)
			}
			mu.Unlock()
			_ = mgr.RefreshHosts()
			return rep, nil
		},
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, maxPopoverHeight)
	defer tt.Close()

	// 1. Strict entry constraint: Main panel empty state MUST NOT show any import buttons.
	if !tt.HasText("暂无主机") {
		t.Fatalf("expected 暂无主机 on empty main panel, texts: %q", tt.Texts())
	}
	for _, forbidden := range []string{"导入主机", "开始导入", "从文件导入", "导入所选"} {
		if tt.HasText(forbidden) {
			t.Fatalf("empty main panel must NOT contain import control %q; texts: %q", forbidden, tt.Texts())
		}
	}

	// 2. Strict entry constraint: New Host form MUST NOT show any import buttons.
	if err := tt.Click("新建"); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"导入主机", "开始导入", "从文件导入", "导入所选"} {
		if tt.HasText(forbidden) {
			t.Fatalf("new host form must NOT contain import control %q; texts: %q", forbidden, tt.Texts())
		}
	}
	if err := tt.Click("返回"); err != nil {
		t.Fatal(err)
	}

	// 3. Settings shows compact 导入主机 card + 开始导入 button + 配置向导/使用向导 buttons + Brand Slogan.
	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"导入主机", "开始导入", "向导", "配置向导", "使用向导", "常连 · 一次认证，处处复用。"} {
		if !tt.HasText(want) {
			t.Fatalf("Settings missing %q; texts: %q", want, tt.Texts())
		}
	}

	// 4. Enter pageImport via 开始导入: grouped collapsible software cards, NO 重新扫描, NO old filter pills!
	if err := tt.Click("开始导入"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"导入主机", "发现 3 个软件 · 共 4 台", "清空", "Xshell", "已选 2/2", "prod-api", "prod-web", "PuTTY", "已选 1/1", "staging-db", "无私钥", "Tabby", "均已存在", "从文件导入", "导入所选 (3)"} {
		if !tt.HasText(want) {
			t.Fatalf("pageImport missing %q; texts: %q", want, tt.Texts())
		}
	}
	for _, removed := range []string{"重新扫描", "全部", "Xshell 2", "PuTTY 1", "Tabby 1"} {
		if tt.HasText(removed) {
			t.Fatalf("pageImport must NOT show removed control %q; texts: %q", removed, tt.Texts())
		}
	}

	// 4a. Default expand rule: 3 groups -> first 2 expanded (Xshell, PuTTY), 3rd (Tabby) collapsed!
	if tt.HasText("existing-box") {
		t.Fatalf("3rd group Tabby should be collapsed by default; texts: %q", tt.Texts())
	}
	if info, ok := tt.AccessNamed("全选 Tabby"); !ok || !info.Disabled {
		t.Fatalf("conflict-only group 全选 Tabby must be disabled, ok=%v disabled=%v", ok, info.Disabled)
	}
	// Clicking 展开 Tabby expands it and reveals disabled conflict host existing-box.
	if err := tt.Click("展开 Tabby"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("existing-box") || !tt.HasText("已存在") {
		t.Fatalf("expected existing-box visible after expanding Tabby, texts: %q", tt.Texts())
	}
	if info, ok := tt.AccessNamed("existing-box"); !ok || !info.Disabled {
		t.Fatalf("duplicate host existing-box must be disabled, ok=%v disabled=%v", ok, info.Disabled)
	}
	// Collapse Tabby back without affecting selection count.
	if err := tt.Click("展开 Tabby"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("existing-box") || !tt.HasText("导入所选 (3)") {
		t.Fatalf("collapsing Tabby should hide existing-box and preserve selection, texts: %q", tt.Texts())
	}

	// 4b. Tri-state software checkbox on Xshell: all (2/2) -> partial (1/2) -> all (2/2) -> none (0/2), never collapsing!
	if !tt.Checked("全选 Xshell") {
		t.Fatal("expected 全选 Xshell checked when 2/2 selected")
	}
	if err := tt.Click("prod-web"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已选 1/2") || tt.Checked("全选 Xshell") || !tt.HasText("导入所选 (2)") {
		t.Fatalf("expected Xshell partial state 已选 1/2 after unchecking prod-web, texts: %q", tt.Texts())
	}
	// Clicking 全选 Xshell from partial selects all selectable items in Xshell (2/2) and keeps card expanded!
	if err := tt.Click("全选 Xshell"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已选 2/2") || !tt.Checked("全选 Xshell") || !tt.HasText("prod-web") || !tt.HasText("导入所选 (3)") {
		t.Fatalf("expected 全选 Xshell partial->all without collapsing, texts: %q", tt.Texts())
	}
	// Clicking 全选 Xshell from all unselects all items in Xshell (0/2) while keeping card expanded and PuTTY intact!
	if err := tt.Click("全选 Xshell"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已选 0/2") || !tt.HasText("prod-api") || !tt.HasText("已选 1/1") || !tt.HasText("导入所选 (1)") {
		t.Fatalf("expected 全选 Xshell all->none without affecting PuTTY or collapsing, texts: %q", tt.Texts())
	}
	// Re-select Xshell via 全选 Xshell.
	if err := tt.Click("全选 Xshell"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已选 2/2") || !tt.HasText("导入所选 (3)") {
		t.Fatalf("expected 全选 Xshell none->all, texts: %q", tt.Texts())
	}

	// 5. Verify 从文件导入 holds modalLockCount and auto-expands newly merged SSH Config group!
	entered := make(chan struct{})
	release := make(chan struct{})
	mu.Lock()
	pickFn = func() (string, error) {
		close(entered)
		<-release
		return "/tmp/termius_export.conf", nil
	}
	mu.Unlock()
	if err := tt.Click("从文件导入"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PickImportFile")
	}
	if app.modalLockCount.Load() != 1 || app.shouldHideOnBlur() {
		t.Fatalf("expected modalLockCount=1 and shouldHideOnBlur=false while import file picker open, count=%d", app.modalLockCount.Load())
	}
	close(release)
	waitForUI(t, tt, func() bool {
		return tt.HasText("SSH Config") && tt.HasText("edge-gw") && tt.HasText("导入所选 (4)") && app.modalLockCount.Load() == 0
	})
	if !app.shouldHideOnBlur() {
		t.Fatal("expected shouldHideOnBlur restored after import file picker closes")
	}

	// 6. Toggle 清空 -> 全选, then uncheck staging-db and prod-web, import prod-api + edge-gw.
	if err := tt.Click("清空"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("导入所选 (0)") || !tt.HasText("全选") {
		t.Fatalf("expected 0 selected after 清空, texts: %q", tt.Texts())
	}
	if err := tt.Click("全选"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("导入所选 (4)") {
		t.Fatalf("expected 4 selected after 全选, texts: %q", tt.Texts())
	}
	if err := tt.Click("prod-web"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("staging-db"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("导入所选"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已导入 2 台") {
		t.Fatalf("expected 已导入 2 台 feedback, texts: %q", tt.Texts())
	}
	if info, ok := tt.AccessNamed("prod-api"); !ok || !info.Disabled {
		t.Fatalf("imported prod-api should now be marked 已存在/disabled, ok=%v disabled=%v", ok, info.Disabled)
	}
	if info, ok := tt.AccessNamed("edge-gw"); !ok || !info.Disabled {
		t.Fatalf("imported file host edge-gw should now be marked 已存在/disabled, ok=%v disabled=%v", ok, info.Disabled)
	}

	// 6b. Narrow window (296x380) horizontal overflow check on grouped import page.
	tt.Resize(296, 380)
	tt.Frame()
	for _, lbl := range []string{"返回", "全选 Xshell", "展开 Xshell", "从文件导入", "导入所选"} {
		r, ok := tt.Find(lbl)
		if !ok {
			t.Fatalf("narrow pageImport missing %q", lbl)
		}
		if r.X < 0 || r.X+r.W > 297 {
			t.Fatalf("narrow pageImport control %q overflows horizontally: %+v", lbl, r)
		}
	}
	tt.Resize(defaultPopoverWidth, maxPopoverHeight)
	tt.Frame()

	// 7. Escape from pageImport returns to Settings; back to Main shows imported hosts immediately (and STILL no import button!).
	tt.Key(0, ui.KeyEscape)
	if !tt.HasText("设置") || !tt.HasText("开始导入") {
		t.Fatalf("expected Escape from pageImport to return to Settings, texts: %q", tt.Texts())
	}
	if err := tt.Click("返回"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("prod-api") && tt.HasText("edge-gw")
	})
	for _, forbidden := range []string{"导入主机", "开始导入", "从文件导入", "导入所选"} {
		if tt.HasText(forbidden) {
			t.Fatalf("populated main panel must NOT contain import control %q; texts: %q", forbidden, tt.Texts())
		}
	}

	assertCleanReactivity(t, tt)
}

func TestBrandLocalizationMainTooltipSettingsAndDeliveryShots(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "prod-api", HostName: "10.0.1.10", User: "deploy", Port: 22, Source: "managed"},
			{Alias: "staging-db", HostName: "10.0.2.20", User: "ops", Port: 2222, Source: "ssh_config"},
		},
	}
	backend := newFakeBackend()
	backend.connected["prod-api"] = true
	mgr := core.NewManager(loader, backend, newFakeCredStore(), nil)
	_ = mgr.RefreshHosts()
	mgr.RefreshStatuses(context.Background())

	// 1. Default brand when AppName/AppSlogan omitted falls back to platform.CurrentBrand().
	wantDefault := platform.CurrentBrand()
	defApp := NewWithConfig(Config{Manager: mgr})
	if defApp.appName() != wantDefault.Name || defApp.appSlogan() != wantDefault.Slogan {
		defApp.Close()
		t.Fatalf("default brand fallback = (%q, %q), want (%q, %q)", defApp.appName(), defApp.appSlogan(), wantDefault.Name, wantDefault.Slogan)
	}
	defApp.Close()

	// 2. Verify both Chinese ("常连") and English ("ReSSH") brands in Main Header, Tray Tooltip, Settings Slogan, and Guide.
	for _, tc := range []struct {
		name   string
		brand  string
		slogan string
	}{
		{"zh", "常连", "一次认证，处处复用。"},
		{"en", "ReSSH", "Connect once. Reuse everywhere."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := NewWithConfig(Config{
				AppName:      tc.brand,
				AppSlogan:    tc.slogan,
				Manager:      mgr,
				OpenTerminal: func(string) error { return nil },
				IsWindows:    true,
				OS:           "windows",
				DetectCompat: func() ipc.CompatReport {
					rep := defaultFallbackCompat()
					rep.CLIFound = true
					rep.CLIInPath = true
					rep.ServiceOnline = true
					rep.ProtocolCompatible = true
					rep.PS7Found = true
					rep.PS7State = ipc.PS7Installed
					return rep
				},
			})
			defer app.Close()

			if got := app.formatTooltip(0); got != tc.brand+" · 未连接" {
				t.Fatalf("formatTooltip(0) = %q, want %q", got, tc.brand+" · 未连接")
			}
			if got := app.formatTooltip(2); got != tc.brand+" · 已连接 2" {
				t.Fatalf("formatTooltip(2) = %q, want %q", got, tc.brand+" · 已连接 2")
			}

			tt := ui.NewTester(app.View, defaultPopoverWidth, maxPopoverHeight)
			defer tt.Close()

			if !tt.HasText(tc.brand) {
				t.Fatalf("main header missing brand %q; texts: %q", tc.brand, tt.Texts())
			}
			if _, ok := tt.AccessNamed("刷新"); ok {
				t.Fatal("main header must NOT contain 刷新 button")
			}

			if err := tt.Click("设置"); err != nil {
				t.Fatal(err)
			}
			wantLine := tc.brand + " · " + tc.slogan
			if !tt.HasText(wantLine) {
				t.Fatalf("Settings missing brand slogan %q; texts: %q", wantLine, tt.Texts())
			}
			assertCleanReactivity(t, tt)
		})
	}

	// 3. Default expand rule when <= 2 software groups: BOTH groups are expanded by default.
	twoGroupApp := NewWithConfig(Config{
		AppName:   "常连",
		AppSlogan: "一次认证，处处复用。",
		Manager:   mgr,
		ScanImportHosts: func() importer.ScanResult {
			return importer.ScanResult{
				Candidates: []importer.Candidate{
					{ID: "x1", Source: importer.SourceXshell, SourceName: "Xshell", Entry: core.HostEntry{Alias: "x-host", HostName: "10.0.1.1", User: "root", Port: 22}},
					{ID: "p1", Source: importer.SourcePuTTY, SourceName: "PuTTY", Entry: core.HostEntry{Alias: "p-host", HostName: "10.0.1.2", User: "root", Port: 22}},
				},
			}
		},
	})
	twoGroupApp.initialMode = pageImport
	defer twoGroupApp.Close()
	ttTwo := ui.NewTester(twoGroupApp.View, defaultPopoverWidth, maxPopoverHeight)
	defer ttTwo.Close()
	if !ttTwo.HasText("x-host") || !ttTwo.HasText("p-host") {
		t.Fatalf("expected both groups expanded by default when <= 2 groups, texts: %q", ttTwo.Texts())
	}
	assertCleanReactivity(t, ttTwo)

	// 4. Optional 2x dark + light screenshot generator for visual audit (gated by SSH_CONTINUE_REFACTOR_SHOT_DIR).
	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_REFACTOR_SHOT_DIR")); shotDir != "" {
		if err := os.MkdirAll(shotDir, 0o755); err != nil {
			t.Fatalf("mkdir shotDir: %v", err)
		}

		groupedCands := []importer.Candidate{
			{
				ID:         "xshell-1",
				Source:     importer.SourceXshell,
				SourceName: "Xshell",
				Entry:      core.HostEntry{Alias: "prod-api", HostName: "10.0.1.10", User: "deploy", Port: 22},
			},
			{
				ID:         "xshell-2",
				Source:     importer.SourceXshell,
				SourceName: "Xshell",
				Entry:      core.HostEntry{Alias: "prod-web", HostName: "10.0.1.11", User: "deploy", Port: 22},
			},
			{
				ID:         "putty-1",
				Source:     importer.SourcePuTTY,
				SourceName: "PuTTY",
				Entry:      core.HostEntry{Alias: "staging-db", HostName: "10.0.2.20", User: "ops", Port: 2222},
				SkippedKey: true,
			},
			{
				ID:           "tabby-1",
				Source:       importer.SourceTabby,
				SourceName:   "Tabby",
				Entry:        core.HostEntry{Alias: "bastion", HostName: "192.168.10.5", User: "root", Port: 22},
				Conflict:     true,
				ConflictNote: "名称已存在",
			},
			{
				ID:         "finalshell-1",
				Source:     importer.SourceFinalShell,
				SourceName: "FinalShell",
				Entry:      core.HostEntry{Alias: "analytics-01", HostName: "10.20.1.15", User: "admin", Port: 22},
			},
		}

		saveShot := func(name string, cfg Config, initMode pageMode, dark bool, h float32, setup func(*ui.Tester)) {
			shotApp := NewWithConfig(cfg)
			shotApp.initialMode = initMode
			defer shotApp.Close()

			st := ui.NewTester(shotApp.View, defaultPopoverWidth, h)
			defer st.Close()
			st.SetScale(2)
			st.SetDark(dark)
			st.Frame()
			if setup != nil {
				setup(st)
				st.MoveTo(ui.Point{X: 4, Y: 4})
				st.Advance(400 * time.Millisecond)
			}
			var buf bytes.Buffer
			if err := png.Encode(&buf, st.Image()); err != nil {
				t.Fatalf("encode %s: %v", name, err)
			}
			if err := os.WriteFile(filepath.Join(shotDir, name), buf.Bytes(), 0o644); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}

		ps7ConfiguredRep := ipc.CompatReport{
			CLIFound:           true,
			CLIInPath:          true,
			ServiceOnline:      true,
			ProtocolVersion:    ipc.ProtocolVersion,
			ProtocolCompatible: true,
			PS7Found:           true,
			PS7State:           ipc.PS7Installed,
			Agents: []ipc.AgentStatus{
				{ID: ipc.AgentCodex, Name: "Codex", Detected: true, Configured: true},
				{ID: ipc.AgentCursor, Name: "Cursor", Detected: true, Configured: true},
			},
		}
		ps7UnconfiguredRep := ps7ConfiguredRep
		ps7UnconfiguredRep.PS7State = ipc.PS7NotInstalled

		for _, theme := range []struct {
			suffix string
			dark   bool
		}{
			{"light", false},
			{"dark", true},
		} {
			// A. Settings Import Host (expanded + collapsed + partial tri-state minus checkbox)
			saveShot("settings_import_grouped_"+theme.suffix+".png", Config{
				AppName:         "常连",
				AppSlogan:       "一次认证，处处复用。",
				Manager:         mgr,
				OS:              "darwin",
				ScanImportHosts: func() importer.ScanResult { return importer.ScanResult{Candidates: groupedCands} },
			}, pageImport, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				// Uncheck one host in Xshell to showcase the emerald minus partial tri-state checkbox!
				_ = st.Click("prod-web")
			})

			// B. Setup Guide Import Step (emerald dot-pad grouped software cards)
			saveShot("guide_import_grouped_"+theme.suffix+".png", Config{
				AppName:         "常连",
				AppSlogan:       "一次认证，处处复用。",
				Manager:         mgr,
				OS:              "windows",
				IsWindows:       true,
				DetectCompat:    func() ipc.CompatReport { return ps7ConfiguredRep },
				ScanImportHosts: func() importer.ScanResult { return importer.ScanResult{Candidates: groupedCands} },
			}, pageGuide, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("3 · 导入")
				_ = st.Click("prod-web")
			})

			// C. Settings Environment Detection + PS7 Card (configured + brand slogan)
			saveShot("settings_env_ps7_configured_"+theme.suffix+".png", Config{
				AppName:        "常连",
				AppSlogan:      "一次认证，处处复用。",
				Manager:        mgr,
				OS:             "windows",
				IsWindows:      true,
				PS7ShimSnippet: ipc.PS7ShimSnippet,
				InstallPS7Shim: func() (string, error) { return "", nil },
				UninstallPS7Shim: func() (string, error) {
					return "", nil
				},
				DetectCompat: func() ipc.CompatReport { return ps7ConfiguredRep },
			}, pageSettings, theme.dark, 540, nil)

			// D. Settings Environment Detection + PS7 Card (unconfigured + brand slogan)
			saveShot("settings_env_ps7_unconfigured_"+theme.suffix+".png", Config{
				AppName:        "常连",
				AppSlogan:      "一次认证，处处复用。",
				Manager:        mgr,
				OS:             "windows",
				IsWindows:      true,
				PS7ShimSnippet: ipc.PS7ShimSnippet,
				InstallPS7Shim: func() (string, error) { return "", nil },
				UninstallPS7Shim: func() (string, error) {
					return "", nil
				},
				DetectCompat: func() ipc.CompatReport { return ps7UnconfiguredRep },
			}, pageSettings, theme.dark, 540, nil)

			// E. Main Panel Header ("常连" brand + no refresh button)
			saveShot("main_panel_brand_"+theme.suffix+".png", Config{
				AppName:      "常连",
				AppSlogan:    "一次认证，处处复用。",
				Manager:      mgr,
				OpenTerminal: func(string) error { return nil },
				OS:           "darwin",
			}, pageMain, theme.dark, 360, nil)
		}
	}
}

func TestUpdateCheckSettingsAndAutoOpen(t *testing.T) {
	loader := &fakeLoader{
		hosts: []core.HostEntry{
			{Alias: "prod-api", HostName: "10.0.1.10", User: "deploy", Port: 22, Source: "ssh_config"},
		},
	}
	mgr := core.NewManager(loader, newFakeBackend(), newFakeCredStore(), nil)
	_ = mgr.RefreshHosts()

	var (
		mu       sync.Mutex
		calls    int
		nextRes  updater.Result
		nextErr  error
		gate     chan struct{}
		entered  chan struct{}
	)

	setOutcome := func(res updater.Result, err error, blocked bool) {
		mu.Lock()
		defer mu.Unlock()
		nextRes = res
		nextErr = err
		if blocked {
			gate = make(chan struct{})
			entered = make(chan struct{})
		} else {
			gate = nil
			entered = nil
		}
	}

	app := NewWithConfig(Config{
		AppName:    "常连",
		AppSlogan:  "一次认证，处处复用。",
		AppVersion: "0.1.0",
		Manager:    mgr,
		OS:         "darwin",
		CheckUpdate: func(ctx context.Context) (updater.Result, error) {
			mu.Lock()
			calls++
			res := nextRes
			err := nextErr
			g := gate
			ent := entered
			mu.Unlock()

			if ent != nil {
				close(ent)
			}
			if g != nil {
				select {
				case <-g:
				case <-ctx.Done():
					return updater.Result{}, ctx.Err()
				}
			}
			return res, err
		},
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, maxPopoverHeight)
	defer tt.Close()

	// 1. Auto-check on panel open: network failure stays silent (no error badge in Settings).
	setOutcome(updater.Result{}, errors.New("offline"), false)
	app.OnPanelOpen()
	waitForUI(t, tt, func() bool {
		mu.Lock()
		c := calls
		mu.Unlock()
		app.mu.Lock()
		inFlight := app.updateInFlight
		app.mu.Unlock()
		return c == 1 && !inFlight
	})
	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("版本") || !tt.HasText("v0.1.0") {
		t.Fatalf("expected version card in Settings, texts: %q", tt.Texts())
	}
	if tt.HasText("检查失败") {
		t.Fatalf("auto-check error must remain silent, texts: %q", tt.Texts())
	}

	// 2. Manual check in Settings shows 检查中 while in flight, deduplicates concurrent calls, then shows 已是最新.
	setOutcome(updater.Result{
		CurrentVersion: "v0.1.0",
		LatestVersion:  "v0.1.0",
		HasUpdate:      false,
	}, nil, true)
	if err := tt.Click("检查更新"); err != nil {
		t.Fatal(err)
	}
	<-entered
	waitForUI(t, tt, func() bool {
		return tt.HasText("检查中")
	})
	// Second open / click while in flight must be deduplicated.
	app.OnPanelOpen()
	mu.Lock()
	inFlightCalls := calls
	close(gate)
	mu.Unlock()
	if inFlightCalls != 2 {
		t.Fatalf("expected concurrent OnPanelOpen deduplicated, calls=%d want 2", inFlightCalls)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("已是最新")
	})

	// 3. Manual check error displays 检查失败 in Settings.
	setOutcome(updater.Result{}, errors.New("network timeout"), false)
	if err := tt.Click("检查更新"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("检查失败")
	})

	// 4. Manual check finding newer release displays 有新版本 + version + 前往下载 and opens GitHub URL.
	wantURL1 := "https://github.com/duty9527/ReSSH/releases/tag/v0.2.0"
	setOutcome(updater.Result{
		CurrentVersion: "v0.1.0",
		LatestVersion:  "v0.2.0",
		ReleaseURL:     wantURL1,
		HasUpdate:      true,
	}, nil, false)
	if err := tt.Click("检查更新"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("有新版本") && tt.HasText("v0.2.0") && tt.HasText("前往下载")
	})
	if err := tt.Click("前往下载"); err != nil {
		t.Fatal(err)
	}
	if got := tt.OpenedURLs(); !slices.Equal(got, []string{wantURL1}) {
		t.Fatalf("OpenedURLs after 前往下载 = %v, want [%s]", got, wantURL1)
	}

	// 5. Return to main view: header pill opens release URL; subsequent OnPanelOpen triggers a fresh check.
	if err := tt.Click("返回"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("v0.2.0")
	})

	wantURL2 := "https://github.com/duty9527/ReSSH/releases/tag/v0.3.0"
	setOutcome(updater.Result{
		CurrentVersion: "v0.1.0",
		LatestVersion:  "v0.3.0",
		ReleaseURL:     wantURL2,
		HasUpdate:      true,
	}, nil, false)
	app.OnPanelOpen()
	waitForUI(t, tt, func() bool {
		return tt.HasText("v0.3.0")
	})
	if err := tt.Click("新版本"); err != nil {
		t.Fatal(err)
	}
	if got := tt.OpenedURLs(); !slices.Equal(got, []string{wantURL1, wantURL2}) {
		t.Fatalf("OpenedURLs after main header update pill = %v, want [%s %s]", got, wantURL1, wantURL2)
	}

	mu.Lock()
	totalCalls := calls
	mu.Unlock()
	if totalCalls != 5 {
		t.Fatalf("expected 5 total update checks across open+manual triggers, got %d", totalCalls)
	}

	assertCleanReactivity(t, tt)
}
