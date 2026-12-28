package trayui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/core"
)

const (
	defaultAppName       = "SSH Continue"
	defaultPopoverWidth  = 360
	defaultPopoverHeight = 464
)

// Config configures the system tray / menu bar UI controller without coupling to concrete backends.
type Config struct {
	AppName        string
	Manager        *core.Manager
	OpenTerminal   func(alias string) error
	AIRuleSnippet  func() string
	PS7ShimSnippet func() string
	InstallPS7Shim func() (string, error)
	ConfigWatchDir string
	IsWindows      bool
}

// Controller is an alias for App so callers may refer to either trayui.App or trayui.Controller.
type Controller = App

// Ensure App implements core.AuthPrompter.
var _ core.AuthPrompter = (*App)(nil)

type promptResult struct {
	resp core.AuthResponse
	err  error
}

type promptEntry struct {
	id   uint64
	req  core.AuthRequest
	ch   chan promptResult
	done bool
}

type promptView struct {
	id  uint64
	req core.AuthRequest
}

type uiSession struct {
	ctx       *ui.Context
	hostsSig  *ui.Signal[[]core.HostView]
	promptSig *ui.Signal[*promptView]
}

// App manages the cross-platform MyGo tray icon, frameless popover window, and interactive auth queue.
type App struct {
	initOnce sync.Once

	mu            sync.Mutex
	cfg           Config
	unsub         func()
	latestHosts   []core.HostView
	nextPromptID  uint64
	promptQueue   []*promptEntry
	currentPrompt *promptView
	sessions      []*uiSession

	running            bool
	win                *mygo.Window
	tray               *mygo.Tray
	trayIconIdle       []byte
	trayIconActive     []byte
	trayTemplate       bool
	lastTrayActive     bool
	lastTrayInit       bool
	keepRunningRelease func()
	watchCancel        context.CancelFunc

	// Optional hooks primarily for headless testing.
	onQuit   func()
	onHide   func()
	onNotify func(hostAlias string, kind core.AuthKind, message string, url string)
}

// New creates an initialized App ready to act as core.AuthPrompter and run the UI.
func New() *App {
	a := &App{}
	a.ensureInit()
	return a
}

// NewApp is an alias for New.
func NewApp() *App {
	return New()
}

// NewController is an alias for New.
func NewController() *App {
	return New()
}

// NewWithConfig creates an App bound to cfg (useful for headless testing with ui.NewTester).
func NewWithConfig(cfg Config) *App {
	a := New()
	a.Bind(cfg)
	return a
}

// Run creates an App and starts the MyGo desktop event loop with cfg.
func Run(cfg Config) error {
	return New().Run(cfg)
}

func (a *App) ensureInit() {
	a.initOnce.Do(func() {
		a.trayTemplate = runtime.GOOS == "darwin"
	})
}

// Bind attaches cfg to the App, wires Manager.SetPrompter, and subscribes to host/status updates.
func (a *App) Bind(cfg Config) {
	a.ensureInit()

	a.mu.Lock()
	if a.unsub != nil {
		prevUnsub := a.unsub
		a.unsub = nil
		a.mu.Unlock()
		prevUnsub()
		a.mu.Lock()
	}
	a.cfg = cfg
	mgr := cfg.Manager
	a.mu.Unlock()

	if mgr != nil {
		mgr.SetPrompter(a)
		snap := mgr.Snapshot()
		unsub := mgr.Subscribe(a.onHostsUpdated)
		a.mu.Lock()
		a.unsub = unsub
		a.mu.Unlock()
		a.onHostsUpdated(snap)
	}
}

// Close releases subscriptions, cancels file watchers, and cancels any queued auth prompts.
func (a *App) Close() {
	a.ensureInit()

	a.mu.Lock()
	unsub := a.unsub
	a.unsub = nil
	watchCancel := a.watchCancel
	a.watchCancel = nil
	queued := a.promptQueue
	a.promptQueue = nil
	a.currentPrompt = nil
	sessions := slices.Clone(a.sessions)
	a.mu.Unlock()

	if unsub != nil {
		unsub()
	}
	if watchCancel != nil {
		watchCancel()
	}
	for _, entry := range queued {
		if !entry.done {
			entry.done = true
			entry.ch <- promptResult{err: context.Canceled}
		}
	}
	for _, sess := range sessions {
		sess := sess
		sess.ctx.Post(func() {
			sess.promptSig.Set(nil)
		})
	}
}

func (a *App) appName() string {
	a.mu.Lock()
	name := a.cfg.AppName
	a.mu.Unlock()
	if name == "" {
		return defaultAppName
	}
	return name
}

func (a *App) manager() *core.Manager {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.Manager
}

func (a *App) isWindows() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.IsWindows
}

// Run starts the native MyGo menu bar / system tray application.
// Must be called from the main goroutine (main.main).
func (a *App) Run(cfg Config) error {
	a.Bind(cfg)

	mygo.App.SetName(a.appName())
	mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)

	if !mygo.App.RequestSingleInstanceLock() {
		return nil
	}

	a.mu.Lock()
	a.running = true
	a.trayTemplate = runtime.GOOS == "darwin"
	a.trayIconIdle = TrayIconPNG(a.trayTemplate, false)
	a.trayIconActive = TrayIconPNG(a.trayTemplate, true)
	a.mu.Unlock()

	defer func() {
		a.mu.Lock()
		a.running = false
		a.mu.Unlock()
		a.Close()
	}()

	mygo.App.OnSecondInstance(func(_ []string, _ string) {
		a.showPopover()
	})
	mygo.App.OnActivate(func(_ bool) {
		a.showPopover()
	})
	mygo.App.OnWindowAllClosed(func() {})

	mygo.App.WhenReady(a.onReady)
	mygo.App.OnWillQuit(func(_ *mygo.QuitEvent) {
		a.shutdownDesktop()
	})

	return mygo.App.Run()
}

func (a *App) onReady() {
	var err error
	a.tray, err = mygo.NewTray(mygo.TrayOptions{
		ID:             "ssh-continue-main",
		Icon:           a.trayIconIdle,
		IconIsTemplate: a.trayTemplate,
		ToolTip:        a.formatTooltip(0),
	})
	if err != nil {
		return
	}
	a.tray.SetAccessibilityLabel("SSH 复用")

	a.win = mygo.NewWindow(mygo.WindowOptions{
		Title:             a.appName(),
		Width:             defaultPopoverWidth,
		Height:            defaultPopoverHeight,
		Hidden:            true,
		Frameless:         true,
		Transparent:       true,
		Vibrancy:          mygo.VibrancyPopover,
		CornerRadius:      14,
		DisableResize:     true,
		DisableMinimize:   true,
		DisableMaximize:   true,
		DisableFullScreen: true,
		AlwaysOnTop:       true,
		SkipTaskbar:       true,
		Content:           ui.View(a.View),
	})

	a.win.OnBlur(func() {
		if !a.hasActivePrompt() && a.win != nil {
			a.win.Hide()
		}
	})
	a.win.OnClose(func(e *mygo.CloseEvent) {
		if !e.Quitting {
			e.PreventDefault()
			if a.win != nil {
				a.win.Hide()
			}
		}
	})

	menu := a.buildTrayMenu()
	if runtime.GOOS == "linux" {
		a.tray.SetMenu(menu)
		a.tray.OnClick(a.togglePopover)
	} else {
		a.tray.OnClick(a.togglePopover)
		a.tray.OnRightClick(func() {
			if a.win != nil {
				a.win.Hide()
			}
			a.tray.SetMenu(menu)
			defer a.tray.SetMenu(nil)
			a.tray.PopUpMenu()
		})
	}

	mygo.Power.OnResume(func() {
		a.triggerRefreshStatusesOnly()
	})
	mygo.Network.OnChanged(func(_ mygo.NetworkStatus) {
		a.triggerRefreshStatusesOnly()
	})

	a.startConfigWatcher()
	a.triggerRefresh()

	// Sync initial desktop state (tooltip, icon, power assertion, or pending prompt).
	a.mu.Lock()
	hosts := slices.Clone(a.latestHosts)
	hasPrompt := a.currentPrompt != nil
	a.mu.Unlock()
	a.syncDesktopIndicators(countConnected(hosts))
	if hasPrompt {
		a.showPopover()
	}
}

func (a *App) buildTrayMenu() *mygo.Menu {
	return mygo.NewMenu([]*mygo.MenuItem{
		{
			ID:    "open",
			Label: "打开面板",
			Click: func(*mygo.MenuItem, *mygo.Window) { a.showPopover() },
		},
		{
			ID:    "disconnect_all",
			Label: "全部断开",
			Click: func(*mygo.MenuItem, *mygo.Window) { a.triggerDisconnectAll() },
		},
		{
			ID:    "refresh",
			Label: "刷新",
			Click: func(*mygo.MenuItem, *mygo.Window) { a.triggerRefresh() },
		},
		mygo.Separator(),
		{
			ID:    "quit",
			Label: "退出",
			Click: func(*mygo.MenuItem, *mygo.Window) { a.quit() },
		},
	})
}

func (a *App) showPopover() {
	if a.win == nil {
		return
	}
	if a.tray != nil {
		anchor := a.tray.Bounds()
		if anchor.Width <= 0 || anchor.Height <= 0 {
			a.win.Center()
		} else {
			disp := mygo.Screen.DisplayNearestPoint(mygo.Point{
				X: anchor.X + anchor.Width/2,
				Y: anchor.Y + anchor.Height/2,
			})
			x, y, centered := computePopoverPosition(anchor, a.win.Bounds(), disp.WorkArea)
			if centered {
				a.win.Center()
			} else {
				a.win.SetPosition(x, y)
			}
		}
	} else {
		a.win.Center()
	}
	a.win.Show()
	a.win.Focus()
}

func (a *App) togglePopover() {
	if a.win == nil {
		return
	}
	if a.win.IsVisible() {
		a.win.Hide()
	} else {
		a.showPopover()
	}
}

func (a *App) hidePopover() {
	a.mu.Lock()
	onHide := a.onHide
	running := a.running
	a.mu.Unlock()

	if onHide != nil {
		onHide()
	}
	if running && a.win != nil {
		a.win.Hide()
	}
}

func (a *App) quit() {
	a.mu.Lock()
	onQuit := a.onQuit
	running := a.running
	a.mu.Unlock()

	if onQuit != nil {
		onQuit()
	}
	if running {
		mygo.App.Quit()
	}
}

func (a *App) shutdownDesktop() {
	a.mu.Lock()
	watchCancel := a.watchCancel
	a.watchCancel = nil
	releasePower := a.keepRunningRelease
	a.keepRunningRelease = nil
	mgr := a.cfg.Manager
	a.mu.Unlock()

	if watchCancel != nil {
		watchCancel()
	}
	if releasePower != nil {
		releasePower()
	}
	if mgr != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = mgr.DisconnectAll(ctx)
		cancel()
	}
	if a.tray != nil {
		a.tray.Destroy()
	}
}

func (a *App) startConfigWatcher() {
	a.mu.Lock()
	dir := a.cfg.ConfigWatchDir
	mgr := a.cfg.Manager
	if dir == "" || mgr == nil {
		a.mu.Unlock()
		return
	}
	if a.watchCancel != nil {
		a.watchCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.watchCancel = cancel
	a.mu.Unlock()

	go func() {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			return
		}
		watcher, err := mygo.WatchFiles(ctx, dir, mygo.FileWatchOptions{
			Debounce: 150 * time.Millisecond,
			MaxDelay: 500 * time.Millisecond,
		})
		if err != nil {
			return
		}
		defer watcher.Close()

		for {
			events, err := watcher.Next(ctx)
			if err != nil {
				return
			}
			if len(events) == 0 {
				continue
			}
			_ = mgr.RefreshHosts()
			rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
			mgr.RefreshStatuses(rctx)
			rcancel()
		}
	}()
}

func (a *App) formatTooltip(connected int) string {
	if connected > 0 {
		return fmt.Sprintf("SSH 复用 · 已连接 %d", connected)
	}
	return "SSH 复用 · 未连接"
}

func (a *App) syncDesktopIndicators(connected int) {
	if a.tray != nil {
		a.tray.SetToolTip(a.formatTooltip(connected))
		active := connected > 0
		if !a.lastTrayInit || a.lastTrayActive != active {
			a.lastTrayInit = true
			a.lastTrayActive = active
			icon := a.trayIconIdle
			if active {
				icon = a.trayIconActive
			}
			if len(icon) > 0 {
				_ = a.tray.SetIcon(icon, a.trayTemplate)
			}
		}
	}

	a.mu.Lock()
	if connected > 0 && a.keepRunningRelease == nil {
		a.mu.Unlock()
		rel := mygo.Power.KeepRunning("SSH 复用")
		a.mu.Lock()
		if a.keepRunningRelease == nil {
			a.keepRunningRelease = rel
		} else if rel != nil {
			rel()
		}
		a.mu.Unlock()
		return
	}
	if connected == 0 && a.keepRunningRelease != nil {
		rel := a.keepRunningRelease
		a.keepRunningRelease = nil
		a.mu.Unlock()
		rel()
		return
	}
	a.mu.Unlock()
}

func countConnected(hosts []core.HostView) int {
	n := 0
	for _, hv := range hosts {
		if hv.Status.State == core.StateConnected {
			n++
		}
	}
	return n
}

func (a *App) onHostsUpdated(hosts []core.HostView) {
	cloned := slices.Clone(hosts)
	connected := countConnected(cloned)

	a.mu.Lock()
	a.latestHosts = cloned
	sessions := slices.Clone(a.sessions)
	running := a.running
	a.mu.Unlock()

	for _, sess := range sessions {
		sess := sess
		sess.ctx.Post(func() {
			a.mu.Lock()
			cur := slices.Clone(a.latestHosts)
			a.mu.Unlock()
			sess.hostsSig.Set(cur)
		})
	}

	if running {
		mygo.RunOnMain(func() {
			a.syncDesktopIndicators(connected)
		})
	}
}

func (a *App) registerSession(sess *uiSession) {
	a.mu.Lock()
	a.sessions = append(a.sessions, sess)
	a.mu.Unlock()
}

func (a *App) unregisterSession(sess *uiSession) {
	a.mu.Lock()
	a.sessions = slices.DeleteFunc(a.sessions, func(item *uiSession) bool {
		return item == sess
	})
	a.mu.Unlock()
}

func (a *App) hasActivePrompt() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.currentPrompt != nil
}

// Prompt implements core.AuthPrompter, queuing an interactive authentication dialog
// on the UI main thread and blocking the calling backend goroutine until resolved or ctx expires.
func (a *App) Prompt(ctx context.Context, req core.AuthRequest) (core.AuthResponse, error) {
	a.ensureInit()
	if err := ctx.Err(); err != nil {
		return core.AuthResponse{}, err
	}

	a.mu.Lock()
	a.nextPromptID++
	entry := &promptEntry{
		id:  a.nextPromptID,
		req: req,
		ch:  make(chan promptResult, 1),
	}
	a.promptQueue = append(a.promptQueue, entry)
	a.advanceCurrentPromptLocked()
	sessions := slices.Clone(a.sessions)
	running := a.running
	a.mu.Unlock()

	a.broadcastPrompt(sessions)
	if running {
		mygo.RunOnMain(func() {
			a.showPopover()
		})
	}

	select {
	case res := <-entry.ch:
		return res.resp, res.err
	case <-ctx.Done():
		a.cancelPrompt(entry.id, ctx.Err())
		return core.AuthResponse{}, ctx.Err()
	}
}

// Notify implements core.AuthPrompter for non-blocking notices (e.g. FIDO2 touch) and SSO browser URLs.
func (a *App) Notify(hostAlias string, kind core.AuthKind, message string, url string) {
	a.ensureInit()

	a.mu.Lock()
	onNotify := a.onNotify
	running := a.running
	a.mu.Unlock()

	if onNotify != nil {
		onNotify(hostAlias, kind, message, url)
	}

	if !running {
		return
	}

	mygo.RunOnMain(func() {
		if kind == core.AuthNotice {
			a.showPopover()
		}
		if !mygo.NotificationsSupported() {
			return
		}
		body := message
		if body == "" {
			body = url
		}
		n := mygo.NewNotification(mygo.NotificationOptions{
			Title: hostAlias,
			Body:  body,
		})
		if kind == core.AuthBrowserURL && url != "" {
			n.OnClick(func() {
				go func() { _ = mygo.Shell.OpenExternal(url) }()
			})
		} else {
			n.OnClick(func() {
				a.showPopover()
			})
		}
		_ = n.Show()
	})
}

func (a *App) advanceCurrentPromptLocked() {
	if len(a.promptQueue) == 0 {
		a.currentPrompt = nil
		return
	}
	head := a.promptQueue[0]
	if a.currentPrompt == nil || a.currentPrompt.id != head.id {
		a.currentPrompt = &promptView{
			id:  head.id,
			req: head.req,
		}
	}
}

func (a *App) broadcastPrompt(sessions []*uiSession) {
	for _, sess := range sessions {
		sess := sess
		sess.ctx.Post(func() {
			a.mu.Lock()
			cur := a.currentPrompt
			a.mu.Unlock()
			sess.promptSig.Set(cur)
		})
	}
}

func (a *App) resolvePrompt(id uint64, resp core.AuthResponse, err error) {
	a.mu.Lock()
	idx := slices.IndexFunc(a.promptQueue, func(e *promptEntry) bool { return e.id == id })
	if idx < 0 {
		a.mu.Unlock()
		return
	}
	entry := a.promptQueue[idx]
	a.promptQueue = slices.Delete(a.promptQueue, idx, idx+1)
	if !entry.done {
		entry.done = true
		entry.ch <- promptResult{resp: resp, err: err}
	}
	a.advanceCurrentPromptLocked()
	sessions := slices.Clone(a.sessions)
	a.mu.Unlock()

	a.broadcastPrompt(sessions)
}

func (a *App) cancelPrompt(id uint64, err error) {
	if err == nil {
		err = context.Canceled
	}
	a.resolvePrompt(id, core.AuthResponse{Approved: false}, err)
}

// Backend action triggers (non-blocking from UI handlers).

func (a *App) triggerConnect(alias string) {
	mgr := a.manager()
	if mgr == nil {
		return
	}
	go func() {
		_ = mgr.Connect(context.Background(), alias)
	}()
}

func (a *App) triggerDisconnect(alias string) {
	mgr := a.manager()
	if mgr == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mgr.Disconnect(ctx, alias)
	}()
}

func (a *App) triggerDisconnectAll() {
	mgr := a.manager()
	if mgr == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mgr.DisconnectAll(ctx)
	}()
}

func (a *App) triggerRefresh() {
	mgr := a.manager()
	if mgr == nil {
		return
	}
	go func() {
		_ = mgr.RefreshHosts()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		mgr.RefreshStatuses(ctx)
	}()
}

func (a *App) triggerRefreshStatusesOnly() {
	mgr := a.manager()
	if mgr == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		mgr.RefreshStatuses(ctx)
	}()
}

func (a *App) triggerOpenTerminal(alias string) {
	a.mu.Lock()
	fn := a.cfg.OpenTerminal
	a.mu.Unlock()
	if fn == nil {
		return
	}
	go func() {
		_ = fn(alias)
	}()
}

func (a *App) triggerClearCredentials(alias string) {
	mgr := a.manager()
	if mgr == nil {
		return
	}
	_ = mgr.ClearCredentials(alias)
}

func (a *App) triggerRemoveAdhoc(alias string) {
	mgr := a.manager()
	if mgr == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = mgr.RemoveAdhoc(ctx, alias)
	}()
}

func (a *App) addAdhocAndConnect(spec string) error {
	mgr := a.manager()
	if mgr == nil {
		return errors.New("未就绪")
	}
	entry, err := mgr.AddAdhoc(spec)
	if err != nil {
		return err
	}
	a.triggerConnect(entry.Alias)
	return nil
}

func (a *App) saveTOTPSecret(alias, secret string) error {
	mgr := a.manager()
	if mgr == nil {
		return errors.New("未就绪")
	}
	return mgr.SaveCredential(alias, core.CredTOTPSecret, secret)
}

func (a *App) copyText(c *ui.Context, text string) {
	a.mu.Lock()
	running := a.running
	a.mu.Unlock()

	if running {
		mygo.Clipboard.WriteText(text)
		return
	}
	if c != nil {
		c.WriteClipboard(text)
	}
}

func (a *App) openExternalURL(c *ui.Context, url string) {
	if url == "" {
		return
	}
	a.mu.Lock()
	running := a.running
	a.mu.Unlock()

	if running {
		go func() { _ = mygo.Shell.OpenExternal(url) }()
		return
	}
	if c != nil {
		c.OpenURL(url)
	}
}

func (a *App) aiRuleSnippet() string {
	a.mu.Lock()
	fn := a.cfg.AIRuleSnippet
	a.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return ""
}

func (a *App) ps7Snippet() string {
	a.mu.Lock()
	fn := a.cfg.PS7ShimSnippet
	a.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return "function ssh { sshc @args }"
}

func (a *App) installPS7() (string, error) {
	a.mu.Lock()
	fn := a.cfg.InstallPS7Shim
	a.mu.Unlock()
	if fn == nil {
		return "", errors.New("不可用")
	}
	return fn()
}
