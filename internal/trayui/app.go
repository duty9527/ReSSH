package trayui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/core"
	"ssh-continue/internal/cred"
	"ssh-continue/internal/importer"
	"ssh-continue/internal/ipc"
	"ssh-continue/internal/platform"
	"ssh-continue/internal/sshcfg"
	"ssh-continue/internal/updater"
	"ssh-continue/skills"
)

const (
	defaultPopoverWidth  = 360
	defaultPopoverHeight = 408
)

// Config configures the system tray / menu bar UI controller without coupling to concrete backends.
type Config struct {
	AppName            string
	AppSlogan          string
	AppVersion         string
	CheckUpdate        func(ctx context.Context) (updater.Result, error)
	Manager            *core.Manager
	OpenTerminal       func(alias string) error
	TerminalOptions    func() []platform.TerminalOption
	LoadTerminalConfig func() (platform.TerminalConfig, error)
	SaveTerminalConfig func(cfg platform.TerminalConfig) error
	LoadWindowConfig   func() (platform.WindowConfig, error)
	SaveWindowConfig   func(platform.WindowConfig) error
	LoadGuideConfig    func() (platform.GuideConfig, error)
	SaveGuideConfig    func(platform.GuideConfig) error
	PickIdentityFile   func() (string, error)
	AIRuleSnippet      func() string
	AISkillContent     func() string
	FormatAgentRule    func(id string) (string, error)
	PS7ShimSnippet     func() string
	InstallPS7Shim     func() (string, error)
	UninstallPS7Shim   func() (string, error)
	DetectCompat       func() ipc.CompatReport
	ConfigureAgent     func(id string) error
	ConfigureAgents    func(ids []string) error
	ConfigureAllAgents func() error
	RestoreAgent       func(id string) error
	RestoreAllAgents   func() error
	InstallAgents      func(ids []string) []ipc.AgentOpResult
	UpdateAgents       func(ids []string) []ipc.AgentOpResult
	UninstallAgents    func(ids []string) []ipc.AgentOpResult
	RunAgentDoctor     func() ipc.AgentDoctorReport
	OpenDirectory      func(dir string) error
	EnsureCLIPath      func() (string, error)
	RestartAgent       func(ctx context.Context, id string) error
	CheckSSHMux        func() sshcfg.MuxStatus
	EnableSSHMux       func() error
	DisableSSHMux      func() error
	ScanImportHosts    func() importer.ScanResult
	ParseImportFile    func(path string) (importer.ScanResult, error)
	ImportHosts        func(entries []core.HostEntry) (sshcfg.ImportReport, error)
	PickImportFile     func() (string, error)
	ConfigWatchDir     string
	OS                 string
	IsWindows          bool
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

type updateStatus uint8

const (
	updateStatusIdle updateStatus = iota
	updateStatusChecking
	updateStatusUpToDate
	updateStatusAvailable
	updateStatusError
)

type updateState struct {
	Status        updateStatus
	LatestVersion string
	ReleaseURL    string
	Manual        bool
}

type uiSession struct {
	ctx           *ui.Context
	hostsSig      *ui.Signal[[]core.HostView]
	promptSig     *ui.Signal[*promptView]
	muxSig        *ui.Signal[sshcfg.MuxStatus]
	compatSig     *ui.Signal[ipc.CompatReport]
	windowModeSig *ui.Signal[string]
	updateSig     *ui.Signal[updateState]
}

type trayToggleAction uint8

const (
	trayActionShow trayToggleAction = iota
	trayActionHide
	trayActionFocus
)

func decideTrayToggleAction(mode string, visible, focused bool) trayToggleAction {
	if !visible {
		return trayActionShow
	}
	if platform.NormalizeWindowMode(mode) == platform.WindowModeStandalone && !focused {
		return trayActionFocus
	}
	return trayActionHide
}

// App manages the cross-platform MyGo tray icon, frameless popover window, and interactive auth queue.
type App struct {
	initOnce sync.Once

	mu            sync.Mutex
	cfg           Config
	unsub         func()
	latestHosts          []core.HostView
	latestMux            sshcfg.MuxStatus
	latestCompat         ipc.CompatReport
	latestUpdate         updateState
	updateInFlight       bool
	updateInFlightManual bool
	updateGen            uint64
	updateCancel         context.CancelFunc
	nextPromptID         uint64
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
	desiredHeight       int
	windowCfg           platform.WindowConfig
	guideCfg            platform.GuideConfig
	hasGuidePersistence bool
	modalLockCount      atomic.Int32
	suppressMoveCount   atomic.Int32
	moveSaveTimer       *time.Timer

	// Optional hooks primarily for headless testing.
	initialMode pageMode
	onQuit      func()
	onHide      func()
	onResize    func(width, height int)
	onNotify    func(hostAlias string, kind core.AuthKind, message string, url string)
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
		a.windowCfg = platform.WindowConfig{Mode: platform.WindowModePopover}
	})
}

// Bind attaches cfg to the App, wires Manager.SetPrompter, and subscribes to host/status updates.
func (a *App) Bind(cfg Config) {
	a.ensureInit()

	initWinCfg := platform.WindowConfig{Mode: platform.WindowModePopover}
	if cfg.LoadWindowConfig != nil {
		if loaded, err := cfg.LoadWindowConfig(); err == nil {
			initWinCfg = loaded.Normalize()
			if initWinCfg.Mode == platform.WindowModeStandalone {
				initWinCfg.Mode = platform.WindowModePopover
			}
		}
	}
	hasGuidePersist := cfg.LoadGuideConfig != nil || cfg.SaveGuideConfig != nil
	initGuideCfg := platform.GuideConfig{}
	if cfg.LoadGuideConfig != nil {
		if loaded, err := cfg.LoadGuideConfig(); err == nil {
			initGuideCfg = loaded
		}
	}
	isWin := cfg.IsWindows || strings.EqualFold(strings.TrimSpace(cfg.OS), "windows")

	a.mu.Lock()
	if a.moveSaveTimer != nil {
		a.moveSaveTimer.Stop()
		a.moveSaveTimer = nil
	}
	if a.unsub != nil {
		prevUnsub := a.unsub
		a.unsub = nil
		a.mu.Unlock()
		prevUnsub()
		a.mu.Lock()
	}
	if a.updateCancel != nil {
		a.updateCancel()
		a.updateCancel = nil
	}
	a.updateGen++
	a.updateInFlight = false
	a.updateInFlightManual = false
	a.latestUpdate = updateState{}
	a.cfg = cfg
	a.windowCfg = initWinCfg
	a.guideCfg = initGuideCfg
	a.hasGuidePersistence = hasGuidePersist
	if a.desiredHeight == 0 && hasGuidePersist && !initGuideCfg.Completed {
		a.desiredHeight = computePopoverHeight(pageGuide, 0, 0, false, isWin, false, false)
	}
	sessions := slices.Clone(a.sessions)
	mgr := cfg.Manager
	a.mu.Unlock()

	for _, sess := range sessions {
		sess := sess
		if sess.windowModeSig != nil {
			sess.ctx.Post(func() {
				if sess.windowModeSig.Peek() != initWinCfg.Mode {
					sess.windowModeSig.Set(initWinCfg.Mode)
				}
			})
		}
		if sess.updateSig != nil {
			sess.ctx.Post(func() {
				sess.updateSig.Set(updateState{})
			})
		}
	}

	if mgr != nil {
		mgr.SetPrompter(a)
		snap := mgr.Snapshot()
		unsub := mgr.Subscribe(a.onHostsUpdated)
		a.mu.Lock()
		a.unsub = unsub
		a.mu.Unlock()
		a.onHostsUpdated(snap)
	}
	a.refreshSSHMux()
	if isWin {
		a.refreshCompat()
	}
}

// Close releases subscriptions, cancels file watchers, and cancels any queued auth prompts.
func (a *App) Close() {
	a.ensureInit()
	a.flushPendingWindowSave()

	a.mu.Lock()
	unsub := a.unsub
	a.unsub = nil
	watchCancel := a.watchCancel
	a.watchCancel = nil
	updateCancel := a.updateCancel
	a.updateCancel = nil
	a.updateGen++
	a.updateInFlight = false
	a.updateInFlightManual = false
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
	if updateCancel != nil {
		updateCancel()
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
	name := strings.TrimSpace(a.cfg.AppName)
	a.mu.Unlock()
	if name == "" {
		return platform.CurrentBrand().Name
	}
	return name
}

func (a *App) appSlogan() string {
	a.mu.Lock()
	slogan := strings.TrimSpace(a.cfg.AppSlogan)
	a.mu.Unlock()
	if slogan == "" {
		return platform.CurrentBrand().Slogan
	}
	return slogan
}

func (a *App) appVersion() string {
	a.mu.Lock()
	ver := strings.TrimSpace(a.cfg.AppVersion)
	a.mu.Unlock()
	return updater.FormatVersion(ver)
}

func (a *App) hasCheckUpdate() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.CheckUpdate != nil
}

func (a *App) manager() *core.Manager {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.Manager
}

func (a *App) isWindows() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.IsWindows || strings.EqualFold(strings.TrimSpace(a.cfg.OS), "windows")
}

func (a *App) guidePlatform() guidePlatform {
	a.mu.Lock()
	osName := strings.TrimSpace(a.cfg.OS)
	isWin := a.cfg.IsWindows
	a.mu.Unlock()
	if osName != "" {
		return resolveGuidePlatform(osName, isWin)
	}
	if isWin {
		return guidePlatformWindows
	}
	return resolveGuidePlatform(runtime.GOOS, false)
}

func (a *App) shouldShowGuideOnOpen() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.hasGuidePersistence && !a.guideCfg.Completed
}

func (a *App) completeGuide(persist bool) error {
	a.mu.Lock()
	a.guideCfg.Completed = true
	saveFn := a.cfg.SaveGuideConfig
	a.mu.Unlock()
	if persist && saveFn != nil {
		return saveFn(platform.GuideConfig{Completed: true})
	}
	return nil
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
	a.tray.SetAccessibilityLabel(a.appName())

	cornerRadius := 16
	if a.isWindows() {
		cornerRadius = 8
	}
	initH := a.currentDesiredHeight()
	wcfg := a.currentWindowConfig()
	isStandalone := wcfg.Mode == platform.WindowModeStandalone

	a.win = mygo.NewWindow(mygo.WindowOptions{
		Title:             a.appName(),
		Width:             defaultPopoverWidth,
		Height:            initH,
		Hidden:            true,
		Frameless:         true,
		Transparent:       true,
		Vibrancy:          mygo.VibrancyPopover,
		CornerRadius:      cornerRadius,
		DisableResize:     true,
		DisableMinimize:   true,
		DisableMaximize:   true,
		DisableFullScreen: true,
		AlwaysOnTop:       !isStandalone,
		SkipTaskbar:       !isStandalone,
		Content:           ui.View(a.View),
	})
	a.applyNativeWindowMode(wcfg.Mode)

	a.win.OnBlur(func() {
		if a.shouldHideOnBlur() && a.win != nil {
			a.win.Hide()
		}
	})
	a.win.OnMove(func() {
		if a.suppressMoveCount.Load() > 0 || a.win == nil || !a.win.IsVisible() {
			return
		}
		x, y := a.win.Position()
		a.recordWindowMove(x, y)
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
			if a.win != nil && a.currentWindowMode() == platform.WindowModePopover {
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

func (a *App) currentDesiredHeight() int {
	a.mu.Lock()
	h := a.desiredHeight
	a.mu.Unlock()
	if h <= 0 {
		return defaultPopoverHeight
	}
	return h
}

func (a *App) requestPopoverHeight(h int) {
	if h < minPopoverHeight {
		h = minPopoverHeight
	}
	if h > maxPopoverHeight {
		h = maxPopoverHeight
	}

	a.mu.Lock()
	changed := a.desiredHeight != h
	a.desiredHeight = h
	running := a.running
	onResize := a.onResize
	a.mu.Unlock()

	if !changed {
		return
	}
	if onResize != nil {
		onResize(defaultPopoverWidth, h)
	}
	if running {
		mygo.RunOnMain(func() {
			a.applyPopoverSizeAndPosition(false)
		})
	}
}

func (a *App) currentWindowConfig() platform.WindowConfig {
	a.mu.Lock()
	cfg := a.windowCfg
	a.mu.Unlock()
	return cfg.Normalize()
}

func (a *App) currentWindowMode() string {
	return a.currentWindowConfig().Mode
}

func (a *App) shouldHideOnBlur() bool {
	if a.modalLockCount.Load() > 0 {
		return false
	}
	if a.hasActivePrompt() {
		return false
	}
	return a.currentWindowMode() == platform.WindowModePopover
}

func (a *App) applyWindowMode(mode string, persist bool) error {
	mode = platform.NormalizeWindowMode(mode)

	a.mu.Lock()
	if a.moveSaveTimer != nil {
		a.moveSaveTimer.Stop()
		a.moveSaveTimer = nil
	}
	a.windowCfg.Mode = mode
	cfgSnapshot := a.windowCfg.Normalize()
	a.windowCfg = cfgSnapshot
	saveFn := a.cfg.SaveWindowConfig
	sessions := slices.Clone(a.sessions)
	running := a.running
	a.mu.Unlock()

	for _, sess := range sessions {
		sess := sess
		if sess.windowModeSig != nil {
			sess.ctx.Post(func() {
				if sess.windowModeSig.Peek() != mode {
					sess.windowModeSig.Set(mode)
				}
			})
		}
	}

	if running {
		mygo.RunOnMain(func() {
			a.applyNativeWindowMode(mode)
		})
	}

	if persist && saveFn != nil {
		return saveFn(cfgSnapshot)
	}
	return nil
}

func (a *App) applyNativeWindowMode(mode string) {
	if a.win == nil {
		return
	}
	switch platform.NormalizeWindowMode(mode) {
	case platform.WindowModeStandalone:
		a.win.SetAlwaysOnTop(false)
		a.win.SetSkipTaskbar(false)
		a.win.SetMovable(true)
		if a.win.IsVisible() {
			a.applyPopoverSizeAndPosition(true)
			a.win.Focus()
		}
	case platform.WindowModePinned:
		a.win.SetAlwaysOnTop(true)
		a.win.SetSkipTaskbar(true)
		a.win.SetMovable(true)
		if a.win.IsVisible() {
			a.applyPopoverSizeAndPosition(false)
		}
	default:
		a.win.SetAlwaysOnTop(true)
		a.win.SetSkipTaskbar(true)
		a.win.SetMovable(true)
		if a.win.IsVisible() {
			a.applyPopoverSizeAndPosition(true)
		}
	}
}

func (a *App) recordWindowMove(x, y int) {
	a.mu.Lock()
	mode := platform.NormalizeWindowMode(a.windowCfg.Mode)
	if mode != platform.WindowModePinned && mode != platform.WindowModeStandalone {
		a.mu.Unlock()
		return
	}
	if a.windowCfg.HasPos && a.windowCfg.X == x && a.windowCfg.Y == y {
		a.mu.Unlock()
		return
	}
	a.windowCfg.X = x
	a.windowCfg.Y = y
	a.windowCfg.HasPos = true
	if a.moveSaveTimer != nil {
		a.moveSaveTimer.Stop()
	}
	a.moveSaveTimer = time.AfterFunc(180*time.Millisecond, func() {
		a.persistCurrentWindowConfig()
	})
	a.mu.Unlock()
}

func (a *App) persistCurrentWindowConfig() {
	a.mu.Lock()
	a.moveSaveTimer = nil
	cfg := a.windowCfg.Normalize()
	saveFn := a.cfg.SaveWindowConfig
	a.mu.Unlock()

	if saveFn != nil {
		_ = saveFn(cfg)
	}
}

func (a *App) flushPendingWindowSave() {
	a.mu.Lock()
	timer := a.moveSaveTimer
	a.moveSaveTimer = nil
	hasPending := timer != nil && timer.Stop()
	cfg := a.windowCfg.Normalize()
	saveFn := a.cfg.SaveWindowConfig
	a.mu.Unlock()

	if hasPending && saveFn != nil {
		_ = saveFn(cfg)
	}
}

func (a *App) applyPopoverSizeAndPosition(repositionHidden bool) {
	if a.win == nil {
		return
	}
	targetH := a.currentDesiredHeight()
	wcfg := a.currentWindowConfig()
	mode := wcfg.Mode

	var (
		hasAnchor bool
		anchor    mygo.Rectangle
		workArea  mygo.Rectangle
	)
	if a.tray != nil {
		anchor = a.tray.Bounds()
		if anchor.Width > 0 && anchor.Height > 0 {
			hasAnchor = true
			workArea = mygo.Screen.DisplayNearestPoint(mygo.Point{
				X: anchor.X + anchor.Width/2,
				Y: anchor.Y + anchor.Height/2,
			}).WorkArea
		}
	}
	if (mode == platform.WindowModePinned || mode == platform.WindowModeStandalone) && wcfg.HasPos {
		dispArea := mygo.Screen.DisplayNearestPoint(mygo.Point{
			X: wcfg.X + defaultPopoverWidth/2,
			Y: wcfg.Y + targetH/2,
		}).WorkArea
		if dispArea.Width > 0 && dispArea.Height > 0 {
			workArea = dispArea
		}
	}
	if workArea.Width <= 0 || workArea.Height <= 0 {
		workArea = mygo.Screen.PrimaryDisplay().WorkArea
	}
	if workArea.Height > 0 {
		maxAvail := workArea.Height - 24
		if maxAvail >= minPopoverHeight && targetH > maxAvail {
			targetH = maxAvail
		}
	}

	a.suppressMoveCount.Add(1)
	defer a.suppressMoveCount.Add(-1)

	prevX, prevY := a.win.Position()
	curW, curH := a.win.Size()
	if curW != defaultPopoverWidth || curH != targetH {
		a.win.SetSize(defaultPopoverWidth, targetH)
	}

	if !repositionHidden && !a.win.IsVisible() {
		return
	}

	switch mode {
	case platform.WindowModePinned:
		if wcfg.HasPos {
			cx, cy := clampWindowPosition(wcfg.X, wcfg.Y, defaultPopoverWidth, targetH, workArea)
			a.win.SetPosition(cx, cy)
			return
		}
		if !repositionHidden && a.win.IsVisible() {
			cx, cy := clampWindowPosition(prevX, prevY, defaultPopoverWidth, targetH, workArea)
			a.win.SetPosition(cx, cy)
			return
		}
		if hasAnchor {
			bounds := mygo.Rectangle{Width: defaultPopoverWidth, Height: targetH}
			x, y, centered := computePopoverPosition(anchor, bounds, workArea)
			if centered {
				a.win.Center()
			} else {
				a.win.SetPosition(x, y)
			}
		} else if repositionHidden {
			a.win.Center()
		}

	case platform.WindowModeStandalone:
		if wcfg.HasPos {
			cx, cy := clampWindowPosition(wcfg.X, wcfg.Y, defaultPopoverWidth, targetH, workArea)
			a.win.SetPosition(cx, cy)
			return
		}
		if repositionHidden {
			a.win.Center()
		} else {
			cx, cy := clampWindowPosition(prevX, prevY, defaultPopoverWidth, targetH, workArea)
			a.win.SetPosition(cx, cy)
		}

	default:
		if hasAnchor {
			bounds := mygo.Rectangle{Width: defaultPopoverWidth, Height: targetH}
			x, y, centered := computePopoverPosition(anchor, bounds, workArea)
			if centered {
				a.win.Center()
			} else {
				a.win.SetPosition(x, y)
			}
		} else if repositionHidden {
			a.win.Center()
		}
	}
}

func (a *App) showPopover() {
	if a.win == nil {
		return
	}
	wasVisible := a.win.IsVisible()
	a.applyPopoverSizeAndPosition(true)
	a.win.Show()
	a.win.Focus()
	if !wasVisible {
		a.OnPanelOpen()
	}
}

// OnPanelOpen runs lightweight background tasks triggered each time the panel is opened.
func (a *App) OnPanelOpen() {
	a.triggerUpdateCheck(false)
}

func (a *App) broadcastUpdate(sessions []*uiSession, st updateState) {
	for _, sess := range sessions {
		sess := sess
		if sess.updateSig != nil {
			sess.ctx.Post(func() {
				sess.updateSig.Set(st)
			})
		}
	}
}

func (a *App) triggerUpdateCheck(manual bool) {
	a.mu.Lock()
	checkFn := a.cfg.CheckUpdate
	if checkFn == nil {
		a.mu.Unlock()
		return
	}
	if a.updateInFlight {
		if manual && !a.updateInFlightManual {
			a.updateInFlightManual = true
			a.latestUpdate.Status = updateStatusChecking
			a.latestUpdate.Manual = true
			st := a.latestUpdate
			sessions := slices.Clone(a.sessions)
			a.mu.Unlock()
			a.broadcastUpdate(sessions, st)
			return
		}
		a.mu.Unlock()
		return
	}
	a.updateInFlight = true
	a.updateInFlightManual = manual
	a.updateGen++
	gen := a.updateGen
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	a.updateCancel = cancel
	var (
		shouldBroadcast bool
		checkingState   updateState
		sessions        []*uiSession
	)
	if manual {
		a.latestUpdate.Status = updateStatusChecking
		a.latestUpdate.Manual = true
		checkingState = a.latestUpdate
		sessions = slices.Clone(a.sessions)
		shouldBroadcast = true
	}
	a.mu.Unlock()

	if shouldBroadcast {
		a.broadcastUpdate(sessions, checkingState)
	}

	go func() {
		defer cancel()
		res, err := checkFn(ctx)

		a.mu.Lock()
		if gen != a.updateGen {
			a.mu.Unlock()
			return
		}
		isManual := a.updateInFlightManual
		a.updateInFlight = false
		a.updateInFlightManual = false
		a.updateCancel = nil

		var (
			updated bool
			next    updateState
		)
		switch {
		case err != nil:
			if isManual {
				next = updateState{
					Status: updateStatusError,
					Manual: true,
				}
				a.latestUpdate = next
				updated = true
			}
		case res.HasUpdate:
			next = updateState{
				Status:        updateStatusAvailable,
				LatestVersion: res.LatestVersion,
				ReleaseURL:    res.ReleaseURL,
				Manual:        isManual,
			}
			a.latestUpdate = next
			updated = true
		default:
			next = updateState{
				Status:        updateStatusUpToDate,
				LatestVersion: res.LatestVersion,
				ReleaseURL:    res.ReleaseURL,
				Manual:        isManual,
			}
			a.latestUpdate = next
			updated = true
		}
		var outSessions []*uiSession
		if updated {
			outSessions = slices.Clone(a.sessions)
		}
		a.mu.Unlock()

		if updated {
			a.broadcastUpdate(outSessions, next)
		}
	}()
}

func (a *App) togglePopover() {
	if a.win == nil {
		return
	}
	switch decideTrayToggleAction(a.currentWindowMode(), a.win.IsVisible(), a.win.IsFocused()) {
	case trayActionShow:
		a.showPopover()
	case trayActionFocus:
		a.win.Show()
		a.win.Focus()
	case trayActionHide:
		a.win.Hide()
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
	a.flushPendingWindowSave()

	a.mu.Lock()
	watchCancel := a.watchCancel
	a.watchCancel = nil
	updateCancel := a.updateCancel
	a.updateCancel = nil
	a.updateGen++
	a.updateInFlight = false
	a.updateInFlightManual = false
	releasePower := a.keepRunningRelease
	a.keepRunningRelease = nil
	mgr := a.cfg.Manager
	a.mu.Unlock()

	if watchCancel != nil {
		watchCancel()
	}
	if updateCancel != nil {
		updateCancel()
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
	name := a.appName()
	if connected > 0 {
		return fmt.Sprintf("%s · 已连接 %d", name, connected)
	}
	return fmt.Sprintf("%s · 未连接", name)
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
		rel := mygo.Power.KeepRunning(a.appName())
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
	go func() {
		a.refreshSSHMux()
		if a.isWindows() {
			a.refreshCompat()
		}
		if mgr == nil {
			return
		}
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

func (a *App) triggerDeleteHost(alias string) {
	mgr := a.manager()
	if mgr == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = mgr.DeleteHost(ctx, alias)
	}()
}

func (a *App) triggerReconnect(alias string) {
	mgr := a.manager()
	if mgr == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = mgr.Disconnect(ctx, alias)
		cancel()
		_ = mgr.Connect(context.Background(), alias)
	}()
}

func (a *App) saveManagedHost(origAlias string, entry core.HostEntry, editing bool, connectNow bool) (string, error) {
	mgr := a.manager()
	if mgr == nil {
		return "", errors.New("未就绪")
	}
	alias := strings.TrimSpace(entry.Alias)
	if alias == "" {
		if parsed, err := core.ParseAdhocSpec(strings.TrimSpace(entry.HostName)); err == nil && parsed.HostName != "" {
			alias = parsed.HostName
		} else {
			alias = strings.TrimSpace(entry.HostName)
		}
	}
	origAlias = strings.TrimSpace(origAlias)
	if editing && origAlias != "" && origAlias != alias {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := mgr.RenameHost(ctx, origAlias, entry)
		cancel()
		if err != nil {
			return "", err
		}
	} else {
		if err := mgr.SaveHost(entry); err != nil {
			return "", err
		}
	}
	if connectNow && alias != "" {
		if editing {
			a.triggerReconnect(alias)
		} else {
			a.triggerConnect(alias)
		}
	}
	return alias, nil
}

func (a *App) terminalOptions() []platform.TerminalOption {
	a.mu.Lock()
	fn := a.cfg.TerminalOptions
	a.mu.Unlock()
	if fn != nil {
		if opts := fn(); len(opts) > 0 {
			return opts
		}
	}
	return platform.DetectTerminals()
}

func (a *App) loadTerminalConfig() platform.TerminalConfig {
	a.mu.Lock()
	fn := a.cfg.LoadTerminalConfig
	a.mu.Unlock()
	if fn != nil {
		if cfg, err := fn(); err == nil {
			return cfg.Normalize()
		}
	}
	return platform.TerminalConfig{AppID: platform.TerminalAuto}
}

func (a *App) saveTerminalConfig(cfg platform.TerminalConfig) error {
	a.mu.Lock()
	fn := a.cfg.SaveTerminalConfig
	a.mu.Unlock()
	if fn == nil {
		return errors.New("不可用")
	}
	return fn(cfg)
}

func (a *App) saveTOTPSecret(alias, secret string) error {
	mgr := a.manager()
	if mgr == nil {
		return errors.New("未就绪")
	}
	normalized, err := cred.ParseOTPAuthURI(secret)
	if err != nil {
		return errors.New("密钥无效")
	}
	return mgr.SaveCredential(alias, core.CredTOTPSecret, normalized)
}

func (a *App) deleteTOTPSecret(alias string) error {
	mgr := a.manager()
	if mgr == nil {
		return errors.New("未就绪")
	}
	return mgr.DeleteCredential(alias, core.CredTOTPSecret)
}

func defaultSSHDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		home = strings.TrimSpace(os.Getenv("USERPROFILE"))
		if home == "" {
			home = strings.TrimSpace(os.Getenv("HOME"))
		}
	}
	if home == "" {
		return ""
	}
	sshDir := filepath.Join(home, ".ssh")
	if info, err := os.Stat(sshDir); err == nil && info.IsDir() {
		return sshDir
	}
	return home
}

func resolvePickedIdentityFile(chosen string) (resolved string, errMsg string) {
	p := strings.TrimSpace(chosen)
	if p == "" {
		return "", ""
	}
	if len(p) > 4 && strings.EqualFold(p[len(p)-4:], ".pub") {
		priv := p[:len(p)-4]
		if info, err := os.Stat(priv); err == nil && !info.IsDir() {
			return priv, ""
		}
		return "", "请选择私钥"
	}
	return p, ""
}

func (a *App) pickIdentityFile(c *ui.Context, keyFileSig, errMsgSig *ui.Signal[string]) {
	a.mu.Lock()
	pickFn := a.cfg.PickIdentityFile
	running := a.running
	win := a.win
	a.mu.Unlock()

	if pickFn == nil && !running {
		return
	}

	a.modalLockCount.Add(1)
	go func() {
		defer func() {
			if running {
				mygo.RunOnMain(func() {
					if a.win != nil && a.win.IsVisible() {
						a.win.Focus()
					}
					a.modalLockCount.Add(-1)
				})
			} else {
				a.modalLockCount.Add(-1)
			}
		}()

		var (
			chosen string
			err    error
		)
		if pickFn != nil {
			chosen, err = pickFn()
		} else {
			var paths []string
			paths, err = mygo.Dialog.Open(mygo.OpenDialogOptions{
				Parent:          win,
				Title:           "选择私钥",
				DefaultPath:     defaultSSHDir(),
				ShowHiddenFiles: true,
			})
			if len(paths) > 0 {
				chosen = paths[0]
			}
		}

		if c == nil {
			return
		}
		if err != nil {
			errText := err.Error()
			c.Post(func() {
				errMsgSig.Set(errText)
			})
			return
		}
		if strings.TrimSpace(chosen) == "" {
			return
		}
		resolved, msg := resolvePickedIdentityFile(chosen)
		c.Post(func() {
			if msg != "" {
				errMsgSig.Set(msg)
				return
			}
			keyFileSig.Set(resolved)
			errMsgSig.Set("")
		})
	}()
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
	return ipc.AIRuleSnippet()
}

func (a *App) aiSkillContent() string {
	a.mu.Lock()
	fn := a.cfg.AISkillContent
	a.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return ipc.AISkillContent()
}

func (a *App) formatAgentRule(id string) string {
	a.mu.Lock()
	fn := a.cfg.FormatAgentRule
	a.mu.Unlock()
	if fn != nil {
		if formatted, err := fn(id); err == nil && formatted != "" {
			return formatted
		}
	}
	if formatted, err := ipc.FormatAgentRule(id); err == nil && formatted != "" {
		return formatted
	}
	return a.aiRuleSnippet()
}

func (a *App) openDirectory(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return errors.New("目录为空")
	}
	a.mu.Lock()
	fn := a.cfg.OpenDirectory
	running := a.running
	a.mu.Unlock()
	if fn != nil {
		return fn(dir)
	}
	if running {
		return mygo.Shell.OpenPath(dir)
	}
	return errors.New("不可用")
}

func (a *App) installAgents(ids []string) ([]ipc.AgentOpResult, ipc.CompatReport) {
	if len(ids) == 0 {
		return nil, a.refreshCompat()
	}
	a.mu.Lock()
	installFn := a.cfg.InstallAgents
	a.mu.Unlock()
	if installFn != nil {
		results := installFn(ids)
		return results, a.refreshCompat()
	}
	rep, err := a.configureAgents(ids)
	results := make([]ipc.AgentOpResult, 0, len(ids))
	for _, id := range ids {
		r := ipc.AgentOpResult{ID: id, Action: "install", Changed: err == nil}
		if err != nil {
			r.Error = err.Error()
		}
		results = append(results, r)
	}
	return results, rep
}

func (a *App) updateAgents(ids []string) ([]ipc.AgentOpResult, ipc.CompatReport) {
	if len(ids) == 0 {
		return nil, a.refreshCompat()
	}
	a.mu.Lock()
	updateFn := a.cfg.UpdateAgents
	a.mu.Unlock()
	if updateFn != nil {
		results := updateFn(ids)
		return results, a.refreshCompat()
	}
	return a.installAgents(ids)
}

func (a *App) uninstallAgents(ids []string) ([]ipc.AgentOpResult, ipc.CompatReport) {
	if len(ids) == 0 {
		return nil, a.refreshCompat()
	}
	a.mu.Lock()
	uninstallFn := a.cfg.UninstallAgents
	restoreSingle := a.cfg.RestoreAgent
	restoreAll := a.cfg.RestoreAllAgents
	a.mu.Unlock()
	if uninstallFn != nil {
		results := uninstallFn(ids)
		return results, a.refreshCompat()
	}
	if len(ids) == 1 && restoreSingle != nil {
		rep, err := a.restoreAgent(ids[0])
		r := ipc.AgentOpResult{ID: ids[0], Action: "uninstall", Changed: err == nil}
		if err != nil {
			r.Error = err.Error()
		}
		return []ipc.AgentOpResult{r}, rep
	}
	if restoreAll != nil {
		rep, err := a.restoreAllAgents()
		results := make([]ipc.AgentOpResult, 0, len(ids))
		for _, id := range ids {
			r := ipc.AgentOpResult{ID: id, Action: "uninstall", Changed: err == nil}
			if err != nil {
				r.Error = err.Error()
			}
			results = append(results, r)
		}
		return results, rep
	}
	return []ipc.AgentOpResult{{Action: "uninstall", Error: "不可用"}}, a.refreshCompat()
}

func (a *App) runAgentDoctor() ipc.AgentDoctorReport {
	a.mu.Lock()
	fn := a.cfg.RunAgentDoctor
	a.mu.Unlock()
	if fn != nil {
		return fn()
	}
	compat := a.refreshCompat()
	var sum ipc.AgentDoctorSummary
	sum.Total = len(compat.Agents)
	for _, st := range compat.Agents {
		if isAgentInstalled(st) {
			sum.Detected++
		}
		if st.LegacyDetected {
			sum.LegacyDetected++
		}
		switch effectiveAgentState(st) {
		case ipc.AgentStateConfigured:
			sum.Configured++
		case ipc.AgentStateOutdated:
			sum.Outdated++
		case ipc.AgentStateIncomplete:
			sum.Incomplete++
		case ipc.AgentStateNeedsRestart:
			sum.NeedsRestart++
		case ipc.AgentStateConflict:
			sum.Conflict++
		case ipc.AgentStateError:
			sum.Error++
		}
	}
	ready := compat.CLIFound && compat.ServiceOnline && (compat.ProtocolCompatible || compat.ProtocolVersion == 0)
	return ipc.AgentDoctorReport{
		DoctorReport: ipc.DoctorReport{
			Ready:         ready,
			ServiceOnline: compat.ServiceOnline,
			CLI: ipc.DoctorCLIInfo{
				Path:               compat.CLIPath,
				Installed:          compat.CLIFound,
				AvailableInProcess: compat.CLIInPath,
				InPath:             compat.CLIInPath,
				RegisteredInPath:   compat.RegisteredInPath,
			},
			Agents: compat.Agents,
		},
		RuleVersion:  skills.RuleVersion,
		SkillVersion: skills.SkillVersion,
		Summary:      sum,
	}
}

func (a *App) ps7Snippet() string {
	a.mu.Lock()
	fn := a.cfg.PS7ShimSnippet
	a.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return "function ssh { ressh @args }"
}

func (a *App) installPS7() (string, error) {
	a.mu.Lock()
	fn := a.cfg.InstallPS7Shim
	isWin := a.cfg.IsWindows
	a.mu.Unlock()
	if fn == nil {
		return "", errors.New("不可用")
	}
	target, err := fn()
	if err == nil && isWin {
		a.refreshCompat()
	}
	return target, err
}

func (a *App) uninstallPS7() (string, error) {
	a.mu.Lock()
	fn := a.cfg.UninstallPS7Shim
	isWin := a.cfg.IsWindows
	a.mu.Unlock()
	if fn == nil {
		return "", errors.New("不可用")
	}
	target, err := fn()
	if err == nil && isWin {
		a.refreshCompat()
	}
	return target, err
}

func (a *App) hasInstallPS7() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.InstallPS7Shim != nil
}

func (a *App) hasUninstallPS7() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.UninstallPS7Shim != nil
}

func (a *App) hasEnsureCLIPath() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.EnsureCLIPath != nil
}

func (a *App) hasRestartAgent() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.RestartAgent != nil
}

func defaultFallbackCompat() ipc.CompatReport {
	return ipc.CompatReport{
		PS7State: ipc.PS7NotInstalled,
		Agents: []ipc.AgentStatus{
			{ID: ipc.AgentCodex, Name: "Codex", CanRestart: false},
			{ID: ipc.AgentClaude, Name: "Claude Code", CanRestart: false},
			{ID: ipc.AgentAntigravity, Name: "Antigravity", CanRestart: true},
			{ID: ipc.AgentCursor, Name: "Cursor", CanRestart: true},
			{ID: ipc.AgentWorkBuddy, Name: "WorkBuddy AI", CanRestart: true},
			{ID: ipc.AgentTrae, Name: "TRAE", CanRestart: true},
			{ID: ipc.AgentQoder, Name: "Qoder", CanRestart: true},
		},
	}
}

func (a *App) refreshCompat() ipc.CompatReport {
	a.mu.Lock()
	fn := a.cfg.DetectCompat
	a.mu.Unlock()

	var rep ipc.CompatReport
	if fn != nil {
		rep = fn()
		if len(rep.Agents) == 0 {
			rep.Agents = defaultFallbackCompat().Agents
		}
	} else {
		rep = defaultFallbackCompat()
	}

	a.mu.Lock()
	a.latestCompat = rep
	sessions := slices.Clone(a.sessions)
	a.mu.Unlock()
	for _, sess := range sessions {
		sess := sess
		if sess.compatSig != nil {
			sess.ctx.Post(func() {
				sess.compatSig.Set(rep)
			})
		}
	}
	return rep
}

func (a *App) configureAgent(id string) (ipc.CompatReport, error) {
	a.mu.Lock()
	fn := a.cfg.ConfigureAgent
	a.mu.Unlock()
	if fn == nil {
		return a.refreshCompat(), errors.New("不可用")
	}
	err := fn(id)
	return a.refreshCompat(), err
}

func (a *App) configureAgents(ids []string) (ipc.CompatReport, error) {
	if len(ids) == 0 {
		return a.refreshCompat(), nil
	}
	a.mu.Lock()
	batchFn := a.cfg.ConfigureAgents
	singleFn := a.cfg.ConfigureAgent
	a.mu.Unlock()
	if batchFn != nil {
		err := batchFn(ids)
		return a.refreshCompat(), err
	}
	if singleFn != nil {
		for _, id := range ids {
			if err := singleFn(id); err != nil {
				return a.refreshCompat(), err
			}
		}
		return a.refreshCompat(), nil
	}
	return a.refreshCompat(), errors.New("不可用")
}

func (a *App) ensureCLIPath() (string, ipc.CompatReport, error) {
	a.mu.Lock()
	fn := a.cfg.EnsureCLIPath
	a.mu.Unlock()
	if fn == nil {
		return "", a.refreshCompat(), errors.New("不可用")
	}
	dir, err := fn()
	return dir, a.refreshCompat(), err
}

func (a *App) restartAgent(ctx context.Context, id string) error {
	a.mu.Lock()
	fn := a.cfg.RestartAgent
	a.mu.Unlock()
	if fn == nil {
		return errors.New("不可用")
	}
	return fn(ctx, id)
}

func (a *App) configureAllAgents() (ipc.CompatReport, error) {
	a.mu.Lock()
	fn := a.cfg.ConfigureAllAgents
	a.mu.Unlock()
	if fn == nil {
		return a.refreshCompat(), errors.New("不可用")
	}
	err := fn()
	return a.refreshCompat(), err
}

func (a *App) restoreAgent(id string) (ipc.CompatReport, error) {
	a.mu.Lock()
	fn := a.cfg.RestoreAgent
	a.mu.Unlock()
	if fn == nil {
		return a.refreshCompat(), errors.New("不可用")
	}
	err := fn(id)
	return a.refreshCompat(), err
}

func (a *App) restoreAllAgents() (ipc.CompatReport, error) {
	a.mu.Lock()
	fn := a.cfg.RestoreAllAgents
	a.mu.Unlock()
	if fn == nil {
		return a.refreshCompat(), errors.New("不可用")
	}
	err := fn()
	return a.refreshCompat(), err
}

func (a *App) hasCheckSSHMux() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.CheckSSHMux != nil
}

func (a *App) hasEnableSSHMux() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.EnableSSHMux != nil
}

func (a *App) refreshSSHMux() sshcfg.MuxStatus {
	a.mu.Lock()
	fn := a.cfg.CheckSSHMux
	a.mu.Unlock()
	if fn == nil {
		return sshcfg.MuxStatus{}
	}
	st := fn()
	a.mu.Lock()
	a.latestMux = st
	sessions := slices.Clone(a.sessions)
	a.mu.Unlock()
	for _, sess := range sessions {
		sess := sess
		sess.ctx.Post(func() {
			sess.muxSig.Set(st)
		})
	}
	return st
}

func (a *App) enableSSHMux() (sshcfg.MuxStatus, error) {
	a.mu.Lock()
	fn := a.cfg.EnableSSHMux
	a.mu.Unlock()
	if fn == nil {
		return sshcfg.MuxStatus{}, errors.New("不可用")
	}
	if err := fn(); err != nil {
		return a.refreshSSHMux(), err
	}
	st := a.refreshSSHMux()
	a.triggerRefresh()
	return st, nil
}

func (a *App) disableSSHMux() (sshcfg.MuxStatus, error) {
	a.mu.Lock()
	fn := a.cfg.DisableSSHMux
	a.mu.Unlock()
	if fn == nil {
		return sshcfg.MuxStatus{}, errors.New("不可用")
	}
	if err := fn(); err != nil {
		return a.refreshSSHMux(), err
	}
	st := a.refreshSSHMux()
	a.triggerRefresh()
	return st, nil
}

func (a *App) scanImportHosts() importer.ScanResult {
	a.mu.Lock()
	fn := a.cfg.ScanImportHosts
	a.mu.Unlock()
	if fn == nil {
		return importer.ScanResult{}
	}
	return fn()
}

func (a *App) parseImportFile(path string) (importer.ScanResult, error) {
	a.mu.Lock()
	fn := a.cfg.ParseImportFile
	a.mu.Unlock()
	if fn == nil {
		return importer.ScanResult{}, errors.New("不可用")
	}
	return fn(path)
}

func (a *App) importHosts(entries []core.HostEntry) (sshcfg.ImportReport, error) {
	a.mu.Lock()
	fn := a.cfg.ImportHosts
	a.mu.Unlock()
	if fn == nil {
		return sshcfg.ImportReport{}, errors.New("不可用")
	}
	return fn(entries)
}

func (a *App) pickImportFile(c *ui.Context, viewAlive *atomic.Bool, onPicked func(path string), onErr func(msg string)) {
	a.mu.Lock()
	pickFn := a.cfg.PickImportFile
	running := a.running
	win := a.win
	a.mu.Unlock()

	if pickFn == nil && !running {
		return
	}

	a.modalLockCount.Add(1)
	go func() {
		defer func() {
			if running {
				mygo.RunOnMain(func() {
					if a.win != nil && a.win.IsVisible() {
						a.win.Focus()
					}
					a.modalLockCount.Add(-1)
				})
			} else {
				a.modalLockCount.Add(-1)
			}
		}()

		var (
			chosen string
			err    error
		)
		if pickFn != nil {
			chosen, err = pickFn()
		} else {
			var paths []string
			paths, err = mygo.Dialog.Open(mygo.OpenDialogOptions{
				Parent:          win,
				Title:           "选择 SSH 配置文件",
				DefaultPath:     defaultSSHDir(),
				ShowHiddenFiles: true,
			})
			if len(paths) > 0 {
				chosen = paths[0]
			}
		}

		if c == nil || (viewAlive != nil && !viewAlive.Load()) {
			return
		}
		if err != nil {
			errText := err.Error()
			c.Post(func() {
				if viewAlive != nil && !viewAlive.Load() {
					return
				}
				if onErr != nil {
					onErr(errText)
				}
			})
			return
		}
		chosen = strings.TrimSpace(chosen)
		if chosen == "" {
			return
		}
		c.Post(func() {
			if viewAlive != nil && !viewAlive.Load() {
				return
			}
			if onPicked != nil {
				onPicked(chosen)
			}
		})
	}()
}
