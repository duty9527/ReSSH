package trayui

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/core"
	"ssh-continue/internal/cred"
	"ssh-continue/internal/importer"
	"ssh-continue/internal/ipc"
	"ssh-continue/internal/platform"
	"ssh-continue/internal/sshcfg"
)

type pageMode uint8

const (
	pageMain pageMode = iota
	pageHostForm
	pageSettings
	pageGuide
	pageImport
)

const noProxyLabel = "无代理直连"

type hostFormState struct {
	editing      *ui.Signal[bool]
	origAlias    *ui.Signal[string]
	alias        *ui.Signal[string]
	host         *ui.Signal[string]
	user         *ui.Signal[string]
	port         *ui.Signal[string]
	keyFile      *ui.Signal[string]
	jump         *ui.Signal[string]
	origJump     *ui.Signal[string]
	totpSecret   *ui.Signal[string]
	hasTOTP      *ui.Signal[bool]
	clearTOTP    *ui.Signal[bool]
	showAdvanced *ui.Signal[bool]
	errMsg       *ui.Signal[string]
}

type totpDialogView struct {
	Alias   string
	Title   string
	HasTOTP bool
}

type errorDetailView struct {
	Alias     string
	Title     string
	Target    string
	Summary   string
	Raw       string
	FixCmd    string
	IsManaged bool
	Host      core.HostEntry
}

var (
	// Shared mint-emerald & functional semantic colors (light & dark adaptive).
	colorMint          = s.RGB(52, 211, 153)
	colorMintBright    = s.LightDark(s.RGB(16, 185, 129), s.RGB(62, 232, 158))
	colorEmerald       = s.RGB(16, 185, 129)
	colorEmeraldText   = s.LightDark(s.RGB(5, 150, 105), s.RGB(102, 240, 178))
	colorEmeraldSoft   = s.LightDark(s.RGBA(16, 185, 129, 0.14), s.RGBA(26, 160, 108, 0.28))
	colorEmeraldBadge  = s.LightDark(s.RGBA(16, 185, 129, 0.16), s.RGBA(28, 132, 92, 0.42))
	colorEmeraldDot    = s.RGB(54, 238, 148)
	colorMacConnBg     = s.LightDark(s.RGBA(16, 185, 129, 0.08), s.RGBA(22, 128, 88, 0.18))
	colorMacConnBorder = s.LightDark(s.RGBA(16, 185, 129, 0.48), s.RGBA(74, 222, 158, 0.56))
	colorWinConnBg     = s.LightDark(s.RGBA(16, 185, 129, 0.08), s.RGBA(32, 118, 98, 0.20))
	colorWinConnBar    = s.LightDark(s.RGB(16, 185, 129), s.RGB(82, 235, 166))
	colorWinConnBorder = s.LightDark(s.RGBA(15, 23, 42, 0.08), s.RGBA(255, 255, 255, 0.07))

	colorAmber       = s.RGB(245, 158, 11)
	colorAmberText   = s.LightDark(s.RGB(217, 119, 6), s.RGB(251, 191, 36))
	colorAmberSoft   = s.LightDark(s.RGBA(245, 158, 11, 0.15), s.RGBA(245, 158, 11, 0.22))
	colorAmberBorder = s.LightDark(s.RGBA(245, 158, 11, 0.48), s.RGBA(251, 191, 36, 0.50))

	colorRose     = s.RGB(244, 63, 94)
	colorRoseText = s.LightDark(s.RGB(225, 29, 72), s.RGB(251, 113, 133))
	colorRoseSoft = s.LightDark(s.RGBA(244, 63, 94, 0.12), s.RGBA(244, 63, 94, 0.18))

	// Brand dual-line merge badge (harmonized translucent emerald glass for dark & light).
	macBrandBg  = s.LightDark(s.RGBA(16, 185, 129, 0.14), s.RGBA(32, 138, 100, 0.28))
	macBrandBdr = s.LightDark(s.RGBA(16, 185, 129, 0.26), s.RGBA(74, 222, 158, 0.30))
	macBrandFg  = s.LightDark(s.RGB(5, 134, 94), s.RGB(94, 238, 178))
	winBrandBg  = s.LightDark(s.RGB(20, 148, 98), s.RGB(36, 156, 108))
	winBrandBdr = s.LightDark(s.RGBA(16, 185, 129, 0.30), s.RGBA(94, 238, 178, 0.24))
	winBrandFg  = s.RGB(236, 255, 247)

	// macOS dark/light glass & Windows Fluent Acrylic surfaces.
	macGlassBg    = s.LightDark(s.RGBA(250, 251, 254, 0.80), s.RGBA(24, 27, 34, 0.78))
	macOpaqueBg   = s.LightDark(s.RGB(246, 248, 252), s.RGB(25, 28, 35))
	macBezelColor = s.LightDark(s.RGBA(15, 23, 42, 0.11), s.RGBA(255, 255, 255, 0.18))

	winGlassBg    = s.LightDark(s.RGBA(246, 249, 253, 0.84), s.RGBA(26, 33, 46, 0.84))
	winOpaqueBg   = s.LightDark(s.RGB(244, 247, 252), s.RGB(24, 31, 44))
	winBezelColor = s.LightDark(s.RGBA(15, 23, 42, 0.12), s.RGBA(255, 255, 255, 0.14))

	panelTopSheen = s.LightDark(s.RGBA(255, 255, 255, 0.85), s.RGBA(255, 255, 255, 0.10))

	groupBg       = s.LightDark(s.RGBA(255, 255, 255, 0.74), s.RGBA(255, 255, 255, 0.055))
	groupBorder   = s.LightDark(s.RGBA(15, 23, 42, 0.08), s.RGBA(255, 255, 255, 0.08))
	hairlineColor = s.LightDark(s.RGBA(15, 23, 42, 0.08), s.RGBA(255, 255, 255, 0.09))
	rowHoverBg    = s.LightDark(s.RGBA(15, 23, 42, 0.045), s.RGBA(255, 255, 255, 0.06))

	searchBg        = s.LightDark(s.RGBA(15, 23, 42, 0.045), s.RGBA(255, 255, 255, 0.05))
	searchFocusBg   = s.LightDark(s.RGBA(255, 255, 255, 0.94), s.RGBA(255, 255, 255, 0.09))
	searchBorder    = s.LightDark(s.RGBA(15, 23, 42, 0.12), s.RGBA(255, 255, 255, 0.14))
	keycapBg        = s.LightDark(s.RGBA(15, 23, 42, 0.05), s.RGBA(255, 255, 255, 0.06))
	keycapBorder    = s.LightDark(s.RGBA(15, 23, 42, 0.12), s.RGBA(255, 255, 255, 0.14))

	iconBtnHoverBg   = s.LightDark(s.RGBA(15, 23, 42, 0.07), s.RGBA(255, 255, 255, 0.10))
	iconBtnPressedBg = s.LightDark(s.RGBA(15, 23, 42, 0.12), s.RGBA(255, 255, 255, 0.15))

	subtlePillBg     = s.LightDark(s.RGBA(15, 23, 42, 0.07), s.RGBA(255, 255, 255, 0.11))
	macSwitchOffBg   = s.LightDark(s.RGBA(15, 23, 42, 0.20), s.RGBA(148, 163, 184, 0.34))
	winSwitchOffBdr  = s.LightDark(s.RGBA(15, 23, 42, 0.42), s.RGBA(226, 232, 240, 0.48))
	winSwitchOffKnob = s.LightDark(s.RGB(120, 134, 152), s.RGB(156, 168, 184))
	winSwitchOnTrack = s.LightDark(s.RGB(16, 185, 129), s.RGB(88, 236, 170))
	winSwitchOnKnob  = s.LightDark(s.RGB(255, 255, 255), s.RGB(18, 24, 32))

	textPrimary   = s.LightDark(s.RGB(17, 24, 39), s.RGB(244, 246, 250))
	textSecondary = s.LightDark(s.RGB(100, 116, 139), s.RGBA(232, 238, 248, 0.56))
	textTertiary  = s.LightDark(s.RGB(148, 163, 184), s.RGBA(232, 238, 248, 0.38))
	headerIconFg  = s.LightDark(s.RGB(71, 85, 105), s.RGBA(244, 246, 250, 0.80))
	idleServerFg  = s.LightDark(s.RGB(100, 116, 139), s.RGBA(226, 232, 240, 0.72))

	inputBg       = s.LightDark(s.RGBA(255, 255, 255, 0.90), s.RGBA(0, 0, 0, 0.28))
	inputBorder   = s.LightDark(s.RGBA(15, 23, 42, 0.12), s.RGBA(255, 255, 255, 0.12))
	dialogCardBg  = s.LightDark(s.RGB(255, 255, 255), s.RGB(30, 34, 44))
	dialogCardBdr = s.LightDark(s.RGBA(15, 23, 42, 0.12), s.RGBA(255, 255, 255, 0.16))
	codeBoxBg     = s.LightDark(s.RGB(248, 250, 252), s.RGBA(0, 0, 0, 0.35))

	ghostBtnBg      = s.LightDark(s.RGBA(15, 23, 42, 0.06), s.RGBA(255, 255, 255, 0.08))
	ghostBtnHoverBg = s.LightDark(s.RGBA(15, 23, 42, 0.10), s.RGBA(255, 255, 255, 0.14))

	monoFontFamily = platformMonoFont()

	headerRowStyle = s.Of(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Gap(8),
	)
	headerTitleStyle = s.Of(
		s.FontSize(15),
		s.FontWeight(s.Bold),
		s.TextColor(textPrimary),
	)
	sectionLabelStyle = s.Of(
		s.FontSize(12),
		s.FontWeight(s.Medium),
		s.TextColor(textSecondary),
	)
	groupCardStyle = s.Of(
		s.Width(s.Fill),
		s.Radius(10),
		s.Background(groupBg),
		s.BorderWidth(1),
		s.BorderColor(groupBorder),
		s.Overflow(s.Clip),
	)
	iconBtnStyle = s.Of(
		s.Width(28),
		s.Height(28),
		s.Radius(7),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.TextColor(headerIconFg),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(iconBtnHoverBg), s.TextColor(textPrimary)),
		s.Pressed(s.Background(iconBtnPressedBg)),
	)
	iconToggleBtnStyle = s.Of(
		iconBtnStyle,
		s.Checked(
			s.Background(colorEmeraldSoft),
			s.TextColor(colorEmeraldText),
		),
	)
	miniIconBtnStyle = s.Of(
		s.Width(24),
		s.Height(24),
		s.Radius(6),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.TextColor(headerIconFg),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(iconBtnHoverBg), s.TextColor(textPrimary)),
		s.Pressed(s.Background(iconBtnPressedBg)),
	)
	primaryActionBtnStyle = s.Of(
		s.Height(30),
		s.Padding(0, 14),
		s.Radius(8),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(colorEmerald),
		s.TextColor(s.RGB(255, 255, 255)),
		s.FontSize(12),
		s.FontWeight(s.Semibold),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(s.RGB(52, 211, 153))),
		s.Pressed(s.Background(s.RGB(5, 150, 105))),
	)
	secondaryActionBtnStyle = s.Of(
		s.Height(30),
		s.Padding(0, 12),
		s.Radius(8),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(ghostBtnBg),
		s.TextColor(textPrimary),
		s.FontSize(12),
		s.FontWeight(s.Medium),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(ghostBtnHoverBg)),
	)
	fieldBoxStyle = s.Of(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Height(34),
		s.Padding(0, 10),
		s.Radius(8),
		s.Align(s.Center),
		s.Background(inputBg),
		s.BorderWidth(1),
		s.BorderColor(inputBorder),
		s.FocusWithin(s.BorderColor(colorEmerald)),
	)
	fieldBoxInlineStyle = s.Of(
		s.Direction(s.Horizontal),
		s.Grow(1),
		s.MinWidth(0),
		s.Height(32),
		s.Padding(0, 10),
		s.Radius(8),
		s.Align(s.Center),
		s.Background(inputBg),
		s.BorderWidth(1),
		s.BorderColor(inputBorder),
		s.FocusWithin(s.BorderColor(colorEmerald)),
	)
)

func platformMonoFont() string {
	switch runtime.GOOS {
	case "darwin":
		return "SF Mono"
	case "windows":
		return "Cascadia Mono"
	default:
		return "monospace"
	}
}

func schemeAThemes() (*ui.Theme, *ui.Theme) {
	light := ui.LightTheme().WithAccent(colorEmerald)
	light.Radius = 8
	light.Background = s.RGB(246, 248, 252)
	light.Focus = s.RGBA(16, 185, 129, 0.45)

	dark := ui.DarkTheme().WithAccent(colorEmerald)
	dark.Radius = 8
	dark.Background = s.RGB(25, 28, 35)
	dark.Focus = s.RGBA(62, 232, 158, 0.45)
	return light, dark
}

// View builds the reactive pure-Go MyGo Native UI tree for macOS dark glass and Windows Fluent tray panels.
func (a *App) View() {
	a.ensureInit()
	c := ui.Current()
	c.SetThemes(schemeAThemes())

	a.mu.Lock()
	initHosts := slices.Clone(a.latestHosts)
	initPrompt := a.currentPrompt
	initMux := a.latestMux
	initCompat := a.latestCompat
	initUpdate := a.latestUpdate
	initMode := a.initialMode
	initWinMode := a.windowCfg.Normalize().Mode
	isWin := a.cfg.IsWindows || strings.EqualFold(strings.TrimSpace(a.cfg.OS), "windows")
	hasMuxCheck := !isWin && a.cfg.CheckSSHMux != nil
	hasOpenTerminal := a.cfg.OpenTerminal != nil
	hasUpdateCheck := a.cfg.CheckUpdate != nil
	a.mu.Unlock()
	if initMode == pageMain && a.shouldShowGuideOnOpen() {
		initMode = pageGuide
	}
	if initMode == pageGuide && isWin {
		initCompat = a.refreshCompat()
	} else if initMode == pageGuide && hasMuxCheck {
		initMux = a.refreshSSHMux()
	}
	if isWin && len(initCompat.Agents) == 0 {
		initCompat = defaultFallbackCompat()
	}

	viewAlive := &atomic.Bool{}
	viewAlive.Store(true)
	ui.OnCleanup(func() {
		viewAlive.Store(false)
	})

	hostsSig := ui.NewSignalFunc(initHosts, nil)
	promptSig := ui.NewSignal[*promptView](initPrompt)
	errDetailSig := ui.NewSignal[*errorDetailView](nil)
	totpDialogSig := ui.NewSignal[*totpDialogView](nil)
	agentDialogs := newAgentDialogControllers()
	muxSig := ui.NewSignal(initMux)
	compatSig := ui.NewSignalFunc(initCompat, nil)
	updateSig := ui.NewSignal(initUpdate)
	windowModeSig := ui.NewSignal(initWinMode)
	modeSig := ui.NewSignal(initMode)
	guideState := newGuideViewState(a.guidePlatform(), a.appName(), initCompat.Agents)
	var initImportRes importer.ScanResult
	if initMode == pageGuide || initMode == pageImport {
		initImportRes = a.scanImportHosts()
	}
	importState := newImportViewState(initImportRes)
	settingsRestartConfirmSig := ui.NewSignal[*winRestartConfirm](nil)
	settingsRestartBusySig := ui.NewSignal(false)
	searchSig := ui.NewSignal("")
	muxErrSig := ui.NewSignal("")
	var searchInput ui.Element

	form := &hostFormState{
		editing:      ui.NewSignal(false),
		origAlias:    ui.NewSignal(""),
		alias:        ui.NewSignal(""),
		host:         ui.NewSignal(""),
		user:         ui.NewSignal(""),
		port:         ui.NewSignal(""),
		keyFile:      ui.NewSignal(""),
		jump:         ui.NewSignal(noProxyLabel),
		origJump:     ui.NewSignal(""),
		totpSecret:   ui.NewSignal(""),
		hasTOTP:      ui.NewSignal(false),
		clearTOTP:    ui.NewSignal(false),
		showAdvanced: ui.NewSignal(false),
		errMsg:       ui.NewSignal(""),
	}

	openEditHost := func(h core.HostEntry) {
		hasTOTP := false
		for _, hv := range hostsSig.Peek() {
			if hv.Host.Alias == h.Alias {
				hasTOTP = hv.HasSavedTOTP
				break
			}
		}
		form.editing.Set(true)
		form.origAlias.Set(h.Alias)
		form.alias.Set(h.Alias)
		form.host.Set(h.HostName)
		form.user.Set(h.User)
		if h.Port > 0 && h.Port != 22 {
			form.port.Set(strconv.Itoa(h.Port))
		} else {
			form.port.Set("")
		}
		if len(h.IdentityFiles) > 0 {
			form.keyFile.Set(h.IdentityFiles[0])
		} else {
			form.keyFile.Set("")
		}
		origJump := strings.TrimSpace(h.ProxyJump)
		form.origJump.Set(origJump)
		if origJump == "" {
			form.jump.Set(noProxyLabel)
		} else {
			form.jump.Set(origJump)
		}
		form.totpSecret.Set("")
		form.hasTOTP.Set(hasTOTP)
		form.clearTOTP.Set(false)
		form.showAdvanced.Set(false)
		form.errMsg.Set("")
		modeSig.Set(pageHostForm)
	}

	termOpts := a.terminalOptions()
	initTermCfg := a.loadTerminalConfig()
	termNameSig := ui.NewSignal(terminalOptionName(termOpts, initTermCfg.AppID))
	termCustomPathSig := ui.NewSignal(initTermCfg.CustomPath)

	agentsOpenSig := ui.NewSignal(false)
	settingsMsgSig := ui.NewSignal("")
	settingsMsgIsErrSig := ui.NewSignal(false)
	var cancelSettingsMsg func()
	clearSettingsMsgTimer := func() {
		if cancelSettingsMsg != nil {
			cancelSettingsMsg()
			cancelSettingsMsg = nil
		}
	}
	ui.OnCleanup(clearSettingsMsgTimer)
	setSettingsMsg := func(msg string, isErr bool) {
		clearSettingsMsgTimer()
		settingsMsgIsErrSig.Set(isErr)
		settingsMsgSig.Set(msg)
		if msg != "" && !isErr {
			cancelSettingsMsg = c.After(2500*time.Millisecond, func() {
				cancelSettingsMsg = nil
				settingsMsgSig.Set("")
				settingsMsgIsErrSig.Set(false)
			})
		}
	}

	sess := &uiSession{
		ctx:           c,
		hostsSig:      hostsSig,
		promptSig:     promptSig,
		muxSig:        muxSig,
		compatSig:     compatSig,
		windowModeSig: windowModeSig,
		updateSig:     updateSig,
	}
	a.registerSession(sess)
	ui.OnCleanup(func() {
		a.unregisterSession(sess)
	})

	filteredHosts := ui.NewMemoFunc(func() []core.HostView {
		all := hostsSig.Get()
		q := strings.ToLower(strings.TrimSpace(searchSig.Get()))
		if q == "" {
			return all
		}
		out := make([]core.HostView, 0, len(all))
		for _, hv := range all {
			if matchHostQuery(hv, q) {
				out = append(out, hv)
			}
		}
		return out
	}, nil)

	activeHosts := ui.NewMemoFunc(func() []core.HostView {
		all := filteredHosts.Get()
		var out []core.HostView
		for _, hv := range all {
			if isActiveState(hv.Status.State) {
				out = append(out, hv)
			}
		}
		return out
	}, nil)

	idleHosts := ui.NewMemoFunc(func() []core.HostView {
		all := filteredHosts.Get()
		var out []core.HostView
		for _, hv := range all {
			if !isActiveState(hv.Status.State) {
				out = append(out, hv)
			}
		}
		return out
	}, nil)

	// Dynamically adapt window height to content (clamped to [minPopoverHeight, maxPopoverHeight]).
	ui.Effect(func() {
		mode := modeSig.Get()
		activeLen := len(activeHosts.Get())
		idleLen := len(idleHosts.Get())
		hasDialog := promptSig.Get() != nil || errDetailSig.Get() != nil || totpDialogSig.Get() != nil || agentDialogs.hasOpen()
		customTerm := terminalOptionID(termOpts, termNameSig.Get()) == platform.TerminalCustom
		muxMissing := hasMuxCheck && !muxSig.Get().Enabled
		advancedOpen := form.showAdvanced.Get()
		switch mode {
		case pageGuide:
			advancedOpen = guideState.isExpanded()
		case pageSettings:
			advancedOpen = isWin && agentsOpenSig.Get()
		}
		a.requestPopoverHeight(computePopoverHeight(mode, activeLen, idleLen, hasDialog, isWin, customTerm, muxMissing, advancedOpen))
	})

	// Auto-save built-in terminal selection immediately when switched in Settings.
	ui.Watch(termNameSig.Get, func(cur, prev string) {
		if prev == "" || cur == prev {
			return
		}
		id := terminalOptionID(termOpts, cur)
		customPath := strings.TrimSpace(termCustomPathSig.Peek())
		if id == platform.TerminalCustom && customPath == "" {
			return
		}
		if err := a.saveTerminalConfig(platform.TerminalConfig{
			AppID:      id,
			CustomPath: customPath,
		}); err != nil {
			setSettingsMsg(err.Error(), true)
			return
		}
		setSettingsMsg("已保存", false)
	})

	// If an interactive auth dialog is dismissed via Escape or outside click, cancel that queued request.
	// If a new auth prompt arrives, dismiss any open secondary modal so dialogs never stack.
	ui.Watch(promptSig.Get, func(cur, prev *promptView) {
		if cur != nil {
			if errDetailSig.Peek() != nil {
				errDetailSig.Set(nil)
			}
			if totpDialogSig.Peek() != nil {
				totpDialogSig.Set(nil)
			}
			agentDialogs.closeAll()
		}
		if cur == nil && prev != nil {
			a.resolvePrompt(prev.id, core.AuthResponse{Approved: false}, nil)
		}
	})

	focusSearch := func() {
		if modeSig.Peek() != pageMain {
			modeSig.Set(pageMain)
			c.Post(func() {
				if searchInput.Valid() {
					searchInput.Focus()
				}
			})
			return
		}
		if searchInput.Valid() {
			searchInput.Focus()
		}
	}

	// Window-level shortcuts (automatically suspended while modal auth dialog is open).
	ui.Shortcut(ui.Cmd, ui.KeyF, focusSearch)
	if isWin && ui.Cmd != ui.Ctrl {
		ui.Shortcut(ui.Ctrl, ui.KeyF, focusSearch)
	}
	ui.Shortcut(0, ui.KeyEscape, func() {
		if modeSig.Peek() == pageGuide {
			if guideState.restartConfirmSig.Peek() != nil {
				guideState.restartConfirmSig.Set(nil)
				return
			}
			if guideState.sectionSig.Peek() == guideSectionHelp {
				prev := guideState.prevSectionSig.Peek()
				if prev == guideSectionHelp {
					prev = guideSectionSetup
				}
				guideState.sectionSig.Set(prev)
				return
			}
			if guideState.returnModeSig.Peek() == pageSettings {
				modeSig.Set(pageSettings)
				return
			}
			if windowModeSig.Peek() == platform.WindowModePopover {
				a.hidePopover()
			}
			return
		}
		if modeSig.Peek() == pageImport {
			modeSig.Set(pageSettings)
			return
		}
		if modeSig.Peek() == pageSettings && settingsRestartConfirmSig.Peek() != nil {
			settingsRestartConfirmSig.Set(nil)
			return
		}
		if modeSig.Peek() != pageMain {
			modeSig.Set(pageMain)
			return
		}
		if searchSig.Peek() != "" {
			searchSig.Set("")
			return
		}
		if windowModeSig.Peek() == platform.WindowModePopover {
			a.hidePopover()
		}
	})
	ui.Shortcut(ui.Cmd, ui.KeyW, a.hidePopover)
	ui.Shortcut(ui.Cmd, ui.KeyQ, a.quit)

	panelRadius := float32(16)
	bezel := macBezelColor
	glassBg := macGlassBg
	opaqueBg := macOpaqueBg
	if isWin {
		panelRadius = 8
		bezel = winBezelColor
		glassBg = winGlassBg
		opaqueBg = winOpaqueBg
	}

	vibrancy := c.Vibrancy()
	ui.Column().
		DragWindow().
		OnWindowDoubleClick(func() {}).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Padding(16, 16, 14, 16),
			s.Gap(12),
			s.Radius(panelRadius),
			s.BorderWidth(1),
			s.BorderColor(bezel),
			s.Shadow(s.BoxShadow{Y: 1, Color: panelTopSheen, Inset: true}),
			s.Background(func() s.Color {
				if modeSig.Get() == pageGuide {
					return guideSurfaceBg
				}
				if vibrancy.Get() {
					return glassBg
				}
				return opaqueBg
			}),
		).
		Children(func() {
		ui.DynamicOn(modeSig.Get, func(mode pageMode) {
			switch mode {
			case pageGuide:
				a.renderGuideView(c, modeSig, guideState, importState, muxSig, compatSig, agentDialogs, viewAlive, isWin)
			case pageImport:
				a.renderImportView(c, modeSig, importState, viewAlive, isWin)
			case pageHostForm:
				a.renderHostFormView(c, modeSig, form, hostsSig, isWin)
			case pageSettings:
				a.renderSettingsView(c, modeSig, guideState, importState, hasMuxCheck, muxSig, compatSig, hasUpdateCheck, updateSig, agentsOpenSig, settingsRestartConfirmSig, settingsRestartBusySig, agentDialogs, viewAlive, termOpts, termNameSig, termCustomPathSig, settingsMsgSig, settingsMsgIsErrSig, setSettingsMsg, isWin)
			default:
				a.renderMainView(c, modeSig, windowModeSig, form, openEditHost, searchSig, &searchInput, hostsSig, filteredHosts, activeHosts, idleHosts, hasMuxCheck, muxSig, muxErrSig, compatSig, hasUpdateCheck, updateSig, agentsOpenSig, setSettingsMsg, errDetailSig, totpDialogSig, hasOpenTerminal, isWin)
			}
		})
	})

	// Interactive authentication modal overlay.
	ui.DialogFor(promptSig, func(p *promptView, panel ui.Element) {
		a.renderAuthDialog(p, panel, isWin)
	})

	// Full connection error detail modal overlay.
	ui.DialogFor(errDetailSig, func(d *errorDetailView, panel ui.Element) {
		a.renderErrorDialog(c, d, errDetailSig, hostsSig, openEditHost, panel, isWin)
	})

	// Per-host TOTP configuration modal (for read-only ~/.ssh/config hosts).
	ui.DialogFor(totpDialogSig, func(d *totpDialogView, panel ui.Element) {
		a.renderTOTPDialog(d, totpDialogSig, panel, isWin)
	})

	// Agent Rule / Skill single-source preview modal.
	ui.DialogFor(agentDialogs.previewSig, func(d *agentPreviewDialogView, panel ui.Element) {
		a.renderAgentPreviewDialog(c, d, agentDialogs.previewSig, panel, isWin)
	})

	// Per-agent structured Rule/Skill detail modal.
	ui.DialogFor(agentDialogs.detailSig, func(d *agentDetailDialogView, panel ui.Element) {
		a.renderAgentDetailDialog(c, d, agentDialogs.detailSig, panel, isWin)
	})

	// Agent Doctor diagnostic report modal.
	ui.DialogFor(agentDialogs.doctorSig, func(d *agentDoctorDialogView, panel ui.Element) {
		a.renderAgentDoctorDialog(c, d, agentDialogs.doctorSig, panel, isWin)
	})
}

func (a *App) renderMainView(
	c *ui.Context,
	modeSig *ui.Signal[pageMode],
	windowModeSig *ui.Signal[string],
	form *hostFormState,
	openEditHost func(core.HostEntry),
	searchSig *ui.Signal[string],
	searchInputRef *ui.Element,
	hostsSig *ui.Signal[[]core.HostView],
	filteredHosts *ui.Memo[[]core.HostView],
	activeHosts *ui.Memo[[]core.HostView],
	idleHosts *ui.Memo[[]core.HostView],
	hasMuxCheck bool,
	muxSig *ui.Signal[sshcfg.MuxStatus],
	muxErrSig *ui.Signal[string],
	compatSig *ui.Signal[ipc.CompatReport],
	hasUpdateCheck bool,
	updateSig *ui.Signal[updateState],
	agentsOpenSig *ui.Signal[bool],
	setSettingsMsg func(msg string, isErr bool),
	errDetailSig *ui.Signal[*errorDetailView],
	totpDialogSig *ui.Signal[*totpDialogView],
	hasOpenTerminal bool,
	isWin bool,
) {
	openErrorDetail := func(hv core.HostView) {
		raw := statusDetailText(hv.Status)
		if raw == "" {
			return
		}
		summary, fixCmd := summarizeConnError(raw)
		title := displayHostTitle(hv.Host)
		errDetailSig.Set(&errorDetailView{
			Alias:     hv.Host.Alias,
			Title:     title,
			Target:    formatHostTarget(hv.Host),
			Summary:   summary,
			Raw:       raw,
			FixCmd:    fixCmd,
			IsManaged: hv.Host.Source == "managed",
			Host:      hv.Host,
		})
	}
	openTOTPDialog := func(hv core.HostView) {
		totpDialogSig.Set(&totpDialogView{
			Alias:   hv.Host.Alias,
			Title:   displayHostTitle(hv.Host),
			HasTOTP: hv.HasSavedTOTP,
		})
	}
	openNewHost := func() {
		form.editing.Set(false)
		form.origAlias.Set("")
		form.alias.Set("")
		form.host.Set("")
		form.user.Set("")
		form.port.Set("")
		form.keyFile.Set("")
		form.jump.Set(noProxyLabel)
		form.origJump.Set("")
		form.totpSecret.Set("")
		form.hasTOTP.Set(false)
		form.clearTOTP.Set(false)
		form.showAdvanced.Set(false)
		form.errMsg.Set("")
		modeSig.Set(pageHostForm)
	}
	togglePinnedMode := func() {
		next := platform.WindowModePinned
		if windowModeSig.Peek() == platform.WindowModePinned {
			next = platform.WindowModePopover
		}
		_ = a.applyWindowMode(next, true)
		windowModeSig.Set(next)
	}

	// Header: frosted emerald dual-line merge brand badge + appName + pin toggle, new host, settings buttons.
	ui.Row().
		DragWindow().
		OnWindowDoubleClick(func() {}).
		Style(headerRowStyle).
		Children(func() {
			brandBg := macBrandBg
			brandBdr := macBrandBdr
			brandFg := macBrandFg
			brandRadius := float32(7)
			if isWin {
				brandBg = winBrandBg
				brandBdr = winBrandBdr
				brandFg = winBrandFg
				brandRadius = 6
			}
			ui.Box().Style(
				s.Width(26),
				s.Height(26),
				s.Radius(brandRadius),
				s.NoShrink(true),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(brandBg),
				s.BorderWidth(1),
				s.BorderColor(brandBdr),
			).Children(func() {
				ui.Icon(svgBrandMerge).Style(s.Width(15), s.Height(15), s.TextColor(brandFg))
			})

			ui.Text(a.appName()).Style(headerTitleStyle)

			if hasUpdateCheck {
				ui.Show(func() bool {
					return updateSig.Get().Status == updateStatusAvailable
				}, func() {
					ui.DynamicOn(updateSig.Get, func(st updateState) {
						if st.Status != updateStatusAvailable {
							return
						}
						pillLabel := st.LatestVersion
						if pillLabel == "" {
							pillLabel = "新版本"
						}
						pill := ui.Row().
							Focusable().
							Role(ui.RoleButton).
							Label("新版本").
							Tooltip("下载 " + pillLabel).
							Style(
								s.Direction(s.Horizontal),
								s.Height(20),
								s.Padding(0, 7),
								s.Radius(999),
								s.Align(s.Center),
								s.Gap(3),
								s.NoShrink(true),
								s.Background(colorAmberSoft),
								s.BorderWidth(1),
								s.BorderColor(colorAmberBorder),
								s.Cursor(s.CursorPointer),
							)
						withButtonFX(pill, buttonFXOptions{tone: fxToneAmber, radius: 999}, func() {
							if st.ReleaseURL != "" {
								a.openExternalURL(c, st.ReleaseURL)
							}
						}).Children(func() {
							ui.Icon(svgArrowUp).Style(s.Width(10), s.Height(10), s.TextColor(colorAmberText))
							ui.Text(pillLabel).Style(
								s.FontSize(10),
								s.FontWeight(s.Semibold),
								s.Font(monoFontFamily),
								s.TextColor(colorAmberText),
								s.NoWrap(true),
							)
						})
					})
				})
			}

			ui.Spacer()

			ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(3), s.NoShrink(true)).Children(func() {
				iconToggleButton(
					svgPin,
					"置顶",
					func() bool { return windowModeSig.Get() == platform.WindowModePinned },
					func() string {
						if windowModeSig.Get() == platform.WindowModePinned {
							return "取消置顶"
						}
						return "置顶"
					},
					togglePinnedMode,
				)
				iconActionButton(svgPlus, "新建", openNewHost)
				iconActionButton(svgSettings, "设置", func() {
					setSettingsMsg("", false)
					agentsOpenSig.Set(false)
					if isWin {
						compatSig.Set(a.refreshCompat())
					} else if hasMuxCheck {
						muxSig.Set(a.refreshSSHMux())
					}
					modeSig.Set(pageSettings)
				})
			})
		})

	// Search field: "搜索主机" + ⌘F / Ctrl + F shortcut hint.
	searchRadius := float32(10)
	if isWin {
		searchRadius = 6
	}
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Height(36),
		s.Padding(0, 10),
		s.Radius(searchRadius),
		s.Align(s.Center),
		s.Gap(8),
		s.Background(searchBg),
		s.BorderWidth(1),
		s.BorderColor(searchBorder),
		s.FocusWithin(s.Background(searchFocusBg), s.BorderColor(colorEmerald)),
	).Children(func() {
		ui.Icon(svgSearch).Style(s.Width(14), s.Height(14), s.TextColor(textSecondary), s.NoShrink(true))
		ui.TextInputBase(searchSig).
			Placeholder("搜索主机").
			Label("搜索主机").
			Ref(searchInputRef).
			Style(
				s.Grow(1),
				s.FontSize(13),
				s.TextColor(textPrimary),
			)
		ui.Show(func() bool {
			return searchSig.Get() != ""
		}, func() {
			clearBtn := ui.Box().
				Focusable().
				Role(ui.RoleButton).
				Label("清空").
				Style(
					s.Width(18),
					s.Height(18),
					s.Radius(999),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.TextColor(textSecondary),
					s.Cursor(s.CursorPointer),
					s.Hover(s.Background(iconBtnHoverBg), s.TextColor(textPrimary)),
				)
			withButtonFX(clearBtn, buttonFXOptions{tone: fxToneNeutral, radius: 999}, func() {
				searchSig.Set("")
			}).Children(func() {
				ui.Icon(svgClose).Style(s.Width(10), s.Height(10))
			})
		}, func() {
			if isWin {
				ui.Text("Ctrl + F").Style(
					s.FontSize(11),
					s.TextColor(textSecondary),
					s.NoShrink(true),
				)
			} else {
				ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(3), s.NoShrink(true)).Children(func() {
					keycapBadge("⌘")
					keycapBadge("F")
				})
			}
		})
	})

	// Compact one-click setup bar shown ONLY on macOS/Linux when ~/.ssh/config lacks multiplexing.
	if hasMuxCheck {
		ui.Show(func() bool {
			return !muxSig.Get().Enabled
		}, func() {
			ui.Row().Style(
				s.Direction(s.Horizontal),
				s.Width(s.Fill),
				s.Height(36),
				s.Padding(0, 10),
				s.Radius(10),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Gap(8),
				s.Background(colorAmberSoft),
				s.BorderWidth(1),
				s.BorderColor(colorAmberBorder),
			).Children(func() {
				ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(7), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Box().Style(
						s.Width(7),
						s.Height(7),
						s.Radius(999),
						s.NoShrink(true),
						s.Background(colorAmber),
					)
					ui.Text(func() string {
						if errText := muxErrSig.Get(); errText != "" {
							return errText
						}
						return "未开启复用"
					}).Style(
						s.FontSize(12),
						s.FontWeight(s.Medium),
						s.TextColor(colorAmberText),
						s.SingleLine(true),
						s.Ellipsis("..."),
					)
				})
				actionButtonWithTone("一键开启", s.Of(
					s.Height(24),
					s.Padding(0, 10),
					s.Radius(6),
					s.NoShrink(true),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.Background(colorEmerald),
					s.TextColor(s.RGB(255, 255, 255)),
					s.FontSize(11),
					s.FontWeight(s.Semibold),
					s.Cursor(s.CursorPointer),
					s.Hover(s.Background(s.RGB(52, 211, 153))),
				), fxTonePrimary, 6, func() {
					st, err := a.enableSSHMux()
					if err != nil {
						muxErrSig.Set(err.Error())
						return
					}
					muxErrSig.Set("")
					muxSig.Set(st)
				})
			})
		})
	}

	// Scrollable host list with "已连接 N" and "主机 M" sections.
	ui.Show(func() bool {
		return len(filteredHosts.Get()) == 0
	}, func() {
		ui.Box().Style(s.Grow(1), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
			ui.Text(func() string {
				if len(hostsSig.Get()) == 0 {
					return "暂无主机"
				}
				return "无匹配项"
			}).Style(s.FontSize(12), s.TextColor(textSecondary))
		})
	}, func() {
		ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Gap(14)).Children(func() {
				// Active / connected group
				ui.Show(func() bool {
					return len(activeHosts.Get()) > 0
				}, func() {
					ui.Column().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
						sectionHeaderWithCount("已连接", func() int { return len(activeHosts.Get()) }, true)
						ui.Column().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
							ui.For(activeHosts, func(hv core.HostView) string {
								return hv.Host.Alias
							}, func(hv core.HostView) {
								a.renderActiveHostRow(c, hv, hasOpenTerminal, isWin, openEditHost, openErrorDetail, openTOTPDialog)
							})
						})
					})
				})

				// Idle / disconnected group (flat hairline-divided list)
				ui.Show(func() bool {
					return len(idleHosts.Get()) > 0
				}, func() {
					ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
						sectionHeaderWithCount("主机", func() int { return len(idleHosts.Get()) }, false)
						ui.Column().
							Style(s.Width(s.Fill)).
							Dividers(s.Rule{Width: 1, Color: hairlineColor}).
							Children(func() {
								ui.For(idleHosts, func(hv core.HostView) string {
									return hv.Host.Alias
								}, func(hv core.HostView) {
									a.renderIdleHostRow(c, hv, hasOpenTerminal, isWin, openEditHost, openErrorDetail, openTOTPDialog)
								})
							})
					})
				})
			})
		})
	})

	// Footer separator + "全部断开" / "退出".
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.PaddingTop(10),
		s.BorderWidth(1, 0, 0, 0),
		s.BorderColor(hairlineColor),
	).Children(func() {
		discBtn := ui.Box().
			Focusable().
			Role(ui.RoleButton).
			Label("全部断开").
			Style(
				s.Padding(4, 6),
				s.Radius(6),
				s.TextColor(textSecondary),
				s.Cursor(s.CursorPointer),
				s.Hover(s.Background(iconBtnHoverBg), s.TextColor(textPrimary)),
			)
		withButtonFX(discBtn, buttonFXOptions{tone: fxToneNeutral, radius: 6}, func() {
			a.triggerDisconnectAll()
		}).Children(func() {
			ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
				ui.Icon(svgPlug).Style(s.Width(14), s.Height(14))
				ui.Text("全部断开").Style(s.FontSize(12), s.FontWeight(s.Medium))
			})
		})

		quitBtn := ui.Box().
			Focusable().
			Role(ui.RoleButton).
			Label("退出").
			Style(
				s.Padding(4, 6),
				s.Radius(6),
				s.TextColor(textSecondary),
				s.Cursor(s.CursorPointer),
				s.Hover(s.Background(colorRoseSoft), s.TextColor(colorRoseText)),
			)
		withButtonFX(quitBtn, buttonFXOptions{tone: fxToneDanger, radius: 6}, func() {
			a.quit()
		}).Children(func() {
			ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
				if isWin {
					ui.Icon(svgPower).Style(s.Width(14), s.Height(14))
					ui.Text("退出").Style(s.FontSize(12), s.FontWeight(s.Medium))
				} else {
					ui.Text("退出").Style(s.FontSize(12), s.FontWeight(s.Medium))
					keycapBadge("⌘ Q")
				}
			})
		})
	})
}

func sectionHeaderWithCount(label string, countFn func() int, emerald bool) {
	ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
		ui.Text(label).Style(sectionLabelStyle)
		bg := subtlePillBg
		fg := textSecondary
		if emerald {
			bg = colorEmeraldBadge
			fg = colorEmeraldText
		}
		ui.Box().Style(
			s.Padding(1, 7),
			s.Radius(999),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Background(bg),
		).Children(func() {
			ui.Text(func() string {
				return strconv.Itoa(countFn())
			}).Style(
				s.FontSize(11),
				s.FontWeight(s.Semibold),
				s.Font(monoFontFamily),
				s.FontFeatures("tnum"),
				s.TextColor(fg),
			)
		})
	})
}

func keycapBadge(text string) {
	ui.Box().Style(
		s.Padding(2, 5),
		s.Radius(5),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(keycapBg),
		s.BorderWidth(1),
		s.BorderColor(keycapBorder),
	).Children(func() {
		ui.Text(text).Style(
			s.FontSize(11),
			s.FontWeight(s.Medium),
			s.TextColor(textSecondary),
			s.NoWrap(true),
		)
	})
}

func (a *App) renderActiveHostRow(c *ui.Context, hv core.HostView, hasOpenTerminal bool, isWin bool, onEdit func(core.HostEntry), onShowError func(core.HostView), onConfigTOTP func(core.HostView)) {
	alias := hv.Host.Alias
	state := hv.Status.State
	isWait := state == core.StateConnecting || state == core.StateWaitingAuth
	hasSavedCreds := hv.HasSavedPass || hv.HasSavedTOTP || hv.HasSavedKeyPass
	isManaged := hv.Host.Source == "managed"
	authURL := hv.Status.AuthURL

	cardBg := colorMacConnBg
	cardBorder := colorMacConnBorder
	cardRadius := float32(12)
	padLeft := float32(12)
	if isWin {
		cardBg = colorWinConnBg
		cardBorder = colorWinConnBorder
		cardRadius = 6
		padLeft = 14
	}
	if isWait && !isWin {
		cardBorder = colorAmberBorder
	}

	ui.Box().
		Group().
		Style(
			s.Width(s.Fill),
			s.Radius(cardRadius),
			s.Background(cardBg),
			s.BorderWidth(1),
			s.BorderColor(cardBorder),
			s.Overflow(s.Clip),
		).
		Children(func() {
			// Windows Fluent left vertical status bar (3px mint-green or amber).
			if isWin {
				barColor := colorWinConnBar
				if isWait {
					barColor = colorAmber
				}
				ui.Box().Style(
					s.Position(s.Absolute),
					s.Left(0),
					s.Top(0),
					s.Bottom(0),
					s.Width(3),
					s.Background(barColor),
				)
			}

			ui.Row().Style(
				s.Direction(s.Horizontal),
				s.Width(s.Fill),
				s.Align(s.Center),
				s.Padding(10, 12, 10, padLeft),
				s.Gap(10),
			).Children(func() {
				renderHostIcon(hv.Host, state)
				renderHostLabels(hv, onShowError)

				if authURL != "" {
					renderAuthLinkPill(func() { a.openExternalURL(c, authURL) })
				}

				if hasOpenTerminal {
					miniIconActionButton(svgTerminal, "终端", func() {
						a.triggerOpenTerminal(alias)
					})
				}

				renderHostSwitch(state, isWin, func() {
					a.triggerDisconnect(alias)
				})
			})

			if authURL == "" {
				hoverRight := float32(60)
				if isWin {
					hoverRight = 62
				}
				if hasOpenTerminal {
					hoverRight += 34
				}
				pillBg := macOpaqueBg
				if isWin {
					pillBg = winOpaqueBg
				}
				ui.Row().Style(
					s.Position(s.Absolute),
					s.Right(hoverRight),
					s.Top(0),
					s.Bottom(0),
					s.Align(s.Center),
					s.Opacity(0),
					s.GroupHover(s.Opacity(1)),
					s.GroupFocusWithin(s.Opacity(1)),
				).Children(func() {
					ui.Row().Style(
						s.Direction(s.Horizontal),
						s.Align(s.Center),
						s.Gap(2),
						s.Padding(2, 3),
						s.Radius(7),
						s.Background(pillBg),
						s.BorderWidth(1),
						s.BorderColor(hairlineColor),
					).Children(func() {
						if isManaged {
							miniIconActionButton(svgEdit, "编辑", func() {
								onEdit(hv.Host)
							})
						} else if onConfigTOTP != nil {
							miniIconActionButton(svgShield, "动态码", func() {
								onConfigTOTP(hv)
							})
						}
						if hasSavedCreds {
							miniIconDangerButton(svgKey, "清凭据", func() {
								a.triggerClearCredentials(alias)
							})
						}
						if isManaged {
							miniIconDangerButton(svgClose, "删除", func() {
								a.triggerDeleteHost(alias)
							})
						}
					})
				})
			}
		})
}

func (a *App) renderIdleHostRow(c *ui.Context, hv core.HostView, hasOpenTerminal bool, isWin bool, onEdit func(core.HostEntry), onShowError func(core.HostView), onConfigTOTP func(core.HostView)) {
	alias := hv.Host.Alias
	state := hv.Status.State
	hasSavedCreds := hv.HasSavedPass || hv.HasSavedTOTP || hv.HasSavedKeyPass
	isManaged := hv.Host.Source == "managed"
	authURL := hv.Status.AuthURL

	hoverRadius := float32(8)
	if isWin {
		hoverRadius = 6
	}

	ui.Row().
		Group().
		Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Padding(10, 8),
			s.Gap(12),
			s.Radius(hoverRadius),
			s.Hover(s.Background(rowHoverBg)),
		).
		Children(func() {
			renderHostIcon(hv.Host, state)
			renderHostLabels(hv, onShowError)

			if authURL != "" {
				renderAuthLinkPill(func() { a.openExternalURL(c, authURL) })
			}

			renderHostSwitch(state, isWin, func() {
				a.triggerConnect(alias)
			})

			if authURL == "" {
				hoverRight := float32(54)
				if isWin {
					hoverRight = 56
				}
				pillBg := macOpaqueBg
				if isWin {
					pillBg = winOpaqueBg
				}
				ui.Row().Style(
					s.Position(s.Absolute),
					s.Right(hoverRight),
					s.Top(0),
					s.Bottom(0),
					s.Align(s.Center),
					s.Opacity(0),
					s.GroupHover(s.Opacity(1)),
					s.GroupFocusWithin(s.Opacity(1)),
				).Children(func() {
					ui.Row().Style(
						s.Direction(s.Horizontal),
						s.Align(s.Center),
						s.Gap(2),
						s.Padding(2, 3),
						s.Radius(7),
						s.Background(pillBg),
						s.BorderWidth(1),
						s.BorderColor(hairlineColor),
					).Children(func() {
						if hasOpenTerminal {
							miniIconActionButton(svgTerminal, "终端", func() {
								a.triggerOpenTerminal(alias)
							})
						}
						if isManaged {
							miniIconActionButton(svgEdit, "编辑", func() {
								onEdit(hv.Host)
							})
						} else if onConfigTOTP != nil {
							miniIconActionButton(svgShield, "动态码", func() {
								onConfigTOTP(hv)
							})
						}
						if hasSavedCreds {
							miniIconDangerButton(svgKey, "清凭据", func() {
								a.triggerClearCredentials(alias)
							})
						}
						if isManaged {
							miniIconDangerButton(svgClose, "删除", func() {
								a.triggerDeleteHost(alias)
							})
						}
					})
				})
			}
		})
}

func renderHostIcon(host core.HostEntry, state core.ConnState) {
	isConn := state == core.StateConnected
	isWait := state == core.StateConnecting || state == core.StateWaitingAuth
	isErr := state == core.StateError
	isGH := isGitHubHost(host)

	iconSVG := svgServer
	iconColor := idleServerFg
	if isGH {
		iconSVG = svgGitHub
		iconColor = textPrimary
	}
	if isConn {
		iconColor = colorMintBright
	} else if isWait {
		iconColor = colorAmberText
	} else if isErr {
		iconColor = colorRoseText
	}

	ui.Box().Style(
		s.Width(24),
		s.Height(24),
		s.NoShrink(true),
		s.Align(s.Center),
		s.Justify(s.Center),
	).Children(func() {
		ui.Icon(iconSVG).Style(s.Width(20), s.Height(20), s.TextColor(iconColor))
		if isConn || isWait {
			dotColor := colorEmeraldDot
			if isWait {
				dotColor = colorAmber
			}
			ui.Box().Style(
				s.Position(s.Absolute),
				s.Right(-2),
				s.Bottom(-1),
				s.Width(7),
				s.Height(7),
				s.Radius(999),
				s.Background(dotColor),
			)
		}
	})
}

func renderHostLabels(hv core.HostView, onShowError func(core.HostView)) {
	state := hv.Status.State
	isWait := state == core.StateConnecting || state == core.StateWaitingAuth
	isErr := state == core.StateError
	hasSavedCreds := hv.HasSavedPass || hv.HasSavedTOTP || hv.HasSavedKeyPass

	title := displayHostTitle(hv.Host)
	detail := statusDetailText(hv.Status)
	subText := formatHostSubtitle(hv.Host, title)
	subColor := textSecondary
	subMono := true
	if isErr && detail != "" {
		summary, _ := summarizeConnError(detail)
		subText = summary
		subColor = colorRoseText
		subMono = summary == strings.TrimSpace(detail)
	} else if isWait && detail != "" {
		subText = detail
		subColor = colorAmberText
	}

	openErr := func() {
		if onShowError != nil {
			onShowError(hv)
		}
	}

	ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Overflow(s.ClipX), s.Gap(2)).Children(func() {
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(5)).Children(func() {
			ui.Text(title).Style(
				s.FontSize(14),
				s.FontWeight(s.Semibold),
				s.TextColor(textPrimary),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)
			if hasSavedCreds {
				ui.Icon(svgKey).Style(s.Width(11), s.Height(11), s.TextColor(textTertiary), s.NoShrink(true))
			}
			if isWait || isErr {
				ui.Text(stateLabel(state)).Style(
					s.FontSize(11),
					s.TextColor(stateTextColor(state)),
					s.NoShrink(true),
				)
			}
			if isErr && detail != "" {
				errPill := ui.Box().
					Focusable().
					Role(ui.RoleButton).
					Label("报错详情 "+hv.Host.Alias).
					Tooltip(detail).
					Style(
						s.Padding(1, 6),
						s.Radius(999),
						s.NoShrink(true),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Background(colorRoseSoft),
						s.TextColor(colorRoseText),
						s.Cursor(s.CursorPointer),
						s.Hover(s.Background(s.LightDark(s.RGBA(244, 63, 94, 0.22), s.RGBA(244, 63, 94, 0.30)))),
					)
				withButtonFX(errPill, buttonFXOptions{tone: fxToneDanger, radius: 999}, openErr).
					Children(func() {
						ui.Text("详情").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.NoWrap(true))
					})
			}
		})

		if isErr && detail != "" {
			subStyle := s.Of(
				s.FontSize(11),
				s.TextColor(subColor),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)
			if subMono {
				subStyle = s.Of(subStyle, s.Font(monoFontFamily), s.FontFeatures("tnum"))
			}
			errSub := ui.Box().
				Tooltip(detail).
				Style(
					s.Width(s.Fill),
					s.Radius(4),
					s.Overflow(s.ClipX),
					s.Cursor(s.CursorPointer),
				)
			withButtonFX(errSub, buttonFXOptions{tone: fxToneDanger, radius: 4}, openErr).
				Children(func() {
					ui.Text(subText).Style(subStyle)
				})
		} else {
			subStyle := s.Of(
				s.FontSize(11),
				s.Font(monoFontFamily),
				s.FontFeatures("tnum"),
				s.TextColor(subColor),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)
			txt := ui.Text(subText).Style(subStyle)
			if isWait && detail != "" {
				txt.Tooltip(detail)
			}
		}
	})
}

func renderAuthLinkPill(onClick func()) {
	pill := ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label("打开链接").
		Tooltip("打开链接").
		Style(
			s.Height(22),
			s.Padding(0, 7),
			s.Radius(6),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.NoShrink(true),
			s.Background(colorAmberSoft),
			s.TextColor(colorAmberText),
			s.Cursor(s.CursorPointer),
		)
	withButtonFX(pill, buttonFXOptions{tone: fxToneAmber, radius: 6}, onClick).
		Children(func() {
			ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(3)).Children(func() {
				ui.Icon(svgLink).Style(s.Width(11), s.Height(11))
				ui.Text("打开链接").Style(s.FontSize(11), s.FontWeight(s.Medium))
			})
		})
}

func renderHostSwitch(state core.ConnState, isWin bool, onToggle func()) {
	isConn := state == core.StateConnected
	isWait := state == core.StateConnecting || state == core.StateWaitingAuth

	label := "连接"
	if isConn || isWait {
		label = "断开"
	}

	if isWin {
		// Windows 11 Fluent ToggleSwitch: mint filled + dark knob when ON; outlined pill + muted knob when OFF.
		trackBg := s.Transparent
		borderW := float32(1.5)
		borderColor := winSwitchOffBdr
		knobColor := winSwitchOffKnob
		knobLeft := float32(3)
		if isConn {
			trackBg = winSwitchOnTrack
			borderW = 0
			borderColor = s.Transparent
			knobColor = winSwitchOnKnob
			knobLeft = 24
		} else if isWait {
			trackBg = colorAmber
			borderW = 0
			borderColor = s.Transparent
			knobColor = winSwitchOnKnob
			knobLeft = 14
		}

		sw := ui.Box().
			Focusable().
			Role(ui.RoleSwitch).
			Label(label).
			Tooltip(label).
			Style(
				s.Width(40),
				s.Height(20),
				s.Radius(999),
				s.NoShrink(true),
				s.Background(trackBg),
				s.BorderWidth(borderW),
				s.BorderColor(borderColor),
				s.Cursor(s.CursorPointer),
			)
		withButtonFX(sw, buttonFXOptions{tone: fxTonePrimary, radius: 999}, onToggle).
			Children(func() {
				topPos := float32(4)
				if borderW > 0 {
					topPos = 2.5
				}
				ui.Box().Style(
					s.Position(s.Absolute),
					s.Top(topPos),
					s.Left(knobLeft),
					s.Width(12),
					s.Height(12),
					s.Radius(999),
					s.Background(knobColor),
				)
			})
		return
	}

	// macOS filled pill switch: mint-emerald when ON, amber mid-state when connecting, soft gray when OFF.
	trackBg := macSwitchOffBg
	knobLeft := float32(2)
	if isConn {
		trackBg = colorMintBright
		knobLeft = 18
	} else if isWait {
		trackBg = colorAmber
		knobLeft = 10
	}

	sw := ui.Box().
		Focusable().
		Role(ui.RoleSwitch).
		Label(label).
		Tooltip(label).
		Style(
			s.Width(38),
			s.Height(22),
			s.Radius(999),
			s.NoShrink(true),
			s.Background(trackBg),
			s.Cursor(s.CursorPointer),
		)
	withButtonFX(sw, buttonFXOptions{tone: fxTonePrimary, radius: 999}, onToggle).
		Children(func() {
			ui.Box().Style(
				s.Position(s.Absolute),
				s.Top(2),
				s.Left(knobLeft),
				s.Width(18),
				s.Height(18),
				s.Radius(999),
				s.Background(s.RGB(255, 255, 255)),
				s.Shadow(s.BoxShadow{Y: 1, Blur: 3, Color: s.RGBA(0, 0, 0, 0.28)}),
			)
		})
}

func (a *App) renderHostFormView(
	c *ui.Context,
	modeSig *ui.Signal[pageMode],
	form *hostFormState,
	hostsSig *ui.Signal[[]core.HostView],
	isWin bool,
) {
	editing := form.editing.Peek()
	pageTitle := "新建主机"
	if editing {
		pageTitle = "编辑主机"
	}

	proxyOptions := func() []string {
		selfAlias := effectiveFormAlias(form.alias.Get(), form.host.Get())
		if editing {
			if orig := strings.TrimSpace(form.origAlias.Get()); orig != "" {
				selfAlias = orig
			}
		}
		return buildProxySelectOptions(
			hostsSig.Get(),
			selfAlias,
			form.origJump.Get(),
		)
	}

	back := func() {
		form.errMsg.Set("")
		modeSig.Set(pageMain)
	}
	save := func(connectNow bool) {
		portNum := 0
		if rawPort := strings.TrimSpace(form.port.Peek()); rawPort != "" {
			p, err := strconv.Atoi(rawPort)
			if err != nil || p < 1 || p > 65535 {
				form.errMsg.Set("端口无效")
				return
			}
			portNum = p
		}
		var idFiles []string
		if key := strings.TrimSpace(form.keyFile.Peek()); key != "" {
			idFiles = []string{key}
		}
		proxyVal := strings.TrimSpace(form.jump.Peek())
		if proxyVal == noProxyLabel {
			proxyVal = ""
		}
		totpVal := strings.TrimSpace(form.totpSecret.Peek())
		if totpVal != "" {
			if _, err := cred.ParseOTPAuthURI(totpVal); err != nil {
				form.showAdvanced.Set(true)
				form.errMsg.Set("密钥无效")
				return
			}
		}
		hostVal := strings.TrimSpace(form.host.Peek())
		userVal := strings.TrimSpace(form.user.Peek())
		if hostVal != "" && userVal == "" && !strings.Contains(hostVal, "@") {
			userVal = "root"
		}
		entry := core.HostEntry{
			Alias:         strings.TrimSpace(form.alias.Peek()),
			HostName:      hostVal,
			User:          userVal,
			Port:          portNum,
			IdentityFiles: idFiles,
			ProxyJump:     proxyVal,
			Source:        "managed",
		}
		alias, err := a.saveManagedHost(form.origAlias.Peek(), entry, editing, false)
		if err != nil {
			form.errMsg.Set(err.Error())
			return
		}
		if totpVal != "" {
			if err := a.saveTOTPSecret(alias, totpVal); err != nil {
				form.showAdvanced.Set(true)
				form.errMsg.Set(err.Error())
				return
			}
		} else if form.clearTOTP.Peek() {
			if err := a.deleteTOTPSecret(alias); err != nil {
				form.showAdvanced.Set(true)
				form.errMsg.Set(err.Error())
				return
			}
		}
		if connectNow && alias != "" {
			if editing {
				a.triggerReconnect(alias)
			} else {
				a.triggerConnect(alias)
			}
		}
		form.errMsg.Set("")
		modeSig.Set(pageMain)
	}

	fieldRadius := float32(8)
	if isWin {
		fieldRadius = 6
	}

	ui.Row().
		DragWindow().
		OnWindowDoubleClick(func() {}).
		Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.PaddingBottom(10),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(hairlineColor),
		).
		Children(func() {
			ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
				miniIconActionButton(svgBack, "返回", back)
				ui.Text(pageTitle).Style(headerTitleStyle)
			})
			ui.Text("SSH").Style(s.FontSize(11), s.Font(monoFontFamily), s.TextColor(textSecondary))
		})

	ui.Column().Style(s.Width(s.Fill), s.Gap(8)).Children(func() {
		// Alias & Host
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Gap(8)).Children(func() {
			ui.Column().Style(s.Width(116), s.Gap(4)).Children(func() {
				ui.Text("名称").Style(sectionLabelStyle)
				ui.Row().Style(fieldBoxStyle, s.Height(32), s.Radius(fieldRadius)).Children(func() {
					ui.TextInputBase(form.alias).
						Placeholder("别名").
						Label("名称").
						Style(s.Grow(1), s.FontSize(12), s.TextColor(textPrimary))
				})
			})
			ui.Column().Style(s.Grow(1), s.Gap(4)).Children(func() {
				ui.Text("地址").Style(sectionLabelStyle)
				ui.Row().Style(fieldBoxStyle, s.Height(32), s.Radius(fieldRadius)).Children(func() {
					inp := ui.TextInputBase(form.host).
						Placeholder("user@host:22").
						OnSubmit(func() { save(true) }).
						Label("地址").
						Style(s.Grow(1), s.FontSize(12), s.Font(monoFontFamily), s.TextColor(textPrimary))
					inp.Focus()
				})
			})
		})

		// User & Port
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Gap(8)).Children(func() {
			ui.Column().Style(s.Grow(1), s.Gap(4)).Children(func() {
				ui.Text("用户").Style(sectionLabelStyle)
				ui.Row().Style(fieldBoxStyle, s.Height(32), s.Radius(fieldRadius)).Children(func() {
					ui.TextInputBase(form.user).
						Placeholder("root").
						Label("用户").
						Style(s.Grow(1), s.FontSize(12), s.Font(monoFontFamily), s.TextColor(textPrimary))
				})
			})
			ui.Column().Style(s.Width(84), s.Gap(4)).Children(func() {
				ui.Text("端口").Style(sectionLabelStyle)
				ui.Row().Style(fieldBoxStyle, s.Height(32), s.Radius(fieldRadius)).Children(func() {
					ui.TextInputBase(form.port).
						Placeholder("22").
						Label("端口").
						Style(s.Grow(1), s.FontSize(12), s.Font(monoFontFamily), s.TextColor(textPrimary))
				})
			})
		})

		// IdentityFile (input + native file picker button)
		ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
			ui.Text("私钥").Style(sectionLabelStyle)
			ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Gap(6)).Children(func() {
				ui.Row().Style(fieldBoxInlineStyle, s.Height(32), s.Radius(fieldRadius)).Children(func() {
					ui.TextInputBase(form.keyFile).
						Placeholder(platform.DefaultIdentityFileHint(isWin)).
						Label("私钥").
						Style(s.Grow(1), s.FontSize(12), s.Font(monoFontFamily), s.TextColor(textPrimary))
				})
				pickBtn := ui.Box().
					Focusable().
					Role(ui.RoleButton).
					Label("选择私钥").
					Tooltip("选择私钥").
					Style(
						s.Width(32),
						s.Height(32),
						s.Radius(fieldRadius),
						s.NoShrink(true),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Background(ghostBtnBg),
						s.BorderWidth(1),
						s.BorderColor(inputBorder),
						s.TextColor(headerIconFg),
						s.Cursor(s.CursorPointer),
						s.Hover(s.Background(ghostBtnHoverBg), s.TextColor(textPrimary)),
						s.Pressed(s.Background(iconBtnPressedBg)),
					)
				withButtonFX(pickBtn, buttonFXOptions{tone: fxToneNeutral, radius: fieldRadius}, func() {
					a.pickIdentityFile(c, form.keyFile, form.errMsg)
				}).Children(func() {
					ui.Icon(svgFolder).Style(s.Width(15), s.Height(15))
				})
			})
		})

		// Collapsible advanced configuration (Proxy & TOTP), collapsed by default.
		ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
			advToggle := ui.Row().
				Focusable().
				Role(ui.RoleButton).
				Label("高级配置").
				Style(
					s.Direction(s.Horizontal),
					s.Width(s.Fill),
					s.Height(28),
					s.Padding(0, 8),
					s.Radius(fieldRadius),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Background(searchBg),
					s.BorderWidth(1),
					s.BorderColor(hairlineColor),
					s.Cursor(s.CursorPointer),
					s.Hover(s.Background(rowHoverBg)),
				)
			withButtonFX(advToggle, buttonFXOptions{tone: fxToneNeutral, radius: fieldRadius}, func() {
				form.showAdvanced.Set(!form.showAdvanced.Peek())
			}).Children(func() {
					ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(5)).Children(func() {
						ui.Show(form.showAdvanced.Get, func() {
							ui.Icon(svgChevronDown).Style(s.Width(13), s.Height(13), s.TextColor(textSecondary))
						}, func() {
							ui.Icon(svgChevronRight).Style(s.Width(13), s.Height(13), s.TextColor(textSecondary))
						})
						ui.Text("高级配置").Style(s.FontSize(12), s.FontWeight(s.Medium), s.TextColor(textSecondary))
					})
					ui.Show(func() bool {
						if form.showAdvanced.Get() {
							return false
						}
						jumpVal := strings.TrimSpace(form.jump.Get())
						hasProxy := jumpVal != "" && jumpVal != noProxyLabel
						hasTOTP := form.hasTOTP.Get() || strings.TrimSpace(form.totpSecret.Get()) != ""
						return hasProxy || hasTOTP
					}, func() {
						renderCompactBadge("已配置", toneEmerald)
					})
				})

			ui.Show(form.showAdvanced.Get, func() {
				ui.Column().Style(groupCardStyle, s.Radius(fieldRadius), s.Padding(10), s.Gap(8)).Children(func() {
					// Connection proxy dropdown: all saved sessions (connected & disconnected) + direct no-proxy option.
					ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
						ui.Text("代理").Style(sectionLabelStyle)
						ui.Select(form.jump, proxyOptions).
							Label("代理").
							Style(s.Width(s.Fill), s.Height(32), s.FontSize(12))
					})

					// Per-host TOTP secret (stored in OS keychain, never written to ~/.ssh/config).
					ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
						ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Gap(6)).Children(func() {
							ui.Text("动态码").Style(sectionLabelStyle)
							ui.Show(form.hasTOTP.Get, func() {
								renderCompactBadge("已配置", toneEmerald)
							})
						})
						ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Gap(6)).Children(func() {
							ui.Row().Style(fieldBoxInlineStyle, s.Height(32), s.Radius(fieldRadius)).Children(func() {
								ui.TextInputBase(form.totpSecret).
									Placeholder(func() string {
										if form.hasTOTP.Get() {
											return "替换密钥"
										}
										return "otpauth://"
									}).
									Label("动态码").
									Style(s.Grow(1), s.FontSize(12), s.Font(monoFontFamily), s.TextColor(textPrimary))
							})
							ui.Show(form.hasTOTP.Get, func() {
								actionButtonWithTone("清除", s.Of(secondaryActionBtnStyle, s.Height(32), s.Padding(0, 10), s.NoShrink(true), s.TextColor(colorRoseText)), fxToneDanger, 8, func() {
									form.hasTOTP.Set(false)
									form.clearTOTP.Set(true)
									form.totpSecret.Set("")
								})
							})
						})
					})
				})
			})
		})

		ui.Show(func() bool {
			return form.errMsg.Get() != ""
		}, func() {
			ui.Text(form.errMsg).Style(s.FontSize(11), s.TextColor(colorRoseText))
		})

		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Justify(s.End), s.Gap(6), s.PaddingTop(6)).Children(func() {
			actionButton("取消", secondaryActionBtnStyle, back)
			actionButton("保存", secondaryActionBtnStyle, func() { save(false) })
			actionButtonWithTone("保存并连接", primaryActionBtnStyle, fxTonePrimary, 8, func() { save(true) })
		})
	})
}

func effectiveFormAlias(rawAlias, rawHost string) string {
	if a := strings.TrimSpace(rawAlias); a != "" {
		return a
	}
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if parsed, err := core.ParseAdhocSpec(h); err == nil && parsed.HostName != "" {
		return parsed.HostName
	}
	return h
}

// buildProxySelectOptions builds the dropdown choices for the connection proxy selector:
// always starting with "无代理直连", followed by every saved session (including disconnected
// sessions) that would not self-reference or form a proxy cycle with selfAlias, plus any
// existing ProxyJump value preserved for backward compatibility when editing.
func buildProxySelectOptions(hosts []core.HostView, selfAlias, preservedJump string) []string {
	opts := []string{noProxyLabel}
	seen := map[string]bool{noProxyLabel: true}

	adj := make(map[string][]string, len(hosts))
	for _, hv := range hosts {
		a := strings.TrimSpace(hv.Host.Alias)
		if a == "" {
			continue
		}
		adj[a] = sshcfg.ExtractProxyJumpAliases(hv.Host.ProxyJump)
	}

	reachesSelf := func(start string) bool {
		if selfAlias == "" {
			return false
		}
		if start == selfAlias {
			return true
		}
		visited := map[string]bool{start: true}
		stack := []string{start}
		for len(stack) > 0 {
			cur := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for _, next := range adj[cur] {
				if next == selfAlias {
					return true
				}
				if !visited[next] {
					visited[next] = true
					stack = append(stack, next)
				}
			}
		}
		return false
	}

	for _, hv := range hosts {
		alias := strings.TrimSpace(hv.Host.Alias)
		if alias == "" || seen[alias] {
			continue
		}
		if reachesSelf(alias) {
			continue
		}
		seen[alias] = true
		opts = append(opts, alias)
	}

	// Preserve any legacy/custom ProxyJump already saved on the host (e.g. multi-hop "a,b" or "user@jump:22").
	preservedJump = strings.TrimSpace(preservedJump)
	if preservedJump != "" && !seen[preservedJump] {
		validLegacy := true
		if selfAlias != "" {
			for _, hop := range sshcfg.ExtractProxyJumpAliases(preservedJump) {
				if reachesSelf(hop) {
					validLegacy = false
					break
				}
			}
		}
		if validLegacy {
			opts = append(opts, preservedJump)
		}
	}
	return opts
}

func (a *App) renderSettingsView(
	c *ui.Context,
	modeSig *ui.Signal[pageMode],
	guideState *guideViewState,
	importState *importViewState,
	hasMuxCheck bool,
	muxSig *ui.Signal[sshcfg.MuxStatus],
	compatSig *ui.Signal[ipc.CompatReport],
	hasUpdateCheck bool,
	updateSig *ui.Signal[updateState],
	agentsOpenSig *ui.Signal[bool],
	settingsRestartConfirmSig *ui.Signal[*winRestartConfirm],
	settingsRestartBusySig *ui.Signal[bool],
	agentDialogs *agentDialogControllers,
	viewAlive *atomic.Bool,
	termOpts []platform.TerminalOption,
	termNameSig *ui.Signal[string],
	termCustomPathSig *ui.Signal[string],
	settingsMsgSig *ui.Signal[string],
	settingsMsgIsErrSig *ui.Signal[bool],
	setSettingsMsg func(msg string, isErr bool),
	isWin bool,
) {
	back := func() {
		settingsRestartConfirmSig.Set(nil)
		setSettingsMsg("", false)
		modeSig.Set(pageMain)
	}
	saveCustomTerm := func() {
		cfg := platform.TerminalConfig{
			AppID:      platform.TerminalCustom,
			CustomPath: strings.TrimSpace(termCustomPathSig.Peek()),
		}
		if err := a.saveTerminalConfig(cfg); err != nil {
			setSettingsMsg(err.Error(), true)
			return
		}
		setSettingsMsg("已保存", false)
	}

	termNames := make([]string, 0, len(termOpts))
	for _, opt := range termOpts {
		termNames = append(termNames, opt.Name)
	}

	cardRadius := float32(10)
	if isWin {
		cardRadius = 6
	}

	ui.Row().
		DragWindow().
		OnWindowDoubleClick(func() {}).
		Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.PaddingBottom(10),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(hairlineColor),
		).
		Children(func() {
			ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
				miniIconActionButton(svgBack, "返回", back)
				ui.Text("设置").Style(headerTitleStyle)
			})
		})

	ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill)).Children(func() {
		colGap := float32(10)
		if isWin {
			colGap = 8
		}
		ui.Column().Style(s.Width(s.Fill), s.PaddingRight(4), s.Gap(colGap)).Children(func() {
			// Windows-only Agent collapsible setup, compatibility checks, and PowerShell 7 cards.
			if isWin {
				a.renderWinAgentSetupCard(c, compatSig, agentsOpenSig, settingsRestartConfirmSig, settingsRestartBusySig, agentDialogs, viewAlive, setSettingsMsg, cardRadius)
				a.renderWinCompatCard(compatSig, setSettingsMsg, cardRadius)
				a.renderWinPS7Card(c, compatSig, setSettingsMsg, cardRadius)
			}

			// Terminal picker card (auto-detected installed terminals + custom path).
			ui.Column().Style(groupCardStyle, s.Radius(cardRadius), s.Padding(12), s.Gap(8)).Children(func() {
				ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
					ui.Text("终端").Style(s.FontSize(12), s.FontWeight(s.Medium), s.TextColor(textPrimary))
					ui.Select(termNameSig, termNames).
						Label("终端").
						Style(s.Width(176), s.Height(30), s.FontSize(12))
				})
				ui.Show(func() bool {
					return terminalOptionID(termOpts, termNameSig.Get()) == platform.TerminalCustom
				}, func() {
					placeholder := "/Applications/Ghostty.app"
					if isWin {
						placeholder = `C:\Program Files\...\term.exe`
					}
					ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Gap(6)).Children(func() {
						ui.Row().Style(fieldBoxInlineStyle, s.Radius(cardRadius)).Children(func() {
							ui.TextInputBase(termCustomPathSig).
								Placeholder(placeholder).
								OnSubmit(saveCustomTerm).
								Label("终端路径").
								Style(s.Grow(1), s.FontSize(11), s.Font(monoFontFamily), s.TextColor(textPrimary))
						})
						actionButtonWithTone("保存路径", s.Of(primaryActionBtnStyle, s.Height(32), s.Padding(0, 10), s.NoShrink(true)), fxTonePrimary, 8, saveCustomTerm)
					})
				})
			})

			// macOS / Linux OpenSSH ControlMaster config status & one-click setup card.
			if hasMuxCheck {
				ui.Column().Style(groupCardStyle, s.Radius(cardRadius), s.Padding(10, 12), s.Gap(6)).Children(func() {
					ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
						ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
							ui.Text("SSH 复用").Style(s.FontSize(12), s.FontWeight(s.Medium), s.TextColor(textPrimary))
							ui.Show(func() bool {
								return muxSig.Get().Enabled
							}, func() {
								ui.Box().Style(
									s.Padding(2, 7),
									s.Radius(999),
									s.Background(colorEmeraldBadge),
								).Children(func() {
									ui.Text("已开启").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(colorEmeraldText))
								})
							}, func() {
								ui.Box().Style(
									s.Padding(2, 7),
									s.Radius(999),
									s.Background(colorAmberSoft),
								).Children(func() {
									ui.Text("未开启").Style(s.FontSize(10), s.FontWeight(s.Semibold), s.TextColor(colorAmberText))
								})
							})
						})

						ui.Show(func() bool {
							return !muxSig.Get().Enabled
						}, func() {
							actionButtonWithTone("开启复用", s.Of(primaryActionBtnStyle, s.Height(28), s.Padding(0, 10), s.NoShrink(true)), fxTonePrimary, 8, func() {
								st, err := a.enableSSHMux()
								if err != nil {
									setSettingsMsg(err.Error(), true)
									return
								}
								muxSig.Set(st)
								setSettingsMsg("已开启", false)
							})
						}, func() {
							ui.Show(func() bool {
								return muxSig.Get().Managed
							}, func() {
								actionButton("移除配置", s.Of(secondaryActionBtnStyle, s.Height(28), s.Padding(0, 10), s.NoShrink(true)), func() {
									st, err := a.disableSSHMux()
									if err != nil {
										setSettingsMsg(err.Error(), true)
										return
									}
									muxSig.Set(st)
									setSettingsMsg("已移除", false)
								})
							})
						})
					})

					ui.Show(func() bool {
						st := muxSig.Get()
						return st.Enabled && st.ControlPath != ""
					}, func() {
						ui.Text(func() string {
							return muxSig.Get().ControlPath
						}).Style(
							s.FontSize(11),
							s.Font(monoFontFamily),
							s.TextColor(textSecondary),
							s.SingleLine(true),
							s.Ellipsis("..."),
						)
					})
				})
			}

			// Host import entry card (Settings-only non-wizard entry).
			ui.Column().Style(groupCardStyle, s.Radius(cardRadius), s.Padding(10, 12)).Children(func() {
				ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
					ui.Text("导入主机").Style(s.FontSize(12), s.FontWeight(s.Medium), s.TextColor(textPrimary))
					actionButton("开始导入", s.Of(secondaryActionBtnStyle, s.Height(28), s.Padding(0, 10), s.NoShrink(true)), func() {
						settingsRestartConfirmSig.Set(nil)
						setSettingsMsg("", false)
						importState.scanLocal(a, true)
						modeSig.Set(pageImport)
					})
				})
			})

			// Onboarding Setup Guide & Usage Guide re-entry card.
			openGuideSection := func(sec guideSection) {
				settingsRestartConfirmSig.Set(nil)
				if isWin {
					rep := a.refreshCompat()
					compatSig.Set(rep)
					guideState.resetForWindows(rep, sec, pageSettings)
				} else {
					if hasMuxCheck {
						muxSig.Set(a.refreshSSHMux())
					}
					guideState.reset(sec, pageSettings)
				}
				importState.scanLocal(a, true)
				setSettingsMsg("", false)
				modeSig.Set(pageGuide)
			}
			ui.Column().Style(groupCardStyle, s.Radius(cardRadius), s.Padding(10, 12)).Children(func() {
				ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
					ui.Text("向导").Style(s.FontSize(12), s.FontWeight(s.Medium), s.TextColor(textPrimary))
					ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6), s.NoShrink(true)).Children(func() {
						actionButton("配置向导", s.Of(secondaryActionBtnStyle, s.Height(28), s.Padding(0, 10), s.NoShrink(true)), func() {
							openGuideSection(guideSectionSetup)
						})
						actionButton("使用向导", s.Of(secondaryActionBtnStyle, s.Height(28), s.Padding(0, 10), s.NoShrink(true)), func() {
							openGuideSection(guideSectionUsage)
						})
					})
				})
			})

			if hasUpdateCheck {
				a.renderUpdateCard(c, updateSig, cardRadius)
			}

			ui.Show(func() bool {
				return settingsMsgSig.Get() != ""
			}, func() {
				ui.Text(settingsMsgSig).Style(
					s.FontSize(11),
					s.PaddingLeft(4),
					s.TextColor(func() s.Color {
						if settingsMsgIsErrSig.Get() {
							return colorRoseText
						}
						return colorEmeraldText
					}),
				)
			})
		})
	})

	// Minimalist brand & slogan signature anchored cleanly above footer actions.
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Padding(2, 4, 0, 4),
		s.Gap(5),
	).Children(func() {
		ui.Icon(svgBrandMerge).Style(s.Width(12), s.Height(12), s.TextColor(colorEmeraldText), s.NoShrink(true))
		ui.Text(fmt.Sprintf("%s · %s", a.appName(), a.appSlogan())).Style(
			s.FontSize(11),
			s.TextColor(textSecondary),
			s.SingleLine(true),
			s.Ellipsis("..."),
		)
	})

	// Footer actions.
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.PaddingTop(8),
		s.BorderWidth(1, 0, 0, 0),
		s.BorderColor(hairlineColor),
	).Children(func() {
		actionButton("全部断开", s.Of(secondaryActionBtnStyle, s.Height(28), s.Padding(0, 10)), func() {
			a.triggerDisconnectAll()
		})
		actionButtonWithTone("退出", s.Of(
			s.Height(28),
			s.Padding(0, 10),
			s.Radius(8),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.TextColor(colorRoseText),
			s.FontSize(12),
			s.FontWeight(s.Medium),
			s.Cursor(s.CursorPointer),
			s.Hover(s.Background(colorRoseSoft)),
		), fxToneDanger, 8, func() {
			a.quit()
		})
	})
}

func (a *App) renderUpdateCard(
	c *ui.Context,
	updateSig *ui.Signal[updateState],
	cardRadius float32,
) {
	curVer := a.appVersion()
	checkBtnStyle := s.Of(secondaryActionBtnStyle, s.Height(28), s.Padding(0, 10), s.NoShrink(true))
	dlBtnStyle := s.Of(primaryActionBtnStyle, s.Height(26), s.Padding(0, 10), s.Radius(6), s.FontSize(11), s.NoShrink(true))

	ui.Column().Style(groupCardStyle, s.Radius(cardRadius), s.Padding(10, 12), s.Gap(8)).Children(func() {
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
			ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6), s.MinWidth(0)).Children(func() {
				ui.Text("版本").Style(s.FontSize(12), s.FontWeight(s.Medium), s.TextColor(textPrimary), s.NoShrink(true))
				if curVer != "" {
					ui.Text(curVer).Style(
						s.FontSize(11),
						s.Font(monoFontFamily),
						s.TextColor(textSecondary),
						s.SingleLine(true),
					)
				}
				ui.DynamicOn(updateSig.Get, func(st updateState) {
					switch st.Status {
					case updateStatusChecking:
						renderCompactBadge("检查中", toneSubtle)
					case updateStatusUpToDate:
						renderCompactBadge("已是最新", toneEmerald)
					case updateStatusAvailable:
						renderCompactBadge("有新版本", toneAmber)
					case updateStatusError:
						renderCompactBadge("检查失败", toneRose)
					}
				})
			})

			ui.DynamicOn(func() bool {
				return updateSig.Get().Status == updateStatusChecking
			}, func(checking bool) {
				label := "检查更新"
				if checking {
					label = "检查中"
				}
				labeledActionButtonOpts(
					label,
					"检查更新",
					checkBtnStyle,
					buttonFXOptions{
						tone:     fxToneNeutral,
						radius:   8,
						disabled: checking,
					},
					func() {
						a.triggerUpdateCheck(true)
					},
				)
			})
		})

		ui.Show(func() bool {
			return updateSig.Get().Status == updateStatusAvailable
		}, func() {
			ui.DynamicOn(updateSig.Get, func(st updateState) {
				if st.Status != updateStatusAvailable {
					return
				}
				ui.Row().Style(
					s.Direction(s.Horizontal),
					s.Width(s.Fill),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Gap(8),
					s.PaddingTop(8),
					s.BorderWidth(1, 0, 0, 0),
					s.BorderColor(hairlineColor),
				).Children(func() {
					ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6), s.MinWidth(0)).Children(func() {
						ui.Text("新版本").Style(s.FontSize(11), s.FontWeight(s.Medium), s.TextColor(colorAmberText), s.NoShrink(true))
						if st.LatestVersion != "" {
							ui.Text(st.LatestVersion).Style(
								s.FontSize(11),
								s.FontWeight(s.Semibold),
								s.Font(monoFontFamily),
								s.TextColor(textPrimary),
								s.SingleLine(true),
								s.Ellipsis("..."),
							)
						}
					})
					if st.ReleaseURL != "" {
						actionButtonWithTone("前往下载", dlBtnStyle, fxTonePrimary, 6, func() {
							a.openExternalURL(c, st.ReleaseURL)
						})
					}
				})
			})
		})
	})
}

func (a *App) renderAuthDialog(p *promptView, panel ui.Element, isWin bool) {
	req := p.req
	title := authKindTitle(req.Kind)
	isHostKey := req.Kind == core.AuthHostKeyConfirm

	dialogRadius := float32(12)
	if isWin {
		dialogRadius = 8
	}

	panel.Label(title).Style(
		s.Width(324),
		s.MinWidth(260),
		s.MaxWidth(336),
		s.Padding(16),
		s.Gap(12),
		s.Radius(dialogRadius),
		s.Background(dialogCardBg),
		s.BorderWidth(1),
		s.BorderColor(dialogCardBdr),
		s.Shadow(s.BoxShadow{Y: 16, Blur: 36, Color: s.RGBA(0, 0, 0, 0.35)}),
	)

	cancel := func() {
		a.resolvePrompt(p.id, core.AuthResponse{Approved: false}, nil)
	}

	// Dialog header: tinted icon badge + title on left, monospace host pill on right.
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(8)).Children(func() {
			badgeBg := colorEmeraldSoft
			badgeFg := colorEmeraldText
			badgeIcon := svgLock
			if isHostKey {
				badgeBg = colorAmberSoft
				badgeFg = colorAmberText
				badgeIcon = svgShield
			}
			ui.Box().Style(
				s.Width(28),
				s.Height(28),
				s.Radius(8),
				s.NoShrink(true),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(badgeBg),
			).Children(func() {
				ui.Icon(badgeIcon).Style(s.Width(14), s.Height(14), s.TextColor(badgeFg))
			})
			ui.Text(title).Style(s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(textPrimary))
		})

		if req.HostAlias != "" {
			ui.Box().Style(
				s.Padding(3, 8),
				s.Radius(6),
				s.Background(subtlePillBg),
				s.Overflow(s.ClipX),
			).Children(func() {
				ui.Text(req.HostAlias).Style(
					s.FontSize(11),
					s.Font(monoFontFamily),
					s.TextColor(textSecondary),
					s.SingleLine(true),
				)
			})
		}
	})

	if isHostKey {
		if req.Prompt != "" {
			ui.Box().Style(
				s.Width(s.Fill),
				s.Padding(10),
				s.Radius(8),
				s.Background(codeBoxBg),
				s.BorderWidth(1),
				s.BorderColor(hairlineColor),
			).Children(func() {
				ui.Text(req.Prompt).
					Selectable().
					Style(
						s.FontSize(11),
						s.Font(monoFontFamily),
						s.TextColor(textPrimary),
						s.BreakAll(true),
						s.MaxLines(6),
					)
			})
		}

		approve := func() {
			a.resolvePrompt(p.id, core.AuthResponse{Approved: true}, nil)
		}
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
			actionButton("取消", secondaryActionBtnStyle, cancel)
			btn := actionButtonWithTone("信任", primaryActionBtnStyle, fxTonePrimary, 8, approve)
			btn.Focus()
		})
		return
	}

	if req.Prompt != "" {
		ui.Text(req.Prompt).
			Selectable().
			Style(
				s.FontSize(11),
				s.Font(monoFontFamily),
				s.TextColor(textSecondary),
				s.BreakAll(true),
				s.MaxLines(4),
			)
	}

	valSig := ui.NewSignal("")
	rememberSig := ui.NewSignal(false)
	submit := func() {
		a.resolvePrompt(p.id, core.AuthResponse{
			Approved: true,
			Value:    valSig.Peek(),
			Remember: req.AllowSave && rememberSig.Peek(),
		}, nil)
	}

	ui.Row().Style(fieldBoxStyle, s.Height(36)).Children(func() {
		inp := ui.TextInputBase(valSig).
			Password(!req.Echo).
			OnSubmit(submit).
			Label(title).
			Style(s.Grow(1), s.FontSize(12), s.TextColor(textPrimary))
		inp.Focus()
	})

	// Bottom row: optional "记住凭据" checkbox on left, "取消" + emerald "确认" on right.
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		if req.AllowSave {
			ui.Checkbox(rememberSig, "记住凭据").Style(s.FontSize(12), s.TextColor(textSecondary))
		} else {
			ui.Spacer()
		}
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
			actionButton("取消", secondaryActionBtnStyle, cancel)
			actionButtonWithTone("确认", primaryActionBtnStyle, fxTonePrimary, 8, submit)
		})
	})
}

func (a *App) renderErrorDialog(
	c *ui.Context,
	d *errorDetailView,
	errDetailSig *ui.Signal[*errorDetailView],
	hostsSig *ui.Signal[[]core.HostView],
	openEditHost func(core.HostEntry),
	panel ui.Element,
	isWin bool,
) {
	dialogRadius := float32(12)
	if isWin {
		dialogRadius = 8
	}

	panel.Label("连接失败").Style(
		s.Width(332),
		s.MinWidth(260),
		s.MaxWidth(340),
		s.Padding(16),
		s.Gap(10),
		s.Radius(dialogRadius),
		s.Background(dialogCardBg),
		s.BorderWidth(1),
		s.BorderColor(dialogCardBdr),
		s.Shadow(s.BoxShadow{Y: 16, Blur: 36, Color: s.RGBA(0, 0, 0, 0.35)}),
	)

	copiedSig := ui.NewSignal("")
	dismiss := func() {
		errDetailSig.Set(nil)
	}

	// Header: rose alert icon + "连接失败" + monospace host alias pill.
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(8)).Children(func() {
			ui.Box().Style(
				s.Width(28),
				s.Height(28),
				s.Radius(8),
				s.NoShrink(true),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(colorRoseSoft),
			).Children(func() {
				ui.Icon(svgAlert).Style(s.Width(15), s.Height(15), s.TextColor(colorRoseText))
			})
			ui.Text("连接失败").Style(s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(textPrimary))
		})

		hostLabel := d.Title
		if hostLabel == "" {
			hostLabel = d.Alias
		}
		if hostLabel != "" {
			ui.Box().Style(
				s.Padding(3, 8),
				s.Radius(6),
				s.Background(subtlePillBg),
				s.Overflow(s.ClipX),
			).Children(func() {
				ui.Text(hostLabel).Style(
					s.FontSize(11),
					s.Font(monoFontFamily),
					s.TextColor(textSecondary),
					s.SingleLine(true),
					s.Ellipsis("..."),
				)
			})
		}
	})

	// Concise classification pill + target address.
	hasSummaryBadge := d.Summary != "" && d.Summary != strings.TrimSpace(d.Raw)
	if hasSummaryBadge || d.Target != "" {
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Gap(6)).Children(func() {
			if hasSummaryBadge {
				renderCompactBadge(d.Summary, toneRose)
			}
			if d.Target != "" {
				ui.Text(d.Target).Style(
					s.Grow(1),
					s.MinWidth(0),
					s.FontSize(11),
					s.Font(monoFontFamily),
					s.TextColor(textSecondary),
					s.SingleLine(true),
					s.Ellipsis("..."),
				)
			}
		})
	}

	// Full selectable, scrollable raw error detail.
	ui.Box().Style(
		s.Width(s.Fill),
		s.Padding(10),
		s.Radius(8),
		s.Background(codeBoxBg),
		s.BorderWidth(1),
		s.BorderColor(hairlineColor),
	).Children(func() {
		ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(156)).Children(func() {
			ui.Box().Style(s.Width(s.Fill), s.PaddingRight(6)).Children(func() {
				ui.Text(d.Raw).
					Selectable().
					Style(
						s.Width(s.Fill),
						s.FontSize(11),
						s.Font(monoFontFamily),
						s.TextColor(textPrimary),
						s.BreakAll(true),
						s.LineHeight(1.45),
					)
			})
		})
	})

	// Actionable fix command when recognized (e.g. ssh-keygen -R <host>).
	if d.FixCmd != "" {
		cmdCopyBtn := s.Of(secondaryActionBtnStyle, s.Height(24), s.Padding(0, 8), s.Radius(6), s.FontSize(11), s.NoShrink(true))
		ui.Row().Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Gap(6),
			s.Padding(6, 8),
			s.Radius(6),
			s.Background(searchBg),
			s.BorderWidth(1),
			s.BorderColor(hairlineColor),
		).Children(func() {
			ui.Text(d.FixCmd).
				Selectable().
				Style(
					s.Grow(1),
					s.MinWidth(0),
					s.FontSize(11),
					s.Font(monoFontFamily),
					s.TextColor(textPrimary),
					s.BreakAll(true),
				)
			actionButton("复制命令", cmdCopyBtn, func() {
				a.copyText(c, d.FixCmd)
				copiedSig.Set("已复制")
			})
		})
	}

	// Footer actions: transient copy feedback on left; copy / close / retry on right.
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Show(func() bool {
			return copiedSig.Get() != ""
		}, func() {
			ui.Text(copiedSig).Style(s.FontSize(11), s.TextColor(colorEmeraldText))
		}, func() {
			ui.Spacer()
		})
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
			actionButton("复制", secondaryActionBtnStyle, func() {
				a.copyText(c, d.Raw)
				copiedSig.Set("已复制")
			})
			actionButton("关闭", secondaryActionBtnStyle, dismiss)
			if d.IsManaged && isKeyErrorSummary(d.Summary) {
				cfgKeyBtnStyle := s.Of(
					secondaryActionBtnStyle,
					s.Background(colorEmeraldSoft),
					s.TextColor(colorEmeraldText),
					s.FontWeight(s.Semibold),
					s.Hover(s.Background(colorEmeraldBadge)),
				)
				actionButtonWithTone("配置私钥", cfgKeyBtnStyle, fxTonePrimary, 8, func() {
					targetHost := d.Host
					for _, hv := range hostsSig.Peek() {
						if hv.Host.Alias == d.Alias {
							targetHost = hv.Host
							break
						}
					}
					dismiss()
					openEditHost(targetHost)
				})
			}
			retryBtn := actionButtonWithTone("重试", primaryActionBtnStyle, fxTonePrimary, 8, func() {
				dismiss()
				if d.Alias != "" {
					a.triggerConnect(d.Alias)
				}
			})
			retryBtn.Focus()
		})
	})
}

func (a *App) renderTOTPDialog(
	d *totpDialogView,
	totpDialogSig *ui.Signal[*totpDialogView],
	panel ui.Element,
	isWin bool,
) {
	dialogRadius := float32(12)
	if isWin {
		dialogRadius = 8
	}

	panel.Label("动态码").Style(
		s.Width(324),
		s.MinWidth(260),
		s.MaxWidth(336),
		s.Padding(16),
		s.Gap(10),
		s.Radius(dialogRadius),
		s.Background(dialogCardBg),
		s.BorderWidth(1),
		s.BorderColor(dialogCardBdr),
		s.Shadow(s.BoxShadow{Y: 16, Blur: 36, Color: s.RGBA(0, 0, 0, 0.35)}),
	)

	secretSig := ui.NewSignal("")
	errSig := ui.NewSignal("")
	dismiss := func() {
		totpDialogSig.Set(nil)
	}
	save := func() {
		secret := strings.TrimSpace(secretSig.Peek())
		if secret == "" {
			errSig.Set("缺少密钥")
			return
		}
		if err := a.saveTOTPSecret(d.Alias, secret); err != nil {
			errSig.Set(err.Error())
			return
		}
		dismiss()
	}

	// Header: shield badge + "动态码" + locked host alias pill.
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(8)).Children(func() {
			ui.Box().Style(
				s.Width(28),
				s.Height(28),
				s.Radius(8),
				s.NoShrink(true),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(colorEmeraldSoft),
			).Children(func() {
				ui.Icon(svgShield).Style(s.Width(14), s.Height(14), s.TextColor(colorEmeraldText))
			})
			ui.Text("动态码").Style(s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(textPrimary))
			if d.HasTOTP {
				renderCompactBadge("已配置", toneEmerald)
			}
		})

		hostLabel := d.Title
		if hostLabel == "" {
			hostLabel = d.Alias
		}
		if hostLabel != "" {
			ui.Box().Style(
				s.Padding(3, 8),
				s.Radius(6),
				s.Background(subtlePillBg),
				s.Overflow(s.ClipX),
			).Children(func() {
				ui.Text(hostLabel).Style(
					s.FontSize(11),
					s.Font(monoFontFamily),
					s.TextColor(textSecondary),
					s.SingleLine(true),
					s.Ellipsis("..."),
				)
			})
		}
	})

	placeholder := "otpauth://"
	if d.HasTOTP {
		placeholder = "替换密钥"
	}
	ui.Row().Style(fieldBoxStyle, s.Height(36)).Children(func() {
		inp := ui.TextInputBase(secretSig).
			Placeholder(placeholder).
			OnSubmit(save).
			Label("密钥").
			Style(s.Grow(1), s.FontSize(12), s.Font(monoFontFamily), s.TextColor(textPrimary))
		inp.Focus()
	})

	ui.Show(func() bool {
		return errSig.Get() != ""
	}, func() {
		ui.Text(errSig).Style(s.FontSize(11), s.TextColor(colorRoseText))
	})

	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		if d.HasTOTP {
			actionButtonWithTone("清除", s.Of(secondaryActionBtnStyle, s.TextColor(colorRoseText)), fxToneDanger, 8, func() {
				if err := a.deleteTOTPSecret(d.Alias); err != nil {
					errSig.Set(err.Error())
					return
				}
				dismiss()
			})
		} else {
			ui.Spacer()
		}
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
			actionButton("取消", secondaryActionBtnStyle, dismiss)
			actionButtonWithTone("保存", primaryActionBtnStyle, fxTonePrimary, 8, save)
		})
	})
}

func iconToggleButton(svg *ui.SVG, label string, active func() bool, tooltip func() string, onClick func()) ui.Element {
	el := ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(label).
		Checked(active).
		Tooltip(tooltip).
		Style(iconToggleBtnStyle)
	return withButtonFX(el, buttonFXOptions{tone: fxToneNeutral, radius: 7}, onClick).
		Children(func() {
			ui.Icon(svg).Style(s.Width(15), s.Height(15))
		})
}

func iconActionButton(svg *ui.SVG, label string, onClick func()) ui.Element {
	el := ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(label).
		Tooltip(label).
		Style(iconBtnStyle)
	return withButtonFX(el, buttonFXOptions{tone: fxToneNeutral, radius: 7}, onClick).
		Children(func() {
			ui.Icon(svg).Style(s.Width(15), s.Height(15))
		})
}

func miniIconActionButton(svg *ui.SVG, label string, onClick func()) ui.Element {
	el := ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(label).
		Tooltip(label).
		Style(miniIconBtnStyle)
	return withButtonFX(el, buttonFXOptions{tone: fxToneNeutral, radius: 6}, onClick).
		Children(func() {
			ui.Icon(svg).Style(s.Width(14), s.Height(14))
		})
}

func miniIconDangerButton(svg *ui.SVG, label string, onClick func()) ui.Element {
	el := ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(label).
		Tooltip(label).
		Style(miniIconBtnStyle, s.Hover(s.Background(colorRoseSoft), s.TextColor(colorRoseText)))
	return withButtonFX(el, buttonFXOptions{tone: fxToneDanger, radius: 6}, onClick).
		Children(func() {
			ui.Icon(svg).Style(s.Width(14), s.Height(14))
		})
}

func actionButton(label string, style s.Attr, onClick func()) ui.Element {
	return labeledActionButton(label, label, style, onClick)
}

func actionButtonWithTone(label string, style s.Attr, tone buttonFXTone, radius float32, onClick func()) ui.Element {
	return labeledActionButtonOpts(label, label, style, buttonFXOptions{tone: tone, radius: radius}, onClick)
}

func labeledActionButton(text, ariaLabel string, style s.Attr, onClick func()) ui.Element {
	return labeledActionButtonOpts(text, ariaLabel, style, buttonFXOptions{tone: fxToneNeutral, radius: 8}, onClick)
}

func labeledActionButtonOpts(text, ariaLabel string, style s.Attr, fxOpts buttonFXOptions, onClick func()) ui.Element {
	el := ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(ariaLabel).
		Style(style)
	return withButtonFX(el, fxOpts, onClick).
		Children(func() {
			ui.Text(text).Style(s.NoWrap(true))
		})
}

type badgeTone uint8

const (
	toneEmerald badgeTone = iota
	toneAmber
	toneRose
	toneSubtle
	toneMuted
)

func renderCompactBadge(text string, tone badgeTone) {
	bg := subtlePillBg
	fg := textSecondary
	switch tone {
	case toneEmerald:
		bg = colorEmeraldBadge
		fg = colorEmeraldText
	case toneAmber:
		bg = colorAmberSoft
		fg = colorAmberText
	case toneRose:
		bg = colorRoseSoft
		fg = colorRoseText
	case toneMuted:
		bg = keycapBg
		fg = textTertiary
	}
	ui.Box().Style(
		s.Padding(2, 6),
		s.Radius(999),
		s.NoShrink(true),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(bg),
	).Children(func() {
		ui.Text(text).Style(
			s.FontSize(10),
			s.FontWeight(s.Semibold),
			s.TextColor(fg),
			s.NoWrap(true),
		)
	})
}

type compatViewKey struct {
	cliFound           bool
	cliInPath          bool
	registeredInPath   bool
	serviceOnline      bool
	protocolCompatible bool
	ps7Found           bool
	ps7State           ipc.PS7ShimState
}

func (a *App) renderWinCompatCard(
	compatSig *ui.Signal[ipc.CompatReport],
	setSettingsMsg func(msg string, isErr bool),
	cardRadius float32,
) {
	fixBtnStyle := s.Of(primaryActionBtnStyle, s.Height(20), s.Padding(0, 7), s.Radius(5), s.FontSize(10.5), s.NoShrink(true))
	canFixPath := a.hasEnsureCLIPath()

	ui.Column().Style(groupCardStyle, s.Radius(cardRadius), s.Padding(10, 12), s.Gap(7)).Children(func() {
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
			ui.Text("环境检测").Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(textPrimary))
		})

		ui.DynamicOn(func() compatViewKey {
			rep := compatSig.Get()
			compat := rep.ProtocolCompatible || (rep.ServiceOnline && rep.ProtocolVersion == 0)
			return compatViewKey{
				cliFound:           rep.CLIFound,
				cliInPath:          rep.CLIInPath,
				registeredInPath:   rep.RegisteredInPath,
				serviceOnline:      rep.ServiceOnline,
				protocolCompatible: compat,
				ps7Found:           rep.PS7Found,
				ps7State:           rep.PS7State,
			}
		}, func(k compatViewKey) {
			cliText, cliTone := "缺失", toneRose
			if k.cliFound {
				cliText, cliTone = "正常", toneEmerald
			}
			pathText, pathTone := "缺失", toneAmber
			if k.cliInPath {
				pathText, pathTone = "正常", toneEmerald
			} else if k.registeredInPath {
				pathText, pathTone = "待重开", toneAmber
			}
			showFixPath := !k.cliInPath && !k.registeredInPath && k.cliFound && canFixPath
			svcText, svcTone := "未连接", toneAmber
			if k.serviceOnline {
				if k.protocolCompatible {
					svcText, svcTone = "运行中", toneEmerald
				} else {
					svcText, svcTone = "需升级", toneAmber
				}
			}
			ps7Text, ps7Tone := ps7BadgeProps(k.ps7Found, k.ps7State)

			ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
				ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Gap(6)).Children(func() {
					renderCompatGridCell("CLI", cliText, cliTone, nil)
					var pathExtra func()
					if showFixPath {
						pathExtra = func() {
							labeledActionButtonOpts("修复", "修复", fixBtnStyle, buttonFXOptions{tone: fxTonePrimary, radius: 5}, func() {
								_, rep, err := a.ensureCLIPath()
								compatSig.Set(rep)
								if err != nil {
									setSettingsMsg(err.Error(), true)
									return
								}
								setSettingsMsg("已修复", false)
							})
						}
					}
					renderCompatGridCell("PATH", pathText, pathTone, pathExtra)
				})
				ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Gap(6)).Children(func() {
					renderCompatGridCell("复用服务", svcText, svcTone, nil)
					renderCompatGridCell("PS7", ps7Text, ps7Tone, nil)
				})
			})
		})
	})
}

func renderCompatGridCell(label, status string, tone badgeTone, trailing func()) {
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Grow(1),
		s.Basis(0),
		s.Height(28),
		s.Padding(0, 8),
		s.Radius(6),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Gap(4),
		s.Background(searchBg),
		s.BorderWidth(1),
		s.BorderColor(hairlineColor),
	).Children(func() {
		ui.Text(label).Style(
			s.FontSize(11),
			s.FontWeight(s.Medium),
			s.TextColor(textSecondary),
			s.NoWrap(true),
		)
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(4), s.NoShrink(true)).Children(func() {
			renderCompactBadge(status, tone)
			if trailing != nil {
				trailing()
			}
		})
	})
}

func ps7BadgeProps(found bool, state ipc.PS7ShimState) (string, badgeTone) {
	switch state {
	case ipc.PS7Installed:
		return "已配置", toneEmerald
	case ipc.PS7Outdated:
		return "待更新", toneAmber
	default:
		if found {
			return "未配置", toneAmber
		}
		return "未安装", toneMuted
	}
}

type ps7CardKey struct {
	found bool
	state ipc.PS7ShimState
}

func (a *App) renderWinPS7Card(
	c *ui.Context,
	compatSig *ui.Signal[ipc.CompatReport],
	setSettingsMsg func(msg string, isErr bool),
	cardRadius float32,
) {
	secondaryBtn := s.Of(secondaryActionBtnStyle, s.Height(26), s.Padding(0, 8), s.Radius(6), s.FontSize(11), s.NoShrink(true))
	primaryBtn := s.Of(primaryActionBtnStyle, s.Height(26), s.Padding(0, 9), s.Radius(6), s.FontSize(11), s.NoShrink(true))
	disabledBtn := s.Of(
		s.Height(26),
		s.Padding(0, 9),
		s.Radius(6),
		s.NoShrink(true),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(ghostBtnBg),
		s.TextColor(textSecondary),
		s.FontSize(11),
		s.FontWeight(s.Medium),
		s.Cursor(s.CursorDefault),
	)

	ui.Row().Style(groupCardStyle, s.Radius(cardRadius), s.Direction(s.Horizontal), s.Padding(8, 12), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Text("PS7").Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(textPrimary), s.NoShrink(true))
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(5)).Children(func() {
			actionButtonWithTone("复制脚本", secondaryBtn, fxToneNeutral, 6, func() {
				a.copyText(c, a.ps7Snippet())
				setSettingsMsg("已复制", false)
			})
			ui.DynamicOn(func() ps7CardKey {
				rep := compatSig.Get()
				return ps7CardKey{found: rep.PS7Found, state: rep.PS7State}
			}, func(k ps7CardKey) {
				switch k.state {
				case ipc.PS7Installed:
					labeledActionButtonOpts("取消配置", "取消配置 PS7", secondaryBtn, buttonFXOptions{tone: fxToneDanger, radius: 6}, func() {
						if _, err := a.uninstallPS7(); err != nil {
							setSettingsMsg(err.Error(), true)
							return
						}
						compatSig.Set(a.refreshCompat())
						setSettingsMsg("已取消配置", false)
					})
				case ipc.PS7Outdated:
					labeledActionButtonOpts("更新配置", "更新配置 PS7", primaryBtn, buttonFXOptions{tone: fxTonePrimary, radius: 6}, func() {
						if _, err := a.installPS7(); err != nil {
							setSettingsMsg(err.Error(), true)
							return
						}
						compatSig.Set(a.refreshCompat())
						setSettingsMsg("已更新", false)
					})
					labeledActionButtonOpts("取消配置", "取消配置 PS7", secondaryBtn, buttonFXOptions{tone: fxToneDanger, radius: 6}, func() {
						if _, err := a.uninstallPS7(); err != nil {
							setSettingsMsg(err.Error(), true)
							return
						}
						compatSig.Set(a.refreshCompat())
						setSettingsMsg("已取消配置", false)
					})
				default:
					if !k.found {
						labeledActionButtonOpts("配置", "配置 PS7", disabledBtn, buttonFXOptions{disabled: true, radius: 6}, nil)
						return
					}
					labeledActionButtonOpts("配置", "配置 PS7", primaryBtn, buttonFXOptions{tone: fxTonePrimary, radius: 6}, func() {
						if _, err := a.installPS7(); err != nil {
							setSettingsMsg(err.Error(), true)
							return
						}
						compatSig.Set(a.refreshCompat())
						setSettingsMsg("已配置", false)
					})
				}
			})
		})
	})
}

func isActiveState(state core.ConnState) bool {
	return state == core.StateConnected || state == core.StateConnecting || state == core.StateWaitingAuth
}

func isGitHubHost(h core.HostEntry) bool {
	for _, s := range []string{h.Alias, h.HostName} {
		low := strings.ToLower(strings.TrimSpace(s))
		if low == "" {
			continue
		}
		if idx := strings.LastIndex(low, "@"); idx >= 0 {
			low = low[idx+1:]
		}
		if idx := strings.IndexByte(low, ':'); idx >= 0 {
			low = low[:idx]
		}
		if low == "github.com" || strings.HasSuffix(low, ".github.com") {
			return true
		}
	}
	return false
}

// displayHostTitle returns the clean display heading for a host row.
// For ad-hoc entries like "root@192.168.210.126" or "ops@10.0.0.1:2222", it shows
// the clean hostname ("192.168.210.126") so user@ is shown once in the monospace subtitle.
func displayHostTitle(h core.HostEntry) string {
	if h.Source == "adhoc" {
		if hn := strings.TrimSpace(h.EffectiveHostName()); hn != "" {
			if idx := strings.LastIndex(hn, "@"); idx >= 0 && idx+1 < len(hn) {
				return hn[idx+1:]
			}
			return hn
		}
	}
	if a := strings.TrimSpace(h.Alias); a != "" {
		return a
	}
	return h.EffectiveHostName()
}

// formatHostTarget builds the canonical "[user@]host:port" target string without duplicating "user@".
func formatHostTarget(h core.HostEntry) string {
	target := strings.TrimSpace(h.EffectiveHostName())
	user := strings.TrimSpace(h.User)
	if idx := strings.LastIndex(target, "@"); idx >= 0 {
		if user == "" {
			user = target[:idx]
		}
		target = target[idx+1:]
	}
	if user != "" {
		target = user + "@" + target
	}
	return fmt.Sprintf("%s:%d", target, h.EffectivePort())
}

// formatHostSubtitle formats the monospace subtitle below title while avoiding duplicate usernames
// (e.g. if a config alias itself already starts with "user@", or if HostName already carries "user@").
func formatHostSubtitle(h core.HostEntry, title string) string {
	target := strings.TrimSpace(h.EffectiveHostName())
	user := strings.TrimSpace(h.User)
	if idx := strings.LastIndex(target, "@"); idx >= 0 {
		if user == "" {
			user = target[:idx]
		}
		target = target[idx+1:]
	}
	if user != "" {
		prefix := user + "@"
		if !strings.HasPrefix(title, prefix) {
			target = prefix + target
		}
	}
	return fmt.Sprintf("%s:%d", target, h.EffectivePort())
}

func authKindTitle(kind core.AuthKind) string {
	switch kind {
	case core.AuthHostKeyConfirm:
		return "主机校验"
	case core.AuthPassphrase:
		return "密钥口令"
	case core.AuthOTP:
		return "验证码"
	case core.AuthKeyboardInteractive:
		return "交互验证"
	case core.AuthPassword:
		fallthrough
	default:
		return "密码"
	}
}

func stateTextColor(state core.ConnState) s.Color {
	switch state {
	case core.StateConnected:
		return colorEmeraldText
	case core.StateConnecting, core.StateWaitingAuth:
		return colorAmberText
	case core.StateError:
		return colorRoseText
	default:
		return textSecondary
	}
}

func stateLabel(state core.ConnState) string {
	switch state {
	case core.StateConnected:
		return "已连接"
	case core.StateConnecting:
		return "连接中"
	case core.StateWaitingAuth:
		return "等待验证"
	case core.StateError:
		return "失败"
	default:
		return "已断开"
	}
}

func statusDetailText(st core.ConnStatus) string {
	switch st.State {
	case core.StateConnecting, core.StateWaitingAuth, core.StateError:
	default:
		return ""
	}
	d := strings.TrimSpace(st.Detail)
	if d == "" || d == stateLabel(st.State) {
		return ""
	}
	return d
}

// summarizeConnError maps verbose SSH/gomux/OpenSSH error text into a short, readable
// Chinese summary and extracts an actionable fix command (such as ssh-keygen -R) when present.
func summarizeConnError(raw string) (summary string, fixCmd string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}

	fixCmd = extractFixCommand(trimmed)
	low := strings.ToLower(trimmed)

	switch {
	case strings.Contains(low, "host key mismatch") ||
		strings.Contains(low, "remote host identification has changed") ||
		strings.Contains(low, "host key verification failed"):
		return "主机密钥不匹配", fixCmd
	case strings.Contains(low, "host key") && strings.Contains(low, "revoked"):
		return "主机密钥已吊销", fixCmd
	case strings.Contains(low, "host key rejected"):
		return "已拒绝主机密钥", fixCmd
	case strings.Contains(low, "私钥文件不存在") ||
		strings.Contains(low, "未找到可用 ssh 私钥") ||
		strings.Contains(low, "not accessible") ||
		strings.Contains(low, "no such identity"):
		return "密钥缺失", fixCmd
	case strings.Contains(low, "公钥文件") ||
		strings.Contains(low, ".ppk") ||
		strings.Contains(low, "私钥加载失败") ||
		strings.Contains(low, "私钥口令") ||
		(strings.Contains(low, "permissions") && strings.Contains(low, "too open")) ||
		strings.Contains(low, "invalid format"):
		return "密钥无效", fixCmd
	case strings.Contains(low, "拒绝公钥") ||
		strings.Contains(low, "均被服务端拒绝") ||
		strings.Contains(low, "permission denied (publickey)"):
		return "公钥被拒", fixCmd
	case strings.Contains(low, "unable to authenticate") ||
		strings.Contains(low, "permission denied") ||
		strings.Contains(low, "authentication failed") ||
		strings.Contains(low, "no interactive prompter"):
		return "认证失败", fixCmd
	case strings.Contains(low, "i/o timeout") ||
		strings.Contains(low, "timed out") ||
		strings.Contains(low, "deadline exceeded"):
		return "连接超时", fixCmd
	case strings.Contains(low, "connection refused"):
		return "连接被拒绝", fixCmd
	case strings.Contains(low, "no such host") ||
		strings.Contains(low, "could not resolve") ||
		strings.Contains(low, "name or service not known"):
		return "无法解析主机", fixCmd
	case strings.Contains(low, "network is unreachable") ||
		strings.Contains(low, "no route to host") ||
		strings.Contains(low, "host is down"):
		return "网络不可达", fixCmd
	case strings.Contains(low, "proxyjump") || strings.Contains(low, "proxycommand"):
		return "代理连接失败", fixCmd
	case strings.Contains(low, "connection reset") || strings.Contains(low, "unexpected eof"):
		return "连接被中断", fixCmd
	default:
		// Compact fallback: collapse newlines into spaces so single-line row stays clean.
		compact := strings.Join(strings.Fields(trimmed), " ")
		return compact, fixCmd
	}
}

func isKeyErrorSummary(summary string) bool {
	switch summary {
	case "密钥缺失", "密钥无效", "公钥被拒":
		return true
	default:
		return false
	}
}

func extractFixCommand(raw string) string {
	idx := strings.Index(raw, "ssh-keygen ")
	if idx < 0 {
		return ""
	}
	sub := raw[idx:]
	if nl := strings.IndexAny(sub, "\r\n)"); nl >= 0 {
		sub = sub[:nl]
	}
	sub = strings.TrimSpace(strings.TrimRight(sub, ";."))
	if !strings.Contains(sub, " -R ") {
		return ""
	}
	return sub
}

func terminalOptionName(opts []platform.TerminalOption, id string) string {
	for _, opt := range opts {
		if opt.ID == id {
			return opt.Name
		}
	}
	if len(opts) > 0 {
		return opts[0].Name
	}
	return "自动"
}

func terminalOptionID(opts []platform.TerminalOption, name string) string {
	for _, opt := range opts {
		if opt.Name == name {
			return opt.ID
		}
	}
	return platform.TerminalAuto
}

func matchHostQuery(hv core.HostView, q string) bool {
	if strings.Contains(strings.ToLower(hv.Host.Alias), q) {
		return true
	}
	if strings.Contains(strings.ToLower(displayHostTitle(hv.Host)), q) {
		return true
	}
	if strings.Contains(strings.ToLower(formatHostTarget(hv.Host)), q) {
		return true
	}
	return false
}
