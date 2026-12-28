package trayui

import (
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/core"
)

type pageMode uint8

const (
	pageMain pageMode = iota
	pageAdhoc
	pageSettings
)

var (
	// Semantic functional colors (Scheme A: Apple Control Center vibrancy).
	colorEmerald     = s.RGB(16, 185, 129)
	colorEmeraldText = s.LightDark(s.RGB(5, 150, 105), s.RGB(52, 211, 153))
	colorEmeraldSoft = s.LightDark(s.RGBA(16, 185, 129, 0.14), s.RGBA(16, 185, 129, 0.20))

	colorAmber     = s.RGB(245, 158, 11)
	colorAmberText = s.LightDark(s.RGB(217, 119, 6), s.RGB(251, 191, 36))
	colorAmberSoft = s.LightDark(s.RGBA(245, 158, 11, 0.15), s.RGBA(245, 158, 11, 0.20))

	colorRose     = s.RGB(244, 63, 94)
	colorRoseText = s.LightDark(s.RGB(225, 29, 72), s.RGB(251, 113, 133))
	colorRoseSoft = s.LightDark(s.RGBA(244, 63, 94, 0.12), s.RGBA(244, 63, 94, 0.18))

	// Adaptive glass & surface tokens.
	panelGlassBg    = s.LightDark(s.RGBA(250, 251, 254, 0.76), s.RGBA(28, 30, 36, 0.70))
	panelOpaqueBg   = s.LightDark(s.RGB(244, 246, 251), s.RGB(24, 26, 32))
	panelBezelColor = s.LightDark(s.RGBA(15, 23, 42, 0.10), s.RGBA(255, 255, 255, 0.14))
	panelTopSheen   = s.LightDark(s.RGBA(255, 255, 255, 0.85), s.RGBA(255, 255, 255, 0.10))

	groupBg       = s.LightDark(s.RGBA(255, 255, 255, 0.72), s.RGBA(255, 255, 255, 0.055))
	groupBorder   = s.LightDark(s.RGBA(15, 23, 42, 0.07), s.RGBA(255, 255, 255, 0.075))
	hairlineColor = s.LightDark(s.RGBA(15, 23, 42, 0.07), s.RGBA(255, 255, 255, 0.075))
	rowHoverBg    = s.LightDark(s.RGBA(15, 23, 42, 0.045), s.RGBA(255, 255, 255, 0.06))

	searchBg      = s.LightDark(s.RGBA(15, 23, 42, 0.06), s.RGBA(255, 255, 255, 0.08))
	searchFocusBg = s.LightDark(s.RGBA(255, 255, 255, 0.92), s.RGBA(255, 255, 255, 0.12))

	iconBtnHoverBg   = s.LightDark(s.RGBA(15, 23, 42, 0.07), s.RGBA(255, 255, 255, 0.10))
	iconBtnPressedBg = s.LightDark(s.RGBA(15, 23, 42, 0.12), s.RGBA(255, 255, 255, 0.15))

	subtlePillBg = s.LightDark(s.RGBA(15, 23, 42, 0.06), s.RGBA(255, 255, 255, 0.08))
	switchOffBg  = s.LightDark(s.RGBA(15, 23, 42, 0.18), s.RGBA(255, 255, 255, 0.20))
	ringCutoutBg = s.LightDark(s.RGB(255, 255, 255), s.RGB(34, 37, 45))

	textPrimary   = s.LightDark(s.RGB(17, 24, 39), s.RGB(244, 245, 247))
	textSecondary = s.LightDark(s.RGB(100, 116, 139), s.RGBA(244, 245, 247, 0.52))
	textTertiary  = s.LightDark(s.RGB(148, 163, 184), s.RGBA(244, 245, 247, 0.36))

	inputBg       = s.LightDark(s.RGBA(255, 255, 255, 0.88), s.RGBA(0, 0, 0, 0.28))
	inputBorder   = s.LightDark(s.RGBA(15, 23, 42, 0.11), s.RGBA(255, 255, 255, 0.11))
	dialogCardBg  = s.LightDark(s.RGB(255, 255, 255), s.RGB(32, 35, 43))
	dialogCardBdr = s.LightDark(s.RGBA(15, 23, 42, 0.12), s.RGBA(255, 255, 255, 0.15))
	codeBoxBg     = s.LightDark(s.RGB(248, 250, 252), s.RGBA(0, 0, 0, 0.35))

	ghostBtnBg      = s.LightDark(s.RGBA(15, 23, 42, 0.06), s.RGBA(255, 255, 255, 0.08))
	ghostBtnHoverBg = s.LightDark(s.RGBA(15, 23, 42, 0.10), s.RGBA(255, 255, 255, 0.14))

	monoFontFamily = platformMonoFont()

	headerRowStyle = s.Of(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Gap(6),
	)
	headerTitleStyle = s.Of(
		s.FontSize(14),
		s.FontWeight(s.Semibold),
		s.TextColor(textPrimary),
	)
	sectionLabelStyle = s.Of(
		s.FontSize(11),
		s.FontWeight(s.Medium),
		s.TextColor(textSecondary),
		s.PaddingLeft(4),
	)
	groupCardStyle = s.Of(
		s.Width(s.Fill),
		s.Radius(12),
		s.Background(groupBg),
		s.BorderWidth(1),
		s.BorderColor(groupBorder),
		s.Overflow(s.Clip),
	)
	iconBtnStyle = s.Of(
		s.Width(28),
		s.Height(28),
		s.Radius(8),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.TextColor(textSecondary),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(iconBtnHoverBg), s.TextColor(textPrimary)),
		s.Pressed(s.Background(iconBtnPressedBg)),
	)
	miniIconBtnStyle = s.Of(
		s.Width(24),
		s.Height(24),
		s.Radius(6),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.TextColor(textSecondary),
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
	light.Background = s.RGB(244, 246, 251)
	light.Focus = s.RGBA(16, 185, 129, 0.45)

	dark := ui.DarkTheme().WithAccent(colorEmerald)
	dark.Radius = 8
	dark.Background = s.RGB(24, 26, 32)
	dark.Focus = s.RGBA(52, 211, 153, 0.45)
	return light, dark
}

// View builds the reactive pure-Go MyGo Native UI tree for Scheme A (Apple Control Center Vibrancy).
func (a *App) View() {
	a.ensureInit()
	c := ui.Current()
	c.SetThemes(schemeAThemes())

	a.mu.Lock()
	initHosts := slices.Clone(a.latestHosts)
	initPrompt := a.currentPrompt
	hasOpenTerminal := a.cfg.OpenTerminal != nil
	isWin := a.cfg.IsWindows
	a.mu.Unlock()

	hostsSig := ui.NewSignalFunc(initHosts, nil)
	promptSig := ui.NewSignal[*promptView](initPrompt)
	modeSig := ui.NewSignal(pageMain)
	searchSig := ui.NewSignal("")

	adhocSpecSig := ui.NewSignal("")
	adhocErrSig := ui.NewSignal("")

	totpAliasSig := ui.NewSignal("")
	totpSecretSig := ui.NewSignal("")
	settingsMsgSig := ui.NewSignal("")

	sess := &uiSession{
		ctx:       c,
		hostsSig:  hostsSig,
		promptSig: promptSig,
	}
	a.registerSession(sess)
	ui.OnCleanup(func() {
		a.unregisterSession(sess)
	})

	connectedCount := ui.NewMemo(func() int {
		return countConnected(hostsSig.Get())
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

	// If an interactive auth dialog is dismissed via Escape or outside click, cancel that queued request.
	ui.Watch(promptSig.Get, func(cur, prev *promptView) {
		if cur == nil && prev != nil {
			a.resolvePrompt(prev.id, core.AuthResponse{Approved: false}, nil)
		}
	})

	// Window-level shortcuts (automatically suspended while modal auth dialog is open).
	ui.Shortcut(0, ui.KeyEscape, func() {
		if modeSig.Peek() != pageMain {
			modeSig.Set(pageMain)
			return
		}
		if searchSig.Peek() != "" {
			searchSig.Set("")
			return
		}
		a.hidePopover()
	})
	ui.Shortcut(ui.Cmd, ui.KeyW, a.hidePopover)
	ui.Shortcut(ui.Cmd, ui.KeyQ, a.quit)

	vibrancy := c.Vibrancy()
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Padding(14),
		s.Gap(10),
		s.Radius(14),
		s.BorderWidth(1),
		s.BorderColor(panelBezelColor),
		s.Shadow(s.BoxShadow{Y: 1, Color: panelTopSheen, Inset: true}),
		s.Background(func() s.Color {
			if vibrancy.Get() {
				return panelGlassBg
			}
			return panelOpaqueBg
		}),
	).Children(func() {
		ui.DynamicOn(modeSig.Get, func(mode pageMode) {
			switch mode {
			case pageAdhoc:
				a.renderAdhocView(modeSig, adhocSpecSig, adhocErrSig)
			case pageSettings:
				a.renderSettingsView(c, modeSig, totpAliasSig, totpSecretSig, settingsMsgSig, isWin)
			default:
				a.renderMainView(c, modeSig, searchSig, hostsSig, filteredHosts, activeHosts, idleHosts, connectedCount, adhocErrSig, settingsMsgSig, hasOpenTerminal)
			}
		})
	})

	// Interactive authentication modal overlay.
	ui.DialogFor(promptSig, func(p *promptView, panel ui.Element) {
		a.renderAuthDialog(p, panel)
	})
}

func (a *App) renderMainView(
	c *ui.Context,
	modeSig *ui.Signal[pageMode],
	searchSig *ui.Signal[string],
	hostsSig *ui.Signal[[]core.HostView],
	filteredHosts *ui.Memo[[]core.HostView],
	activeHosts *ui.Memo[[]core.HostView],
	idleHosts *ui.Memo[[]core.HostView],
	connectedCount *ui.Memo[int],
	adhocErrSig *ui.Signal[string],
	settingsMsgSig *ui.Signal[string],
	hasOpenTerminal bool,
) {
	// Header: "SSH 复用" + compact numeric pill + 3 vector icon buttons.
	ui.Row().Style(headerRowStyle).Children(func() {
		ui.Text("SSH 复用").Style(headerTitleStyle)

		ui.Box().Style(
			s.Padding(2, 7),
			s.Radius(999),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Background(func() s.Color {
				if connectedCount.Get() > 0 {
					return colorEmeraldSoft
				}
				return subtlePillBg
			}),
		).Children(func() {
			ui.Text(func() string {
				return strconv.Itoa(connectedCount.Get())
			}).Style(
				s.FontSize(11),
				s.FontWeight(s.Semibold),
				s.Font(monoFontFamily),
				s.FontFeatures("tnum"),
				s.TextColor(func() s.Color {
					if connectedCount.Get() > 0 {
						return colorEmeraldText
					}
					return textSecondary
				}),
			)
		})

		ui.Spacer()

		iconActionButton(svgPlus, "临时", func() {
			adhocErrSig.Set("")
			modeSig.Set(pageAdhoc)
		})
		iconActionButton(svgRefresh, "刷新", func() {
			a.triggerRefresh()
		})
		iconActionButton(svgSettings, "设置", func() {
			settingsMsgSig.Set("")
			modeSig.Set(pageSettings)
		})
	})

	// Soft pill search field.
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Height(32),
		s.Padding(0, 10),
		s.Radius(8),
		s.Align(s.Center),
		s.Gap(6),
		s.Background(searchBg),
		s.BorderWidth(1),
		s.BorderColor(s.Transparent),
		s.FocusWithin(s.Background(searchFocusBg), s.BorderColor(s.RGBA(16, 185, 129, 0.45))),
	).Children(func() {
		ui.Icon(svgSearch).Style(s.Width(13), s.Height(13), s.TextColor(textSecondary), s.NoShrink(true))
		ui.TextInputBase(searchSig).
			Placeholder("搜索").
			Label("搜索").
			Style(
				s.Grow(1),
				s.FontSize(12),
				s.TextColor(textPrimary),
			)
		ui.Show(func() bool {
			return searchSig.Get() != ""
		}, func() {
			ui.Box().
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
				).
				OnClick(func() { searchSig.Set("") }).
				Children(func() {
					ui.Icon(svgClose).Style(s.Width(10), s.Height(10))
				})
		})
	})

	// Grouped scrollable host list.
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
			ui.Column().Style(s.Width(s.Fill), s.Gap(10)).Children(func() {
				ui.Show(func() bool {
					return len(activeHosts.Get()) > 0
				}, func() {
					ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
						ui.Text("已连").Style(sectionLabelStyle)
						ui.Column().
							Style(groupCardStyle).
							Dividers(s.Rule{Width: 1, Color: hairlineColor}).
							Children(func() {
								ui.For(activeHosts, func(hv core.HostView) string {
									return hv.Host.Alias
								}, func(hv core.HostView) {
									a.renderHostRow(c, hv, hasOpenTerminal)
								})
							})
					})
				})

				ui.Show(func() bool {
					return len(idleHosts.Get()) > 0
				}, func() {
					ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
						ui.Text("主机").Style(sectionLabelStyle)
						ui.Column().
							Style(groupCardStyle).
							Dividers(s.Rule{Width: 1, Color: hairlineColor}).
							Children(func() {
								ui.For(idleHosts, func(hv core.HostView) string {
									return hv.Host.Alias
								}, func(hv core.HostView) {
									a.renderHostRow(c, hv, hasOpenTerminal)
								})
							})
					})
				})
			})
		})
	})

	// Minimal footer bar.
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.PaddingTop(8),
		s.BorderWidth(1, 0, 0, 0),
		s.BorderColor(hairlineColor),
	).Children(func() {
		footerTextButton("全部断开", textPrimary, func() {
			a.triggerDisconnectAll()
		})
		footerTextButton("退出", colorRoseText, func() {
			a.quit()
		})
	})
}

func (a *App) renderHostRow(c *ui.Context, hv core.HostView, hasOpenTerminal bool) {
	alias := hv.Host.Alias
	state := hv.Status.State
	isConn := state == core.StateConnected
	isWait := state == core.StateConnecting || state == core.StateWaitingAuth
	isActive := isConn || isWait
	isErr := state == core.StateError
	hasSavedCreds := hv.HasSavedPass || hv.HasSavedTOTP || hv.HasSavedKeyPass
	isAdhoc := hv.Host.Source == "adhoc"
	authURL := hv.Status.AuthURL

	badgeBg, badgeFg := hostBadgeColors(state)
	detail := statusDetailText(hv.Status)
	subText := formatHostTarget(hv.Host)
	subColor := textSecondary
	if isErr && detail != "" {
		subText = detail
		subColor = colorRoseText
	} else if isWait && detail != "" {
		subText = detail
		subColor = colorAmberText
	}

	ui.Row().
		Group().
		Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Padding(8, 10),
			s.Gap(10),
			s.Hover(s.Background(rowHoverBg)),
		).
		Children(func() {
			// Left 28x28 circular icon badge + live corner dot ring.
			ui.Box().Style(
				s.Width(28),
				s.Height(28),
				s.Radius(999),
				s.NoShrink(true),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(badgeBg),
			).Children(func() {
				ui.Icon(svgServer).Style(s.Width(14), s.Height(14), s.TextColor(badgeFg))
				if isConn || isWait {
					dotColor := colorEmerald
					if isWait {
						dotColor = colorAmber
					}
					ui.Box().Style(
						s.Position(s.Absolute),
						s.Right(-1),
						s.Bottom(-1),
						s.Width(9),
						s.Height(9),
						s.Radius(999),
						s.Background(dotColor),
						s.BorderWidth(2),
						s.BorderColor(ringCutoutBg),
					)
				}
			})

			// Middle column: alias + micro indicators on row 1, monospace target/error on row 2.
			ui.Column().Style(s.Grow(1), s.Overflow(s.ClipX), s.Gap(2)).Children(func() {
				ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(5)).Children(func() {
					ui.Text(alias).Style(
						s.FontSize(13),
						s.FontWeight(s.Medium),
						s.TextColor(textPrimary),
						s.SingleLine(true),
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
				})
				ui.Text(subText).Style(
					s.FontSize(11),
					s.Font(monoFontFamily),
					s.FontFeatures("tnum"),
					s.TextColor(subColor),
					s.SingleLine(true),
				)
			})

			// SSO browser URL link stays immediately visible when active.
			if authURL != "" {
				ui.Box().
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
					).
					OnClick(func() { a.openExternalURL(c, authURL) }).
					Children(func() {
						ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(3)).Children(func() {
							ui.Icon(svgLink).Style(s.Width(11), s.Height(11))
							ui.Text("打开链接").Style(s.FontSize(11), s.FontWeight(s.Medium))
						})
					})
			}

			// Hover-revealed secondary icon actions (hidden at rest for clean macOS Control Center density).
			if hasOpenTerminal || hasSavedCreds || isAdhoc {
				ui.Row().Style(
					s.Direction(s.Horizontal),
					s.Align(s.Center),
					s.Gap(2),
					s.NoShrink(true),
					s.Opacity(0),
					s.GroupHover(s.Opacity(1)),
					s.GroupFocusWithin(s.Opacity(1)),
				).Children(func() {
					if hasOpenTerminal {
						miniIconActionButton(svgTerminal, "终端", func() {
							a.triggerOpenTerminal(alias)
						})
					}
					if hasSavedCreds {
						miniIconActionButton(svgKey, "清凭据", func() {
							a.triggerClearCredentials(alias)
						})
					}
					if isAdhoc {
						miniIconActionButton(svgClose, "移除", func() {
							a.triggerRemoveAdhoc(alias)
						})
					}
				})
			}

			// Right native macOS-style sliding pill switch.
			renderHostSwitch(state, func() {
				if isActive {
					a.triggerDisconnect(alias)
				} else {
					a.triggerConnect(alias)
				}
			})
		})
}

func renderHostSwitch(state core.ConnState, onToggle func()) {
	isConn := state == core.StateConnected
	isWait := state == core.StateConnecting || state == core.StateWaitingAuth

	trackBg := switchOffBg
	knobLeft := float32(2)
	label := "连接"
	if isConn {
		trackBg = colorEmerald
		knobLeft = 16
		label = "断开"
	} else if isWait {
		trackBg = colorAmber
		knobLeft = 9
		label = "断开"
	}

	ui.Box().
		Focusable().
		Role(ui.RoleSwitch).
		Label(label).
		Tooltip(label).
		Style(
			s.Width(34),
			s.Height(20),
			s.Radius(999),
			s.NoShrink(true),
			s.Background(trackBg),
			s.Cursor(s.CursorPointer),
		).
		OnClick(onToggle).
		Children(func() {
			ui.Box().Style(
				s.Position(s.Absolute),
				s.Top(2),
				s.Left(knobLeft),
				s.Width(16),
				s.Height(16),
				s.Radius(999),
				s.Background(s.RGB(255, 255, 255)),
				s.Shadow(s.BoxShadow{Y: 1, Blur: 3, Color: s.RGBA(0, 0, 0, 0.28)}),
			)
		})
}

func (a *App) renderAdhocView(
	modeSig *ui.Signal[pageMode],
	adhocSpecSig *ui.Signal[string],
	adhocErrSig *ui.Signal[string],
) {
	back := func() {
		adhocErrSig.Set("")
		modeSig.Set(pageMain)
	}
	submit := func() {
		spec := strings.TrimSpace(adhocSpecSig.Peek())
		if err := a.addAdhocAndConnect(spec); err != nil {
			adhocErrSig.Set(err.Error())
			return
		}
		adhocSpecSig.Set("")
		adhocErrSig.Set("")
		modeSig.Set(pageMain)
	}

	// Sub-page header with back chevron.
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.PaddingBottom(10),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(hairlineColor),
	).Children(func() {
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
			miniIconActionButton(svgBack, "返回", back)
			ui.Text("临时连接").Style(headerTitleStyle)
		})
		ui.Text("SSH").Style(s.FontSize(11), s.Font(monoFontFamily), s.TextColor(textSecondary))
	})

	ui.Column().Style(s.Width(s.Fill), s.PaddingTop(6), s.Gap(10)).Children(func() {
		ui.Text("地址").Style(sectionLabelStyle)
		ui.Row().Style(fieldBoxStyle).Children(func() {
			inp := ui.TextInputBase(adhocSpecSig).
				Placeholder("user@host:22").
				OnSubmit(submit).
				Label("主机").
				Style(s.Grow(1), s.FontSize(12), s.Font(monoFontFamily), s.TextColor(textPrimary))
			inp.Focus()
		})

		ui.Show(func() bool {
			return adhocErrSig.Get() != ""
		}, func() {
			ui.Text(adhocErrSig).Style(s.FontSize(11), s.TextColor(colorRoseText))
		})

		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Justify(s.End), s.Gap(8), s.PaddingTop(4)).Children(func() {
			actionButton("取消", secondaryActionBtnStyle, back)
			actionButton("连接", primaryActionBtnStyle, submit)
		})
	})
}

func (a *App) renderSettingsView(
	c *ui.Context,
	modeSig *ui.Signal[pageMode],
	totpAliasSig *ui.Signal[string],
	totpSecretSig *ui.Signal[string],
	settingsMsgSig *ui.Signal[string],
	isWin bool,
) {
	back := func() {
		settingsMsgSig.Set("")
		modeSig.Set(pageMain)
	}
	saveTOTP := func() {
		alias := strings.TrimSpace(totpAliasSig.Peek())
		secret := strings.TrimSpace(totpSecretSig.Peek())
		if alias == "" || secret == "" {
			settingsMsgSig.Set("缺少参数")
			return
		}
		if err := a.saveTOTPSecret(alias, secret); err != nil {
			settingsMsgSig.Set(err.Error())
			return
		}
		totpSecretSig.Set("")
		settingsMsgSig.Set("已保存")
	}

	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.PaddingBottom(10),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(hairlineColor),
	).Children(func() {
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
			miniIconActionButton(svgBack, "返回", back)
			ui.Text("设置").Style(headerTitleStyle)
		})
	})

	// TOTP section inside frosted group card.
	ui.Column().Style(groupCardStyle, s.Padding(12), s.Gap(8)).Children(func() {
		ui.Text("动态码").Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(textSecondary))
		ui.Row().Style(fieldBoxStyle, s.Height(32)).Children(func() {
			ui.TextInputBase(totpAliasSig).
				Placeholder("主机").
				Label("主机").
				Style(s.Grow(1), s.FontSize(12), s.TextColor(textPrimary))
		})
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Gap(6)).Children(func() {
			ui.Row().Style(fieldBoxStyle, s.Grow(1), s.Height(32)).Children(func() {
				ui.TextInputBase(totpSecretSig).
					Placeholder("otpauth://").
					OnSubmit(saveTOTP).
					Label("密钥").
					Style(s.Grow(1), s.FontSize(12), s.Font(monoFontFamily), s.TextColor(textPrimary))
			})
			actionButton("保存", s.Of(primaryActionBtnStyle, s.Height(32), s.NoShrink(true)), saveTOTP)
		})
	})

	// Windows-only AI rule & PowerShell 7 integration cards (macOS uses native OpenSSH ControlMaster directly).
	if isWin {
		ui.Row().Style(groupCardStyle, s.Direction(s.Horizontal), s.Padding(10, 12), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
			ui.Text("AI 规则").Style(s.FontSize(12), s.FontWeight(s.Medium), s.TextColor(textPrimary))
			actionButton("复制规则", s.Of(secondaryActionBtnStyle, s.Height(28), s.Padding(0, 10)), func() {
				if snippet := a.aiRuleSnippet(); snippet != "" {
					a.copyText(c, snippet)
					settingsMsgSig.Set("已复制")
				}
			})
		})

		ui.Row().Style(groupCardStyle, s.Direction(s.Horizontal), s.Padding(10, 12), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
			ui.Text("PS7").Style(s.FontSize(12), s.FontWeight(s.Medium), s.TextColor(textPrimary))
			ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
				actionButton("复制脚本", s.Of(secondaryActionBtnStyle, s.Height(28), s.Padding(0, 10)), func() {
					a.copyText(c, a.ps7Snippet())
					settingsMsgSig.Set("已复制")
				})
				actionButton("安装脚本", s.Of(secondaryActionBtnStyle, s.Height(28), s.Padding(0, 10)), func() {
					if _, err := a.installPS7(); err != nil {
						settingsMsgSig.Set(err.Error())
						return
					}
					settingsMsgSig.Set("已安装")
				})
			})
		})
	}

	ui.Show(func() bool {
		return settingsMsgSig.Get() != ""
	}, func() {
		ui.Text(settingsMsgSig).Style(s.FontSize(11), s.TextColor(colorEmeraldText), s.PaddingLeft(4))
	})

	ui.Spacer()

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
		actionButton("退出", s.Of(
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
		), func() {
			a.quit()
		})
	})
}

func (a *App) renderAuthDialog(p *promptView, panel ui.Element) {
	req := p.req
	title := authKindTitle(req.Kind)
	isHostKey := req.Kind == core.AuthHostKeyConfirm

	panel.Label(title).Style(
		s.Width(324),
		s.MinWidth(260),
		s.MaxWidth(336),
		s.Padding(16),
		s.Gap(12),
		s.Radius(12),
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
			btn := actionButton("信任", primaryActionBtnStyle, approve)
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
			actionButton("确认", primaryActionBtnStyle, submit)
		})
	})
}

func iconActionButton(svg *ui.SVG, label string, onClick func()) ui.Element {
	return ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(label).
		Tooltip(label).
		Style(iconBtnStyle).
		OnClick(onClick).
		Children(func() {
			ui.Icon(svg).Style(s.Width(14), s.Height(14))
		})
}

func miniIconActionButton(svg *ui.SVG, label string, onClick func()) ui.Element {
	return ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(label).
		Tooltip(label).
		Style(miniIconBtnStyle).
		OnClick(onClick).
		Children(func() {
			ui.Icon(svg).Style(s.Width(13), s.Height(13))
		})
}

func actionButton(label string, style s.Attr, onClick func()) ui.Element {
	return ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(label).
		Style(style).
		OnClick(onClick).
		Children(func() {
			ui.Text(label).Style(s.NoWrap(true))
		})
}

func footerTextButton(label string, hoverColor s.Color, onClick func()) ui.Element {
	return ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(label).
		Style(
			s.Padding(3, 6),
			s.Radius(6),
			s.FontSize(12),
			s.TextColor(textSecondary),
			s.Cursor(s.CursorPointer),
			s.Hover(s.Background(iconBtnHoverBg), s.TextColor(hoverColor)),
		).
		OnClick(onClick).
		Children(func() {
			ui.Text(label)
		})
}

func isActiveState(state core.ConnState) bool {
	return state == core.StateConnected || state == core.StateConnecting || state == core.StateWaitingAuth
}

func hostBadgeColors(state core.ConnState) (bg, fg s.Color) {
	switch state {
	case core.StateConnected:
		return colorEmeraldSoft, colorEmeraldText
	case core.StateConnecting, core.StateWaitingAuth:
		return colorAmberSoft, colorAmberText
	case core.StateError:
		return colorRoseSoft, colorRoseText
	default:
		return subtlePillBg, textSecondary
	}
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
		return "已连"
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

func formatHostTarget(h core.HostEntry) string {
	target := h.EffectiveHostName()
	if h.User != "" {
		target = h.User + "@" + target
	}
	return fmt.Sprintf("%s:%d", target, h.EffectivePort())
}

func matchHostQuery(hv core.HostView, q string) bool {
	if strings.Contains(strings.ToLower(hv.Host.Alias), q) {
		return true
	}
	if strings.Contains(strings.ToLower(formatHostTarget(hv.Host)), q) {
		return true
	}
	return false
}
