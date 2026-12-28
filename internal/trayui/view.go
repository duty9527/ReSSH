package trayui

import (
	"fmt"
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
	colorEmerald = s.RGB(16, 185, 129)
	colorAmber   = s.RGB(245, 158, 11)
	colorRed     = s.RGB(239, 68, 68)
	colorMuted   = s.RGBA(148, 163, 184, 0.55)

	rootStyle = s.Of(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Padding(12),
		s.Gap(10),
	)
	headerRowStyle = s.Of(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Gap(6),
	)
	headerTitleStyle = s.Of(
		s.FontSize(15),
		s.FontWeight(s.Bold),
	)
	compactBtnStyle = s.Of(
		s.Padding(4, 9),
		s.FontSize(12),
		s.Radius(6),
	)
	tinyBtnStyle = s.Of(
		s.Padding(3, 8),
		s.FontSize(11),
		s.Radius(5),
	)
	cardStyle = s.Of(
		s.Width(s.Fill),
		s.Padding(10, 12),
		s.Radius(8),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Gap(6),
	)
	sectionLabelStyle = s.Of(
		s.FontSize(12),
		s.FontWeight(s.Semibold),
		s.TextColor(s.Palette.TextMuted),
	)
)

// View builds the reactive pure-Go MyGo Native UI tree for the popover window and ui.NewTester.
func (a *App) View() {
	a.ensureInit()
	c := ui.Current()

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
		a.hidePopover()
	})
	ui.Shortcut(ui.Cmd, ui.KeyW, a.hidePopover)
	ui.Shortcut(ui.Cmd, ui.KeyQ, a.quit)

	ui.Column().Style(rootStyle).Children(func() {
		ui.DynamicOn(modeSig.Get, func(mode pageMode) {
			switch mode {
			case pageAdhoc:
				a.renderAdhocView(modeSig, adhocSpecSig, adhocErrSig)
			case pageSettings:
				a.renderSettingsView(c, modeSig, totpAliasSig, totpSecretSig, settingsMsgSig, isWin)
			default:
				a.renderMainView(c, modeSig, searchSig, hostsSig, filteredHosts, connectedCount, adhocErrSig, settingsMsgSig, hasOpenTerminal)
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
	connectedCount *ui.Memo[int],
	adhocErrSig *ui.Signal[string],
	settingsMsgSig *ui.Signal[string],
	hasOpenTerminal bool,
) {
	// Header: title "SSH 复用", connected count badge, compact buttons "临时", "刷新", "设置".
	ui.Row().Style(headerRowStyle).Children(func() {
		ui.Text("SSH 复用").Style(headerTitleStyle)
		ui.Badge(func() string {
			return strconv.Itoa(connectedCount.Get())
		}).Style(s.Dynamic(func() s.Attr {
			if connectedCount.Get() > 0 {
				return s.Of(
					s.Background(s.RGBA(16, 185, 129, 0.18)),
					s.TextColor(colorEmerald),
					s.FontWeight(s.Bold),
				)
			}
			return s.Of(s.TextColor(s.Palette.TextMuted))
		}))
		ui.Spacer()
		ui.Button("临时").Style(compactBtnStyle).OnClick(func() {
			adhocErrSig.Set("")
			modeSig.Set(pageAdhoc)
		})
		ui.Button("刷新").Style(compactBtnStyle).OnClick(func() {
			a.triggerRefresh()
		})
		ui.Button("设置").Style(compactBtnStyle).OnClick(func() {
			settingsMsgSig.Set("")
			modeSig.Set(pageSettings)
		})
	})

	// Search bar.
	ui.SearchField(searchSig).
		Placeholder("搜索").
		Label("搜索").
		Style(s.Width(s.Fill))

	// Scrollable host list or compact empty state.
	ui.Show(func() bool {
		return len(filteredHosts.Get()) == 0
	}, func() {
		ui.Box().Style(s.Grow(1), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
			ui.Text(func() string {
				if len(hostsSig.Get()) == 0 {
					return "暂无主机"
				}
				return "无匹配项"
			}).Style(s.FontSize(13), s.TextColor(s.Palette.TextMuted))
		})
	}, func() {
		ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill), s.Gap(8)).Children(func() {
			ui.For(filteredHosts, func(hv core.HostView) string {
				return hv.Host.Alias
			}, func(hv core.HostView) {
				a.renderHostRow(c, hv, hasOpenTerminal)
			})
		})
	})
}

func (a *App) renderHostRow(c *ui.Context, hv core.HostView, hasOpenTerminal bool) {
	alias := hv.Host.Alias
	state := hv.Status.State
	isActive := state == core.StateConnected || state == core.StateConnecting || state == core.StateWaitingAuth
	hasSavedCreds := hv.HasSavedPass || hv.HasSavedTOTP || hv.HasSavedKeyPass
	isAdhoc := hv.Host.Source == "adhoc"
	authURL := hv.Status.AuthURL

	ui.Column().Style(cardStyle).Children(func() {
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Gap(10)).Children(func() {
			// Status dot
			ui.Box().Style(
				s.Width(8),
				s.Height(8),
				s.Radius(999),
				s.NoShrink(true),
				s.Background(statusDotColor(state)),
			)

			// Alias + user@host:port + optional detail
			ui.Column().Style(s.Grow(1), s.Overflow(s.ClipX), s.Gap(2)).Children(func() {
				ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
					ui.Text(alias).Style(
						s.FontSize(13),
						s.FontWeight(s.Semibold),
						s.SingleLine(true),
					)
					ui.Text(stateLabel(state)).Style(
						s.FontSize(11),
						s.TextColor(stateTextColor(state)),
						s.NoShrink(true),
					)
				})
				ui.Text(formatHostTarget(hv.Host)).Style(
					s.FontSize(11),
					s.TextColor(s.Palette.TextMuted),
					s.SingleLine(true),
				)
				if detail := statusDetailText(hv.Status); detail != "" {
					ui.Text(detail).Style(
						s.FontSize(11),
						s.TextColor(stateTextColor(state)),
						s.MaxLines(2),
					)
				}
			})

			// Primary connect / disconnect toggle
			if isActive {
				ui.Button("断开").Style(compactBtnStyle, s.NoShrink(true)).OnClick(func() {
					a.triggerDisconnect(alias)
				})
			} else {
				ui.PrimaryButton("连接").Style(compactBtnStyle, s.NoShrink(true)).OnClick(func() {
					a.triggerConnect(alias)
				})
			}
		})

		// Compact secondary actions row
		if hasOpenTerminal || authURL != "" || hasSavedCreds || isAdhoc {
			ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
				if hasOpenTerminal {
					ui.Button("终端").Style(tinyBtnStyle).OnClick(func() {
						a.triggerOpenTerminal(alias)
					})
				}
				if authURL != "" {
					ui.Button("打开链接").Style(tinyBtnStyle).OnClick(func() {
						a.openExternalURL(c, authURL)
					})
				}
				if hasSavedCreds {
					ui.Button("清凭据").Style(tinyBtnStyle).OnClick(func() {
						a.triggerClearCredentials(alias)
					})
				}
				if isAdhoc {
					ui.Button("移除").Style(tinyBtnStyle).OnClick(func() {
						a.triggerRemoveAdhoc(alias)
					})
				}
			})
		}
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

	ui.Row().Style(headerRowStyle).Children(func() {
		ui.Text("临时").Style(headerTitleStyle)
	})

	ui.Column().Style(cardStyle, s.Gap(10)).Children(func() {
		inp := ui.TextInput(adhocSpecSig).
			Placeholder("user@host:22").
			OnSubmit(submit).
			Label("主机").
			Style(s.Width(s.Fill))
		inp.Focus()

		ui.Show(func() bool {
			return adhocErrSig.Get() != ""
		}, func() {
			ui.Text(adhocErrSig).Style(s.FontSize(12), s.TextColor(s.Palette.Danger))
		})

		ui.Row().Style(s.Direction(s.Horizontal), s.Justify(s.End), s.Gap(8)).Children(func() {
			ui.Button("返回").Style(compactBtnStyle).OnClick(back)
			ui.PrimaryButton("连接").Style(compactBtnStyle).OnClick(submit)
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

	ui.Row().Style(headerRowStyle).Children(func() {
		ui.Text("设置").Style(headerTitleStyle)
		ui.Spacer()
		ui.Button("返回").Style(compactBtnStyle).OnClick(func() {
			settingsMsgSig.Set("")
			modeSig.Set(pageMain)
		})
	})

	// TOTP credential binding section
	ui.Column().Style(cardStyle, s.Gap(8)).Children(func() {
		ui.Text("验证码").Style(sectionLabelStyle)
		ui.TextInput(totpAliasSig).
			Placeholder("主机").
			Label("主机").
			Style(s.Width(s.Fill))
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Gap(8)).Children(func() {
			ui.TextInput(totpSecretSig).
				Placeholder("otpauth://").
				OnSubmit(saveTOTP).
				Label("密钥").
				Style(s.Grow(1))
			ui.PrimaryButton("保存").Style(compactBtnStyle, s.NoShrink(true)).OnClick(saveTOTP)
		})
	})

	// PowerShell 7 integration section
	ui.Column().Style(cardStyle, s.Gap(8)).Children(func() {
		ui.Text("PS7").Style(sectionLabelStyle)
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(8)).Children(func() {
			ui.Button("复制脚本").Style(compactBtnStyle).OnClick(func() {
				a.copyText(c, a.ps7Snippet())
				settingsMsgSig.Set("已复制")
			})
			if isWin {
				ui.Button("安装脚本").Style(compactBtnStyle).OnClick(func() {
					if _, err := a.installPS7(); err != nil {
						settingsMsgSig.Set(err.Error())
						return
					}
					settingsMsgSig.Set("已安装")
				})
			}
		})
	})

	ui.Show(func() bool {
		return settingsMsgSig.Get() != ""
	}, func() {
		ui.Text(settingsMsgSig).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
	})

	ui.Spacer()
	ui.Divider()

	// Footer: "全部断开" + "退出"
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
		ui.Button("全部断开").Style(compactBtnStyle).OnClick(func() {
			a.triggerDisconnectAll()
		})
		ui.Button("退出").Style(compactBtnStyle).OnClick(func() {
			a.quit()
		})
	})
}

func (a *App) renderAuthDialog(p *promptView, panel ui.Element) {
	req := p.req
	title := authKindTitle(req.Kind)

	panel.Label(title).Style(
		s.Width(340),
		s.MinWidth(240),
		s.MaxWidth(356),
		s.Padding(16),
		s.Gap(10),
		s.Radius(10),
	)

	cancel := func() {
		a.resolvePrompt(p.id, core.AuthResponse{Approved: false}, nil)
	}

	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Text(title).Style(s.FontSize(14), s.FontWeight(s.Bold))
		if req.HostAlias != "" {
			ui.Text(req.HostAlias).Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		}
	})

	if req.Prompt != "" {
		ui.Text(req.Prompt).
			Selectable().
			Style(s.FontSize(12), s.TextColor(s.Palette.Text), s.BreakAll(true), s.MaxLines(6))
	}

	if req.Kind == core.AuthHostKeyConfirm {
		approve := func() {
			a.resolvePrompt(p.id, core.AuthResponse{Approved: true}, nil)
		}
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
			ui.Button("取消").Style(compactBtnStyle).OnClick(cancel)
			btn := ui.PrimaryButton("信任").Style(compactBtnStyle).OnClick(approve)
			btn.Focus()
		})
		return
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

	inp := ui.TextInput(valSig).
		Password(!req.Echo).
		OnSubmit(submit).
		Label(title).
		Style(s.Width(s.Fill))
	inp.Focus()

	if req.AllowSave {
		ui.Checkbox(rememberSig, "记住凭据")
	}

	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Justify(s.End), s.Gap(8)).Children(func() {
		ui.Button("取消").Style(compactBtnStyle).OnClick(cancel)
		ui.PrimaryButton("确认").Style(compactBtnStyle).OnClick(submit)
	})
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

func statusDotColor(state core.ConnState) s.Color {
	switch state {
	case core.StateConnected:
		return colorEmerald
	case core.StateConnecting, core.StateWaitingAuth:
		return colorAmber
	case core.StateError:
		return colorRed
	default:
		return colorMuted
	}
}

func stateTextColor(state core.ConnState) s.Color {
	switch state {
	case core.StateConnected:
		return colorEmerald
	case core.StateConnecting, core.StateWaitingAuth:
		return colorAmber
	case core.StateError:
		return s.Palette.Danger
	default:
		return s.Palette.TextMuted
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
