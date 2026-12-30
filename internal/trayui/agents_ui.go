package trayui

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/ipc"
	"ssh-continue/skills"
)

type agentPreviewDialogView struct {
	Title   string
	Version string
	Content string
}

type agentDetailDialogView struct {
	Status       ipc.AgentStatus
	Dir          string
	RuleSnippet  string
	SkillSnippet string
}

type agentDoctorDialogView struct {
	Report ipc.AgentDoctorReport
}

type agentDialogControllers struct {
	previewSig *ui.Signal[*agentPreviewDialogView]
	detailSig  *ui.Signal[*agentDetailDialogView]
	doctorSig  *ui.Signal[*agentDoctorDialogView]
}

func newAgentDialogControllers() *agentDialogControllers {
	return &agentDialogControllers{
		previewSig: ui.NewSignal[*agentPreviewDialogView](nil),
		detailSig:  ui.NewSignal[*agentDetailDialogView](nil),
		doctorSig:  ui.NewSignal[*agentDoctorDialogView](nil),
	}
}

func (d *agentDialogControllers) hasOpen() bool {
	return d.previewSig.Get() != nil || d.detailSig.Get() != nil || d.doctorSig.Get() != nil
}

func (d *agentDialogControllers) closeAll() {
	if d.previewSig.Peek() != nil {
		d.previewSig.Set(nil)
	}
	if d.detailSig.Peek() != nil {
		d.detailSig.Set(nil)
	}
	if d.doctorSig.Peek() != nil {
		d.doctorSig.Set(nil)
	}
}

func (d *agentDialogControllers) openRulePreview(a *App) {
	d.closeAll()
	d.previewSig.Set(&agentPreviewDialogView{
		Title:   "通用规则",
		Version: "v" + skills.RuleVersion,
		Content: a.aiRuleSnippet(),
	})
}

func (d *agentDialogControllers) openSkillPreview(a *App) {
	d.closeAll()
	d.previewSig.Set(&agentPreviewDialogView{
		Title:   "ReSSH Skill",
		Version: "v" + skills.SkillVersion,
		Content: a.aiSkillContent(),
	})
}

func (d *agentDialogControllers) openAgentDetail(a *App, st ipc.AgentStatus) {
	d.closeAll()
	d.detailSig.Set(&agentDetailDialogView{
		Status:       st,
		Dir:          agentDirectoryPath(st),
		RuleSnippet:  a.formatAgentRule(st.ID),
		SkillSnippet: a.aiSkillContent(),
	})
}

func (d *agentDialogControllers) openDoctor(a *App) {
	d.closeAll()
	d.doctorSig.Set(&agentDoctorDialogView{
		Report: a.runAgentDoctor(),
	})
}

// effectiveAgentState returns the canonical 7-state AgentConfigState,
// falling back cleanly to legacy Detected/Configured/Outdated booleans for compatibility.
func effectiveAgentState(st ipc.AgentStatus) ipc.AgentConfigState {
	if st.State != "" {
		return st.State
	}
	switch {
	case st.Error != "":
		return ipc.AgentStateError
	case st.ConflictReason != "":
		return ipc.AgentStateConflict
	case st.Outdated:
		return ipc.AgentStateOutdated
	case st.Configured && st.NeedsRestart:
		return ipc.AgentStateNeedsRestart
	case st.Configured:
		return ipc.AgentStateConfigured
	default:
		return ipc.AgentStateNotConfigured
	}
}

func isAgentInstalled(st ipc.AgentStatus) bool {
	if st.Detected || st.Configured || st.Outdated || st.LegacyDetected {
		return true
	}
	return effectiveAgentState(st) != ipc.AgentStateNotConfigured
}

func agentNeedsInstall(st ipc.AgentStatus) bool {
	if !isAgentInstalled(st) {
		return false
	}
	switch effectiveAgentState(st) {
	case ipc.AgentStateNotConfigured, ipc.AgentStateIncomplete:
		return true
	default:
		return false
	}
}

func agentNeedsUpdate(st ipc.AgentStatus) bool {
	if !isAgentInstalled(st) {
		return false
	}
	switch effectiveAgentState(st) {
	case ipc.AgentStateOutdated, ipc.AgentStateIncomplete:
		return true
	default:
		return st.Outdated || st.LegacyDetected
	}
}

func agentCanUninstall(st ipc.AgentStatus) bool {
	if st.Configured || st.Outdated || st.LegacyDetected {
		return true
	}
	switch effectiveAgentState(st) {
	case ipc.AgentStateConfigured, ipc.AgentStateOutdated, ipc.AgentStateIncomplete, ipc.AgentStateNeedsRestart:
		return true
	default:
		return false
	}
}

func agentDirectoryPath(st ipc.AgentStatus) string {
	if p := strings.TrimSpace(st.BaseDir); p != "" {
		return p
	}
	if p := strings.TrimSpace(st.Rule.Path); p != "" {
		return filepath.Dir(p)
	}
	if p := strings.TrimSpace(st.RulePath); p != "" {
		return filepath.Dir(p)
	}
	if p := strings.TrimSpace(st.Skill.Path); p != "" {
		return filepath.Dir(p)
	}
	if p := strings.TrimSpace(st.SkillPath); p != "" {
		return filepath.Dir(p)
	}
	return ""
}

func agentBadgeProps(st ipc.AgentStatus) (string, badgeTone) {
	switch effectiveAgentState(st) {
	case ipc.AgentStateConfigured:
		return "已配置", toneEmerald
	case ipc.AgentStateOutdated:
		return "待更新", toneAmber
	case ipc.AgentStateIncomplete:
		return "不完整", toneAmber
	case ipc.AgentStateNeedsRestart:
		return "需重启", toneAmber
	case ipc.AgentStateConflict:
		return "有冲突", toneRose
	case ipc.AgentStateError:
		return "异常", toneRose
	default:
		if isAgentInstalled(st) {
			return "未配置", toneSubtle
		}
		return "未检测", toneMuted
	}
}

func artifactStateBadgeProps(st ipc.ArtifactState) (string, badgeTone) {
	switch st {
	case ipc.ArtifactCurrent:
		return "最新", toneEmerald
	case ipc.ArtifactOutdated:
		return "待更新", toneAmber
	case ipc.ArtifactConflict:
		return "有冲突", toneRose
	case ipc.ArtifactError:
		return "异常", toneRose
	default:
		return "未配置", toneMuted
	}
}

func collectAgentIDs(agents []ipc.AgentStatus, pred func(ipc.AgentStatus) bool) []string {
	var ids []string
	for _, st := range agents {
		if pred(st) {
			ids = append(ids, st.ID)
		}
	}
	return ids
}

func countInstalledAgents(agents []ipc.AgentStatus) int {
	n := 0
	for _, st := range agents {
		if isAgentInstalled(st) {
			n++
		}
	}
	return n
}

func countInstallableAgents(agents []ipc.AgentStatus) int {
	n := 0
	for _, st := range agents {
		if agentNeedsInstall(st) {
			n++
		}
	}
	return n
}

func countUpdatableAgents(agents []ipc.AgentStatus) int {
	n := 0
	for _, st := range agents {
		if agentNeedsUpdate(st) {
			n++
		}
	}
	return n
}

func countConfiguredOrOutdatedAgents(agents []ipc.AgentStatus) int {
	n := 0
	for _, st := range agents {
		if agentCanUninstall(st) {
			n++
		}
	}
	return n
}

type agentSummaryBadge struct {
	text string
	tone badgeTone
}

func agentSummaryBadgeProps(agents []ipc.AgentStatus) agentSummaryBadge {
	conflicts, errs, outdated, needsRestart, configured, installed := 0, 0, 0, 0, 0, 0
	for _, st := range agents {
		if isAgentInstalled(st) {
			installed++
		}
		switch effectiveAgentState(st) {
		case ipc.AgentStateConflict:
			conflicts++
		case ipc.AgentStateError:
			errs++
		case ipc.AgentStateOutdated, ipc.AgentStateIncomplete:
			outdated++
		case ipc.AgentStateNeedsRestart:
			needsRestart++
			configured++
		case ipc.AgentStateConfigured:
			configured++
		}
	}
	switch {
	case conflicts > 0:
		return agentSummaryBadge{text: "有冲突", tone: toneRose}
	case errs > 0:
		return agentSummaryBadge{text: "异常", tone: toneRose}
	case outdated > 0:
		return agentSummaryBadge{text: "待更新", tone: toneAmber}
	case needsRestart > 0:
		return agentSummaryBadge{text: "需重启", tone: toneAmber}
	case configured > 0:
		return agentSummaryBadge{text: fmt.Sprintf("已配置 %d", configured), tone: toneEmerald}
	case installed > 0:
		return agentSummaryBadge{text: fmt.Sprintf("未配置 %d", installed), tone: toneSubtle}
	default:
		return agentSummaryBadge{text: "未检测", tone: toneMuted}
	}
}

func summarizeAgentOpResults(action string, results []ipc.AgentOpResult) (string, bool) {
	if len(results) == 0 {
		return "无需操作", false
	}
	succeeded, skipped, failed := 0, 0, 0
	firstErr := ""
	for _, r := range results {
		if r.Error != "" {
			failed++
			if firstErr == "" {
				if r.Name != "" && len(results) > 1 {
					firstErr = r.Name + ": " + r.Error
				} else {
					firstErr = r.Error
				}
			}
			continue
		}
		if r.Skipped {
			skipped++
			continue
		}
		succeeded++
	}
	switch {
	case failed == 0 && succeeded > 0:
		if len(results) == 1 {
			return "已" + action, false
		}
		return fmt.Sprintf("已%s %d 个", action, succeeded), false
	case failed == 0 && skipped > 0:
		return "已是最新", false
	case failed > 0 && succeeded > 0:
		return fmt.Sprintf("已%s %d 个，%d 个失败", action, succeeded, failed), true
	default:
		if len(results) == 1 {
			return firstErr, true
		}
		return fmt.Sprintf("%d 个失败：%s", failed, firstErr), true
	}
}

func (a *App) renderWinAgentSetupCard(
	c *ui.Context,
	compatSig *ui.Signal[ipc.CompatReport],
	agentsOpenSig *ui.Signal[bool],
	restartConfirmSig *ui.Signal[*winRestartConfirm],
	restartBusySig *ui.Signal[bool],
	agentDialogs *agentDialogControllers,
	viewAlive *atomic.Bool,
	setSettingsMsg func(msg string, isErr bool),
	cardRadius float32,
) {
	moreOpenSig := ui.NewSignal(false)
	undetectedOpenSig := ui.NewSignal(false)
	expandedAgentSig := ui.NewSignal("")

	headerPrimaryBtn := s.Of(primaryActionBtnStyle, s.Height(24), s.Padding(0, 8), s.Radius(6), s.FontSize(11), s.NoShrink(true))
	headerSecondaryBtn := s.Of(secondaryActionBtnStyle, s.Height(24), s.Padding(0, 8), s.Radius(6), s.FontSize(11), s.NoShrink(true))
	moreItemBtn := s.Of(secondaryActionBtnStyle, s.Height(23), s.Padding(0, 8), s.Radius(5), s.FontSize(11), s.NoShrink(true))
	rowPrimaryBtn := s.Of(primaryActionBtnStyle, s.Height(22), s.Padding(0, 8), s.Radius(5), s.FontSize(11), s.NoShrink(true))
	rowSecondaryBtn := s.Of(secondaryActionBtnStyle, s.Height(22), s.Padding(0, 8), s.Radius(5), s.FontSize(11), s.NoShrink(true))
	rowAmberBtn := s.Of(
		s.Height(22),
		s.Padding(0, 8),
		s.Radius(5),
		s.NoShrink(true),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(colorAmberSoft),
		s.TextColor(colorAmberText),
		s.FontSize(11),
		s.FontWeight(s.Semibold),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(s.LightDark(s.RGBA(245, 158, 11, 0.24), s.RGBA(245, 158, 11, 0.32)))),
	)
	rowDangerBtn := s.Of(rowSecondaryBtn, s.TextColor(colorRoseText))
	rowDisabledBtn := s.Of(
		s.Height(22),
		s.Padding(0, 8),
		s.Radius(5),
		s.NoShrink(true),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(ghostBtnBg),
		s.TextColor(textSecondary),
		s.FontSize(11),
		s.FontWeight(s.Medium),
		s.Cursor(s.CursorDefault),
	)
	canRestart := a.hasRestartAgent()

	startSettingsRestart := func(id string) {
		if id == "" || restartBusySig.Peek() {
			return
		}
		restartConfirmSig.Set(nil)
		restartBusySig.Set(true)
		setSettingsMsg("重启中", false)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			err := a.restartAgent(ctx, id)
			cancel()
			refreshed := a.refreshCompat()
			if c != nil && viewAlive.Load() {
				c.Post(func() {
					if !viewAlive.Load() {
						return
					}
					compatSig.Set(refreshed)
					restartBusySig.Set(false)
					if err != nil {
						setSettingsMsg(err.Error(), true)
						return
					}
					setSettingsMsg("已重启", false)
				})
			}
		}()
	}

	ui.Column().Style(groupCardStyle, s.Radius(cardRadius)).Children(func() {
		toggleRow := ui.Row().
			Focusable().
			Role(ui.RoleButton).
			Label("Agent 配置").
			Style(
				s.Direction(s.Horizontal),
				s.Width(s.Fill),
				s.Height(38),
				s.Padding(0, 12),
				s.Radius(cardRadius),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Gap(8),
				s.Cursor(s.CursorPointer),
				s.Hover(s.Background(rowHoverBg)),
			)
		withButtonFX(toggleRow, buttonFXOptions{tone: fxToneNeutral, radius: cardRadius}, func() {
			next := !agentsOpenSig.Peek()
			if !next {
				restartConfirmSig.Set(nil)
				moreOpenSig.Set(false)
				expandedAgentSig.Set("")
			}
			agentsOpenSig.Set(next)
		}).Children(func() {
			ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
				ui.Show(agentsOpenSig.Get, func() {
					ui.Icon(svgChevronDown).Style(s.Width(13), s.Height(13), s.TextColor(textSecondary))
				}, func() {
					ui.Icon(svgChevronRight).Style(s.Width(13), s.Height(13), s.TextColor(textSecondary))
				})
				ui.Text("Agent 配置").Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(textPrimary), s.NoShrink(true))
			})
			ui.DynamicOn(func() agentSummaryBadge {
				return agentSummaryBadgeProps(compatSig.Get().Agents)
			}, func(b agentSummaryBadge) {
				renderCompactBadge(b.text, b.tone)
			})
		})

		ui.Show(agentsOpenSig.Get, func() {
			ui.Column().
				Style(
					s.Width(s.Fill),
					s.Padding(8, 12, 8, 12),
					s.Gap(6),
					s.BorderWidth(1, 0, 0, 0),
					s.BorderColor(hairlineColor),
				).
				Children(func() {
					// Clean top toolbar: 一键配置 / 全部更新 / 更多
					ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.End), s.Gap(5)).Children(func() {
						labeledActionButtonOpts(
							"一键配置",
							"一键配置",
							headerPrimaryBtn,
							buttonFXOptions{
								tone:         fxTonePrimary,
								radius:       6,
								disabledFn:   func() bool { return countInstalledAgents(compatSig.Get().Agents) == 0 },
								peekDisabled: func() bool { return countInstalledAgents(compatSig.Peek().Agents) == 0 },
							},
							func() {
								agents := compatSig.Peek().Agents
								ids := collectAgentIDs(agents, agentNeedsInstall)
								if len(ids) == 0 {
									ids = collectAgentIDs(agents, func(st ipc.AgentStatus) bool {
										return isAgentInstalled(st) && effectiveAgentState(st) != ipc.AgentStateConflict
									})
								}
								results, rep := a.installAgents(ids)
								compatSig.Set(rep)
								msg, isErr := summarizeAgentOpResults("配置", results)
								setSettingsMsg(msg, isErr)
							},
						)
						labeledActionButtonOpts(
							"全部更新",
							"全部更新",
							headerSecondaryBtn,
							buttonFXOptions{
								tone:         fxTonePrimary,
								radius:       6,
								disabledFn:   func() bool { return countUpdatableAgents(compatSig.Get().Agents) == 0 },
								peekDisabled: func() bool { return countUpdatableAgents(compatSig.Peek().Agents) == 0 },
							},
							func() {
								ids := collectAgentIDs(compatSig.Peek().Agents, agentNeedsUpdate)
								results, rep := a.updateAgents(ids)
								compatSig.Set(rep)
								msg, isErr := summarizeAgentOpResults("更新", results)
								setSettingsMsg(msg, isErr)
							},
						)
						moreBtn := ui.Box().
							Focusable().
							Role(ui.RoleButton).
							Label("更多").
							Checked(moreOpenSig.Get).
							Style(headerSecondaryBtn)
						withButtonFX(moreBtn, buttonFXOptions{tone: fxToneNeutral, radius: 6}, func() {
							moreOpenSig.Set(!moreOpenSig.Peek())
						}).Children(func() {
							ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(3)).Children(func() {
								ui.Text("更多").Style(s.NoWrap(true))
								ui.Show(moreOpenSig.Get, func() {
									ui.Icon(svgChevronDown).Style(s.Width(10), s.Height(10))
								}, func() {
									ui.Icon(svgChevronRight).Style(s.Width(10), s.Height(10))
								})
							})
						})
					})

					// Compact 4-item "更多" drawer: 规则 / Skill / 诊断 / 全部恢复
					ui.Show(moreOpenSig.Get, func() {
						ui.Row().Style(
							s.Direction(s.Horizontal),
							s.Width(s.Fill),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Padding(5, 6),
							s.Radius(6),
							s.Gap(4),
							s.Background(searchBg),
							s.BorderWidth(1),
							s.BorderColor(hairlineColor),
						).Children(func() {
							actionButtonWithTone("规则", moreItemBtn, fxToneNeutral, 5, func() {
								moreOpenSig.Set(false)
								agentDialogs.openRulePreview(a)
							})
							actionButtonWithTone("Skill", moreItemBtn, fxToneNeutral, 5, func() {
								moreOpenSig.Set(false)
								agentDialogs.openSkillPreview(a)
							})
							actionButtonWithTone("诊断", moreItemBtn, fxToneNeutral, 5, func() {
								moreOpenSig.Set(false)
								agentDialogs.openDoctor(a)
							})
							labeledActionButtonOpts(
								"全部恢复",
								"全部恢复",
								s.Of(moreItemBtn, s.TextColor(colorRoseText)),
								buttonFXOptions{
									tone:         fxToneDanger,
									radius:       5,
									disabledFn:   func() bool { return countConfiguredOrOutdatedAgents(compatSig.Get().Agents) == 0 },
									peekDisabled: func() bool { return countConfiguredOrOutdatedAgents(compatSig.Peek().Agents) == 0 },
								},
								func() {
									moreOpenSig.Set(false)
									ids := collectAgentIDs(compatSig.Peek().Agents, agentCanUninstall)
									results, rep := a.uninstallAgents(ids)
									compatSig.Set(rep)
									msg, isErr := summarizeAgentOpResults("恢复", results)
									setSettingsMsg(msg, isErr)
								},
							)
						})
					})

					// Inline anti-misclick restart confirmation bar.
					ui.Show(func() bool {
						return restartConfirmSig.Get() != nil
					}, func() {
						ui.DynamicOn(restartConfirmSig.Get, func(confirm *winRestartConfirm) {
							if confirm == nil {
								return
							}
							ui.Row().Style(
								s.Direction(s.Horizontal),
								s.Width(s.Fill),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Gap(6),
								s.Padding(6, 8),
								s.Radius(6),
								s.Background(colorAmberSoft),
								s.BorderWidth(1),
								s.BorderColor(colorAmberBorder),
							).Children(func() {
								ui.Text(fmt.Sprintf("确认重启 %s？", confirm.AgentName)).Style(
									s.FontSize(11),
									s.FontWeight(s.Medium),
									s.TextColor(textPrimary),
									s.MinWidth(0),
									s.SingleLine(true),
									s.Ellipsis("..."),
								)
								ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(4), s.NoShrink(true)).Children(func() {
									actionButtonWithTone("取消", rowSecondaryBtn, fxToneNeutral, 5, func() {
										restartConfirmSig.Set(nil)
									})
									targetID := confirm.AgentID
									actionButtonWithTone("确认重启", rowPrimaryBtn, fxTonePrimary, 5, func() {
										startSettingsRestart(targetID)
									})
								})
							})
						})
					})

					// Detected/configured/conflict/error agents in main list; undetected agents folded below.
					ui.DynamicOnFunc(func() []ipc.AgentStatus {
						return compatSig.Get().Agents
					}, func(allAgents []ipc.AgentStatus) {
						detected, undetected := splitInstalledAgents(allAgents)

						if len(detected) > 0 {
							ui.Column().
								Style(
									s.Width(s.Fill),
									s.PaddingTop(2),
									s.BorderWidth(1, 0, 0, 0),
									s.BorderColor(hairlineColor),
								).
								Dividers(s.Rule{Width: 1, Color: hairlineColor}).
								Children(func() {
									for _, item := range detected {
										st := item
										state := effectiveAgentState(st)
										isRowExpanded := func() bool { return expandedAgentSig.Get() == st.ID }

										ui.Column().Style(s.Width(s.Fill)).Children(func() {
											// Main compact single row: Name + State badge (+ Running) | 1 primary action + "更多 <Name>"
											ui.Row().Style(
												s.Direction(s.Horizontal),
												s.Width(s.Fill),
												s.Height(30),
												s.Align(s.Center),
												s.Justify(s.SpaceBetween),
												s.Gap(6),
											).Children(func() {
												ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(5), s.MinWidth(0)).Children(func() {
													ui.Text(st.Name).Style(
														s.FontSize(12),
														s.FontWeight(s.Medium),
														s.TextColor(textPrimary),
														s.MinWidth(0),
														s.SingleLine(true),
														s.Ellipsis("..."),
													)
													badgeLabel, tone := agentBadgeProps(st)
													renderCompactBadge(badgeLabel, tone)
													if st.Running && state != ipc.AgentStateNeedsRestart {
														renderCompactBadge("运行中", toneAmber)
													}
												})

												ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(4), s.NoShrink(true)).Children(func() {
													switch {
													case state == ipc.AgentStateNotConfigured:
														labeledActionButtonOpts("配置", "配置 "+st.Name, rowPrimaryBtn, buttonFXOptions{tone: fxTonePrimary, radius: 5}, func() {
															results, rep := a.installAgents([]string{st.ID})
															compatSig.Set(rep)
															msg, isErr := summarizeAgentOpResults("配置", results)
															setSettingsMsg(msg, isErr)
														})
													case state == ipc.AgentStateOutdated || state == ipc.AgentStateIncomplete:
														labeledActionButtonOpts("更新", "更新 "+st.Name, rowPrimaryBtn, buttonFXOptions{tone: fxTonePrimary, radius: 5}, func() {
															results, rep := a.updateAgents([]string{st.ID})
															compatSig.Set(rep)
															msg, isErr := summarizeAgentOpResults("更新", results)
															setSettingsMsg(msg, isErr)
														})
													case state == ipc.AgentStateNeedsRestart && st.CanRestart && canRestart:
														labeledActionButtonOpts("重启", "重启 "+st.Name, rowAmberBtn, buttonFXOptions{
															tone:         fxToneAmber,
															radius:       5,
															disabledFn:   func() bool { return restartBusySig.Get() },
															peekDisabled: func() bool { return restartBusySig.Peek() },
														}, func() {
															restartConfirmSig.Set(&winRestartConfirm{
																AgentID:   st.ID,
																AgentName: st.Name,
																TargetIDs: []string{st.ID},
															})
														})
													default:
														labeledActionButtonOpts("查看", "查看 "+st.Name, rowSecondaryBtn, buttonFXOptions{tone: fxToneNeutral, radius: 5}, func() {
															agentDialogs.openAgentDetail(a, st)
														})
													}

													// Expandable secondary actions toggle button ("更多 <Name>").
													moreRowBtn := ui.Box().
														Focusable().
														Role(ui.RoleButton).
														Label("更多 "+st.Name).
														Tooltip("更多 "+st.Name).
														Checked(isRowExpanded).
														Style(
															s.Width(22),
															s.Height(22),
															s.Radius(5),
															s.NoShrink(true),
															s.Align(s.Center),
															s.Justify(s.Center),
															s.TextColor(textSecondary),
															s.Cursor(s.CursorPointer),
															s.Hover(s.Background(iconBtnHoverBg), s.TextColor(textPrimary)),
														)
													withButtonFX(moreRowBtn, buttonFXOptions{tone: fxToneNeutral, radius: 5}, func() {
														if expandedAgentSig.Peek() == st.ID {
															expandedAgentSig.Set("")
														} else {
															expandedAgentSig.Set(st.ID)
														}
													}).Children(func() {
														ui.Show(isRowExpanded, func() {
															ui.Icon(svgChevronDown).Style(s.Width(12), s.Height(12))
														}, func() {
															ui.Icon(svgChevronRight).Style(s.Width(12), s.Height(12))
														})
													})
												})
											})

											// Compact per-agent secondary action bar when expanded.
											ui.Show(isRowExpanded, func() {
												primaryIsView := state == ipc.AgentStateConfigured ||
													state == ipc.AgentStateConflict ||
													state == ipc.AgentStateError ||
													(state == ipc.AgentStateNeedsRestart && (!st.CanRestart || !canRestart))
												primaryIsUpdate := state == ipc.AgentStateOutdated || state == ipc.AgentStateIncomplete
												primaryIsRestart := state == ipc.AgentStateNeedsRestart && st.CanRestart && canRestart
												dirPath := agentDirectoryPath(st)

												ui.Row().Style(
													s.Direction(s.Horizontal),
													s.Width(s.Fill),
													s.Wrap(true),
													s.Align(s.Center),
													s.Padding(2, 0, 6, 4),
													s.Gap(4),
												).Children(func() {
													if !primaryIsView {
														labeledActionButtonOpts("查看", "查看 "+st.Name, rowSecondaryBtn, buttonFXOptions{tone: fxToneNeutral, radius: 5}, func() {
															agentDialogs.openAgentDetail(a, st)
														})
													}
													if !primaryIsUpdate && (state == ipc.AgentStateConfigured || state == ipc.AgentStateNeedsRestart) {
														labeledActionButtonOpts("更新", "更新 "+st.Name, rowSecondaryBtn, buttonFXOptions{tone: fxTonePrimary, radius: 5}, func() {
															results, rep := a.updateAgents([]string{st.ID})
															compatSig.Set(rep)
															msg, isErr := summarizeAgentOpResults("更新", results)
															setSettingsMsg(msg, isErr)
														})
													}
													if dirPath != "" {
														labeledActionButtonOpts("打开目录", "打开目录 "+st.Name, rowSecondaryBtn, buttonFXOptions{tone: fxToneNeutral, radius: 5}, func() {
															if err := a.openDirectory(dirPath); err != nil {
																setSettingsMsg(err.Error(), true)
																return
															}
															setSettingsMsg("已打开目录", false)
														})
													}
													if st.Running && !primaryIsRestart {
														if st.CanRestart && canRestart {
															labeledActionButtonOpts("重启", "重启 "+st.Name, rowAmberBtn, buttonFXOptions{
																tone:         fxToneAmber,
																radius:       5,
																disabledFn:   func() bool { return restartBusySig.Get() },
																peekDisabled: func() bool { return restartBusySig.Peek() },
															}, func() {
																restartConfirmSig.Set(&winRestartConfirm{
																	AgentID:   st.ID,
																	AgentName: st.Name,
																	TargetIDs: []string{st.ID},
																})
															})
														} else {
															renderCompactBadge("重开终端生效", toneMuted)
														}
													}
													if agentCanUninstall(st) || state == ipc.AgentStateConflict {
														labeledActionButtonOpts("移除", "移除 "+st.Name, rowDangerBtn, buttonFXOptions{tone: fxToneDanger, radius: 5}, func() {
															results, rep := a.uninstallAgents([]string{st.ID})
															compatSig.Set(rep)
															msg, isErr := summarizeAgentOpResults("移除", results)
															setSettingsMsg(msg, isErr)
														})
													}
												})
											})
										})
									}
								})
						}

						// Collapsible "未检测 (M)" section (collapsed by default).
						if len(undetected) > 0 {
							triggerLabel := fmt.Sprintf("未检测 (%d)", len(undetected))
							ui.Column().Style(
								s.Width(s.Fill),
								s.PaddingTop(4),
								s.BorderWidth(1, 0, 0, 0),
								s.BorderColor(hairlineColor),
								s.Gap(4),
							).Children(func() {
								co := ui.CollapsibleBase(undetectedOpenSig)
								co.Trigger.
									Label(triggerLabel).
									Style(
										s.Direction(s.Horizontal),
										s.Width(s.Fill),
										s.Align(s.Center),
										s.Gap(5),
										s.Padding(3, 2),
										s.Radius(5),
										s.TextColor(textSecondary),
										s.Cursor(s.CursorPointer),
										s.Hover(s.TextColor(textPrimary)),
									)
								withDisclosureFX(co.Trigger, fxToneNeutral, 5).Children(func() {
									ui.Show(undetectedOpenSig, func() {
										ui.Icon(svgTriangleDown).Style(s.Width(8), s.Height(8), s.NoShrink(true))
									}, func() {
										ui.Icon(svgTriangleRight).Style(s.Width(8), s.Height(8), s.NoShrink(true))
									})
									ui.Text(triggerLabel).Style(s.FontSize(11.5), s.FontWeight(s.Medium))
								})
								co.Panel(func(panel ui.Element) {
									panel.Style(s.Width(s.Fill), s.Gap(2), s.PaddingTop(2)).Children(func() {
										for _, item := range undetected {
											st := item
											ui.Row().Style(
												s.Direction(s.Horizontal),
												s.Width(s.Fill),
												s.Height(26),
												s.Align(s.Center),
												s.Justify(s.SpaceBetween),
												s.Gap(6),
											).Children(func() {
												ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(5), s.MinWidth(0)).Children(func() {
													ui.Text(st.Name).Style(
														s.FontSize(12),
														s.FontWeight(s.Medium),
														s.TextColor(textSecondary),
														s.MinWidth(0),
														s.SingleLine(true),
														s.Ellipsis("..."),
													)
													renderCompactBadge("未检测", toneMuted)
												})
												labeledActionButtonOpts("配置", "配置 "+st.Name, rowDisabledBtn, buttonFXOptions{disabled: true, radius: 5}, nil)
											})
										}
									})
								})
							})
						}
					}, slices.Equal)
				})
		})
	})
}

func (a *App) renderAgentPreviewDialog(
	c *ui.Context,
	d *agentPreviewDialogView,
	previewSig *ui.Signal[*agentPreviewDialogView],
	panel ui.Element,
	isWin bool,
) {
	dialogRadius := float32(12)
	if isWin {
		dialogRadius = 8
	}
	panel.Label(d.Title).Style(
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
	dismiss := func() { previewSig.Set(nil) }

	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Text(d.Title).Style(s.FontSize(13.5), s.FontWeight(s.Semibold), s.TextColor(textPrimary))
		if d.Version != "" {
			renderCompactBadge(d.Version, toneEmerald)
		}
	})

	ui.Box().Style(
		s.Width(s.Fill),
		s.Padding(10),
		s.Radius(8),
		s.Background(codeBoxBg),
		s.BorderWidth(1),
		s.BorderColor(hairlineColor),
	).Children(func() {
		ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(260)).Children(func() {
			ui.Box().Style(s.Width(s.Fill), s.PaddingRight(6)).Children(func() {
				ui.Text(d.Content).
					Selectable().
					Style(
						s.Width(s.Fill),
						s.FontSize(11),
						s.Font(monoFontFamily),
						s.TextColor(textPrimary),
						s.LineHeight(1.45),
					)
			})
		})
	})

	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Show(func() bool { return copiedSig.Get() != "" }, func() {
			ui.Text(copiedSig).Style(s.FontSize(11), s.TextColor(colorEmeraldText))
		}, func() {
			ui.Spacer()
		})
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
			actionButtonWithTone("复制", primaryActionBtnStyle, fxTonePrimary, 8, func() {
				a.copyText(c, d.Content)
				copiedSig.Set("已复制")
			})
			actionButton("关闭", secondaryActionBtnStyle, dismiss)
		})
	})
}

func (a *App) renderAgentDetailDialog(
	c *ui.Context,
	d *agentDetailDialogView,
	detailSig *ui.Signal[*agentDetailDialogView],
	panel ui.Element,
	isWin bool,
) {
	dialogRadius := float32(12)
	if isWin {
		dialogRadius = 8
	}
	st := d.Status
	panel.Label(st.Name + " 详情").Style(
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

	tabSig := ui.NewSignal("rule") // "rule" or "skill"
	feedbackSig := ui.NewSignal("")
	feedbackErrSig := ui.NewSignal(false)
	dismiss := func() { detailSig.Set(nil) }

	// Header: Agent name + 7-state badge
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Text(st.Name).Style(s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(textPrimary))
		lbl, tone := agentBadgeProps(st)
		renderCompactBadge(lbl, tone)
	})

	// Rule & Skill structured artifact rows
	renderArtifactRow := func(title string, art ipc.AgentArtifactStatus, fallbackPath string) {
		p := strings.TrimSpace(art.Path)
		if p == "" {
			p = strings.TrimSpace(fallbackPath)
		}
		ver := strings.TrimSpace(art.Version)
		targetVer := strings.TrimSpace(art.TargetVersion)
		verText := ""
		if ver != "" {
			verText = "v" + ver
		} else if targetVer != "" {
			verText = "目标 v" + targetVer
		}
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(7, 9),
			s.Gap(3),
			s.Radius(7),
			s.Background(searchBg),
			s.BorderWidth(1),
			s.BorderColor(hairlineColor),
		).Children(func() {
			ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6)).Children(func() {
				ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(5)).Children(func() {
					ui.Text(title).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(textPrimary))
					lbl, tone := artifactStateBadgeProps(art.State)
					renderCompactBadge(lbl, tone)
				})
				if verText != "" {
					ui.Text(verText).Style(s.FontSize(10.5), s.Font(monoFontFamily), s.TextColor(textSecondary), s.NoWrap(true))
				}
			})
			if p != "" {
				ui.Text(p).Selectable().Style(
					s.Width(s.Fill),
					s.FontSize(10.5),
					s.Font(monoFontFamily),
					s.TextColor(textSecondary),
					s.BreakAll(true),
					s.MaxLines(2),
				)
			}
			if art.ConflictReason != "" {
				ui.Text(art.ConflictReason).Style(s.Width(s.Fill), s.FontSize(11), s.TextColor(colorRoseText), s.LineHeight(1.35))
			} else if art.Error != "" {
				ui.Text(art.Error).Style(s.Width(s.Fill), s.FontSize(11), s.TextColor(colorRoseText), s.LineHeight(1.35))
			}
		})
	}

	ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
		renderArtifactRow("Rule", st.Rule, st.RulePath)
		renderArtifactRow("Skill", st.Skill, st.SkillPath)
		if st.ConflictReason != "" && st.ConflictReason != st.Rule.ConflictReason && st.ConflictReason != st.Skill.ConflictReason {
			ui.Text(st.ConflictReason).Style(s.Width(s.Fill), s.FontSize(11), s.TextColor(colorRoseText))
		}
		if st.Error != "" && st.Error != st.Rule.Error && st.Error != st.Skill.Error {
			ui.Text(st.Error).Style(s.Width(s.Fill), s.FontSize(11), s.TextColor(colorRoseText))
		}
	})

	// Tab switcher for Rule vs Skill live snippet preview
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Gap(6)).Children(func() {
		renderTab := func(id, label string) {
			isActive := func() bool { return tabSig.Get() == id }
			el := ui.Box().
				Focusable().
				Role(ui.RoleButton).
				Label("预览 " + label).
				Checked(isActive).
				Style(
					s.Padding(3, 9),
					s.Radius(6),
					s.Cursor(s.CursorPointer),
					s.Background(func() s.Color {
						if isActive() {
							return colorEmeraldSoft
						}
						return ghostBtnBg
					}),
					s.TextColor(func() s.Color {
						if isActive() {
							return colorEmeraldText
						}
						return textSecondary
					}),
				)
			withButtonFX(el, buttonFXOptions{tone: fxTonePrimary, radius: 6}, func() {
				tabSig.Set(id)
			}).Children(func() {
				ui.Text(label).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.NoWrap(true))
			})
		}
		renderTab("rule", "规则")
		renderTab("skill", "Skill")
	})

	ui.Box().Style(
		s.Width(s.Fill),
		s.Padding(9),
		s.Radius(8),
		s.Background(codeBoxBg),
		s.BorderWidth(1),
		s.BorderColor(hairlineColor),
	).Children(func() {
		ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(132)).Children(func() {
			ui.Box().Style(s.Width(s.Fill), s.PaddingRight(6)).Children(func() {
				ui.Text(func() string {
					if tabSig.Get() == "skill" {
						return d.SkillSnippet
					}
					return d.RuleSnippet
				}).Selectable().Style(
					s.Width(s.Fill),
					s.FontSize(10.5),
					s.Font(monoFontFamily),
					s.TextColor(textPrimary),
					s.LineHeight(1.42),
				)
			})
		})
	})

	// Footer: feedback + 打开目录 / 复制 / 关闭
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(6)).Children(func() {
		ui.Show(func() bool { return feedbackSig.Get() != "" }, func() {
			ui.Text(feedbackSig).Style(
				s.FontSize(11),
				s.TextColor(func() s.Color {
					if feedbackErrSig.Get() {
						return colorRoseText
					}
					return colorEmeraldText
				}),
			)
		}, func() {
			ui.Spacer()
		})
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
			if d.Dir != "" {
				actionButton("打开目录", secondaryActionBtnStyle, func() {
					if err := a.openDirectory(d.Dir); err != nil {
						feedbackErrSig.Set(true)
						feedbackSig.Set(err.Error())
						return
					}
					feedbackErrSig.Set(false)
					feedbackSig.Set("已打开目录")
				})
			}
			actionButtonWithTone("复制", primaryActionBtnStyle, fxTonePrimary, 8, func() {
				text := d.RuleSnippet
				if tabSig.Peek() == "skill" {
					text = d.SkillSnippet
				}
				a.copyText(c, text)
				feedbackErrSig.Set(false)
				feedbackSig.Set("已复制")
			})
			actionButton("关闭", secondaryActionBtnStyle, dismiss)
		})
	})
}

func (a *App) renderAgentDoctorDialog(
	c *ui.Context,
	d *agentDoctorDialogView,
	doctorSig *ui.Signal[*agentDoctorDialogView],
	panel ui.Element,
	isWin bool,
) {
	dialogRadius := float32(12)
	if isWin {
		dialogRadius = 8
	}
	rep := d.Report
	panel.Label("Agent 诊断").Style(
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
	dismiss := func() { doctorSig.Set(nil) }

	// Header: "Agent 诊断" + overall readiness badge
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Text("Agent 诊断").Style(s.FontSize(13.5), s.FontWeight(s.Semibold), s.TextColor(textPrimary))
		if rep.Ready && rep.Summary.Conflict == 0 && rep.Summary.Error == 0 {
			renderCompactBadge("就绪", toneEmerald)
		} else {
			renderCompactBadge("需处理", toneAmber)
		}
	})

	// Compact environment summary 2x2
	cliLbl, cliTone := "缺失", toneRose
	if rep.CLI.Installed {
		cliLbl, cliTone = "正常", toneEmerald
	}
	pathLbl, pathTone := "缺失", toneAmber
	if rep.CLI.AvailableInProcess || rep.CLI.InPath {
		pathLbl, pathTone = "正常", toneEmerald
	} else if rep.CLI.RegisteredInPath {
		pathLbl, pathTone = "待重开", toneAmber
	}
	svcLbl, svcTone := "未连接", toneAmber
	if rep.ServiceOnline {
		svcLbl, svcTone = "运行中", toneEmerald
	}
	verLbl := "v" + skills.RuleVersion
	if rep.RuleVersion != "" {
		verLbl = "v" + rep.RuleVersion
	}

	ui.Column().Style(s.Width(s.Fill), s.Gap(5)).Children(func() {
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Gap(5)).Children(func() {
			renderCompatGridCell("CLI", cliLbl, cliTone, nil)
			renderCompatGridCell("PATH", pathLbl, pathTone, nil)
		})
		ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Gap(5)).Children(func() {
			renderCompatGridCell("服务", svcLbl, svcTone, nil)
			renderCompatGridCell("规则", verLbl, toneSubtle, nil)
		})
	})

	// Scrollable agent list + suggestions
	ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(200)).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.PaddingRight(4), s.Gap(6)).Children(func() {
			ui.Column().
				Style(groupCardStyle, s.Radius(7)).
				Dividers(s.Rule{Width: 1, Color: hairlineColor}).
				Children(func() {
					for _, st := range rep.Agents {
						lbl, tone := agentBadgeProps(st)
						ui.Row().Style(
							s.Direction(s.Horizontal),
							s.Width(s.Fill),
							s.Padding(6, 9),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Gap(6),
						).Children(func() {
							ui.Text(st.Name).Style(s.FontSize(11.5), s.FontWeight(s.Medium), s.TextColor(textPrimary), s.SingleLine(true), s.Ellipsis("..."))
							renderCompactBadge(lbl, tone)
						})
					}
				})

			if len(rep.Suggestions) > 0 {
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(8, 9),
					s.Gap(4),
					s.Radius(7),
					s.Background(searchBg),
					s.BorderWidth(1),
					s.BorderColor(hairlineColor),
				).Children(func() {
					ui.Text("建议").Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(textSecondary))
					for _, sug := range rep.Suggestions {
						ui.Text("• "+sug).Style(s.Width(s.Fill), s.FontSize(11), s.LineHeight(1.4), s.TextColor(textPrimary))
					}
				})
			}
		})
	})

	// Footer: 复制 JSON + 关闭
	ui.Row().Style(s.Direction(s.Horizontal), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8)).Children(func() {
		ui.Show(func() bool { return copiedSig.Get() != "" }, func() {
			ui.Text(copiedSig).Style(s.FontSize(11), s.TextColor(colorEmeraldText))
		}, func() {
			ui.Spacer()
		})
		ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6)).Children(func() {
			actionButtonWithTone("复制 JSON", primaryActionBtnStyle, fxTonePrimary, 8, func() {
				raw, err := json.MarshalIndent(rep, "", "  ")
				if err == nil {
					a.copyText(c, string(raw))
					copiedSig.Set("已复制")
				}
			})
			actionButton("关闭", secondaryActionBtnStyle, dismiss)
		})
	})
}
