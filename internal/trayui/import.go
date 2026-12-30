package trayui

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/core"
	"ssh-continue/internal/importer"
)

type importSourceGroup struct {
	ID         importer.SourceID
	Name       string
	Candidates []importer.Candidate
}

type groupCheckState uint8

const (
	groupCheckDisabled groupCheckState = iota
	groupCheckNone
	groupCheckPartial
	groupCheckAll
)

type importViewState struct {
	candidatesSig  *ui.Signal[[]importer.Candidate]
	selectedSig    *ui.Signal[map[string]bool]
	expandedSig    *ui.Signal[map[importer.SourceID]bool]
	feedbackSig    *ui.Signal[string]
	feedbackErrSig *ui.Signal[bool]
	fileCandidates []importer.Candidate
}

func newImportViewState(initRes ...importer.ScanResult) *importViewState {
	var initCands []importer.Candidate
	initSel := map[string]bool{}
	initExp := map[importer.SourceID]bool{}
	if len(initRes) > 0 && len(initRes[0].Candidates) > 0 {
		initCands = slices.Clone(initRes[0].Candidates)
		initSel = defaultSelectedCandidates(initCands)
		initExp = defaultExpandedGroups(groupImportCandidates(initCands))
	}
	return &importViewState{
		candidatesSig:  ui.NewSignalFunc(initCands, nil),
		selectedSig:    ui.NewSignalFunc(initSel, nil),
		expandedSig:    ui.NewSignalFunc(initExp, nil),
		feedbackSig:    ui.NewSignal(""),
		feedbackErrSig: ui.NewSignal(false),
	}
}

func isCandidateSelectable(c importer.Candidate) bool {
	return !c.Conflict && !c.Duplicate
}

func defaultSelectedCandidates(cands []importer.Candidate) map[string]bool {
	sel := make(map[string]bool)
	for _, c := range cands {
		if isCandidateSelectable(c) {
			sel[c.ID] = true
		}
	}
	return sel
}

func candidateSourceLabel(c importer.Candidate) string {
	if lbl := strings.TrimSpace(c.SourceName); lbl != "" {
		return lbl
	}
	return importer.SourceDisplayName(c.Source)
}

func groupImportCandidates(cands []importer.Candidate) []importSourceGroup {
	if len(cands) == 0 {
		return nil
	}
	order := make([]importer.SourceID, 0, 8)
	byID := make(map[importer.SourceID]*importSourceGroup)
	for _, c := range cands {
		grp, ok := byID[c.Source]
		if !ok {
			grp = &importSourceGroup{
				ID:   c.Source,
				Name: candidateSourceLabel(c),
			}
			byID[c.Source] = grp
			order = append(order, c.Source)
		}
		grp.Candidates = append(grp.Candidates, c)
	}
	out := make([]importSourceGroup, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out
}

func defaultExpandedGroups(groups []importSourceGroup) map[importer.SourceID]bool {
	exp := make(map[importer.SourceID]bool, len(groups))
	if len(groups) <= 2 {
		for _, g := range groups {
			exp[g.ID] = true
		}
		return exp
	}
	for i := 0; i < 2; i++ {
		exp[groups[i].ID] = true
	}
	return exp
}

func groupSelectionStats(g importSourceGroup, sel map[string]bool) (selected, selectable int, state groupCheckState) {
	for _, c := range g.Candidates {
		if !isCandidateSelectable(c) {
			continue
		}
		selectable++
		if sel[c.ID] {
			selected++
		}
	}
	switch {
	case selectable == 0:
		state = groupCheckDisabled
	case selected == 0:
		state = groupCheckNone
	case selected == selectable:
		state = groupCheckAll
	default:
		state = groupCheckPartial
	}
	return selected, selectable, state
}

func mergeImportCandidates(localCands, fileCands []importer.Candidate) []importer.Candidate {
	out := make([]importer.Candidate, 0, len(localCands)+len(fileCands))
	seenID := make(map[string]bool, len(localCands)+len(fileCands))
	for _, c := range localCands {
		if c.ID != "" && seenID[c.ID] {
			continue
		}
		if c.ID != "" {
			seenID[c.ID] = true
		}
		out = append(out, c)
	}
	for _, c := range fileCands {
		if c.ID != "" && seenID[c.ID] {
			continue
		}
		if c.ID != "" {
			seenID[c.ID] = true
		}
		out = append(out, c)
	}
	return out
}

func (st *importViewState) scanLocal(a *App, clearFiles bool) {
	res := a.scanImportHosts()
	if clearFiles {
		st.fileCandidates = nil
	}
	merged := mergeImportCandidates(res.Candidates, st.fileCandidates)
	st.candidatesSig.Set(merged)
	st.selectedSig.Set(defaultSelectedCandidates(merged))
	st.expandedSig.Set(defaultExpandedGroups(groupImportCandidates(merged)))
	st.feedbackSig.Set("")
	st.feedbackErrSig.Set(false)
}

func (st *importViewState) mergeParsedFile(res importer.ScanResult) int {
	if len(res.Candidates) == 0 {
		st.feedbackErrSig.Set(true)
		st.feedbackSig.Set("文件中未发现可用 SSH 主机")
		return 0
	}
	cur := slices.Clone(st.candidatesSig.Peek())
	seenID := make(map[string]bool, len(cur))
	for _, c := range cur {
		if c.ID != "" {
			seenID[c.ID] = true
		}
	}
	nextSel := maps.Clone(st.selectedSig.Peek())
	if nextSel == nil {
		nextSel = make(map[string]bool)
	}
	nextExp := maps.Clone(st.expandedSig.Peek())
	if nextExp == nil {
		nextExp = make(map[importer.SourceID]bool)
	}
	added := 0
	for _, c := range res.Candidates {
		if c.ID != "" && seenID[c.ID] {
			continue
		}
		if c.ID != "" {
			seenID[c.ID] = true
		}
		st.fileCandidates = append(st.fileCandidates, c)
		cur = append(cur, c)
		nextExp[c.Source] = true
		if isCandidateSelectable(c) {
			nextSel[c.ID] = true
		}
		added++
	}
	st.candidatesSig.Set(cur)
	st.selectedSig.Set(nextSel)
	st.expandedSig.Set(nextExp)
	st.feedbackErrSig.Set(false)
	if added == 0 {
		st.feedbackSig.Set("文件中主机已在列表中")
	} else {
		st.feedbackSig.Set(fmt.Sprintf("已载入 %d 台候选主机", added))
	}
	return added
}

func (st *importViewState) selectableCount(cands []importer.Candidate) int {
	n := 0
	for _, c := range cands {
		if isCandidateSelectable(c) {
			n++
		}
	}
	return n
}

func (st *importViewState) selectedCount(cands []importer.Candidate, sel map[string]bool) int {
	n := 0
	for _, c := range cands {
		if isCandidateSelectable(c) && sel[c.ID] {
			n++
		}
	}
	return n
}

func (st *importViewState) peekSelectedEntries() []core.HostEntry {
	cands := st.candidatesSig.Peek()
	sel := st.selectedSig.Peek()
	var entries []core.HostEntry
	for _, c := range cands {
		if isCandidateSelectable(c) && sel[c.ID] {
			entries = append(entries, c.Entry)
		}
	}
	return entries
}

func (st *importViewState) toggleCandidate(id string) {
	next := maps.Clone(st.selectedSig.Peek())
	if next == nil {
		next = make(map[string]bool)
	}
	if next[id] {
		delete(next, id)
	} else {
		next[id] = true
	}
	st.selectedSig.Set(next)
}

func (st *importViewState) toggleGroupExpanded(id importer.SourceID) {
	next := maps.Clone(st.expandedSig.Peek())
	if next == nil {
		next = make(map[importer.SourceID]bool)
	}
	if next[id] {
		delete(next, id)
	} else {
		next[id] = true
	}
	st.expandedSig.Set(next)
}

func (st *importViewState) toggleGroupSelection(g importSourceGroup) {
	cur := st.selectedSig.Peek()
	selected, selectable, _ := groupSelectionStats(g, cur)
	if selectable == 0 {
		return
	}
	next := maps.Clone(cur)
	if next == nil {
		next = make(map[string]bool)
	}
	selectAllInGroup := selected < selectable
	for _, c := range g.Candidates {
		if !isCandidateSelectable(c) {
			delete(next, c.ID)
			continue
		}
		if selectAllInGroup {
			next[c.ID] = true
		} else {
			delete(next, c.ID)
		}
	}
	st.selectedSig.Set(next)
}

func (st *importViewState) selectAll(cands []importer.Candidate) {
	next := maps.Clone(st.selectedSig.Peek())
	if next == nil {
		next = make(map[string]bool)
	}
	for _, c := range cands {
		if isCandidateSelectable(c) {
			next[c.ID] = true
		}
	}
	st.selectedSig.Set(next)
}

func (st *importViewState) clearAll(cands []importer.Candidate) {
	next := maps.Clone(st.selectedSig.Peek())
	if next == nil {
		next = make(map[string]bool)
	}
	for _, c := range cands {
		delete(next, c.ID)
	}
	st.selectedSig.Set(next)
}

func (st *importViewState) runImportSelected(a *App) {
	entries := st.peekSelectedEntries()
	if len(entries) == 0 {
		return
	}
	report, err := a.importHosts(entries)
	if err != nil {
		st.feedbackErrSig.Set(true)
		st.feedbackSig.Set(err.Error())
		return
	}

	importedAliases := make(map[string]bool, len(report.Imported))
	for _, alias := range report.Imported {
		importedAliases[alias] = true
	}
	for i := range st.fileCandidates {
		if importedAliases[st.fileCandidates[i].Entry.Alias] {
			st.fileCandidates[i].Conflict = true
			st.fileCandidates[i].ConflictNote = "名称已存在"
		}
	}

	prevSel := maps.Clone(st.selectedSig.Peek())
	res := a.scanImportHosts()
	merged := mergeImportCandidates(res.Candidates, st.fileCandidates)
	nextSel := make(map[string]bool)
	for _, c := range merged {
		if isCandidateSelectable(c) && prevSel[c.ID] && !importedAliases[c.Entry.Alias] {
			nextSel[c.ID] = true
		}
	}
	st.candidatesSig.Set(merged)
	st.selectedSig.Set(nextSel)

	st.feedbackErrSig.Set(false)
	switch {
	case len(report.Imported) > 0 && len(report.Skipped) > 0:
		st.feedbackSig.Set(fmt.Sprintf("已导入 %d 台，跳过 %d 台", len(report.Imported), len(report.Skipped)))
	case len(report.Imported) > 0:
		st.feedbackSig.Set(fmt.Sprintf("已导入 %d 台", len(report.Imported)))
	default:
		st.feedbackSig.Set("所选主机均已存在")
	}
}

func (st *importViewState) triggerPickFile(a *App, c *ui.Context, viewAlive *atomic.Bool) {
	a.pickImportFile(c, viewAlive, func(path string) {
		res, err := a.parseImportFile(path)
		if err != nil {
			st.feedbackErrSig.Set(true)
			st.feedbackSig.Set(err.Error())
			return
		}
		st.mergeParsedFile(res)
	}, func(msg string) {
		st.feedbackErrSig.Set(true)
		st.feedbackSig.Set(msg)
	})
}

func candidatesEqual(a, b []importer.Candidate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].ID != b[i].ID ||
			a[i].Source != b[i].Source ||
			a[i].SourceName != b[i].SourceName ||
			a[i].Conflict != b[i].Conflict ||
			a[i].Duplicate != b[i].Duplicate ||
			a[i].SkippedKey != b[i].SkippedKey ||
			a[i].Entry.Alias != b[i].Entry.Alias ||
			a[i].Entry.HostName != b[i].Entry.HostName ||
			a[i].Entry.User != b[i].Entry.User ||
			a[i].Entry.Port != b[i].Entry.Port {
			return false
		}
	}
	return true
}

func formatImportOverview(cands []importer.Candidate) string {
	if len(cands) == 0 {
		return "未检测到会话"
	}
	groups := groupImportCandidates(cands)
	return fmt.Sprintf("发现 %d 个软件 · 共 %d 台", len(groups), len(cands))
}

type groupHeaderSummary struct {
	selected   int
	selectable int
	state      groupCheckState
}

type importCardPalette struct {
	cardRadius   float32
	cardStyle    s.Attr
	headerBg     s.Attr
	dividerColor s.Color
	checkBg      s.Color
	checkFg      s.Color
	checkBorder  s.Color
	titleColor   s.Color
	subColor     s.Color
	mutedColor   s.Color
	accentColor  s.Color
	rowHover     s.Color
	rowPadV      float32
	rowIndentL   float32
}

func renderImportTriStateCheckbox(
	stateFn func() groupCheckState,
	peekStateFn func() groupCheckState,
	label string,
	pal importCardPalette,
	onToggle func(),
) {
	isAll := func() bool { return stateFn() == groupCheckAll }
	isDisabled := func() bool { return stateFn() == groupCheckDisabled }
	peekDisabled := func() bool { return peekStateFn() == groupCheckDisabled }

	btn := ui.Box().
		Focusable().
		Role(ui.RoleCheckBox).
		Label(label).
		Checked(isAll).
		Style(
			s.Width(22),
			s.Height(22),
			s.Radius(5),
			s.NoShrink(true),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Cursor(s.CursorPointer),
			s.Hover(s.Background(pal.rowHover)),
		)
	withButtonFX(btn, buttonFXOptions{
		tone:         fxTonePrimary,
		radius:       5,
		disabledFn:   isDisabled,
		peekDisabled: peekDisabled,
	}, onToggle).Children(func() {
		ui.DynamicOn(stateFn, func(cs groupCheckState) {
			switch cs {
			case groupCheckAll:
				ui.Box().Style(
					s.Width(15),
					s.Height(15),
					s.Radius(4),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.Background(pal.checkBg),
				).Children(func() {
					ui.Icon(svgCheck).Style(s.Width(11), s.Height(11), s.TextColor(pal.checkFg))
				})
			case groupCheckPartial:
				ui.Box().Style(
					s.Width(15),
					s.Height(15),
					s.Radius(4),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.Background(pal.checkBg),
				).Children(func() {
					ui.Icon(svgMinus).Style(s.Width(11), s.Height(11), s.TextColor(pal.checkFg))
				})
			case groupCheckDisabled:
				ui.Box().Style(
					s.Width(15),
					s.Height(15),
					s.Radius(4),
					s.Background(s.Transparent),
					s.BorderWidth(1.5),
					s.BorderColor(pal.mutedColor),
					s.Opacity(0.55),
				)
			default:
				ui.Box().Style(
					s.Width(15),
					s.Height(15),
					s.Radius(4),
					s.Background(s.Transparent),
					s.BorderWidth(1.5),
					s.BorderColor(pal.checkBorder),
				)
			}
		})
	})
}

func renderImportSoftwareGroupCard(st *importViewState, grp importSourceGroup, pal importCardPalette) {
	isExpanded := func() bool {
		return st.expandedSig.Get()[grp.ID]
	}
	headerStats := func() groupHeaderSummary {
		sel, avail, cs := groupSelectionStats(grp, st.selectedSig.Get())
		return groupHeaderSummary{selected: sel, selectable: avail, state: cs}
	}
	checkStateFn := func() groupCheckState {
		_, _, cs := groupSelectionStats(grp, st.selectedSig.Get())
		return cs
	}
	peekCheckStateFn := func() groupCheckState {
		_, _, cs := groupSelectionStats(grp, st.selectedSig.Peek())
		return cs
	}

	ui.Column().Style(pal.cardStyle, s.Radius(pal.cardRadius), s.Overflow(s.Clip)).Children(func() {
		// Group header: left independent tri-state checkbox sibling + right expand/collapse trigger sibling.
		// Keeping them as siblings guarantees checkbox clicks never bubble into expand/collapse.
		ui.Row().Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Padding(5, 8, 5, 6),
			s.Gap(4),
			pal.headerBg,
		).Children(func() {
			renderImportTriStateCheckbox(
				checkStateFn,
				peekCheckStateFn,
				"全选 "+grp.Name,
				pal,
				func() {
					st.toggleGroupSelection(grp)
				},
			)

			toggleEl := ui.Row().
				Focusable().
				Role(ui.RoleButton).
				Label("展开 "+grp.Name).
				Style(
					s.Direction(s.Horizontal),
					s.Grow(1),
					s.MinWidth(0),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Padding(3, 4),
					s.Radius(5),
					s.Gap(6),
					s.Cursor(s.CursorPointer),
					s.Hover(s.Background(pal.rowHover)),
				)
			withButtonFX(toggleEl, buttonFXOptions{tone: fxToneNeutral, radius: 5}, func() {
				st.toggleGroupExpanded(grp.ID)
			}).Children(func() {
				ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(5), s.MinWidth(0)).Children(func() {
					ui.Text(grp.Name).Style(
						s.FontSize(12.5),
						s.FontWeight(s.Semibold),
						s.TextColor(pal.titleColor),
						s.MinWidth(0),
						s.SingleLine(true),
						s.Ellipsis("..."),
					)
					renderCompactBadge(strconv.Itoa(len(grp.Candidates)), toneSubtle)
				})

				ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(5), s.NoShrink(true)).Children(func() {
					ui.DynamicOn(headerStats, func(hs groupHeaderSummary) {
						if hs.selectable == 0 {
							ui.Text("均已存在").Style(
								s.FontSize(11),
								s.TextColor(pal.mutedColor),
								s.NoWrap(true),
							)
							return
						}
						txtColor := pal.subColor
						if hs.selected > 0 {
							txtColor = pal.accentColor
						}
						ui.Text(fmt.Sprintf("已选 %d/%d", hs.selected, hs.selectable)).Style(
							s.FontSize(11),
							s.Font(monoFontFamily),
							s.FontFeatures("tnum"),
							s.FontWeight(s.Medium),
							s.TextColor(txtColor),
							s.NoWrap(true),
						)
					})
					ui.Show(isExpanded, func() {
						ui.Icon(svgChevronDown).Style(s.Width(13), s.Height(13), s.TextColor(pal.subColor), s.NoShrink(true))
					}, func() {
						ui.Icon(svgChevronRight).Style(s.Width(13), s.Height(13), s.TextColor(pal.subColor), s.NoShrink(true))
					})
				})
			})
		})

		// Expanded host rows indented inside the software card (no repeated software badge).
		ui.Show(isExpanded, func() {
			ui.Column().
				Style(
					s.Width(s.Fill),
					s.BorderWidth(1, 0, 0, 0),
					s.BorderColor(pal.dividerColor),
				).
				Dividers(s.Rule{Width: 1, Color: pal.dividerColor}).
				Children(func() {
					for _, item := range grp.Candidates {
						cand := item
						selectable := isCandidateSelectable(cand)
						alias := cand.Entry.Alias
						target := formatHostTarget(cand.Entry)

						if !selectable {
							row := ui.Row().
								Role(ui.RoleCheckBox).
								Label(alias).
								Checked(false).
								Disabled(true).
								Style(
									s.Direction(s.Horizontal),
									s.Width(s.Fill),
									s.Align(s.Center),
									s.Justify(s.SpaceBetween),
									s.Padding(pal.rowPadV, 10, pal.rowPadV, pal.rowIndentL),
									s.Gap(8),
									s.Opacity(0.74),
								)
							if cand.ConflictNote != "" {
								row.Tooltip(cand.ConflictNote)
							}
							row.Children(func() {
								ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(8), s.Grow(1), s.MinWidth(0)).Children(func() {
									ui.Box().Style(
										s.Width(14),
										s.Height(14),
										s.Radius(4),
										s.NoShrink(true),
										s.Background(s.Transparent),
										s.BorderWidth(1.5),
										s.BorderColor(pal.mutedColor),
									)
									ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Overflow(s.ClipX), s.Gap(1)).Children(func() {
										ui.Text(alias).Style(
											s.FontSize(12),
											s.FontWeight(s.Medium),
											s.TextColor(pal.subColor),
											s.MinWidth(0),
											s.SingleLine(true),
											s.Ellipsis("..."),
										)
										ui.Text(target).Style(
											s.FontSize(11),
											s.Font(monoFontFamily),
											s.FontFeatures("tnum"),
											s.TextColor(pal.mutedColor),
											s.SingleLine(true),
											s.Ellipsis("..."),
										)
									})
								})
								renderCompactBadge("已存在", toneSubtle)
							})
							continue
						}

						isChecked := func() bool {
							return st.selectedSig.Get()[cand.ID]
						}
						rowEl := ui.Row().
							Focusable().
							Role(ui.RoleCheckBox).
							Label(alias).
							Checked(isChecked).
							Style(
								s.Direction(s.Horizontal),
								s.Width(s.Fill),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Padding(pal.rowPadV, 10, pal.rowPadV, pal.rowIndentL),
								s.Gap(8),
								s.Cursor(s.CursorPointer),
								s.Hover(s.Background(pal.rowHover)),
							)
						withButtonFX(rowEl, buttonFXOptions{tone: fxTonePrimary, radius: 5}, func() {
							st.toggleCandidate(cand.ID)
						}).Children(func() {
							ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(8), s.Grow(1), s.MinWidth(0)).Children(func() {
								ui.Show(isChecked, func() {
									ui.Box().Style(
										s.Width(14),
										s.Height(14),
										s.Radius(4),
										s.NoShrink(true),
										s.Align(s.Center),
										s.Justify(s.Center),
										s.Background(pal.checkBg),
									).Children(func() {
										ui.Icon(svgCheck).Style(s.Width(10), s.Height(10), s.TextColor(pal.checkFg))
									})
								}, func() {
									ui.Box().Style(
										s.Width(14),
										s.Height(14),
										s.Radius(4),
										s.NoShrink(true),
										s.Background(s.Transparent),
										s.BorderWidth(1.5),
										s.BorderColor(pal.checkBorder),
									)
								})

								ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Overflow(s.ClipX), s.Gap(1)).Children(func() {
									ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(5)).Children(func() {
										ui.Text(alias).Style(
											s.FontSize(12),
											s.FontWeight(s.Semibold),
											s.TextColor(pal.titleColor),
											s.MinWidth(0),
											s.SingleLine(true),
											s.Ellipsis("..."),
										)
										if cand.SkippedKey {
											renderCompactBadge("无私钥", toneAmber)
										}
									})
									ui.Text(target).Style(
										s.FontSize(11),
										s.Font(monoFontFamily),
										s.FontFeatures("tnum"),
										s.TextColor(pal.mutedColor),
										s.SingleLine(true),
										s.Ellipsis("..."),
									)
								})
							})
						})
					}
				})
		})
	})
}

// renderGuideImportPad renders the emerald dot-pad grouped host import step inside Setup Guide.
func (a *App) renderGuideImportPad(
	c *ui.Context,
	st *importViewState,
	viewAlive *atomic.Bool,
	isWin bool,
	figRadius float32,
	rowRadius float32,
) {
	cardBase := s.Of(
		s.Width(s.Fill),
		s.Background(guideRowBg),
		s.BorderWidth(1),
		s.BorderColor(guideRule),
	)
	if !isWin {
		cardBase = s.Of(cardBase, s.Shadow(s.BoxShadow{Y: 3, Blur: 10, Color: guideRowShadow}))
	}
	pal := importCardPalette{
		cardRadius:   rowRadius,
		cardStyle:    cardBase,
		headerBg:     s.Background(s.Transparent),
		dividerColor: guideRule,
		checkBg:      guideButtonBg,
		checkFg:      guideButtonFg,
		checkBorder:  guideMuted,
		titleColor:   guideInk,
		subColor:     guideBody,
		mutedColor:   guideMuted,
		accentColor:  guideAccent,
		rowHover:     colorEmeraldSoft,
		rowPadV:      6,
		rowIndentL:   24,
	}

	renderGuideDotPad(figRadius, func() {
		// Pad header: left "发现 M 个软件 · 共 N 台" (or "未检测到会话"), right global "全选"/"清空".
		ui.Row().Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Gap(6),
		).Children(func() {
			ui.Text(func() string {
				return formatImportOverview(st.candidatesSig.Get())
			}).Style(
				s.FontSize(12),
				s.TextColor(guideBody),
				s.MinWidth(0),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)

			ui.DynamicOn(func() int {
				cands := st.candidatesSig.Get()
				total := st.selectableCount(cands)
				if total == 0 {
					return 0
				}
				if st.selectedCount(cands, st.selectedSig.Get()) == total {
					return 2
				}
				return 1
			}, func(mode int) {
				if mode == 0 {
					return
				}
				if mode == 2 {
					guidePadHeaderAction("清空", nil, nil, func() {
						st.clearAll(st.candidatesSig.Peek())
					})
					return
				}
				guidePadHeaderAction("全选", nil, nil, func() {
					st.selectAll(st.candidatesSig.Peek())
				})
			})
		})

		// Grouped collapsible software cards or empty hint card.
		ui.DynamicOnFunc(st.candidatesSig.Get, func(cands []importer.Candidate) {
			if len(cands) == 0 {
				emptyStyle := s.Of(
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Radius(rowRadius),
					s.Background(guideRowBg),
					s.BorderWidth(1),
					s.BorderColor(guideRule),
				)
				if !isWin {
					emptyStyle = s.Of(emptyStyle, s.Shadow(s.BoxShadow{Y: 3, Blur: 10, Color: guideRowShadow}))
				}
				ui.Box().Style(emptyStyle).Children(func() {
					ui.Text("暂未检测到本地工具会话，可直接从文件导入或跳过。").Style(
						s.Width(s.Fill),
						s.FontSize(12),
						s.LineHeight(1.48),
						s.TextColor(guideBody),
					)
				})
				return
			}

			groups := groupImportCandidates(cands)
			ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(198)).Children(func() {
				ui.Column().Style(s.Width(s.Fill), s.PaddingRight(4), s.Gap(6)).Children(func() {
					for _, grp := range groups {
						renderImportSoftwareGroupCard(st, grp, pal)
					}
				})
			})
		}, candidatesEqual)

		// Action bar: secondary "从文件导入" + primary "导入所选 (N)".
		ui.Row().Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Gap(8),
			s.PaddingTop(2),
		).Children(func() {
			actionButtonWithTone("从文件导入", guidePadActionSecondaryStyle(), fxToneNeutral, 6, func() {
				st.triggerPickFile(a, c, viewAlive)
			})

			impBtn := ui.Box().
				Focusable().
				Role(ui.RoleButton).
				Label("导入所选").
				Style(guidePadActionPrimaryStyle(), s.Grow(1))
			withButtonFX(impBtn, buttonFXOptions{
				tone:   fxTonePrimary,
				radius: 6,
				disabledFn: func() bool {
					return st.selectedCount(st.candidatesSig.Get(), st.selectedSig.Get()) == 0
				},
				peekDisabled: func() bool {
					return st.selectedCount(st.candidatesSig.Peek(), st.selectedSig.Peek()) == 0
				},
			}, func() {
				st.runImportSelected(a)
			}).Children(func() {
				ui.Text(func() string {
					n := st.selectedCount(st.candidatesSig.Get(), st.selectedSig.Get())
					return fmt.Sprintf("导入所选 (%d)", n)
				}).Style(s.NoWrap(true))
			})
		})

		ui.Show(func() bool {
			return st.feedbackSig.Get() != ""
		}, func() {
			ui.Text(st.feedbackSig).Style(
				s.Width(s.Fill),
				s.FontSize(12),
				s.LineHeight(1.4),
				s.TextColor(func() s.Color {
					if st.feedbackErrSig.Get() {
						return colorRoseText
					}
					return guideAccent
				}),
			)
		})
	})
}

// renderImportView renders the dedicated Settings -> "导入主机" page with collapsible software group cards.
func (a *App) renderImportView(
	c *ui.Context,
	modeSig *ui.Signal[pageMode],
	st *importViewState,
	viewAlive *atomic.Bool,
	isWin bool,
) {
	back := func() {
		modeSig.Set(pageSettings)
	}

	cardRadius := float32(10)
	btnRadius := float32(8)
	if isWin {
		cardRadius = 6
		btnRadius = 6
	}

	pal := importCardPalette{
		cardRadius:   cardRadius,
		cardStyle:    groupCardStyle,
		headerBg:     s.Background(s.Transparent),
		dividerColor: hairlineColor,
		checkBg:      colorEmerald,
		checkFg:      s.RGB(255, 255, 255),
		checkBorder:  textSecondary,
		titleColor:   textPrimary,
		subColor:     textSecondary,
		mutedColor:   textSecondary,
		accentColor:  colorEmeraldText,
		rowHover:     rowHoverBg,
		rowPadV:      7,
		rowIndentL:   26,
	}

	// Header: back button + "导入主机" (auto-scanned on entry; no manual rescan button).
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
				ui.Text("导入主机").Style(headerTitleStyle)
			})
		})

	// Overview + global "全选"/"清空" toolbar.
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Gap(8),
	).Children(func() {
		ui.Text(func() string {
			return formatImportOverview(st.candidatesSig.Get())
		}).Style(
			sectionLabelStyle,
			s.MinWidth(0),
			s.SingleLine(true),
			s.Ellipsis("..."),
		)

		ui.DynamicOn(func() int {
			cands := st.candidatesSig.Get()
			total := st.selectableCount(cands)
			if total == 0 {
				return 0
			}
			if st.selectedCount(cands, st.selectedSig.Get()) == total {
				return 2
			}
			return 1
		}, func(mode int) {
			if mode == 0 {
				return
			}
			toggleStyle := s.Of(
				s.Padding(3, 8),
				s.Radius(6),
				s.TextColor(colorEmeraldText),
				s.FontSize(11.5),
				s.FontWeight(s.Semibold),
				s.Cursor(s.CursorPointer),
				s.Hover(s.Background(colorEmeraldSoft)),
			)
			if mode == 2 {
				actionButtonWithTone("清空", toggleStyle, fxTonePrimary, 6, func() {
					st.clearAll(st.candidatesSig.Peek())
				})
				return
			}
			actionButtonWithTone("全选", toggleStyle, fxTonePrimary, 6, func() {
				st.selectAll(st.candidatesSig.Peek())
			})
		})
	})

	// Scrollable grouped software cards or empty state card.
	ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill)).Children(func() {
		ui.DynamicOnFunc(st.candidatesSig.Get, func(cands []importer.Candidate) {
			if len(cands) == 0 {
				ui.Box().Style(groupCardStyle, s.Radius(cardRadius), s.Padding(16, 14), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
					ui.Text("未检测到本地会话，可从文件导入").Style(
						s.FontSize(12),
						s.TextColor(textSecondary),
					)
				})
				return
			}

			groups := groupImportCandidates(cands)
			ui.Column().Style(s.Width(s.Fill), s.PaddingRight(4), s.Gap(8)).Children(func() {
				for _, grp := range groups {
					renderImportSoftwareGroupCard(st, grp, pal)
				}
			})
		}, candidatesEqual)
	})

	// Feedback line.
	ui.Show(func() bool {
		return st.feedbackSig.Get() != ""
	}, func() {
		ui.Text(st.feedbackSig).Style(
			s.Width(s.Fill),
			s.FontSize(11.5),
			s.TextColor(func() s.Color {
				if st.feedbackErrSig.Get() {
					return colorRoseText
				}
				return colorEmeraldText
			}),
		)
	})

	// Footer: "从文件导入" on left, primary "导入所选 (N)" on right.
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
		actionButtonWithTone("从文件导入", s.Of(secondaryActionBtnStyle, s.Radius(btnRadius)), fxToneNeutral, btnRadius, func() {
			st.triggerPickFile(a, c, viewAlive)
		})

		impBtn := ui.Box().
			Focusable().
			Role(ui.RoleButton).
			Label("导入所选").
			Style(primaryActionBtnStyle, s.Radius(btnRadius), s.NoShrink(true))
		withButtonFX(impBtn, buttonFXOptions{
			tone:   fxTonePrimary,
			radius: btnRadius,
			disabledFn: func() bool {
				return st.selectedCount(st.candidatesSig.Get(), st.selectedSig.Get()) == 0
			},
			peekDisabled: func() bool {
				return st.selectedCount(st.candidatesSig.Peek(), st.selectedSig.Peek()) == 0
			},
		}, func() {
			st.runImportSelected(a)
		}).Children(func() {
			ui.Text(func() string {
				n := st.selectedCount(st.candidatesSig.Get(), st.selectedSig.Get())
				return fmt.Sprintf("导入所选 (%d)", n)
			}).Style(s.NoWrap(true))
		})
	})
}
