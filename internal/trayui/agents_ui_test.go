package trayui

import (
	"bytes"
	"context"
	"encoding/json"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
	"ssh-continue/skills"
)

func TestAgentRedesignSevenStatesDialogsBatchIsolationAndShots(t *testing.T) {
	mgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)

	var (
		mu             sync.Mutex
		openedDirs     []string
		updatedBatches [][]string
		removedBatches [][]string
	)

	makeSevenStateAgents := func() []ipc.AgentStatus {
		return []ipc.AgentStatus{
			{
				ID:           ipc.AgentCodex,
				Name:         "Codex",
				Detected:     true,
				Configured:   true,
				State:        ipc.AgentStateConfigured,
				BaseDir:      `C:\Users\dev\.codex`,
				CLIAvailable: true,
				Rule: ipc.AgentArtifactStatus{
					State:         ipc.ArtifactCurrent,
					Version:       skills.RuleVersion,
					TargetVersion: skills.RuleVersion,
					Path:          `C:\Users\dev\.codex\AGENTS.md`,
				},
				Skill: ipc.AgentArtifactStatus{
					State:         ipc.ArtifactCurrent,
					Version:       skills.SkillVersion,
					TargetVersion: skills.SkillVersion,
					Path:          `C:\Users\dev\.codex\skills\ressh\SKILL.md`,
				},
			},
			{
				ID:             ipc.AgentClaude,
				Name:           "Claude Code",
				Detected:       true,
				Configured:     true,
				Outdated:       true,
				LegacyDetected: true,
				State:          ipc.AgentStateOutdated,
				BaseDir:        `C:\Users\dev\.claude`,
				Rule: ipc.AgentArtifactStatus{
					State:          ipc.ArtifactOutdated,
					Version:        "1.0.0",
					TargetVersion:  skills.RuleVersion,
					Path:           `C:\Users\dev\.claude\CLAUDE.md`,
					LegacyDetected: true,
				},
				Skill: ipc.AgentArtifactStatus{
					State:         ipc.ArtifactCurrent,
					Version:       skills.SkillVersion,
					TargetVersion: skills.SkillVersion,
					Path:          `C:\Users\dev\.claude\skills\ressh\SKILL.md`,
				},
			},
			{
				ID:         ipc.AgentAntigravity,
				Name:       "Antigravity",
				Detected:   true,
				CanRestart: true,
				State:      ipc.AgentStateIncomplete,
				BaseDir:    `C:\Users\dev\.gemini`,
				Rule: ipc.AgentArtifactStatus{
					State:         ipc.ArtifactCurrent,
					Version:       skills.RuleVersion,
					TargetVersion: skills.RuleVersion,
					Path:          `C:\Users\dev\.gemini\GEMINI.md`,
				},
				Skill: ipc.AgentArtifactStatus{
					State:         ipc.ArtifactMissing,
					TargetVersion: skills.SkillVersion,
					Path:          `C:\Users\dev\.gemini\config\skills\ressh\SKILL.md`,
				},
			},
			{
				ID:           ipc.AgentCursor,
				Name:         "Cursor",
				Detected:     true,
				Configured:   true,
				Running:      true,
				CanRestart:   true,
				NeedsRestart: true,
				State:        ipc.AgentStateNeedsRestart,
				BaseDir:      `C:\Users\dev\.cursor`,
				Rule: ipc.AgentArtifactStatus{
					State:         ipc.ArtifactCurrent,
					Version:       skills.RuleVersion,
					TargetVersion: skills.RuleVersion,
					Path:          `C:\Users\dev\.cursor\rules\ressh.mdc`,
				},
				Skill: ipc.AgentArtifactStatus{
					State:         ipc.ArtifactCurrent,
					Version:       skills.SkillVersion,
					TargetVersion: skills.SkillVersion,
					Path:          `C:\Users\dev\.cursor\skills\ressh\SKILL.md`,
				},
			},
			{
				ID:             ipc.AgentWorkBuddy,
				Name:           "WorkBuddy AI",
				Detected:       true,
				CanRestart:     true,
				State:          ipc.AgentStateConflict,
				BaseDir:        `C:\Users\dev\.workbuddy`,
				ConflictReason: "规则块内容已被手动修改",
				Rule: ipc.AgentArtifactStatus{
					State:          ipc.ArtifactConflict,
					TargetVersion:  skills.RuleVersion,
					Path:           `C:\Users\dev\.workbuddy\rules\ressh.md`,
					ConflictReason: "规则块内容已被手动修改",
				},
				Skill: ipc.AgentArtifactStatus{
					State:         ipc.ArtifactCurrent,
					Version:       skills.SkillVersion,
					TargetVersion: skills.SkillVersion,
					Path:          `C:\Users\dev\.workbuddy\skills\ressh\SKILL.md`,
				},
			},
			{
				ID:         ipc.AgentTrae,
				Name:       "TRAE",
				Detected:   true,
				CanRestart: true,
				State:      ipc.AgentStateError,
				BaseDir:    `C:\Users\dev\.trae`,
				Error:      "读取规则文件权限不足",
				Rule: ipc.AgentArtifactStatus{
					State:         ipc.ArtifactError,
					TargetVersion: skills.RuleVersion,
					Path:          `C:\Users\dev\.trae\user_rules.md`,
					Error:         "读取规则文件权限不足",
				},
				Skill: ipc.AgentArtifactStatus{
					State:         ipc.ArtifactMissing,
					TargetVersion: skills.SkillVersion,
					Path:          `C:\Users\dev\.trae\skills\ressh\SKILL.md`,
				},
			},
			{
				ID:         ipc.AgentQoder,
				Name:       "Qoder",
				Detected:   false,
				CanRestart: true,
				State:      ipc.AgentStateNotConfigured,
				BaseDir:    `C:\Users\dev\.qoder`,
			},
		}
	}

	curAgents := makeSevenStateAgents()

	buildReport := func() ipc.CompatReport {
		mu.Lock()
		defer mu.Unlock()
		return ipc.CompatReport{
			CLIFound:           true,
			CLIInPath:          true,
			ServiceOnline:      true,
			ProtocolVersion:    ipc.ProtocolVersion,
			ProtocolCompatible: true,
			PS7Found:           true,
			PS7State:           ipc.PS7Installed,
			Agents:             slices.Clone(curAgents),
		}
	}

	buildDoctor := func() ipc.AgentDoctorReport {
		rep := buildReport()
		return ipc.AgentDoctorReport{
			DoctorReport: ipc.DoctorReport{
				Ready:         true,
				ServiceOnline: true,
				CLI: ipc.DoctorCLIInfo{
					Installed:          true,
					AvailableInProcess: true,
					InPath:             true,
					Path:               `C:\Users\dev\AppData\Local\Programs\ReSSH\bin\ressh.exe`,
				},
				Agents: rep.Agents,
			},
			RuleVersion:  skills.RuleVersion,
			SkillVersion: skills.SkillVersion,
			Summary: ipc.AgentDoctorSummary{
				Total:          7,
				Detected:       6,
				Configured:     1,
				Outdated:       1,
				Incomplete:     1,
				NeedsRestart:   1,
				Conflict:       1,
				Error:          1,
				LegacyDetected: 1,
			},
			Suggestions: []string{
				"Claude Code 存在旧版配置，可点击「全部更新」安全迁移",
				"WorkBuddy AI 存在本地冲突，请检查后再决定是否覆盖",
			},
		}
	}

	app := NewWithConfig(Config{
		AppName:         "常连",
		AppSlogan:       "一次认证，处处复用。",
		Manager:         mgr,
		OS:              "windows",
		IsWindows:       true,
		AIRuleSnippet:   ipc.AIRuleSnippet,
		AISkillContent:  ipc.AISkillContent,
		FormatAgentRule: ipc.FormatAgentRule,
		DetectCompat:    buildReport,
		RunAgentDoctor:  buildDoctor,
		OpenDirectory: func(dir string) error {
			mu.Lock()
			openedDirs = append(openedDirs, dir)
			mu.Unlock()
			return nil
		},
		RestartAgent: func(ctx context.Context, id string) error {
			return nil
		},
		UpdateAgents: func(ids []string) []ipc.AgentOpResult {
			mu.Lock()
			defer mu.Unlock()
			updatedBatches = append(updatedBatches, slices.Clone(ids))
			// Partial failure isolation: Claude Code succeeds, Antigravity fails without blocking Claude!
			var out []ipc.AgentOpResult
			for _, id := range ids {
				if id == ipc.AgentClaude {
					for i := range curAgents {
						if curAgents[i].ID == ipc.AgentClaude {
							curAgents[i].State = ipc.AgentStateConfigured
							curAgents[i].Outdated = false
							curAgents[i].LegacyDetected = false
							curAgents[i].Rule.State = ipc.ArtifactCurrent
							curAgents[i].Rule.Version = skills.RuleVersion
						}
					}
					out = append(out, ipc.AgentOpResult{ID: id, Name: "Claude Code", Action: "update", Changed: true, Migrated: true})
				} else {
					out = append(out, ipc.AgentOpResult{ID: id, Name: "Antigravity", Action: "update", Error: "目标文件被占用"})
				}
			}
			return out
		},
		UninstallAgents: func(ids []string) []ipc.AgentOpResult {
			mu.Lock()
			defer mu.Unlock()
			removedBatches = append(removedBatches, slices.Clone(ids))
			var out []ipc.AgentOpResult
			for _, id := range ids {
				if id == ipc.AgentWorkBuddy {
					// Conflict file is never deleted; report error cleanly without blocking others.
					out = append(out, ipc.AgentOpResult{ID: id, Name: "WorkBuddy AI", Action: "uninstall", Error: "检测到手改冲突，已保留用户文件"})
					continue
				}
				for i := range curAgents {
					if curAgents[i].ID == id {
						curAgents[i].State = ipc.AgentStateNotConfigured
						curAgents[i].Configured = false
						curAgents[i].Outdated = false
						curAgents[i].NeedsRestart = false
					}
				}
				out = append(out, ipc.AgentOpResult{ID: id, Name: id, Action: "uninstall", Changed: true})
			}
			return out
		},
	})
	app.initialMode = pageSettings
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, maxPopoverHeight)
	defer tt.Close()

	// 1. Collapsed header shows highest-priority conflict badge "有冲突".
	if !tt.HasText("Agent 配置") || !tt.HasText("有冲突") {
		t.Fatalf("expected collapsed Agent 配置 with 有冲突 badge, texts: %q", tt.Texts())
	}

	// 2. Expand Agent 配置 -> verify all 6 detected states rendered & undetected Qoder folded in 未检测 (1).
	if err := tt.Click("Agent 配置"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"一键配置", "全部更新", "更多", "Codex", "已配置", "Claude Code", "待更新", "Antigravity", "不完整", "Cursor", "需重启", "WorkBuddy AI", "有冲突", "TRAE", "异常", "未检测 (1)"} {
		if !tt.HasText(want) {
			t.Fatalf("Settings Agent 配置 missing %q; texts: %q", want, tt.Texts())
		}
	}
	// Cursor is needs_restart & Running -> must NOT show duplicate 运行中 badge alongside 需重启!
	// (Only 复用服务 in 环境检测 may display 运行中, so count of exact "运行中" texts must be <= 1.)
	runningCount := 0
	for _, txt := range tt.Texts() {
		if txt == "运行中" {
			runningCount++
		}
	}
	if runningCount > 1 {
		t.Fatalf("needs_restart agent Cursor must not render duplicate 运行中 badge (count=%d); texts: %q", runningCount, tt.Texts())
	}
	// Qoder is collapsed inside 未检测 (1).
	if tt.HasText("Qoder") {
		t.Fatalf("undetected Qoder should be folded under 未检测 (1)")
	}

	// 3. Batch update ("全部更新") -> Claude succeeds while Antigravity fails without blocking Claude!
	if err := tt.Click("全部更新"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已更新 1 个，1 个失败") {
		t.Fatalf("expected partial batch update feedback 已更新 1 个，1 个失败, texts: %q", tt.Texts())
	}
	mu.Lock()
	gotUpd := slices.Clone(updatedBatches)
	mu.Unlock()
	if len(gotUpd) != 1 || !slices.Equal(gotUpd[0], []string{ipc.AgentClaude, ipc.AgentAntigravity}) {
		t.Fatalf("expected UpdateAgents([claude antigravity]), got %v", gotUpd)
	}

	// 4. More menu -> 规则 preview modal copies exact skills.RuleMarkdown bytes!
	if err := tt.Click("更多"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("规则"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("通用规则") || !tt.HasText("v"+skills.RuleVersion) {
		t.Fatalf("expected 通用规则 preview modal with version, texts: %q", tt.Texts())
	}
	if err := tt.Click("复制"); err != nil {
		t.Fatal(err)
	}
	if tt.Clipboard() != skills.RuleMarkdown {
		t.Fatalf("copied rule differs from embedded skills.RuleMarkdown")
	}
	if err := tt.Click("关闭"); err != nil {
		t.Fatal(err)
	}

	// 5. More menu -> Skill preview modal copies exact skills.SkillMarkdown bytes!
	if err := tt.Click("更多"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("Skill"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("ReSSH Skill") || !tt.HasText("v"+skills.SkillVersion) {
		t.Fatalf("expected ReSSH Skill preview modal with version, texts: %q", tt.Texts())
	}
	if err := tt.Click("复制"); err != nil {
		t.Fatal(err)
	}
	if tt.Clipboard() != skills.SkillMarkdown {
		t.Fatalf("copied skill differs from embedded skills.SkillMarkdown")
	}
	if err := tt.Click("关闭"); err != nil {
		t.Fatal(err)
	}

	// 6. More menu -> 诊断 modal shows structured report & copies valid JSON!
	if err := tt.Click("更多"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("诊断"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Agent 诊断", "需处理", "建议", "复制 JSON"} {
		if !tt.HasText(want) {
			t.Fatalf("Agent Doctor modal missing %q; texts: %q", want, tt.Texts())
		}
	}
	if err := tt.Click("复制 JSON"); err != nil {
		t.Fatal(err)
	}
	var parsedDoc ipc.AgentDoctorReport
	if err := json.Unmarshal([]byte(tt.Clipboard()), &parsedDoc); err != nil || parsedDoc.RuleVersion != skills.RuleVersion || len(parsedDoc.Agents) != 7 {
		t.Fatalf("copied Doctor JSON invalid: err=%v parsed=%+v", err, parsedDoc)
	}
	if err := tt.Click("关闭"); err != nil {
		t.Fatal(err)
	}

	// 7. Per-agent detail modal ("查看 WorkBuddy AI"): shows conflict reason, Rule/Skill versions & paths, tab switch, 打开目录, 复制!
	if err := tt.Click("查看 WorkBuddy AI"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"WorkBuddy AI", "有冲突", "规则块内容已被手动修改", `C:\Users\dev\.workbuddy\rules\ressh.md`} {
		if !tt.HasText(want) {
			t.Fatalf("WorkBuddy AI detail modal missing %q; texts: %q", want, tt.Texts())
		}
	}
	if err := tt.Click("打开目录"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	dirs1 := slices.Clone(openedDirs)
	mu.Unlock()
	if !slices.Equal(dirs1, []string{`C:\Users\dev\.workbuddy`}) {
		t.Fatalf("expected OpenDirectory called with WorkBuddy baseDir, got %v", dirs1)
	}
	// Switch to Skill tab inside detail modal and copy!
	if err := tt.Click("预览 Skill"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("复制"); err != nil {
		t.Fatal(err)
	}
	if tt.Clipboard() != skills.SkillMarkdown {
		t.Fatalf("detail modal Skill tab copy mismatch")
	}
	if err := tt.Click("关闭"); err != nil {
		t.Fatal(err)
	}

	// 8. Per-agent secondary action bar ("更多 Codex"): 打开目录 Codex & 移除 Codex!
	if err := tt.Click("更多 Codex"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("打开目录 Codex"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("移除 Codex"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("未配置") || !tt.HasText("已移除") {
		t.Fatalf("expected Codex transitioned to 未配置 after 移除 Codex, texts: %q", tt.Texts())
	}
	// Also verify conflict-safe single remove on WorkBuddy AI preserves conflict without deleting user files!
	if err := tt.Click("更多 WorkBuddy AI"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("移除 WorkBuddy AI"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("检测到手改冲突，已保留用户文件") {
		t.Fatalf("expected conflict protection error on 移除 WorkBuddy AI, texts: %q", tt.Texts())
	}

	// 9. Narrow window (296x380) horizontal overflow check on upgraded Settings Agent card.
	tt.Resize(296, 380)
	tt.Frame()
	for _, lbl := range []string{"返回", "一键配置", "全部更新", "更多", "查看 WorkBuddy AI", "更多 WorkBuddy AI"} {
		r, ok := tt.Find(lbl)
		if !ok {
			t.Fatalf("narrow Settings Agent view missing %q", lbl)
		}
		if r.X < 0 || r.X+r.W > 297 {
			t.Fatalf("narrow Settings Agent control %q overflows horizontally: %+v", lbl, r)
		}
	}
	tt.Resize(defaultPopoverWidth, maxPopoverHeight)
	tt.Frame()

	assertCleanReactivity(t, tt)

	// 10. Optional 2x dark + light Wave 2 screenshot generation (gated by SSH_CONTINUE_WAVE2_SHOT_DIR).
	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_WAVE2_SHOT_DIR")); shotDir != "" {
		if err := os.MkdirAll(shotDir, 0o755); err != nil {
			t.Fatalf("mkdir shotDir: %v", err)
		}

		// Reset agents to pristine multi-state showcase for screenshots.
		mu.Lock()
		curAgents = makeSevenStateAgents()
		mu.Unlock()

		saveShot := func(name string, initMode pageMode, dark bool, h float32, setup func(*ui.Tester)) {
			shotApp := NewWithConfig(Config{
				AppName:         "常连",
				AppSlogan:       "一次认证，处处复用。",
				Manager:         mgr,
				OS:              "windows",
				IsWindows:       true,
				AIRuleSnippet:   ipc.AIRuleSnippet,
				AISkillContent:  ipc.AISkillContent,
				FormatAgentRule: ipc.FormatAgentRule,
				PS7ShimSnippet:  ipc.PS7ShimSnippet,
				DetectCompat:    buildReport,
				RunAgentDoctor:  buildDoctor,
				OpenDirectory:   func(string) error { return nil },
				RestartAgent:    func(context.Context, string) error { return nil },
			})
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

		for _, theme := range []struct {
			suffix string
			dark   bool
		}{
			{"light", false},
			{"dark", true},
		} {
			// 1. Settings Agent 配置 expanded with multi-state badges + 更多 drawer open
			saveShot("wave2_settings_agents_states_"+theme.suffix+".png", pageSettings, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("Agent 配置")
				_ = st.Click("更多")
			})

			// 2. Agent Detail Modal (WorkBuddy AI with conflict reason + Rule/Skill + live rule preview)
			saveShot("wave2_agent_detail_dialog_"+theme.suffix+".png", pageSettings, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("Agent 配置")
				_ = st.Click("查看 WorkBuddy AI")
			})

			// 3. Agent Doctor Modal (CLI/PATH/Service/7 Agents + Suggestions)
			saveShot("wave2_agent_doctor_dialog_"+theme.suffix+".png", pageSettings, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("Agent 配置")
				_ = st.Click("更多")
				_ = st.Click("诊断")
			})

			// 4. Windows Setup Guide Step 2 upgraded 7-state Agent panel
			saveShot("wave2_guide_step2_agents_"+theme.suffix+".png", pageGuide, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("2 · Agent")
			})
		}
	}
}
