package trayui

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/core"
	"ssh-continue/internal/importer"
	"ssh-continue/internal/ipc"
	"ssh-continue/internal/platform"
	"ssh-continue/internal/sshcfg"
)

var forbiddenGuideOSPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bmac\s*os\b`),
	regexp.MustCompile(`(?i)\bos\s*x\b`),
	regexp.MustCompile(`(?i)\bmacos\b`),
	regexp.MustCompile(`(?i)\bmac\b`),
	regexp.MustCompile(`(?i)\bdarwin\b`),
	regexp.MustCompile(`(?i)\bwindows\b`),
	regexp.MustCompile(`(?i)\bwin(10|11|32|64)?\b`),
	regexp.MustCompile(`(?i)\blinux\b`),
	regexp.MustCompile(`(?i)\bubuntu\b`),
	regexp.MustCompile(`(?i)\bdebian\b`),
	regexp.MustCompile(`操作系统|切换系统|选择系统|系统选择|系统平台`),
}

func assertNoOSNames(t *testing.T, label, text string) {
	t.Helper()
	for _, re := range forbiddenGuideOSPatterns {
		if m := re.FindString(text); m != "" {
			t.Fatalf("%s contains forbidden OS/selector string %q in %q", label, m, text)
		}
	}
}

func TestGuidePlatformCopyAndNoOSLeakage(t *testing.T) {
	cases := []struct {
		name           string
		targetOS       string
		isWin          bool
		wantSetupCount int
		wantEntry      string
		wantStep3Title string
		wantTermHeader string
		wantCmd        string
		wantOut        string
		wantStep3FAQ   string
		wantHelpTerms  []string
	}{
		{
			name:           "darwin",
			targetOS:       "darwin",
			isWin:          false,
			wantSetupCount: 2,
			wantEntry:      "校验 ~/.ssh/config 复用配置",
			wantStep3Title: "检查 SSH 主连接",
			wantTermHeader: "终端 · 示例",
			wantCmd:        "ssh -O check dev",
			wantOut:        "Master running (pid=4821)",
			wantStep3FAQ:   "找不到主连接？",
			wantHelpTerms:  []string{"主机管理", "连接复用", "认证与排错", "终端、脚本与 AI", "会改动什么？", "ControlPath", "scp ./file.txt dev:/tmp/"},
		},
		{
			name:           "windows",
			targetOS:       "windows",
			isWin:          true,
			wantSetupCount: 4,
			wantEntry:      "确认 ressh、PATH 与复用服务就绪",
			wantStep3Title: "用 ressh 验证复用",
			wantTermHeader: "PowerShell · 示例",
			wantCmd:        `ressh exec dev -- "hostname"`,
			wantOut:        "dev-server",
			wantStep3FAQ:   "找不到 ressh？",
			wantHelpTerms:  []string{"主机管理", "连接复用", "认证与排错", "终端、脚本与 AI", "检测未通过", "PowerShell 7 集成", "Agent 配置", "WorkBuddy AI", "TRAE", "Qoder", "ressh cp ./file.txt dev:/tmp/file.txt"},
		},
		{
			name:           "linux",
			targetOS:       "linux",
			isWin:          false,
			wantSetupCount: 2,
			wantEntry:      "校验 ~/.ssh/config 复用配置",
			wantStep3Title: "检查 SSH 主连接",
			wantTermHeader: "Shell · 示例",
			wantCmd:        "ssh -O check dev",
			wantOut:        "Master running (pid=4821)",
			wantStep3FAQ:   "找不到主连接？",
			wantHelpTerms:  []string{"主机管理", "连接复用", "认证与排错", "终端、脚本与 AI", "只想先试用？", "ControlPath", "sftp dev"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plat := resolveGuidePlatform(tc.targetOS, tc.isWin)
			brandName := "常连"
			spec := buildGuideSpec(plat, brandName)

			// 1. Validate SetupSteps & UsageSteps directly for zero OS leakage.
			if len(spec.SetupSteps) != tc.wantSetupCount {
				t.Fatalf("%s setup step count = %d, want %d", tc.name, len(spec.SetupSteps), tc.wantSetupCount)
			}
			checkStepClean := func(prefix string, st guideStepSpec) {
				assertNoOSNames(t, prefix+".NavLabel", st.NavLabel)
				assertNoOSNames(t, prefix+".Title", st.Title)
				assertNoOSNames(t, prefix+".Body", st.Body)
				assertNoOSNames(t, prefix+".Figure.HeaderLeft", st.Figure.HeaderLeft)
				assertNoOSNames(t, prefix+".Figure.HeaderRight", st.Figure.HeaderRight)
				assertNoOSNames(t, prefix+".Figure.Caption", st.Figure.Caption)
				assertNoOSNames(t, prefix+".FAQ.Title", st.FAQ.Title)
				assertNoOSNames(t, prefix+".FAQ.Body", st.FAQ.Body)
				assertNoOSNames(t, prefix+".BackLabel", st.BackLabel)
				assertNoOSNames(t, prefix+".SecondaryNext", st.SecondaryNext)
				assertNoOSNames(t, prefix+".NextLabel", st.NextLabel)
			}
			for i, st := range spec.SetupSteps {
				checkStepClean("setupStep", st)
				if i == 0 && !strings.Contains(st.Body, tc.wantEntry) {
					t.Fatalf("setup step 0 body = %q, want substring %q", st.Body, tc.wantEntry)
				}
			}
			for _, st := range spec.UsageSteps {
				checkStepClean("usageStep", st)
			}
			if spec.UsageSteps[2].Title != tc.wantStep3Title ||
				spec.UsageSteps[2].Figure.HeaderLeft != tc.wantTermHeader ||
				spec.UsageSteps[2].Figure.Command != tc.wantCmd ||
				spec.UsageSteps[2].Figure.Output != tc.wantOut ||
				spec.UsageSteps[2].FAQ.Title != tc.wantStep3FAQ {
				t.Fatalf("unexpected usage step 3 spec for %s: %+v", tc.name, spec.UsageSteps[2])
			}
			if len(spec.HelpGroups) != 4 {
				t.Fatalf("expected 4 help groups, got %d", len(spec.HelpGroups))
			}

			var helpCombined strings.Builder
			for _, grp := range spec.HelpGroups {
				assertNoOSNames(t, "help.Title", grp.Title)
				assertNoOSNames(t, "help.Intro", grp.Intro)
				assertNoOSNames(t, "help.Commands", grp.Commands)
				helpCombined.WriteString(grp.Title)
				helpCombined.WriteByte('\n')
				helpCombined.WriteString(grp.Intro)
				helpCombined.WriteByte('\n')
				helpCombined.WriteString(grp.Commands)
				helpCombined.WriteByte('\n')
				for _, item := range grp.Items {
					assertNoOSNames(t, "help.Item.Title", item.Title)
					assertNoOSNames(t, "help.Item.Body", item.Body)
					helpCombined.WriteString(item.Title)
					helpCombined.WriteByte('\n')
					helpCombined.WriteString(item.Body)
					helpCombined.WriteByte('\n')
				}
			}
			for _, want := range tc.wantHelpTerms {
				if !strings.Contains(helpCombined.String(), want) {
					t.Fatalf("help catalog for %s missing %q", tc.name, want)
				}
			}

			// Also verify English brand "ReSSH" produces zero OS leakage.
			enSpec := buildGuideSpec(plat, "ReSSH")
			if !strings.Contains(enSpec.UsageSteps[0].Body, "ReSSH") || !strings.Contains(enSpec.HelpGroups[0].Intro, "ReSSH") {
				t.Fatalf("expected English brand ReSSH injected into guide spec")
			}
			assertNoOSNames(t, "enSpec.UsageStep1", enSpec.UsageSteps[0].Body)
			assertNoOSNames(t, "enSpec.HelpIntro", enSpec.HelpGroups[0].Intro)

			// 2. Render full UI tree via ui.Tester across Setup Guide -> Usage Guide -> Help Catalog.
			mgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)
			app := NewWithConfig(Config{
				AppName:   brandName,
				AppSlogan: "一次认证，处处复用。",
				Manager:   mgr,
				OS:        tc.targetOS,
				IsWindows: tc.isWin,
			})
			app.initialMode = pageGuide
			defer app.Close()

			tt := ui.NewTester(app.View, defaultPopoverWidth, 540)
			defer tt.Close()

			checkVisibleClean := func(stage string) {
				for _, txt := range tt.Texts() {
					assertNoOSNames(t, tc.name+"/"+stage+"/text", txt)
				}
				for _, acc := range tt.AccessAll() {
					assertNoOSNames(t, tc.name+"/"+stage+"/access", acc.Name)
				}
			}

			// Top 3-way segmented switcher and dynamic brand name must be visible.
			for _, seg := range []string{brandName, "配置", "使用", "帮助"} {
				if !tt.HasText(seg) {
					t.Fatalf("%s missing top switcher %q; texts: %q", tc.name, seg, tt.Texts())
				}
			}
			if tt.HasText("SSH Continue") {
				t.Fatalf("%s must not hardcode legacy SSH Continue name: %q", tc.name, tt.Texts())
			}

			if tc.isWin {
				// Setup Step 1
				if !tt.HasText("检测运行环境") || !tt.HasText(tc.wantEntry) || !tt.HasText("环境 · 实时检测") {
					t.Fatalf("%s setup step 1 missing expected text: %q", tc.name, tt.Texts())
				}
				if err := tt.Click("检测未通过怎么办？"); err != nil {
					t.Fatal(err)
				}
				if !tt.HasText("确认托盘应用正在运行") {
					t.Fatalf("%s setup step 1 FAQ did not expand: %q", tc.name, tt.Texts())
				}
				checkVisibleClean("setup1")

				// Setup Step 2
				if err := tt.Click("下一步：配置 Agent"); err != nil {
					t.Fatal(err)
				}
				if !tt.HasText("配置 AI Agent") || !tt.HasText("未检测到已安装") {
					t.Fatalf("%s setup step 2 missing expected text: %q", tc.name, tt.Texts())
				}
				if err := tt.Click("配置会改动哪些文件？"); err != nil {
					t.Fatal(err)
				}
				if !tt.HasText("仅写入受管理的 Skill") {
					t.Fatalf("%s setup step 2 FAQ did not expand: %q", tc.name, tt.Texts())
				}
				checkVisibleClean("setup2")

				// Setup Step 3 (Import hosts)
				if err := tt.Click("下一步：导入主机"); err != nil {
					t.Fatal(err)
				}
				if !tt.HasText("导入已有主机") || !tt.HasText("未检测到会话") || !tt.HasText("从文件导入") {
					t.Fatalf("%s setup step 3 missing expected text: %q", tc.name, tt.Texts())
				}
				if err := tt.Click("导入会读取密码吗？"); err != nil {
					t.Fatal(err)
				}
				if !tt.HasText("不读取任何第三方密码") {
					t.Fatalf("%s setup step 3 FAQ did not expand: %q", tc.name, tt.Texts())
				}
				checkVisibleClean("setup3")

				// Setup Step 4 (Restart & ready state)
				if err := tt.Click("下一步：重启生效"); err != nil {
					t.Fatal(err)
				}
				if !tt.HasText("重启并生效") || !tt.HasText("配置已就绪") || !tt.HasText("直接开始") || !tt.HasText("使用向导") {
					t.Fatalf("%s setup step 4 missing expected text: %q", tc.name, tt.Texts())
				}
				if err := tt.Click("重启会强制关闭软件吗？"); err != nil {
					t.Fatal(err)
				}
				checkVisibleClean("setup4")
			} else {
				// Setup Step 1 (Unix SSH mux check)
				if !tt.HasText("检查 SSH 复用") || !tt.HasText(tc.wantEntry) || !tt.HasText("SSH 复用 · 实时检测") {
					t.Fatalf("%s setup step 1 missing expected text: %q", tc.name, tt.Texts())
				}
				if err := tt.Click("开启会改动什么？"); err != nil {
					t.Fatal(err)
				}
				if !tt.HasText("Host * 复用块") {
					t.Fatalf("%s setup step 1 FAQ did not expand: %q", tc.name, tt.Texts())
				}
				checkVisibleClean("setup1")

				// Setup Step 2 (Import hosts)
				if err := tt.Click("下一步：导入主机"); err != nil {
					t.Fatal(err)
				}
				if !tt.HasText("导入已有主机") || !tt.HasText("未检测到会话") || !tt.HasText("直接开始") || !tt.HasText("使用向导") {
					t.Fatalf("%s setup step 2 missing expected text: %q", tc.name, tt.Texts())
				}
				if err := tt.Click("导入会读取密码吗？"); err != nil {
					t.Fatal(err)
				}
				if !tt.HasText("不读取任何第三方密码") {
					t.Fatalf("%s setup step 2 FAQ did not expand: %q", tc.name, tt.Texts())
				}
				checkVisibleClean("setup2")
			}

			// Seamless chain into Usage Guide (original 3 steps restored on ALL platforms!)
			if err := tt.Click("使用向导"); err != nil {
				t.Fatal(err)
			}
			wantEntryWhere := "从桌面托盘打开 " + brandName
			if tc.targetOS == "darwin" {
				wantEntryWhere = "从菜单栏打开 " + brandName
			} else if tc.isWin {
				wantEntryWhere = "从任务栏的系统托盘打开 " + brandName
			}
			if !tt.HasText("1 · 选主机") || !tt.HasText("找到你的主机") || !tt.HasText(wantEntryWhere) || !tt.HasText("主机 · 示例") || !tt.HasText("＋ 新建") {
				t.Fatalf("%s usage step 1 missing expected text: %q", tc.name, tt.Texts())
			}
			if err := tt.Click("新建主机要填什么？"); err != nil {
				t.Fatal(err)
			}
			checkVisibleClean("usage1")

			if err := tt.Click("下一步：连接"); err != nil {
				t.Fatal(err)
			}
			if !tt.HasText("2 · 连接") || !tt.HasText("连接并核对身份") || !tt.HasText("已连接 · 示例") || !tt.HasText("在线") {
				t.Fatalf("%s usage step 2 missing expected text: %q", tc.name, tt.Texts())
			}
			if err := tt.Click("连接失败怎么办？"); err != nil {
				t.Fatal(err)
			}
			checkVisibleClean("usage2")

			if err := tt.Click("下一步：验证复用"); err != nil {
				t.Fatal(err)
			}
			if !tt.HasText("3 · 验证复用") || !tt.HasText(tc.wantStep3Title) || !tt.HasText(tc.wantTermHeader) || !tt.HasText(tc.wantCmd) || !tt.HasText(tc.wantOut) {
				t.Fatalf("%s usage step 3 missing expected text: %q", tc.name, tt.Texts())
			}
			if err := tt.Click(tc.wantStep3FAQ); err != nil {
				t.Fatal(err)
			}
			checkVisibleClean("usage3")

			// Help Catalog via top segmented button "帮助"
			if err := tt.Click("帮助"); err != nil {
				t.Fatal(err)
			}
			if !tt.HasText("主机管理") || !tt.HasText("连接复用") || !tt.HasText("返回向导") {
				t.Fatalf("%s help catalog missing expected text: %q", tc.name, tt.Texts())
			}
			if tt.HasText("1 · 选主机") || tt.HasText("1 · 环境") || tt.HasText("1 · 复用配置") {
				t.Fatalf("%s step nav should be hidden in help catalog: %q", tc.name, tt.Texts())
			}
			checkVisibleClean("help")

			assertCleanReactivity(t, tt)
		})
	}
}

func TestGuideFirstOpenSkipFinishPersistenceAndSettingsReopen(t *testing.T) {
	// Helper that creates a fully wired app backed by a real settings.json file,
	// pre-existing terminal/window settings, host entry, and saved credentials.
	makeWiredApp := func(t *testing.T, settingsFile string, connectCount, muxEnableCount *atomic.Int32) (*App, *fakeCredStore, *core.Manager) {
		t.Helper()
		loader := &fakeLoader{
			hosts: []core.HostEntry{
				{Alias: "prod-web", HostName: "10.0.1.10", User: "deploy", Port: 22, Source: "ssh_config"},
			},
		}
		backend := newFakeBackend()
		backend.connected["prod-web"] = true
		backend.connectFn = func(_ context.Context, _ core.HostEntry, _ core.AuthPrompter, _ core.CredStore) error {
			if connectCount != nil {
				connectCount.Add(1)
			}
			return nil
		}
		creds := newFakeCredStore()
		_ = creds.Set("prod-web", core.CredPassword, "keep-me-secret")

		mgr := core.NewManager(loader, backend, creds, nil)
		if err := mgr.RefreshHosts(); err != nil {
			t.Fatal(err)
		}
		mgr.RefreshStatuses(context.Background())

		app := NewWithConfig(Config{
			AppName:   "常连",
			AppSlogan: "一次认证，处处复用。",
			Manager:   mgr,
			OS:        "darwin",
			LoadTerminalConfig: func() (platform.TerminalConfig, error) {
				return platform.LoadTerminalConfig(settingsFile)
			},
			SaveTerminalConfig: func(cfg platform.TerminalConfig) error {
				return platform.SaveTerminalConfig(settingsFile, cfg)
			},
			LoadWindowConfig: func() (platform.WindowConfig, error) {
				return platform.LoadWindowConfig(settingsFile)
			},
			SaveWindowConfig: func(cfg platform.WindowConfig) error {
				return platform.SaveWindowConfig(settingsFile, cfg)
			},
			LoadGuideConfig: func() (platform.GuideConfig, error) {
				return platform.LoadGuideConfig(settingsFile)
			},
			SaveGuideConfig: func(cfg platform.GuideConfig) error {
				return platform.SaveGuideConfig(settingsFile, cfg)
			},
			CheckSSHMux: func() sshcfg.MuxStatus {
				return sshcfg.MuxStatus{Enabled: false}
			},
			EnableSSHMux: func() error {
				if muxEnableCount != nil {
					muxEnableCount.Add(1)
				}
				return nil
			},
		})
		return app, creds, mgr
	}

	t.Run("SkipPersistsAndPreservesState", func(t *testing.T) {
		settingsFile := filepath.Join(t.TempDir(), "settings.json")
		wantTerm := platform.TerminalConfig{AppID: platform.TerminalCustom, CustomPath: "/Applications/Ghostty.app"}
		wantWin := platform.WindowConfig{Mode: platform.WindowModePinned, X: 220, Y: 140, HasPos: true}
		if err := platform.SaveTerminalConfig(settingsFile, wantTerm); err != nil {
			t.Fatal(err)
		}
		if err := platform.SaveWindowConfig(settingsFile, wantWin); err != nil {
			t.Fatal(err)
		}

		var connectCount, muxEnableCount atomic.Int32
		app, creds, _ := makeWiredApp(t, settingsFile, &connectCount, &muxEnableCount)
		defer app.Close()

		tt := ui.NewTester(app.View, defaultPopoverWidth, 536)
		defer tt.Close()

		// First open displays onboarding guide step 1.
		if !tt.HasText("检查 SSH 复用") || !tt.HasText("跳过向导") {
			t.Fatalf("expected guide on first open, texts: %q", tt.Texts())
		}
		if info, ok := tt.AccessNamed("1 · 复用配置"); !ok || info.Current != ui.CurrentStep {
			t.Fatalf("expected step 1 current=step, got ok=%v current=%v", ok, info.Current)
		}

		// Clicking skip persists guide_completed=true and returns to main panel.
		if err := tt.Click("跳过向导"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("常连") || !tt.HasText("prod-web") || tt.HasText("检查 SSH 复用") {
			t.Fatalf("expected return to main panel after skip, texts: %q", tt.Texts())
		}

		// Verify persistence & zero unintended side effects.
		gc, err := platform.LoadGuideConfig(settingsFile)
		if err != nil || !gc.Completed {
			t.Fatalf("expected guide_completed persisted after skip, got (%+v, %v)", gc, err)
		}
		if gotTerm, err := platform.LoadTerminalConfig(settingsFile); err != nil || gotTerm != wantTerm {
			t.Fatalf("terminal config clobbered: got (%+v, %v), want %+v", gotTerm, err, wantTerm)
		}
		if gotWin, err := platform.LoadWindowConfig(settingsFile); err != nil || gotWin != wantWin {
			t.Fatalf("window config clobbered: got (%+v, %v), want %+v", gotWin, err, wantWin)
		}
		if val, ok, _ := creds.Get("prod-web", core.CredPassword); !ok || val != "keep-me-secret" {
			t.Fatalf("saved credential modified: ok=%v val=%q", ok, val)
		}
		if connectCount.Load() != 0 || muxEnableCount.Load() != 0 {
			t.Fatalf("guide must not auto-connect or modify ssh config: connects=%d muxEnables=%d", connectCount.Load(), muxEnableCount.Load())
		}

		// Subsequent app launch against same settings.json goes directly to main panel.
		app2, _, _ := makeWiredApp(t, settingsFile, &connectCount, &muxEnableCount)
		defer app2.Close()
		tt2 := ui.NewTester(app2.View, defaultPopoverWidth, defaultPopoverHeight)
		defer tt2.Close()
		if !tt2.HasText("常连") || tt2.HasText("检查 SSH 复用") {
			t.Fatalf("expected direct main panel after persisted skip, texts: %q", tt2.Texts())
		}

		assertCleanReactivity(t, tt)
		assertCleanReactivity(t, tt2)
	})

	t.Run("WalkthroughNavBackHelpFinishAndSettingsReopen", func(t *testing.T) {
		settingsFile := filepath.Join(t.TempDir(), "settings.json")
		var connectCount, muxEnableCount atomic.Int32
		app, _, _ := makeWiredApp(t, settingsFile, &connectCount, &muxEnableCount)
		defer app.Close()

		tt := ui.NewTester(app.View, defaultPopoverWidth, 536)
		defer tt.Close()

		// Setup Step 1 -> Setup Step 2 -> Back -> Step 1 -> Step 2 -> chain to Usage Guide -> Steps 1/2/3.
		if err := tt.Click("下一步：导入主机"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("导入已有主机") || !tt.HasText("直接开始") || !tt.HasText("使用向导") {
			t.Fatalf("expected setup step 2, texts: %q", tt.Texts())
		}
		if err := tt.Click("‹ 返回"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("检查 SSH 复用") {
			t.Fatalf("expected return to setup step 1, texts: %q", tt.Texts())
		}
		if err := tt.Click("2 · 导入主机"); err != nil {
			t.Fatal(err)
		}
		if err := tt.Click("使用向导"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("找到你的主机") || !tt.HasText("1 · 选主机") {
			t.Fatalf("expected chained usage step 1, texts: %q", tt.Texts())
		}
		if err := tt.Click("3 · 验证复用"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("检查 SSH 主连接") {
			t.Fatalf("expected nav jump to usage step 3, texts: %q", tt.Texts())
		}
		if err := tt.Click("2 · 连接"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("连接并核对身份") {
			t.Fatalf("expected nav jump to usage step 2, texts: %q", tt.Texts())
		}
		if err := tt.Click("下一步：验证复用"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("检查 SSH 主连接") {
			t.Fatalf("expected usage step 3, texts: %q", tt.Texts())
		}

		// Open help catalog via top switcher "帮助", expand an item, return preserves usage step 3.
		if err := tt.Click("帮助"); err != nil {
			t.Fatal(err)
		}
		if err := tt.Click("已有 SSH 配置"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("读取 ~/.ssh/config 及其 Include") {
			t.Fatalf("expected help item expanded, texts: %q", tt.Texts())
		}
		if err := tt.Click("返回向导"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("检查 SSH 主连接") {
			t.Fatalf("expected returning from help back to usage step 3, texts: %q", tt.Texts())
		}

		// Finish persists and returns to main panel.
		if err := tt.Click("完成向导"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("常连") || tt.HasText("完成向导") {
			t.Fatalf("expected main panel after finish, texts: %q", tt.Texts())
		}
		gc, err := platform.LoadGuideConfig(settingsFile)
		if err != nil || !gc.Completed {
			t.Fatalf("expected guide_completed persisted after finish, got (%+v, %v)", gc, err)
		}

		// Reopen from Settings: both 配置向导 & 使用向导 buttons exist and open respective sections!
		if err := tt.Click("设置"); err != nil {
			t.Fatal(err)
		}
		tt.Scroll(ui.Point{X: 180, Y: 280}, 0, 260)
		if err := tt.Click("使用向导"); err != nil {
			t.Fatalf("failed clicking 使用向导 in Settings: %v", err)
		}
		if !tt.HasText("找到你的主机") || !tt.HasText("1 · 选主机") {
			t.Fatalf("expected 使用向导 to open usage step 1, texts: %q", tt.Texts())
		}
		tt.Key(0, ui.KeyEscape)
		if !tt.HasText("设置") || !tt.HasText("配置向导") || !tt.HasText("使用向导") {
			t.Fatalf("expected Escape in guide opened from Settings to return to Settings, texts: %q", tt.Texts())
		}

		if err := tt.Click("配置向导"); err != nil {
			t.Fatalf("failed clicking 配置向导 in Settings: %v", err)
		}
		if !tt.HasText("检查 SSH 复用") || !tt.HasText("1 · 复用配置") {
			t.Fatalf("expected 配置向导 to open setup step 1, texts: %q", tt.Texts())
		}

		// Escape inside Help returns to guide step; Escape in guide reopened from Settings returns to Settings.
		if err := tt.Click("帮助"); err != nil {
			t.Fatal(err)
		}
		tt.Key(0, ui.KeyEscape)
		if !tt.HasText("检查 SSH 复用") || tt.HasText("返回向导") {
			t.Fatalf("expected Escape in help to return to guide step, texts: %q", tt.Texts())
		}
		tt.Key(0, ui.KeyEscape)
		if !tt.HasText("设置") || !tt.HasText("配置向导") {
			t.Fatalf("expected Escape in guide opened from Settings to return to Settings, texts: %q", tt.Texts())
		}

		// Reopen 配置向导, go to Step 2, click 直接开始 -> returns cleanly to main panel with zero side effects.
		if err := tt.Click("配置向导"); err != nil {
			t.Fatal(err)
		}
		if err := tt.Click("下一步：导入主机"); err != nil {
			t.Fatal(err)
		}
		if err := tt.Click("直接开始"); err != nil {
			t.Fatal(err)
		}
		if !tt.HasText("常连") {
			t.Fatalf("expected main panel after clicking 直接开始, texts: %q", tt.Texts())
		}
		if connectCount.Load() != 0 || muxEnableCount.Load() != 0 {
			t.Fatalf("guide must not auto-connect or modify ssh config: connects=%d muxEnables=%d", connectCount.Load(), muxEnableCount.Load())
		}

		// Fresh instance still opens directly to main panel.
		app2, _, _ := makeWiredApp(t, settingsFile, &connectCount, &muxEnableCount)
		defer app2.Close()
		tt2 := ui.NewTester(app2.View, defaultPopoverWidth, defaultPopoverHeight)
		defer tt2.Close()
		if !tt2.HasText("常连") || tt2.HasText("检查 SSH 复用") {
			t.Fatalf("expected main panel after persisted finish, texts: %q", tt2.Texts())
		}

		assertCleanReactivity(t, tt)
		assertCleanReactivity(t, tt2)
	})
}

func pixelLuma(img *image.RGBA, x, y int) float64 {
	c := img.RGBAAt(x, y)
	return 0.299*float64(c.R) + 0.587*float64(c.G) + 0.114*float64(c.B)
}

func TestGuideLightDarkRenderingNarrowScrollAndWindowModes(t *testing.T) {
	settingsFile := filepath.Join(t.TempDir(), "settings.json")
	mgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)

	hideCount := 0
	app := NewWithConfig(Config{
		AppName:   "常连",
		AppSlogan: "一次认证，处处复用。",
		Manager:   mgr,
		OS:        "darwin",
		LoadGuideConfig: func() (platform.GuideConfig, error) {
			return platform.LoadGuideConfig(settingsFile)
		},
		SaveGuideConfig: func(cfg platform.GuideConfig) error {
			return platform.SaveGuideConfig(settingsFile, cfg)
		},
	})
	app.onHide = func() { hideCount++ }
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, 536)
	defer tt.Close()

	// 1. Verify live light -> dark -> light theme switching actually repaints light and dark surfaces.
	tt.SetDark(false)
	tt.Frame()
	lightImg := tt.Image()
	lightCorner := pixelLuma(lightImg, 40, 40)
	if lightCorner < 210 {
		t.Fatalf("expected bright light-mode guide surface, got luma=%.1f at (40,40)", lightCorner)
	}

	tt.SetDark(true)
	tt.Frame()
	darkImg := tt.Image()
	darkCorner := pixelLuma(darkImg, 40, 40)
	if darkCorner > 65 {
		t.Fatalf("expected dark-mode guide surface after live SetDark(true), got luma=%.1f at (40,40)", darkCorner)
	}

	// Switch back to light in real time and verify repaint.
	tt.SetDark(false)
	tt.Frame()
	backLight := pixelLuma(tt.Image(), 40, 40)
	if backLight < 210 {
		t.Fatalf("expected light-mode surface restored after SetDark(false), got luma=%.1f", backLight)
	}

	// 2. Window mode compatibility while in guide: draggable header, popover vs pinned Escape & blur.
	if !tt.DragRegionAt(ui.Point{X: 180, Y: 26}) {
		t.Fatal("expected guide header spacer area to be draggable (.DragWindow)")
	}
	if !app.shouldHideOnBlur() {
		t.Fatal("expected shouldHideOnBlur() == true in popover mode on guide")
	}
	// Escape in popover mode on first-run guide hides popover WITHOUT marking guide permanently completed.
	tt.Key(0, ui.KeyEscape)
	if hideCount != 1 {
		t.Fatalf("expected Escape in popover mode on first-run guide to hide popover once, got %d", hideCount)
	}
	if gc, err := platform.LoadGuideConfig(settingsFile); err != nil || gc.Completed {
		t.Fatalf("Escape hide must not persist guide completion, got (%+v, %v)", gc, err)
	}

	// Switch to pinned mode: blur & Escape must not hide popover.
	if err := app.applyWindowMode(platform.WindowModePinned, false); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if app.shouldHideOnBlur() {
		t.Fatal("expected shouldHideOnBlur() == false in pinned mode on guide")
	}
	tt.Key(0, ui.KeyEscape)
	if hideCount != 1 {
		t.Fatalf("expected Escape in pinned mode NOT to hide window, hideCount=%d", hideCount)
	}
	// Standalone mode also stays open on blur and Escape.
	if err := app.applyWindowMode(platform.WindowModeStandalone, false); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	if app.shouldHideOnBlur() {
		t.Fatal("expected shouldHideOnBlur() == false in standalone mode on guide")
	}
	tt.Key(0, ui.KeyEscape)
	if hideCount != 1 {
		t.Fatalf("expected Escape in standalone mode NOT to hide window, hideCount=%d", hideCount)
	}

	// 3. Narrow window & scrolling compatibility (296x380).
	tt.Resize(296, 380)
	tt.Frame()
	for _, label := range []string{"配置", "使用", "帮助", "1 · 复用配置", "2 · 导入主机", "跳过向导", "下一步：导入主机"} {
		rect, ok := tt.Find(label)
		if !ok {
			t.Fatalf("narrow window missing %q", label)
		}
		if rect.X < 0 || rect.X+rect.W > 297 {
			t.Fatalf("narrow window control %q overflows horizontally: %+v", label, rect)
		}
	}
	if err := tt.Click("使用"); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"1 · 选主机", "2 · 连接", "3 · 验证复用", "跳过向导", "下一步：连接"} {
		rect, ok := tt.Find(label)
		if !ok {
			t.Fatalf("narrow window usage missing %q", label)
		}
		if rect.X < 0 || rect.X+rect.W > 297 {
			t.Fatalf("narrow window usage control %q overflows horizontally: %+v", label, rect)
		}
	}

	// Open full help catalog in narrow short viewport (296x360) and verify ScrollView reaches group 4 & footer stays visible.
	tt.Resize(296, 360)
	tt.Frame()
	if err := tt.Click("帮助"); err != nil {
		t.Fatal(err)
	}
	retBefore, ok := tt.Find("返回向导")
	if !ok || retBefore.Y+retBefore.H > 361 {
		t.Fatalf("expected pinned footer button 返回向导 visible in narrow viewport, ok=%v rect=%+v", ok, retBefore)
	}
	// Scroll help catalog down to reach bottom items and expand "断开与退出".
	tt.Scroll(ui.Point{X: 148, Y: 180}, 0, 900)
	tt.Frame()
	if err := tt.Click("断开与退出"); err != nil {
		t.Fatalf("failed clicking scrolled help item 断开与退出 in narrow viewport: %v", err)
	}
	if !tt.HasText("关闭单台主机开关") {
		t.Fatalf("expected scrolled help item body visible, texts: %q", tt.Texts())
	}

	assertCleanReactivity(t, tt)

	// Optional visual verification screenshot capture when SSH_CONTINUE_GUIDE_SHOT_DIR is set.
	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_GUIDE_SHOT_DIR")); shotDir != "" {
		if err := os.MkdirAll(shotDir, 0o755); err != nil {
			t.Fatalf("mkdir shotDir: %v", err)
		}
		writeShot := func(name string, targetOS string, isWin bool, dark bool, w, h float32, setup func(*ui.Tester)) {
			shotApp := NewWithConfig(Config{
				AppName:   "常连",
				AppSlogan: "一次认证，处处复用。",
				Manager:   mgr,
				OS:        targetOS,
				IsWindows: isWin,
			})
			shotApp.initialMode = pageGuide
			defer shotApp.Close()

			st := ui.NewTester(shotApp.View, w, h)
			defer st.Close()
			st.SetScale(2)
			st.SetDark(dark)
			st.Frame()
			if setup != nil {
				setup(st)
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

		// macOS Light (Setup + Usage + Help)
		writeShot("guide_darwin_light_step1.png", "darwin", false, false, defaultPopoverWidth, 468, nil)
		writeShot("guide_darwin_light_step2.png", "darwin", false, false, defaultPopoverWidth, 540, func(st *ui.Tester) {
			_ = st.Click("下一步：导入主机")
		})
		writeShot("guide_darwin_light_usage3.png", "darwin", false, false, defaultPopoverWidth, 468, func(st *ui.Tester) {
			_ = st.Click("使用")
			_ = st.Click("3 · 验证复用")
		})
		writeShot("guide_darwin_light_help.png", "darwin", false, false, defaultPopoverWidth, 540, func(st *ui.Tester) {
			_ = st.Click("帮助")
			_ = st.Click("已有 SSH 配置")
		})
		// Windows Dark (Setup + Usage + Help)
		writeShot("guide_windows_dark_step1.png", "windows", true, true, defaultPopoverWidth, 540, nil)
		writeShot("guide_windows_dark_step2.png", "windows", true, true, defaultPopoverWidth, 540, func(st *ui.Tester) {
			_ = st.Click("下一步：配置 Agent")
		})
		writeShot("guide_windows_dark_step4.png", "windows", true, true, defaultPopoverWidth, 540, func(st *ui.Tester) {
			_ = st.Click("4 · 重启")
		})
		writeShot("guide_windows_dark_help.png", "windows", true, true, defaultPopoverWidth, 540, func(st *ui.Tester) {
			_ = st.Click("帮助")
		})
		// Linux Narrow Dark (Usage Step 3 + expanded FAQ at 300x460)
		writeShot("guide_linux_narrow_dark_step3.png", "linux", false, true, 300, 460, func(st *ui.Tester) {
			_ = st.Click("使用")
			_ = st.Click("3 · 验证复用")
			_ = st.Click("找不到主连接？")
		})
	}
}

func TestWindowsSetupWizardFullFlow(t *testing.T) {
	mgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)
	settingsFile := filepath.Join(t.TempDir(), "settings.json")

	var mu sync.Mutex
	detectCalls := 0
	fixPathCalls := 0
	installPS7Calls := 0
	var configuredBatches [][]string
	var restartedIDs []string
	var restartGate chan struct{}
	var restartErrByID = map[string]error{}
	importedAliasSet := map[string]bool{}
	var importedBatches [][]string
	pickedFilePath := "/tmp/extra-hosts.xsh"

	makeScanResult := func() importer.ScanResult {
		mu.Lock()
		defer mu.Unlock()
		cands := []importer.Candidate{
			{
				ID:         "xshell-prod",
				Source:     importer.SourceXshell,
				SourceName: "Xshell",
				OriginName: "prod-api",
				Entry:      core.HostEntry{Alias: "prod-api", HostName: "10.0.1.10", User: "deploy", Port: 22},
				Conflict:   importedAliasSet["prod-api"],
			},
			{
				ID:         "putty-db",
				Source:     importer.SourcePuTTY,
				SourceName: "PuTTY",
				OriginName: "staging-db",
				Entry:      core.HostEntry{Alias: "staging-db", HostName: "10.0.2.20", User: "ops", Port: 2222},
				SkippedKey: true,
				Warning:    "已跳过 .ppk 私钥",
				Conflict:   importedAliasSet["staging-db"],
			},
			{
				ID:           "tabby-existing",
				Source:       importer.SourceTabby,
				SourceName:   "Tabby",
				OriginName:   "corp-jump",
				Entry:        core.HostEntry{Alias: "corp-jump", HostName: "10.0.0.1", User: "admin", Port: 22},
				Conflict:     true,
				ConflictNote: "名称已存在",
			},
		}
		return importer.ScanResult{Candidates: cands}
	}

	report := ipc.CompatReport{
		CLIFound:           true,
		CLIInPath:          false,
		RegisteredInPath:   false,
		ServiceOnline:      true,
		ProtocolVersion:    ipc.ProtocolVersion,
		ProtocolCompatible: true,
		PS7Found:           true,
		PS7State:           ipc.PS7NotInstalled,
		Agents: []ipc.AgentStatus{
			{ID: ipc.AgentCodex, Name: "Codex", Detected: true, Running: true, CanRestart: false},
			{ID: ipc.AgentClaude, Name: "Claude Code", Detected: true, Configured: true, Outdated: true, Running: true, CanRestart: false},
			{ID: ipc.AgentAntigravity, Name: "Antigravity", Detected: true, Running: true, CanRestart: true, ExecPath: `C:\Apps\Antigravity.exe`},
			{ID: ipc.AgentCursor, Name: "Cursor", Detected: true, Configured: true, Running: true, CanRestart: true, ExecPath: `C:\Apps\Cursor.exe`},
			{ID: ipc.AgentWorkBuddy, Name: "WorkBuddy AI", CanRestart: true},
			{ID: ipc.AgentTrae, Name: "TRAE", CanRestart: true},
			{ID: ipc.AgentQoder, Name: "Qoder", CanRestart: true},
		},
	}

	cloneReport := func() ipc.CompatReport {
		mu.Lock()
		defer mu.Unlock()
		cp := report
		cp.Agents = slices.Clone(report.Agents)
		return cp
	}

	cfg := Config{
		AppName:   "常连",
		AppSlogan: "一次认证，处处复用。",
		Manager:   mgr,
		OS:        "windows",
		IsWindows: true,
		LoadGuideConfig: func() (platform.GuideConfig, error) {
			return platform.LoadGuideConfig(settingsFile)
		},
		SaveGuideConfig: func(gc platform.GuideConfig) error {
			return platform.SaveGuideConfig(settingsFile, gc)
		},
		AIRuleSnippet: func() string {
			return "## SSH Reuse Rule\nUse ressh exec <host> -- <cmd>"
		},
		DetectCompat: func() ipc.CompatReport {
			mu.Lock()
			detectCalls++
			mu.Unlock()
			return cloneReport()
		},
		EnsureCLIPath: func() (string, error) {
			mu.Lock()
			fixPathCalls++
			report.RegisteredInPath = true
			mu.Unlock()
			return `C:\Program Files\SSH Continue`, nil
		},
		InstallPS7Shim: func() (string, error) {
			mu.Lock()
			installPS7Calls++
			report.PS7State = ipc.PS7Installed
			mu.Unlock()
			return `C:\Users\dev\Documents\PowerShell\Microsoft.PowerShell_profile.ps1`, nil
		},
		ConfigureAgents: func(ids []string) error {
			mu.Lock()
			configuredBatches = append(configuredBatches, slices.Clone(ids))
			idSet := make(map[string]bool, len(ids))
			for _, id := range ids {
				idSet[id] = true
			}
			for i := range report.Agents {
				if idSet[report.Agents[i].ID] {
					report.Agents[i].Configured = true
					report.Agents[i].Outdated = false
				}
			}
			mu.Unlock()
			return nil
		},
		RestartAgent: func(ctx context.Context, id string) error {
			mu.Lock()
			gate := restartGate
			errToReturn := restartErrByID[id]
			mu.Unlock()
			if gate != nil {
				select {
				case <-gate:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			mu.Lock()
			restartedIDs = append(restartedIDs, id)
			mu.Unlock()
			return errToReturn
		},
		ScanImportHosts: makeScanResult,
		PickImportFile: func() (string, error) {
			return pickedFilePath, nil
		},
		ParseImportFile: func(path string) (importer.ScanResult, error) {
			return importer.ScanResult{
				Candidates: []importer.Candidate{
					{
						ID:         "file-edge",
						Source:     importer.SourceOpenSSH,
						SourceName: "OpenSSH",
						OriginName: "edge-node",
						OriginPath: path,
						Entry:      core.HostEntry{Alias: "edge-node", HostName: "198.51.100.7", User: "deploy", Port: 22},
					},
				},
			}, nil
		},
		ImportHosts: func(entries []core.HostEntry) (sshcfg.ImportReport, error) {
			mu.Lock()
			defer mu.Unlock()
			var rep sshcfg.ImportReport
			var aliases []string
			for _, e := range entries {
				importedAliasSet[e.Alias] = true
				rep.Imported = append(rep.Imported, e.Alias)
				aliases = append(aliases, e.Alias)
			}
			importedBatches = append(importedBatches, aliases)
			return rep, nil
		},
	}

	app := NewWithConfig(cfg)
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, 540)
	defer tt.Close()

	checkClean := func(stage string) {
		for _, txt := range tt.Texts() {
			assertNoOSNames(t, "win-wizard/"+stage+"/text", txt)
		}
		for _, acc := range tt.AccessAll() {
			assertNoOSNames(t, "win-wizard/"+stage+"/access", acc.Name)
		}
	}

	// Auto-refresh on first open.
	mu.Lock()
	initDetects := detectCalls
	mu.Unlock()
	if initDetects < 2 {
		t.Fatalf("expected DetectCompat called on Bind and first guide open, got %d", initDetects)
	}

	// --- Step 1: Environment Detection (no manual 重新检测 button; unified PS7 3-state) ---
	for _, want := range []string{"1 · 环境", "2 · Agent", "3 · 导入", "4 · 重启", "检测运行环境", "环境 · 实时检测", "ressh CLI", "正常", "系统 PATH", "缺失", "修复", "复用服务", "运行中", "PowerShell", "未配置", "配置"} {
		if !tt.HasText(want) {
			t.Fatalf("Step 1 missing %q; visible texts: %q", want, tt.Texts())
		}
	}
	if tt.HasText("重新检测") {
		t.Fatalf("Step 1 must NOT show redundant 重新检测 button; texts: %q", tt.Texts())
	}
	checkClean("step1-initial")

	// Click 修复 -> fixes PATH, updates badge to 待重开, hides 修复 button.
	if err := tt.Click("修复"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotFixCalls := fixPathCalls
	mu.Unlock()
	if gotFixCalls != 1 {
		t.Fatalf("expected EnsureCLIPath called once, got %d", gotFixCalls)
	}
	if _, ok := tt.AccessNamed("修复"); ok || !tt.HasText("待重开") {
		t.Fatalf("expected PATH badge 待重开 and 修复 button hidden after fix, texts: %q", tt.Texts())
	}

	// Click 配置 PS7 -> configures PS7 shim, updates badge to 已配置, shows 已配置 PS7, hides 配置 button.
	if err := tt.Click("配置 PS7"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotPS7Calls := installPS7Calls
	mu.Unlock()
	if gotPS7Calls != 1 || !tt.HasText("已配置 PS7") || !tt.HasText("已配置") {
		t.Fatalf("expected PS7 configured, calls=%d texts=%q", gotPS7Calls, tt.Texts())
	}
	if _, ok := tt.AccessNamed("配置 PS7"); ok {
		t.Fatalf("expected 配置 PS7 button hidden once configured, texts: %q", tt.Texts())
	}
	checkClean("step1-after-actions")

	// --- Step 2: Configure AI Agents ---
	if err := tt.Click("下一步：配置 Agent"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"配置 AI Agent", "已检测 4 / 7", "全选", "Codex", "Claude Code", "Antigravity", "Cursor", "运行中", "配置所选 (3)", "全部更新", "更多", "未检测 (3)"} {
		if !tt.HasText(want) {
			t.Fatalf("Step 2 missing %q; visible texts: %q", want, tt.Texts())
		}
	}
	// Default checked: Codex (unconfigured), Claude Code (outdated), Antigravity (unconfigured); unchecked: Cursor (already configured).
	if !tt.Checked("Codex") || !tt.Checked("Claude Code") || !tt.Checked("Antigravity") || tt.Checked("Cursor") {
		t.Fatalf("unexpected default agent checks: codex=%v claude=%v antigravity=%v cursor=%v",
			tt.Checked("Codex"), tt.Checked("Claude Code"), tt.Checked("Antigravity"), tt.Checked("Cursor"))
	}

	// Uncheck Claude Code -> count becomes 2.
	if err := tt.Click("Claude Code"); err != nil {
		t.Fatal(err)
	}
	if tt.Checked("Claude Code") || !tt.HasText("配置所选 (2)") {
		t.Fatalf("expected Claude Code unchecked and 配置所选 (2), texts: %q", tt.Texts())
	}

	// Toggle 全选 -> count becomes 4 and header switches to 清空; toggle 清空 -> count 0 and 配置所选 disabled.
	if err := tt.Click("全选"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("配置所选 (4)") || !tt.HasText("清空") {
		t.Fatalf("expected all 4 selected and 清空 button, texts: %q", tt.Texts())
	}
	if err := tt.Click("清空"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("配置所选 (0)") || !tt.HasText("全选") {
		t.Fatalf("expected 0 selected and 全选 button, texts: %q", tt.Texts())
	}
	if info, ok := tt.AccessNamed("配置所选"); !ok || !info.Disabled {
		t.Fatalf("expected 配置所选 disabled when 0 selected, ok=%v disabled=%v", ok, info.Disabled)
	}

	// Select Codex & Antigravity for partial configuration.
	if err := tt.Click("Codex"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("Antigravity"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("配置所选 (2)") {
		t.Fatalf("expected 配置所选 (2), texts: %q", tt.Texts())
	}
	if err := tt.Click("配置所选"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	batches := slices.Clone(configuredBatches)
	mu.Unlock()
	if len(batches) != 1 || !slices.Equal(batches[0], []string{ipc.AgentCodex, ipc.AgentAntigravity}) {
		t.Fatalf("expected partial ConfigureAgents([codex antigravity]), got %v", batches)
	}
	if !tt.HasText("已配置 2 个") {
		t.Fatalf("expected 已配置 2 个 feedback, texts: %q", tt.Texts())
	}

	// Expand 未检测 (3) section and verify undetected agents shown muted.
	if err := tt.Click("未检测 (3)"); err != nil {
		t.Fatal(err)
	}
	for _, uninst := range []string{"WorkBuddy AI", "TRAE", "Qoder"} {
		if !tt.HasText(uninst) {
			t.Fatalf("expected undetected agent %q visible after expanding 未检测 (3), texts: %q", uninst, tt.Texts())
		}
	}

	// Collapse 未检测 (3) and open "更多" -> "规则" preview dialog -> copy & close.
	if err := tt.Click("未检测 (3)"); err != nil {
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
	if !strings.Contains(tt.Clipboard(), "ressh exec") || !tt.HasText("已复制") {
		t.Fatalf("expected AI rule copied via preview modal, clipboard=%q texts=%q", tt.Clipboard(), tt.Texts())
	}
	if err := tt.Click("关闭"); err != nil {
		t.Fatal(err)
	}
	checkClean("step2")

	// --- Step 3: Import Existing SSH Hosts (grouped collapsible software cards + tri-state checkbox, no 重新扫描) ---
	if err := tt.Click("下一步：导入主机"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"导入已有主机", "发现 3 个软件 · 共 3 台", "清空", "Xshell", "prod-api", "PuTTY", "staging-db", "无私钥", "Tabby", "均已存在", "导入所选 (2)", "从文件导入"} {
		if !tt.HasText(want) {
			t.Fatalf("Step 3 missing %q; visible texts: %q", want, tt.Texts())
		}
	}
	if tt.HasText("重新扫描") {
		t.Fatalf("Step 3 must NOT show redundant 重新扫描 button; texts: %q", tt.Texts())
	}
	// With 3 groups, first 2 (Xshell, PuTTY) are expanded by default; 3rd (Tabby) is collapsed by default!
	if tt.HasText("corp-jump") {
		t.Fatalf("3rd software group Tabby should be collapsed by default, texts: %q", tt.Texts())
	}
	// Expand Tabby group -> reveals disabled conflict host corp-jump.
	if err := tt.Click("展开 Tabby"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("corp-jump") || !tt.HasText("已存在") {
		t.Fatalf("expected corp-jump visible after expanding Tabby, texts: %q", tt.Texts())
	}
	// Conflict-only Tabby software checkbox must be disabled.
	if info, ok := tt.AccessNamed("全选 Tabby"); !ok || !info.Disabled {
		t.Fatalf("conflict-only group 全选 Tabby must be disabled, ok=%v disabled=%v", ok, info.Disabled)
	}
	// Default checks: non-conflict prod-api & staging-db checked; conflict corp-jump disabled & unchecked.
	if !tt.Checked("prod-api") || !tt.Checked("staging-db") || tt.Checked("corp-jump") {
		t.Fatalf("unexpected default import checks: prod-api=%v staging-db=%v corp-jump=%v",
			tt.Checked("prod-api"), tt.Checked("staging-db"), tt.Checked("corp-jump"))
	}
	if info, ok := tt.AccessNamed("corp-jump"); !ok || !info.Disabled {
		t.Fatalf("conflict host corp-jump must be disabled, ok=%v disabled=%v", ok, info.Disabled)
	}
	// Clicking conflict row must not select it.
	_ = tt.Click("corp-jump")
	if tt.Checked("corp-jump") {
		t.Fatal("conflict host corp-jump must not become checked on click")
	}

	// Pick an extra file via 从文件导入 -> merges OpenSSH group (edge-node), auto-expands it, and auto-checks it (count becomes 3).
	if err := tt.Click("从文件导入"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("edge-node") && tt.HasText("导入所选 (3)")
	})
	// Uncheck PuTTY via group tri-state checkbox without collapsing PuTTY!
	if err := tt.Click("全选 PuTTY"); err != nil {
		t.Fatal(err)
	}
	if tt.Checked("staging-db") || !tt.HasText("staging-db") || !tt.HasText("导入所选 (2)") {
		t.Fatalf("expected 全选 PuTTY to uncheck staging-db without collapsing group, texts: %q", tt.Texts())
	}
	if err := tt.Click("导入所选"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotImpBatches := slices.Clone(importedBatches)
	mu.Unlock()
	if len(gotImpBatches) != 1 || !slices.Equal(gotImpBatches[0], []string{"prod-api", "edge-node"}) {
		t.Fatalf("expected ImportHosts([prod-api edge-node]), got %v", gotImpBatches)
	}
	if !tt.HasText("已导入 2 台") || !tt.HasText("导入所选 (0)") {
		t.Fatalf("expected 已导入 2 台 and 0 remaining selected, texts: %q", tt.Texts())
	}
	checkClean("step3-import")

	// --- Step 4: Restart Running Agents ---
	if err := tt.Click("下一步：重启生效"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"重启并生效", "运行中 · 4 个", "一键重启", "Codex", "Claude Code", "Antigravity", "Cursor", "请重开终端", "直接开始", "使用向导"} {
		if !tt.HasText(want) {
			t.Fatalf("Step 4 missing %q; visible texts: %q", want, tt.Texts())
		}
	}
	// CLI agents must NOT have a restart button.
	if _, ok := tt.AccessNamed("重启 Codex"); ok {
		t.Fatal("CLI agent Codex must not have a 重启 button")
	}
	if _, ok := tt.AccessNamed("重启 Claude Code"); ok {
		t.Fatal("CLI agent Claude Code must not have a 重启 button")
	}

	// Inline confirmation + cancel does not trigger RestartAgent.
	if err := tt.Click("重启 Cursor"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("将优雅重启 Cursor，请先保存未保存内容。") || !tt.HasText("确认重启") || !tt.HasText("取消") {
		t.Fatalf("expected inline restart confirmation bar for Cursor, texts: %q", tt.Texts())
	}
	checkClean("step3-confirm")
	if err := tt.Click("取消"); err != nil {
		t.Fatal(err)
	}
	if tt.HasText("确认重启") {
		t.Fatalf("expected confirmation bar dismissed after 取消, texts: %q", tt.Texts())
	}

	// Confirm single desktop IDE restart -> async goroutine transitions 重启中 -> 已重启.
	gate := make(chan struct{})
	mu.Lock()
	restartGate = gate
	mu.Unlock()
	if err := tt.Click("重启 Cursor"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("确认重启"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("重启中") {
		t.Fatalf("expected immediate 重启中 status during async restart, texts: %q", tt.Texts())
	}
	close(gate)
	waitForUI(t, tt, func() bool {
		return tt.HasText("已重启") && tt.HasText("已优雅重启并刷新环境")
	})
	mu.Lock()
	restartGate = nil
	gotRestarts := slices.Clone(restartedIDs)
	mu.Unlock()
	if !slices.Equal(gotRestarts, []string{ipc.AgentCursor}) {
		t.Fatalf("expected Cursor restarted, got %v", gotRestarts)
	}

	// Test 一键重启 with friendly error on Antigravity -> shows 需手动 + friendly error (zero OS leakage).
	mu.Lock()
	restartErrByID[ipc.AgentAntigravity] = errors.New("未自动关闭，请先保存更改并手动重启")
	mu.Unlock()
	if err := tt.Click("一键重启"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("将优雅重启 2 个桌面工具，请先保存未保存内容。") {
		t.Fatalf("expected batch confirmation prompt, texts: %q", tt.Texts())
	}
	if err := tt.Click("确认重启"); err != nil {
		t.Fatal(err)
	}
	waitForUI(t, tt, func() bool {
		return tt.HasText("需手动") && tt.HasText("未自动关闭，请先保存更改并手动重启")
	})
	checkClean("step3-error")

	// Live light/dark theme switching on Windows wizard.
	tt.SetDark(false)
	tt.Frame()
	if luma := pixelLuma(tt.Image(), 40, 40); luma < 210 {
		t.Fatalf("expected light surface on Windows guide, luma=%.1f", luma)
	}
	tt.SetDark(true)
	tt.Frame()
	if luma := pixelLuma(tt.Image(), 40, 40); luma > 65 {
		t.Fatalf("expected dark surface on Windows guide, luma=%.1f", luma)
	}
	tt.SetDark(false)
	tt.Frame()

	// Narrow window (296x380) horizontal overflow check across all 4 Setup steps + 3 Usage steps.
	tt.Resize(296, 380)
	tt.Frame()
	for _, stepCheck := range []struct {
		nav    string
		labels []string
	}{
		{"1 · 环境", []string{"配置", "使用", "帮助", "1 · 环境", "2 · Agent", "3 · 导入", "4 · 重启", "跳过向导", "下一步：配置 Agent"}},
		{"2 · Agent", []string{"配置所选", "全部更新", "更多", "‹ 返回", "下一步：导入主机"}},
		{"3 · 导入", []string{"导入所选", "从文件导入", "‹ 返回", "下一步：重启生效"}},
		{"4 · 重启", []string{"一键重启", "‹ 返回", "直接开始", "使用向导"}},
	} {
		if err := tt.Click(stepCheck.nav); err != nil {
			t.Fatalf("narrow click %s: %v", stepCheck.nav, err)
		}
		for _, lbl := range stepCheck.labels {
			r, ok := tt.Find(lbl)
			if !ok {
				t.Fatalf("narrow window step %s missing %q", stepCheck.nav, lbl)
			}
			if r.X < 0 || r.X+r.W > 297 {
				t.Fatalf("narrow window step %s control %q overflows horizontally: %+v", stepCheck.nav, lbl, r)
			}
		}
	}

	// Chain from Setup Step 4 into Usage Guide via "使用向导" -> verify all 3 Windows Usage steps!
	tt.Resize(defaultPopoverWidth, 540)
	tt.Frame()
	if err := tt.Click("使用向导"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("1 · 选主机") || !tt.HasText("找到你的主机") || !tt.HasText("主机 · 示例") {
		t.Fatalf("expected Windows Usage Step 1, texts: %q", tt.Texts())
	}
	if err := tt.Click("下一步：连接"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("2 · 连接") || !tt.HasText("连接并核对身份") || !tt.HasText("已连接 · 示例") {
		t.Fatalf("expected Windows Usage Step 2, texts: %q", tt.Texts())
	}
	if err := tt.Click("下一步：验证复用"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"3 · 验证复用", "用 ressh 验证复用", "PowerShell · 示例", `ressh exec dev -- "hostname"`, "dev-server", "返回远端主机名，就说明复用成功。"} {
		if !tt.HasText(want) {
			t.Fatalf("Windows Usage Step 3 missing %q; texts: %q", want, tt.Texts())
		}
	}
	checkClean("usage-step3")

	if err := tt.Click("完成向导"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("常连") {
		t.Fatalf("expected main panel after 完成向导, texts: %q", tt.Texts())
	}

	// Simulate all agents stopped + PS7 not installed -> reopen 配置向导 from Settings shows 未安装 on Step 1 (no button) & 配置已就绪 card on Step 4!
	mu.Lock()
	report.PS7Found = false
	report.PS7State = ipc.PS7NotInstalled
	for i := range report.Agents {
		report.Agents[i].Running = false
	}
	beforeReopenDetects := detectCalls
	mu.Unlock()

	if err := tt.Click("设置"); err != nil {
		t.Fatal(err)
	}
	tt.Scroll(ui.Point{X: 180, Y: 280}, 0, 260)
	if err := tt.Click("配置向导"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	afterReopenDetects := detectCalls
	mu.Unlock()
	if afterReopenDetects <= beforeReopenDetects {
		t.Fatalf("expected DetectCompat refreshed on Settings 配置向导, before=%d after=%d", beforeReopenDetects, afterReopenDetects)
	}
	if !tt.HasText("未安装") {
		t.Fatalf("expected 未安装 badge when PS7Found==false, texts: %q", tt.Texts())
	}
	if _, ok := tt.AccessNamed("配置 PS7"); ok {
		t.Fatalf("must not show PS7 configure button when PS7Found==false, texts: %q", tt.Texts())
	}

	// Simulate PS7 outdated -> navigate away and back to Step 1 triggers auto-refresh & shows 待更新 + 更新 PS7!
	mu.Lock()
	report.PS7Found = true
	report.PS7State = ipc.PS7Outdated
	mu.Unlock()
	if err := tt.Click("2 · Agent"); err != nil {
		t.Fatal(err)
	}
	if err := tt.Click("1 · 环境"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("待更新") {
		t.Fatalf("expected 待更新 after auto-refresh on Step 1 navigation, texts: %q", tt.Texts())
	}
	if err := tt.Click("更新 PS7"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("已更新 PS7") || !tt.HasText("已配置") {
		t.Fatalf("expected 已更新 PS7 and 已配置 after updating PS7, texts: %q", tt.Texts())
	}
	if err := tt.Click("4 · 重启"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"配置已就绪", "已就绪", "环境与规则已配置完成，可继续查看使用向导或直接开始。", "直接开始", "使用向导"} {
		if !tt.HasText(want) {
			t.Fatalf("Step 4 all-ready state missing %q; texts: %q", want, tt.Texts())
		}
	}
	checkClean("step4-ready")

	assertCleanReactivity(t, tt)

	// Optional 2x screenshot generation for visual inspection (gated by env var, zero repo artifacts).
	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_WIN_GUIDE_SHOT_DIR")); shotDir != "" {
		if err := os.MkdirAll(shotDir, 0o755); err != nil {
			t.Fatalf("mkdir shotDir: %v", err)
		}
		renderShot := func(name string, rep ipc.CompatReport, dark bool, h float32, setup func(*ui.Tester)) {
			shotApp := NewWithConfig(Config{
				AppName:        "SSH Continue",
				Manager:        mgr,
				OS:             "windows",
				IsWindows:      true,
				AIRuleSnippet:  func() string { return "Use sshc exec <host> -- <cmd>" },
				PS7ShimSnippet: func() string { return "function ssh { sshc @args }" },
				InstallPS7Shim: func() (string, error) { return "", nil },
				DetectCompat:   func() ipc.CompatReport { return rep },
				ConfigureAgents: func(ids []string) error {
					return nil
				},
				EnsureCLIPath: func() (string, error) {
					return `C:\Program Files\SSH Continue`, nil
				},
				RestartAgent: func(ctx context.Context, id string) error {
					return nil
				},
			})
			shotApp.initialMode = pageGuide
			defer shotApp.Close()

			st := ui.NewTester(shotApp.View, defaultPopoverWidth, h)
			defer st.Close()
			st.SetScale(2)
			st.SetDark(dark)
			st.Frame()
			if setup != nil {
				setup(st)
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

		activeRep := ipc.CompatReport{
			CLIFound:           true,
			CLIInPath:          false,
			RegisteredInPath:   false,
			ServiceOnline:      true,
			ProtocolVersion:    ipc.ProtocolVersion,
			ProtocolCompatible: true,
			PS7Found:           true,
			PS7State:           ipc.PS7NotInstalled,
			Agents: []ipc.AgentStatus{
				{ID: ipc.AgentCodex, Name: "Codex", Detected: true, Configured: true, Running: true, CanRestart: false},
				{ID: ipc.AgentClaude, Name: "Claude Code", Detected: true, Outdated: true, Running: true, CanRestart: false},
				{ID: ipc.AgentAntigravity, Name: "Antigravity", Detected: true, Running: true, CanRestart: true},
				{ID: ipc.AgentCursor, Name: "Cursor", Detected: true, Configured: true, Running: true, CanRestart: true},
				{ID: ipc.AgentWorkBuddy, Name: "WorkBuddy AI", CanRestart: true},
				{ID: ipc.AgentTrae, Name: "TRAE", CanRestart: true},
				{ID: ipc.AgentQoder, Name: "Qoder", CanRestart: true},
			},
		}
		readyRep := activeRep
		readyRep.CLIInPath = true
		readyRep.PS7State = ipc.PS7Installed
		readyRep.Agents = slices.Clone(activeRep.Agents)
		for i := range readyRep.Agents {
			readyRep.Agents[i].Running = false
		}

		for _, theme := range []struct {
			suffix string
			dark   bool
		}{
			{"light", false},
			{"dark", true},
		} {
			renderShot("win_guide_step1_"+theme.suffix+".png", activeRep, theme.dark, maxPopoverHeight, nil)
			renderShot("win_guide_step2_"+theme.suffix+".png", activeRep, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("下一步：配置 Agent")
			})
			renderShot("win_guide_step3_running_"+theme.suffix+".png", activeRep, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("4 · 重启")
			})
			renderShot("win_guide_step3_confirm_"+theme.suffix+".png", activeRep, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("4 · 重启")
				_ = st.Click("重启 Cursor")
			})
			renderShot("win_guide_step3_ready_"+theme.suffix+".png", readyRep, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("4 · 重启")
			})
		}

		// Also capture Windows Settings with enhanced PATH fix & Running/Restart badges (dark + light).
		for _, theme := range []struct {
			suffix string
			dark   bool
		}{
			{"light", false},
			{"dark", true},
		} {
			settingsApp := NewWithConfig(Config{
				AppName:        "SSH Continue",
				Manager:        mgr,
				OS:             "windows",
				IsWindows:      true,
				AIRuleSnippet:  func() string { return "Use sshc exec <host> -- <cmd>" },
				PS7ShimSnippet: func() string { return "function ssh { sshc @args }" },
				InstallPS7Shim: func() (string, error) { return "", nil },
				DetectCompat:   func() ipc.CompatReport { return activeRep },
				EnsureCLIPath:  func() (string, error) { return `C:\Program Files\SSH Continue`, nil },
				RestartAgent:   func(ctx context.Context, id string) error { return nil },
			})
			settingsApp.initialMode = pageSettings
			st := ui.NewTester(settingsApp.View, defaultPopoverWidth, maxPopoverHeight)
			st.SetScale(2)
			st.SetDark(theme.dark)
			_ = st.Click("Agent 配置")
			st.Advance(400 * time.Millisecond)
			var buf bytes.Buffer
			if err := png.Encode(&buf, st.Image()); err != nil {
				t.Fatalf("encode settings %s: %v", theme.suffix, err)
			}
			if err := os.WriteFile(filepath.Join(shotDir, "win_settings_enhanced_"+theme.suffix+".png"), buf.Bytes(), 0o644); err != nil {
				t.Fatalf("write settings %s: %v", theme.suffix, err)
			}
			st.Close()
			settingsApp.Close()
		}
	}
}

func TestUnixGuideSSHMuxCheckAndOneClickEnable(t *testing.T) {
	for _, targetOS := range []string{"darwin", "linux"} {
		t.Run(targetOS, func(t *testing.T) {
			tmpDir := t.TempDir()
			cfgPath := filepath.Join(tmpDir, "config")
			if err := os.WriteFile(cfgPath, []byte("Host demo\n  HostName 192.0.2.10\n  User alex\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			settingsFile := filepath.Join(tmpDir, "settings.json")

			loader := sshcfg.NewLoader(cfgPath)
			mgr := core.NewManager(loader, newFakeBackend(), newFakeCredStore(), nil)
			if err := mgr.RefreshHosts(); err != nil {
				t.Fatal(err)
			}

			var checkCalls, enableCalls atomic.Int32
			app := NewWithConfig(Config{
				AppName: "SSH Continue",
				Manager: mgr,
				OS:      targetOS,
				LoadGuideConfig: func() (platform.GuideConfig, error) {
					return platform.LoadGuideConfig(settingsFile)
				},
				SaveGuideConfig: func(gc platform.GuideConfig) error {
					return platform.SaveGuideConfig(settingsFile, gc)
				},
				CheckSSHMux: func() sshcfg.MuxStatus {
					checkCalls.Add(1)
					return loader.CheckMuxConfig()
				},
				EnableSSHMux: func() error {
					enableCalls.Add(1)
					return loader.EnableMuxConfig()
				},
				DisableSSHMux: loader.DisableMuxConfig,
			})
			defer app.Close()

			tt := ui.NewTester(app.View, defaultPopoverWidth, 468)
			defer tt.Close()

			checkClean := func(stage string) {
				for _, txt := range tt.Texts() {
					assertNoOSNames(t, targetOS+"/"+stage+"/text", txt)
				}
				for _, acc := range tt.AccessAll() {
					assertNoOSNames(t, targetOS+"/"+stage+"/access", acc.Name)
				}
			}

			// 1. First open checks mux status automatically -> shows 未开启 + 一键开启 + 未配置 (no manual 重新检测 button).
			if checkCalls.Load() < 2 {
				t.Fatalf("expected CheckSSHMux called on Bind and guide open, got %d", checkCalls.Load())
			}
			for _, want := range []string{"1 · 复用配置", "检查 SSH 复用", "SSH 复用 · 实时检测", "SSH 复用", "未开启", "一键开启", "ControlPath", "未配置"} {
				if !tt.HasText(want) {
					t.Fatalf("Step 1 missing %q; texts: %q", want, tt.Texts())
				}
			}
			if tt.HasText("重新检测") {
				t.Fatalf("Unix Step 1 must NOT show redundant 重新检测 button; texts: %q", tt.Texts())
			}
			checkClean("step1-disabled")

			// 2. Switching to Usage Guide Step 3 while mux disabled shows 返回开启 -> clicking jumps back to Setup Step 1 & auto-refreshes!
			if err := tt.Click("使用"); err != nil {
				t.Fatal(err)
			}
			if err := tt.Click("3 · 验证复用"); err != nil {
				t.Fatal(err)
			}
			if !tt.HasText("返回开启") {
				t.Fatalf("expected 返回开启 on Usage Step 3 when mux disabled, texts: %q", tt.Texts())
			}
			beforeBackCheck := checkCalls.Load()
			if err := tt.Click("返回开启"); err != nil {
				t.Fatal(err)
			}
			if !tt.HasText("检查 SSH 复用") || !tt.HasText("一键开启") {
				t.Fatalf("expected return to Setup Step 1 after clicking 返回开启, texts: %q", tt.Texts())
			}
			if checkCalls.Load() <= beforeBackCheck || enableCalls.Load() != 0 {
				t.Fatalf("expected CheckSSHMux auto-refreshed when navigating back to Step 1 without mutating config: checks=%d->%d enables=%d",
					beforeBackCheck, checkCalls.Load(), enableCalls.Load())
			}

			// 4. Click 一键开启 writes real mux config, updates badge to 已开启, shows ControlPath, hides 一键开启.
			if err := tt.Click("一键开启"); err != nil {
				t.Fatal(err)
			}
			if enableCalls.Load() != 1 {
				t.Fatalf("expected EnableSSHMux called once, got %d", enableCalls.Load())
			}
			if !tt.HasText("已开启") || !tt.HasText("已开启 SSH 复用") {
				t.Fatalf("expected 已开启 after one-click enable, texts: %q", tt.Texts())
			}
			if _, ok := tt.AccessNamed("一键开启"); ok {
				t.Fatalf("expected 一键开启 hidden once mux enabled, texts: %q", tt.Texts())
			}
			afterSt := loader.CheckMuxConfig()
			if !afterSt.Enabled || !afterSt.Managed || afterSt.ControlPath == "" {
				t.Fatalf("expected loader mux enabled & managed, got %+v", afterSt)
			}
			if !tt.HasText(afterSt.ControlPath) {
				t.Fatalf("expected ControlPath %q displayed in Step 1, texts: %q", afterSt.ControlPath, tt.Texts())
			}
			checkClean("step1-enabled")

			// 5. Usage Step 3 now shows 已开启 indicator and hides 返回开启.
			if err := tt.Click("使用"); err != nil {
				t.Fatal(err)
			}
			if err := tt.Click("3 · 验证复用"); err != nil {
				t.Fatal(err)
			}
			if !tt.HasText("已开启") || tt.HasText("返回开启") {
				t.Fatalf("expected Usage Step 3 to show 已开启 without 返回开启, texts: %q", tt.Texts())
			}
			checkClean("usage-step3-enabled")

			// 6. Finishing returns to main panel without the "未开启复用" banner.
			if err := tt.Click("完成向导"); err != nil {
				t.Fatal(err)
			}
			if tt.HasText("未开启复用") {
				t.Fatalf("expected main panel mux warning banner hidden after enabling in guide, texts: %q", tt.Texts())
			}

			assertCleanReactivity(t, tt)
		})
	}

	t.Run("error_and_existing_user_config", func(t *testing.T) {
		mgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)

		// Case A: EnableSSHMux fails -> shows friendly error and remains 未开启.
		errApp := NewWithConfig(Config{
			AppName: "SSH Continue",
			Manager: mgr,
			OS:      "darwin",
			CheckSSHMux: func() sshcfg.MuxStatus {
				return sshcfg.MuxStatus{Enabled: false}
			},
			EnableSSHMux: func() error {
				return errors.New("config 已禁用 ControlPath")
			},
		})
		errApp.initialMode = pageGuide
		defer errApp.Close()

		ttErr := ui.NewTester(errApp.View, defaultPopoverWidth, 468)
		defer ttErr.Close()
		if err := ttErr.Click("一键开启"); err != nil {
			t.Fatal(err)
		}
		if !ttErr.HasText("config 已禁用 ControlPath") || !ttErr.HasText("未开启") {
			t.Fatalf("expected error feedback and 未开启 retained, texts: %q", ttErr.Texts())
		}
		for _, txt := range ttErr.Texts() {
			assertNoOSNames(t, "unix-mux-err", txt)
		}
		assertCleanReactivity(t, ttErr)

		// Case B: Existing user-authored mux config -> shows 已开启 + user ControlPath + existing-config message, no 一键开启.
		userApp := NewWithConfig(Config{
			AppName: "SSH Continue",
			Manager: mgr,
			OS:      "darwin",
			CheckSSHMux: func() sshcfg.MuxStatus {
				return sshcfg.MuxStatus{
					Enabled:     true,
					Managed:     false,
					ControlPath: "~/.ssh/sockets/%r@%h:%p",
				}
			},
			EnableSSHMux: func() error {
				t.Fatal("EnableSSHMux must not be called when already enabled")
				return nil
			},
		})
		userApp.initialMode = pageGuide
		defer userApp.Close()

		ttUser := ui.NewTester(userApp.View, defaultPopoverWidth, 468)
		defer ttUser.Close()
		for _, want := range []string{"已开启", "~/.ssh/sockets/%r@%h:%p", "已检测到现有复用配置，可直接继续使用。"} {
			if !ttUser.HasText(want) {
				t.Fatalf("existing user mux config missing %q; texts: %q", want, ttUser.Texts())
			}
		}
		if _, ok := ttUser.AccessNamed("一键开启"); ok {
			t.Fatalf("expected 一键开启 hidden for pre-existing user mux config")
		}
		assertCleanReactivity(t, ttUser)
	})

	// Optional 2x screenshot generation for visual inspection of Unix Step 1 & Step 3.
	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_UNIX_GUIDE_SHOT_DIR")); shotDir != "" {
		if err := os.MkdirAll(shotDir, 0o755); err != nil {
			t.Fatalf("mkdir shotDir: %v", err)
		}
		mgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)
		renderUnixShot := func(name string, st sshcfg.MuxStatus, dark bool, setup func(*ui.Tester)) {
			shotApp := NewWithConfig(Config{
				AppName:      "SSH Continue",
				Manager:      mgr,
				OS:           "darwin",
				CheckSSHMux:  func() sshcfg.MuxStatus { return st },
				EnableSSHMux: func() error { return nil },
			})
			shotApp.initialMode = pageGuide
			defer shotApp.Close()

			ts := ui.NewTester(shotApp.View, defaultPopoverWidth, 468)
			defer ts.Close()
			ts.SetScale(2)
			ts.SetDark(dark)
			ts.Frame()
			if setup != nil {
				setup(ts)
				ts.Advance(400 * time.Millisecond)
			}
			var buf bytes.Buffer
			if err := png.Encode(&buf, ts.Image()); err != nil {
				t.Fatalf("encode %s: %v", name, err)
			}
			if err := os.WriteFile(filepath.Join(shotDir, name), buf.Bytes(), 0o644); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}

		disabledSt := sshcfg.MuxStatus{Enabled: false}
		enabledSt := sshcfg.MuxStatus{Enabled: true, Managed: true, ControlPath: "~/.ssh/cm/%C"}
		for _, theme := range []struct {
			suffix string
			dark   bool
		}{
			{"light", false},
			{"dark", true},
		} {
			renderUnixShot("unix_guide_step1_disabled_"+theme.suffix+".png", disabledSt, theme.dark, nil)
			renderUnixShot("unix_guide_step1_enabled_"+theme.suffix+".png", enabledSt, theme.dark, nil)
			renderUnixShot("unix_guide_step3_enabled_"+theme.suffix+".png", enabledSt, theme.dark, func(ts *ui.Tester) {
				_ = ts.Click("使用")
				_ = ts.Click("3 · 验证复用")
			})
		}
	}
}

func TestGuideImportZeroSideEffectAndVisualShots(t *testing.T) {
	mgr := core.NewManager(&fakeLoader{}, newFakeBackend(), newFakeCredStore(), nil)
	settingsFile := filepath.Join(t.TempDir(), "settings.json")

	var scanCalls, importCalls atomic.Int32
	app := NewWithConfig(Config{
		AppName:   "常连",
		AppSlogan: "一次认证，处处复用。",
		Manager:   mgr,
		OS:        "darwin",
		LoadGuideConfig: func() (platform.GuideConfig, error) {
			return platform.LoadGuideConfig(settingsFile)
		},
		SaveGuideConfig: func(gc platform.GuideConfig) error {
			return platform.SaveGuideConfig(settingsFile, gc)
		},
		ScanImportHosts: func() importer.ScanResult {
			scanCalls.Add(1)
			return importer.ScanResult{}
		},
		ImportHosts: func(entries []core.HostEntry) (sshcfg.ImportReport, error) {
			importCalls.Add(1)
			return sshcfg.ImportReport{}, nil
		},
	})
	defer app.Close()

	tt := ui.NewTester(app.View, defaultPopoverWidth, 540)
	defer tt.Close()

	// Opening guide triggers read-only scan only, zero imports.
	if scanCalls.Load() < 1 {
		t.Fatalf("expected automatic read-only scan on guide open, got %d", scanCalls.Load())
	}
	if err := tt.Click("下一步：导入主机"); err != nil {
		t.Fatal(err)
	}
	if !tt.HasText("未检测到会话") || !tt.HasText("暂未检测到本地工具会话，可直接从文件导入或跳过。") {
		t.Fatalf("expected empty import hint in Unix setup step 2, texts: %q", tt.Texts())
	}
	if info, ok := tt.AccessNamed("导入所选"); !ok || !info.Disabled {
		t.Fatalf("expected 导入所选 disabled when no sessions detected, ok=%v disabled=%v", ok, info.Disabled)
	}
	// Clicking 直接开始 skips import with zero side effects.
	if err := tt.Click("直接开始"); err != nil {
		t.Fatal(err)
	}
	if importCalls.Load() != 0 {
		t.Fatalf("skipping import step must never call ImportHosts, got %d", importCalls.Load())
	}
	if !tt.HasText("常连") {
		t.Fatalf("expected return to main panel after skipping import, texts: %q", tt.Texts())
	}
	assertCleanReactivity(t, tt)

	// Optional 2x delivery screenshots for visual inspection (gated by SSH_CONTINUE_IMPORT_SHOT_DIR).
	if shotDir := strings.TrimSpace(os.Getenv("SSH_CONTINUE_IMPORT_SHOT_DIR")); shotDir != "" {
		if err := os.MkdirAll(shotDir, 0o755); err != nil {
			t.Fatalf("mkdir shotDir: %v", err)
		}

		sampleCands := []importer.Candidate{
			{
				ID:         "xshell-prod",
				Source:     importer.SourceXshell,
				SourceName: "Xshell",
				OriginName: "prod-api",
				Entry:      core.HostEntry{Alias: "prod-api", HostName: "10.0.1.10", User: "deploy", Port: 22},
			},
			{
				ID:         "putty-db",
				Source:     importer.SourcePuTTY,
				SourceName: "PuTTY",
				OriginName: "staging-db",
				Entry:      core.HostEntry{Alias: "staging-db", HostName: "10.0.2.20", User: "ops", Port: 2222},
				SkippedKey: true,
				Warning:    "已跳过 .ppk 私钥",
			},
			{
				ID:         "tabby-bastion",
				Source:     importer.SourceTabby,
				SourceName: "Tabby",
				OriginName: "bastion",
				Entry:      core.HostEntry{Alias: "bastion", HostName: "192.168.10.5", User: "root", Port: 22},
			},
			{
				ID:           "mobax-exist",
				Source:       importer.SourceMobaXterm,
				SourceName:   "MobaXterm",
				OriginName:   "corp-jump",
				Entry:        core.HostEntry{Alias: "corp-jump", HostName: "10.0.0.1", User: "admin", Port: 22},
				Conflict:     true,
				ConflictNote: "名称已存在",
			},
		}

		unixCands := []importer.Candidate{
			{
				ID:         "tabby-prod",
				Source:     importer.SourceTabby,
				SourceName: "Tabby",
				OriginName: "prod-web",
				Entry:      core.HostEntry{Alias: "prod-web", HostName: "10.20.0.8", User: "deploy", Port: 22},
			},
			{
				ID:         "finalshell-db",
				Source:     importer.SourceFinalShell,
				SourceName: "FinalShell",
				OriginName: "analytics-db",
				Entry:      core.HostEntry{Alias: "analytics-db", HostName: "10.20.1.15", User: "ops", Port: 2222},
			},
			{
				ID:           "windterm-exist",
				Source:       importer.SourceWindTerm,
				SourceName:   "WindTerm",
				OriginName:   "dev-box",
				Entry:        core.HostEntry{Alias: "dev-box", HostName: "192.0.2.10", User: "alex", Port: 22},
				Duplicate:    true,
				ConflictNote: "主机已存在",
			},
		}

		writeShot := func(name string, cfg Config, initMode pageMode, dark bool, h float32, setup func(*ui.Tester)) {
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
			// 1. Windows Setup Guide Step 3 (Import - with sessions)
			writeShot("win_setup_step3_import_found_"+theme.suffix+".png", Config{
				AppName:         "SSH Continue",
				Manager:         mgr,
				OS:              "windows",
				IsWindows:       true,
				ScanImportHosts: func() importer.ScanResult { return importer.ScanResult{Candidates: sampleCands} },
			}, pageGuide, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("3 · 导入")
			})

			// 2. Windows Setup Guide Step 3 (Import - empty)
			writeShot("win_setup_step3_import_empty_"+theme.suffix+".png", Config{
				AppName:         "SSH Continue",
				Manager:         mgr,
				OS:              "windows",
				IsWindows:       true,
				ScanImportHosts: func() importer.ScanResult { return importer.ScanResult{} },
			}, pageGuide, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("3 · 导入")
			})

			// 3. Windows Usage Guide Step 1 (选主机) & Step 3 (用 sshc 验证复用)
			writeShot("win_usage_step1_"+theme.suffix+".png", Config{
				AppName:   "SSH Continue",
				Manager:   mgr,
				OS:        "windows",
				IsWindows: true,
			}, pageGuide, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("使用")
			})
			writeShot("win_usage_step3_"+theme.suffix+".png", Config{
				AppName:   "SSH Continue",
				Manager:   mgr,
				OS:        "windows",
				IsWindows: true,
			}, pageGuide, theme.dark, maxPopoverHeight, func(st *ui.Tester) {
				_ = st.Click("使用")
				_ = st.Click("3 · 验证复用")
			})

			// 4. Unix Setup Guide Step 2 (Import - with sessions)
			writeShot("unix_setup_step2_import_"+theme.suffix+".png", Config{
				AppName:         "SSH Continue",
				Manager:         mgr,
				OS:              "darwin",
				CheckSSHMux:     func() sshcfg.MuxStatus { return sshcfg.MuxStatus{Enabled: true, Managed: true, ControlPath: "~/.ssh/cm/%C"} },
				ScanImportHosts: func() importer.ScanResult { return importer.ScanResult{Candidates: unixCands} },
			}, pageGuide, theme.dark, 540, func(st *ui.Tester) {
				_ = st.Click("2 · 导入主机")
			})

			// 5. Settings pageImport (with multi-source filter pills & badges)
			writeShot("settings_page_import_"+theme.suffix+".png", Config{
				AppName:         "SSH Continue",
				Manager:         mgr,
				OS:              "darwin",
				ScanImportHosts: func() importer.ScanResult { return importer.ScanResult{Candidates: sampleCands} },
			}, pageImport, theme.dark, maxPopoverHeight, nil)
		}
	}
}
