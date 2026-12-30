package trayui

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"ssh-continue/internal/ipc"
	"ssh-continue/internal/platform"
	"ssh-continue/internal/sshcfg"
)

type guidePlatform uint8

const (
	guidePlatformDarwin guidePlatform = iota
	guidePlatformWindows
	guidePlatformLinux
)

func resolveGuidePlatform(targetOS string, isWindows bool) guidePlatform {
	switch strings.ToLower(strings.TrimSpace(targetOS)) {
	case "windows":
		return guidePlatformWindows
	case "darwin":
		return guidePlatformDarwin
	case "linux":
		return guidePlatformLinux
	}
	if isWindows {
		return guidePlatformWindows
	}
	return guidePlatformLinux
}

type guideFAQItem struct {
	Title string
	Body  string
}

type guideFigureKind uint8

const (
	guideFigureHostIdle guideFigureKind = iota
	guideFigureHostConnected
	guideFigureTerminal
)

type guideFigureSpec struct {
	Kind        guideFigureKind
	HeaderLeft  string
	HeaderRight string
	OnlineDot   bool
	HostAlias   string
	HostTarget  string
	Command     string
	Output      string
	Caption     string
}

type guideSection uint8

const (
	guideSectionSetup guideSection = iota
	guideSectionUsage
	guideSectionHelp
)

type guideStepSpec struct {
	NavLabel      string
	Title         string
	Body          string
	Figure        guideFigureSpec
	FAQ           guideFAQItem
	BackLabel     string
	SecondaryNext string
	NextLabel     string
	SkipOnBack    bool
	EnterUsage    bool
	FinishNext    bool
}

type guideHelpGroup struct {
	Title    string
	Intro    string
	Commands string
	Items    []guideFAQItem
}

type guideSpec struct {
	SetupSteps []guideStepSpec
	UsageSteps [3]guideStepSpec
	HelpGroups []guideHelpGroup
}

// buildGuideSpec returns platform-adapted Setup Guide, Usage Guide, and grouped help content
// without displaying any operating system names, tags, or system selectors.
func buildGuideSpec(p guidePlatform, appName string) guideSpec {
	appName = strings.TrimSpace(appName)
	if appName == "" {
		appName = platform.CurrentBrand().Name
	}
	isWin := p == guidePlatformWindows
	isMac := p == guidePlatformDarwin

	where := "桌面托盘"
	switch p {
	case guidePlatformDarwin:
		where = "菜单栏"
	case guidePlatformWindows:
		where = "任务栏的系统托盘"
	}

	usageStep1Body := fmt.Sprintf("从%s打开 %s，搜索主机。\n首次添加时，选「新建」并保存连接信息。", where, appName)
	usageStep2Body := "打开主机开关。首次连接时，向管理员核对主机指纹，确认一致后再信任并完成认证。"

	usageStep3Title := "检查 SSH 主连接"
	usageStep3Body := "在设置中确认「SSH 复用」已开启。\n打开本机终端，把 dev 换成你的主机别名，运行下方命令。"
	if isMac {
		usageStep3Body = "在设置中确认「SSH 复用」已开启。\n打开「终端」，把 dev 换成你的主机别名，运行下方命令。"
	}
	usageStep3TermHeader := "Shell · 示例"
	if isMac {
		usageStep3TermHeader = "终端 · 示例"
	}
	usageStep3Cmd := "ssh -O check dev"
	usageStep3Out := "Master running (pid=4821)"
	usageStep3Caption := "看到 Master running，说明主连接可用。"
	usageStep3FAQ := guideFAQItem{
		Title: "找不到主连接？",
		Body:  "检查主机开关、别名、用户、端口和 ControlPath。若连接后才开启复用，请等现有任务结束再重新连接。",
	}

	if isWin {
		usageStep3Title = "用 ressh 验证复用"
		usageStep3Body = "在「环境检测」中确认 ressh 和复用服务正常。\n把 dev 换成主机别名，在 PowerShell 中运行。"
		usageStep3TermHeader = "PowerShell · 示例"
		usageStep3Cmd = `ressh exec dev -- "hostname"`
		usageStep3Out = "dev-server"
		usageStep3Caption = "返回远端主机名，就说明复用成功。"
		usageStep3FAQ = guideFAQItem{
			Title: "找不到 ressh？",
			Body:  "确认托盘应用正在运行。检查 ressh.exe 所在目录是否在 PATH 中，重新打开终端即可。PS7 包装是可选项。",
		}
	}

	connFailFAQ := guideFAQItem{
		Title: "连接失败怎么办？",
		Body:  "打开「详情」查看原因并复制错误或命令。超时先检查网络和端口，代理失败先检查跳板机，认证失败检查用户和密钥。指纹不匹配或已吊销时停止连接，联系管理员核实。排除问题后再重试。",
	}

	importFAQ := guideFAQItem{
		Title: "导入会读取密码吗？",
		Body:  "不会。仅导入地址、端口、用户、私钥路径等连接信息，不读取任何第三方密码；结果写入应用托管配置，且不会覆盖已有主机。",
	}

	muxHelpGroup := guideHelpGroup{
		Title: "连接复用",
		Intro: "查看设置里的「SSH 复用」。已开启就继续，未开启时可选「一键开启」让多个终端共享连接。",
		Items: []guideFAQItem{
			{
				Title: "会改动什么？",
				Body:  "开启会向 ~/.ssh/config 添加复用配置。已有配置可继续沿用。设置里可查看 ControlPath，并移除本应用添加的配置。",
			},
			{
				Title: "只想先试用？",
				Body:  "可以先连接主机。外部终端要自动复用，需让它与托盘使用相同的 ControlPath。",
			},
		},
	}
	if isWin {
		muxHelpGroup = guideHelpGroup{
			Title: "连接复用",
			Intro: "在设置的「环境检测」中检查 CLI、PATH 和复用服务。只用托盘时，可先跳过 CLI 配置。",
			Items: []guideFAQItem{
				{
					Title: "检测未通过",
					Body:  "确认托盘应用正在运行。检查 ressh.exe 所在目录是否在 PATH 中，重新打开终端即可。PS7 包装是可选项。",
				},
				{
					Title: "PowerShell 7 集成",
					Body:  "可先复制并查看脚本，再配置到个人 Profile。新开终端后，兼容的 ssh 命令可复用已连接主机。可随时取消配置。使用 -NoProfile 时直接调用 ressh。",
				},
			},
		}
	}

	termCommands := "ssh -O check dev\nssh dev hostname"
	verifyReuseBody := "执行 ssh -O check dev，看到 Master running 表示找到了主连接。若未找到，检查别名、用户、端口和 ControlPath 是否一致。"
	aiUseBody := "让 AI 使用相同系统用户和主机别名运行 ssh dev。若执行环境隔离，请检查能否访问同一 SSH 配置和控制套接字。不要把密码或验证码交给 AI。"
	scriptBody := `多行脚本可用 ssh dev "bash -s" < check.sh。远端需安装对应解释器。`
	transferBody := "可用 scp ./file.txt dev:/tmp/ 上传，scp dev:/tmp/file.txt ./copy.txt 下载，也可使用 sftp dev。"
	if isWin {
		termCommands = "ressh status dev\nressh exec dev -- \"hostname\""
		verifyReuseBody = "ressh status dev 返回 0 表示已唯一匹配并就绪；排查环境可运行 ressh doctor --json。ressh exec 成功返回远端结果，说明已通过托盘连接执行。"
		aiUseBody = "在「Agent 配置」中按需配置 Codex、Claude Code、Antigravity、Cursor、WorkBuddy AI、TRAE 或 Qoder，也可一键配置或复制规则。支持更新、卸载和全部恢复。AI 使用 ressh，未连接或受沙箱隔离时由你在托盘认证或确认权限。"
		scriptBody = `单条命令用 ressh exec dev --command "uname -a"（远端非 POSIX 终端时务必用 --command）。中文或复杂脚本请先保存 UTF-8 文件，优先用 ressh script dev --file check.sh --timeout 60s（PowerShell 5.1 管道中文会变问号）。Python 可指定 --interpreter "python3 -"。`
		transferBody = "上传用 ressh cp ./file.txt dev:/tmp/file.txt，下载用 ressh cp dev:/tmp/file.txt ./copy.txt（支持 --checksum 与 --timeout，失败保留原件）。递归目录需加 -r，默认不跟随符号链接。"
	}

	setupSteps := []guideStepSpec{
		{
			NavLabel: "1 · 复用配置",
			Title:    "检查 SSH 复用",
			Body:     "校验 ~/.ssh/config 复用配置，未开启时可一键配置。",
			FAQ: guideFAQItem{
				Title: "开启会改动什么？",
				Body:  "开启会在 ~/.ssh/config 末尾添加带标记的 Host * 复用块（ControlMaster / ControlPath / ControlPersist），不覆盖已有配置，设置里可随时移除。",
			},
			BackLabel:  "跳过向导",
			NextLabel:  "下一步：导入主机",
			SkipOnBack: true,
		},
		{
			NavLabel:      "2 · 导入主机",
			Title:         "导入已有主机",
			Body:          "检测到常用 SSH 工具会话可一键导入，也可直接跳过。",
			FAQ:           importFAQ,
			BackLabel:     "‹ 返回",
			SecondaryNext: "直接开始",
			NextLabel:     "使用向导",
			EnterUsage:    true,
		},
	}

	if isWin {
		setupSteps = []guideStepSpec{
			{
				NavLabel: "1 · 环境",
				Title:    "检测运行环境",
				Body:     "确认 ressh、PATH 与复用服务就绪，供终端与 AI 调用。",
				FAQ: guideFAQItem{
					Title: "检测未通过怎么办？",
					Body:  "确认托盘应用正在运行。若 PATH 缺失可点「修复」，已登记但未生效时重开终端即可。PowerShell 7 包装为可选项。",
				},
				BackLabel:  "跳过向导",
				NextLabel:  "下一步：配置 Agent",
				SkipOnBack: true,
			},
			{
				NavLabel: "2 · Agent",
				Title:    "配置 AI Agent",
				Body:     "勾选已安装工具写入复用规则，或复制规则手动添加。",
				FAQ: guideFAQItem{
					Title: "配置会改动哪些文件？",
					Body:  "仅写入受管理的 Skill 与带起止标记的规则片段，不会覆盖原有自定义说明，随时可在设置中卸载或恢复。",
				},
				BackLabel: "‹ 返回",
				NextLabel: "下一步：导入主机",
			},
			{
				NavLabel:  "3 · 导入",
				Title:     "导入已有主机",
				Body:      "检测到常用 SSH 工具会话可一键导入，也可直接跳过。",
				FAQ:       importFAQ,
				BackLabel: "‹ 返回",
				NextLabel: "下一步：重启生效",
			},
			{
				NavLabel: "4 · 重启",
				Title:    "重启并生效",
				Body:     "环境与规则已配置完成，可继续查看使用向导或直接开始。",
				FAQ: guideFAQItem{
					Title: "重启会强制关闭软件吗？",
					Body:  "不会。桌面工具仅发送正常关闭请求，绝不强杀进程；若有未保存内容可取消后手动重启。终端类工具请重开终端会话。",
				},
				BackLabel:     "‹ 返回",
				SecondaryNext: "直接开始",
				NextLabel:     "使用向导",
				EnterUsage:    true,
			},
		}
	}

	usageSteps := [3]guideStepSpec{
		{
			NavLabel: "1 · 选主机",
			Title:    "找到你的主机",
			Body:     usageStep1Body,
			Figure: guideFigureSpec{
				Kind:        guideFigureHostIdle,
				HeaderLeft:  "主机 · 示例",
				HeaderRight: "＋ 新建",
				HostAlias:   "dev",
				HostTarget:  "alex@192.0.2.10:22",
				Caption:     "dev 是主机别名，验证复用时会用到。",
			},
			FAQ: guideFAQItem{
				Title: "新建主机要填什么？",
				Body:  "填入服务器地址、登录用户和端口，取一个简短别名（如 dev）。按需选择私钥。默认直连，需要跳板机时从「代理」选择已保存的会话。",
			},
			BackLabel:  "跳过向导",
			NextLabel:  "下一步：连接",
			SkipOnBack: true,
		},
		{
			NavLabel: "2 · 连接",
			Title:    "连接并核对身份",
			Body:     usageStep2Body,
			Figure: guideFigureSpec{
				Kind:        guideFigureHostConnected,
				HeaderLeft:  "已连接 · 示例",
				HeaderRight: "在线",
				OnlineDot:   true,
				HostAlias:   "dev",
				HostTarget:  "alex@192.0.2.10:22",
				Caption:     "主机出现在「已连接」后，保持开关打开。",
			},
			FAQ:       connFailFAQ,
			BackLabel: "‹ 返回",
			NextLabel: "下一步：验证复用",
		},
		{
			NavLabel: "3 · 验证复用",
			Title:    usageStep3Title,
			Body:     usageStep3Body,
			Figure: guideFigureSpec{
				Kind:       guideFigureTerminal,
				HeaderLeft: usageStep3TermHeader,
				Command:    usageStep3Cmd,
				Output:     usageStep3Out,
				Caption:    usageStep3Caption,
			},
			FAQ:        usageStep3FAQ,
			BackLabel:  "‹ 返回",
			NextLabel:  "完成向导",
			FinishNext: true,
		},
	}

	return guideSpec{
		SetupSteps: setupSteps,
		UsageSteps: usageSteps,
		HelpGroups: []guideHelpGroup{
			{
				Title: "主机管理",
				Intro: fmt.Sprintf("从%s打开 %s。搜索已有主机，或选「新建」，填写别名、地址、用户和端口，先保存。", where, appName),
				Items: []guideFAQItem{
					{
						Title: "已有 SSH 配置",
						Body:  "读取 ~/.ssh/config 及其 Include。可按别名、地址或用户搜索，外部修改会自动刷新。没有匹配项时先清空搜索。",
					},
					{
						Title: "私钥与代理",
						Body:  "按需指定私钥。默认无代理直连。需要跳板机时，在「代理」中选择已保存的会话。请避免相互代理。",
					},
					{
						Title: "编辑与删除",
						Body:  "通过主机操作编辑或删除应用管理的条目。外部配置请在原文件维护。熟悉流程后，可用「保存并连接」直接进入认证。",
					},
				},
			},
			muxHelpGroup,
			{
				Title: "认证与排错",
				Intro: "打开主机的连接开关。首次连接先核对主机指纹，确认一致后再信任，按提示完成认证。",
				Items: []guideFAQItem{
					{
						Title: "密码、私钥与动态码",
						Body:  "按提示输入密码、私钥口令或验证码。可使用已加载密钥的 SSH Agent。需要自动生成动态码时，在设置的「动态码」中填写主机和密钥。",
					},
					{
						Title: "记住或清除凭据",
						Body:  "仅在可信设备上勾选「记住凭据」。要移除本机保存的凭据，在主机操作中选「清凭据」。",
					},
					connFailFAQ,
				},
			},
			{
				Title:    "终端、脚本与 AI",
				Intro:    "保持连接，打开本机终端。把 dev 换成你的主机别名，运行下面的命令。",
				Commands: termCommands,
				Items: []guideFAQItem{
					{
						Title: "打开终端与切换终端",
						Body:  "可从已连接主机打开终端。在设置中选择已检测到的终端，或填写自定义终端路径并保存。",
					},
					{
						Title: "如何确认正在复用？",
						Body:  verifyReuseBody,
					},
					{
						Title: "让 AI 使用连接",
						Body:  aiUseBody,
					},
					{
						Title: "复杂命令与脚本",
						Body:  scriptBody,
					},
					{
						Title: "上传与下载",
						Body:  transferBody,
					},
					{
						Title: "断开与退出",
						Body:  "关闭单台主机开关，或用「全部断开」结束所有连接。先确认没有正在执行的任务。关闭面板后程序仍驻留，选「退出」结束应用。",
					},
				},
			},
		},
	}
}

// Guide palette matching docs/guide.html with automatic real-time light/dark adaptation.
var (
	guideInk           = s.LightDark(s.RGB(25, 44, 47), s.RGB(240, 246, 246))
	guideBody          = s.LightDark(s.RGB(65, 88, 89), s.RGB(198, 210, 212))
	guideMuted         = s.LightDark(s.RGB(87, 108, 109), s.RGB(165, 185, 186))
	guideRule          = s.LightDark(s.RGB(223, 233, 231), s.RGB(53, 66, 71))
	guideAccent        = s.LightDark(s.RGB(0, 108, 89), s.RGB(121, 228, 197))
	guidePadBg         = s.LightDark(s.RGB(237, 247, 244), s.RGB(25, 46, 45))
	guidePadBorder     = s.LightDark(s.RGBA(0, 108, 89, 0.08), s.RGBA(121, 228, 197, 0.08))
	guideDotLight      = s.RGB(190, 219, 212)
	guideDotDark       = s.RGB(54, 81, 78)
	guideTrackOff      = s.LightDark(s.RGB(197, 209, 209), s.RGB(82, 97, 100))
	guideTrackLive     = s.RGB(0, 135, 100)
	guideButtonBg      = s.LightDark(s.RGB(0, 108, 89), s.RGB(118, 225, 193))
	guideButtonHoverBg = s.LightDark(s.RGB(0, 124, 102), s.RGB(138, 234, 205))
	guideButtonPressBg = s.LightDark(s.RGB(0, 92, 76), s.RGB(98, 209, 177))
	guideButtonFg      = s.LightDark(s.RGB(255, 255, 255), s.RGB(16, 47, 41))
	guideRowBg         = s.LightDark(s.RGB(255, 255, 255), s.RGB(38, 53, 56))
	guideRowShadow     = s.LightDark(s.RGBA(22, 63, 53, 0.08), s.RGBA(0, 0, 0, 0.22))
	guideTerminalBg    = s.LightDark(s.RGB(21, 52, 50), s.RGB(16, 28, 30))
	guideTerminalCmdFg = s.RGB(255, 255, 255)
	guideTerminalOutFg = s.RGB(118, 234, 204)
	guideSurfaceLight  = s.RGB(255, 255, 255)
	guideSurfaceDark   = s.RGB(28, 34, 38)
	guideSurfaceBg     = s.LightDark(guideSurfaceLight, guideSurfaceDark)
)

type agentRestartPhase uint8

const (
	restartPhaseIdle agentRestartPhase = iota
	restartPhaseRunning
	restartPhaseDone
	restartPhaseFailed
)

type winRestartConfirm struct {
	All       bool
	AgentID   string
	AgentName string
	TargetIDs []string
}

type guideViewState struct {
	platform       guidePlatform
	spec           guideSpec
	sectionSig     *ui.Signal[guideSection]
	prevSectionSig *ui.Signal[guideSection]
	setupStepSig   *ui.Signal[int]
	usageStepSig   *ui.Signal[int]
	returnModeSig  *ui.Signal[pageMode]
	setupFAQOpen   []*ui.Signal[bool]
	usageFAQOpen   [3]*ui.Signal[bool]
	helpOpen       [][]*ui.Signal[bool]

	// Unix SSH mux verification feedback state.
	muxFeedbackSig    *ui.Signal[string]
	muxFeedbackErrSig *ui.Signal[bool]

	// Windows interactive setup wizard state.
	envFeedbackSig      *ui.Signal[string]
	envFeedbackErrSig   *ui.Signal[bool]
	agentSelectedSig    *ui.Signal[map[string]bool]
	agentConfiguredSig  *ui.Signal[map[string]bool]
	agentFeedbackSig    *ui.Signal[string]
	agentFeedbackErrSig *ui.Signal[bool]
	uninstalledOpenSig  *ui.Signal[bool]
	pathFixedInGuideSig *ui.Signal[bool]
	restartConfirmSig   *ui.Signal[*winRestartConfirm]
	restartStatusSig    *ui.Signal[map[string]agentRestartPhase]
	restartFeedbackSig  *ui.Signal[string]
	restartErrSig       *ui.Signal[bool]
	restartBusySig      *ui.Signal[bool]
}

func newGuideViewState(p guidePlatform, appName string, initAgents ...[]ipc.AgentStatus) *guideViewState {
	spec := buildGuideSpec(p, appName)
	initSel := map[string]bool{}
	if p == guidePlatformWindows && len(initAgents) > 0 {
		initSel = defaultSelectedAgents(initAgents[0])
	}
	st := &guideViewState{
		platform:            p,
		spec:                spec,
		sectionSig:          ui.NewSignal(guideSectionSetup),
		prevSectionSig:      ui.NewSignal(guideSectionSetup),
		setupStepSig:        ui.NewSignal(0),
		usageStepSig:        ui.NewSignal(0),
		returnModeSig:       ui.NewSignal(pageMain),
		muxFeedbackSig:      ui.NewSignal(""),
		muxFeedbackErrSig:   ui.NewSignal(false),
		envFeedbackSig:      ui.NewSignal(""),
		envFeedbackErrSig:   ui.NewSignal(false),
		agentSelectedSig:    ui.NewSignalFunc(initSel, nil),
		agentConfiguredSig:  ui.NewSignalFunc(map[string]bool{}, nil),
		agentFeedbackSig:    ui.NewSignal(""),
		agentFeedbackErrSig: ui.NewSignal(false),
		uninstalledOpenSig:  ui.NewSignal(false),
		pathFixedInGuideSig: ui.NewSignal(false),
		restartConfirmSig:   ui.NewSignal[*winRestartConfirm](nil),
		restartStatusSig:    ui.NewSignalFunc(map[string]agentRestartPhase{}, nil),
		restartFeedbackSig:  ui.NewSignal(""),
		restartErrSig:       ui.NewSignal(false),
		restartBusySig:      ui.NewSignal(false),
	}
	st.setupFAQOpen = make([]*ui.Signal[bool], len(spec.SetupSteps))
	for i := range st.setupFAQOpen {
		st.setupFAQOpen[i] = ui.NewSignal(false)
	}
	for i := range st.usageFAQOpen {
		st.usageFAQOpen[i] = ui.NewSignal(false)
	}
	st.helpOpen = make([][]*ui.Signal[bool], len(spec.HelpGroups))
	for gi, grp := range spec.HelpGroups {
		st.helpOpen[gi] = make([]*ui.Signal[bool], len(grp.Items))
		for ii := range grp.Items {
			st.helpOpen[gi][ii] = ui.NewSignal(false)
		}
	}
	return st
}

func defaultSelectedAgents(agents []ipc.AgentStatus) map[string]bool {
	sel := make(map[string]bool)
	for _, st := range agents {
		if !isAgentInstalled(st) {
			continue
		}
		switch effectiveAgentState(st) {
		case ipc.AgentStateNotConfigured, ipc.AgentStateOutdated, ipc.AgentStateIncomplete:
			sel[st.ID] = true
		}
	}
	return sel
}

func (g *guideViewState) reset(section guideSection, returnMode pageMode) {
	if section != guideSectionSetup && section != guideSectionUsage && section != guideSectionHelp {
		section = guideSectionSetup
	}
	g.sectionSig.Set(section)
	if section != guideSectionHelp {
		g.prevSectionSig.Set(section)
	}
	g.setupStepSig.Set(0)
	g.usageStepSig.Set(0)
	g.returnModeSig.Set(returnMode)
	g.muxFeedbackSig.Set("")
	g.muxFeedbackErrSig.Set(false)
	for _, sig := range g.setupFAQOpen {
		sig.Set(false)
	}
	for _, sig := range g.usageFAQOpen {
		sig.Set(false)
	}
	for _, grp := range g.helpOpen {
		for _, sig := range grp {
			sig.Set(false)
		}
	}
}

func (g *guideViewState) resetForWindows(rep ipc.CompatReport, section guideSection, returnMode pageMode) {
	g.reset(section, returnMode)
	g.envFeedbackSig.Set("")
	g.envFeedbackErrSig.Set(false)
	g.agentSelectedSig.Set(defaultSelectedAgents(rep.Agents))
	g.agentConfiguredSig.Set(map[string]bool{})
	g.agentFeedbackSig.Set("")
	g.agentFeedbackErrSig.Set(false)
	g.uninstalledOpenSig.Set(false)
	g.pathFixedInGuideSig.Set(false)
	g.restartConfirmSig.Set(nil)
	g.restartStatusSig.Set(map[string]agentRestartPhase{})
	g.restartFeedbackSig.Set("")
	g.restartErrSig.Set(false)
	g.restartBusySig.Set(false)
}

func (g *guideViewState) syncSelectionAfterRedetect(prevAgents, nextAgents []ipc.AgentStatus) {
	prevInstalled := make(map[string]bool, len(prevAgents))
	for _, st := range prevAgents {
		if isAgentInstalled(st) {
			prevInstalled[st.ID] = true
		}
	}
	curSel := maps.Clone(g.agentSelectedSig.Peek())
	if curSel == nil {
		curSel = make(map[string]bool)
	}
	nextSel := make(map[string]bool)
	for _, st := range nextAgents {
		if !isAgentInstalled(st) {
			continue
		}
		if curSel[st.ID] {
			nextSel[st.ID] = true
		} else if !prevInstalled[st.ID] && (!st.Configured || st.Outdated) {
			nextSel[st.ID] = true
		}
	}
	g.agentSelectedSig.Set(nextSel)
}

func (g *guideViewState) selectedInstalledIDs(agents []ipc.AgentStatus) []string {
	sel := g.agentSelectedSig.Get()
	var ids []string
	for _, st := range agents {
		if isAgentInstalled(st) && sel[st.ID] {
			ids = append(ids, st.ID)
		}
	}
	return ids
}

func (g *guideViewState) peekSelectedInstalledIDs(agents []ipc.AgentStatus) []string {
	sel := g.agentSelectedSig.Peek()
	var ids []string
	for _, st := range agents {
		if isAgentInstalled(st) && sel[st.ID] {
			ids = append(ids, st.ID)
		}
	}
	return ids
}

func (g *guideViewState) isExpanded() bool {
	sec := g.sectionSig.Get()
	if sec == guideSectionHelp {
		return true
	}
	if sec == guideSectionSetup {
		step := g.setupStepSig.Get()
		if step >= 0 && step < len(g.setupFAQOpen) && g.setupFAQOpen[step].Get() {
			return true
		}
		if g.platform != guidePlatformWindows && step == 1 {
			return true
		}
		if g.platform == guidePlatformWindows && step == 1 && g.uninstalledOpenSig.Get() {
			return true
		}
		return false
	}
	step := g.usageStepSig.Get()
	if step >= 0 && step < len(g.usageFAQOpen) && g.usageFAQOpen[step].Get() {
		return true
	}
	return false
}

type guideRouteKey struct {
	section guideSection
	step    int
}

func (a *App) renderGuideView(
	c *ui.Context,
	modeSig *ui.Signal[pageMode],
	g *guideViewState,
	importState *importViewState,
	muxSig *ui.Signal[sshcfg.MuxStatus],
	compatSig *ui.Signal[ipc.CompatReport],
	agentDialogs *agentDialogControllers,
	viewAlive *atomic.Bool,
	isWin bool,
) {
	completeAndReturn := func() {
		g.restartConfirmSig.Set(nil)
		_ = a.completeGuide(true)
		modeSig.Set(pageMain)
	}
	switchSection := func(sec guideSection) {
		g.restartConfirmSig.Set(nil)
		if sec != guideSectionHelp {
			g.prevSectionSig.Set(sec)
		}
		if sec == guideSectionSetup && g.setupStepSig.Peek() == 0 {
			if isWin {
				prev := compatSig.Peek().Agents
				rep := a.refreshCompat()
				compatSig.Set(rep)
				g.syncSelectionAfterRedetect(prev, rep.Agents)
			} else if a.hasCheckSSHMux() {
				muxSig.Set(a.refreshSSHMux())
			}
		}
		g.sectionSig.Set(sec)
	}
	goToSetupStep := func(idx int) {
		g.restartConfirmSig.Set(nil)
		g.prevSectionSig.Set(guideSectionSetup)
		if idx == 0 {
			if isWin {
				prev := compatSig.Peek().Agents
				rep := a.refreshCompat()
				compatSig.Set(rep)
				g.syncSelectionAfterRedetect(prev, rep.Agents)
			} else if a.hasCheckSSHMux() {
				muxSig.Set(a.refreshSSHMux())
			}
		}
		g.sectionSig.Set(guideSectionSetup)
		g.setupStepSig.Set(idx)
	}
	goToUsageStep := func(idx int) {
		g.restartConfirmSig.Set(nil)
		g.prevSectionSig.Set(guideSectionUsage)
		g.sectionSig.Set(guideSectionUsage)
		g.usageStepSig.Set(idx)
	}

	routeKey := func() guideRouteKey {
		sec := g.sectionSig.Get()
		switch sec {
		case guideSectionHelp:
			return guideRouteKey{section: guideSectionHelp, step: -1}
		case guideSectionUsage:
			return guideRouteKey{section: guideSectionUsage, step: g.usageStepSig.Get()}
		default:
			return guideRouteKey{section: guideSectionSetup, step: g.setupStepSig.Get()}
		}
	}

	figRadius := float32(14)
	rowRadius := float32(11)
	termRadius := float32(9)
	btnRadius := float32(10)
	if isWin {
		figRadius = 6
		rowRadius = 6
		termRadius = 6
		btnRadius = 6
	}

	// Header: brand merge glyph + appName on left, 3-way segmented switcher "配置 | 使用 | 帮助" on right.
	// Draggable so pinned and standalone window modes remain freely movable.
	ui.Row().
		DragWindow().
		OnWindowDoubleClick(func() {}).
		Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Gap(6),
		).
		Children(func() {
			ui.Icon(svgBrandMerge).Style(
				s.Width(20),
				s.Height(20),
				s.TextColor(guideAccent),
				s.NoShrink(true),
			)
			ui.Text(a.appName()).Style(
				s.FontSize(13.5),
				s.FontWeight(s.Semibold),
				s.TextColor(guideInk),
				s.MinWidth(0),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)
			ui.Spacer()
			ui.Row().Style(
				s.Direction(s.Horizontal),
				s.Align(s.Center),
				s.Gap(2),
				s.NoShrink(true),
			).Children(func() {
				ui.DynamicOn(g.sectionSig.Get, func(activeSec guideSection) {
					renderSeg := func(label string, sec guideSection) {
						isActive := activeSec == sec
						bg := s.Transparent
						fg := guideMuted
						weight := s.Medium
						cur := ui.CurrentNone
						if isActive {
							bg = colorEmeraldSoft
							fg = guideAccent
							weight = s.Semibold
							cur = ui.CurrentPage
						}
						el := ui.Box().
							Focusable().
							Role(ui.RoleButton).
							Label(label).
							Current(cur).
							Style(
								s.Padding(3, 7),
								s.Radius(6),
								s.NoShrink(true),
								s.Cursor(s.CursorPointer),
								s.Background(bg),
								s.TextColor(fg),
								s.Hover(s.TextColor(guideAccent)),
							)
						withButtonFX(el, buttonFXOptions{tone: fxTonePrimary, radius: 6}, func() {
							switchSection(sec)
						}).Children(func() {
							ui.Text(label).Style(
								s.FontSize(12),
								s.FontWeight(weight),
								s.NoWrap(true),
							)
						})
					}
					renderSeg("配置", guideSectionSetup)
					renderSeg("使用", guideSectionUsage)
					renderSeg("帮助", guideSectionHelp)
				})
			})
		})

	// Step navigation bar, hidden while viewing full help catalog.
	ui.Show(func() bool {
		return g.sectionSig.Get() != guideSectionHelp
	}, func() {
		ui.DynamicOn(routeKey, func(rk guideRouteKey) {
			var steps []guideStepSpec
			var jump func(int)
			if rk.section == guideSectionUsage {
				steps = g.spec.UsageSteps[:]
				jump = goToUsageStep
			} else {
				steps = g.spec.SetupSteps
				jump = goToSetupStep
			}
			navGap := float32(7)
			navFont := float32(12)
			if len(steps) >= 4 {
				navGap = 6
				navFont = 11.5
			}
			ui.Row().Style(
				s.Direction(s.Horizontal),
				s.Width(s.Fill),
				s.Gap(navGap),
				s.PaddingTop(2),
			).Children(func() {
				for i := range steps {
					idx := i
					stepItem := steps[idx]
					isCurrent := rk.step == idx
					barColor := guideRule
					labelColor := guideMuted
					labelWeight := s.Regular
					currentKind := ui.CurrentNone
					if isCurrent {
						barColor = guideAccent
						labelColor = guideAccent
						labelWeight = s.Semibold
						currentKind = ui.CurrentStep
					}
					stepEl := ui.Column().
						Focusable().
						Role(ui.RoleButton).
						Label(stepItem.NavLabel).
						Current(currentKind).
						Style(
							s.Grow(1),
							s.Basis(0),
							s.MinWidth(0),
							s.Padding(2, 1),
							s.Radius(6),
							s.Gap(6),
							s.Cursor(s.CursorPointer),
						)
					withButtonFX(stepEl, buttonFXOptions{tone: fxTonePrimary, radius: 6}, func() {
						jump(idx)
					}).Children(func() {
						ui.Box().Style(
							s.Width(s.Fill),
							s.Height(3),
							s.Radius(2),
							s.Background(barColor),
						)
						ui.Text(stepItem.NavLabel).Style(
							s.Width(s.Fill),
							s.FontSize(navFont),
							s.SingleLine(true),
							s.Ellipsis("..."),
							s.FontWeight(labelWeight),
							s.TextColor(labelColor),
							s.Hover(s.TextColor(guideAccent)),
						)
					})
				}
			})
		})
	})

	// Scrollable body: handles Setup Guide, Usage Guide, and full 4-group Help Catalog.
	ui.ScrollView().Style(s.Grow(1), s.Width(s.Fill)).Children(func() {
		ui.DynamicOn(routeKey, func(rk guideRouteKey) {
			switch rk.section {
			case guideSectionHelp:
				renderGuideHelpCatalog(g, termRadius)
			case guideSectionUsage:
				idx := rk.step
				if idx < 0 || idx >= len(g.spec.UsageSteps) {
					idx = 0
				}
				a.renderUsageGuideStepBody(g, idx, muxSig, figRadius, rowRadius, termRadius, goToSetupStep)
			default:
				idx := rk.step
				if idx < 0 || idx >= len(g.spec.SetupSteps) {
					idx = 0
				}
				if g.platform == guidePlatformWindows {
					a.renderWinSetupStepBody(c, g, idx, importState, compatSig, agentDialogs, viewAlive, figRadius, rowRadius, termRadius)
					return
				}
				a.renderUnixSetupStepBody(c, g, idx, importState, muxSig, viewAlive, figRadius, rowRadius)
			}
		})
	})

	// Footer: top hairline + back/skip on left, optional secondary + primary CTA on right.
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Gap(8),
		s.PaddingTop(12),
		s.BorderWidth(1, 0, 0, 0),
		s.BorderColor(guideRule),
	).Children(func() {
		ui.DynamicOn(routeKey, func(rk guideRouteKey) {
			primaryStyle := s.Of(
				s.Height(36),
				s.Padding(0, 14),
				s.Radius(btnRadius),
				s.NoShrink(true),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(guideButtonBg),
				s.TextColor(guideButtonFg),
				s.FontSize(13),
				s.FontWeight(s.Semibold),
				s.Cursor(s.CursorPointer),
				s.Hover(s.Background(guideButtonHoverBg)),
				s.Pressed(s.Background(guideButtonPressBg)),
			)
			secondaryFooterStyle := s.Of(
				s.Height(36),
				s.Padding(0, 11),
				s.Radius(btnRadius),
				s.NoShrink(true),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Background(guideRowBg),
				s.BorderWidth(1),
				s.BorderColor(guideRule),
				s.TextColor(guideInk),
				s.FontSize(12.5),
				s.FontWeight(s.Medium),
				s.Cursor(s.CursorPointer),
				s.Hover(s.BorderColor(guideAccent), s.TextColor(guideAccent)),
			)

			if rk.section == guideSectionHelp {
				ui.Spacer()
				actionButtonWithTone("返回向导", primaryStyle, fxTonePrimary, btnRadius, func() {
					prev := g.prevSectionSig.Peek()
					if prev == guideSectionHelp {
						prev = guideSectionSetup
					}
					switchSection(prev)
				})
				return
			}

			var st guideStepSpec
			var stepIdx int
			var jump func(int)
			if rk.section == guideSectionUsage {
				stepIdx = rk.step
				if stepIdx < 0 || stepIdx >= len(g.spec.UsageSteps) {
					stepIdx = 0
				}
				st = g.spec.UsageSteps[stepIdx]
				jump = goToUsageStep
			} else {
				stepIdx = rk.step
				if stepIdx < 0 || stepIdx >= len(g.spec.SetupSteps) {
					stepIdx = 0
				}
				st = g.spec.SetupSteps[stepIdx]
				jump = goToSetupStep
			}

			guideTextButton(st.BackLabel, guideMuted, func() {
				if st.SkipOnBack {
					completeAndReturn()
					return
				}
				if stepIdx > 0 {
					jump(stepIdx - 1)
				}
			})

			ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6), s.NoShrink(true)).Children(func() {
				if st.SecondaryNext != "" {
					actionButtonWithTone(st.SecondaryNext, secondaryFooterStyle, fxToneNeutral, btnRadius, func() {
						completeAndReturn()
					})
				}
				actionButtonWithTone(st.NextLabel, primaryStyle, fxTonePrimary, btnRadius, func() {
					if st.FinishNext {
						completeAndReturn()
						return
					}
					if st.EnterUsage {
						goToUsageStep(0)
						return
					}
					jump(stepIdx + 1)
				})
			})
		})
	})
}

func (a *App) renderUnixSetupStepBody(
	c *ui.Context,
	g *guideViewState,
	stepIdx int,
	importState *importViewState,
	muxSig *ui.Signal[sshcfg.MuxStatus],
	viewAlive *atomic.Bool,
	figRadius float32,
	rowRadius float32,
) {
	step := g.spec.SetupSteps[stepIdx]
	ui.Column().Style(
		s.Width(s.Fill),
		s.PaddingRight(6),
		s.Gap(10),
	).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
			ui.Text(step.Title).Style(
				s.Width(s.Fill),
				s.FontSize(20),
				s.FontWeight(s.Bold),
				s.LineHeight(1.25),
				s.TextColor(guideInk),
			)
			ui.Text(step.Body).Style(
				s.Width(s.Fill),
				s.FontSize(12.5),
				s.LineHeight(1.58),
				s.TextColor(guideBody),
			)
		})

		switch stepIdx {
		case 0:
			a.renderUnixGuideStep1Pad(g, muxSig, figRadius, rowRadius)
		default:
			a.renderGuideImportPad(c, importState, viewAlive, false, figRadius, rowRadius)
		}

		renderGuideCollapsible(step.FAQ, g.setupFAQOpen[stepIdx])
	})
}

func (a *App) renderUsageGuideStepBody(
	g *guideViewState,
	stepIdx int,
	muxSig *ui.Signal[sshcfg.MuxStatus],
	figRadius float32,
	rowRadius float32,
	termRadius float32,
	goToSetupStep func(int),
) {
	step := g.spec.UsageSteps[stepIdx]
	isWin := g.platform == guidePlatformWindows
	ui.Column().Style(
		s.Width(s.Fill),
		s.PaddingRight(6),
		s.Gap(10),
	).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
			ui.Text(step.Title).Style(
				s.Width(s.Fill),
				s.FontSize(20),
				s.FontWeight(s.Bold),
				s.LineHeight(1.25),
				s.TextColor(guideInk),
			)
			ui.Text(step.Body).Style(
				s.Width(s.Fill),
				s.FontSize(12.5),
				s.LineHeight(1.58),
				s.TextColor(guideBody),
			)
		})

		if stepIdx == 2 && !isWin {
			a.renderUnixGuideStep3Pad(step.Figure, muxSig, figRadius, termRadius, goToSetupStep)
		} else {
			renderGuideFigure(step.Figure, isWin, figRadius, rowRadius, termRadius)
		}

		renderGuideCollapsible(step.FAQ, g.usageFAQOpen[stepIdx])
	})
}

func unixGuideMuxSummary(st sshcfg.MuxStatus, canEnable bool) string {
	switch {
	case !st.Enabled && canEnable:
		return "未开启复用，点上方「一键开启」自动写入配置。"
	case !st.Enabled:
		return "尚未开启复用，请检查 ~/.ssh/config 中的 ControlPath。"
	case st.Managed:
		return "复用已开启，多个终端与 AI 可共享主连接。"
	default:
		return "已检测到现有复用配置，可直接继续使用。"
	}
}

func (a *App) renderUnixGuideStep1Pad(
	g *guideViewState,
	muxSig *ui.Signal[sshcfg.MuxStatus],
	figRadius float32,
	rowRadius float32,
) {
	canEnable := a.hasEnableSSHMux()
	unixRowStyle := s.Of(
		guideCardRowStyle(rowRadius),
		s.Padding(9, 12),
		s.Shadow(s.BoxShadow{Y: 4, Blur: 14, Color: guideRowShadow}),
	)

	renderGuideDotPad(figRadius, func() {
		// Pad header: "SSH 复用 · 实时检测" (auto-refreshed on open and step navigation).
		ui.Row().Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Gap(8),
		).Children(func() {
			ui.Text("SSH 复用 · 实时检测").Style(
				s.FontSize(12),
				s.TextColor(guideBody),
				s.MinWidth(0),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)
		})

		ui.DynamicOn(muxSig.Get, func(st sshcfg.MuxStatus) {
			ui.Column().Style(s.Width(s.Fill), s.Gap(7)).Children(func() {
				// Row 1: SSH 复用 status + one-click enable button when disabled.
				ui.Row().Style(unixRowStyle).Children(func() {
					ui.Text("SSH 复用").Style(
						s.FontSize(12.5),
						s.FontWeight(s.Semibold),
						s.TextColor(guideInk),
						s.SingleLine(true),
					)
					ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6), s.NoShrink(true)).Children(func() {
						if st.Enabled {
							renderCompactBadge("已开启", toneEmerald)
							return
						}
						renderCompactBadge("未开启", toneAmber)
						if canEnable {
							labeledActionButtonOpts(
								"一键开启",
								"一键开启",
								s.Of(guideMiniPrimaryStyle(), s.Radius(7)),
								buttonFXOptions{tone: fxTonePrimary, radius: 7},
								func() {
									next, err := a.enableSSHMux()
									muxSig.Set(next)
									if err != nil {
										g.muxFeedbackErrSig.Set(true)
										g.muxFeedbackSig.Set(err.Error())
										return
									}
									g.muxFeedbackErrSig.Set(false)
									g.muxFeedbackSig.Set("已开启 SSH 复用")
								},
							)
						}
					})
				})

				// Row 2: ControlPath detail row.
				ui.Row().Style(unixRowStyle).Children(func() {
					ui.Text("ControlPath").Style(
						s.FontSize(12),
						s.FontWeight(s.Medium),
						s.TextColor(guideBody),
						s.NoShrink(true),
					)
					if st.Enabled {
						if cp := strings.TrimSpace(st.ControlPath); cp != "" {
							ui.Text(cp).Style(
								s.Grow(1),
								s.MinWidth(0),
								s.FontSize(11.5),
								s.Font(monoFontFamily),
								s.TextColor(guideInk),
								s.TextAlign(s.End),
								s.SingleLine(true),
								s.Ellipsis("..."),
							)
						} else {
							renderCompactBadge("已生效", toneEmerald)
						}
					} else {
						renderCompactBadge("未配置", toneMuted)
					}
				})
			})
		})

		// Pad bottom summary / action feedback.
		ui.Text(func() string {
			if msg := g.muxFeedbackSig.Get(); msg != "" {
				return msg
			}
			return unixGuideMuxSummary(muxSig.Get(), canEnable)
		}).Style(
			s.Width(s.Fill),
			s.FontSize(12),
			s.LineHeight(1.45),
			s.TextColor(func() s.Color {
				if g.muxFeedbackSig.Get() != "" && g.muxFeedbackErrSig.Get() {
					return colorRoseText
				}
				return guideAccent
			}),
		)
	})
}

func (a *App) renderUnixGuideStep3Pad(
	fig guideFigureSpec,
	muxSig *ui.Signal[sshcfg.MuxStatus],
	figRadius float32,
	termRadius float32,
	goToStep func(int),
) {
	canEnable := a.hasEnableSSHMux()

	renderGuideDotPad(figRadius, func() {
		ui.Row().Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Gap(8),
		).Children(func() {
			ui.Text(fig.HeaderLeft).Style(
				s.FontSize(12),
				s.TextColor(guideBody),
				s.MinWidth(0),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)
			ui.DynamicOn(func() bool {
				return muxSig.Get().Enabled
			}, func(enabled bool) {
				if enabled {
					ui.Row().Style(
						s.Direction(s.Horizontal),
						s.Align(s.Center),
						s.Gap(5),
						s.NoShrink(true),
					).Children(func() {
						ui.Box().Style(
							s.Width(7),
							s.Height(7),
							s.Radius(999),
							s.NoShrink(true),
							s.Background(guideAccent),
						)
						ui.Text("已开启").Style(
							s.FontSize(12),
							s.FontWeight(s.Semibold),
							s.TextColor(guideAccent),
							s.NoWrap(true),
						)
					})
					return
				}
				if canEnable {
					guidePadHeaderAction("返回开启", nil, nil, func() {
						goToStep(0)
					})
				}
			})
		})

		renderGuideTerminalBox(fig.Command, fig.Output, termRadius)

		ui.Text(fig.Caption).Style(
			s.Width(s.Fill),
			s.FontSize(12),
			s.LineHeight(1.45),
			s.TextColor(guideAccent),
		)
	})
}

func renderGuideFigure(
	fig guideFigureSpec,
	isWin bool,
	figRadius float32,
	rowRadius float32,
	termRadius float32,
) {
	ui.Column().
		Style(
			s.Width(s.Fill),
			s.Padding(13, 14),
			s.Gap(9),
			s.Radius(figRadius),
			s.Background(guidePadBg),
			s.BorderWidth(1),
			s.BorderColor(guidePadBorder),
			s.Overflow(s.Clip),
		).
		Draw(func(p *ui.Painter, r ui.Rect) {
			dotColor := guideDotLight
			if p.Theme().Dark {
				dotColor = guideDotDark
			}
			p.Clip(r, figRadius, func() {
				const spacing = float32(13)
				const dotSize = float32(1.4)
				for y := r.Y + 6; y < r.Y+r.H-2; y += spacing {
					for x := r.X + 6; x < r.X+r.W-2; x += spacing {
						p.Fill(ui.Rect{X: x, Y: y, W: dotSize, H: dotSize}, dotColor, dotSize/2)
					}
				}
			})
		}).
		Children(func() {
			// Figure header row (e.g. "主机 · 示例" / "＋ 新建", "已连接 · 示例" / "● 在线", or "终端 · 示例").
			ui.Row().Style(
				s.Direction(s.Horizontal),
				s.Width(s.Fill),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Gap(8),
			).Children(func() {
				ui.Text(fig.HeaderLeft).Style(
					s.FontSize(12),
					s.TextColor(guideBody),
					s.MinWidth(0),
					s.SingleLine(true),
					s.Ellipsis("..."),
				)
				if fig.HeaderRight != "" {
					ui.Row().Style(
						s.Direction(s.Horizontal),
						s.Align(s.Center),
						s.Gap(5),
						s.NoShrink(true),
					).Children(func() {
						if fig.OnlineDot {
							ui.Box().Style(
								s.Width(7),
								s.Height(7),
								s.Radius(999),
								s.NoShrink(true),
								s.Background(guideAccent),
							)
						}
						ui.Text(fig.HeaderRight).Style(
							s.FontSize(12),
							s.FontWeight(s.Semibold),
							s.TextColor(guideAccent),
							s.NoWrap(true),
						)
					})
				}
			})

			switch fig.Kind {
			case guideFigureTerminal:
				renderGuideTerminalBox(fig.Command, fig.Output, termRadius)
			default:
				renderGuideHostSampleRow(fig.HostAlias, fig.HostTarget, fig.Kind == guideFigureHostConnected, isWin, rowRadius)
			}

			ui.Text(fig.Caption).Style(
				s.Width(s.Fill),
				s.FontSize(12),
				s.LineHeight(1.45),
				s.TextColor(guideAccent),
			)
		})
}

// renderGuideHostSampleRow renders a purely illustrative host row matching the tray UI.
// It is intentionally non-interactive so examples never trigger SSH connections or modify config.
func renderGuideHostSampleRow(alias, target string, connected, isWin bool, rowRadius float32) {
	rowStyle := s.Of(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Padding(10, 12),
		s.Gap(10),
		s.Radius(rowRadius),
		s.Background(guideRowBg),
		s.BorderWidth(1),
		s.BorderColor(guideRule),
	)
	if !isWin {
		rowStyle = s.Of(rowStyle, s.Shadow(s.BoxShadow{Y: 4, Blur: 14, Color: guideRowShadow}))
	}

	ui.Row().Style(rowStyle).Children(func() {
		ui.Icon(svgServer).Style(
			s.Width(22),
			s.Height(22),
			s.TextColor(guideAccent),
			s.NoShrink(true),
		)
		ui.Column().Style(
			s.Grow(1),
			s.MinWidth(0),
			s.Overflow(s.ClipX),
			s.Gap(2),
		).Children(func() {
			ui.Text(alias).Style(
				s.FontSize(14),
				s.FontWeight(s.Bold),
				s.TextColor(guideInk),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)
			ui.Text(target).Style(
				s.FontSize(11.5),
				s.Font(monoFontFamily),
				s.FontFeatures("tnum"),
				s.TextColor(guideMuted),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)
		})
		renderGuideMockSwitch(connected, isWin)
	})
}

func renderGuideMockSwitch(live, isWin bool) {
	justify := s.Start
	if live {
		justify = s.End
	}

	if isWin {
		trackBg := s.Transparent
		borderColor := guideMuted
		knobBg := guideMuted
		if live {
			trackBg = guideButtonBg
			borderColor = guideButtonBg
			knobBg = guideButtonFg
		}
		ui.Row().Style(
			s.Direction(s.Horizontal),
			s.Width(36),
			s.Height(20),
			s.Padding(0, 4),
			s.Radius(999),
			s.NoShrink(true),
			s.Align(s.Center),
			s.Justify(justify),
			s.Background(trackBg),
			s.BorderWidth(1),
			s.BorderColor(borderColor),
		).Children(func() {
			ui.Box().Style(
				s.Width(11),
				s.Height(11),
				s.Radius(999),
				s.Background(knobBg),
			)
		})
		return
	}

	trackBg := guideTrackOff
	if live {
		trackBg = guideTrackLive
	}
	ui.Row().Style(
		s.Direction(s.Horizontal),
		s.Width(36),
		s.Height(22),
		s.Padding(0, 3),
		s.Radius(999),
		s.NoShrink(true),
		s.Align(s.Center),
		s.Justify(justify),
		s.Background(trackBg),
	).Children(func() {
		ui.Box().Style(
			s.Width(16),
			s.Height(16),
			s.Radius(999),
			s.Background(s.RGB(255, 255, 255)),
		)
	})
}

func renderGuideTerminalBox(command, output string, radius float32) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(11, 12),
		s.Gap(4),
		s.Radius(radius),
		s.Background(guideTerminalBg),
	).Children(func() {
		ui.Text(command).
			Selectable().
			Style(
				s.Width(s.Fill),
				s.FontSize(12.5),
				s.Font(monoFontFamily),
				s.LineHeight(1.5),
				s.TextColor(guideTerminalCmdFg),
			)
		if output != "" {
			ui.Text(output).
				Selectable().
				Style(
					s.Width(s.Fill),
					s.FontSize(12.5),
					s.Font(monoFontFamily),
					s.LineHeight(1.5),
					s.TextColor(guideTerminalOutFg),
				)
		}
	})
}

func renderGuideHelpCatalog(g *guideViewState, termRadius float32) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.PaddingRight(12),
		s.Gap(14),
	).Children(func() {
		for gi, grp := range g.spec.HelpGroups {
			groupIdx := gi
			group := grp
			ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
				ui.Text(group.Title).Style(
					s.Width(s.Fill),
					s.FontSize(14),
					s.FontWeight(s.Semibold),
					s.TextColor(guideAccent),
				)
				ui.Text(group.Intro).Style(
					s.Width(s.Fill),
					s.FontSize(13),
					s.LineHeight(1.55),
					s.TextColor(guideBody),
				)
				if group.Commands != "" {
					ui.Box().Style(s.Width(s.Fill), s.Padding(4, 0, 2, 0)).Children(func() {
						renderGuideTerminalBox(group.Commands, "", termRadius)
					})
				}
				ui.Column().Style(s.Width(s.Fill), s.Gap(1)).Children(func() {
					for ii, item := range group.Items {
						renderGuideCollapsible(item, g.helpOpen[groupIdx][ii])
					}
				})
			})
		}
	})
}

func renderGuideCollapsible(item guideFAQItem, open *ui.Signal[bool]) {
	co := ui.CollapsibleBase(open)
	co.Trigger.
		Label(item.Title).
		Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Gap(6),
			s.Padding(6, 4),
			s.Radius(6),
			s.TextColor(guideBody),
			s.Cursor(s.CursorPointer),
			s.Hover(s.TextColor(guideAccent)),
		)
	withDisclosureFX(co.Trigger, fxTonePrimary, 6).
		Children(func() {
			ui.Show(open, func() {
				ui.Icon(svgTriangleDown).Style(s.Width(9), s.Height(9), s.NoShrink(true))
			}, func() {
				ui.Icon(svgTriangleRight).Style(s.Width(9), s.Height(9), s.NoShrink(true))
			})
			ui.Text(item.Title).Style(
				s.Grow(1),
				s.MinWidth(0),
				s.FontSize(13),
				s.FontWeight(s.Medium),
				s.LineHeight(1.4),
			)
		})

	co.Panel(func(panel ui.Element) {
		panel.Style(
			s.Width(s.Fill),
			s.Padding(2, 0, 8, 15),
		).Children(func() {
			ui.Text(item.Body).
				Selectable().
				Style(
					s.Width(s.Fill),
					s.FontSize(12.5),
					s.LineHeight(1.55),
					s.TextColor(guideBody),
				)
		})
	})
}

func guideTextButton(label string, color s.Color, onClick func()) ui.Element {
	el := ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(label).
		Style(
			s.Padding(6, 4),
			s.Radius(6),
			s.NoShrink(true),
			s.TextColor(color),
			s.Cursor(s.CursorPointer),
			s.Hover(s.TextColor(guideAccent)),
		)
	return withButtonFX(el, buttonFXOptions{tone: fxTonePrimary, radius: 6}, onClick).
		Children(func() {
			ui.Text(label).Style(
				s.FontSize(13),
				s.FontWeight(s.Medium),
				s.NoWrap(true),
			)
		})
}

// --- Windows Interactive 3-Step Configuration Wizard ---

func renderGuideDotPad(figRadius float32, children func()) {
	ui.Column().
		Style(
			s.Width(s.Fill),
			s.Padding(12, 13),
			s.Gap(8),
			s.Radius(figRadius),
			s.Background(guidePadBg),
			s.BorderWidth(1),
			s.BorderColor(guidePadBorder),
			s.Overflow(s.Clip),
		).
		Draw(func(p *ui.Painter, r ui.Rect) {
			dotColor := guideDotLight
			if p.Theme().Dark {
				dotColor = guideDotDark
			}
			p.Clip(r, figRadius, func() {
				const spacing = float32(13)
				const dotSize = float32(1.4)
				for y := r.Y + 6; y < r.Y+r.H-2; y += spacing {
					for x := r.X + 6; x < r.X+r.W-2; x += spacing {
						p.Fill(ui.Rect{X: x, Y: y, W: dotSize, H: dotSize}, dotColor, dotSize/2)
					}
				}
			})
		}).
		Children(children)
}

func guidePadHeaderAction(label string, disabledFn func() bool, peekDisabled func() bool, onClick func()) ui.Element {
	el := ui.Box().
		Focusable().
		Role(ui.RoleButton).
		Label(label).
		Style(
			s.Padding(3, 6),
			s.Radius(5),
			s.NoShrink(true),
			s.TextColor(guideAccent),
			s.Cursor(s.CursorPointer),
			s.Hover(s.Background(colorEmeraldSoft)),
		)
	return withButtonFX(el, buttonFXOptions{
		tone:         fxTonePrimary,
		radius:       5,
		disabledFn:   disabledFn,
		peekDisabled: peekDisabled,
	}, onClick).Children(func() {
		ui.Text(label).Style(
			s.FontSize(12),
			s.FontWeight(s.Semibold),
			s.NoWrap(true),
		)
	})
}

func guideMiniPrimaryStyle() s.Attr {
	return s.Of(
		s.Height(24),
		s.Padding(0, 9),
		s.Radius(5),
		s.NoShrink(true),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(guideButtonBg),
		s.TextColor(guideButtonFg),
		s.FontSize(11.5),
		s.FontWeight(s.Semibold),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(guideButtonHoverBg)),
		s.Pressed(s.Background(guideButtonPressBg)),
	)
}

func guideMiniSecondaryStyle() s.Attr {
	return s.Of(
		s.Height(24),
		s.Padding(0, 9),
		s.Radius(5),
		s.NoShrink(true),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(guideRowBg),
		s.BorderWidth(1),
		s.BorderColor(guideRule),
		s.TextColor(guideInk),
		s.FontSize(11.5),
		s.FontWeight(s.Medium),
		s.Cursor(s.CursorPointer),
		s.Hover(s.BorderColor(guideAccent), s.TextColor(guideAccent)),
	)
}

func guidePadActionPrimaryStyle() s.Attr {
	return s.Of(
		s.Height(30),
		s.Padding(0, 12),
		s.Radius(6),
		s.NoShrink(true),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(guideButtonBg),
		s.TextColor(guideButtonFg),
		s.FontSize(12),
		s.FontWeight(s.Semibold),
		s.Cursor(s.CursorPointer),
		s.Hover(s.Background(guideButtonHoverBg)),
		s.Pressed(s.Background(guideButtonPressBg)),
	)
}

func guidePadActionSecondaryStyle() s.Attr {
	return s.Of(
		s.Height(30),
		s.Padding(0, 11),
		s.Radius(6),
		s.NoShrink(true),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Background(guideRowBg),
		s.BorderWidth(1),
		s.BorderColor(guideRule),
		s.TextColor(guideInk),
		s.FontSize(12),
		s.FontWeight(s.Medium),
		s.Cursor(s.CursorPointer),
		s.Hover(s.BorderColor(guideAccent), s.TextColor(guideAccent)),
	)
}

func guideCardRowStyle(rowRadius float32) s.Attr {
	return s.Of(
		s.Direction(s.Horizontal),
		s.Width(s.Fill),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Padding(7, 10),
		s.Gap(8),
		s.Radius(rowRadius),
		s.Background(guideRowBg),
		s.BorderWidth(1),
		s.BorderColor(guideRule),
	)
}

func (a *App) renderWinSetupStepBody(
	c *ui.Context,
	g *guideViewState,
	stepIdx int,
	importState *importViewState,
	compatSig *ui.Signal[ipc.CompatReport],
	agentDialogs *agentDialogControllers,
	viewAlive *atomic.Bool,
	figRadius float32,
	rowRadius float32,
	termRadius float32,
) {
	step := g.spec.SetupSteps[stepIdx]
	ui.Column().Style(
		s.Width(s.Fill),
		s.PaddingRight(6),
		s.Gap(10),
	).Children(func() {
		ui.Column().Style(s.Width(s.Fill), s.Gap(5)).Children(func() {
			ui.Text(step.Title).Style(
				s.Width(s.Fill),
				s.FontSize(20),
				s.FontWeight(s.Bold),
				s.LineHeight(1.25),
				s.TextColor(guideInk),
			)
			if stepIdx == 3 {
				ui.Text(func() string {
					need := agentsNeedingRestart(compatSig.Get(), g.agentConfiguredSig.Get(), g.pathFixedInGuideSig.Get())
					if len(need) > 0 {
						return "运行中的工具需重启加载新规则与 PATH，请先保存文件。"
					}
					return step.Body
				}).Style(
					s.Width(s.Fill),
					s.FontSize(12.5),
					s.LineHeight(1.55),
					s.TextColor(guideBody),
				)
			} else {
				ui.Text(step.Body).Style(
					s.Width(s.Fill),
					s.FontSize(12.5),
					s.LineHeight(1.55),
					s.TextColor(guideBody),
				)
			}
		})

		switch stepIdx {
		case 0:
			a.renderWinGuideStep1Pad(g, compatSig, figRadius, rowRadius)
		case 1:
			a.renderWinGuideStep2Pad(c, g, compatSig, agentDialogs, figRadius, rowRadius)
		case 2:
			a.renderGuideImportPad(c, importState, viewAlive, true, figRadius, rowRadius)
		default:
			a.renderWinGuideStep4Pad(c, g, compatSig, viewAlive, figRadius, rowRadius)
		}

		renderGuideCollapsible(step.FAQ, g.setupFAQOpen[stepIdx])
	})
}

type winGuideEnvKey struct {
	cliFound           bool
	cliInPath          bool
	registeredInPath   bool
	serviceOnline      bool
	protocolCompatible bool
	ps7Found           bool
	ps7State           ipc.PS7ShimState
}

func winGuideEnvSummary(k winGuideEnvKey) string {
	switch {
	case !k.cliFound:
		return "未找到 ressh，请确认安装包完整。"
	case !k.cliInPath && !k.registeredInPath:
		return "PATH 缺失，可点上方「修复」一键写入。"
	case !k.cliInPath && k.registeredInPath:
		return "PATH 已写入，重开终端或软件后生效。"
	case !k.serviceOnline:
		return "复用服务未连接，请确认托盘正在运行。"
	case !k.protocolCompatible:
		return "复用服务版本较旧，请重启应用更新。"
	default:
		return "运行环境已就绪，可继续配置 AI Agent。"
	}
}

func (a *App) renderWinGuideStep1Pad(
	g *guideViewState,
	compatSig *ui.Signal[ipc.CompatReport],
	figRadius float32,
	rowRadius float32,
) {
	canFixPath := a.hasEnsureCLIPath()
	canInstallPS7 := a.hasInstallPS7()

	renderGuideDotPad(figRadius, func() {
		// Pad header: "环境 · 实时检测" (auto-refreshed on open and step navigation).
		ui.Row().Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Gap(8),
		).Children(func() {
			ui.Text("环境 · 实时检测").Style(
				s.FontSize(12),
				s.TextColor(guideBody),
				s.MinWidth(0),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)
		})

		// 4 environment check cards.
		ui.DynamicOn(func() winGuideEnvKey {
			rep := compatSig.Get()
			compat := rep.ProtocolCompatible || (rep.ServiceOnline && rep.ProtocolVersion == 0)
			return winGuideEnvKey{
				cliFound:           rep.CLIFound,
				cliInPath:          rep.CLIInPath,
				registeredInPath:   rep.RegisteredInPath,
				serviceOnline:      rep.ServiceOnline,
				protocolCompatible: compat,
				ps7Found:           rep.PS7Found,
				ps7State:           rep.PS7State,
			}
		}, func(k winGuideEnvKey) {
			cliText, cliTone := "缺失", toneRose
			if k.cliFound {
				cliText, cliTone = "正常", toneEmerald
			}

			pathText, pathTone := "缺失", toneRose
			if k.cliInPath {
				pathText, pathTone = "正常", toneEmerald
			} else if k.registeredInPath {
				pathText, pathTone = "待重开", toneAmber
			}
			showFixPath := !k.cliInPath && !k.registeredInPath && k.cliFound && canFixPath

			svcText, svcTone := "未连接", toneRose
			if k.serviceOnline {
				if k.protocolCompatible {
					svcText, svcTone = "运行中", toneEmerald
				} else {
					svcText, svcTone = "需升级", toneAmber
				}
			}

			ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
				// 1. ressh CLI
				ui.Row().Style(guideCardRowStyle(rowRadius)).Children(func() {
					ui.Text("ressh CLI").Style(
						s.FontSize(12.5),
						s.FontWeight(s.Semibold),
						s.TextColor(guideInk),
						s.SingleLine(true),
					)
					renderCompactBadge(cliText, cliTone)
				})

				// 2. 系统 PATH
				ui.Row().Style(guideCardRowStyle(rowRadius)).Children(func() {
					ui.Text("系统 PATH").Style(
						s.FontSize(12.5),
						s.FontWeight(s.Semibold),
						s.TextColor(guideInk),
						s.SingleLine(true),
					)
					ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6), s.NoShrink(true)).Children(func() {
						renderCompactBadge(pathText, pathTone)
						if showFixPath {
							labeledActionButtonOpts("修复", "修复", guideMiniPrimaryStyle(), buttonFXOptions{tone: fxTonePrimary, radius: 5}, func() {
								_, rep, err := a.ensureCLIPath()
								compatSig.Set(rep)
								if err != nil {
									g.envFeedbackErrSig.Set(true)
									g.envFeedbackSig.Set(err.Error())
									return
								}
								g.pathFixedInGuideSig.Set(true)
								g.envFeedbackErrSig.Set(false)
								g.envFeedbackSig.Set("已修复 PATH，重开终端后生效")
							})
						}
					})
				})

				// 3. 复用服务
				ui.Row().Style(guideCardRowStyle(rowRadius)).Children(func() {
					ui.Text("复用服务").Style(
						s.FontSize(12.5),
						s.FontWeight(s.Semibold),
						s.TextColor(guideInk),
						s.SingleLine(true),
					)
					renderCompactBadge(svcText, svcTone)
				})

				// 4. PowerShell
				ui.Row().Style(guideCardRowStyle(rowRadius)).Children(func() {
					ui.Text("PowerShell").Style(
						s.FontSize(12.5),
						s.FontWeight(s.Semibold),
						s.TextColor(guideInk),
						s.SingleLine(true),
					)
					ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6), s.NoShrink(true)).Children(func() {
						ps7Text, ps7Tone := ps7BadgeProps(k.ps7Found, k.ps7State)
						renderCompactBadge(ps7Text, ps7Tone)
						if !k.ps7Found && k.ps7State == ipc.PS7NotInstalled {
							return
						}
						if canInstallPS7 && (k.ps7State == ipc.PS7NotInstalled || k.ps7State == ipc.PS7Outdated) {
							btnLabel := "配置"
							btnAriaLabel := "配置 PS7"
							doneMsg := "已配置 PS7"
							if k.ps7State == ipc.PS7Outdated {
								btnLabel = "更新"
								btnAriaLabel = "更新 PS7"
								doneMsg = "已更新 PS7"
							}
							labeledActionButtonOpts(btnLabel, btnAriaLabel, guideMiniPrimaryStyle(), buttonFXOptions{tone: fxTonePrimary, radius: 5}, func() {
								if _, err := a.installPS7(); err != nil {
									g.envFeedbackErrSig.Set(true)
									g.envFeedbackSig.Set(err.Error())
									return
								}
								compatSig.Set(a.refreshCompat())
								g.envFeedbackErrSig.Set(false)
								g.envFeedbackSig.Set(doneMsg)
							})
						}
					})
				})
			})
		})

		// Pad bottom summary / action feedback.
		ui.Text(func() string {
			if msg := g.envFeedbackSig.Get(); msg != "" {
				return msg
			}
			rep := compatSig.Get()
			compat := rep.ProtocolCompatible || (rep.ServiceOnline && rep.ProtocolVersion == 0)
			return winGuideEnvSummary(winGuideEnvKey{
				cliFound:           rep.CLIFound,
				cliInPath:          rep.CLIInPath,
				registeredInPath:   rep.RegisteredInPath,
				serviceOnline:      rep.ServiceOnline,
				protocolCompatible: compat,
				ps7Found:           rep.PS7Found,
				ps7State:           rep.PS7State,
			})
		}).Style(
			s.Width(s.Fill),
			s.FontSize(12),
			s.LineHeight(1.45),
			s.TextColor(func() s.Color {
				if g.envFeedbackSig.Get() != "" && g.envFeedbackErrSig.Get() {
					return colorRoseText
				}
				return guideAccent
			}),
		)
	})
}

func splitInstalledAgents(agents []ipc.AgentStatus) (installed, uninstalled []ipc.AgentStatus) {
	for _, st := range agents {
		if isAgentInstalled(st) {
			installed = append(installed, st)
		} else {
			uninstalled = append(uninstalled, st)
		}
	}
	return installed, uninstalled
}

func (a *App) renderWinGuideStep2Pad(
	c *ui.Context,
	g *guideViewState,
	compatSig *ui.Signal[ipc.CompatReport],
	agentDialogs *agentDialogControllers,
	figRadius float32,
	rowRadius float32,
) {
	moreOpenSig := ui.NewSignal(false)
	miniViewBtn := s.Of(guideMiniSecondaryStyle(), s.Height(22), s.Padding(0, 7), s.FontSize(11))
	moreItemBtn := s.Of(guideMiniSecondaryStyle(), s.Height(24), s.Padding(0, 8), s.FontSize(11))

	renderGuideDotPad(figRadius, func() {
		// Top bar: left "已检测 N / 7" (or "未检测到已安装"), right "全选" / "清空".
		ui.Row().Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Gap(8),
		).Children(func() {
			ui.Text(func() string {
				agents := compatSig.Get().Agents
				n := countInstalledAgents(agents)
				if n == 0 {
					return "未检测到已安装"
				}
				return fmt.Sprintf("已检测 %d / %d", n, len(agents))
			}).Style(
				s.FontSize(12),
				s.TextColor(guideBody),
				s.MinWidth(0),
				s.SingleLine(true),
				s.Ellipsis("..."),
			)

			ui.DynamicOn(func() int {
				agents := compatSig.Get().Agents
				total := countInstalledAgents(agents)
				if total == 0 {
					return 0
				}
				if len(g.selectedInstalledIDs(agents)) == total {
					return 2 // all selected -> show 清空
				}
				return 1 // partial/none -> show 全选
			}, func(mode int) {
				if mode == 0 {
					return
				}
				if mode == 2 {
					guidePadHeaderAction("清空", nil, nil, func() {
						g.agentSelectedSig.Set(map[string]bool{})
					})
					return
				}
				guidePadHeaderAction("全选", nil, nil, func() {
					next := make(map[string]bool)
					for _, st := range compatSig.Peek().Agents {
						if isAgentInstalled(st) {
							next[st.ID] = true
						}
					}
					g.agentSelectedSig.Set(next)
				})
			})
		})

		// Detected agent rows (or empty guidance).
		ui.DynamicOnFunc(func() []ipc.AgentStatus {
			inst, _ := splitInstalledAgents(compatSig.Get().Agents)
			return inst
		}, func(installed []ipc.AgentStatus) {
			if len(installed) == 0 {
				ui.Box().Style(
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Radius(rowRadius),
					s.Background(guideRowBg),
					s.BorderWidth(1),
					s.BorderColor(guideRule),
				).Children(func() {
					ui.Text("暂未检测到已安装的 AI 工具，可点下方「更多」查看规则。").Style(
						s.Width(s.Fill),
						s.FontSize(12),
						s.LineHeight(1.48),
						s.TextColor(guideBody),
					)
				})
				return
			}

			ui.Column().Style(s.Width(s.Fill), s.Gap(5)).Children(func() {
				for _, item := range installed {
					st := item
					state := effectiveAgentState(st)
					isChecked := func() bool {
						return g.agentSelectedSig.Get()[st.ID]
					}
					// Outer row holds two sibling interactive regions: checkbox toggle + "查看" button.
					ui.Row().Style(
						guideCardRowStyle(rowRadius),
						s.Padding(4, 6, 4, 4),
						s.Gap(4),
					).Children(func() {
						rowEl := ui.Row().
							Focusable().
							Role(ui.RoleCheckBox).
							Label(st.Name).
							Checked(isChecked).
							Style(
								s.Direction(s.Horizontal),
								s.Grow(1),
								s.MinWidth(0),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Padding(2, 6),
								s.Radius(5),
								s.Gap(6),
								s.Cursor(s.CursorPointer),
								s.Hover(s.Background(colorEmeraldSoft)),
							)
						withButtonFX(rowEl, buttonFXOptions{tone: fxTonePrimary, radius: 5}, func() {
							next := maps.Clone(g.agentSelectedSig.Peek())
							if next == nil {
								next = make(map[string]bool)
							}
							if next[st.ID] {
								delete(next, st.ID)
							} else {
								next[st.ID] = true
							}
							g.agentSelectedSig.Set(next)
						}).Children(func() {
							ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(7), s.Grow(1), s.MinWidth(0)).Children(func() {
								ui.Show(isChecked, func() {
									ui.Box().Style(
										s.Width(15),
										s.Height(15),
										s.Radius(4),
										s.NoShrink(true),
										s.Align(s.Center),
										s.Justify(s.Center),
										s.Background(guideButtonBg),
									).Children(func() {
										ui.Icon(svgCheck).Style(s.Width(11), s.Height(11), s.TextColor(guideButtonFg))
									})
								}, func() {
									ui.Box().Style(
										s.Width(15),
										s.Height(15),
										s.Radius(4),
										s.NoShrink(true),
										s.Background(s.Transparent),
										s.BorderWidth(1.5),
										s.BorderColor(guideMuted),
									)
								})

								ui.Text(st.Name).Style(
									s.FontSize(12),
									s.FontWeight(s.Medium),
									s.TextColor(guideInk),
									s.MinWidth(0),
									s.SingleLine(true),
									s.Ellipsis("..."),
								)
							})

							ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(4), s.NoShrink(true)).Children(func() {
								badgeLabel, tone := agentBadgeProps(st)
								renderCompactBadge(badgeLabel, tone)
								if st.Running && state != ipc.AgentStateNeedsRestart {
									renderCompactBadge("运行中", toneAmber)
								}
							})
						})

						labeledActionButtonOpts("查看", "查看 "+st.Name, miniViewBtn, buttonFXOptions{tone: fxToneNeutral, radius: 5}, func() {
							agentDialogs.openAgentDetail(a, st)
						})
					})
				}
			})
		}, slices.Equal)

		// Collapsible undetected agents section ("未检测 (M)").
		ui.DynamicOnFunc(func() []ipc.AgentStatus {
			_, uninst := splitInstalledAgents(compatSig.Get().Agents)
			return uninst
		}, func(uninstalled []ipc.AgentStatus) {
			if len(uninstalled) == 0 {
				return
			}
			triggerLabel := fmt.Sprintf("未检测 (%d)", len(uninstalled))
			ui.Column().Style(s.Width(s.Fill), s.Gap(4)).Children(func() {
				co := ui.CollapsibleBase(g.uninstalledOpenSig)
				co.Trigger.
					Label(triggerLabel).
					Style(
						s.Direction(s.Horizontal),
						s.Width(s.Fill),
						s.Align(s.Center),
						s.Gap(5),
						s.Padding(3, 2),
						s.Radius(5),
						s.TextColor(guideMuted),
						s.Cursor(s.CursorPointer),
						s.Hover(s.TextColor(guideAccent)),
					)
				withDisclosureFX(co.Trigger, fxTonePrimary, 5).Children(func() {
					ui.Show(g.uninstalledOpenSig, func() {
						ui.Icon(svgTriangleDown).Style(s.Width(8), s.Height(8), s.NoShrink(true))
					}, func() {
						ui.Icon(svgTriangleRight).Style(s.Width(8), s.Height(8), s.NoShrink(true))
					})
					ui.Text(triggerLabel).Style(
						s.FontSize(11.5),
						s.FontWeight(s.Medium),
					)
				})
				co.Panel(func(panel ui.Element) {
					panel.Style(s.Width(s.Fill), s.Gap(4), s.PaddingTop(2)).Children(func() {
						for _, st := range uninstalled {
							ui.Row().Style(
								s.Direction(s.Horizontal),
								s.Width(s.Fill),
								s.Align(s.Center),
								s.Justify(s.SpaceBetween),
								s.Padding(5, 9),
								s.Radius(rowRadius),
								s.Background(guideRowBg),
								s.Opacity(0.62),
							).Children(func() {
								ui.Text(st.Name).Style(
									s.FontSize(12),
									s.TextColor(guideMuted),
									s.SingleLine(true),
									s.Ellipsis("..."),
								)
								renderCompactBadge("未检测", toneMuted)
							})
						}
					})
				})
			})
		}, slices.Equal)

		// Action bar: primary "配置所选 (N)" + "全部更新" + "更多".
		ui.Row().Style(
			s.Direction(s.Horizontal),
			s.Width(s.Fill),
			s.Align(s.Center),
			s.Justify(s.SpaceBetween),
			s.Gap(6),
			s.PaddingTop(2),
		).Children(func() {
			cfgBtn := ui.Box().
				Focusable().
				Role(ui.RoleButton).
				Label("配置所选").
				Style(guidePadActionPrimaryStyle(), s.Grow(1), s.Padding(0, 8))
			withButtonFX(cfgBtn, buttonFXOptions{
				tone:   fxTonePrimary,
				radius: 6,
				disabledFn: func() bool {
					return len(g.selectedInstalledIDs(compatSig.Get().Agents)) == 0
				},
				peekDisabled: func() bool {
					return len(g.peekSelectedInstalledIDs(compatSig.Peek().Agents)) == 0
				},
			}, func() {
				ids := g.peekSelectedInstalledIDs(compatSig.Peek().Agents)
				if len(ids) == 0 {
					return
				}
				results, rep := a.installAgents(ids)
				compatSig.Set(rep)
				doneSet := maps.Clone(g.agentConfiguredSig.Peek())
				if doneSet == nil {
					doneSet = make(map[string]bool)
				}
				nextSel := maps.Clone(g.agentSelectedSig.Peek())
				if nextSel == nil {
					nextSel = make(map[string]bool)
				}
				for _, r := range results {
					if r.Error == "" && r.ID != "" {
						doneSet[r.ID] = true
						delete(nextSel, r.ID)
					}
				}
				g.agentConfiguredSig.Set(doneSet)
				g.agentSelectedSig.Set(nextSel)
				msg, isErr := summarizeAgentOpResults("配置", results)
				g.agentFeedbackErrSig.Set(isErr)
				g.agentFeedbackSig.Set(msg)
			}).Children(func() {
				ui.Text(func() string {
					n := len(g.selectedInstalledIDs(compatSig.Get().Agents))
					return fmt.Sprintf("配置所选 (%d)", n)
				}).Style(s.NoWrap(true))
			})

			labeledActionButtonOpts(
				"全部更新",
				"全部更新",
				s.Of(guidePadActionSecondaryStyle(), s.Padding(0, 9)),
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
					g.agentFeedbackErrSig.Set(isErr)
					g.agentFeedbackSig.Set(msg)
				},
			)

			moreBtn := ui.Box().
				Focusable().
				Role(ui.RoleButton).
				Label("更多").
				Checked(moreOpenSig.Get).
				Style(guidePadActionSecondaryStyle(), s.Padding(0, 9))
			withButtonFX(moreBtn, buttonFXOptions{tone: fxToneNeutral, radius: 6}, func() {
				moreOpenSig.Set(!moreOpenSig.Peek())
			}).Children(func() {
				ui.Text("更多").Style(s.NoWrap(true))
			})
		})

		// Compact 4-item "更多" drawer: 规则 / Skill / 诊断 / 全部恢复.
		ui.Show(moreOpenSig.Get, func() {
			ui.Row().Style(
				s.Direction(s.Horizontal),
				s.Width(s.Fill),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Padding(5, 6),
				s.Radius(rowRadius),
				s.Gap(4),
				s.Background(guideRowBg),
				s.BorderWidth(1),
				s.BorderColor(guideRule),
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
						g.agentFeedbackErrSig.Set(isErr)
						g.agentFeedbackSig.Set(msg)
					},
				)
			})
		})

		ui.Show(func() bool {
			return g.agentFeedbackSig.Get() != ""
		}, func() {
			ui.Text(g.agentFeedbackSig).Style(
				s.Width(s.Fill),
				s.FontSize(12),
				s.LineHeight(1.4),
				s.TextColor(func() s.Color {
					if g.agentFeedbackErrSig.Get() {
						return colorRoseText
					}
					return guideAccent
				}),
			)
		})
	})
}

func agentsNeedingRestart(rep ipc.CompatReport, configuredInGuide map[string]bool, pathFixedInGuide bool) []ipc.AgentStatus {
	pathChanged := pathFixedInGuide || (!rep.CLIInPath && rep.RegisteredInPath)
	var out []ipc.AgentStatus
	for _, st := range rep.Agents {
		if !st.Running {
			continue
		}
		if st.Configured || configuredInGuide[st.ID] || pathChanged {
			out = append(out, st)
		}
	}
	return out
}

func restartPhaseBadgeProps(phase agentRestartPhase) (string, badgeTone) {
	switch phase {
	case restartPhaseRunning:
		return "重启中", toneAmber
	case restartPhaseDone:
		return "已重启", toneEmerald
	case restartPhaseFailed:
		return "需手动", toneRose
	default:
		return "运行中", toneAmber
	}
}

func (a *App) startGuideRestartAsync(
	c *ui.Context,
	g *guideViewState,
	compatSig *ui.Signal[ipc.CompatReport],
	viewAlive *atomic.Bool,
	ids []string,
) {
	if len(ids) == 0 || g.restartBusySig.Peek() {
		return
	}
	g.restartConfirmSig.Set(nil)
	g.restartBusySig.Set(true)
	g.restartErrSig.Set(false)
	g.restartFeedbackSig.Set("正在优雅重启...")

	nextStatuses := maps.Clone(g.restartStatusSig.Peek())
	if nextStatuses == nil {
		nextStatuses = make(map[string]agentRestartPhase)
	}
	for _, id := range ids {
		nextStatuses[id] = restartPhaseRunning
	}
	g.restartStatusSig.Set(nextStatuses)

	targets := slices.Clone(ids)
	go func() {
		var firstErr error
		doneCount := 0
		for _, id := range targets {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			err := a.restartAgent(ctx, id)
			cancel()

			agentID := id
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
			} else {
				doneCount++
			}
			if c != nil && viewAlive.Load() {
				phase := restartPhaseDone
				if err != nil {
					phase = restartPhaseFailed
				}
				c.Post(func() {
					if !viewAlive.Load() {
						return
					}
					stMap := maps.Clone(g.restartStatusSig.Peek())
					if stMap == nil {
						stMap = make(map[string]agentRestartPhase)
					}
					stMap[agentID] = phase
					g.restartStatusSig.Set(stMap)
				})
			}
		}

		refreshed := a.refreshCompat()
		if c != nil && viewAlive.Load() {
			c.Post(func() {
				if !viewAlive.Load() {
					return
				}
				compatSig.Set(refreshed)
				g.restartBusySig.Set(false)
				if firstErr != nil {
					g.restartErrSig.Set(true)
					g.restartFeedbackSig.Set(firstErr.Error())
				} else {
					g.restartErrSig.Set(false)
					if doneCount == 1 {
						g.restartFeedbackSig.Set("已优雅重启并刷新环境")
					} else {
						g.restartFeedbackSig.Set(fmt.Sprintf("已优雅重启 %d 个工具", doneCount))
					}
				}
			})
		}
	}()
}

func (a *App) renderWinGuideStep4Pad(
	c *ui.Context,
	g *guideViewState,
	compatSig *ui.Signal[ipc.CompatReport],
	viewAlive *atomic.Bool,
	figRadius float32,
	rowRadius float32,
) {
	canRestart := a.hasRestartAgent()

	ui.DynamicOnFunc(func() []ipc.AgentStatus {
		return agentsNeedingRestart(compatSig.Get(), g.agentConfiguredSig.Get(), g.pathFixedInGuideSig.Get())
	}, func(needRestart []ipc.AgentStatus) {
		// All ready: show clean "配置已就绪" emerald dot-pad card.
		if len(needRestart) == 0 {
			renderGuideDotPad(figRadius, func() {
				ui.Row().Style(
					s.Direction(s.Horizontal),
					s.Width(s.Fill),
					s.Align(s.Center),
					s.Justify(s.SpaceBetween),
					s.Gap(8),
				).Children(func() {
					ui.Text("配置状态").Style(
						s.FontSize(12),
						s.TextColor(guideBody),
						s.MinWidth(0),
						s.SingleLine(true),
						s.Ellipsis("..."),
					)
					ui.Row().Style(
						s.Direction(s.Horizontal),
						s.Align(s.Center),
						s.Gap(5),
						s.NoShrink(true),
					).Children(func() {
						ui.Box().Style(
							s.Width(7),
							s.Height(7),
							s.Radius(999),
							s.NoShrink(true),
							s.Background(guideAccent),
						)
						ui.Text("已就绪").Style(
							s.FontSize(12),
							s.FontWeight(s.Semibold),
							s.TextColor(guideAccent),
							s.NoWrap(true),
						)
					})
				})

				ui.Row().Style(guideCardRowStyle(rowRadius), s.Padding(12, 12)).Children(func() {
					ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(10), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Box().Style(
							s.Width(26),
							s.Height(26),
							s.Radius(999),
							s.NoShrink(true),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Background(colorEmeraldSoft),
						).Children(func() {
							ui.Icon(svgCheck).Style(s.Width(14), s.Height(14), s.TextColor(guideAccent))
						})
						ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(2)).Children(func() {
							ui.Text("配置已就绪").Style(
								s.FontSize(13.5),
								s.FontWeight(s.Bold),
								s.TextColor(guideInk),
							)
							ui.Text("环境与规则已配置完成，可继续查看使用向导或直接开始。").Style(
								s.Width(s.Fill),
								s.FontSize(12),
								s.LineHeight(1.45),
								s.TextColor(guideBody),
							)
						})
					})
				})
			})
			return
		}

		var restartableIDs []string
		for _, st := range needRestart {
			if st.CanRestart {
				restartableIDs = append(restartableIDs, st.ID)
			}
		}

		renderGuideDotPad(figRadius, func() {
			// Pad top bar: left "运行中 · N 个", right optional "一键重启".
			ui.Row().Style(
				s.Direction(s.Horizontal),
				s.Width(s.Fill),
				s.Align(s.Center),
				s.Justify(s.SpaceBetween),
				s.Gap(8),
			).Children(func() {
				ui.Text(fmt.Sprintf("运行中 · %d 个", len(needRestart))).Style(
					s.FontSize(12),
					s.TextColor(guideBody),
					s.MinWidth(0),
					s.SingleLine(true),
					s.Ellipsis("..."),
				)
				if canRestart && len(restartableIDs) > 0 {
					idsCopy := slices.Clone(restartableIDs)
					guidePadHeaderAction(
						"一键重启",
						func() bool { return g.restartBusySig.Get() },
						func() bool { return g.restartBusySig.Peek() },
						func() {
							g.restartConfirmSig.Set(&winRestartConfirm{
								All:       true,
								TargetIDs: idsCopy,
							})
						},
					)
				}
			})

			// Inline anti-misclick confirmation bar.
			ui.Show(func() bool {
				return g.restartConfirmSig.Get() != nil
			}, func() {
				ui.DynamicOn(g.restartConfirmSig.Get, func(confirm *winRestartConfirm) {
					if confirm == nil {
						return
					}
					promptText := fmt.Sprintf("将优雅重启 %s，请先保存未保存内容。", confirm.AgentName)
					if confirm.All {
						promptText = fmt.Sprintf("将优雅重启 %d 个桌面工具，请先保存未保存内容。", len(confirm.TargetIDs))
					}
					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(8, 10),
						s.Gap(7),
						s.Radius(rowRadius),
						s.Background(colorAmberSoft),
						s.BorderWidth(1),
						s.BorderColor(colorAmberBorder),
					).Children(func() {
						ui.Text(promptText).Style(
							s.Width(s.Fill),
							s.FontSize(12),
							s.LineHeight(1.42),
							s.TextColor(guideInk),
						)
						ui.Row().Style(
							s.Direction(s.Horizontal),
							s.Width(s.Fill),
							s.Align(s.Center),
							s.Justify(s.End),
							s.Gap(6),
						).Children(func() {
							actionButtonWithTone("取消", guideMiniSecondaryStyle(), fxToneNeutral, 5, func() {
								g.restartConfirmSig.Set(nil)
							})
							targetIDs := slices.Clone(confirm.TargetIDs)
							actionButtonWithTone("确认重启", guideMiniPrimaryStyle(), fxTonePrimary, 5, func() {
								a.startGuideRestartAsync(c, g, compatSig, viewAlive, targetIDs)
							})
						})
					})
				})
			})

			// Running agent cards.
			ui.Column().Style(s.Width(s.Fill), s.Gap(6)).Children(func() {
				for _, item := range needRestart {
					st := item
					ui.Row().Style(guideCardRowStyle(rowRadius)).Children(func() {
						ui.Row().Style(s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6), s.MinWidth(0), s.Grow(1)).Children(func() {
							ui.Text(st.Name).Style(
								s.FontSize(12.5),
								s.FontWeight(s.Semibold),
								s.TextColor(guideInk),
								s.MinWidth(0),
								s.SingleLine(true),
								s.Ellipsis("..."),
							)
							if st.CanRestart {
								ui.DynamicOn(func() agentRestartPhase {
									return g.restartStatusSig.Get()[st.ID]
								}, func(phase agentRestartPhase) {
									label, tone := restartPhaseBadgeProps(phase)
									renderCompactBadge(label, tone)
								})
							} else {
								renderCompactBadge("运行中", toneAmber)
							}
						})

						if st.CanRestart {
							if canRestart {
								labeledActionButtonOpts(
									"重启",
									"重启 "+st.Name,
									guideMiniSecondaryStyle(),
									buttonFXOptions{
										tone:   fxTonePrimary,
										radius: 5,
										disabledFn: func() bool {
											return g.restartBusySig.Get() || g.restartStatusSig.Get()[st.ID] == restartPhaseRunning
										},
										peekDisabled: func() bool {
											return g.restartBusySig.Peek() || g.restartStatusSig.Peek()[st.ID] == restartPhaseRunning
										},
									},
									func() {
										g.restartConfirmSig.Set(&winRestartConfirm{
											All:       false,
											AgentID:   st.ID,
											AgentName: st.Name,
											TargetIDs: []string{st.ID},
										})
									},
								)
							}
						} else {
							ui.Text("请重开终端").Style(
								s.FontSize(11.5),
								s.TextColor(guideMuted),
								s.NoWrap(true),
								s.NoShrink(true),
							)
						}
					})
				}
			})

			// Bottom caption / async feedback.
			ui.Text(func() string {
				if msg := g.restartFeedbackSig.Get(); msg != "" {
					return msg
				}
				return "重启仅发送正常关闭请求，绝不强杀进程。"
			}).Style(
				s.Width(s.Fill),
				s.FontSize(12),
				s.LineHeight(1.45),
				s.TextColor(func() s.Color {
					if g.restartFeedbackSig.Get() != "" && g.restartErrSig.Get() {
						return colorRoseText
					}
					return guideAccent
				}),
			)
		})
	}, slices.Equal)
}
