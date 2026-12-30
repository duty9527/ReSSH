package ipc

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// DoctorOptions configures a `ressh doctor` diagnostic run.
type DoctorOptions struct {
	CLIVersion  string
	CLICommit   string
	CLIBuild    string
	CLIPath     string
	Endpoint    string
	ProfilePath string
	AgentEnv    AgentEnv
	RunCmd      func(ctx context.Context, name string, args ...string) (string, error)
}

// PowerShellEnvInfo captures detected PowerShell runtime, encoding, and Profile/shim details.
type PowerShellEnvInfo struct {
	Installed     bool         `json:"installed"`
	Path          string       `json:"path,omitempty"`
	Version       string       `json:"version,omitempty"`
	OutputEnc     string       `json:"output_encoding,omitempty"`
	ProfilePath   string       `json:"profile_path,omitempty"`
	ProfileExists bool         `json:"profile_exists"`
	ShimState     PS7ShimState `json:"shim_state,omitempty"`
	Warning       string       `json:"warning,omitempty"`
}

// DoctorCLIInfo describes the running ressh binary, installation state,
// Windows registry PATH configuration, and current-process PATH reachability.
type DoctorCLIInfo struct {
	Path               string `json:"path,omitempty"`
	Version            string `json:"version,omitempty"`
	Commit             string `json:"commit,omitempty"`
	BuildTime          string `json:"build_time,omitempty"`
	Installed          bool   `json:"installed"`
	RegisteredInPath   bool   `json:"registered_in_path"`
	AvailableInProcess bool   `json:"available_in_process"`
	InPath             bool   `json:"in_path"`
	PathEntry          string `json:"path_entry,omitempty"`
	RegistryPathEntry  string `json:"registry_path_entry,omitempty"`
	DefaultInstallPath string `json:"default_install_path,omitempty"`
	DefaultInstalled   bool   `json:"default_installed"`
}

// DoctorServiceInfo describes local IPC service liveness, version, and protocol compatibility.
type DoctorServiceInfo struct {
	Online             bool      `json:"online"`
	Endpoint           string    `json:"endpoint"`
	ProtocolVersion    int       `json:"protocol_version,omitempty"`
	ProtocolCompatible bool      `json:"protocol_compatible"`
	ServerVersion      string    `json:"server_version,omitempty"`
	ServerCommit       string    `json:"server_commit,omitempty"`
	Capabilities       []string  `json:"capabilities,omitempty"`
	Error              string    `json:"error,omitempty"`
	ErrorKind          ErrorKind `json:"error_kind,omitempty"`
	Hint               string    `json:"hint,omitempty"`
}

// DoctorReport is the structured, secret-free diagnostic report produced by `ressh doctor`.
type DoctorReport struct {
	ProtocolVersion int               `json:"protocol_version"`
	Ready           bool              `json:"ready"`
	ServiceOnline   bool              `json:"service_online"`
	ErrorKind       ErrorKind         `json:"error_kind"`
	Retryable       bool              `json:"retryable"`
	NextAction      string            `json:"next_action"`
	User            string            `json:"user"`
	OS              string            `json:"os"`
	Arch            string            `json:"arch"`
	CLI             DoctorCLIInfo     `json:"cli"`
	Service         DoctorServiceInfo `json:"service"`
	PowerShell5     PowerShellEnvInfo `json:"powershell_5"`
	PowerShell7     PowerShellEnvInfo `json:"powershell_7"`
	Agents          []AgentStatus     `json:"agents"`
	ConnectedCount  int               `json:"connected_count"`
	ConnectedHosts  []string          `json:"connected_hosts,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
}

// RunDoctor collects a full, secret-free environment diagnostic report.
// Missing optional components (such as pwsh or uninstalled AI agents) produce warnings
// without blocking core readiness.
func RunDoctor(ctx context.Context, opts DoctorOptions) DoctorReport {
	if ctx == nil {
		ctx = context.Background()
	}

	env := opts.AgentEnv
	if strings.TrimSpace(opts.Endpoint) != "" {
		env.Endpoint = strings.TrimSpace(opts.Endpoint)
	}
	if strings.TrimSpace(opts.ProfilePath) != "" {
		env.ProfilePath = strings.TrimSpace(opts.ProfilePath)
	}

	res, resErr := resolveAgentEnv(env)
	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" {
		if resErr == nil && res.endpoint != "" {
			endpoint = res.endpoint
		} else {
			endpoint = DefaultEndpoint()
		}
	}

	curUser := ""
	if u, err := user.Current(); err == nil && u.Username != "" {
		curUser = u.Username
	} else if uEnv := os.Getenv("USERNAME"); uEnv != "" {
		curUser = uEnv
	} else if uEnv := os.Getenv("USER"); uEnv != "" {
		curUser = uEnv
	}

	cliPath := strings.TrimSpace(opts.CLIPath)
	if cliPath == "" {
		if exe, err := os.Executable(); err == nil {
			cliPath = exe
		}
	}

	rep := DoctorReport{
		ProtocolVersion: ProtocolVersion,
		User:            curUser,
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		CLI: DoctorCLIInfo{
			Path:      cliPath,
			Version:   opts.CLIVersion,
			Commit:    opts.CLICommit,
			BuildTime: opts.CLIBuild,
		},
		Service: DoctorServiceInfo{
			Endpoint: endpoint,
		},
		Agents: DetectAgents(env),
	}

	// Default Windows CLI install path check (%LOCALAPPDATA%\Programs\ReSSH\bin\ressh.exe).
	if runtime.GOOS == "windows" {
		if lad := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); lad != "" {
			rep.CLI.DefaultInstallPath, rep.CLI.DefaultInstalled = resolveDefaultWindowsCLIPath(lad)
		}
	}

	if resErr == nil {
		// 1. Strictly check current process PATH (whether THIS process / AI Agent can invoke `ressh` directly).
		var procP string
		if res.hasCustomLook {
			procP = findCLIExecutable(res.lookPath, res.selfGUIExe)
		} else {
			procP = lookCLIInDirs(res.pathEnv, res.selfGUIExe)
		}
		if procP != "" {
			rep.CLI.PathEntry = procP
			rep.CLI.AvailableInProcess = true
		} else if res.allowOSLookPath {
			if p := findCLIExecutable(systemLookPath, res.selfGUIExe); p != "" {
				rep.CLI.PathEntry = p
				rep.CLI.AvailableInProcess = true
			}
		}
		if !rep.CLI.AvailableInProcess && cliPath != "" && !isExcludedGUIExecutable(cliPath, res.selfGUIExe) && dirInPathList(filepath.Dir(cliPath), res.pathEnv) {
			rep.CLI.AvailableInProcess = true
			rep.CLI.PathEntry = cliPath
		}
		rep.CLI.InPath = rep.CLI.AvailableInProcess

		// 2. Independently check persisted Windows Registry PATH (effective after restarting terminal/agent).
		if res.registryPathEnv != "" {
			if regP := lookCLIInDirs(res.registryPathEnv, res.selfGUIExe); regP != "" {
				rep.CLI.RegisteredInPath = true
				rep.CLI.RegistryPathEntry = regP
			} else if rep.CLI.DefaultInstalled && dirInPathList(filepath.Dir(rep.CLI.DefaultInstallPath), res.registryPathEnv) {
				rep.CLI.RegisteredInPath = true
				rep.CLI.RegistryPathEntry = rep.CLI.DefaultInstallPath
			} else if cliPath != "" && !isExcludedGUIExecutable(cliPath, res.selfGUIExe) && dirInPathList(filepath.Dir(cliPath), res.registryPathEnv) {
				rep.CLI.RegisteredInPath = true
				rep.CLI.RegistryPathEntry = cliPath
			}
		} else if runtime.GOOS != "windows" && !res.hasCustomReg {
			rep.CLI.RegisteredInPath = rep.CLI.AvailableInProcess
			rep.CLI.RegistryPathEntry = rep.CLI.PathEntry
		}
	}

	// 3. Determine whether ressh binary is installed on disk.
	if rep.CLI.DefaultInstalled || rep.CLI.AvailableInProcess || rep.CLI.RegisteredInPath {
		rep.CLI.Installed = true
	} else if cliPath != "" && !isExcludedGUIExecutable(cliPath, "") {
		if fi, err := os.Stat(cliPath); err == nil && !fi.IsDir() {
			rep.CLI.Installed = true
		}
	}

	if !rep.CLI.AvailableInProcess {
		absHint := rep.CLI.RegistryPathEntry
		if absHint == "" {
			absHint = rep.CLI.DefaultInstallPath
		}
		if absHint == "" {
			absHint = cliPath
		}
		if rep.CLI.RegisteredInPath {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("ressh 已安装且已写入系统/用户 PATH，但当前进程 PATH 尚未生效；请重开终端或重启 AI Agent，或临时使用绝对路径：%s", absHint))
		} else if rep.CLI.DefaultInstalled {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("ressh 不在当前进程 PATH 中；可使用绝对路径 %s 或重新配置 PATH", rep.CLI.DefaultInstallPath))
		} else if cliPath != "" {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("ressh 不在当前进程 PATH 中（当前运行路径：%s）", cliPath))
		}
	}

	// Probe IPC service (PingInfo + List connected aliases only; zero secrets).
	pingCtx, pingCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	client := NewClient(endpoint)
	srvInfo, pingErr := client.PingInfo(pingCtx)
	pingCancel()
	if pingErr != nil {
		ce := ClassifyError(pingErr)
		rep.ServiceOnline = false
		rep.Service.Online = false
		rep.Service.Error = ce.Error()
		rep.Service.ErrorKind = ce.Kind
		rep.Service.Hint = ce.Hint
		rep.Ready = false
		rep.ErrorKind = ce.Kind
		rep.Retryable = ce.Retryable
		rep.NextAction = ce.Hint
		if rep.NextAction == "" {
			rep.NextAction = "请先启动 ReSSH（常连）托盘服务，再重新运行 ressh doctor"
		}
	} else {
		rep.ServiceOnline = true
		rep.Service.Online = true
		rep.Service.ProtocolVersion = srvInfo.ProtocolVersion
		rep.Service.ServerVersion = srvInfo.Version
		rep.Service.ServerCommit = srvInfo.Commit
		rep.Service.Capabilities = srvInfo.Capabilities
		compat := srvInfo.ProtocolVersion >= ProtocolVersion &&
			srvInfo.HasCapability(CapStrictTarget) &&
			srvInfo.HasCapability(CapSafeCopy)
		rep.Service.ProtocolCompatible = compat
		if !compat {
			rep.Ready = false
			rep.ErrorKind = ErrVersionIncompatible
			rep.Retryable = false
			rep.Service.ErrorKind = ErrVersionIncompatible
			rep.Service.Error = fmt.Sprintf("server protocol v%d is older than CLI protocol v%d", srvInfo.ProtocolVersion, ProtocolVersion)
			rep.Service.Hint = "请升级并重启 ReSSH（常连）托盘服务以启用严格目标校验与安全传输"
			rep.NextAction = rep.Service.Hint
		} else {
			rep.Ready = true
			rep.ErrorKind = ErrNone
			rep.Retryable = false
			rep.NextAction = "就绪；可运行 ressh ls 或 ressh status <alias> 检查已连接主机"
		}

		listCtx, listCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		if hosts, lerr := client.List(listCtx); lerr == nil {
			for _, h := range hosts {
				if h.State == "connected" {
					rep.ConnectedHosts = append(rep.ConnectedHosts, h.Alias)
				}
			}
			rep.ConnectedCount = len(rep.ConnectedHosts)
		}
		listCancel()
	}

	// Probe PowerShell 5.1 (powershell.exe) and PowerShell 7 (pwsh) cleanly.
	runCmd := opts.RunCmd
	if runCmd == nil {
		runCmd = defaultDoctorRunCmd
	}
	lookPath := func(name string) (string, error) {
		if resErr == nil && res.agentLookPath != nil {
			return res.agentLookPath(name)
		}
		return exec.LookPath(name)
	}

	ps7Profile := ""
	ps5Profile := ""
	if resErr == nil {
		ps7Profile = res.profilePath
		if res.homeDir != "" {
			ps5Profile = filepath.Join(res.homeDir, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1")
		}
	}

	rep.PowerShell5 = probePowerShell(ctx, lookPath, runCmd, "powershell", ps5Profile, false)
	rep.PowerShell7 = probePowerShell(ctx, lookPath, runCmd, "pwsh", ps7Profile, true)

	if rep.PowerShell5.Installed && strings.EqualFold(rep.PowerShell5.OutputEnc, "us-ascii") {
		rep.PowerShell5.Warning = "Windows PowerShell 5.1 默认 $OutputEncoding 为 us-ascii，管道传入中文会被转为问号；中文或复杂脚本请优先使用 UTF-8 文件模式：ressh script <host> --file .\\check.sh"
		rep.Warnings = append(rep.Warnings, rep.PowerShell5.Warning)
	}
	if !rep.PowerShell7.Installed {
		rep.PowerShell7.Warning = "未检测到 pwsh (PowerShell 7)（可选项，不影响直接调用 ressh）"
	} else if rep.PowerShell7.ShimState == PS7Outdated {
		rep.PowerShell7.Warning = "PowerShell 7 $PROFILE 中的 ssh 包装脚本已过期，建议运行 ressh ps7-install 更新（-NoProfile 模式请直接调用 ressh）"
		rep.Warnings = append(rep.Warnings, rep.PowerShell7.Warning)
	} else if rep.PowerShell7.ShimState == PS7NotInstalled {
		rep.PowerShell7.Warning = "PowerShell 7 未安装 $PROFILE ssh 包装脚本（可选项；-NoProfile 与 AI Agent 请直接调用 ressh）"
	}

	return rep
}

func defaultDoctorRunCmd(ctx context.Context, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	cmd.Stdin = nil
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return strings.TrimSpace(stdout.String()), nil
}

func probePowerShell(
	ctx context.Context,
	lookPath func(string) (string, error),
	runCmd func(context.Context, string, ...string) (string, error),
	binName string,
	profilePath string,
	isPS7 bool,
) PowerShellEnvInfo {
	info := PowerShellEnvInfo{
		ProfilePath: profilePath,
		ShimState:   PS7NotInstalled,
	}
	if profilePath != "" {
		if fi, err := os.Stat(profilePath); err == nil && !fi.IsDir() {
			info.ProfileExists = true
		}
		info.ShimState = detectPS7ShimState(profilePath)
	}

	binPath := findExecutable(lookPath, binName)
	if binPath == "" {
		return info
	}
	info.Installed = true
	info.Path = binPath

	if runCmd != nil {
		out, err := runCmd(ctx, binPath, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
			`Write-Output ($PSVersionTable.PSVersion.ToString() + "|" + $OutputEncoding.WebName)`)
		if err == nil && out != "" {
			lines := strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n")
			last := strings.TrimSpace(lines[len(lines)-1])
			if parts := strings.SplitN(last, "|", 2); len(parts) == 2 {
				info.Version = strings.TrimSpace(parts[0])
				info.OutputEnc = strings.TrimSpace(parts[1])
			} else {
				info.Version = last
			}
		}
	}
	_ = isPS7
	return info
}
