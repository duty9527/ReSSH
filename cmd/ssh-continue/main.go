package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/egoist/mygo"
	"ssh-continue/internal/backend/openssh"
	"ssh-continue/internal/core"
	"ssh-continue/internal/cred"
	"ssh-continue/internal/importer"
	"ssh-continue/internal/ipc"
	"ssh-continue/internal/platform"
	"ssh-continue/internal/sshcfg"
	"ssh-continue/internal/trayui"
	"ssh-continue/internal/updater"
	_ "ssh-continue/locales"
)

const envBackend = "SSH_CONTINUE_BACKEND"

var (
	buildVersion = "0.1.0"
	buildCommit  = "dev"
	buildTime    = "unknown"
)

func formatVersionString() string {
	return fmt.Sprintf("ssh-continue %s (%s %s)", buildVersion, buildCommit, buildTime)
}

func main() {
	// Self-executing SSH_ASKPASS helper mode must run and exit immediately before any GUI setup.
	if os.Getenv(openssh.EnvAskpassMode) == "1" {
		os.Exit(openssh.RunAskpassClient(os.Args[1:]))
	}
	for _, arg := range os.Args[1:] {
		if arg == "--version" || arg == "-version" {
			fmt.Println(formatVersionString())
			os.Exit(0)
		}
	}

	rt, err := setupRuntime(runtimeOptions{
		backendEnv: os.Getenv(envBackend),
		endpoint:   os.Getenv("SSH_CONTINUE_ENDPOINT"),
		goos:       runtime.GOOS,
	})
	if err != nil {
		log.Fatalf("ssh-continue init: %v", err)
	}
	defer rt.cleanup()

	if err := trayui.Run(rt.uiConfig); err != nil {
		log.Fatalf("ssh-continue run: %v", err)
	}
}

type runtimeOptions struct {
	configPath   string
	settingsPath string
	profilePath  string
	backendEnv   string
	endpoint     string
	goos         string
	credStore     core.CredStore
	agentEnv      *ipc.AgentEnv
	importEnv     *importer.ScanEnv
	updateChecker *updater.Checker
}

type hostCredReconciler interface {
	ReconcileHosts(hosts []core.HostEntry)
}

type appRuntime struct {
	manager  *core.Manager
	backend  core.Backend
	uiConfig trayui.Config
	cleanup  func()
}

func selectBackendKind(envVal, goos string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(envVal))
	switch v {
	case "":
		if goos == "windows" {
			return "gomux", nil
		}
		return "openssh", nil
	case "openssh", "gomux":
		return v, nil
	default:
		return "", fmt.Errorf("unsupported %s=%q (expected \"openssh\" or \"gomux\")", envBackend, envVal)
	}
}

func setupRuntime(opts runtimeOptions) (*appRuntime, error) {
	goos := opts.goos
	if goos == "" {
		goos = runtime.GOOS
	}

	kind, err := selectBackendKind(opts.backendEnv, goos)
	if err != nil {
		return nil, err
	}

	loader := sshcfg.NewLoader(opts.configPath)
	cfgPath := loader.ConfigPath()

	baseStore := opts.credStore
	if baseStore == nil {
		baseStore = newDefaultCredStore()
	}
	store := &totpNormalizingStore{inner: baseStore}

	var (
		backend core.Backend
		cleanup = func() {}
	)

	switch kind {
	case "gomux":
		backend, cleanup, err = newGomuxBackend(opts.endpoint, loader)
		if err != nil {
			return nil, err
		}

	default:
		backend = openssh.NewBackend(openssh.Options{
			ConfigFile: strings.TrimSpace(opts.configPath),
		})
	}

	mgr := core.NewManager(loader, backend, store, nil)
	mgr.SetHostStore(loader)
	_ = mgr.RefreshHosts()
	if reconciler, ok := any(store).(hostCredReconciler); ok {
		snap := mgr.Snapshot()
		hosts := make([]core.HostEntry, 0, len(snap))
		for _, hv := range snap {
			hosts = append(hosts, hv.Host)
		}
		reconciler.ReconcileHosts(hosts)
	}

	profileOverride := opts.profilePath
	resolveProfileTarget := func() (string, error) {
		if profileOverride != "" {
			return profileOverride, nil
		}
		if opts.agentEnv != nil && strings.TrimSpace(opts.agentEnv.ProfilePath) != "" {
			return strings.TrimSpace(opts.agentEnv.ProfilePath), nil
		}
		return ipc.DefaultPS7ProfilePath()
	}
	buildAgentEnv := func() ipc.AgentEnv {
		var env ipc.AgentEnv
		if opts.agentEnv != nil {
			env = *opts.agentEnv
		}
		if env.ProfilePath == "" && profileOverride != "" {
			env.ProfilePath = profileOverride
		}
		if env.Endpoint == "" && strings.TrimSpace(opts.endpoint) != "" {
			env.Endpoint = strings.TrimSpace(opts.endpoint)
		}
		return env
	}
	buildImportEnv := func() importer.ScanEnv {
		var env importer.ScanEnv
		if opts.importEnv != nil {
			env = *opts.importEnv
		}
		if env.OS == "" {
			env.OS = goos
		}
		return env
	}
	existingHosts := func() []core.HostEntry {
		if hosts, lerr := loader.LoadHosts(); lerr == nil {
			return hosts
		}
		snap := mgr.Snapshot()
		out := make([]core.HostEntry, 0, len(snap))
		for _, hv := range snap {
			out = append(out, hv.Host)
		}
		return out
	}

	openTerminal := platform.OpenInTerminal
	if kind == "gomux" {
		ep := strings.TrimSpace(opts.endpoint)
		openTerminal = func(alias string) error {
			if _, verr := platform.BuildSSHArgs(alias); verr != nil {
				return verr
			}
			checkCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			st, err := backend.Check(checkCtx, core.HostEntry{Alias: alias})
			cancel()
			if err == nil && st.State == core.StateConnected {
				if cliPath := findSiblingOrPathCLI(goos); cliPath != "" {
					args := make([]string, 0, 6)
					if ep != "" {
						args = append(args, "--endpoint", ep)
					}
					args = append(args, "exec", "-t", "--", alias)
					return platform.OpenInTerminalCommand(cliPath, args)
				}
			}
			return platform.OpenInTerminal(alias)
		}
	}

	settingsPath := strings.TrimSpace(opts.settingsPath)
	brand := platform.CurrentBrand()
	updateChk := opts.updateChecker
	if updateChk == nil {
		updateChk = updater.NewChecker(updater.DefaultLatestURL)
	}
	curVersion := buildVersion
	uiCfg := trayui.Config{
		AppName:         brand.Name,
		AppSlogan:       brand.Slogan,
		AppVersion:      updater.FormatVersion(curVersion),
		CheckUpdate: func(ctx context.Context) (updater.Result, error) {
			return updateChk.Check(ctx, curVersion)
		},
		Manager:         mgr,
		OpenTerminal:    openTerminal,
		TerminalOptions: platform.DetectTerminals,
		LoadTerminalConfig: func() (platform.TerminalConfig, error) {
			return platform.LoadTerminalConfig(settingsPath)
		},
		SaveTerminalConfig: func(cfg platform.TerminalConfig) error {
			return platform.SaveTerminalConfig(settingsPath, cfg)
		},
		LoadWindowConfig: func() (platform.WindowConfig, error) {
			return platform.LoadWindowConfig(settingsPath)
		},
		SaveWindowConfig: func(cfg platform.WindowConfig) error {
			return platform.SaveWindowConfig(settingsPath, cfg)
		},
		LoadGuideConfig: func() (platform.GuideConfig, error) {
			return platform.LoadGuideConfig(settingsPath)
		},
		SaveGuideConfig: func(cfg platform.GuideConfig) error {
			return platform.SaveGuideConfig(settingsPath, cfg)
		},
		AIRuleSnippet:  ipc.AIRuleSnippet,
		AISkillContent: ipc.AISkillContent,
		FormatAgentRule: ipc.FormatAgentRule,
		PS7ShimSnippet: ipc.PS7ShimSnippet,
		OpenDirectory:  mygo.Shell.OpenPath,
		InstallPS7Shim: func() (string, error) {
			target, perr := resolveProfileTarget()
			if perr != nil {
				return "", perr
			}
			if err := ipc.InstallPS7Shim(target); err != nil {
				return "", err
			}
			return target, nil
		},
		ScanImportHosts: func() importer.ScanResult {
			return importer.ScanLocal(buildImportEnv(), existingHosts())
		},
		ParseImportFile: func(path string) (importer.ScanResult, error) {
			return importer.ParseFile(path, existingHosts())
		},
		ImportHosts: func(entries []core.HostEntry) (sshcfg.ImportReport, error) {
			report, ierr := loader.ImportHosts(entries)
			if ierr != nil {
				return report, ierr
			}
			_ = mgr.RefreshHosts()
			return report, nil
		},
		ConfigWatchDir: filepath.Dir(cfgPath),
		OS:             goos,
		IsWindows:      goos == "windows",
	}
	if goos == "windows" {
		uiCfg.UninstallPS7Shim = func() (string, error) {
			target, perr := resolveProfileTarget()
			if perr != nil {
				return "", perr
			}
			if err := ipc.UninstallPS7Shim(target); err != nil {
				return "", err
			}
			return target, nil
		}
		uiCfg.DetectCompat = func() ipc.CompatReport {
			ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
			defer cancel()
			return ipc.CheckWindowsCompat(ctx, buildAgentEnv())
		}
		uiCfg.ConfigureAgent = func(id string) error {
			_, err := ipc.ConfigureAgent(buildAgentEnv(), id)
			return err
		}
		uiCfg.ConfigureAgents = func(ids []string) error {
			_, err := ipc.ConfigureAgents(buildAgentEnv(), ids)
			return err
		}
		uiCfg.ConfigureAllAgents = func() error {
			_, err := ipc.ConfigureAllAgents(buildAgentEnv())
			return err
		}
		uiCfg.RestoreAgent = func(id string) error {
			return ipc.RestoreAgent(buildAgentEnv(), id)
		}
		uiCfg.RestoreAllAgents = func() error {
			_, err := ipc.RestoreAllAgents(buildAgentEnv())
			return err
		}
		uiCfg.InstallAgents = func(ids []string) []ipc.AgentOpResult {
			return ipc.InstallAgents(buildAgentEnv(), ids, false)
		}
		uiCfg.UpdateAgents = func(ids []string) []ipc.AgentOpResult {
			return ipc.UpdateAgents(buildAgentEnv(), ids, false)
		}
		uiCfg.UninstallAgents = func(ids []string) []ipc.AgentOpResult {
			return ipc.UninstallAgents(buildAgentEnv(), ids, false)
		}
		uiCfg.RunAgentDoctor = func() ipc.AgentDoctorReport {
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			return ipc.RunAgentDoctor(ctx, ipc.DoctorOptions{
				CLIVersion: buildVersion,
				CLICommit:  buildCommit,
				CLIBuild:   buildTime,
				Endpoint:   strings.TrimSpace(opts.endpoint),
				AgentEnv:   buildAgentEnv(),
			})
		}
		uiCfg.EnsureCLIPath = func() (string, error) {
			return ipc.EnsureCLIInUserPath(buildAgentEnv())
		}
		uiCfg.RestartAgent = func(ctx context.Context, id string) error {
			return ipc.RestartAgent(ctx, buildAgentEnv(), id)
		}
	}
	if kind == "openssh" {
		uiCfg.CheckSSHMux = loader.CheckMuxConfig
		uiCfg.EnableSSHMux = loader.EnableMuxConfig
		uiCfg.DisableSSHMux = loader.DisableMuxConfig
	}

	return &appRuntime{
		manager:  mgr,
		backend:  backend,
		uiConfig: uiCfg,
		cleanup:  cleanup,
	}, nil
}

func findSiblingOrPathCLI(goos string) string {
	selfExe, _ := os.Executable()
	return findSiblingOrPathCLIWithSelf(goos, selfExe, exec.LookPath)
}

func findSiblingOrPathCLIWithSelf(goos, selfExe string, lookPath func(string) (string, error)) string {
	names := []string{"ressh"}
	if goos == "windows" {
		names = []string{"ressh.exe", "ressh"}
	}
	isUsableCLI := func(candidate string) bool {
		if strings.TrimSpace(candidate) == "" {
			return false
		}
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() {
			return false
		}
		if selfExe != "" {
			if strings.EqualFold(filepath.Clean(candidate), filepath.Clean(selfExe)) {
				return false
			}
			if selfInfo, serr := os.Stat(selfExe); serr == nil && os.SameFile(info, selfInfo) {
				return false
			}
		}
		return true
	}

	if selfExe != "" {
		dir := filepath.Dir(selfExe)
		// 1. Prefer isolated bin/ subdirectory first (avoids Windows NTFS ReSSH.exe vs ressh.exe collision).
		for _, name := range names {
			if candidate := filepath.Join(dir, "bin", name); isUsableCLI(candidate) {
				return candidate
			}
		}
		// 2. Sibling binary (e.g. dev build where GUI is ssh-continue and CLI is ressh).
		for _, name := range names {
			if candidate := filepath.Join(dir, name); isUsableCLI(candidate) {
				return candidate
			}
		}
	}
	// 3. Default Windows install path (%LOCALAPPDATA%\Programs\ReSSH\bin\ressh.exe).
	if goos == "windows" {
		if lad := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); lad != "" {
			for _, name := range names {
				if candidate := filepath.Join(lad, "Programs", "ReSSH", "bin", name); isUsableCLI(candidate) {
					return candidate
				}
			}
		}
	}
	// 4. PATH lookup (excluding current GUI executable).
	if lookPath != nil {
		for _, name := range names {
			if p, err := lookPath(name); err == nil && isUsableCLI(p) {
				return p
			}
		}
	}
	return ""
}

func newDefaultCredStore() core.CredStore {
	primary := cred.NewMyGoStore()
	if primary == nil {
		return cred.NewMemoryStore()
	}
	return &fallbackCredStore{
		primary:  primary,
		fallback: cred.NewMemoryStore(),
	}
}

// totpNormalizingStore validates and normalizes raw Base32 or otpauth://totp/... URIs
// before storing CredTOTPSecret values.
type totpNormalizingStore struct {
	inner core.CredStore
}

func (s *totpNormalizingStore) Get(alias string, kind core.CredKind) (string, bool, error) {
	return s.inner.Get(alias, kind)
}

func (s *totpNormalizingStore) Set(alias string, kind core.CredKind, value string) error {
	if kind == core.CredTOTPSecret {
		normalized, err := cred.ParseOTPAuthURI(value)
		if err != nil {
			return err
		}
		value = normalized
	}
	return s.inner.Set(alias, kind, value)
}

func (s *totpNormalizingStore) Delete(alias string, kind core.CredKind) error {
	return s.inner.Delete(alias, kind)
}

func (s *totpNormalizingStore) DeleteAll(alias string) error {
	return s.inner.DeleteAll(alias)
}

func (s *totpNormalizingStore) Has(alias string, kind core.CredKind) bool {
	return s.inner.Has(alias, kind)
}

func (s *totpNormalizingStore) ReconcileHosts(hosts []core.HostEntry) {
	if r, ok := s.inner.(hostCredReconciler); ok {
		r.ReconcileHosts(hosts)
	}
}

// fallbackCredStore delegates to primary (OS Keychain / Credential Manager) and
// falls back to an in-memory store for the active session if OS secret storage is unavailable.
type fallbackCredStore struct {
	primary  core.CredStore
	fallback *cred.MemoryStore
}

func (s *fallbackCredStore) Get(alias string, kind core.CredKind) (string, bool, error) {
	if val, ok, err := s.fallback.Get(alias, kind); err == nil && ok {
		return val, true, nil
	}
	val, ok, err := s.primary.Get(alias, kind)
	if err != nil {
		return s.fallback.Get(alias, kind)
	}
	return val, ok, nil
}

func (s *fallbackCredStore) Set(alias string, kind core.CredKind, value string) error {
	if err := s.primary.Set(alias, kind, value); err != nil {
		return s.fallback.Set(alias, kind, value)
	}
	_ = s.fallback.Delete(alias, kind)
	return nil
}

func (s *fallbackCredStore) Delete(alias string, kind core.CredKind) error {
	_ = s.fallback.Delete(alias, kind)
	return s.primary.Delete(alias, kind)
}

func (s *fallbackCredStore) DeleteAll(alias string) error {
	_ = s.fallback.DeleteAll(alias)
	return s.primary.DeleteAll(alias)
}

func (s *fallbackCredStore) Has(alias string, kind core.CredKind) bool {
	return s.primary.Has(alias, kind) || s.fallback.Has(alias, kind)
}

func (s *fallbackCredStore) ReconcileHosts(hosts []core.HostEntry) {
	if r, ok := s.primary.(hostCredReconciler); ok {
		r.ReconcileHosts(hosts)
	}
}
