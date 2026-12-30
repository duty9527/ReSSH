package ipc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"ssh-continue/skills"
)

const (
	AgentCodex       = "codex"
	AgentClaude      = "claude"
	AgentAntigravity = "antigravity"
	AgentCursor      = "cursor"
	AgentWorkBuddy   = "workbuddy"
	AgentTrae        = "trae"
	AgentQoder       = "qoder"

	cliBinaryName            = "ressh"
	windowsInstallDirPrimary = "ReSSH"

	defaultCompatPingTimeout = 600 * time.Millisecond
)

var systemLookPath = exec.LookPath

// RunningAgentInfo describes live process state for one supported AI agent.
type RunningAgentInfo struct {
	Running  bool
	ExecPath string
	PIDs     []uint32
}

// AgentEnv provides an injectable environment for Windows AI agent detection,
// configuration, restoration, and compatibility checks. Zero fields fall back
// to the live OS environment, while tests pass t.TempDir()-backed paths so
// real user configurations under $HOME are never touched.
type AgentEnv struct {
	HomeDir          string
	PathEnv          string
	RegistryPathEnv  string
	LookPath         func(file string) (string, error)
	ProfilePath      string
	Endpoint         string
	ExecDir          string
	SelfExePath      string
	PingFn           func(ctx context.Context) error
	DetectProcesses  func() map[string]RunningAgentInfo
	RestartAgentFn   func(ctx context.Context, id string, execPath string) error
	EnsureUserPathFn func(dir string) error
	WriteFileHook    func(path string, data []byte, perm os.FileMode) error
	RemoveFileHook   func(path string) error
}

// AgentStatus describes the detection, artifact version/integrity, and runtime state
// of one supported AI agent while preserving 100% backward compatibility on legacy JSON fields.
type AgentStatus struct {
	ID             string              `json:"id"`
	Name           string              `json:"name"`
	Detected       bool                `json:"detected"`
	Configured     bool                `json:"configured"`
	Outdated       bool                `json:"outdated"`
	Running        bool                `json:"running"`
	CanRestart     bool                `json:"can_restart"`
	ExecPath       string              `json:"exec_path,omitempty"`
	SkillPath      string              `json:"skill_path,omitempty"`
	RulePath       string              `json:"rule_path,omitempty"`
	State          AgentConfigState    `json:"state"`
	NeedsRestart   bool                `json:"needs_restart"`
	CLIAvailable   bool                `json:"cli_available"`
	CLIPath        string              `json:"cli_path,omitempty"`
	BaseDir        string              `json:"base_dir,omitempty"`
	Rule           AgentArtifactStatus `json:"rule"`
	Skill          AgentArtifactStatus `json:"skill"`
	ConflictReason string              `json:"conflict_reason,omitempty"`
	Error          string              `json:"error,omitempty"`
	LegacyDetected bool                `json:"legacy_detected,omitempty"`
}

// PS7ShimState represents the PowerShell 7 $PROFILE shim installation state.
type PS7ShimState string

const (
	PS7NotInstalled PS7ShimState = "not_installed"
	PS7Installed    PS7ShimState = "installed"
	PS7Outdated     PS7ShimState = "outdated"
)

// CompatReport summarizes Windows SSH multiplexing runtime & agent compatibility checks.
type CompatReport struct {
	CLIFound           bool          `json:"cli_found"`
	CLIPath            string        `json:"cli_path,omitempty"`
	CLIInPath          bool          `json:"cli_in_path"`
	AvailableInProcess bool          `json:"available_in_process"`
	RegisteredInPath   bool          `json:"registered_in_path"`
	ServiceOnline      bool          `json:"service_online"`
	ProtocolVersion    int           `json:"protocol_version,omitempty"`
	ProtocolCompatible bool          `json:"protocol_compatible"`
	ServerVersion      string        `json:"server_version,omitempty"`
	Endpoint           string        `json:"endpoint,omitempty"`
	PS7State           PS7ShimState  `json:"ps7_state"`
	PS7Found           bool          `json:"ps7_found"`
	PS5Found           bool          `json:"ps5_found"`
	ProfilePath        string        `json:"profile_path,omitempty"`
	Agents             []AgentStatus `json:"agents"`
}

type ruleFormat uint8

const (
	ruleMarkdownBlock ruleFormat = iota
	ruleFrontmatterStandard
	ruleFrontmatterEnabled
)

type resolvedRuleTarget struct {
	path       string
	legacyPath string
	format     ruleFormat
	cleanDir   bool
}

type agentSpec struct {
	id              string
	name            string
	canRestart      bool
	baseDir         func(res resolvedAgentEnv) string
	detectDirs      func(res resolvedAgentEnv) []string
	binaries        []string
	skillPath       func(res resolvedAgentEnv) string
	legacySkillPath func(res resolvedAgentEnv) string
	ruleTarget      func(res resolvedAgentEnv) resolvedRuleTarget
}

var supportedAgents = []agentSpec{
	{
		id:         AgentCodex,
		name:       "Codex",
		canRestart: false,
		baseDir: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".codex")
		},
		detectDirs: func(res resolvedAgentEnv) []string {
			return []string{filepath.Join(res.homeDir, ".codex")}
		},
		binaries: []string{"codex"},
		skillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".codex", "skills", skillDirName, "SKILL.md")
		},
		legacySkillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".codex", "skills", legacySkillDirName, "SKILL.md")
		},
		ruleTarget: func(res resolvedAgentEnv) resolvedRuleTarget {
			p := filepath.Join(res.homeDir, ".codex", "AGENTS.md")
			return resolvedRuleTarget{
				path:       p,
				legacyPath: p,
				format:     ruleMarkdownBlock,
			}
		},
	},
	{
		id:         AgentClaude,
		name:       "Claude Code",
		canRestart: false,
		baseDir: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".claude")
		},
		detectDirs: func(res resolvedAgentEnv) []string {
			return []string{filepath.Join(res.homeDir, ".claude")}
		},
		binaries: []string{"claude"},
		skillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".claude", "skills", skillDirName, "SKILL.md")
		},
		legacySkillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".claude", "skills", legacySkillDirName, "SKILL.md")
		},
		ruleTarget: func(res resolvedAgentEnv) resolvedRuleTarget {
			p := filepath.Join(res.homeDir, ".claude", "CLAUDE.md")
			return resolvedRuleTarget{
				path:       p,
				legacyPath: p,
				format:     ruleMarkdownBlock,
			}
		},
	},
	{
		id:         AgentAntigravity,
		name:       "Antigravity",
		canRestart: true,
		baseDir: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".gemini")
		},
		detectDirs: func(res resolvedAgentEnv) []string {
			dirs := []string{
				filepath.Join(res.homeDir, ".gemini", "config"),
				filepath.Join(res.homeDir, ".gemini", "antigravity"),
				filepath.Join(res.homeDir, ".agents"),
			}
			return append(dirs, windowsAppDetectDirs(
				res,
				[]string{"Antigravity"},
				[]string{"Antigravity"},
				[]string{"Antigravity"},
			)...)
		},
		binaries: []string{"agy", "antigravity"},
		skillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".gemini", "config", "skills", skillDirName, "SKILL.md")
		},
		legacySkillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".gemini", "config", "skills", legacySkillDirName, "SKILL.md")
		},
		ruleTarget: func(res resolvedAgentEnv) resolvedRuleTarget {
			p := filepath.Join(res.homeDir, ".gemini", "GEMINI.md")
			return resolvedRuleTarget{
				path:       p,
				legacyPath: p,
				format:     ruleMarkdownBlock,
			}
		},
	},
	{
		id:         AgentCursor,
		name:       "Cursor",
		canRestart: true,
		baseDir: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".cursor")
		},
		detectDirs: func(res resolvedAgentEnv) []string {
			dirs := []string{filepath.Join(res.homeDir, ".cursor")}
			return append(dirs, windowsAppDetectDirs(
				res,
				[]string{"cursor", "Cursor"},
				[]string{"Cursor"},
				[]string{"Cursor", "cursor"},
			)...)
		},
		binaries: []string{"cursor"},
		skillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".cursor", "skills", skillDirName, "SKILL.md")
		},
		legacySkillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(res.homeDir, ".cursor", "skills", legacySkillDirName, "SKILL.md")
		},
		ruleTarget: func(res resolvedAgentEnv) resolvedRuleTarget {
			return resolvedRuleTarget{
				path:       filepath.Join(res.homeDir, ".cursor", "rules", "ressh.mdc"),
				legacyPath: filepath.Join(res.homeDir, ".cursor", "rules", "ssh-continue.mdc"),
				format:     ruleFrontmatterStandard,
				cleanDir:   true,
			}
		},
	},
	{
		id:         AgentWorkBuddy,
		name:       "WorkBuddy AI",
		canRestart: true,
		baseDir: func(res resolvedAgentEnv) string {
			return workbuddyBaseDir(res)
		},
		detectDirs: func(res resolvedAgentEnv) []string {
			dirs := []string{
				filepath.Join(res.homeDir, ".workbuddy"),
				filepath.Join(res.homeDir, ".codebuddy"),
			}
			return append(dirs, windowsAppDetectDirs(
				res,
				[]string{"WorkBuddy"},
				[]string{"WorkBuddy"},
				[]string{"WorkBuddy"},
			)...)
		},
		binaries: []string{"workbuddy", "WorkBuddy"},
		skillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(workbuddyBaseDir(res), "skills", skillDirName, "SKILL.md")
		},
		legacySkillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(workbuddyBaseDir(res), "skills", legacySkillDirName, "SKILL.md")
		},
		ruleTarget: func(res resolvedAgentEnv) resolvedRuleTarget {
			base := workbuddyBaseDir(res)
			return resolvedRuleTarget{
				path:       filepath.Join(base, "rules", "ressh.md"),
				legacyPath: filepath.Join(base, "rules", "ssh-continue.md"),
				format:     ruleFrontmatterEnabled,
				cleanDir:   true,
			}
		},
	},
	{
		id:         AgentTrae,
		name:       "TRAE",
		canRestart: true,
		baseDir: func(res resolvedAgentEnv) string {
			return traeBaseDir(res)
		},
		detectDirs: func(res resolvedAgentEnv) []string {
			dirs := []string{
				filepath.Join(res.homeDir, ".trae"),
				filepath.Join(res.homeDir, ".trae-cn"),
			}
			dirs = append(dirs, traeIntlAppDirs(res)...)
			dirs = append(dirs, traeCNAppDirs(res)...)
			return dirs
		},
		binaries: []string{"trae", "Trae"},
		skillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(traeBaseDir(res), "skills", skillDirName, "SKILL.md")
		},
		legacySkillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(traeBaseDir(res), "skills", legacySkillDirName, "SKILL.md")
		},
		ruleTarget: func(res resolvedAgentEnv) resolvedRuleTarget {
			base := traeBaseDir(res)
			userRulesDir := filepath.Join(base, "user_rules")
			if isDir(userRulesDir) {
				return resolvedRuleTarget{
					path:       filepath.Join(userRulesDir, "ressh.md"),
					legacyPath: filepath.Join(userRulesDir, "ssh-continue.md"),
					format:     ruleFrontmatterStandard,
					cleanDir:   false,
				}
			}
			p := filepath.Join(base, "user_rules.md")
			return resolvedRuleTarget{
				path:       p,
				legacyPath: p,
				format:     ruleMarkdownBlock,
			}
		},
	},
	{
		id:         AgentQoder,
		name:       "Qoder",
		canRestart: true,
		baseDir: func(res resolvedAgentEnv) string {
			return qoderBaseDir(res)
		},
		detectDirs: func(res resolvedAgentEnv) []string {
			var dirs []string
			if !res.customHome {
				if qcfg := strings.TrimSpace(os.Getenv("QODER_CONFIG_DIR")); qcfg != "" {
					dirs = append(dirs, filepath.Clean(qcfg))
				}
			}
			dirs = append(dirs, filepath.Join(res.homeDir, ".qoder"))
			return append(dirs, windowsAppDetectDirs(
				res,
				[]string{"Qoder", "Qoder IDE"},
				[]string{"Qoder"},
				[]string{"Qoder", "Qoder IDE"},
			)...)
		},
		binaries: []string{"qoder", "Qoder"},
		skillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(qoderBaseDir(res), "skills", skillDirName, "SKILL.md")
		},
		legacySkillPath: func(res resolvedAgentEnv) string {
			return filepath.Join(qoderBaseDir(res), "skills", legacySkillDirName, "SKILL.md")
		},
		ruleTarget: func(res resolvedAgentEnv) resolvedRuleTarget {
			base := qoderBaseDir(res)
			return resolvedRuleTarget{
				path:       filepath.Join(base, "rules", "ressh.md"),
				legacyPath: filepath.Join(base, "rules", "ssh-continue.md"),
				format:     ruleFrontmatterStandard,
				cleanDir:   true,
			}
		},
	},
}

type resolvedAgentEnv struct {
	homeDir         string
	customHome      bool
	allowOSLookPath bool
	pathEnv         string
	registryPathEnv string
	hasCustomLook   bool
	hasCustomReg    bool
	lookPath        func(file string) (string, error)
	agentLookPath   func(file string) (string, error)
	profilePath     string
	endpoint        string
	execDir         string
	selfGUIExe      string
	pingFn          func(ctx context.Context) error
	detectProcesses func() map[string]RunningAgentInfo
}

func resolveAgentEnv(env AgentEnv) (resolvedAgentEnv, error) {
	customHome := strings.TrimSpace(env.HomeDir) != ""
	home := strings.TrimSpace(env.HomeDir)
	if home == "" {
		if runtime.GOOS == "windows" {
			if up := strings.TrimSpace(os.Getenv("USERPROFILE")); up != "" {
				home = up
			}
		}
		if home == "" {
			var err error
			home, err = os.UserHomeDir()
			if err != nil || strings.TrimSpace(home) == "" {
				return resolvedAgentEnv{}, errors.New("cannot determine user home directory")
			}
		}
	}

	// Strictly separate current process PATH (what THIS process can actually execute right now)
	// from persisted Windows Registry PATH (HKCU/HKLM, which takes effect only in new terminals/agents).
	pathEnv := env.PathEnv
	if pathEnv == "" && !customHome {
		pathEnv = os.Getenv("PATH")
	}

	hasCustomReg := strings.TrimSpace(env.RegistryPathEnv) != ""
	registryPathEnv := env.RegistryPathEnv
	if !hasCustomReg && env.PathEnv == "" && !customHome {
		registryPathEnv = defaultRegistryPathEnv()
	}

	lookPath := env.LookPath
	hasCustomLook := lookPath != nil
	if lookPath == nil {
		procPath := pathEnv
		lookPath = func(file string) (string, error) {
			return lookPathInDirs(file, procPath)
		}
	}

	agentLookPath := lookPath
	if !hasCustomLook && registryPathEnv != "" {
		procPath := pathEnv
		regPath := registryPathEnv
		agentLookPath = func(file string) (string, error) {
			if p, err := lookPathInDirs(file, procPath); err == nil {
				return p, nil
			}
			return lookPathInDirs(file, regPath)
		}
	}

	profilePath := strings.TrimSpace(env.ProfilePath)
	if profilePath == "" {
		if customHome {
			profilePath = filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1")
		} else if defProfile, err := DefaultPS7ProfilePath(); err == nil {
			profilePath = defProfile
		}
	}

	execDir := strings.TrimSpace(env.ExecDir)
	selfGUIExe := strings.TrimSpace(env.SelfExePath)
	if !customHome {
		if exe, err := os.Executable(); err == nil && exe != "" {
			if execDir == "" {
				execDir = filepath.Dir(exe)
			}
			if selfGUIExe == "" && !isExactCLIBaseName(actualDiskBaseName(exe)) {
				selfGUIExe = exe
			}
		}
	}

	endpoint := strings.TrimSpace(env.Endpoint)
	if endpoint == "" {
		endpoint = DefaultEndpoint()
	}

	pingFn := env.PingFn
	if pingFn == nil {
		ep := endpoint
		pingFn = func(ctx context.Context) error {
			return NewClient(ep).Ping(ctx)
		}
	}

	// Isolation iron law: when customHome == true (env.HomeDir != "") and
	// env.DetectProcesses == nil, NEVER scan live host processes so unit tests
	// remain 100% deterministic across machines.
	detectProcs := env.DetectProcesses
	if detectProcs == nil && !customHome && runtime.GOOS == "windows" {
		detectProcs = scanRunningAgentsOS
	}

	return resolvedAgentEnv{
		homeDir:         home,
		customHome:      customHome,
		allowOSLookPath: !customHome && env.PathEnv == "" && env.LookPath == nil,
		pathEnv:         pathEnv,
		registryPathEnv: registryPathEnv,
		hasCustomLook:   hasCustomLook,
		hasCustomReg:    hasCustomReg,
		lookPath:        lookPath,
		agentLookPath:   agentLookPath,
		profilePath:     profilePath,
		endpoint:        endpoint,
		execDir:         execDir,
		selfGUIExe:      selfGUIExe,
		pingFn:          pingFn,
		detectProcesses: detectProcs,
	}, nil
}

func isDir(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

func anyDirExists(paths []string) bool {
	for _, p := range paths {
		if isDir(p) {
			return true
		}
	}
	return false
}

func windowsAppDetectDirs(res resolvedAgentEnv, localPrograms, roamingDirs, programFilesDirs []string) []string {
	var dirs []string
	seen := make(map[string]struct{})
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; ok {
			return
		}
		seen[clean] = struct{}{}
		dirs = append(dirs, clean)
	}

	if res.customHome || runtime.GOOS == "windows" {
		for _, name := range localPrograms {
			add(filepath.Join(res.homeDir, "AppData", "Local", "Programs", name))
			if res.customHome {
				add(filepath.Join(res.homeDir, "Programs", name))
			}
		}
		for _, name := range roamingDirs {
			add(filepath.Join(res.homeDir, "AppData", "Roaming", name))
		}
		if res.customHome {
			for _, name := range programFilesDirs {
				add(filepath.Join(res.homeDir, "Program Files", name))
			}
		}
	}

	if !res.customHome && runtime.GOOS == "windows" {
		if lad := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); lad != "" {
			for _, name := range localPrograms {
				add(filepath.Join(lad, "Programs", name))
			}
		}
		if ad := strings.TrimSpace(os.Getenv("APPDATA")); ad != "" {
			for _, name := range roamingDirs {
				add(filepath.Join(ad, name))
			}
		}
		for _, envKey := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
			if pf := strings.TrimSpace(os.Getenv(envKey)); pf != "" {
				for _, name := range programFilesDirs {
					add(filepath.Join(pf, name))
				}
			}
		}
	}

	return dirs
}

func workbuddyBaseDir(res resolvedAgentEnv) string {
	wb := filepath.Join(res.homeDir, ".workbuddy")
	if isDir(wb) {
		return wb
	}
	cb := filepath.Join(res.homeDir, ".codebuddy")
	if isDir(cb) {
		return cb
	}
	return wb
}

func traeIntlAppDirs(res resolvedAgentEnv) []string {
	return windowsAppDetectDirs(res, []string{"Trae"}, []string{"Trae"}, []string{"Trae"})
}

func traeCNAppDirs(res resolvedAgentEnv) []string {
	return windowsAppDetectDirs(res, []string{"Trae CN"}, []string{"Trae CN"}, []string{"Trae CN"})
}

func traeBaseDir(res resolvedAgentEnv) string {
	dotTrae := filepath.Join(res.homeDir, ".trae")
	if isDir(dotTrae) {
		return dotTrae
	}
	dotTraeCN := filepath.Join(res.homeDir, ".trae-cn")
	if isDir(dotTraeCN) {
		return dotTraeCN
	}
	if !anyDirExists(traeIntlAppDirs(res)) && anyDirExists(traeCNAppDirs(res)) {
		return dotTraeCN
	}
	return dotTrae
}

func qoderBaseDir(res resolvedAgentEnv) string {
	if !res.customHome {
		if qcfg := strings.TrimSpace(os.Getenv("QODER_CONFIG_DIR")); qcfg != "" {
			return filepath.Clean(qcfg)
		}
	}
	return filepath.Join(res.homeDir, ".qoder")
}

// DetectAgents inspects the 7 supported AI agents (Codex, Claude Code, Antigravity,
// Cursor, WorkBuddy AI, TRAE, Qoder) and returns their detection, configuration,
// artifact integrity, running, and update statuses in deterministic order using a single process snapshot.
func DetectAgents(env AgentEnv) []AgentStatus {
	res, err := resolveAgentEnv(env)
	var procs map[string]RunningAgentInfo
	var cliInfo resolvedCLIInfo
	if err == nil {
		procs = snapshotRunningAgents(res)
		cliInfo = inspectResolvedCLI(res)
	}
	out := make([]AgentStatus, 0, len(supportedAgents))
	for _, spec := range supportedAgents {
		if err != nil {
			out = append(out, AgentStatus{
				ID:         spec.id,
				Name:       spec.name,
				CanRestart: spec.canRestart,
				State:      AgentStateError,
				Error:      err.Error(),
			})
			continue
		}
		out = append(out, detectSingleAgent(res, spec, procs[spec.id], cliInfo))
	}
	return out
}

// ConfigureAgent idempotently installs, updates, or migrates the managed SKILL.md
// and rule block/file for the given agent ID via the transactional agent engine.
func ConfigureAgent(env AgentEnv, id string) (AgentStatus, error) {
	spec, ok := findAgentSpec(id)
	if !ok {
		return AgentStatus{}, fmt.Errorf("unknown agent id %q", id)
	}
	res := InstallAgents(env, []string{spec.id}, false)
	if len(res) == 0 {
		return AgentStatus{}, fmt.Errorf("no operation executed for agent %q", id)
	}
	if res[0].Error != "" {
		return res[0].Status, errors.New(res[0].Error)
	}
	return res[0].Status, nil
}

// ConfigureAgents validates and deduplicates ids, then configures ONLY the selected
// agents via InstallAgents without touching any unselected agent directories or files.
func ConfigureAgents(env AgentEnv, ids []string) ([]AgentStatus, error) {
	dedup := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, rawID := range ids {
		spec, ok := findAgentSpec(rawID)
		if !ok {
			return nil, fmt.Errorf("unknown agent id %q", rawID)
		}
		if _, dup := seen[spec.id]; dup {
			continue
		}
		seen[spec.id] = struct{}{}
		dedup = append(dedup, spec.id)
	}
	if len(dedup) == 0 {
		return []AgentStatus{}, nil
	}

	opResults := InstallAgents(env, dedup, false)
	statuses := make([]AgentStatus, 0, len(opResults))
	var firstErr error
	for _, r := range opResults {
		if r.Error != "" {
			if firstErr == nil {
				firstErr = errors.New(r.Error)
			}
			continue
		}
		statuses = append(statuses, r.Status)
	}
	return statuses, firstErr
}

// ConfigureAllAgents configures, updates, or migrates every detected (or previously
// configured/outdated/legacy) agent without creating directories for uninstalled agents.
func ConfigureAllAgents(env AgentEnv) ([]AgentStatus, error) {
	statuses := DetectAgents(env)
	var targets []string
	for _, st := range statuses {
		if st.Detected || st.Configured || st.Outdated || st.LegacyDetected || st.State == AgentStateConflict {
			targets = append(targets, st.ID)
		}
	}
	if len(targets) == 0 {
		return []AgentStatus{}, nil
	}
	return ConfigureAgents(env, targets)
}

// RestoreAgent cleanly removes only ReSSH / legacy ssh-continue managed SKILL.md and
// rule block/file for the specified agent, preserving user content, BOM, and CRLF/LF.
func RestoreAgent(env AgentEnv, id string) error {
	spec, ok := findAgentSpec(id)
	if !ok {
		return fmt.Errorf("unknown agent id %q", id)
	}
	res := UninstallAgents(env, []string{spec.id}, false)
	if len(res) > 0 && res[0].Error != "" {
		return errors.New(res[0].Error)
	}
	return nil
}

// RestoreAllAgents restores/uninstalls managed skills and rules across all 7 supported agents
// and returns their refreshed statuses.
func RestoreAllAgents(env AgentEnv) ([]AgentStatus, error) {
	ids := make([]string, 0, len(supportedAgents))
	for _, spec := range supportedAgents {
		ids = append(ids, spec.id)
	}
	opResults := UninstallAgents(env, ids, false)
	var firstErr error
	for _, r := range opResults {
		if r.Error != "" && firstErr == nil {
			firstErr = errors.New(r.Error)
		}
	}
	return DetectAgents(env), firstErr
}

// CheckWindowsCompat inspects ressh CLI availability, PATH reachability (for pwsh -NoProfile),
// local IPC multiplexing service liveness, PowerShell 7 $PROFILE shim state, and all 7 agents.
func CheckWindowsCompat(ctx context.Context, env AgentEnv) CompatReport {
	if ctx == nil {
		ctx = context.Background()
	}
	res, err := resolveAgentEnv(env)
	if err != nil {
		return CompatReport{
			PS7State: PS7NotInstalled,
			Agents:   DetectAgents(env),
		}
	}

	report := CompatReport{
		Endpoint:    res.endpoint,
		ProfilePath: res.profilePath,
		PS7State:    detectPS7ShimState(res.profilePath),
		Agents:      DetectAgents(env),
	}

	// 1. CLI & PATH detection (strictly distinguishing current process PATH vs Windows registry PATH,
	// while excluding GUI ReSSH.exe / os.Executable() on case-insensitive filesystems).
	report.PS5Found = findExecutable(res.agentLookPath, "powershell") != ""
	report.PS7Found = findExecutable(res.agentLookPath, "pwsh") != ""
	if res.allowOSLookPath {
		if !report.PS5Found {
			report.PS5Found = findExecutable(systemLookPath, "powershell") != ""
		}
		if !report.PS7Found {
			report.PS7Found = findExecutable(systemLookPath, "pwsh") != ""
		}
	}

	// Probe current process PATH and persisted registry PATH for ressh CLI.
	var procCLI string
	if res.hasCustomLook {
		procCLI = findCLIExecutable(res.lookPath, res.selfGUIExe)
	} else {
		procCLI = lookCLIInDirs(res.pathEnv, res.selfGUIExe)
	}
	if procCLI != "" {
		if res.hasCustomLook && res.pathEnv != "" {
			report.AvailableInProcess = dirInPathList(filepath.Dir(procCLI), res.pathEnv)
		} else {
			report.AvailableInProcess = true
		}
	} else if res.allowOSLookPath {
		if p := findCLIExecutable(systemLookPath, res.selfGUIExe); p != "" {
			procCLI = p
			report.AvailableInProcess = true
		}
	}

	var regCLI string
	if res.registryPathEnv != "" {
		regCLI = lookCLIInDirs(res.registryPathEnv, res.selfGUIExe)
		if regCLI != "" {
			report.RegisteredInPath = true
		}
	}

	// Select canonical CLIPath following strict priority:
	// 1) filepath.Join(execDir, "bin", "ressh.exe")
	// 2) execDir sibling (excluding GUI ReSSH.exe / selfGUIExe)
	// 3) %LOCALAPPDATA%\Programs\ReSSH\bin\ressh.exe
	// 4) process PATH / registry PATH
	var candidates []string
	candidates = append(candidates,
		procCLI,
		regCLI,
	)
	if res.execDir != "" {
		// Re-order with execDir/bin and execDir highest priority, then default bin dirs, then PATH.
		candidates = append([]string{
			findCLIBinaryInDir(filepath.Join(res.execDir, "bin"), res.selfGUIExe),
			findCLIBinaryInDir(res.execDir, res.selfGUIExe),
		}, append(func() []string {
			var defs []string
			for _, defDir := range candidateDefaultCLIBinDirs(res) {
				if !res.customHome && runtime.GOOS == "windows" {
					defs = append(defs, findCLIBinaryInDir(defDir, res.selfGUIExe))
				}
			}
			return defs
		}(), candidates...)...)
	} else {
		var defs []string
		if !res.customHome && runtime.GOOS == "windows" {
			for _, defDir := range candidateDefaultCLIBinDirs(res) {
				defs = append(defs, findCLIBinaryInDir(defDir, res.selfGUIExe))
			}
		}
		candidates = append(defs, candidates...)
	}

	for _, c := range candidates {
		if c != "" {
			report.CLIFound = true
			report.CLIPath = c
			break
		}
	}

	if report.CLIFound {
		if !report.AvailableInProcess && !res.hasCustomLook && dirInPathList(filepath.Dir(report.CLIPath), res.pathEnv) {
			report.AvailableInProcess = true
		}
		if !report.RegisteredInPath && res.registryPathEnv != "" && dirInPathList(filepath.Dir(report.CLIPath), res.registryPathEnv) {
			report.RegisteredInPath = true
		}
	}
	if res.registryPathEnv == "" && runtime.GOOS != "windows" && !res.hasCustomReg {
		report.RegisteredInPath = report.AvailableInProcess
	}
	report.CLIInPath = report.AvailableInProcess

	// 2. Multiplexing IPC service ping with short timeout.
	pingCtx, cancel := context.WithTimeout(ctx, defaultCompatPingTimeout)
	defer cancel()
	if env.PingFn != nil {
		if env.PingFn(pingCtx) == nil {
			report.ServiceOnline = true
			report.ProtocolVersion = ProtocolVersion
			report.ProtocolCompatible = true
		}
	} else {
		if info, perr := NewClient(res.endpoint).PingInfo(pingCtx); perr == nil {
			report.ServiceOnline = true
			report.ProtocolVersion = info.ProtocolVersion
			report.ServerVersion = info.Version
			report.ProtocolCompatible = info.ProtocolVersion >= ProtocolVersion &&
				info.HasCapability(CapStrictTarget) &&
				info.HasCapability(CapSafeCopy)
		}
	}

	return report
}

func findAgentSpec(id string) (agentSpec, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	for _, spec := range supportedAgents {
		if spec.id == norm {
			return spec, true
		}
	}
	return agentSpec{}, false
}

func detectSingleAgent(res resolvedAgentEnv, spec agentSpec, proc RunningAgentInfo, cliInfo resolvedCLIInfo) AgentStatus {
	skillPath := spec.skillPath(res)
	legacySkillPath := spec.legacySkillPath(res)
	rt := spec.ruleTarget(res)
	baseDir := ""
	if spec.baseDir != nil {
		baseDir = spec.baseDir(res)
	}

	detected := proc.Running
	if !detected {
		for _, d := range spec.detectDirs(res) {
			if isDir(d) {
				detected = true
				break
			}
		}
	}
	if !detected {
		for _, bin := range spec.binaries {
			if findExecutable(res.agentLookPath, bin) != "" {
				detected = true
				break
			}
		}
	}

	skillSt := inspectStandaloneManagedFile(skillPath, legacySkillPath, skills.SkillVersion, isConfirmedLegacySkillContent)
	var ruleSt AgentArtifactStatus
	switch rt.format {
	case ruleFrontmatterStandard, ruleFrontmatterEnabled:
		ruleSt = inspectStandaloneManagedFile(rt.path, rt.legacyPath, skills.RuleVersion, isConfirmedLegacyStandaloneRuleContent)
	case ruleMarkdownBlock:
		ruleSt = inspectSharedMarkdownRule(rt.path, skills.RuleVersion)
	}

	legacyDetected := skillSt.LegacyDetected || ruleSt.LegacyDetected
	hasManagedSkill := skillSt.State == ArtifactCurrent || skillSt.State == ArtifactOutdated
	hasManagedRule := ruleSt.State == ArtifactCurrent || ruleSt.State == ArtifactOutdated

	var (
		state          AgentConfigState
		configured     bool
		outdated       bool
		needsRestart   bool
		conflictReason string
		errStr         string
	)

	switch {
	case skillSt.State == ArtifactError || ruleSt.State == ArtifactError:
		state = AgentStateError
		if skillSt.Error != "" && ruleSt.Error != "" {
			errStr = skillSt.Error + "; " + ruleSt.Error
		} else if skillSt.Error != "" {
			errStr = skillSt.Error
		} else {
			errStr = ruleSt.Error
		}
		configured = hasManagedSkill || hasManagedRule

	case skillSt.State == ArtifactConflict || ruleSt.State == ArtifactConflict:
		state = AgentStateConflict
		var reasons []string
		if skillSt.ConflictReason != "" {
			reasons = append(reasons, skillSt.ConflictReason)
		}
		if ruleSt.ConflictReason != "" {
			reasons = append(reasons, ruleSt.ConflictReason)
		}
		conflictReason = strings.Join(reasons, "; ")
		configured = hasManagedSkill || hasManagedRule

	case skillSt.State == ArtifactMissing && ruleSt.State == ArtifactMissing:
		state = AgentStateNotConfigured
		configured = false
		outdated = false

	case skillSt.State == ArtifactMissing || ruleSt.State == ArtifactMissing:
		state = AgentStateIncomplete
		configured = true
		outdated = true

	case skillSt.State == ArtifactOutdated || ruleSt.State == ArtifactOutdated || legacyDetected:
		state = AgentStateOutdated
		configured = true
		outdated = true

	default:
		// Both Skill and Rule are ArtifactCurrent with zero leftover legacy artifacts.
		configured = true
		outdated = false
		if proc.Running && !cliInfo.inProcPath {
			needsRestart = true
			state = AgentStateNeedsRestart
		} else {
			state = AgentStateConfigured
		}
	}

	execPath := ""
	if proc.Running {
		execPath = strings.TrimSpace(proc.ExecPath)
	}

	return AgentStatus{
		ID:             spec.id,
		Name:           spec.name,
		Detected:       detected,
		Configured:     configured,
		Outdated:       outdated,
		Running:        proc.Running,
		CanRestart:     spec.canRestart,
		ExecPath:       execPath,
		SkillPath:      skillPath,
		RulePath:       rt.path,
		State:          state,
		NeedsRestart:   needsRestart,
		CLIAvailable:   cliInfo.available,
		CLIPath:        cliInfo.path,
		BaseDir:        baseDir,
		Rule:           ruleSt,
		Skill:          skillSt,
		ConflictReason: conflictReason,
		Error:          errStr,
		LegacyDetected: legacyDetected,
	}
}

func detectPS7ShimState(profilePath string) PS7ShimState {
	if strings.TrimSpace(profilePath) == "" {
		return PS7NotInstalled
	}
	raw, err := os.ReadFile(profilePath)
	if err != nil {
		return PS7NotInstalled
	}
	norm := normalizeLF(string(raw))
	startIdx := strings.Index(norm, ps7StartMarker)
	endIdx := strings.Index(norm, ps7EndMarker)
	if startIdx < 0 || endIdx <= startIdx {
		return PS7NotInstalled
	}
	installedBlock := strings.TrimSpace(norm[startIdx : endIdx+len(ps7EndMarker)])
	wantBlock := strings.TrimSpace(normalizeLF(PS7ShimSnippet()))
	if installedBlock == wantBlock {
		return PS7Installed
	}
	return PS7Outdated
}

func normalizeLF(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

func candidateDefaultCLIBinDirs(res resolvedAgentEnv) []string {
	var lad string
	if !res.customHome && runtime.GOOS == "windows" {
		lad = strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	}
	var homeForDefault string
	if res.homeDir != "" && (res.customHome || runtime.GOOS == "windows") {
		homeForDefault = res.homeDir
	}
	return defaultWindowsCLIBinDirs(lad, homeForDefault)
}

// defaultWindowsCLIBinDirs returns candidate default Windows per-user CLI bin
// directories (%LOCALAPPDATA%\Programs\ReSSH\bin).
func defaultWindowsCLIBinDirs(localAppData, homeDir string) []string {
	var dirs []string
	seen := make(map[string]struct{}, 2)
	addBase := func(base string) {
		base = strings.TrimSpace(base)
		if base == "" {
			return
		}
		p := filepath.Clean(filepath.Join(base, "Programs", windowsInstallDirPrimary, "bin"))
		key := strings.ToLower(p)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		dirs = append(dirs, p)
	}
	addBase(localAppData)
	if strings.TrimSpace(homeDir) != "" {
		addBase(filepath.Join(homeDir, "AppData", "Local"))
	}
	return dirs
}

// resolveDefaultWindowsCLIPath returns %LOCALAPPDATA%\Programs\ReSSH\bin\ressh.exe
// and whether that file currently exists on disk.
func resolveDefaultWindowsCLIPath(localAppData string) (path string, installed bool) {
	lad := strings.TrimSpace(localAppData)
	if lad == "" {
		return "", false
	}
	p := filepath.Join(lad, "Programs", windowsInstallDirPrimary, "bin", cliBinaryName+".exe")
	if fi, err := os.Stat(p); err == nil && !fi.IsDir() && !isExcludedGUIExecutable(p, "") {
		return p, true
	}
	return p, false
}

// actualDiskBaseName returns the exact case-preserved filename stored in the parent
// directory when readable, avoiding case-insensitive stat collisions between ReSSH.exe and ressh.exe.
func actualDiskBaseName(p string) string {
	base := filepath.Base(p)
	dir := filepath.Dir(p)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return base
	}
	for _, e := range entries {
		name := e.Name()
		if name == base {
			return name
		}
	}
	for _, e := range entries {
		name := e.Name()
		if strings.EqualFold(name, base) {
			return name
		}
	}
	return base
}

func isExactCLIBaseName(name string) bool {
	switch name {
	case cliBinaryName, cliBinaryName + ".exe", cliBinaryName + ".cmd", cliBinaryName + ".bat", cliBinaryName + ".com":
		return true
	default:
		return false
	}
}

func sameExecutableFile(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	if runtime.GOOS == "windows" && strings.EqualFold(ca, cb) {
		return true
	}
	ia, erra := os.Stat(ca)
	ib, errb := os.Stat(cb)
	if erra == nil && errb == nil && os.SameFile(ia, ib) {
		return true
	}
	return false
}

// isExcludedGUIExecutable rejects paths pointing to the running GUI executable
// (os.Executable() / SelfExePath) or mixed-case GUI binaries ("ReSSH.exe" / "ReSSH")
// on case-insensitive filesystems such as NTFS and APFS.
func isExcludedGUIExecutable(candidatePath, selfGUIExe string) bool {
	p := strings.TrimSpace(candidatePath)
	if p == "" {
		return true
	}
	if selfGUIExe != "" && sameExecutableFile(p, selfGUIExe) {
		return true
	}
	switch actualDiskBaseName(p) {
	case "ReSSH.exe", "ReSSH":
		return true
	default:
		return false
	}
}

func findCLIBinaryInDir(dir, selfGUIExe string) string {
	p := findInDir(dir, cliBinaryName)
	if p == "" || isExcludedGUIExecutable(p, selfGUIExe) {
		return ""
	}
	return p
}

func lookCLIInDirs(pathEnv, selfGUIExe string) string {
	if strings.TrimSpace(pathEnv) == "" {
		return ""
	}
	for _, dir := range splitPathEntries(pathEnv) {
		if p := findCLIBinaryInDir(dir, selfGUIExe); p != "" {
			return p
		}
	}
	return ""
}

func findCLIExecutable(lookPath func(string) (string, error), selfGUIExe string) string {
	p := findExecutable(lookPath, cliBinaryName)
	if p == "" || isExcludedGUIExecutable(p, selfGUIExe) {
		return ""
	}
	return p
}

func hasWindowsExecExt(lower string) bool {
	return strings.HasSuffix(lower, ".exe") ||
		strings.HasSuffix(lower, ".cmd") ||
		strings.HasSuffix(lower, ".bat") ||
		strings.HasSuffix(lower, ".com")
}

func findExecutable(lookPath func(string) (string, error), name string) string {
	if lookPath == nil || name == "" {
		return ""
	}
	if p, err := lookPath(name); err == nil && p != "" {
		return p
	}
	if !hasWindowsExecExt(strings.ToLower(name)) {
		for _, ext := range []string{".exe", ".cmd", ".bat", ".com"} {
			if p, err := lookPath(name + ext); err == nil && p != "" {
				return p
			}
		}
	}
	return ""
}

func lookPathInDirs(file, pathEnv string) (string, error) {
	if file == "" || pathEnv == "" {
		return "", os.ErrNotExist
	}
	for _, dir := range splitPathEntries(pathEnv) {
		if p := findInDir(dir, file); p != "" {
			return p, nil
		}
	}
	return "", os.ErrNotExist
}

func findInDir(dir, name string) string {
	dir = cleanPathEntryMode(dir, runtime.GOOS == "windows")
	if dir == "" || name == "" {
		return ""
	}
	lower := strings.ToLower(name)
	var candidates []string
	if hasWindowsExecExt(lower) {
		candidates = []string{name}
	} else if runtime.GOOS == "windows" {
		candidates = []string{name + ".exe", name + ".cmd", name + ".bat", name + ".com", name}
	} else {
		candidates = []string{name, name + ".exe", name + ".cmd", name + ".bat", name + ".com"}
	}

	for _, cand := range candidates {
		full := filepath.Join(dir, cand)
		info, err := os.Stat(full)
		if err != nil && runtime.GOOS == "windows" {
			// Fall back to Lstat for WindowsApps App Execution Alias reparse points.
			info, err = os.Lstat(full)
		}
		if err != nil || info.IsDir() {
			continue
		}
		candLower := strings.ToLower(cand)
		if runtime.GOOS == "windows" || hasWindowsExecExt(candLower) || info.Mode()&0o111 != 0 {
			return full
		}
	}
	return ""
}

func dirInPathList(targetDir, pathEnv string) bool {
	winMode := runtime.GOOS == "windows"
	cleanTarget := cleanPathEntryMode(targetDir, winMode)
	if cleanTarget == "" || strings.TrimSpace(pathEnv) == "" {
		return false
	}
	entries := splitPathEntriesMode(pathEnv, winMode)
	if len(entries) == 0 {
		return false
	}
	for _, entry := range entries {
		if entry == cleanTarget || strings.EqualFold(entry, cleanTarget) {
			return true
		}
	}

	// Fallback matching for 8.3 short paths (e.g. PROGRA~1), Windows junctions,
	// and symbolic links via EvalSymlinks and os.Stat + os.SameFile.
	evalTarget, evalTargetErr := filepath.EvalSymlinks(cleanTarget)
	if evalTargetErr == nil {
		evalTarget = cleanPathEntryMode(evalTarget, winMode)
	}
	targetInfo, statTargetErr := os.Stat(cleanTarget)
	hasTargetDir := statTargetErr == nil && targetInfo.IsDir()

	for _, entry := range entries {
		if hasTargetDir {
			if entryInfo, err := os.Stat(entry); err == nil && entryInfo.IsDir() && os.SameFile(targetInfo, entryInfo) {
				return true
			}
		}
		if evalEntry, err := filepath.EvalSymlinks(entry); err == nil {
			evalEntry = cleanPathEntryMode(evalEntry, winMode)
			if evalEntry == cleanTarget || strings.EqualFold(evalEntry, cleanTarget) {
				return true
			}
			if evalTargetErr == nil && (evalEntry == evalTarget || strings.EqualFold(evalEntry, evalTarget)) {
				return true
			}
		}
	}
	return false
}

// splitPathEntries splits a PATH string by the OS path list separator without allowing
// an unclosed double quote in one entry to swallow subsequent entries, then cleans
// surrounding quotes, whitespace, and trailing slashes and deduplicates entries.
func splitPathEntries(raw string) []string {
	return splitPathEntriesMode(raw, runtime.GOOS == "windows")
}

func splitPathEntriesMode(raw string, winMode bool) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	sep := ":"
	if winMode {
		sep = ";"
	}
	parts := strings.Split(raw, sep)
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		cleaned := cleanPathEntryMode(part, winMode)
		if cleaned == "" {
			continue
		}
		key := cleaned
		if winMode {
			key = strings.ToLower(cleaned)
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, cleaned)
	}
	return out
}

func cleanPathEntryMode(seg string, winMode bool) string {
	s := strings.TrimSpace(seg)
	if winMode {
		s = strings.ReplaceAll(s, `"`, "")
	}
	for s != "" {
		next := strings.TrimSpace(s)
		next = strings.Trim(next, `"`)
		if len(next) >= 2 && strings.HasPrefix(next, "'") && strings.HasSuffix(next, "'") {
			next = next[1 : len(next)-1]
		}
		next = strings.TrimSpace(next)
		if next == s {
			break
		}
		s = next
	}
	if s == "" {
		return ""
	}
	if !winMode {
		return filepath.Clean(s)
	}

	s = strings.ReplaceAll(s, "/", `\`)
	isUNC := strings.HasPrefix(s, `\\`)
	prefix := ""
	rest := s
	if isUNC {
		prefix = `\\`
		rest = strings.TrimLeft(s[2:], `\`)
	}
	for strings.Contains(rest, `\\`) {
		rest = strings.ReplaceAll(rest, `\\`, `\`)
	}
	s = prefix + rest

	if len(s) == 2 && isWindowsDriveLetter(s[0]) && s[1] == ':' {
		return s
	}
	if len(s) == 3 && isWindowsDriveLetter(s[0]) && s[1] == ':' && s[2] == '\\' {
		return s
	}
	if s == `\\` || s == `\` {
		return s
	}
	s = strings.TrimRight(s, `\`)
	if len(s) == 2 && isWindowsDriveLetter(s[0]) && s[1] == ':' {
		return s + `\`
	}
	if s == "" && isUNC {
		return `\\`
	}
	return s
}

func isWindowsDriveLetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// mergeWindowsEnvMap builds an uppercase-keyed environment lookup map combining
// HKLM machine variables, current process os.Environ(), and HKCU user variables.
func mergeWindowsEnvMap(processEnviron []string, hklmVars, hkcuVars map[string]string) map[string]string {
	envUpper := make(map[string]string, len(processEnviron)+len(hklmVars)+len(hkcuVars))
	for k, v := range hklmVars {
		k = strings.TrimSpace(k)
		if k == "" || strings.EqualFold(k, "Path") || strings.TrimSpace(v) == "" {
			continue
		}
		envUpper[strings.ToUpper(k)] = v
	}
	for _, kv := range processEnviron {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(kv[:idx])
		v := kv[idx+1:]
		if k == "" {
			continue
		}
		envUpper[strings.ToUpper(k)] = v
	}
	for k, v := range hkcuVars {
		k = strings.TrimSpace(k)
		if k == "" || strings.EqualFold(k, "Path") || strings.TrimSpace(v) == "" {
			continue
		}
		envUpper[strings.ToUpper(k)] = v
	}
	return envUpper
}

// expandWindowsEnvVars expands %VAR% references case-insensitively for up to maxRounds
// rounds to resolve nested user/system environment variables.
func expandWindowsEnvVars(s string, envUpper map[string]string, maxRounds int) string {
	if maxRounds <= 0 {
		maxRounds = 3
	}
	cur := s
	for round := 0; round < maxRounds; round++ {
		if !strings.Contains(cur, "%") || len(envUpper) == 0 {
			break
		}
		next, changed := expandWindowsEnvVarsOnce(cur, envUpper)
		cur = next
		if !changed {
			break
		}
	}
	return cur
}

func expandWindowsEnvVarsOnce(s string, envUpper map[string]string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); {
		if s[i] != '%' {
			b.WriteByte(s[i])
			i++
			continue
		}
		end := strings.IndexByte(s[i+1:], '%')
		if end < 0 {
			b.WriteString(s[i:])
			break
		}
		j := i + 1 + end
		name := s[i+1 : j]
		if name == "" || strings.ContainsAny(name, `\/;"`+"\r\n\x00") {
			// Stray '%' (e.g. directory named "100%"); advance past only this '%'.
			b.WriteByte('%')
			i++
			continue
		}
		if val, ok := envUpper[strings.ToUpper(name)]; ok {
			b.WriteString(val)
			changed = true
		} else {
			b.WriteString(s[i : j+1])
		}
		i = j + 1
	}
	return b.String(), changed
}

// buildWindowsSystemPath splits process, HKCU, and HKLM PATH strings independently,
// performs multi-round %VAR% expansion on each entry, cleans quotes/slashes, and
// deduplicates entries case-insensitively.
func buildWindowsSystemPath(
	processPath string,
	hkcuPath string,
	hklmPath string,
	envUpper map[string]string,
	osExpand func(string) string,
) string {
	var merged []string
	seen := make(map[string]struct{})

	for _, source := range []string{processPath, hkcuPath, hklmPath} {
		if strings.TrimSpace(source) == "" {
			continue
		}
		for _, rawSeg := range strings.Split(source, ";") {
			if strings.TrimSpace(rawSeg) == "" {
				continue
			}
			expanded := expandWindowsEnvVars(rawSeg, envUpper, 3)
			if osExpand != nil && strings.Contains(expanded, "%") {
				if osExp := strings.TrimSpace(osExpand(expanded)); osExp != "" {
					expanded = osExp
				}
			}
			for _, entry := range splitPathEntriesMode(expanded, true) {
				key := strings.ToLower(entry)
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				merged = append(merged, entry)
			}
		}
	}
	return strings.Join(merged, ";")
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}

	tmp, err := os.CreateTemp(dir, ".sshc-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(perm); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}
