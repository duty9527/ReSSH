package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"ssh-continue/internal/ipc"
	"ssh-continue/skills"
)

// newAgentEnvFunc allows unit tests to inject a t.TempDir()-isolated ipc.AgentEnv
// so `ressh agent ...` CLI tests never touch the host's real $HOME or processes.
var newAgentEnvFunc = func(endpoint string) ipc.AgentEnv {
	return ipc.AgentEnv{Endpoint: endpoint}
}

type agentListJSONOutput struct {
	ProtocolVersion int               `json:"protocol_version"`
	RuleVersion     string            `json:"rule_version"`
	SkillVersion    string            `json:"skill_version"`
	Agents          []ipc.AgentStatus `json:"agents"`
}

type agentOpsJSONOutput struct {
	ProtocolVersion int                 `json:"protocol_version"`
	RuleVersion     string              `json:"rule_version"`
	SkillVersion    string              `json:"skill_version"`
	Action          string              `json:"action"`
	DryRun          bool                `json:"dry_run"`
	OK              bool                `json:"ok"`
	Results         []ipc.AgentOpResult `json:"results"`
}

func printAgentUsage(w io.Writer) {
	_, _ = io.WriteString(w, `Usage:
  ressh agent list [--json]
  ressh agent status [--json] [<agent>...|--all]
  ressh agent install [--dry-run] [--json] [<agent>...|--all]
  ressh agent update [--dry-run] [--json] [<agent>...|--all]
  ressh agent uninstall [--dry-run] [--json] [<agent>...|--all]
  ressh agent rule [--format raw|codex|claude|antigravity|cursor|workbuddy|trae|qoder]
  ressh agent skill
  ressh agent doctor [--json] [--profile <path>] [--timeout <dur>]

Supported agents:
  codex, claude, antigravity, cursor, workbuddy, trae, qoder
`)
}

func runAgent(ctx context.Context, endpoint string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printAgentUsage(stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		printAgentUsage(stdout)
		return 0
	case "list":
		return runAgentList(endpoint, args[1:], stdout, stderr)
	case "status":
		return runAgentStatus(endpoint, args[1:], stdout, stderr)
	case "install":
		return runAgentMutate(endpoint, "install", args[1:], stdout, stderr)
	case "update":
		return runAgentMutate(endpoint, "update", args[1:], stdout, stderr)
	case "uninstall":
		return runAgentMutate(endpoint, "uninstall", args[1:], stdout, stderr)
	case "rule":
		return runAgentRule(args[1:], stdout, stderr)
	case "skill":
		return runAgentSkill(args[1:], stdout, stderr)
	case "doctor":
		return runAgentDoctor(ctx, endpoint, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "ressh agent: unknown subcommand %q\n", args[0])
		printAgentUsage(stderr)
		return 2
	}
}

func runAgentList(endpoint string, args []string, stdout, stderr io.Writer) int {
	jsonOut := false
	for _, a := range args {
		if a == "--json" {
			jsonOut = true
			continue
		}
		return emitSimpleError(jsonOut, stdout, stderr, "ressh agent list", &ipc.CodedError{
			Kind:    ipc.ErrInvalidArgs,
			Code:    2,
			Message: fmt.Sprintf("unknown flag %q", a),
		})
	}

	env := newAgentEnvFunc(endpoint)
	statuses := ipc.DetectAgents(env)
	if jsonOut {
		writeJSON(stdout, agentListJSONOutput{
			ProtocolVersion: ipc.ProtocolVersion,
			RuleVersion:     skills.RuleVersion,
			SkillVersion:    skills.SkillVersion,
			Agents:          statuses,
		})
		return 0
	}

	for _, st := range statuses {
		fmt.Fprintf(stdout, "%-12s %-14s detected=%-5v state=%-14s running=%-5v legacy=%-5v\n",
			st.ID, st.Name, st.Detected, st.State, st.Running, st.LegacyDetected)
	}
	return 0
}

type parsedAgentTargetArgs struct {
	jsonOut bool
	dryRun  bool
	all     bool
	ids     []string
}

func parseAgentTargetFlags(args []string, allowDryRun bool) (parsedAgentTargetArgs, error) {
	var p parsedAgentTargetArgs
	endOfOpts := false
	for _, a := range args {
		if !endOfOpts && a == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "-") {
			switch {
			case a == "--json":
				p.jsonOut = true
			case a == "--all":
				p.all = true
			case allowDryRun && a == "--dry-run":
				p.dryRun = true
			default:
				return p, fmt.Errorf("unknown flag %q", a)
			}
			continue
		}
		p.ids = append(p.ids, a)
	}
	if p.all && len(p.ids) > 0 {
		return p, fmt.Errorf("cannot combine --all with explicit agent names (%s)", strings.Join(p.ids, ", "))
	}
	return p, nil
}

func validateKnownAgentIDs(allStatuses []ipc.AgentStatus, ids []string) ([]string, error) {
	known := make(map[string]string, len(allStatuses))
	for _, st := range allStatuses {
		known[strings.ToLower(st.ID)] = st.ID
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		norm := strings.ToLower(strings.TrimSpace(raw))
		canonical, ok := known[norm]
		if !ok {
			return nil, fmt.Errorf("unknown agent %q (supported: codex, claude, antigravity, cursor, workbuddy, trae, qoder)", raw)
		}
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}

func runAgentStatus(endpoint string, args []string, stdout, stderr io.Writer) int {
	jsonHint := slicesContains(args, "--json")
	parsed, err := parseAgentTargetFlags(args, false)
	if err != nil {
		return emitSimpleError(jsonHint, stdout, stderr, "ressh agent status", &ipc.CodedError{
			Kind:    ipc.ErrInvalidArgs,
			Code:    2,
			Message: err.Error(),
		})
	}

	env := newAgentEnvFunc(endpoint)
	allStatuses := ipc.DetectAgents(env)

	selected := allStatuses
	if len(parsed.ids) > 0 {
		validIDs, verr := validateKnownAgentIDs(allStatuses, parsed.ids)
		if verr != nil {
			return emitSimpleError(parsed.jsonOut, stdout, stderr, "ressh agent status", &ipc.CodedError{
				Kind:    ipc.ErrInvalidArgs,
				Code:    2,
				Message: verr.Error(),
			})
		}
		byID := make(map[string]ipc.AgentStatus, len(allStatuses))
		for _, st := range allStatuses {
			byID[st.ID] = st
		}
		selected = make([]ipc.AgentStatus, 0, len(validIDs))
		for _, id := range validIDs {
			selected = append(selected, byID[id])
		}
	}

	if parsed.jsonOut {
		writeJSON(stdout, agentListJSONOutput{
			ProtocolVersion: ipc.ProtocolVersion,
			RuleVersion:     skills.RuleVersion,
			SkillVersion:    skills.SkillVersion,
			Agents:          selected,
		})
		return 0
	}

	for _, st := range selected {
		fmt.Fprintf(stdout, "%s (%s): state=%s detected=%v running=%v needs_restart=%v cli_available=%v\n",
			st.Name, st.ID, st.State, st.Detected, st.Running, st.NeedsRestart, st.CLIAvailable)
		fmt.Fprintf(stdout, "  rule:  state=%-8s version=%s target=%s path=%s\n",
			st.Rule.State, dashIfEmpty(st.Rule.Version), st.Rule.TargetVersion, st.Rule.Path)
		fmt.Fprintf(stdout, "  skill: state=%-8s version=%s target=%s path=%s\n",
			st.Skill.State, dashIfEmpty(st.Skill.Version), st.Skill.TargetVersion, st.Skill.Path)
		if st.ConflictReason != "" {
			fmt.Fprintf(stdout, "  conflict: %s\n", st.ConflictReason)
		}
		if st.Error != "" {
			fmt.Fprintf(stdout, "  error:    %s\n", st.Error)
		}
	}
	return 0
}

func runAgentMutate(endpoint, mode string, args []string, stdout, stderr io.Writer) int {
	prefix := "ressh agent " + mode
	jsonHint := slicesContains(args, "--json")
	parsed, err := parseAgentTargetFlags(args, true)
	if err != nil {
		return emitSimpleError(jsonHint, stdout, stderr, prefix, &ipc.CodedError{
			Kind:    ipc.ErrInvalidArgs,
			Code:    2,
			Message: err.Error(),
		})
	}

	env := newAgentEnvFunc(endpoint)
	allStatuses := ipc.DetectAgents(env)

	var targetIDs []string
	if len(parsed.ids) > 0 {
		validIDs, verr := validateKnownAgentIDs(allStatuses, parsed.ids)
		if verr != nil {
			return emitSimpleError(parsed.jsonOut, stdout, stderr, prefix, &ipc.CodedError{
				Kind:    ipc.ErrInvalidArgs,
				Code:    2,
				Message: verr.Error(),
			})
		}
		targetIDs = validIDs
	} else {
		for _, st := range allStatuses {
			switch mode {
			case "install":
				if st.Detected || st.Configured || st.Outdated || st.LegacyDetected ||
					st.State == ipc.AgentStateConflict || st.State == ipc.AgentStateIncomplete || st.State == ipc.AgentStateError {
					targetIDs = append(targetIDs, st.ID)
				}
			case "update":
				if st.Configured || st.Outdated || st.LegacyDetected ||
					st.State == ipc.AgentStateConflict || st.State == ipc.AgentStateIncomplete || st.State == ipc.AgentStateError {
					targetIDs = append(targetIDs, st.ID)
				}
			case "uninstall":
				if st.State != ipc.AgentStateNotConfigured || st.LegacyDetected {
					targetIDs = append(targetIDs, st.ID)
				}
			}
		}
	}

	var results []ipc.AgentOpResult
	switch mode {
	case "install":
		results = ipc.InstallAgents(env, targetIDs, parsed.dryRun)
	case "update":
		results = ipc.UpdateAgents(env, targetIDs, parsed.dryRun)
	case "uninstall":
		results = ipc.UninstallAgents(env, targetIDs, parsed.dryRun)
	}

	allOK := true
	for _, r := range results {
		if r.Error != "" {
			allOK = false
			break
		}
	}

	if parsed.jsonOut {
		writeJSON(stdout, agentOpsJSONOutput{
			ProtocolVersion: ipc.ProtocolVersion,
			RuleVersion:     skills.RuleVersion,
			SkillVersion:    skills.SkillVersion,
			Action:          mode,
			DryRun:          parsed.dryRun,
			OK:              allOK,
			Results:         results,
		})
	} else {
		if len(results) == 0 {
			fmt.Fprintf(stdout, "%s: no matching agents to %s\n", prefix, mode)
		}
		for _, r := range results {
			if r.Error != "" {
				fmt.Fprintf(stderr, "%s [%s]: error: %s\n", prefix, r.ID, r.Error)
				continue
			}
			tag := r.Action
			if r.DryRun {
				tag = "dry-run:" + tag
			}
			fmt.Fprintf(stdout, "%-12s action=%-16s changed=%-5v state=%s\n", r.ID, tag, r.Changed, r.Status.State)
			for _, step := range r.Planned {
				fmt.Fprintf(stdout, "  - %s\n", step)
			}
		}
	}

	if !allOK {
		return 1
	}
	return 0
}

func runAgentRule(args []string, stdout, stderr io.Writer) int {
	format := "raw"
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--format":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "ressh agent rule: --format requires a value")
				return 2
			}
			i++
			format = args[i]
		case strings.HasPrefix(args[i], "--format="):
			format = strings.TrimPrefix(args[i], "--format=")
		default:
			fmt.Fprintf(stderr, "ressh agent rule: unknown flag %q\n", args[i])
			return 2
		}
	}

	rendered, err := ipc.FormatAgentRule(format)
	if err != nil {
		fmt.Fprintf(stderr, "ressh agent rule: %v\n", err)
		return 2
	}
	_, _ = io.WriteString(stdout, rendered)
	return 0
}

func runAgentSkill(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		fmt.Fprintf(stderr, "ressh agent skill: unexpected argument %q\n", args[0])
		return 2
	}
	_, _ = io.WriteString(stdout, ipc.AISkillContent())
	return 0
}

func runAgentDoctor(ctx context.Context, endpoint string, args []string, stdout, stderr io.Writer) int {
	jsonOut := false
	profilePath := ""
	var timeout time.Duration

	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--json":
			jsonOut = true
		case args[i] == "--profile":
			if i+1 >= len(args) {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh agent doctor", &ipc.CodedError{
					Kind:    ipc.ErrInvalidArgs,
					Code:    2,
					Message: "--profile requires a path",
				})
			}
			i++
			profilePath = args[i]
		case strings.HasPrefix(args[i], "--profile="):
			profilePath = strings.TrimPrefix(args[i], "--profile=")
		case args[i] == "--timeout":
			if i+1 >= len(args) {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh agent doctor", &ipc.CodedError{
					Kind:    ipc.ErrInvalidArgs,
					Code:    2,
					Message: "--timeout requires a duration",
				})
			}
			i++
			d, err := parsePositiveTimeout(args[i])
			if err != nil {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh agent doctor", &ipc.CodedError{
					Kind:    ipc.ErrInvalidArgs,
					Code:    2,
					Message: err.Error(),
				})
			}
			timeout = d
		case strings.HasPrefix(args[i], "--timeout="):
			d, err := parsePositiveTimeout(strings.TrimPrefix(args[i], "--timeout="))
			if err != nil {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh agent doctor", &ipc.CodedError{
					Kind:    ipc.ErrInvalidArgs,
					Code:    2,
					Message: err.Error(),
				})
			}
			timeout = d
		default:
			return emitSimpleError(jsonOut, stdout, stderr, "ressh agent doctor", &ipc.CodedError{
				Kind:    ipc.ErrInvalidArgs,
				Code:    2,
				Message: fmt.Sprintf("unknown flag %q", args[i]),
			})
		}
	}

	opCtx, cancel := withOptionalTimeout(ctx, timeout)
	defer cancel()

	env := newAgentEnvFunc(endpoint)
	rep := ipc.RunAgentDoctor(opCtx, ipc.DoctorOptions{
		CLIVersion:  buildVersion,
		CLICommit:   buildCommit,
		CLIBuild:    buildTime,
		Endpoint:    endpoint,
		ProfilePath: profilePath,
		AgentEnv:    env,
	})

	if jsonOut {
		writeJSON(stdout, rep)
	} else {
		printDoctorText(stdout, rep.DoctorReport)
		fmt.Fprintf(stdout, "  Catalogs:   rule=v%s skill=v%s\n", rep.RuleVersion, rep.SkillVersion)
		fmt.Fprintf(stdout, "  Summary:    detected=%d configured=%d outdated=%d incomplete=%d needs_restart=%d conflict=%d error=%d legacy=%d\n",
			rep.Summary.Detected, rep.Summary.Configured, rep.Summary.Outdated, rep.Summary.Incomplete,
			rep.Summary.NeedsRestart, rep.Summary.Conflict, rep.Summary.Error, rep.Summary.LegacyDetected)
		for _, sug := range rep.Suggestions {
			fmt.Fprintf(stdout, "  Suggest:    %s\n", sug)
		}
	}

	if rep.ErrorKind == ipc.ErrVersionIncompatible {
		return 3
	}
	if !rep.Ready || rep.Summary.Conflict > 0 || rep.Summary.Error > 0 {
		return 1
	}
	return 0
}

func slicesContains(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
