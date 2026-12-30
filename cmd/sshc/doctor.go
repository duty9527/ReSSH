package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
)

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

type listJSONOutput struct {
	ProtocolVersion int               `json:"protocol_version"`
	Ready           bool              `json:"ready"`
	ErrorKind       ipc.ErrorKind     `json:"error_kind"`
	Retryable       bool              `json:"retryable"`
	NextAction      string            `json:"next_action"`
	Endpoint        string            `json:"endpoint,omitempty"`
	Hosts           []core.ConnStatus `json:"hosts"`
	Error           string            `json:"error,omitempty"`
}

func runList(ctx context.Context, endpoint string, args []string, stdout, stderr io.Writer) int {
	jsonOut := false
	var timeout time.Duration
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--json":
			jsonOut = true
		case args[i] == "--timeout":
			if i+1 >= len(args) {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh ls", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: "--timeout requires a duration"})
			}
			i++
			d, err := parsePositiveTimeout(args[i])
			if err != nil {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh ls", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: err.Error()})
			}
			timeout = d
		case strings.HasPrefix(args[i], "--timeout="):
			d, err := parsePositiveTimeout(strings.TrimPrefix(args[i], "--timeout="))
			if err != nil {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh ls", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: err.Error()})
			}
			timeout = d
		default:
			return emitSimpleError(jsonOut, stdout, stderr, "ressh ls", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("unknown flag %q", args[i])})
		}
	}

	opCtx, cancel := withOptionalTimeout(ctx, timeout)
	defer cancel()

	ep := endpoint
	if ep == "" {
		ep = ipc.DefaultEndpoint()
	}

	client := ipc.NewClient(endpoint)
	hosts, err := client.List(opCtx)
	if err != nil {
		ce := ipc.ClassifyError(err)
		if jsonOut {
			writeJSON(stdout, listJSONOutput{
				ProtocolVersion: ipc.ProtocolVersion,
				Ready:           false,
				ErrorKind:       ce.Kind,
				Retryable:       ce.Retryable,
				NextAction:      ce.Hint,
				Endpoint:        ep,
				Hosts:           []core.ConnStatus{},
				Error:           ce.Error(),
			})
		} else {
			fmt.Fprintf(stderr, "ressh ls: %v\n", err)
		}
		return 1
	}

	if jsonOut {
		if hosts == nil {
			hosts = []core.ConnStatus{}
		}
		next := "运行 ressh status --json <alias> 检查目标会话"
		if len(hosts) == 0 {
			next = "当前无已连接主机，请在 ReSSH 托盘打开主机开关"
		}
		writeJSON(stdout, listJSONOutput{
			ProtocolVersion: ipc.ProtocolVersion,
			Ready:           true,
			ErrorKind:       ipc.ErrNone,
			Retryable:       false,
			NextAction:      next,
			Endpoint:        ep,
			Hosts:           hosts,
		})
		return 0
	}

	for _, h := range hosts {
		ts := ""
		if !h.ConnectedAt.IsZero() {
			ts = h.ConnectedAt.Local().Format(time.RFC3339)
		}
		fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", h.Alias, h.State, h.Backend, ts)
	}
	return 0
}

type statusJSONOutput struct {
	ProtocolVersion int            `json:"protocol_version"`
	Ready           bool           `json:"ready"`
	ErrorKind       ipc.ErrorKind  `json:"error_kind"`
	Retryable       bool           `json:"retryable"`
	NextAction      string         `json:"next_action"`
	Host            string         `json:"host,omitempty"`
	Alias           string         `json:"alias,omitempty"`
	State           core.ConnState `json:"state,omitempty"`
	Backend         string         `json:"backend,omitempty"`
	HostName        string         `json:"hostname,omitempty"`
	User            string         `json:"user,omitempty"`
	Port            int            `json:"port,omitempty"`
	ProxyJump       string         `json:"proxy_jump,omitempty"`
	Candidates      []string       `json:"candidates,omitempty"`
	Error           string         `json:"error,omitempty"`
}

func runStatus(ctx context.Context, endpoint string, args []string, stdout, stderr io.Writer) int {
	var (
		jsonOut   bool
		flags     targetFlagState
		rawHost   string
		endOfOpts bool
	)

	failUsage := func(err error) int {
		ce := ipc.ClassifyError(err)
		if ce.Code == 0 {
			ce.Code = 2
		}
		if jsonOut {
			writeJSON(stdout, statusJSONOutput{
				ProtocolVersion: ipc.ProtocolVersion,
				Ready:           false,
				ErrorKind:       ce.Kind,
				Retryable:       ce.Retryable,
				NextAction:      ce.Hint,
				Host:            rawHost,
				Error:           ce.Error(),
			})
		} else {
			fmt.Fprintf(stderr, "ressh status: %v\n", err)
		}
		return ce.Code
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfOpts && a == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "--") {
			if consumed, handled, err := flags.parseLong(args, i); handled {
				if err != nil {
					return failUsage(err)
				}
				i += consumed - 1
				continue
			}
			if a == "--json" {
				jsonOut = true
				continue
			}
			return failUsage(fmt.Errorf("unsupported flag %q", a))
		}
		if !endOfOpts && strings.HasPrefix(a, "-") && len(a) > 1 {
			rest := a[1:]
			for j := 0; j < len(rest); j++ {
				ch := rest[j]
				if consumedRest, handled, err := flags.parseShort(ch, rest[j+1:], args, &i, false); handled {
					if err != nil {
						return failUsage(err)
					}
					if consumedRest {
						break
					}
					continue
				}
				switch ch {
				case 'T', 't', 'q':
				default:
					return failUsage(fmt.Errorf("unsupported flag -%c", ch))
				}
			}
			continue
		}
		if rawHost != "" {
			return failUsage(errors.New("usage: ressh status [--json] [-l user] [-p port] [-J jump] [-o opt] <host>"))
		}
		rawHost = a
	}

	if rawHost == "" {
		return failUsage(errors.New("usage: ressh status [--json] [-l user] [-p port] [-J jump] [-o opt] <host>"))
	}

	target, _, err := ipc.ParseTargetSpec(flags.toTargetInput(rawHost))
	if err != nil {
		return failUsage(err)
	}

	opCtx, cancel := withOptionalTimeout(ctx, flags.Timeout)
	defer cancel()

	client := ipc.NewClient(endpoint)
	st, err := client.StatusTarget(opCtx, target)
	if err != nil {
		ce := ipc.ClassifyError(err)
		code := ce.Code
		if code == 0 {
			code = 1
		}
		if jsonOut {
			writeJSON(stdout, statusJSONOutput{
				ProtocolVersion: ipc.ProtocolVersion,
				Ready:           false,
				ErrorKind:       ce.Kind,
				Retryable:       ce.Retryable,
				NextAction:      ce.Hint,
				Host:            rawHost,
				Candidates:      ce.Candidates,
				Error:           ce.Error(),
			})
		} else if code == 2 || code == 3 || ce.Kind == ipc.ErrPermissionDenied {
			fmt.Fprintf(stderr, "ressh status: %v\n", ce.Error())
		}
		return code
	}

	if st.State == core.StateConnected {
		if jsonOut {
			writeJSON(stdout, statusJSONOutput{
				ProtocolVersion: ipc.ProtocolVersion,
				Ready:           true,
				ErrorKind:       ipc.ErrNone,
				Retryable:       false,
				NextAction:      "",
				Host:            rawHost,
				Alias:           st.Alias,
				State:           st.State,
				Backend:         st.Backend,
				HostName:        st.HostName,
				User:            st.User,
				Port:            st.Port,
				ProxyJump:       st.ProxyJump,
			})
		}
		return 0
	}

	if jsonOut {
		writeJSON(stdout, statusJSONOutput{
			ProtocolVersion: ipc.ProtocolVersion,
			Ready:           false,
			ErrorKind:       ipc.ErrNotConnected,
			Retryable:       false,
			NextAction:      "请在 ReSSH 托盘打开该主机的连接开关后再继续",
			Host:            rawHost,
			Alias:           st.Alias,
			State:           st.State,
			Backend:         st.Backend,
		})
	}
	return 1
}

func runDoctor(ctx context.Context, endpoint string, args []string, stdout, stderr io.Writer) int {
	jsonOut := false
	profilePath := ""
	var timeout time.Duration

	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--json":
			jsonOut = true
		case args[i] == "--profile":
			if i+1 >= len(args) {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh doctor", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: "--profile requires a path"})
			}
			i++
			profilePath = args[i]
		case strings.HasPrefix(args[i], "--profile="):
			profilePath = strings.TrimPrefix(args[i], "--profile=")
		case args[i] == "--timeout":
			if i+1 >= len(args) {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh doctor", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: "--timeout requires a duration"})
			}
			i++
			d, err := parsePositiveTimeout(args[i])
			if err != nil {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh doctor", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: err.Error()})
			}
			timeout = d
		case strings.HasPrefix(args[i], "--timeout="):
			d, err := parsePositiveTimeout(strings.TrimPrefix(args[i], "--timeout="))
			if err != nil {
				return emitSimpleError(jsonOut, stdout, stderr, "ressh doctor", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: err.Error()})
			}
			timeout = d
		default:
			return emitSimpleError(jsonOut, stdout, stderr, "ressh doctor", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("unknown flag %q", args[i])})
		}
	}

	opCtx, cancel := withOptionalTimeout(ctx, timeout)
	defer cancel()

	rep := ipc.RunDoctor(opCtx, ipc.DoctorOptions{
		CLIVersion:  buildVersion,
		CLICommit:   buildCommit,
		CLIBuild:    buildTime,
		Endpoint:    endpoint,
		ProfilePath: profilePath,
	})

	if jsonOut {
		writeJSON(stdout, rep)
	} else {
		printDoctorText(stdout, rep)
	}

	if rep.Ready {
		return 0
	}
	if rep.ErrorKind == ipc.ErrVersionIncompatible {
		return 3
	}
	return 1
}

func printDoctorText(w io.Writer, rep ipc.DoctorReport) {
	fmt.Fprintf(w, "ReSSH Doctor (protocol v%d)\n", rep.ProtocolVersion)
	fmt.Fprintf(w, "  User:       %s (%s/%s)\n", rep.User, rep.OS, rep.Arch)
	fmt.Fprintf(w, "  CLI:        %s (version=%s commit=%s installed=%v available_in_process=%v registered_in_path=%v)\n",
		rep.CLI.Path, rep.CLI.Version, rep.CLI.Commit, rep.CLI.Installed, rep.CLI.AvailableInProcess, rep.CLI.RegisteredInPath)
	if rep.CLI.DefaultInstallPath != "" {
		fmt.Fprintf(w, "  DefaultCLI: %s (exists=%v)\n", rep.CLI.DefaultInstallPath, rep.CLI.DefaultInstalled)
	}
	if rep.Service.Online {
		fmt.Fprintf(w, "  Service:    online endpoint=%s server=%s(%s) protocol=v%d compatible=%v\n",
			rep.Service.Endpoint, rep.Service.ServerVersion, rep.Service.ServerCommit, rep.Service.ProtocolVersion, rep.Service.ProtocolCompatible)
	} else {
		fmt.Fprintf(w, "  Service:    offline endpoint=%s kind=%s error=%s\n",
			rep.Service.Endpoint, rep.Service.ErrorKind, rep.Service.Error)
	}
	fmt.Fprintf(w, "  Sessions:   %d connected", rep.ConnectedCount)
	if len(rep.ConnectedHosts) > 0 {
		fmt.Fprintf(w, " (%s)", strings.Join(rep.ConnectedHosts, ", "))
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  PS 5.1:     installed=%v version=%s encoding=%s\n", rep.PowerShell5.Installed, rep.PowerShell5.Version, rep.PowerShell5.OutputEnc)
	fmt.Fprintf(w, "  PS 7:       installed=%v version=%s encoding=%s shim=%s profile=%s\n",
		rep.PowerShell7.Installed, rep.PowerShell7.Version, rep.PowerShell7.OutputEnc, rep.PowerShell7.ShimState, rep.PowerShell7.ProfilePath)
	fmt.Fprintln(w, "  Agents:")
	for _, ag := range rep.Agents {
		fmt.Fprintf(w, "    - %-12s detected=%-5v configured=%-5v outdated=%-5v\n", ag.Name, ag.Detected, ag.Configured, ag.Outdated)
	}
	for _, warn := range rep.Warnings {
		fmt.Fprintf(w, "  Warning:    %s\n", warn)
	}
	fmt.Fprintf(w, "  Ready:      %v\n", rep.Ready)
	if rep.NextAction != "" {
		fmt.Fprintf(w, "  Next:       %s\n", rep.NextAction)
	}
}

func emitSimpleError(jsonOut bool, stdout, stderr io.Writer, prefix string, ce *ipc.CodedError) int {
	if jsonOut {
		writeJSON(stdout, map[string]any{
			"protocol_version": ipc.ProtocolVersion,
			"ready":            false,
			"error_kind":       ce.Kind,
			"retryable":        ce.Retryable,
			"next_action":      ce.Hint,
			"error":            ce.Error(),
		})
	} else {
		fmt.Fprintf(stderr, "%s: %v\n", prefix, ce.Error())
	}
	if ce.Code != 0 {
		return ce.Code
	}
	return 1
}
