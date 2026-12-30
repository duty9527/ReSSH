package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"ssh-continue/internal/ipc"
)

// isTerminalReaderFunc allows deterministic TTY testing in unit tests.
var isTerminalReaderFunc = isTerminalReader

var (
	buildVersion = "0.1.0"
	buildCommit  = "dev"
	buildTime    = "unknown"
)

func formatVersionString() string {
	return fmt.Sprintf("ressh %s (%s %s) protocol=v%d", buildVersion, buildCommit, buildTime, ipc.ProtocolVersion)
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	code := run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}

func run(
	ctx context.Context,
	args []string,
	getenv func(string) string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
) int {
	endpoint := ""
	if getenv != nil {
		endpoint = strings.TrimSpace(getenv(ipc.EnvEndpoint))
	}

	rest, epFlag, err := extractEndpointFlag(args)
	if err != nil {
		fmt.Fprintf(stderr, "ressh: %v\n", err)
		return 2
	}
	if epFlag != "" {
		endpoint = epFlag
	}

	if len(rest) == 0 {
		printUsage(stderr)
		return 2
	}

	switch rest[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "--version", "-version", "version":
		fmt.Fprintln(stdout, formatVersionString())
		return 0
	case "doctor":
		return runDoctor(ctx, endpoint, rest[1:], stdout, stderr)
	case "ls":
		return runList(ctx, endpoint, rest[1:], stdout, stderr)
	case "status":
		return runStatus(ctx, endpoint, rest[1:], stdout, stderr)
	case "cp":
		return runCopy(ctx, endpoint, rest[1:], stdout, stderr)
	case "ps7-shim":
		_, _ = io.WriteString(stdout, ipc.PS7ShimSnippet())
		return 0
	case "ps7-install":
		return runPS7Install(rest[1:], true, stdout, stderr)
	case "ps7-uninstall":
		return runPS7Install(rest[1:], false, stdout, stderr)
	case "ai-rule":
		_, _ = io.WriteString(stdout, ipc.AIRuleSnippet())
		return 0
	case "ai-skill":
		_, _ = io.WriteString(stdout, ipc.AISkillContent())
		return 0
	case "ai-install":
		return runAISkill(rest[1:], true, stdout, stderr)
	case "ai-uninstall":
		return runAISkill(rest[1:], false, stdout, stderr)
	case "agent":
		return runAgent(ctx, endpoint, rest[1:], stdout, stderr)
	case "exec":
		return runExec(ctx, endpoint, rest[1:], stdin, stdout, stderr)
	case "script":
		return runScript(ctx, endpoint, rest[1:], stdin, stdout, stderr)
	default:
		return runExec(ctx, endpoint, rest, stdin, stdout, stderr)
	}
}

func printUsage(w io.Writer) {
	_, _ = io.WriteString(w, `Usage:
  ressh [--endpoint <ep>] [-l user] [-p port] [-J jump] [-4|-6] [-o opt] [-T|-t] [-q] [-v] [--timeout <dur>] [--non-interactive] [--] <host> [command...]
  ressh [--endpoint <ep>] exec [-l user] [-p port] [-J jump] [--proxy-jump <jump>] [-4|-6] [-o opt] [-T|-t] [-q] [-v] [--timeout <dur>] [--non-interactive] [--command <raw>] [--] <host> [command...]
  ressh [--endpoint <ep>] script [-l user] [-p port] [-J jump] [-4|-6] [-o opt] [-q] [-v] [--non-interactive] [-f|--file <path>] [--interpreter <cmd>] [--timeout <dur>] [--] <host> [-- <script-args...>]
  ressh [--endpoint <ep>] cp [-r|--recursive] [-l user] [-p port] [-J jump] [-4|-6] [-o opt] [-q] [--mode <octal>] [--timeout <dur>] [--checksum] [--json] <src> <dst>
  ressh [--endpoint <ep>] ls [--json] [--timeout <dur>]
  ressh [--endpoint <ep>] status [--json] [-l user] [-p port] [-J jump] [-4|-6] [-o opt] [--timeout <dur>] [--] <host>
  ressh [--endpoint <ep>] doctor [--json] [--profile <path>] [--timeout <dur>]
  ressh [--endpoint <ep>] agent <list|status|install|update|uninstall|rule|skill|doctor> [flags]
  ressh ps7-shim
  ressh ps7-install [--profile <path>]
  ressh ps7-uninstall [--profile <path>]
  ressh ai-rule
  ressh ai-skill
  ressh ai-install [--dry-run] [--dir <path>]
  ressh ai-uninstall [--dir <path>]
  ressh --version

Notes:
  - Prefer unique saved aliases per account/port/jump. Conflicting flags, unsupported -o options,
    or ambiguous address fallback fail with zero remote executions.
  - On Windows PowerShell 5.1, pipeline input defaults to US-ASCII (turning Chinese into "??").
    Save Chinese or complex scripts as UTF-8 files and run: ressh script <host> --file .\check.sh --timeout 60s
  - Remote non-POSIX shells (PowerShell/cmd.exe): use --command "<raw>" instead of POSIX argv quoting.
  - "ressh script" streams the script body on stdin; do not multiplex business data on the same stdin.
  - "ressh cp" uses atomic temp-file staging + length/SHA-256 verification and preserves existing files on failure.
    Recursive directory transfer requires -r/--recursive (never follows symlinks by default).
`)
}

func extractEndpointFlag(args []string) ([]string, string, error) {
	out := make([]string, 0, len(args))
	var endpoint string
	mode := "" // "", "exec", "script", "status", "cp", "ls", "doctor"

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		if a == "--endpoint" {
			if i+1 >= len(args) {
				return nil, "", errors.New("--endpoint requires a value")
			}
			endpoint = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "--endpoint=") {
			endpoint = strings.TrimPrefix(a, "--endpoint=")
			continue
		}

		if mode == "" {
			switch a {
			case "exec", "script", "status", "cp", "ls", "doctor":
				mode = a
				out = append(out, a)
				continue
			case "-h", "--help", "help", "--version", "-version", "version",
				"ps7-shim", "ps7-install", "ps7-uninstall",
				"ai-rule", "ai-skill", "ai-install", "ai-uninstall",
				"agent":
				out = append(out, args[i:]...)
				return out, endpoint, nil
			default:
				mode = "exec"
			}
		}

		if strings.HasPrefix(a, "-") && len(a) > 1 {
			out = append(out, a)
			if flagConsumesNextArg(mode, a) && i+1 < len(args) {
				i++
				out = append(out, args[i])
			}
			continue
		}

		// Reached first positional argument (<host> or copy source);
		// pass remaining arguments through untouched so remote flags with the same name are never swallowed.
		out = append(out, args[i:]...)
		break
	}
	return out, endpoint, nil
}

func flagConsumesNextArg(mode, token string) bool {
	if strings.HasPrefix(token, "--") {
		if strings.Contains(token, "=") {
			return false
		}
		switch mode {
		case "exec":
			return token == "--command" || token == "--proxy-jump" || token == "--timeout"
		case "script":
			return token == "--file" || token == "--interpreter" || token == "--timeout" || token == "--proxy-jump"
		case "status":
			return token == "--proxy-jump" || token == "--timeout"
		case "cp":
			return token == "--proxy-jump" || token == "--timeout" || token == "--mode"
		case "ls":
			return token == "--timeout"
		case "doctor":
			return token == "--profile" || token == "--timeout"
		default:
			return false
		}
	}

	rest := token[1:]
	for j := 0; j < len(rest); j++ {
		ch := rest[j]
		takesValue := false
		switch mode {
		case "exec", "status":
			takesValue = ch == 'l' || ch == 'p' || ch == 'J' || ch == 'o'
		case "script":
			takesValue = ch == 'l' || ch == 'p' || ch == 'J' || ch == 'o' || ch == 'f'
		case "cp":
			takesValue = ch == 'l' || ch == 'p' || ch == 'P' || ch == 'J' || ch == 'o'
		}
		if takesValue {
			return j == len(rest)-1
		}
	}
	return false
}

type execOptions struct {
	Target         ipc.TargetSpec
	Host           string
	User           string
	Port           int
	TTY            bool
	TTYSet         bool
	Quiet          bool
	ProxyJump      string
	SSHOptions     []string
	Verbose        int
	IPv4           bool
	IPv6           bool
	Compression    bool
	ForwardAgent   bool
	NoForwardAgent bool
	NonInteractive bool
	Timeout        time.Duration
	Command        string
	Args           []string
	RawCommand     bool
}

func parseExecArgs(args []string) (execOptions, error) {
	var (
		opts           execOptions
		flags          targetFlagState
		hasCommandFlag bool
		endOfOpts      bool
	)

	i := 0
	for i < len(args) {
		a := args[i]
		if !endOfOpts && a == "--" {
			endOfOpts = true
			i++
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "--") {
			if consumed, handled, err := flags.parseLong(args, i); handled {
				if err != nil {
					return opts, err
				}
				i += consumed
				continue
			}
			switch {
			case a == "--command":
				if i+1 >= len(args) {
					return opts, errors.New("--command requires a value")
				}
				i++
				opts.Command = args[i]
				opts.RawCommand = true
				hasCommandFlag = true
			case strings.HasPrefix(a, "--command="):
				opts.Command = strings.TrimPrefix(a, "--command=")
				opts.RawCommand = true
				hasCommandFlag = true
			case a == "--non-interactive":
				opts.NonInteractive = true
			default:
				return opts, fmt.Errorf("unsupported flag %q", a)
			}
			i++
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "-") && len(a) > 1 {
			rest := a[1:]
			for j := 0; j < len(rest); j++ {
				ch := rest[j]
				if consumedRest, handled, err := flags.parseShort(ch, rest[j+1:], args, &i, false); handled {
					if err != nil {
						return opts, err
					}
					if consumedRest {
						break
					}
					continue
				}
				switch ch {
				case 'T':
					opts.TTY = false
					opts.TTYSet = true
				case 't':
					opts.TTY = true
					opts.TTYSet = true
				case 'q':
					opts.Quiet = true
				case 'v':
					opts.Verbose++
				default:
					return opts, fmt.Errorf("unsupported flag -%c", ch)
				}
			}
			i++
			continue
		}

		opts.Host = a
		i++

		for i < len(args) {
			if args[i] == "--" {
				i++
				break
			}
			if args[i] == "--command" {
				if i+1 >= len(args) {
					return opts, errors.New("--command requires a value")
				}
				i++
				opts.Command = args[i]
				opts.RawCommand = true
				hasCommandFlag = true
				i++
				continue
			}
			if strings.HasPrefix(args[i], "--command=") {
				opts.Command = strings.TrimPrefix(args[i], "--command=")
				opts.RawCommand = true
				hasCommandFlag = true
				i++
				continue
			}
			break
		}

		rest := args[i:]
		if hasCommandFlag {
			if len(rest) > 0 {
				return opts, errors.New("cannot specify both --command and positional command arguments")
			}
		} else if len(rest) > 0 {
			opts.Command = rest[0]
			if len(rest) > 1 {
				opts.Args = rest[1:]
			}
		}
		break
	}

	opts.Timeout = flags.Timeout
	opts.SSHOptions = flags.SSHOptions
	opts.IPv4 = flags.IPv4
	opts.IPv6 = flags.IPv6
	opts.Compression = flags.Compression
	opts.ForwardAgent = flags.ForwardAgent
	opts.NoForwardAgent = flags.NoForwardAgent

	target, beh, err := ipc.ParseTargetSpec(flags.toTargetInput(opts.Host))
	if err != nil {
		return opts, err
	}

	opts.Target = target
	opts.User = target.User
	opts.Port = target.Port
	opts.ProxyJump = target.ProxyJump
	if beh.Quiet {
		opts.Quiet = true
	}
	opts.Verbose += beh.VerboseDelta
	if beh.NonInteractive {
		opts.NonInteractive = true
	}
	if !opts.TTYSet && beh.TTYMode != "" {
		switch beh.TTYMode {
		case "no":
			opts.TTY = false
			opts.TTYSet = true
		case "yes", "force":
			opts.TTY = true
			opts.TTYSet = true
		}
	}

	if opts.NonInteractive {
		isInteractiveShell := opts.Command == "" && len(opts.Args) == 0 && !opts.RawCommand
		if isInteractiveShell {
			return opts, &ipc.CodedError{
				Kind:    ipc.ErrInvalidArgs,
				Code:    2,
				Message: "--non-interactive requires an explicit command (refusing interactive shell)",
				Hint:    "请传入远端命令或改用 ressh script",
			}
		}
		if opts.TTY {
			return opts, &ipc.CodedError{
				Kind:    ipc.ErrOptionConflict,
				Code:    2,
				Message: "--non-interactive conflicts with PTY allocation (-t / RequestTTY=yes)",
			}
		}
	}

	return opts, nil
}

func runExec(ctx context.Context, endpoint string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, err := parseExecArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "ressh: %v\n", err)
		if ce, ok := ipc.AsCodedError(err); ok && ce.Code != 0 {
			return ce.Code
		}
		return 2
	}

	inFile, stdinIsTTY := isTerminalReaderFunc(stdin)
	wantTTY := opts.TTY
	isInteractiveShell := opts.Command == "" && len(opts.Args) == 0 && !opts.RawCommand
	if !opts.NonInteractive && !opts.TTYSet && isInteractiveShell && stdinIsTTY {
		wantTTY = true
	}

	var (
		rows     int
		cols     int
		resizeCh <-chan [2]int
	)
	if wantTTY && stdinIsTTY {
		var restore func()
		rows, cols, resizeCh, restore = enterRawTTY(inFile, stdout)
		defer restore()
	}

	// Non-interactive mode must never hang waiting for interactive terminal input,
	// while still forwarding explicit pipes or redirected input files.
	execStdin := stdin
	if opts.NonInteractive && stdinIsTTY {
		execStdin = nil
	}

	if opts.Verbose > 0 && !opts.Quiet {
		ep := endpoint
		if ep == "" {
			ep = ipc.DefaultEndpoint()
		}
		fmt.Fprintf(stderr, "ressh: debug: endpoint=%s host=%s explicit_user=%v explicit_port=%v explicit_proxy=%v non_interactive=%v\n",
			ep, opts.Target.Host, opts.Target.ExplicitUser, opts.Target.ExplicitPort, opts.Target.ExplicitProxy, opts.NonInteractive)
	}

	execCtx, cancel := withOptionalTimeout(ctx, opts.Timeout)
	defer cancel()

	client := ipc.NewClient(endpoint)
	code, err := client.Exec(execCtx, ipc.ExecRequest{
		Host:           opts.Host,
		User:           opts.User,
		Port:           opts.Port,
		Target:         opts.Target,
		Command:        opts.Command,
		Args:           opts.Args,
		RawCommand:     opts.RawCommand,
		NonInteractive: opts.NonInteractive,
		TTY:            wantTTY,
		Rows:           rows,
		Cols:           cols,
		ResizeCh:       resizeCh,
		Stdin:          execStdin,
		Stdout:         stdout,
		Stderr:         stderr,
	})
	if err != nil && !opts.Quiet {
		fmt.Fprintf(stderr, "ressh: %v\n", err)
		if ce, ok := ipc.AsCodedError(err); ok && ce.Hint != "" {
			fmt.Fprintf(stderr, "ressh: hint: %s\n", ce.Hint)
		}
	}
	return code
}

func runPS7Install(args []string, install bool, stdout, stderr io.Writer) int {
	profilePath := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--profile":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "ressh: --profile requires a path")
				return 2
			}
			profilePath = args[i+1]
			i++
		default:
			if strings.HasPrefix(args[i], "--profile=") {
				profilePath = strings.TrimPrefix(args[i], "--profile=")
			} else {
				fmt.Fprintf(stderr, "ressh: unknown flag %q\n", args[i])
				return 2
			}
		}
	}

	if install {
		if err := ipc.InstallPS7Shim(profilePath); err != nil {
			fmt.Fprintf(stderr, "ressh ps7-install: %v\n", err)
			return 1
		}
	} else {
		if err := ipc.UninstallPS7Shim(profilePath); err != nil {
			fmt.Fprintf(stderr, "ressh ps7-uninstall: %v\n", err)
			return 1
		}
	}
	if profilePath == "" {
		if def, err := ipc.DefaultPS7ProfilePath(); err == nil {
			profilePath = def
		}
	}
	fmt.Fprintln(stdout, profilePath)
	return 0
}

func runAISkill(args []string, install bool, stdout, stderr io.Writer) int {
	var dirs []string
	dryRun := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--dry-run":
			if !install {
				fmt.Fprintln(stderr, "ressh: --dry-run is only valid with ai-install")
				return 2
			}
			dryRun = true
		case "--dir":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "ressh: --dir requires a path")
				return 2
			}
			dirs = append(dirs, args[i+1])
			i++
		default:
			if strings.HasPrefix(args[i], "--dir=") {
				dirs = append(dirs, strings.TrimPrefix(args[i], "--dir="))
			} else {
				fmt.Fprintf(stderr, "ressh: unknown flag %q\n", args[i])
				return 2
			}
		}
	}

	var (
		paths []string
		err   error
	)
	if install {
		paths, err = ipc.InstallAISkill(dirs, dryRun)
		if err != nil {
			fmt.Fprintf(stderr, "ressh ai-install: %v\n", err)
			return 1
		}
	} else {
		paths, err = ipc.UninstallAISkill(dirs)
		if err != nil {
			fmt.Fprintf(stderr, "ressh ai-uninstall: %v\n", err)
			return 1
		}
	}
	for _, p := range paths {
		fmt.Fprintln(stdout, p)
	}
	return 0
}
