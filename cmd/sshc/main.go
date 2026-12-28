package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"ssh-continue/internal/core"
	"ssh-continue/internal/ipc"
)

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
		fmt.Fprintf(stderr, "sshc: %v\n", err)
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
	case "ls":
		return runList(ctx, endpoint, stdout, stderr)
	case "status":
		return runStatus(ctx, endpoint, rest[1:], stderr)
	case "cp":
		return runCopy(ctx, endpoint, rest[1:], stderr)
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
	case "exec":
		return runExec(ctx, endpoint, rest[1:], stdin, stdout, stderr)
	default:
		return runExec(ctx, endpoint, rest, stdin, stdout, stderr)
	}
}

func printUsage(w io.Writer) {
	_, _ = io.WriteString(w, `Usage:
  sshc [--endpoint <ep>] [-l user] [-p port] [-T|-t] [-q] [--] <host> [command...]
  sshc [--endpoint <ep>] exec [-l user] [-p port] [-T|-t] [-q] [--] <host> [command...]
  sshc [--endpoint <ep>] ls
  sshc [--endpoint <ep>] status <host>
  sshc [--endpoint <ep>] cp <src> <dst>
  sshc ps7-shim
  sshc ps7-install [--profile <path>]
  sshc ps7-uninstall [--profile <path>]
  sshc ai-rule
  sshc ai-skill
  sshc ai-install [--dry-run] [--dir <path>]
  sshc ai-uninstall [--dir <path>]
`)
}

func extractEndpointFlag(args []string) ([]string, string, error) {
	out := make([]string, 0, len(args))
	var endpoint string
	endOfOpts := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfOpts && a == "--" {
			endOfOpts = true
			out = append(out, a)
			continue
		}
		if !endOfOpts && a == "--endpoint" {
			if i+1 >= len(args) {
				return nil, "", errors.New("--endpoint requires a value")
			}
			endpoint = args[i+1]
			i++
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "--endpoint=") {
			endpoint = strings.TrimPrefix(a, "--endpoint=")
			continue
		}
		out = append(out, a)
	}
	return out, endpoint, nil
}

func runList(ctx context.Context, endpoint string, stdout, stderr io.Writer) int {
	client := ipc.NewClient(endpoint)
	hosts, err := client.List(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "sshc ls: %v\n", err)
		return 1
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

func runStatus(ctx context.Context, endpoint string, args []string, stderr io.Writer) int {
	if len(args) != 1 || args[0] == "" {
		fmt.Fprintln(stderr, "usage: sshc status <host>")
		return 2
	}
	client := ipc.NewClient(endpoint)
	st, err := client.Status(ctx, args[0])
	if err != nil {
		return 1
	}
	if st.State == core.StateConnected {
		return 0
	}
	return 1
}

type execOptions struct {
	Host    string
	User    string
	Port    int
	TTY     bool
	Quiet   bool
	Command string
	Args    []string
}

func parseExecArgs(args []string) (execOptions, error) {
	var opts execOptions
	endOfOpts := false
	i := 0
	for i < len(args) {
		a := args[i]
		if !endOfOpts && a == "--" {
			endOfOpts = true
			i++
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "-") && len(a) > 1 {
			rest := a[1:]
			for j := 0; j < len(rest); j++ {
				ch := rest[j]
				switch ch {
				case 'l':
					val := rest[j+1:]
					if val == "" {
						if i+1 >= len(args) {
							return opts, errors.New("-l requires a user")
						}
						i++
						val = args[i]
					}
					opts.User = val
					j = len(rest) // consumed remainder of token
				case 'p':
					val := rest[j+1:]
					if val == "" {
						if i+1 >= len(args) {
							return opts, errors.New("-p requires a port")
						}
						i++
						val = args[i]
					}
					port, err := strconv.Atoi(val)
					if err != nil || port < 1 || port > 65535 {
						return opts, fmt.Errorf("invalid port %q", val)
					}
					opts.Port = port
					j = len(rest)
				case 'T':
					opts.TTY = false
				case 't':
					opts.TTY = true
				case 'q':
					opts.Quiet = true
				default:
					return opts, fmt.Errorf("unsupported flag -%c", ch)
				}
			}
			i++
			continue
		}
		opts.Host = a
		if i+1 < len(args) {
			opts.Command = args[i+1]
			if i+2 < len(args) {
				opts.Args = args[i+2:]
			}
		}
		break
	}
	if opts.Host == "" {
		return opts, errors.New("missing target host")
	}
	if opts.User == "" {
		if idx := strings.LastIndex(opts.Host, "@"); idx > 0 {
			opts.User = opts.Host[:idx]
		}
	}
	return opts, nil
}

func runExec(ctx context.Context, endpoint string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, err := parseExecArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "sshc: %v\n", err)
		return 2
	}

	client := ipc.NewClient(endpoint)
	code, err := client.Exec(ctx, ipc.ExecRequest{
		Host:    opts.Host,
		User:    opts.User,
		Port:    opts.Port,
		Command: opts.Command,
		Args:    opts.Args,
		TTY:     opts.TTY,
		Stdin:   stdin,
		Stdout:  stdout,
		Stderr:  stderr,
	})
	if err != nil && !opts.Quiet {
		fmt.Fprintf(stderr, "sshc: %v\n", err)
	}
	return code
}

func splitRemoteSpec(s string) (host, remotePath string, isRemote bool) {
	if s == "" {
		return "", "", false
	}
	// Do not misinterpret Windows drive paths (e.g. C:\foo or C:/foo) as host:path.
	if len(s) >= 2 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) && s[1] == ':' {
		if len(s) == 2 || s[2] == '\\' || s[2] == '/' {
			return "", s, false
		}
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, `\`) {
		return "", s, false
	}
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", s, false
	}
	prefix := s[:idx]
	if strings.ContainsAny(prefix, `/\`) {
		return "", s, false
	}
	return prefix, s[idx+1:], true
}

func runCopy(ctx context.Context, endpoint string, args []string, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: sshc cp <src> <dst>")
		return 2
	}
	srcHost, srcPath, srcRemote := splitRemoteSpec(args[0])
	dstHost, dstPath, dstRemote := splitRemoteSpec(args[1])

	if srcRemote == dstRemote {
		fmt.Fprintln(stderr, "sshc cp: exactly one of <src> or <dst> must be remote (host:path)")
		return 2
	}

	client := ipc.NewClient(endpoint)
	if !srcRemote && dstRemote {
		f, err := os.Open(args[0])
		if err != nil {
			fmt.Fprintf(stderr, "sshc cp: %v\n", err)
			return 1
		}
		defer f.Close()

		var mode os.FileMode = 0o644
		if info, err := f.Stat(); err == nil {
			mode = info.Mode().Perm()
		}
		remoteTarget := dstPath
		if remoteTarget == "" || strings.HasSuffix(remoteTarget, "/") {
			remoteTarget += filepath.Base(args[0])
		}
		if err := client.SFTPPut(ctx, dstHost, remoteTarget, f, mode); err != nil {
			fmt.Fprintf(stderr, "sshc cp: %v\n", err)
			return 1
		}
		return 0
	}

	// Remote -> Local
	localTarget := args[1]
	if strings.HasSuffix(localTarget, "/") || strings.HasSuffix(localTarget, `\`) {
		localTarget = filepath.Join(localTarget, path.Base(srcPath))
	} else if info, err := os.Stat(localTarget); err == nil && info.IsDir() {
		localTarget = filepath.Join(localTarget, path.Base(srcPath))
	}

	if err := os.MkdirAll(filepath.Dir(localTarget), 0o755); err != nil {
		fmt.Fprintf(stderr, "sshc cp: %v\n", err)
		return 1
	}
	out, err := os.Create(localTarget)
	if err != nil {
		fmt.Fprintf(stderr, "sshc cp: %v\n", err)
		return 1
	}
	if err := client.SFTPGet(ctx, srcHost, srcPath, out); err != nil {
		_ = out.Close()
		_ = os.Remove(localTarget)
		fmt.Fprintf(stderr, "sshc cp: %v\n", err)
		return 1
	}
	if err := out.Close(); err != nil {
		fmt.Fprintf(stderr, "sshc cp: %v\n", err)
		return 1
	}
	return 0
}

func runPS7Install(args []string, install bool, stdout, stderr io.Writer) int {
	profilePath := ""
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--profile":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "sshc: --profile requires a path")
				return 2
			}
			profilePath = args[i+1]
			i++
		default:
			if strings.HasPrefix(args[i], "--profile=") {
				profilePath = strings.TrimPrefix(args[i], "--profile=")
			} else {
				fmt.Fprintf(stderr, "sshc: unknown flag %q\n", args[i])
				return 2
			}
		}
	}

	if install {
		if err := ipc.InstallPS7Shim(profilePath); err != nil {
			fmt.Fprintf(stderr, "sshc ps7-install: %v\n", err)
			return 1
		}
	} else {
		if err := ipc.UninstallPS7Shim(profilePath); err != nil {
			fmt.Fprintf(stderr, "sshc ps7-uninstall: %v\n", err)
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
				fmt.Fprintln(stderr, "sshc: --dry-run is only valid with ai-install")
				return 2
			}
			dryRun = true
		case "--dir":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "sshc: --dir requires a path")
				return 2
			}
			dirs = append(dirs, args[i+1])
			i++
		default:
			if strings.HasPrefix(args[i], "--dir=") {
				dirs = append(dirs, strings.TrimPrefix(args[i], "--dir="))
			} else {
				fmt.Fprintf(stderr, "sshc: unknown flag %q\n", args[i])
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
			fmt.Fprintf(stderr, "sshc ai-install: %v\n", err)
			return 1
		}
	} else {
		paths, err = ipc.UninstallAISkill(dirs)
		if err != nil {
			fmt.Fprintf(stderr, "sshc ai-uninstall: %v\n", err)
			return 1
		}
	}
	for _, p := range paths {
		fmt.Fprintln(stdout, p)
	}
	return 0
}
