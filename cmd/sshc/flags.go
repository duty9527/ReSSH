package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"ssh-continue/internal/ipc"
)

// targetFlagState captures common SSH target & timeout flags shared across
// exec, script, status, and cp subcommands so target parsing semantics stay identical.
type targetFlagState struct {
	FlagUsers      []string
	FlagPorts      []int
	FlagProxyJumps []string
	SSHOptions     []string
	IPv4           bool
	IPv6           bool
	Compression    bool
	ForwardAgent   bool
	NoForwardAgent bool
	Timeout        time.Duration
}

func parsePositiveTimeout(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid timeout %q", raw)
	}
	return d, nil
}

func (f *targetFlagState) parseLong(args []string, idx int) (consumed int, handled bool, err error) {
	tok := args[idx]
	switch {
	case tok == "--proxy-jump":
		if idx+1 >= len(args) {
			return 0, true, errors.New("--proxy-jump requires a value")
		}
		f.FlagProxyJumps = append(f.FlagProxyJumps, args[idx+1])
		return 2, true, nil
	case strings.HasPrefix(tok, "--proxy-jump="):
		f.FlagProxyJumps = append(f.FlagProxyJumps, strings.TrimPrefix(tok, "--proxy-jump="))
		return 1, true, nil
	case tok == "--timeout":
		if idx+1 >= len(args) {
			return 0, true, errors.New("--timeout requires a duration")
		}
		d, perr := parsePositiveTimeout(args[idx+1])
		if perr != nil {
			return 0, true, perr
		}
		f.Timeout = d
		return 2, true, nil
	case strings.HasPrefix(tok, "--timeout="):
		d, perr := parsePositiveTimeout(strings.TrimPrefix(tok, "--timeout="))
		if perr != nil {
			return 0, true, perr
		}
		f.Timeout = d
		return 1, true, nil
	default:
		return 0, false, nil
	}
}

// parseShort handles one short flag character inside a "-..." cluster.
// If the flag consumes a value, it uses restAfter (or advances *argIdx to read args[*argIdx])
// and returns consumedRest=true so the caller ends the cluster loop.
func (f *targetFlagState) parseShort(ch byte, restAfter string, args []string, argIdx *int, allowUpperP bool) (consumedRest bool, handled bool, err error) {
	takeValue := func(missingMsg string) (string, error) {
		if restAfter != "" {
			return restAfter, nil
		}
		if *argIdx+1 >= len(args) {
			return "", errors.New(missingMsg)
		}
		*argIdx++
		return args[*argIdx], nil
	}

	switch ch {
	case 'l':
		val, verr := takeValue("-l requires a user")
		if verr != nil {
			return true, true, verr
		}
		f.FlagUsers = append(f.FlagUsers, val)
		return true, true, nil
	case 'p':
		val, verr := takeValue("-p requires a port")
		if verr != nil {
			return true, true, verr
		}
		port, perr := strconv.Atoi(val)
		if perr != nil || port < 1 || port > 65535 {
			return true, true, fmt.Errorf("invalid port %q", val)
		}
		f.FlagPorts = append(f.FlagPorts, port)
		return true, true, nil
	case 'P':
		if !allowUpperP {
			return false, false, nil
		}
		val, verr := takeValue("-P requires a port")
		if verr != nil {
			return true, true, verr
		}
		port, perr := strconv.Atoi(val)
		if perr != nil || port < 1 || port > 65535 {
			return true, true, fmt.Errorf("invalid port %q", val)
		}
		f.FlagPorts = append(f.FlagPorts, port)
		return true, true, nil
	case 'J':
		val, verr := takeValue("-J requires a jump host")
		if verr != nil {
			return true, true, verr
		}
		f.FlagProxyJumps = append(f.FlagProxyJumps, val)
		return true, true, nil
	case 'o':
		val, verr := takeValue("-o requires an option")
		if verr != nil {
			return true, true, verr
		}
		f.SSHOptions = append(f.SSHOptions, val)
		return true, true, nil
	case '4':
		f.IPv4 = true
		return false, true, nil
	case '6':
		f.IPv6 = true
		return false, true, nil
	case 'C':
		f.Compression = true
		return false, true, nil
	case 'A':
		f.ForwardAgent = true
		return false, true, nil
	case 'a':
		f.NoForwardAgent = true
		return false, true, nil
	default:
		return false, false, nil
	}
}

func (f *targetFlagState) toTargetInput(rawHost string) ipc.TargetParseInput {
	return ipc.TargetParseInput{
		RawHost:        rawHost,
		FlagUsers:      f.FlagUsers,
		FlagPorts:      f.FlagPorts,
		FlagProxyJumps: f.FlagProxyJumps,
		IPv4:           f.IPv4,
		IPv6:           f.IPv6,
		Compression:    f.Compression,
		ForwardAgent:   f.ForwardAgent,
		NoForwardAgent: f.NoForwardAgent,
		SSHOptions:     f.SSHOptions,
	}
}

func withOptionalTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}
	return ctx, func() {}
}
