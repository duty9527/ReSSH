package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ErrorKind classifies IPC, target resolution, transfer, and execution failures
// so CLI, PS7 shim, and AI agents can make deterministic decisions without scraping text.
type ErrorKind string

const (
	ErrNone                ErrorKind = ""
	ErrNotConnected        ErrorKind = "not_connected"
	ErrTargetMismatch      ErrorKind = "target_mismatch"
	ErrTargetAmbiguous     ErrorKind = "target_ambiguous"
	ErrOptionConflict      ErrorKind = "option_conflict"
	ErrUnsupportedOption   ErrorKind = "unsupported_option"
	ErrInvalidArgs         ErrorKind = "invalid_args"
	ErrVersionIncompatible ErrorKind = "version_incompatible"
	ErrServiceUnavailable  ErrorKind = "service_unavailable"
	ErrPermissionDenied    ErrorKind = "permission_denied"
	ErrChannelLimit        ErrorKind = "channel_limit"
	ErrChannelRejected     ErrorKind = "channel_rejected"
	ErrConnectionLost      ErrorKind = "connection_lost"
	ErrTimeout             ErrorKind = "timeout"
	ErrCanceled            ErrorKind = "canceled"
	ErrResultUnknown       ErrorKind = "result_unknown"
	ErrFileExists          ErrorKind = "file_exists"
	ErrSymlinkRejected     ErrorKind = "symlink_rejected"
	ErrPathEscape          ErrorKind = "path_escape"
	ErrPathConflict        ErrorKind = "path_conflict"
	ErrChecksumMismatch    ErrorKind = "checksum_mismatch"
	ErrRemoteExit          ErrorKind = "remote_exit"
	ErrIO                  ErrorKind = "io_error"
	ErrInternal            ErrorKind = "internal_error"
)

// CodedError carries structured error metadata across IPC and CLI boundaries.
type CodedError struct {
	Kind          ErrorKind
	Message       string
	Code          int
	Retryable     bool
	ResultUnknown bool
	Candidates    []string
	Hint          string
	Cause         error
}

func (e *CodedError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Cause != nil {
		return e.Cause.Error()
	}
	return string(e.Kind)
}

func (e *CodedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// AsCodedError extracts a *CodedError if present in err's chain.
func AsCodedError(err error) (*CodedError, bool) {
	if err == nil {
		return nil, false
	}
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce, true
	}
	return nil, false
}

// ClassifyError converts arbitrary errors (such as dial/pipe/context errors) into a CodedError.
func ClassifyError(err error) *CodedError {
	if err == nil {
		return nil
	}
	if ce, ok := AsCodedError(err); ok {
		return ce
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &CodedError{
			Kind:          ErrTimeout,
			Message:       err.Error(),
			Code:          124,
			Retryable:     false,
			ResultUnknown: true,
			Hint:          "命令或传输超时，远端状态可能未知；请先确认远端状态再决定是否重试",
			Cause:         err,
		}
	}
	if errors.Is(err, context.Canceled) {
		return &CodedError{
			Kind:          ErrCanceled,
			Message:       err.Error(),
			Code:          130,
			Retryable:     false,
			ResultUnknown: true,
			Hint:          "操作已取消；若远端已启动写入任务，请先确认远端状态",
			Cause:         err,
		}
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "access is denied") || strings.Contains(low, "permission denied"):
		return &CodedError{
			Kind:      ErrPermissionDenied,
			Message:   err.Error(),
			Code:      1,
			Retryable: false,
			Hint:      "当前进程无权访问本地复用管道/套接字（常见于受限沙箱或跨用户运行），请在与托盘相同的用户会话中运行，勿自动放宽权限",
			Cause:     err,
		}
	case strings.Contains(low, "cannot find the file") ||
		strings.Contains(low, "cannot find the path") ||
		strings.Contains(low, "no such file or directory") ||
		strings.Contains(low, "connection refused") ||
		strings.Contains(low, "pipe busy") ||
		strings.Contains(low, "dial pipe"):
		return &CodedError{
			Kind:      ErrServiceUnavailable,
			Message:   err.Error(),
			Code:      1,
			Retryable: true,
			Hint:      "本地复用服务未启动或管道不可达，请先启动 ReSSH 托盘应用并打开目标主机开关",
			Cause:     err,
		}
	default:
		return &CodedError{
			Kind:      ErrInternal,
			Message:   err.Error(),
			Code:      1,
			Retryable: false,
			Cause:     err,
		}
	}
}

// TargetSpec represents a unified, strictly validated SSH target specification shared across
// CLI (status/exec/script/cp), IPC protocol, GoMux backend, and PowerShell wrapper.
type TargetSpec struct {
	RawHost              string `json:"raw_host,omitempty"`
	Host                 string `json:"host,omitempty"`
	User                 string `json:"user,omitempty"`
	ExplicitUser         bool   `json:"explicit_user,omitempty"`
	Port                 int    `json:"port,omitempty"`
	ExplicitPort         bool   `json:"explicit_port,omitempty"`
	ProxyJump            string `json:"proxy_jump,omitempty"`
	ExplicitProxy        bool   `json:"explicit_proxy,omitempty"`
	HostName             string `json:"hostname,omitempty"`
	ExplicitHostName     bool   `json:"explicit_hostname,omitempty"`
	ProxyCommand         string `json:"proxy_command,omitempty"`
	ExplicitProxyCommand bool   `json:"explicit_proxy_command,omitempty"`
	IPFamily             string `json:"ip_family,omitempty"` // "", "4", or "6"
}

// TargetParseInput captures raw CLI / caller inputs for unified target & SSH option parsing.
type TargetParseInput struct {
	RawHost        string
	FlagUsers      []string
	FlagPorts      []int
	FlagProxyJumps []string
	IPv4           bool
	IPv6           bool
	Compression    bool
	ForwardAgent   bool
	NoForwardAgent bool
	SSHOptions     []string
}

// ParsedSSHBehaviors captures validated non-target SSH behaviors derived from -o options.
type ParsedSSHBehaviors struct {
	TTYMode        string // "", "auto", "no", "yes", "force"
	Quiet          bool
	VerboseDelta   int
	NonInteractive bool
}

// ParseTargetSpec parses a target specification (alias, user@alias, host:port, [ipv6]:port)
// and validates all target-related and SSH options without silently ignoring unsupported flags.
func ParseTargetSpec(in TargetParseInput) (TargetSpec, ParsedSSHBehaviors, error) {
	var spec TargetSpec
	var beh ParsedSSHBehaviors

	raw := strings.TrimSpace(in.RawHost)
	if raw == "" {
		return spec, beh, &CodedError{
			Kind:    ErrInvalidArgs,
			Code:    2,
			Message: "missing target host",
		}
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return spec, beh, &CodedError{
			Kind:    ErrInvalidArgs,
			Code:    2,
			Message: fmt.Sprintf("invalid target host %q: whitespace not allowed", raw),
		}
	}
	spec.RawHost = raw

	hostUser, hostOnly, hostPort, hasHostPort, err := parseHostToken(raw)
	if err != nil {
		return spec, beh, err
	}
	spec.Host = hostOnly

	setUser := func(u, source string) error {
		u = strings.TrimSpace(u)
		if u == "" {
			return &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("empty user from %s", source)}
		}
		if spec.ExplicitUser && spec.User != u {
			return &CodedError{
				Kind:    ErrOptionConflict,
				Code:    2,
				Message: fmt.Sprintf("conflicting user options: %q vs %q (%s)", spec.User, u, source),
				Hint:    "请仅保留一个一致的登录用户参数",
			}
		}
		spec.User = u
		spec.ExplicitUser = true
		return nil
	}

	setPort := func(p int, source string) error {
		if p < 1 || p > 65535 {
			return &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid port %d (%s)", p, source)}
		}
		if spec.ExplicitPort && spec.Port != p {
			return &CodedError{
				Kind:    ErrOptionConflict,
				Code:    2,
				Message: fmt.Sprintf("conflicting port options: %d vs %d (%s)", spec.Port, p, source),
				Hint:    "请仅保留一个一致的端口参数",
			}
		}
		spec.Port = p
		spec.ExplicitPort = true
		return nil
	}

	setProxyJump := func(pj, source string) error {
		norm, isNone, perr := NormalizeProxyJumpValue(pj)
		if perr != nil {
			return perr
		}
		canonical := norm
		if isNone {
			canonical = "none"
		}
		if spec.ExplicitProxy && !strings.EqualFold(spec.ProxyJump, canonical) {
			return &CodedError{
				Kind:    ErrOptionConflict,
				Code:    2,
				Message: fmt.Sprintf("conflicting ProxyJump options: %q vs %q (%s)", spec.ProxyJump, canonical, source),
				Hint:    "请仅指定一条一致的跳板机路径",
			}
		}
		spec.ProxyJump = canonical
		spec.ExplicitProxy = true
		return nil
	}

	setIPFamily := func(fam, source string) error {
		if fam == "" {
			return nil
		}
		if spec.IPFamily != "" && spec.IPFamily != fam {
			return &CodedError{
				Kind:    ErrOptionConflict,
				Code:    2,
				Message: fmt.Sprintf("conflicting IP address family options: IPv%s vs IPv%s (%s)", spec.IPFamily, fam, source),
				Hint:    "不能同时指定 -4/inet 与 -6/inet6",
			}
		}
		spec.IPFamily = fam
		return nil
	}

	if hostUser != "" {
		if err := setUser(hostUser, "target"); err != nil {
			return spec, beh, err
		}
	}
	if hasHostPort {
		if err := setPort(hostPort, "target"); err != nil {
			return spec, beh, err
		}
	}

	for _, u := range in.FlagUsers {
		if err := setUser(u, "-l"); err != nil {
			return spec, beh, err
		}
	}
	for _, p := range in.FlagPorts {
		if err := setPort(p, "-p"); err != nil {
			return spec, beh, err
		}
	}
	for _, pj := range in.FlagProxyJumps {
		if err := setProxyJump(pj, "-J/--proxy-jump"); err != nil {
			return spec, beh, err
		}
	}

	if in.IPv4 && in.IPv6 {
		return spec, beh, &CodedError{
			Kind:    ErrOptionConflict,
			Code:    2,
			Message: "conflicting flags: -4 and -6 cannot be used together",
			Hint:    "请仅指定 -4 或 -6 之一",
		}
	}
	if in.IPv4 {
		if err := setIPFamily("4", "-4"); err != nil {
			return spec, beh, err
		}
	}
	if in.IPv6 {
		if err := setIPFamily("6", "-6"); err != nil {
			return spec, beh, err
		}
	}

	if in.ForwardAgent && in.NoForwardAgent {
		return spec, beh, &CodedError{
			Kind:    ErrOptionConflict,
			Code:    2,
			Message: "conflicting flags: -A and -a cannot be used together",
		}
	}
	if in.ForwardAgent {
		return spec, beh, &CodedError{
			Kind:    ErrUnsupportedOption,
			Code:    2,
			Message: "unsupported flag -A (ForwardAgent): gomux multiplexed channels do not support agent forwarding",
			Hint:    "如需 Agent 转发，请直接使用原生 ssh.exe，勿通过 ressh 复用",
		}
	}
	if in.Compression {
		return spec, beh, &CodedError{
			Kind:    ErrUnsupportedOption,
			Code:    2,
			Message: "unsupported flag -C (Compression): gomux multiplexed sessions do not negotiate SSH compression",
			Hint:    "请去掉 -C，或使用原生 ssh.exe",
		}
	}

	var (
		hasBatchMode bool
		batchModeVal bool
		hasFwdAgent  bool
		fwdAgentVal  bool
		hasComp      bool
		compVal      bool
	)
	if in.NoForwardAgent {
		hasFwdAgent = true
		fwdAgentVal = false
	}

	for _, rawOpt := range in.SSHOptions {
		key, val, perr := splitSSHOption(rawOpt)
		if perr != nil {
			return spec, beh, perr
		}
		switch strings.ToLower(key) {
		case "user":
			if err := setUser(val, "-o User"); err != nil {
				return spec, beh, err
			}
		case "port":
			p, convErr := strconv.Atoi(val)
			if convErr != nil || p < 1 || p > 65535 {
				return spec, beh, &CodedError{
					Kind:    ErrInvalidArgs,
					Code:    2,
					Message: fmt.Sprintf("invalid -o Port=%q", val),
				}
			}
			if err := setPort(p, "-o Port"); err != nil {
				return spec, beh, err
			}
		case "proxyjump":
			if err := setProxyJump(val, "-o ProxyJump"); err != nil {
				return spec, beh, err
			}
		case "hostname":
			v := strings.TrimSpace(val)
			if v == "" {
				return spec, beh, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: "empty -o HostName"}
			}
			if spec.ExplicitHostName && !EqualHostAddr(spec.HostName, v) {
				return spec, beh, &CodedError{
					Kind:    ErrOptionConflict,
					Code:    2,
					Message: fmt.Sprintf("conflicting -o HostName values: %q vs %q", spec.HostName, v),
				}
			}
			spec.HostName = v
			spec.ExplicitHostName = true
		case "proxycommand":
			v := strings.TrimSpace(val)
			if v == "" {
				return spec, beh, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: "empty -o ProxyCommand"}
			}
			if strings.EqualFold(v, "none") {
				v = "none"
			}
			if spec.ExplicitProxyCommand && spec.ProxyCommand != v {
				return spec, beh, &CodedError{
					Kind:    ErrOptionConflict,
					Code:    2,
					Message: fmt.Sprintf("conflicting -o ProxyCommand values: %q vs %q", spec.ProxyCommand, v),
				}
			}
			spec.ProxyCommand = v
			spec.ExplicitProxyCommand = true
		case "addressfamily":
			switch strings.ToLower(val) {
			case "any":
				// No restriction
			case "inet":
				if err := setIPFamily("4", "-o AddressFamily=inet"); err != nil {
					return spec, beh, err
				}
			case "inet6":
				if err := setIPFamily("6", "-o AddressFamily=inet6"); err != nil {
					return spec, beh, err
				}
			default:
				return spec, beh, &CodedError{
					Kind:    ErrInvalidArgs,
					Code:    2,
					Message: fmt.Sprintf("invalid -o AddressFamily=%q (expected any, inet, or inet6)", val),
				}
			}
		case "forwardagent":
			b, ok := parseSSHBool(val)
			if !ok {
				return spec, beh, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid -o ForwardAgent=%q", val)}
			}
			if hasFwdAgent && fwdAgentVal != b {
				return spec, beh, &CodedError{
					Kind:    ErrOptionConflict,
					Code:    2,
					Message: "conflicting ForwardAgent options",
				}
			}
			hasFwdAgent = true
			fwdAgentVal = b
			if b {
				return spec, beh, &CodedError{
					Kind:    ErrUnsupportedOption,
					Code:    2,
					Message: "unsupported option -o ForwardAgent=yes: gomux multiplexed channels do not support agent forwarding",
					Hint:    "如需 Agent 转发，请直接使用原生 ssh.exe",
				}
			}
		case "compression":
			b, ok := parseSSHBool(val)
			if !ok {
				return spec, beh, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid -o Compression=%q", val)}
			}
			if hasComp && compVal != b {
				return spec, beh, &CodedError{
					Kind:    ErrOptionConflict,
					Code:    2,
					Message: "conflicting Compression options",
				}
			}
			hasComp = true
			compVal = b
			if b {
				return spec, beh, &CodedError{
					Kind:    ErrUnsupportedOption,
					Code:    2,
					Message: "unsupported option -o Compression=yes: gomux multiplexed sessions do not negotiate SSH compression",
					Hint:    "请使用 Compression=no 或原生 ssh.exe",
				}
			}
		case "requesttty":
			v := strings.ToLower(val)
			switch v {
			case "auto", "no", "yes", "force":
				if beh.TTYMode != "" && beh.TTYMode != v {
					return spec, beh, &CodedError{
						Kind:    ErrOptionConflict,
						Code:    2,
						Message: fmt.Sprintf("conflicting -o RequestTTY values: %q vs %q", beh.TTYMode, v),
					}
				}
				beh.TTYMode = v
			default:
				return spec, beh, &CodedError{
					Kind:    ErrInvalidArgs,
					Code:    2,
					Message: fmt.Sprintf("invalid -o RequestTTY=%q (expected auto, no, yes, or force)", val),
				}
			}
		case "batchmode":
			b, ok := parseSSHBool(val)
			if !ok {
				return spec, beh, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid -o BatchMode=%q", val)}
			}
			if hasBatchMode && batchModeVal != b {
				return spec, beh, &CodedError{
					Kind:    ErrOptionConflict,
					Code:    2,
					Message: "conflicting -o BatchMode values",
				}
			}
			hasBatchMode = true
			batchModeVal = b
			beh.NonInteractive = b
		case "loglevel":
			switch strings.ToLower(val) {
			case "quiet":
				beh.Quiet = true
			case "fatal", "error", "info":
			case "verbose", "debug", "debug1":
				beh.VerboseDelta++
			case "debug2":
				beh.VerboseDelta += 2
			case "debug3":
				beh.VerboseDelta += 3
			default:
				return spec, beh, &CodedError{
					Kind:    ErrInvalidArgs,
					Code:    2,
					Message: fmt.Sprintf("invalid -o LogLevel=%q", val),
				}
			}
		default:
			return spec, beh, &CodedError{
				Kind:    ErrUnsupportedOption,
				Code:    2,
				Message: fmt.Sprintf("unsupported ssh option -o %s: ressh reuses an already-established session and cannot enforce %q per command", rawOpt, key),
				Hint:    "请勿依赖 ressh 临时注入不支持的 -o 选项；如需该选项请在托盘配置后重连或直接使用原生 ssh.exe",
			}
		}
	}

	if spec.ExplicitProxy && spec.ProxyJump != "none" && spec.ExplicitProxyCommand && spec.ProxyCommand != "none" {
		return spec, beh, &CodedError{
			Kind:    ErrOptionConflict,
			Code:    2,
			Message: "conflicting proxy options: ProxyJump and ProxyCommand cannot both be active",
			Hint:    "请仅指定 ProxyJump 或 ProxyCommand 之一",
		}
	}

	return spec, beh, nil
}

// Validate normalizes and verifies a TargetSpec received over IPC or constructed by Go callers.
func (t TargetSpec) Validate() (TargetSpec, error) {
	if t.RawHost == "" && t.Host == "" {
		return t, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: "missing target host"}
	}
	if t.RawHost == "" {
		t.RawHost = t.Host
	}

	hostUser, hostOnly, hostPort, hasHostPort, err := parseHostToken(t.RawHost)
	if err != nil {
		return t, err
	}
	if t.Host == "" {
		t.Host = hostOnly
	} else if t.Host != hostOnly && !EqualHostAddr(t.Host, hostOnly) {
		return t, &CodedError{
			Kind:    ErrOptionConflict,
			Code:    2,
			Message: fmt.Sprintf("target host %q conflicts with raw_host %q", t.Host, t.RawHost),
		}
	}

	if hostUser != "" {
		if t.ExplicitUser && t.User != hostUser {
			return t, &CodedError{
				Kind:    ErrOptionConflict,
				Code:    2,
				Message: fmt.Sprintf("conflicting user %q vs target %q", t.User, hostUser),
			}
		}
		t.User = hostUser
		t.ExplicitUser = true
	} else if t.User != "" {
		t.ExplicitUser = true
	}

	if hasHostPort {
		if t.ExplicitPort && t.Port != hostPort {
			return t, &CodedError{
				Kind:    ErrOptionConflict,
				Code:    2,
				Message: fmt.Sprintf("conflicting port %d vs target %d", t.Port, hostPort),
			}
		}
		t.Port = hostPort
		t.ExplicitPort = true
	} else if t.Port != 0 {
		t.ExplicitPort = true
	}

	if t.ExplicitPort && (t.Port < 1 || t.Port > 65535) {
		return t, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid port %d", t.Port)}
	}
	if t.IPFamily != "" && t.IPFamily != "4" && t.IPFamily != "6" {
		return t, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid ip_family %q", t.IPFamily)}
	}
	if t.ExplicitProxy {
		norm, isNone, perr := NormalizeProxyJumpValue(t.ProxyJump)
		if perr != nil {
			return t, perr
		}
		if isNone {
			t.ProxyJump = "none"
		} else {
			t.ProxyJump = norm
		}
	}
	if t.ExplicitProxyCommand {
		if strings.EqualFold(strings.TrimSpace(t.ProxyCommand), "none") {
			t.ProxyCommand = "none"
		} else if strings.TrimSpace(t.ProxyCommand) == "" {
			return t, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: "empty proxy_command"}
		}
	}
	return t, nil
}

// TargetFromLegacy builds a validated TargetSpec from legacy Host/User/Port fields
// when a caller did not fill Target directly.
func TargetFromLegacy(target TargetSpec, host, user string, port int) (TargetSpec, error) {
	if target.RawHost == "" && target.Host == "" {
		target.RawHost = host
	}
	if user != "" {
		if target.ExplicitUser && target.User != user {
			return target, &CodedError{
				Kind:    ErrOptionConflict,
				Code:    2,
				Message: fmt.Sprintf("conflicting user %q vs %q", target.User, user),
			}
		}
		target.User = user
		target.ExplicitUser = true
	}
	if port != 0 {
		if target.ExplicitPort && target.Port != port {
			return target, &CodedError{
				Kind:    ErrOptionConflict,
				Code:    2,
				Message: fmt.Sprintf("conflicting port %d vs %d", target.Port, port),
			}
		}
		target.Port = port
		target.ExplicitPort = true
	}
	return target.Validate()
}

func parseHostToken(raw string) (user, host string, port int, hasPort bool, err error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "ssh://") {
		s = strings.TrimPrefix(s, "ssh://")
	}
	if s == "" {
		return "", "", 0, false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: "empty target host"}
	}

	hostPart := s
	if idx := strings.LastIndex(s, "@"); idx >= 0 {
		user = s[:idx]
		hostPart = s[idx+1:]
		if user == "" {
			return "", "", 0, false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("empty user before '@' in %q", raw)}
		}
		if hostPart == "" {
			return "", "", 0, false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("missing host after '@' in %q", raw)}
		}
	}

	if strings.HasPrefix(hostPart, "[") {
		end := strings.Index(hostPart, "]")
		if end < 0 {
			return "", "", 0, false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("unclosed IPv6 bracket in %q", raw)}
		}
		inner := hostPart[1:end]
		if inner == "" {
			return "", "", 0, false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("empty IPv6 address in %q", raw)}
		}
		rest := hostPart[end+1:]
		if rest == "" {
			return user, inner, 0, false, nil
		}
		if !strings.HasPrefix(rest, ":") {
			return "", "", 0, false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid suffix %q after IPv6 bracket in %q", rest, raw)}
		}
		pStr := rest[1:]
		p, convErr := strconv.Atoi(pStr)
		if convErr != nil || p < 1 || p > 65535 {
			return "", "", 0, false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid port %q in %q", pStr, raw)}
		}
		return user, inner, p, true, nil
	}

	// Unbracketed IPv6 has >= 2 colons and no explicit port.
	if strings.Count(hostPart, ":") == 1 {
		h, pStr, splitErr := net.SplitHostPort(hostPart)
		if splitErr != nil || h == "" {
			return "", "", 0, false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid host:port %q", raw)}
		}
		p, convErr := strconv.Atoi(pStr)
		if convErr != nil || p < 1 || p > 65535 {
			return "", "", 0, false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid port %q in %q", pStr, raw)}
		}
		return user, h, p, true, nil
	}

	return user, hostPart, 0, false, nil
}

// NormalizeProxyJumpValue validates and normalizes a ProxyJump string (e.g. "j1, j2" or "none").
func NormalizeProxyJumpValue(raw string) (normalized string, isNone bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: "ProxyJump value cannot be empty"}
	}
	if strings.EqualFold(trimmed, "none") {
		return "none", true, nil
	}
	parts := strings.Split(trimmed, ",")
	hops := make([]string, 0, len(parts))
	for _, p := range parts {
		h := strings.TrimSpace(p)
		if h == "" {
			return "", false, &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("invalid ProxyJump %q: empty hop", raw)}
		}
		if strings.EqualFold(h, "none") && len(parts) > 1 {
			return "", false, &CodedError{Kind: ErrOptionConflict, Code: 2, Message: fmt.Sprintf("invalid ProxyJump %q: cannot combine 'none' with jump hops", raw)}
		}
		hops = append(hops, h)
	}
	return strings.Join(hops, ","), false, nil
}

// EqualHostAddr compares two hostnames or IP addresses canonically (case-insensitive,
// bracket-stripped, and IPv6-canonicalized via net.ParseIP).
func EqualHostAddr(a, b string) bool {
	na := strings.Trim(strings.TrimSpace(a), "[]")
	nb := strings.Trim(strings.TrimSpace(b), "[]")
	if strings.EqualFold(na, nb) {
		return true
	}
	ipa := net.ParseIP(na)
	ipb := net.ParseIP(nb)
	if ipa != nil && ipb != nil {
		return ipa.Equal(ipb)
	}
	return false
}

func splitSSHOption(raw string) (string, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: "-o option cannot be empty"}
	}
	eqIdx := strings.IndexByte(s, '=')
	spIdx := strings.IndexAny(s, " \t")
	var key, val string
	switch {
	case eqIdx > 0 && (spIdx < 0 || eqIdx < spIdx):
		key = strings.TrimSpace(s[:eqIdx])
		val = strings.TrimSpace(s[eqIdx+1:])
	case spIdx > 0:
		key = strings.TrimSpace(s[:spIdx])
		val = strings.TrimSpace(s[spIdx+1:])
	default:
		return "", "", &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("malformed -o option %q (expected Key=Value)", raw)}
	}
	if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
		val = val[1 : len(val)-1]
	}
	if key == "" || val == "" {
		return "", "", &CodedError{Kind: ErrInvalidArgs, Code: 2, Message: fmt.Sprintf("malformed -o option %q (empty key or value)", raw)}
	}
	return key, val, nil
}

func parseSSHBool(val string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "yes", "true", "1":
		return true, true
	case "no", "false", "0":
		return false, true
	default:
		return false, false
	}
}
