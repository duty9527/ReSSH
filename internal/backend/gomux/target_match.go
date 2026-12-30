package gomux

import (
	"fmt"
	"net"
	"sort"
	"strings"

	"ssh-continue/internal/ipc"
)

func (b *Backend) verifySessionConstraints(sess *activeSession, target ipc.TargetSpec) error {
	if target.ExplicitUser && sess.user != target.User {
		return &ipc.CodedError{
			Kind:      ipc.ErrTargetMismatch,
			Code:      3,
			Retryable: false,
			Message:   fmt.Sprintf("session %q is authenticated as user %q, not requested user %q", sess.alias, sess.user, target.User),
			Hint:      "请使用与目标账号对应的独立别名，或在托盘中建立该账号的连接后再执行",
		}
	}
	if target.ExplicitPort && sess.effectivePort() != target.Port {
		return &ipc.CodedError{
			Kind:      ipc.ErrTargetMismatch,
			Code:      3,
			Retryable: false,
			Message:   fmt.Sprintf("session %q is connected on port %d, not requested port %d", sess.alias, sess.effectivePort(), target.Port),
			Hint:      "请使用与目标端口对应的独立别名，或核对 -p 端口参数",
		}
	}
	if target.ExplicitHostName && !ipc.EqualHostAddr(sess.effectiveHostName(), target.HostName) {
		return &ipc.CodedError{
			Kind:      ipc.ErrTargetMismatch,
			Code:      3,
			Retryable: false,
			Message:   fmt.Sprintf("session %q is connected to host %q, not requested HostName %q", sess.alias, sess.effectiveHostName(), target.HostName),
			Hint:      "请核对目标主机地址或使用对应别名",
		}
	}
	if target.ExplicitProxy {
		if err := b.verifyProxyJumpMatch(sess, target.ProxyJump); err != nil {
			return err
		}
	}
	if target.ExplicitProxyCommand {
		actualPC := sess.effectiveProxyCommand()
		if target.ProxyCommand == "none" {
			if actualPC != "" {
				return &ipc.CodedError{
					Kind:      ipc.ErrTargetMismatch,
					Code:      3,
					Retryable: false,
					Message:   fmt.Sprintf("session %q uses a ProxyCommand, not requested ProxyCommand=none", sess.alias),
				}
			}
		} else if actualPC != target.ProxyCommand {
			return &ipc.CodedError{
				Kind:      ipc.ErrTargetMismatch,
				Code:      3,
				Retryable: false,
				Message:   fmt.Sprintf("session %q ProxyCommand does not match requested ProxyCommand", sess.alias),
			}
		}
	}
	if target.IPFamily != "" {
		ip := sess.remoteIP
		if ip == nil {
			ip = net.ParseIP(strings.Trim(sess.effectiveHostName(), "[]"))
		}
		if ip == nil {
			return &ipc.CodedError{
				Kind:      ipc.ErrTargetMismatch,
				Code:      3,
				Retryable: false,
				Message:   fmt.Sprintf("cannot verify -%s (IPv%s) on session %q (remote IP address unknown)", target.IPFamily, target.IPFamily, sess.alias),
				Hint:      "无法验证已建连接的 IP 协议族，已拒绝执行",
			}
		}
		isV4 := ip.To4() != nil
		if target.IPFamily == "4" && !isV4 {
			return &ipc.CodedError{
				Kind:      ipc.ErrTargetMismatch,
				Code:      3,
				Retryable: false,
				Message:   fmt.Sprintf("session %q uses IPv6 (%s), not requested IPv4 (-4)", sess.alias, ip.String()),
			}
		}
		if target.IPFamily == "6" && isV4 {
			return &ipc.CodedError{
				Kind:      ipc.ErrTargetMismatch,
				Code:      3,
				Retryable: false,
				Message:   fmt.Sprintf("session %q uses IPv4 (%s), not requested IPv6 (-6)", sess.alias, ip.String()),
			}
		}
	}
	return nil
}

func (b *Backend) verifyProxyJumpMatch(sess *activeSession, requested string) error {
	actualRaw := sess.effectiveProxyJump()
	actualHops := splitProxyJumps(actualRaw)
	if requested == "none" {
		if len(actualHops) > 0 || sess.effectiveProxyCommand() != "" {
			return &ipc.CodedError{
				Kind:      ipc.ErrTargetMismatch,
				Code:      3,
				Retryable: false,
				Message:   fmt.Sprintf("session %q uses proxy (%q), not requested direct connection (-J none)", sess.alias, actualRaw),
				Hint:      "请使用直连别名，或在托盘建立无跳板连接",
			}
		}
		return nil
	}

	reqHops := splitProxyJumps(requested)
	if len(reqHops) != len(actualHops) {
		return &ipc.CodedError{
			Kind:      ipc.ErrTargetMismatch,
			Code:      3,
			Retryable: false,
			Message:   fmt.Sprintf("session %q proxy path %q does not match requested ProxyJump %q", sess.alias, actualRaw, requested),
			Hint:      "请为不同跳板路径保存独立别名并在托盘连接后复用",
		}
	}

	for i, reqHop := range reqHops {
		if strings.EqualFold(reqHop, actualHops[i]) {
			continue
		}
		// If resolved hop metadata is recorded, allow matching canonical host/port/user representation.
		if i < len(sess.proxyHops) {
			rh := sess.proxyHops[i]
			parsed, _, perr := ipc.ParseTargetSpec(ipc.TargetParseInput{RawHost: reqHop})
			if perr == nil && ipc.EqualHostAddr(parsed.Host, rh.hostName) {
				if parsed.ExplicitUser && parsed.User != rh.user {
					return &ipc.CodedError{
						Kind:      ipc.ErrTargetMismatch,
						Code:      3,
						Retryable: false,
						Message:   fmt.Sprintf("session %q ProxyJump hop %d user %q does not match requested %q", sess.alias, i+1, rh.user, parsed.User),
					}
				}
				if parsed.ExplicitPort && parsed.Port != rh.port {
					return &ipc.CodedError{
						Kind:      ipc.ErrTargetMismatch,
						Code:      3,
						Retryable: false,
						Message:   fmt.Sprintf("session %q ProxyJump hop %d port %d does not match requested %d", sess.alias, i+1, rh.port, parsed.Port),
					}
				}
				continue
			}
		}
		return &ipc.CodedError{
			Kind:      ipc.ErrTargetMismatch,
			Code:      3,
			Retryable: false,
			Message:   fmt.Sprintf("session %q proxy path %q does not match requested ProxyJump %q", sess.alias, actualRaw, requested),
			Hint:      "请使用匹配该跳板路径的别名，不要在已建连接上用 -J 临时切换跳板机",
		}
	}
	return nil
}

// matchSession enforces strict P0-1 target resolution:
//  1. Exact alias lookup first (RawHost, then Host). If found and any explicit constraint
//     (user/port/proxy/hostname/ip-family) conflicts, reject immediately WITHOUT falling back.
//  2. Address fallback only when no exact alias exists: collect ALL matching sessions.
//     Execute only on a unique match; >1 returns ErrTargetAmbiguous with candidate aliases only;
//     0 returns ErrTargetMismatch (if same address had mismatched constraints) or ErrNotConnected.
func (b *Backend) matchSession(target ipc.TargetSpec) (*activeSession, error) {
	valid, err := target.Validate()
	if err != nil {
		return nil, err
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	// Step 1: Exact alias match (never fall back on constraint mismatch).
	if sess, ok := b.sessions[valid.RawHost]; ok {
		if verr := b.verifySessionConstraints(sess, valid); verr != nil {
			return nil, verr
		}
		return sess, nil
	}
	if valid.Host != "" && valid.Host != valid.RawHost {
		if sess, ok := b.sessions[valid.Host]; ok {
			if verr := b.verifySessionConstraints(sess, valid); verr != nil {
				return nil, verr
			}
			return sess, nil
		}
	}

	// Step 2: Address fallback — collect ALL candidates matching the target address.
	var (
		matched     []*activeSession
		sameAddress []*activeSession
		firstErr    error
	)
	for _, sess := range b.sessions {
		if !ipc.EqualHostAddr(sess.effectiveHostName(), valid.Host) {
			continue
		}
		sameAddress = append(sameAddress, sess)
		if verr := b.verifySessionConstraints(sess, valid); verr != nil {
			if firstErr == nil {
				firstErr = verr
			}
			continue
		}
		matched = append(matched, sess)
	}

	if len(matched) == 1 {
		return matched[0], nil
	}
	if len(matched) > 1 {
		aliases := make([]string, len(matched))
		for i, s := range matched {
			aliases[i] = s.alias
		}
		sort.Strings(aliases)
		return nil, &ipc.CodedError{
			Kind:       ipc.ErrTargetAmbiguous,
			Code:       3,
			Retryable:  false,
			Candidates: aliases,
			Message:    fmt.Sprintf("ambiguous target %q matches %d connected sessions: %s", valid.RawHost, len(aliases), strings.Join(aliases, ", ")),
			Hint:       "请改用唯一主机别名，或补充 -l/-p/-J 精确限定目标会话",
		}
	}
	if len(sameAddress) > 0 && firstErr != nil {
		return nil, firstErr
	}
	return nil, &ipc.CodedError{
		Kind:      ipc.ErrNotConnected,
		Code:      1,
		Retryable: false,
		Message:   fmt.Sprintf("host %q is not connected", valid.RawHost),
		Hint:      "请在系统托盘打开该主机的连接开关后重试",
	}
}

// lookupSession preserves a convenience lookup helper for internal tests.
func (b *Backend) lookupSession(host string) (*activeSession, bool) {
	spec, _, err := ipc.ParseTargetSpec(ipc.TargetParseInput{RawHost: host})
	if err != nil {
		return nil, false
	}
	sess, err := b.matchSession(spec)
	if err != nil {
		return nil, false
	}
	return sess, true
}
