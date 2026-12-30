package importer

import (
	"net/url"
	"strings"
)

const puttyOriginLabel = "注册表会话"

func decodePuTTYSessionName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if decoded, err := url.PathUnescape(trimmed); err == nil {
		return strings.TrimSpace(decoded)
	}
	return trimmed
}

func convertPuTTYSessions(sessions []PuTTYSession, startSeq int) []Candidate {
	if len(sessions) == 0 {
		return nil
	}
	out := make([]Candidate, 0, len(sessions))
	seq := startSeq

	for _, s := range sessions {
		rawTrim := strings.TrimSpace(s.Name)
		name := decodePuTTYSessionName(rawTrim)
		if name == "" || strings.EqualFold(name, "Default Settings") || strings.EqualFold(rawTrim, "Default%20Settings") {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(s.Protocol), "ssh") {
			continue
		}
		hostSpec := strings.TrimSpace(s.HostName)
		if hostSpec == "" {
			continue
		}

		var keys []string
		if pk := strings.TrimSpace(s.PublicKeyFile); pk != "" {
			keys = []string{pk}
		}

		cand, ok := buildCandidate(
			SourcePuTTY,
			name,
			"",
			name,
			hostSpec,
			strings.TrimSpace(s.UserName),
			s.Port,
			keys,
			true,
			"",
			"",
			seq,
		)
		if ok {
			out = append(out, cand)
			seq++
		}
	}
	return out
}
