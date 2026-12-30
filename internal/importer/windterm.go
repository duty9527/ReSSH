package importer

import (
	"encoding/json"
	"strings"
)

func looksLikeWindTerm(ext, base, content string) bool {
	if ext == ".sessions" || strings.EqualFold(base, "user.sessions") {
		return true
	}
	trimmed := strings.TrimSpace(content)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	return strings.Contains(trimmed, `"session.protocol"`) ||
		strings.Contains(trimmed, `"session.target"`) ||
		strings.Contains(trimmed, `"sessions"`)
}

func decodeWindTermObjects(trimmed string) (items []map[string]any, hasSessionsRoot bool, ok bool) {
	if strings.HasPrefix(trimmed, "[") {
		var list []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, false, false
		}
		return list, false, true
	}
	if strings.HasPrefix(trimmed, "{") {
		var root map[string]any
		if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
			return nil, false, false
		}
		if rawSessions, exists := root["sessions"]; exists {
			if arr, isArr := rawSessions.([]any); isArr {
				out := make([]map[string]any, 0, len(arr))
				for _, el := range arr {
					if m, isMap := el.(map[string]any); isMap {
						out = append(out, m)
					}
				}
				return out, true, true
			}
		}
		return []map[string]any{root}, false, true
	}
	return nil, false, false
}

func parseWindTermContent(content, originPath string, explicitExt bool, startSeq int) ([]Candidate, bool) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, false
	}
	items, hasSessionsRoot, ok := decodeWindTermObjects(trimmed)
	if !ok {
		return nil, false
	}

	sawWindTermSchema := explicitExt || hasSessionsRoot
	var out []Candidate
	seq := startSeq
	for _, item := range items {
		// Support both WindTerm's flat "session.*" JSON keys and nested {"session": {...}} structures.
		var nested map[string]any
		if sub, isMap := item["session"].(map[string]any); isMap {
			nested = sub
			sawWindTermSchema = true
		}
		if hasAnyKey(item, "session.protocol", "session.target", "session.label", "session.uuid") {
			sawWindTermSchema = true
		}

		proto := firstNonEmpty(stringField(item, "session.protocol"), stringField(nested, "protocol"))
		if !strings.EqualFold(proto, "ssh") {
			continue
		}

		target := firstNonEmpty(stringField(item, "session.target"), stringField(nested, "target"))
		if target == "" {
			continue
		}

		label := firstNonEmpty(stringField(item, "session.label"), stringField(nested, "label"), target)
		user := firstNonEmpty(stringField(item, "session.user"), stringField(nested, "user"))

		port := 22
		if rawPort, hasFlat := item["session.port"]; hasFlat && rawPort != nil {
			p, ok := parseFlexibleInt(rawPort)
			if !ok || p < 1 || p > 65535 {
				continue
			}
			port = p
		} else if nested != nil {
			if rawNestedPort, hasNested := nested["port"]; hasNested && rawNestedPort != nil {
				p, ok := parseFlexibleInt(rawNestedPort)
				if !ok || p < 1 || p > 65535 {
					continue
				}
				port = p
			}
		}

		// Never read any password / secret / authentication token fields.
		privKey := firstNonEmpty(stringField(item, "session.privateKey"), stringField(nested, "privateKey"))
		var keys []string
		if privKey != "" {
			keys = []string{privKey}
		}

		cand, ok := buildCandidate(
			SourceWindTerm,
			label,
			originPath,
			label,
			target,
			user,
			port,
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
	if !sawWindTermSchema {
		return nil, false
	}
	return out, true
}

func parseWindTermFile(path string, startSeq int) ([]Candidate, error) {
	content, err := readBoundedTextFile(path)
	if err != nil {
		return nil, err
	}
	cands, _ := parseWindTermContent(content, path, true, startSeq)
	return cands, nil
}
