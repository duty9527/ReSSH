package importer

import (
	"encoding/json"
	"path/filepath"
	"strings"
)

func looksLikeFinalShell(ext, content string) bool {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	objs, ok := decodeFinalShellObjects(trimmed)
	if !ok || len(objs) == 0 {
		return false
	}
	for _, m := range objs {
		if hasAnyKey(m, "session.protocol", "session.target", "session.label") {
			return false
		}
		if hasAnyKey(m, "user_name", "authentication_type", "smart_acclerate") {
			return true
		}
		if ext == ".json" && hasAnyKey(m, "host") && hasAnyKey(m, "name", "port", "type", "protocol") {
			return true
		}
	}
	return false
}

func decodeFinalShellObjects(trimmed string) ([]map[string]any, bool) {
	if strings.HasPrefix(trimmed, "{") {
		var single map[string]any
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil, false
		}
		return []map[string]any{single}, true
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, false
		}
		return list, true
	}
	return nil, false
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func parseFinalShellContent(content, fallbackName, originPath string, startSeq int) []Candidate {
	trimmed := strings.TrimSpace(content)
	objs, ok := decodeFinalShellObjects(trimmed)
	if !ok || len(objs) == 0 {
		return nil
	}

	var out []Candidate
	seq := startSeq
	for _, obj := range objs {
		// Never touch password / secret_key / credential fields.
		if isFolder, ok := obj["is_folder"].(bool); ok && isFolder {
			continue
		}
		if !isFinalShellSSHObject(obj) {
			continue
		}

		host := stringField(obj, "host")
		if host == "" {
			continue
		}

		name := stringField(obj, "name")
		if name == "" {
			name = fallbackName
		}

		user := firstNonEmpty(
			stringField(obj, "user_name"),
			stringField(obj, "username"),
			stringField(obj, "user"),
		)

		port := 22
		if rawPort, exists := obj["port"]; exists && rawPort != nil {
			p, ok := parseFlexibleInt(rawPort)
			if !ok || p < 1 || p > 65535 {
				continue
			}
			port = p
		}

		var keys []string
		if kp := firstNonEmpty(stringField(obj, "private_key_path"), stringField(obj, "key_path")); kp != "" {
			keys = []string{kp}
		}

		cand, ok := buildCandidate(
			SourceFinalShell,
			name,
			originPath,
			name,
			host,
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
	return out
}

func isFinalShellSSHObject(obj map[string]any) bool {
	for _, k := range []string{"protocol", "conn_type"} {
		if v := stringField(obj, k); v != "" && !strings.EqualFold(v, "ssh") {
			return false
		}
	}
	if rawType, exists := obj["type"]; exists && rawType != nil {
		switch tv := rawType.(type) {
		case string:
			t := strings.TrimSpace(tv)
			if t != "" && !strings.EqualFold(t, "ssh") && t != "100" && t != "0" {
				return false
			}
		case float64:
			// FinalShell ConnectConfig uses type=100 for SSH and type=101 for RDP / non-SSH.
			n := int(tv)
			if n != 0 && n != 100 {
				return false
			}
		}
	}
	return true
}

func stringField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func parseFinalShellFile(path string, startSeq int) ([]Candidate, error) {
	content, err := readBoundedTextFile(path)
	if err != nil {
		return nil, err
	}
	fallbackName := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	return parseFinalShellContent(content, fallbackName, path, startSeq), nil
}
