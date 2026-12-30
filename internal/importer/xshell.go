package importer

import (
	"path/filepath"
	"strconv"
	"strings"
)

func looksLikeXshell(ext, content string) bool {
	if ext == ".xsh" {
		return true
	}
	lower := strings.ToLower(content)
	return strings.Contains(lower, "[connection]") || strings.Contains(lower, "[connection:authentication]")
}

func parseXshellContent(content, originName, originPath string, seq int) []Candidate {
	sections := parseSimpleINI(content)
	conn := sections["connection"]
	if len(conn) == 0 {
		return nil
	}

	proto := strings.TrimSpace(conn["protocol"])
	if !strings.EqualFold(proto, "ssh") {
		return nil
	}

	host := strings.TrimSpace(conn["host"])
	if host == "" {
		return nil
	}

	port := 22
	if rawPort := strings.TrimSpace(conn["port"]); rawPort != "" {
		p, err := strconv.Atoi(rawPort)
		if err != nil || p < 1 || p > 65535 {
			return nil
		}
		port = p
	}

	auth := sections["connection:authentication"]
	if len(auth) == 0 {
		auth = sections["authentication"]
	}

	// Strictly read only non-secret fields (UserName and UserKey); never read Password.
	user := firstNonEmpty(auth["username"], conn["username"])
	userKey := firstNonEmpty(auth["userkey"], auth["userkeyfile"], auth["publickeyfile"])

	var keys []string
	if userKey != "" {
		keys = []string{userKey}
	}

	cand, ok := buildCandidate(
		SourceXshell,
		originName,
		originPath,
		originName,
		host,
		user,
		port,
		keys,
		true, // Xshell UserKey is frequently an internal key name rather than a file path.
		"",
		"",
		seq,
	)
	if !ok {
		return nil
	}
	return []Candidate{cand}
}

func parseXshellFile(path string, seq int) ([]Candidate, error) {
	content, err := readBoundedTextFile(path)
	if err != nil {
		return nil, err
	}
	originName := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	return parseXshellContent(content, originName, path, seq), nil
}

// parseSimpleINI parses standard [Section] Key=Value INI text into lowercased section and key maps.
func parseSimpleINI(content string) map[string]map[string]string {
	out := make(map[string]map[string]string)
	curSec := ""
	out[curSec] = make(map[string]string)

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			curSec = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if out[curSec] == nil {
				out[curSec] = make(map[string]string)
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:eq]))
		// Never store any password/secret key in memory maps.
		if isForbiddenSecretKey(k) {
			continue
		}
		v := stripMatchingQuotes(strings.TrimSpace(line[eq+1:]))
		out[curSec][k] = v
	}
	return out
}

func isForbiddenSecretKey(lowerKey string) bool {
	return strings.Contains(lowerKey, "password") ||
		strings.Contains(lowerKey, "passwd") ||
		strings.Contains(lowerKey, "passphrase") ||
		strings.Contains(lowerKey, "credential") ||
		strings.Contains(lowerKey, "secret")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
