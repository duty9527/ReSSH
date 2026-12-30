package importer

import (
	"path/filepath"
	"strconv"
	"strings"
)

func isSkippedSecureCRTFile(base string) bool {
	return strings.EqualFold(base, "__FolderData__.ini") || strings.EqualFold(base, "Default.ini")
}

func looksLikeSecureCRT(base, content string) bool {
	if isSkippedSecureCRTFile(base) {
		return false
	}
	lower := strings.ToLower(content)
	return strings.Contains(lower, `s:"protocol name"=`) || strings.Contains(lower, `s:"hostname"=`)
}

func parseSecureCRTContent(content, originName, originPath string, seq int) []Candidate {
	strVals := make(map[string]string)
	dwordVals := make(map[string]string)

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if len(line) < 5 || line[1] != ':' || line[2] != '"' {
			continue
		}
		prefix := line[0]
		endQuote := strings.Index(line[3:], `"=`)
		if endQuote < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[3 : 3+endQuote]))
		// Strictly ignore Password / Password V2 / credential lines.
		if isForbiddenSecretKey(key) {
			continue
		}
		val := strings.TrimSpace(line[3+endQuote+2:])
		switch prefix {
		case 'S', 's':
			strVals[key] = val
		case 'D', 'd':
			dwordVals[key] = val
		}
	}

	proto := strings.TrimSpace(strVals["protocol name"])
	isSSH2 := strings.EqualFold(proto, "ssh2")
	isSSH1 := strings.EqualFold(proto, "ssh1")
	if !isSSH2 && !isSSH1 {
		return nil
	}

	host := strings.TrimSpace(strVals["hostname"])
	if host == "" {
		return nil
	}

	port := 22
	var rawHexPort string
	if isSSH1 {
		rawHexPort = firstNonEmpty(dwordVals["[ssh1] port"], dwordVals["[ssh2] port"], dwordVals["port"])
	} else {
		rawHexPort = firstNonEmpty(dwordVals["[ssh2] port"], dwordVals["[ssh1] port"], dwordVals["port"])
	}
	if rawHexPort != "" {
		cleanHex := strings.TrimPrefix(strings.ToLower(rawHexPort), "0x")
		parsedPort, err := strconv.ParseUint(cleanHex, 16, 32)
		if err != nil || parsedPort > 65535 {
			return nil
		}
		if parsedPort > 0 {
			port = int(parsedPort)
		}
	}

	user := strings.TrimSpace(strVals["username"])
	idFile := firstNonEmpty(strVals["identity filename v2"], strVals["identity filename"])
	var keys []string
	if idFile != "" {
		keys = []string{idFile}
	}

	cand, ok := buildCandidate(
		SourceSecureCRT,
		originName,
		originPath,
		originName,
		host,
		user,
		port,
		keys,
		true,
		"",
		"",
		seq,
	)
	if !ok {
		return nil
	}
	return []Candidate{cand}
}

func parseSecureCRTFile(path string, seq int) ([]Candidate, error) {
	base := filepath.Base(path)
	if isSkippedSecureCRTFile(base) {
		return nil, nil
	}
	content, err := readBoundedTextFile(path)
	if err != nil {
		return nil, err
	}
	originName := strings.TrimSuffix(base, filepath.Ext(base))
	return parseSecureCRTContent(content, originName, path, seq), nil
}
