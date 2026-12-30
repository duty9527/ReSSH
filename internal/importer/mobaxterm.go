package importer

import (
	"strconv"
	"strings"
)

func looksLikeMobaXterm(base, content string) bool {
	if strings.Contains(strings.ToLower(base), "mobaxterm") && strings.HasSuffix(strings.ToLower(base), ".ini") {
		return true
	}
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if isMobaBookmarksSectionHeader(line) {
			return true
		}
	}
	return false
}

func isMobaBookmarksSectionHeader(trimmedLine string) bool {
	if !strings.HasPrefix(trimmedLine, "[") || !strings.HasSuffix(trimmedLine, "]") {
		return false
	}
	sec := strings.ToLower(strings.TrimSpace(trimmedLine[1 : len(trimmedLine)-1]))
	return sec == "bookmarks" || strings.HasPrefix(sec, "bookmarks_") || strings.HasPrefix(sec, "bookmarks")
}

func parseMobaXtermContent(content, originPath string, startSeq int) []Candidate {
	var out []Candidate
	inBookmarks := false
	seq := startSeq

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inBookmarks = isMobaBookmarksSectionHeader(line)
			continue
		}
		if !inBookmarks {
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		name := strings.TrimSpace(line[:eq])
		if strings.EqualFold(name, "SubRep") || strings.EqualFold(name, "ImgNum") || isForbiddenSecretKey(strings.ToLower(name)) {
			continue
		}

		rhs := strings.TrimSpace(line[eq+1:])
		if !strings.HasPrefix(rhs, "#") {
			continue
		}
		// Format: #<icon>#<type>%<host>%<port>%<user>%...[#<fontSettings>...]
		afterFirstHash := rhs[1:]
		secondHash := strings.IndexByte(afterFirstHash, '#')
		if secondHash < 0 {
			continue
		}
		payload := afterFirstHash[secondHash+1:]
		if nextHash := strings.IndexByte(payload, '#'); nextHash >= 0 {
			payload = payload[:nextHash]
		}

		fields := strings.Split(payload, "%")
		if len(fields) < 2 {
			continue
		}
		// Session type 0 = SSH. Ignore RDP (4), VNC (5), Telnet (1), SFTP (7), FTP (6), Serial (8), etc.
		if strings.TrimSpace(fields[0]) != "0" {
			continue
		}

		host := strings.TrimSpace(fields[1])
		if host == "" {
			continue
		}

		port := 22
		if len(fields) > 2 {
			if rawPort := strings.TrimSpace(fields[2]); rawPort != "" {
				p, err := strconv.Atoi(rawPort)
				if err != nil || p < 1 || p > 65535 {
					continue
				}
				port = p
			}
		}

		user := ""
		if len(fields) > 3 {
			user = strings.TrimSpace(fields[3])
		}

		var keys []string
		if len(fields) > 14 {
			rawKey := strings.TrimSpace(fields[14])
			if rawKey != "" && rawKey != "0" && rawKey != "-1" && !strings.EqualFold(rawKey, "<none>") {
				if isLikelyMobaKey(rawKey) {
					keys = []string{rawKey}
				}
			}
		}

		cand, ok := buildCandidate(
			SourceMobaXterm,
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

func isLikelyMobaKey(raw string) bool {
	s := stripMatchingQuotes(raw)
	lower := strings.ToLower(s)
	if strings.HasSuffix(lower, ".ppk") || strings.HasPrefix(lower, "_profiledir_") || strings.HasPrefix(lower, "_homedir_") {
		return true
	}
	return isLikelyFilePath(s)
}

func parseMobaXtermFile(path string, startSeq int) ([]Candidate, error) {
	content, err := readBoundedTextFile(path)
	if err != nil {
		return nil, err
	}
	return parseMobaXtermContent(content, path, startSeq), nil
}
