package importer

import (
	"strconv"
	"strings"
)

type openSSHBlock struct {
	patterns       []string
	isSkippedMatch bool
	hostName       *string
	user           *string
	port           *int
	identityFiles  []string
	proxyJump      *string
}

func looksLikeOpenSSH(content string) bool {
	sawHost := false
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Reject INI [Section] headers, JSON payloads, or SecureCRT S:"..." lines.
		if strings.HasPrefix(line, "[") || strings.HasPrefix(line, "{") {
			return false
		}
		key, rest, ok := extractSSHDirective(line)
		if !ok || !isSSHKeyword(key) {
			return false
		}
		if strings.EqualFold(key, "host") && len(tokenizeSSHArgs(rest)) > 0 {
			sawHost = true
		}
	}
	return sawHost
}

func isSSHKeyword(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func parseOpenSSHContent(content, originPath string, startSeq int) []Candidate {
	global := &openSSHBlock{patterns: []string{"*"}}
	blocks := []*openSSHBlock{global}
	cur := global

	var aliases []string
	seenAliases := make(map[string]struct{})

	for _, rawLine := range strings.Split(content, "\n") {
		s := strings.TrimLeft(rawLine, " \t\r")
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		key, rest, ok := extractSSHDirective(s)
		if !ok || key == "" {
			continue
		}

		switch strings.ToLower(key) {
		case "host":
			pats := tokenizeSSHArgs(rest)
			if len(pats) == 0 {
				continue
			}
			blk := &openSSHBlock{patterns: pats}
			blocks = append(blocks, blk)
			cur = blk
			for _, pat := range pats {
				if isConcreteSSHAlias(pat) {
					if _, exists := seenAliases[pat]; !exists {
						seenAliases[pat] = struct{}{}
						aliases = append(aliases, pat)
					}
				}
			}

		case "match":
			args := tokenizeSSHArgs(rest)
			if len(args) == 1 && strings.EqualFold(args[0], "all") {
				blk := &openSSHBlock{patterns: []string{"*"}}
				blocks = append(blocks, blk)
				cur = blk
			} else {
				blk := &openSSHBlock{isSkippedMatch: true}
				blocks = append(blocks, blk)
				cur = blk
			}

		case "hostname":
			if cur.isSkippedMatch || cur.hostName != nil {
				continue
			}
			if toks := tokenizeSSHArgs(rest); len(toks) > 0 && toks[0] != "" {
				v := toks[0]
				cur.hostName = &v
			}

		case "user":
			if cur.isSkippedMatch || cur.user != nil {
				continue
			}
			if toks := tokenizeSSHArgs(rest); len(toks) > 0 && toks[0] != "" {
				v := toks[0]
				cur.user = &v
			}

		case "port":
			if cur.isSkippedMatch || cur.port != nil {
				continue
			}
			if toks := tokenizeSSHArgs(rest); len(toks) > 0 {
				if p, err := strconv.Atoi(toks[0]); err == nil && p >= 1 && p <= 65535 {
					cur.port = &p
				}
			}

		case "identityfile":
			if cur.isSkippedMatch {
				continue
			}
			for _, tok := range tokenizeSSHArgs(rest) {
				if tok == "" || strings.EqualFold(tok, "none") {
					continue
				}
				if !containsString(cur.identityFiles, tok) {
					cur.identityFiles = append(cur.identityFiles, tok)
				}
			}

		case "proxyjump":
			if cur.isSkippedMatch || cur.proxyJump != nil {
				continue
			}
			if toks := tokenizeSSHArgs(rest); len(toks) > 0 && toks[0] != "" {
				v := toks[0]
				cur.proxyJump = &v
			}
		}
	}

	if len(aliases) == 0 {
		return nil
	}

	out := make([]Candidate, 0, len(aliases))
	seq := startSeq
	for _, alias := range aliases {
		var (
			hostName      *string
			user          *string
			port          *int
			identityFiles []string
			proxyJump     *string
		)
		for _, blk := range blocks {
			if blk.isSkippedMatch || !matchSSHHostPatterns(blk.patterns, alias) {
				continue
			}
			if hostName == nil && blk.hostName != nil {
				hostName = blk.hostName
			}
			if user == nil && blk.user != nil {
				user = blk.user
			}
			if port == nil && blk.port != nil {
				port = blk.port
			}
			for _, idf := range blk.identityFiles {
				if !containsString(identityFiles, idf) {
					identityFiles = append(identityFiles, idf)
				}
			}
			if proxyJump == nil && blk.proxyJump != nil {
				proxyJump = blk.proxyJump
			}
		}

		effHost := alias
		if hostName != nil && *hostName != "" {
			effHost = expandSSHHostToken(*hostName, alias)
		}
		effUser := ""
		if user != nil {
			effUser = *user
		}
		effPort := 22
		if port != nil {
			effPort = *port
		}
		effJump := ""
		if proxyJump != nil && !strings.EqualFold(*proxyJump, "none") {
			effJump = *proxyJump
		}

		cand, ok := buildCandidate(
			SourceOpenSSH,
			alias,
			originPath,
			alias,
			effHost,
			effUser,
			effPort,
			identityFiles,
			false,
			effJump,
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

func isConcreteSSHAlias(pat string) bool {
	if pat == "" || strings.HasPrefix(pat, "!") || strings.HasPrefix(pat, "-") {
		return false
	}
	return !strings.ContainsAny(pat, "*? \t\r\n")
}

func expandSSHHostToken(raw, alias string) string {
	if !strings.Contains(raw, "%") {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw) + len(alias))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+1 < len(raw) {
			switch raw[i+1] {
			case 'h':
				b.WriteString(alias)
				i++
				continue
			case '%':
				b.WriteByte('%')
				i++
				continue
			}
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

func matchSSHHostPatterns(patterns []string, target string) bool {
	matchedPositive := false
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		if strings.HasPrefix(pat, "!") {
			neg := pat[1:]
			if neg != "" && matchSSHWildcard(neg, target) {
				return false
			}
			continue
		}
		if !matchedPositive && matchSSHWildcard(pat, target) {
			matchedPositive = true
		}
	}
	return matchedPositive
}

func matchSSHWildcard(pattern, s string) bool {
	px, sx := 0, 0
	nextPx, nextSx := 0, 0
	for px < len(pattern) || sx < len(s) {
		if px < len(pattern) {
			c := pattern[px]
			switch c {
			case '?':
				if sx < len(s) {
					px++
					sx++
					continue
				}
			case '*':
				nextPx = px
				nextSx = sx + 1
				px++
				continue
			default:
				if sx < len(s) && s[sx] == c {
					px++
					sx++
					continue
				}
			}
		}
		if nextSx > 0 && nextSx <= len(s) {
			px = nextPx
			sx = nextSx
			continue
		}
		return false
	}
	return true
}

func extractSSHDirective(s string) (key, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", "", false
	}
	var i int
	if s[0] == '"' {
		end := strings.IndexByte(s[1:], '"')
		if end < 0 {
			return "", "", false
		}
		key = s[1 : 1+end]
		i = 1 + end + 1
	} else {
		for i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '=' {
			i++
		}
		key = s[:i]
	}
	rem := strings.TrimLeft(s[i:], " \t")
	if strings.HasPrefix(rem, "=") {
		rem = strings.TrimLeft(rem[1:], " \t")
	}
	if rem == "" {
		return key, "", false
	}
	return key, strings.TrimRight(rem, " \t\r"), true
}

func tokenizeSSHArgs(s string) []string {
	var args []string
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r') {
			i++
		}
		if i >= n || s[i] == '#' {
			break
		}
		var tok strings.Builder
		for i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' {
			ch := s[i]
			if ch == '"' || ch == '\'' {
				quote := ch
				i++
				for i < n && s[i] != quote {
					if s[i] == '\\' && quote == '"' && i+1 < n && s[i+1] == '"' {
						i++
					}
					tok.WriteByte(s[i])
					i++
				}
				if i < n && s[i] == quote {
					i++
				}
				continue
			}
			tok.WriteByte(ch)
			i++
		}
		args = append(args, tok.String())
	}
	return args
}
