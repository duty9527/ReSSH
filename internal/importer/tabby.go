package importer

import (
	"fmt"
	"strconv"
	"strings"
)

func looksLikeTabby(ext, content string) bool {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" || trimmed[0] == '{' || trimmed[0] == '[' {
		return false
	}
	for _, rawLine := range strings.Split(content, "\n") {
		t := strings.TrimSpace(stripYAMLComment(rawLine))
		if t == "profiles:" || strings.HasPrefix(t, "profiles:") {
			return true
		}
	}
	return (ext == ".yaml" || ext == ".yml") && strings.Contains(content, "type:")
}

type tabbyRawProfile struct {
	id          string
	name        string
	profileType string
	host        string
	port        int
	portInvalid bool
	user        string
	privateKeys []string
	jumpHost    string
}

func parseTabbyContent(content, originPath string, startSeq int) ([]Candidate, bool) {
	doc := parseYAMLDocument(content)
	if doc == nil || doc.kind != yamlMap {
		return nil, false
	}
	profilesNode, hasProfiles := doc.mapVal["profiles"]
	if !hasProfiles {
		return nil, false
	}
	if profilesNode == nil || profilesNode.kind != yamlSeq || len(profilesNode.seqVal) == 0 {
		return nil, true
	}

	var sshProfiles []tabbyRawProfile
	for _, item := range profilesNode.seqVal {
		if item == nil || item.kind != yamlMap {
			continue
		}
		pType := item.scalarField("type")
		if !strings.EqualFold(pType, "ssh") {
			continue
		}
		opts := item.mapVal["options"]
		if opts == nil || opts.kind != yamlMap {
			continue
		}
		host := opts.scalarField("host")
		if strings.TrimSpace(host) == "" {
			continue
		}

		p := tabbyRawProfile{
			id:          item.scalarField("id"),
			name:        item.scalarField("name"),
			profileType: pType,
			host:        host,
			port:        22,
			user:        opts.scalarField("user"),
			jumpHost:    opts.scalarField("jumpHost"),
		}
		if rawPort := opts.scalarField("port"); rawPort != "" {
			num, err := strconv.Atoi(rawPort)
			if err != nil || num < 1 || num > 65535 {
				p.portInvalid = true
			} else {
				p.port = num
			}
		}
		if pkNode := opts.mapVal["privateKeys"]; pkNode != nil {
			switch pkNode.kind {
			case yamlSeq:
				for _, el := range pkNode.seqVal {
					if el != nil && el.kind == yamlScalar && strings.TrimSpace(el.strVal) != "" {
						p.privateKeys = append(p.privateKeys, strings.TrimSpace(el.strVal))
					}
				}
			case yamlScalar:
				if strings.TrimSpace(pkNode.strVal) != "" {
					p.privateKeys = append(p.privateKeys, strings.TrimSpace(pkNode.strVal))
				}
			}
		} else if singlePK := opts.scalarField("privateKey"); singlePK != "" {
			p.privateKeys = append(p.privateKeys, singlePK)
		}

		if !p.portInvalid {
			sshProfiles = append(sshProfiles, p)
		}
	}

	if len(sshProfiles) == 0 {
		return nil, true
	}

	// Pass 1: assign unique sanitized aliases within this Tabby config and index by profile id & name.
	assignedAliases := make([]string, len(sshProfiles))
	usedAliases := make(map[string]struct{}, len(sshProfiles))
	byID := make(map[string]int, len(sshProfiles))
	byName := make(map[string]int, len(sshProfiles))
	byNameFold := make(map[string]int, len(sshProfiles))

	for i, p := range sshProfiles {
		base := SanitizeAlias(p.name, p.host)
		alias := base
		if _, exists := usedAliases[alias]; exists {
			for n := 2; ; n++ {
				cand := fmt.Sprintf("%s-%d", base, n)
				if _, taken := usedAliases[cand]; !taken {
					alias = cand
					break
				}
			}
		}
		usedAliases[alias] = struct{}{}
		assignedAliases[i] = alias

		if id := strings.TrimSpace(p.id); id != "" {
			if _, exists := byID[id]; !exists {
				byID[id] = i
			}
		}
		if nm := strings.TrimSpace(p.name); nm != "" {
			if _, exists := byName[nm]; !exists {
				byName[nm] = i
			}
			lowerNm := strings.ToLower(nm)
			if _, exists := byNameFold[lowerNm]; !exists {
				byNameFold[lowerNm] = i
			}
		}
	}

	// Pass 2: build Candidate entries with jumpHost mapped to target profile alias.
	out := make([]Candidate, 0, len(sshProfiles))
	seq := startSeq
	for i, p := range sshProfiles {
		proxyJump := ""
		extraWarn := ""
		if jh := strings.TrimSpace(p.jumpHost); jh != "" {
			if idx, ok := byID[jh]; ok && idx != i {
				proxyJump = assignedAliases[idx]
			} else if idx, ok := byName[jh]; ok && idx != i {
				proxyJump = assignedAliases[idx]
			} else if idx, ok := byNameFold[strings.ToLower(jh)]; ok && idx != i {
				proxyJump = assignedAliases[idx]
			} else if strings.HasPrefix(strings.ToLower(jh), "ssh:") {
				// Unresolvable internal Tabby profile ID.
				extraWarn = warnMissingJump
			} else {
				proxyJump = SanitizeAlias(jh, "")
			}
		}

		cand, ok := buildCandidate(
			SourceTabby,
			p.name,
			originPath,
			assignedAliases[i],
			p.host,
			p.user,
			p.port,
			p.privateKeys,
			false,
			proxyJump,
			extraWarn,
			seq,
		)
		if ok {
			out = append(out, cand)
			seq++
		}
	}
	return out, true
}

func parseTabbyFile(path string, startSeq int) ([]Candidate, error) {
	content, err := readBoundedTextFile(path)
	if err != nil {
		return nil, err
	}
	cands, _ := parseTabbyContent(content, path, startSeq)
	return cands, nil
}

// --- Pure-Go zero-dependency YAML subset parser tailored for Tabby config.yaml ---

type yamlKind uint8

const (
	yamlScalar yamlKind = iota
	yamlMap
	yamlSeq
)

type yamlNode struct {
	kind   yamlKind
	strVal string
	mapVal map[string]*yamlNode
	seqVal []*yamlNode
}

func (n *yamlNode) scalarField(key string) string {
	if n == nil || n.kind != yamlMap {
		return ""
	}
	child := n.mapVal[key]
	if child == nil || child.kind != yamlScalar {
		return ""
	}
	return strings.TrimSpace(child.strVal)
}

type yamlLine struct {
	indent int
	text   string
}

func parseYAMLDocument(content string) *yamlNode {
	rawLines := strings.Split(content, "\n")
	lines := make([]yamlLine, 0, len(rawLines))
	for _, raw := range rawLines {
		raw = strings.TrimRight(raw, "\r")
		indent := countYAMLIndent(raw)
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if indent == 0 && (trimmed == "---" || trimmed == "...") {
			continue
		}
		cleaned := strings.TrimSpace(stripYAMLComment(raw[indent:]))
		if cleaned == "" {
			continue
		}
		lines = append(lines, yamlLine{indent: indent, text: cleaned})
	}
	if len(lines) == 0 {
		return &yamlNode{kind: yamlMap, mapVal: map[string]*yamlNode{}}
	}
	node, _ := parseYAMLBlock(lines, 0, lines[0].indent)
	return node
}

func countYAMLIndent(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func parseYAMLBlock(lines []yamlLine, idx int, minIndent int) (*yamlNode, int) {
	if idx >= len(lines) || lines[idx].indent < minIndent {
		return nil, idx
	}
	if isYAMLSeqLine(lines[idx].text) {
		return parseYAMLSeq(lines, idx, lines[idx].indent)
	}
	return parseYAMLMap(lines, idx, lines[idx].indent)
}

func isYAMLSeqLine(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ") || strings.HasPrefix(text, "-\t")
}

func parseYAMLSeq(lines []yamlLine, idx int, seqIndent int) (*yamlNode, int) {
	seq := &yamlNode{kind: yamlSeq}
	for idx < len(lines) {
		ln := lines[idx]
		if ln.indent < seqIndent || ln.indent != seqIndent || !isYAMLSeqLine(ln.text) {
			break
		}

		rest := strings.TrimSpace(ln.text[1:])
		idx++

		if rest == "" {
			if idx < len(lines) && lines[idx].indent > seqIndent {
				child, nextIdx := parseYAMLBlock(lines, idx, lines[idx].indent)
				seq.seqVal = append(seq.seqVal, child)
				idx = nextIdx
			} else {
				seq.seqVal = append(seq.seqVal, &yamlNode{kind: yamlScalar, strVal: ""})
			}
			continue
		}

		if isYAMLBlockScalarHeader(rest) {
			idx = skipYAMLBlockScalar(lines, idx, seqIndent)
			seq.seqVal = append(seq.seqVal, &yamlNode{kind: yamlScalar})
			continue
		}

		if strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, "[") {
			seq.seqVal = append(seq.seqVal, parseYAMLFlowValue(rest))
			continue
		}

		if key, valPart, isKV := splitYAMLKeyValue(rest); isKV {
			itemMap := &yamlNode{kind: yamlMap, mapVal: make(map[string]*yamlNode)}
			itemIndent := seqIndent + 2
			if idx < len(lines) && lines[idx].indent > seqIndent {
				itemIndent = lines[idx].indent
			}
			valNode, nextIdx := resolveYAMLMapValue(lines, idx, seqIndent, valPart)
			idx = nextIdx
			if !isForbiddenSecretKey(strings.ToLower(key)) {
				itemMap.mapVal[key] = valNode
			}
			if idx < len(lines) && lines[idx].indent > seqIndent && !isYAMLSeqLine(lines[idx].text) {
				extraMap, nextIdx2 := parseYAMLMapInto(itemMap, lines, idx, itemIndent, seqIndent)
				itemMap = extraMap
				idx = nextIdx2
			}
			seq.seqVal = append(seq.seqVal, itemMap)
			continue
		}

		seq.seqVal = append(seq.seqVal, &yamlNode{kind: yamlScalar, strVal: unquoteYAMLScalar(rest)})
	}
	return seq, idx
}

func parseYAMLMap(lines []yamlLine, idx int, mapIndent int) (*yamlNode, int) {
	m := &yamlNode{kind: yamlMap, mapVal: make(map[string]*yamlNode)}
	return parseYAMLMapInto(m, lines, idx, mapIndent, mapIndent-1)
}

func parseYAMLMapInto(m *yamlNode, lines []yamlLine, idx int, mapIndent int, floorIndent int) (*yamlNode, int) {
	for idx < len(lines) {
		ln := lines[idx]
		if ln.indent <= floorIndent || ln.indent < mapIndent {
			break
		}
		if isYAMLSeqLine(ln.text) {
			break
		}
		key, valPart, ok := splitYAMLKeyValue(ln.text)
		if !ok {
			idx++
			continue
		}
		curIndent := ln.indent
		idx++

		valNode, nextIdx := resolveYAMLMapValue(lines, idx, curIndent, valPart)
		idx = nextIdx
		// Never retain password/vault/secret fields in parsed AST.
		if !isForbiddenSecretKey(strings.ToLower(key)) && !strings.EqualFold(key, "vault") {
			m.mapVal[key] = valNode
		}
	}
	return m, idx
}

func resolveYAMLMapValue(lines []yamlLine, idx int, keyIndent int, valPart string) (*yamlNode, int) {
	valPart = strings.TrimSpace(valPart)
	if isYAMLBlockScalarHeader(valPart) {
		nextIdx := skipYAMLBlockScalar(lines, idx, keyIndent)
		return &yamlNode{kind: yamlScalar}, nextIdx
	}
	if valPart != "" {
		if strings.HasPrefix(valPart, "[") || strings.HasPrefix(valPart, "{") {
			return parseYAMLFlowValue(valPart), idx
		}
		return &yamlNode{kind: yamlScalar, strVal: unquoteYAMLScalar(valPart)}, idx
	}
	if idx < len(lines) {
		next := lines[idx]
		// Note: in valid YAML, block sequence items under a mapping key may have indent == keyIndent
		// (e.g. "profiles:\n- type: ssh") or indent > keyIndent ("profiles:\n  - type: ssh").
		if next.indent > keyIndent || (next.indent == keyIndent && isYAMLSeqLine(next.text)) {
			return parseYAMLBlock(lines, idx, next.indent)
		}
	}
	return &yamlNode{kind: yamlScalar, strVal: ""}, idx
}

func isYAMLBlockScalarHeader(s string) bool {
	if s == "" {
		return false
	}
	if s[0] != '|' && s[0] != '>' {
		return false
	}
	rest := strings.TrimSpace(s[1:])
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if c != '+' && c != '-' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func skipYAMLBlockScalar(lines []yamlLine, idx int, parentIndent int) int {
	for idx < len(lines) && lines[idx].indent > parentIndent {
		idx++
	}
	return idx
}

func splitYAMLKeyValue(s string) (key, val string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", false
	}
	if s[0] == '"' || s[0] == '\'' {
		quote := s[0]
		i := 1
		for i < len(s) {
			if s[i] == '\\' && quote == '"' && i+1 < len(s) {
				i += 2
				continue
			}
			if s[i] == '\'' && quote == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i += 2
				continue
			}
			if s[i] == quote {
				keyRaw := s[:i+1]
				rem := strings.TrimSpace(s[i+1:])
				if strings.HasPrefix(rem, ":") {
					after := rem[1:]
					if after == "" || after[0] == ' ' || after[0] == '\t' {
						return unquoteYAMLScalar(keyRaw), strings.TrimSpace(after), true
					}
				}
				return "", "", false
			}
			i++
		}
		return "", "", false
	}

	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				k := strings.TrimSpace(s[:i])
				if k == "" {
					return "", "", false
				}
				v := ""
				if i+1 < len(s) {
					v = strings.TrimSpace(s[i+1:])
				}
				return k, v, true
			}
		}
	}
	return "", "", false
}

func parseYAMLFlowValue(s string) *yamlNode {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		seq := &yamlNode{kind: yamlSeq}
		if inner == "" {
			return seq
		}
		for _, part := range splitYAMLFlowItems(inner) {
			seq.seqVal = append(seq.seqVal, parseYAMLFlowValue(part))
		}
		return seq
	}
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		m := &yamlNode{kind: yamlMap, mapVal: make(map[string]*yamlNode)}
		if inner == "" {
			return m
		}
		for _, part := range splitYAMLFlowItems(inner) {
			if k, v, ok := splitYAMLKeyValue(part); ok && !isForbiddenSecretKey(strings.ToLower(k)) {
				m.mapVal[k] = parseYAMLFlowValue(v)
			}
		}
		return m
	}
	return &yamlNode{kind: yamlScalar, strVal: unquoteYAMLScalar(s)}
}

func splitYAMLFlowItems(s string) []string {
	var items []string
	var cur strings.Builder
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			cur.WriteByte(c)
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == '\'' && quote == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
			cur.WriteByte(c)
		case '[', '{':
			depth++
			cur.WriteByte(c)
		case ']', '}':
			if depth > 0 {
				depth--
			}
			cur.WriteByte(c)
		case ',':
			if depth == 0 {
				if item := strings.TrimSpace(cur.String()); item != "" {
					items = append(items, item)
				}
				cur.Reset()
				continue
			}
			cur.WriteByte(c)
		default:
			cur.WriteByte(c)
		}
	}
	if item := strings.TrimSpace(cur.String()); item != "" {
		items = append(items, item)
	}
	return items
}

func stripYAMLComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				continue
			}
			if c == '\'' && quote == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

func unquoteYAMLScalar(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
				switch inner[i] {
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case '"':
					b.WriteByte('"')
				case '\\':
					b.WriteByte('\\')
				default:
					b.WriteByte(inner[i])
				}
				continue
			}
			b.WriteByte(inner[i])
		}
		return b.String()
	}
	if s == "~" || strings.EqualFold(s, "null") {
		return ""
	}
	return s
}
