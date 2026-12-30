package importer

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"

	"ssh-continue/internal/core"
)

const (
	errMsgFileNotFound   = "导入文件不存在"
	errMsgPathIsDir      = "导入路径不能是目录"
	errMsgFileTooLarge   = "导入文件超过 16MB 大小限制"
	errMsgReadFileFailed = "读取导入文件失败"
	errMsgUnknownFormat  = "无法识别导入文件格式"

	warnSkippedPPK     = "已跳过 .ppk 私钥"
	warnSkippedNonPath = "已跳过非路径私钥"
	warnOversizedSkip  = "部分配置文件超过 16MB 已跳过"
	warnPuTTYReadError = "读取 PuTTY 会话失败"
	warnMissingJump    = "未找到关联的跳板机会话"

	noteAliasConflict = "名称已存在"
	noteHostDuplicate = "主机已存在"
)

var errOversizedFile = errors.New(errMsgFileTooLarge)

// SanitizeAlias converts a raw session name into a safe OpenSSH Host alias that is
// guaranteed to pass sshcfg.normalizeManagedHost validation.
func SanitizeAlias(raw, fallbackHost string) string {
	if clean := cleanAliasToken(raw); clean != "" {
		return clean
	}
	if clean := cleanAliasToken(fallbackHost); clean != "" {
		return clean
	}
	return "host"
}

func cleanAliasToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	lastDash := false
	for _, r := range s {
		if r == '*' || r == '?' || r == '!' {
			if b.Len() > 0 && !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
			continue
		}
		if unicode.IsLetter(r) || unicode.IsNumber(r) || r == '.' || r == '_' || r == '-' {
			if r == '-' {
				if b.Len() == 0 || lastDash {
					continue
				}
				b.WriteByte('-')
				lastDash = true
			} else {
				b.WriteRune(r)
				lastDash = false
			}
			continue
		}
		if b.Len() > 0 && !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" || res == "." || res == ".." {
		return ""
	}
	return res
}

// AnnotateConflicts compares candidates against existing hosts:
//   - Same alias in existing -> Conflict=true, ConflictNote="名称已存在"
//   - Same user@host:port in existing -> Duplicate=true, ConflictNote="主机已存在"
//   - Non-conflicting duplicate aliases within the same scan automatically receive -2/-3 suffixes
//     (and intra-source ProxyJump references to renamed batch jump hosts are updated accordingly).
func AnnotateConflicts(candidates []Candidate, existing []core.HostEntry) []Candidate {
	if len(candidates) == 0 {
		return nil
	}

	existingAliases := make(map[string]struct{}, len(existing))
	existingEndpoints := make(map[string]struct{}, len(existing))
	for _, h := range existing {
		if a := strings.TrimSpace(h.Alias); a != "" {
			existingAliases[a] = struct{}{}
		}
		if ep := endpointKey(h); ep != "" {
			existingEndpoints[ep] = struct{}{}
		}
	}

	out := make([]Candidate, len(candidates))
	usedNonConflictAliases := make(map[string]struct{}, len(candidates))

	type sourceKey struct {
		source SourceID
		origin string
	}
	renamedInSource := make(map[sourceKey]map[string]string)

	for i, c := range candidates {
		cp := c
		if len(c.Entry.IdentityFiles) > 0 {
			cp.Entry.IdentityFiles = append([]string(nil), c.Entry.IdentityFiles...)
		}
		cp.Conflict = false
		cp.Duplicate = false
		cp.ConflictNote = ""

		alias := strings.TrimSpace(cp.Entry.Alias)
		if alias == "" {
			alias = SanitizeAlias(cp.OriginName, cp.Entry.HostName)
			cp.Entry.Alias = alias
		}

		_, aliasExists := existingAliases[alias]
		ep := endpointKey(cp.Entry)
		_, endpointExists := existingEndpoints[ep]

		if aliasExists {
			cp.Conflict = true
		}
		if ep != "" && endpointExists {
			cp.Duplicate = true
		}

		if cp.Conflict {
			cp.ConflictNote = noteAliasConflict
		} else if cp.Duplicate {
			cp.ConflictNote = noteHostDuplicate
		}

		if !cp.Conflict {
			if _, taken := usedNonConflictAliases[alias]; taken {
				nextAlias := nextAvailableAlias(alias, existingAliases, usedNonConflictAliases)
				cp.Entry.Alias = nextAlias
				sk := sourceKey{source: cp.Source, origin: cp.OriginPath}
				if renamedInSource[sk] == nil {
					renamedInSource[sk] = make(map[string]string)
				}
				if _, recorded := renamedInSource[sk][alias]; !recorded {
					renamedInSource[sk][alias] = nextAlias
				}
				alias = nextAlias
			}
			usedNonConflictAliases[alias] = struct{}{}
		}

		if cp.ID == "" {
			cp.ID = makeCandidateID(cp.Source, cp.OriginPath, cp.OriginName, cp.Entry.Alias, i)
		}
		out[i] = cp
	}

	if len(renamedInSource) > 0 {
		for i := range out {
			pj := strings.TrimSpace(out[i].Entry.ProxyJump)
			if pj == "" {
				continue
			}
			sk := sourceKey{source: out[i].Source, origin: out[i].OriginPath}
			if m := renamedInSource[sk]; m != nil {
				if mapped, ok := m[pj]; ok {
					out[i].Entry.ProxyJump = mapped
				}
			}
		}
	}

	return out
}

func nextAvailableAlias(base string, existingAliases, usedAliases map[string]struct{}) string {
	for n := 2; ; n++ {
		cand := fmt.Sprintf("%s-%d", base, n)
		if _, inExisting := existingAliases[cand]; inExisting {
			continue
		}
		if _, inUsed := usedAliases[cand]; inUsed {
			continue
		}
		return cand
	}
}

func endpointKey(h core.HostEntry) string {
	host := strings.ToLower(strings.TrimSpace(h.EffectiveHostName()))
	if host == "" {
		return ""
	}
	user := strings.TrimSpace(h.User)
	port := h.EffectivePort()
	return fmt.Sprintf("%s@%s:%d", user, host, port)
}

func makeCandidateID(source SourceID, originPath, originName, alias string, seq int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%d", source, originPath, originName, alias, seq)))
	return string(source) + "-" + hex.EncodeToString(sum[:6])
}

func stripMatchingQuotes(raw string) string {
	s := strings.TrimSpace(raw)
	for len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			s = strings.TrimSpace(s[1 : len(s)-1])
			continue
		}
		break
	}
	return s
}

func isValidConfigValueToken(val string) bool {
	if val == "" || strings.HasPrefix(val, "-") {
		return false
	}
	return !strings.ContainsAny(val, " \t\r\n\x00#\"'")
}

// normalizeHostUserPort cleans a raw host specification (which may contain "ssh://",
// "user@host", "[ipv6]:port", or "host:port") alongside explicit user and port values.
func normalizeHostUserPort(rawHost, rawUser string, rawPort int) (host, user string, port int, ok bool) {
	h := stripMatchingQuotes(rawHost)
	u := stripMatchingQuotes(rawUser)
	p := rawPort

	h = strings.TrimSpace(h)
	if h == "" {
		return "", "", 0, false
	}

	if strings.ContainsAny(h, "@:") || strings.HasPrefix(strings.ToLower(h), "ssh://") {
		spec := h
		if strings.HasPrefix(strings.ToLower(spec), "ssh://") {
			spec = "ssh://" + spec[6:]
		}
		if parsed, err := core.ParseAdhocSpec(spec); err == nil && parsed.HostName != "" {
			h = parsed.HostName
			if u == "" && parsed.User != "" {
				u = parsed.User
			}
			if p <= 0 && hasExplicitPortInSpec(rawHost) {
				p = parsed.Port
			}
		}
	}

	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) > 2 {
		h = h[1 : len(h)-1]
	}
	h = strings.TrimSpace(h)
	if !isValidConfigValueToken(h) {
		return "", "", 0, false
	}

	if u != "" && !isValidConfigValueToken(u) {
		u = ""
	}
	if p == 0 {
		p = 22
	}
	if p < 1 || p > 65535 {
		return "", "", 0, false
	}
	return h, u, p, true
}

func hasExplicitPortInSpec(raw string) bool {
	s := strings.TrimSpace(stripMatchingQuotes(raw))
	if len(s) >= 6 && strings.EqualFold(s[:6], "ssh://") {
		s = s[6:]
	}
	if idx := strings.LastIndex(s, "@"); idx >= 0 {
		s = s[idx+1:]
	}
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		return end >= 0 && end+1 < len(s) && s[end+1] == ':'
	}
	return strings.Count(s, ":") == 1
}

func normalizeKeyReference(raw string, requirePath bool) (keyPath string, skipped bool, warning string) {
	s := stripMatchingQuotes(raw)
	if s == "" || strings.EqualFold(s, "none") {
		return "", false, ""
	}
	if strings.ContainsAny(s, "\r\n\x00") || strings.Contains(s, "-----BEGIN ") {
		return "", true, warnSkippedNonPath
	}

	// Normalize file:// URIs commonly written by Tabby / WindTerm.
	if len(s) >= 7 && strings.EqualFold(s[:7], "file://") {
		rest := s[7:]
		if strings.HasPrefix(rest, "localhost/") {
			rest = rest[len("localhost"):]
		}
		if unescaped, err := url.PathUnescape(rest); err == nil && unescaped != "" {
			rest = unescaped
		}
		// file:///C:/Users/... -> C:/Users/...
		if len(rest) >= 4 && rest[0] == '/' && isDriveLetter(rest[1]) && rest[2] == ':' && (rest[3] == '/' || rest[3] == '\\') {
			rest = rest[1:]
		}
		s = rest
	}

	// Normalize MobaXterm home/profile placeholders.
	for _, prefix := range []string{`_ProfileDir_\`, `_ProfileDir_/`, `_HomeDir_\`, `_HomeDir_/`} {
		if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
			s = "~/" + strings.ReplaceAll(s[len(prefix):], `\`, "/")
			break
		}
	}

	if strings.HasSuffix(strings.ToLower(s), ".ppk") {
		return "", true, warnSkippedPPK
	}
	if requirePath && !isLikelyFilePath(s) {
		return "", true, warnSkippedNonPath
	}
	return s, false, ""
}

func isLikelyFilePath(s string) bool {
	if s == "" {
		return false
	}
	if strings.ContainsAny(s, `/\`) {
		return true
	}
	if strings.HasPrefix(s, "~") || strings.HasPrefix(s, "%") || strings.HasPrefix(s, "$") {
		return true
	}
	if len(s) >= 2 && isDriveLetter(s[0]) && s[1] == ':' {
		return true
	}
	return false
}

func isDriveLetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func buildCandidate(
	source SourceID,
	originName string,
	originPath string,
	rawAlias string,
	rawHost string,
	rawUser string,
	rawPort int,
	keyPaths []string,
	requireKeyPath bool,
	proxyJump string,
	extraWarning string,
	seq int,
) (Candidate, bool) {
	host, user, port, ok := normalizeHostUserPort(rawHost, rawUser, rawPort)
	if !ok {
		return Candidate{}, false
	}

	originName = strings.TrimSpace(originName)
	if originName == "" {
		originName = host
	}
	if strings.TrimSpace(rawAlias) == "" {
		rawAlias = originName
	}
	alias := SanitizeAlias(rawAlias, host)

	var idFiles []string
	var skippedKey bool
	var warnings []string

	for _, kp := range keyPaths {
		normKey, skipped, warn := normalizeKeyReference(kp, requireKeyPath)
		if skipped {
			skippedKey = true
			if warn != "" && !containsString(warnings, warn) {
				warnings = append(warnings, warn)
			}
			continue
		}
		if normKey != "" && !containsString(idFiles, normKey) {
			idFiles = append(idFiles, normKey)
		}
	}
	if extraWarning != "" && !containsString(warnings, extraWarning) {
		warnings = append(warnings, extraWarning)
	}

	pj := strings.TrimSpace(proxyJump)
	if pj != "" && !isValidConfigValueToken(pj) {
		pj = SanitizeAlias(pj, "")
		if !isValidConfigValueToken(pj) {
			pj = ""
		}
	}

	entry := core.HostEntry{
		Alias:         alias,
		HostName:      host,
		User:          user,
		Port:          port,
		IdentityFiles: idFiles,
		ProxyJump:     pj,
		Source:        "managed",
	}

	cand := Candidate{
		ID:         makeCandidateID(source, originPath, originName, alias, seq),
		Source:     source,
		SourceName: SourceDisplayName(source),
		OriginName: originName,
		OriginPath: originPath,
		Entry:      entry,
		SkippedKey: skippedKey,
		Warning:    strings.Join(warnings, "；"),
	}
	return cand, true
}

func containsString(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

// readBoundedTextFile reads up to MaxImportFileSize bytes in strict read-only mode
// and decodes UTF-8, UTF-8 BOM, UTF-16LE BOM, UTF-16BE BOM, BOM-less UTF-16, or GB18030.
func readBoundedTextFile(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", errors.New(errMsgFileNotFound)
		}
		return "", errors.New(errMsgReadFileFailed)
	}
	if fi.IsDir() {
		return "", errors.New(errMsgPathIsDir)
	}
	if fi.Size() > MaxImportFileSize {
		return "", errOversizedFile
	}

	f, err := os.Open(path)
	if err != nil {
		return "", errors.New(errMsgReadFileFailed)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxImportFileSize+1))
	if err != nil {
		return "", errors.New(errMsgReadFileFailed)
	}
	if int64(len(data)) > MaxImportFileSize {
		return "", errOversizedFile
	}
	return decodeTextBytes(data), nil
}

func decodeTextBytes(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	// UTF-16LE BOM
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		return decodeUTF16Bytes(data[2:], binary.LittleEndian)
	}
	// UTF-16BE BOM
	if len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF {
		return decodeUTF16Bytes(data[2:], binary.BigEndian)
	}
	// UTF-8 BOM
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
	}
	// Heuristic for BOM-less UTF-16LE / UTF-16BE (common in older INI generators)
	if order, ok := sniffUTF16WithoutBOM(data); ok {
		return decodeUTF16Bytes(data, order)
	}
	if utf8.Valid(data) {
		return string(data)
	}
	if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(data); err == nil && utf8.Valid(decoded) {
		return string(decoded)
	}
	return strings.ToValidUTF8(string(data), "")
}

func decodeUTF16Bytes(b []byte, order binary.ByteOrder) string {
	n := len(b) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = order.Uint16(b[i*2 : i*2+2])
	}
	runes := utf16.Decode(u16)
	if len(runes) > 0 && runes[0] == '\uFEFF' {
		runes = runes[1:]
	}
	return string(runes)
}

func sniffUTF16WithoutBOM(b []byte) (binary.ByteOrder, bool) {
	sample := b
	if len(sample) > 512 {
		sample = sample[:512]
	}
	pairs := len(sample) / 2
	if pairs < 4 {
		return nil, false
	}
	evenZero, oddZero := 0, 0
	for i := 0; i < pairs; i++ {
		if sample[i*2] == 0 {
			evenZero++
		}
		if sample[i*2+1] == 0 {
			oddZero++
		}
	}
	if oddZero >= pairs*3/5 && evenZero == 0 {
		return binary.LittleEndian, true
	}
	if evenZero >= pairs*3/5 && oddZero == 0 {
		return binary.BigEndian, true
	}
	return nil, false
}

func parseFlexibleInt(v any) (int, bool) {
	switch val := v.(type) {
	case float64:
		return int(val), true
	case int:
		return val, true
	case int64:
		return int(val), true
	case string:
		s := strings.TrimSpace(val)
		if s == "" {
			return 0, false
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}
