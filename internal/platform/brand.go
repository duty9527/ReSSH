package platform

import "strings"

const (
	brandNameZH   = "常连"
	brandSloganZH = "一次认证，处处复用。"

	brandNameEN   = "ReSSH"
	brandSloganEN = "Connect once. Reuse everywhere."
)

// BrandInfo describes the localized brand name and slogan for the active locale.
type BrandInfo struct {
	Name      string
	Slogan    string
	IsChinese bool
}

// BrandForLocale returns "常连" / "一次认证，处处复用。" for Chinese locales (zh, zh-CN, zh-Hans, zh-TW, zh-HK, etc.),
// and "ReSSH" / "Connect once. Reuse everywhere." for English / all other locales.
func BrandForLocale(locale string) BrandInfo {
	if isChineseLocale(locale) {
		return BrandInfo{
			Name:      brandNameZH,
			Slogan:    brandSloganZH,
			IsChinese: true,
		}
	}
	return BrandInfo{
		Name:      brandNameEN,
		Slogan:    brandSloganEN,
		IsChinese: false,
	}
}

// CurrentBrand detects the current OS UI language and returns the localized BrandInfo.
func CurrentBrand() BrandInfo {
	return BrandForLocale(detectOSLocale())
}

func isChineseLocale(locale string) bool {
	cand := normalizeLocaleCandidate(locale)
	if cand == "" {
		return false
	}
	if i := strings.IndexByte(cand, '@'); i >= 0 {
		cand = cand[:i]
	}
	if i := strings.IndexByte(cand, '.'); i >= 0 {
		cand = cand[:i]
	}
	cand = strings.TrimSpace(cand)
	if cand == "" {
		return false
	}
	lower := strings.ToLower(cand)
	if strings.HasPrefix(lower, "chinese") {
		return true
	}
	primary := lower
	if idx := strings.IndexAny(primary, "-_"); idx >= 0 {
		primary = primary[:idx]
	}
	return primary == "zh" || primary == "zho" || primary == "chi"
}

// normalizeLocaleCandidate extracts the first non-empty locale token (supporting
// colon-separated lists) and returns "" for neutral C/POSIX values.
func normalizeLocaleCandidate(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, ":") {
		found := ""
		for _, part := range strings.Split(s, ":") {
			part = strings.TrimSpace(strings.Trim(strings.TrimSpace(part), `"'`))
			if part != "" {
				found = part
				break
			}
		}
		s = found
	}
	if isTrivialLocale(s) {
		return ""
	}
	return s
}

func isTrivialLocale(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	base := s
	if i := strings.IndexByte(base, '@'); i >= 0 {
		base = base[:i]
	}
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	switch strings.ToLower(strings.TrimSpace(base)) {
	case "", "c", "posix", "utf-8", "utf8":
		return true
	default:
		return false
	}
}

// detectEnvLocale inspects LC_ALL, LC_MESSAGES, and LANG following POSIX precedence.
// If the highest-priority non-empty variable is C or POSIX, it returns "" so callers
// treat the POSIX environment as neutral rather than leaking a lower-priority variable.
func detectEnvLocale(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	for _, key := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		val := strings.TrimSpace(getenv(key))
		if val == "" {
			continue
		}
		return normalizeLocaleCandidate(val)
	}
	return ""
}

// parseAppleLanguagesFirst extracts the first preferred language tag from the
// plist array output of `defaults read -g AppleLanguages`.
func parseAppleLanguagesFirst(out string) string {
	s := strings.TrimSpace(out)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "(") {
		s = s[1:]
	}
	if idx := strings.LastIndexByte(s, ')'); idx >= 0 {
		s = s[:idx]
	}
	for _, line := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ';'
	}) {
		tok := strings.TrimSpace(line)
		tok = strings.Trim(tok, `"'( )`)
		tok = strings.TrimSpace(tok)
		if cand := normalizeLocaleCandidate(tok); cand != "" {
			return cand
		}
	}
	return ""
}
