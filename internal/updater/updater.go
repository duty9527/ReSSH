package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultRepo is the upstream GitHub repository for ReSSH releases.
	DefaultRepo = "duty9527/ReSSH"

	// DefaultLatestURL is the direct GitHub Releases latest path.
	// GitHub responds with a 302 redirect to /releases/tag/<tag> (or /releases when
	// no release is published yet), avoiding unauthenticated GitHub API rate limits.
	DefaultLatestURL = "https://github.com/" + DefaultRepo + "/releases/latest"

	defaultTimeout = 8 * time.Second
	maxRedirectHop = 3
)

// Result describes the outcome of checking GitHub for a newer ReSSH release.
type Result struct {
	CurrentVersion string
	LatestVersion  string
	ReleaseURL     string
	HasUpdate      bool
	NoRelease      bool
}

// Checker checks a GitHub Releases latest path for updates.
type Checker struct {
	LatestURL string
	Client    *http.Client
	UserAgent string
}

// NewChecker creates a Checker targeting DefaultLatestURL (or latestURL if non-empty).
func NewChecker(latestURL string) *Checker {
	u := strings.TrimSpace(latestURL)
	if u == "" {
		u = DefaultLatestURL
	}
	return &Checker{LatestURL: u}
}

// Check queries the configured GitHub Releases latest path and compares the
// discovered release tag against currentVersion.
func (c *Checker) Check(ctx context.Context, currentVersion string) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	curDisplay := FormatVersion(currentVersion)
	res := Result{CurrentVersion: curDisplay}

	targetURL := DefaultLatestURL
	if c != nil && strings.TrimSpace(c.LatestURL) != "" {
		targetURL = strings.TrimSpace(c.LatestURL)
	}

	ua := ""
	if c != nil {
		ua = strings.TrimSpace(c.UserAgent)
	}
	if ua == "" {
		if curDisplay != "" {
			ua = "ReSSH/" + strings.TrimPrefix(curDisplay, "v")
		} else {
			ua = "ReSSH"
		}
	}

	client := c.httpClient()
	curURL := targetURL

	for hop := 0; hop <= maxRedirectHop; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, curURL, nil)
		if err != nil {
			return res, fmt.Errorf("构建更新请求失败: %w", err)
		}
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "text/html,application/xhtml+xml")

		resp, err := client.Do(req)
		if err != nil {
			return res, fmt.Errorf("检查更新失败: %w", err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		if isRedirectStatus(resp.StatusCode) {
			loc := strings.TrimSpace(resp.Header.Get("Location"))
			if loc == "" {
				return res, errors.New("检查更新失败: 缺少重定向地址")
			}
			nextURL, err := resolveRedirectURL(req.URL, loc)
			if err != nil {
				return res, fmt.Errorf("检查更新失败: %w", err)
			}
			if tag, ok := extractReleaseTag(nextURL.Path); ok {
				return buildResult(curDisplay, tag, nextURL.String()), nil
			}
			if isNoReleasePath(nextURL.Path) {
				res.NoRelease = true
				return res, nil
			}
			curURL = nextURL.String()
			continue
		}

		if resp.StatusCode == http.StatusOK {
			if resp.Request != nil && resp.Request.URL != nil {
				if tag, ok := extractReleaseTag(resp.Request.URL.Path); ok {
					return buildResult(curDisplay, tag, resp.Request.URL.String()), nil
				}
				if isNoReleasePath(resp.Request.URL.Path) {
					res.NoRelease = true
					return res, nil
				}
			}
			return res, errors.New("检查更新失败: 未识别到发布版本")
		}

		return res, fmt.Errorf("检查更新失败: HTTP %d", resp.StatusCode)
	}

	return res, errors.New("检查更新失败: 重定向次数过多")
}

func (c *Checker) httpClient() *http.Client {
	var base *http.Client
	if c != nil && c.Client != nil {
		cp := *c.Client
		base = &cp
	} else {
		base = &http.Client{Timeout: defaultTimeout}
	}
	if base.Timeout <= 0 {
		base.Timeout = defaultTimeout
	}
	base.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return base
}

func buildResult(currentDisplay, rawTag, releaseURL string) Result {
	latestDisplay := FormatVersion(rawTag)
	hasUpdate := false
	if cmp, ok := CompareVersions(currentDisplay, latestDisplay); ok && cmp < 0 {
		hasUpdate = true
	}
	return Result{
		CurrentVersion: currentDisplay,
		LatestVersion:  latestDisplay,
		ReleaseURL:     releaseURL,
		HasUpdate:      hasUpdate,
	}
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func resolveRedirectURL(base *url.URL, loc string) (*url.URL, error) {
	ref, err := url.Parse(loc)
	if err != nil {
		return nil, err
	}
	resolved := base.ResolveReference(ref)
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return nil, fmt.Errorf("不支持的重定向协议 %q", resolved.Scheme)
	}
	return resolved, nil
}

func extractReleaseTag(urlPath string) (string, bool) {
	const marker = "/releases/tag/"
	idx := strings.Index(urlPath, marker)
	if idx < 0 {
		return "", false
	}
	rest := strings.Trim(urlPath[idx+len(marker):], "/")
	if rest == "" {
		return "", false
	}
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		rest = rest[:slash]
	}
	decoded, err := url.PathUnescape(rest)
	if err == nil {
		rest = decoded
	}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", false
	}
	return rest, true
}

func isNoReleasePath(urlPath string) bool {
	trimmed := strings.TrimRight(urlPath, "/")
	return strings.HasSuffix(trimmed, "/releases")
}

// FormatVersion normalizes a version tag for UI display (e.g. "0.1.0" -> "v0.1.0").
func FormatVersion(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "v") {
		return s
	}
	if strings.HasPrefix(s, "V") {
		return "v" + s[1:]
	}
	if _, ok := parseSemver(s); ok {
		return "v" + s
	}
	return s
}

type semver struct {
	major int
	minor int
	patch int
	pre   []string
}

// CompareVersions compares two semantic versions according to SemVer 2.0.0.
// It returns (-1, true) if a < b, (0, true) if a == b, (1, true) if a > b,
// or (0, false) if either string is not a valid semantic version.
func CompareVersions(a, b string) (int, bool) {
	va, ok := parseSemver(a)
	if !ok {
		return 0, false
	}
	vb, ok := parseSemver(b)
	if !ok {
		return 0, false
	}
	if va.major != vb.major {
		return cmpInt(va.major, vb.major), true
	}
	if va.minor != vb.minor {
		return cmpInt(va.minor, vb.minor), true
	}
	if va.patch != vb.patch {
		return cmpInt(va.patch, vb.patch), true
	}
	if len(va.pre) == 0 && len(vb.pre) == 0 {
		return 0, true
	}
	if len(va.pre) == 0 {
		return 1, true
	}
	if len(vb.pre) == 0 {
		return -1, true
	}
	n := min(len(va.pre), len(vb.pre))
	for i := 0; i < n; i++ {
		if c := comparePreIdent(va.pre[i], vb.pre[i]); c != 0 {
			return c, true
		}
	}
	return cmpInt(len(va.pre), len(vb.pre)), true
}

func parseSemver(raw string) (semver, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if s == "" {
		return semver{}, false
	}
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	var prePart string
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		prePart = s[dash+1:]
		s = s[:dash]
		if prePart == "" {
			return semver{}, false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return semver{}, false
	}
	nums := [3]int{}
	for i, p := range parts {
		if p == "" || !isASCIIUint(p) {
			return semver{}, false
		}
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 {
			return semver{}, false
		}
		nums[i] = v
	}
	var pre []string
	if prePart != "" {
		pre = strings.Split(prePart, ".")
		for _, id := range pre {
			if id == "" {
				return semver{}, false
			}
		}
	}
	return semver{
		major: nums[0],
		minor: nums[1],
		patch: nums[2],
		pre:   pre,
	}, true
}

func comparePreIdent(a, b string) int {
	aNum := isASCIIUint(a)
	bNum := isASCIIUint(b)
	switch {
	case aNum && bNum:
		return compareDecimalStrings(a, b)
	case aNum && !bNum:
		return -1
	case !aNum && bNum:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

func isASCIIUint(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func compareDecimalStrings(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return cmpInt(len(a), len(b))
	}
	return strings.Compare(a, b)
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}
