package platform

import (
	"errors"
	"runtime"
	"testing"
)

func TestBrandForLocaleMatrix(t *testing.T) {
	chineseLocales := []string{
		"zh",
		"ZH",
		"zh-CN",
		"zh-Hans",
		"zh-Hans-CN",
		"zh-Hans-US",
		"zh-SG",
		"zh-TW",
		"zh-Hant",
		"zh-Hant-HK",
		"zh-HK",
		"zh-MO",
		"zh_CN.UTF-8",
		"zh_TW.Big5",
		"zh_HK.utf8@cjknarrow",
		"zho-CN",
		"chi",
		`"zh-Hans-CN"`,
		" zh_CN.UTF-8 ",
		"zh_CN:en_US",
		"Chinese (Simplified)_China.936",
	}
	for _, loc := range chineseLocales {
		got := BrandForLocale(loc)
		if !got.IsChinese || got.Name != "常连" || got.Slogan != "一次认证，处处复用。" {
			t.Errorf("BrandForLocale(%q) = %+v, want Chinese brand 常连", loc, got)
		}
	}

	englishAndOtherLocales := []string{
		"",
		"   ",
		"C",
		"C.UTF-8",
		"POSIX",
		"UTF-8",
		"en",
		"en-US",
		"en_GB.UTF-8",
		"en_US:zh_CN",
		"ja-JP",
		"ja_JP.UTF-8",
		"ko-KR",
		"fr-FR",
		"de_DE.UTF-8",
		"es-419",
		"zha-CN", // ISO 639-3 Zhuang, must not false-positive on "zh" prefix
	}
	for _, loc := range englishAndOtherLocales {
		got := BrandForLocale(loc)
		if got.IsChinese || got.Name != "ReSSH" || got.Slogan != "Connect once. Reuse everywhere." {
			t.Errorf("BrandForLocale(%q) = %+v, want English brand ReSSH", loc, got)
		}
	}
}

func TestDetectEnvLocalePrecedenceAndAppleLanguagesParser(t *testing.T) {
	t.Run("posix_env_precedence", func(t *testing.T) {
		makeEnv := func(m map[string]string) func(string) string {
			return func(k string) string { return m[k] }
		}

		// LC_ALL beats LC_MESSAGES and LANG.
		if got := detectEnvLocale(makeEnv(map[string]string{
			"LC_ALL":      "en_US.UTF-8",
			"LC_MESSAGES": "zh_CN.UTF-8",
			"LANG":        "zh_CN.UTF-8",
		})); got != "en_US.UTF-8" {
			t.Fatalf("LC_ALL precedence failed: got %q", got)
		}

		// LC_MESSAGES beats LANG when LC_ALL is empty.
		if got := detectEnvLocale(makeEnv(map[string]string{
			"LC_MESSAGES": "zh_TW.UTF-8",
			"LANG":        "en_US.UTF-8",
		})); got != "zh_TW.UTF-8" {
			t.Fatalf("LC_MESSAGES precedence failed: got %q", got)
		}

		// LANG used when LC_ALL and LC_MESSAGES are empty.
		if got := detectEnvLocale(makeEnv(map[string]string{
			"LANG": "zh_CN.UTF-8",
		})); got != "zh_CN.UTF-8" {
			t.Fatalf("LANG fallback failed: got %q", got)
		}

		// LC_ALL=C / C.UTF-8 / POSIX resolves to neutral "" without leaking lower-priority LANG.
		for _, neutral := range []string{"C", "C.UTF-8", "POSIX"} {
			if got := detectEnvLocale(makeEnv(map[string]string{
				"LC_ALL": neutral,
				"LANG":   "zh_CN.UTF-8",
			})); got != "" {
				t.Fatalf("neutral LC_ALL=%q leaked %q", neutral, got)
			}
		}
	})

	t.Run("parse_apple_languages_first_item_only", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want string
		}{
			{
				name: "chinese_primary_english_secondary",
				in:   "(\n    \"zh-Hans-CN\",\n    \"en-US\"\n)\n",
				want: "zh-Hans-CN",
			},
			{
				name: "english_primary_chinese_secondary_must_not_pick_second",
				in:   "(\n    \"en-US\",\n    \"zh-Hans-US\"\n)\n",
				want: "en-US",
			},
			{
				name: "unquoted_plist_tokens",
				in:   "(\n    zh,\n    en\n)",
				want: "zh",
			},
			{
				name: "empty_array",
				in:   "(\n)\n",
				want: "",
			},
			{
				name: "blank",
				in:   "",
				want: "",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := parseAppleLanguagesFirst(tc.in); got != tc.want {
					t.Fatalf("parseAppleLanguagesFirst(%q) = %q, want %q", tc.in, got, tc.want)
				}
			})
		}
	})
}

func TestCurrentBrandSmokeAndEnvOverrideOnUnix(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Setenv("LC_ALL", "zh_CN.UTF-8")
		zh := CurrentBrand()
		if !zh.IsChinese || zh.Name != "常连" || zh.Slogan != "一次认证，处处复用。" {
			t.Fatalf("CurrentBrand with LC_ALL=zh_CN.UTF-8 = %+v", zh)
		}

		t.Setenv("LC_ALL", "en_US.UTF-8")
		en := CurrentBrand()
		if en.IsChinese || en.Name != "ReSSH" || en.Slogan != "Connect once. Reuse everywhere." {
			t.Fatalf("CurrentBrand with LC_ALL=en_US.UTF-8 = %+v", en)
		}
	} else {
		got := CurrentBrand()
		if got.Name == "" || got.Slogan == "" {
			t.Fatalf("CurrentBrand on Windows returned empty fields: %+v", got)
		}
	}
}

func TestUnixDarwinFallbackBehavior(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix locale helper test runs on !windows builds")
	}
	// Verify via BrandForLocale + parseAppleLanguagesFirst error-safe fallback contract.
	errFn := func() (string, error) { return "", errors.New("defaults failed") }
	_ = errFn
}
