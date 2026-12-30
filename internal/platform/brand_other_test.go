//go:build !windows

package platform

import (
	"errors"
	"testing"
)

func TestDetectUnixLocaleDarwinAppleLanguagesFallback(t *testing.T) {
	emptyEnv := func(string) string { return "" }
	cEnv := func(k string) string {
		if k == "LANG" {
			return "C.UTF-8"
		}
		return ""
	}

	// 1. Darwin with empty env -> uses AppleLanguages first entry ("zh-Hans-CN").
	var calls int
	got := detectUnixLocale("darwin", emptyEnv, func() (string, error) {
		calls++
		return "(\n    \"zh-Hans-CN\",\n    \"en-US\"\n)\n", nil
	})
	if calls != 1 || got != "zh-Hans-CN" || !BrandForLocale(got).IsChinese {
		t.Fatalf("darwin empty env fallback = %q (calls=%d), want zh-Hans-CN", got, calls)
	}

	// 2. Darwin with LANG=C.UTF-8 -> also falls back to AppleLanguages.
	got2 := detectUnixLocale("darwin", cEnv, func() (string, error) {
		return "(\n    \"en-US\",\n    \"zh-Hans-CN\"\n)\n", nil
	})
	if got2 != "en-US" || BrandForLocale(got2).IsChinese {
		t.Fatalf("darwin C.UTF-8 fallback = %q, want en-US (ReSSH)", got2)
	}

	// 3. Darwin when explicit LANG=en_US.UTF-8 is set -> does NOT invoke AppleLanguages subprocess!
	calls = 0
	got3 := detectUnixLocale("darwin", func(k string) string {
		if k == "LANG" {
			return "en_US.UTF-8"
		}
		return ""
	}, func() (string, error) {
		calls++
		return "(\n    \"zh-Hans-CN\"\n)\n", nil
	})
	if calls != 0 || got3 != "en_US.UTF-8" {
		t.Fatalf("explicit LANG must skip AppleLanguages subprocess: got=%q calls=%d", got3, calls)
	}

	// 4. Darwin when defaults command fails -> safely returns "" -> ReSSH.
	gotErr := detectUnixLocale("darwin", emptyEnv, func() (string, error) {
		return "", errors.New("timeout or missing key")
	})
	if gotErr != "" || BrandForLocale(gotErr).Name != "ReSSH" {
		t.Fatalf("darwin error fallback = %q, want empty -> ReSSH", gotErr)
	}

	// 5. Linux with empty env -> never calls AppleLanguages, defaults safely to ReSSH.
	calls = 0
	gotLinux := detectUnixLocale("linux", emptyEnv, func() (string, error) {
		calls++
		return "(\n    \"zh-Hans-CN\"\n)\n", nil
	})
	if calls != 0 || gotLinux != "" || BrandForLocale(gotLinux).Name != "ReSSH" {
		t.Fatalf("linux empty env = %q (calls=%d), want empty -> ReSSH", gotLinux, calls)
	}
}
