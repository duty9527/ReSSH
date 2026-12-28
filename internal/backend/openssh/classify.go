package openssh

import (
	"strings"
	"unicode"

	"ssh-continue/internal/core"
)

// ClassifyPrompt maps an SSH_ASKPASS prompt string and optional SSH_ASKPASS_PROMPT
// environment hint ("", "none", "confirm") into a core.AuthKind.
func ClassifyPrompt(prompt string, promptTypeEnv string) core.AuthKind {
	pt := strings.ToLower(strings.TrimSpace(promptTypeEnv))
	if pt == "none" {
		return core.AuthNotice
	}

	lower := strings.ToLower(strings.TrimSpace(prompt))

	if pt == "confirm" ||
		strings.Contains(lower, "continue connecting (yes/no") ||
		strings.Contains(lower, "(yes/no/[fingerprint])") ||
		strings.Contains(lower, "(yes/no)") {
		return core.AuthHostKeyConfirm
	}

	if strings.Contains(lower, "passphrase") {
		return core.AuthPassphrase
	}

	// Standard OpenSSH userauth_passwd prompt ("user@host's password:"),
	// checked before OTP keywords so hostnames containing "otp" or "duo" are not misclassified.
	trimmedRight := strings.TrimRight(lower, ": \t")
	if strings.HasSuffix(trimmedRight, "'s password") {
		return core.AuthPassword
	}

	if isOTPPrompt(lower) {
		return core.AuthOTP
	}

	if strings.Contains(lower, "password") {
		return core.AuthPassword
	}

	return core.AuthKeyboardInteractive
}

func isOTPPrompt(lower string) bool {
	otpSubstrings := []string{
		"one-time password",
		"one time password",
		"verification code",
		"verify code",
		"security code",
		"authentication code",
		"authenticator",
		"totp",
		"2fa",
		"two-factor",
		"two factor",
		"multi-factor",
		"passcode",
		"token code",
	}
	for _, sub := range otpSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}

	for _, word := range []string{"otp", "duo", "mfa"} {
		if containsWord(lower, word) {
			return true
		}
	}
	return false
}

func containsWord(s, word string) bool {
	start := 0
	for {
		idx := strings.Index(s[start:], word)
		if idx < 0 {
			return false
		}
		pos := start + idx
		end := pos + len(word)

		leftOK := pos == 0 || !isAlphaNum(rune(s[pos-1]))
		rightOK := end == len(s) || !isAlphaNum(rune(s[end]))
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
}

func isAlphaNum(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

// ExtractSSOURL detects an http:// or https:// login URL inside an SSH stderr line.
func ExtractSSOURL(line string) string {
	idx := strings.Index(line, "https://")
	if idx < 0 {
		idx = strings.Index(line, "http://")
	}
	if idx < 0 {
		return ""
	}

	rest := line[idx:]
	end := len(rest)
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case ' ', '\t', '\r', '\n', '"', '\'', '<', '>', ']':
			end = i
		}
		if end != len(rest) {
			break
		}
	}

	candidate := rest[:end]
	// Trim trailing sentence punctuation while preserving balanced parentheses in URLs.
	for len(candidate) > 0 {
		last := candidate[len(candidate)-1]
		if last == '.' || last == ',' || last == ';' || last == '!' {
			candidate = candidate[:len(candidate)-1]
			continue
		}
		if last == ')' && strings.Count(candidate, ")") > strings.Count(candidate, "(") {
			candidate = candidate[:len(candidate)-1]
			continue
		}
		break
	}

	if candidate == "http://" || candidate == "https://" {
		return ""
	}
	if restAfterScheme := strings.TrimPrefix(strings.TrimPrefix(candidate, "https://"), "http://"); restAfterScheme == "" || strings.HasPrefix(restAfterScheme, "/") {
		return ""
	}
	return candidate
}
