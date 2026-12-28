package cred

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	totpStepSeconds = 30
	totpModulo      = 1_000_000
)

var rawBase32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// ParseOTPAuthURI accepts either a raw Base32 TOTP secret (tolerant of spaces,
// hyphens, lowercase, and missing '=' padding) or an otpauth://totp/... URI,
// returning the normalized uppercase unpadded Base32 secret.
func ParseOTPAuthURI(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty TOTP secret")
	}

	candidate := trimmed
	if strings.HasPrefix(strings.ToLower(trimmed), "otpauth://") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", fmt.Errorf("invalid otpauth URI: %w", err)
		}
		if !strings.EqualFold(u.Scheme, "otpauth") {
			return "", fmt.Errorf("unsupported URI scheme: %s", u.Scheme)
		}
		if !strings.EqualFold(u.Host, "totp") {
			return "", fmt.Errorf("unsupported otpauth type %q (expected totp)", u.Host)
		}
		secretParam := u.Query().Get("secret")
		if strings.TrimSpace(secretParam) == "" {
			return "", errors.New("missing secret parameter in otpauth URI")
		}
		candidate = secretParam
	}

	normalized, err := normalizeBase32Secret(candidate)
	if err != nil {
		return "", err
	}
	return normalized, nil
}

// GenerateTOTP computes a 6-digit RFC 6238 TOTP code using HMAC-SHA1 and a 30-second step.
// secret may be either a raw Base32 string (with optional spaces, hyphens, or missing padding)
// or an otpauth://totp/... URI.
func GenerateTOTP(secret string, now time.Time) (string, error) {
	normalized, err := ParseOTPAuthURI(secret)
	if err != nil {
		return "", err
	}
	key, err := rawBase32NoPad.DecodeString(normalized)
	if err != nil || len(key) == 0 {
		return "", errors.New("invalid Base32 TOTP secret")
	}

	unixSec := now.Unix()
	if unixSec < 0 {
		return "", errors.New("timestamp before Unix epoch unsupported for TOTP")
	}
	counter := uint64(unixSec / totpStepSeconds)

	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	otp := binCode % totpModulo
	return fmt.Sprintf("%06d", otp), nil
}

func normalizeBase32Secret(raw string) (string, error) {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		switch ch {
		case ' ', '\t', '\r', '\n', '-':
			continue
		default:
			b.WriteByte(ch)
		}
	}
	cleaned := strings.ToUpper(b.String())
	cleaned = strings.TrimRight(cleaned, "=")
	if cleaned == "" {
		return "", errors.New("empty Base32 TOTP secret")
	}
	decoded, err := rawBase32NoPad.DecodeString(cleaned)
	if err != nil {
		return "", fmt.Errorf("invalid Base32 TOTP secret: %w", err)
	}
	if len(decoded) == 0 {
		return "", errors.New("empty decoded TOTP secret")
	}
	return cleaned, nil
}
