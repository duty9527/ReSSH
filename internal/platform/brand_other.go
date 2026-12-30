//go:build !windows

package platform

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"runtime"
	"time"
)

const appleLanguagesTimeout = 400 * time.Millisecond

func detectOSLocale() string {
	return detectUnixLocale(runtime.GOOS, os.Getenv, readDarwinAppleLanguages)
}

func detectUnixLocale(
	goos string,
	getenv func(string) string,
	appleLangsFn func() (string, error),
) string {
	if loc := detectEnvLocale(getenv); loc != "" {
		return loc
	}
	if goos == "darwin" && appleLangsFn != nil {
		if raw, err := appleLangsFn(); err == nil {
			if first := parseAppleLanguagesFirst(raw); first != "" {
				return first
			}
		}
	}
	return ""
}

func readDarwinAppleLanguages() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), appleLanguagesTimeout)
	defer cancel()

	defaultsBin := "/usr/bin/defaults"
	if _, err := os.Stat(defaultsBin); err != nil {
		defaultsBin = "defaults"
	}
	cmd := exec.CommandContext(ctx, defaultsBin, "read", "-g", "AppleLanguages")
	cmd.Stdin = nil
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return stdout.String(), nil
}
