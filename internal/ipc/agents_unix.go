//go:build !windows

package ipc

import "os"

func defaultRegistryPathEnv() string {
	return ""
}

func defaultSystemPathEnv() string {
	return os.Getenv("PATH")
}
