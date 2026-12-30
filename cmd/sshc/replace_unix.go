//go:build !windows

package main

import (
	"fmt"
	"os"
)

// atomicReplaceFile atomically replaces dst with tmpPath via POSIX rename(2).
func atomicReplaceFile(tmpPath, dst string) error {
	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("atomic replace %q: %w", dst, err)
	}
	return nil
}
