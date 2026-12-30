//go:build windows

package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// atomicReplaceFile atomically replaces dst with tmpPath on Windows using MoveFileExW
// without deleting dst first. If dst is locked or read-only, dst remains untouched.
func atomicReplaceFile(tmpPath, dst string) error {
	srcPtr, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return fmt.Errorf("encode temp path: %w", err)
	}
	dstPtr, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		return fmt.Errorf("encode target path: %w", err)
	}
	const flags = windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH
	if err := windows.MoveFileEx(srcPtr, dstPtr, flags); err != nil {
		return fmt.Errorf("atomic replace %q: %w", dst, err)
	}
	return nil
}
