//go:build darwin || linux

package main

import (
	"os"
	"syscall"
)

// openRegularNoBlock opens path with O_NONBLOCK on Unix so even a TOCTOU swap
// to a FIFO between os.Stat and os.Open never blocks inside the kernel.
func openRegularNoBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
