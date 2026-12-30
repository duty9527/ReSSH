//go:build windows

package main

import "os"

func openRegularNoBlock(path string) (*os.File, error) {
	return os.Open(path)
}
