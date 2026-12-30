//go:build darwin || linux

package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestR10ScriptRejectsRealUnixFIFOWithoutBlocking(t *testing.T) {
	h := &scriptTrackingHandler{mockIPC: newMockIPC()}
	ep := startMockIPCServer(t, h)

	fifoPath := filepath.Join(t.TempDir(), "pipe.sh")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	var out, errBuf bytes.Buffer
	start := time.Now()
	code := run(
		context.Background(),
		[]string{"--endpoint", ep, "script", "prod", "--file", fifoPath, "--timeout", "100ms"},
		func(string) string { return "" },
		strings.NewReader(""),
		&out,
		&errBuf,
	)
	elapsed := time.Since(start)
	if code != 2 {
		t.Fatalf("expected exit 2 rejecting FIFO, got %d (elapsed=%v stderr=%s)", code, elapsed, errBuf.String())
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("FIFO pre-check blocked too long: %v", elapsed)
	}
	if h.execCount != 0 {
		t.Fatalf("remote must NOT execute when script --file is a FIFO, got %d calls", h.execCount)
	}
}
