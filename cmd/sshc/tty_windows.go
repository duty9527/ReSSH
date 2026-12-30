//go:build windows

package main

import (
	"io"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

func isTerminalReader(r io.Reader) (*os.File, bool) {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return nil, false
	}
	var mode uint32
	if err := windows.GetConsoleMode(windows.Handle(f.Fd()), &mode); err != nil {
		return nil, false
	}
	return f, true
}

func enterRawTTY(inFile *os.File, stdout io.Writer) (rows, cols int, resizeCh <-chan [2]int, restore func()) {
	rows, cols = 24, 80
	restore = func() {}
	if inFile == nil {
		return rows, cols, nil, restore
	}

	inH := windows.Handle(inFile.Fd())
	var origIn uint32
	hasIn := windows.GetConsoleMode(inH, &origIn) == nil
	if hasIn {
		// Disable cooked line input, local echo, and local Ctrl-C interception;
		// enable VT100 input so Enter sends \r (not \r\n), arrows send ANSI sequences,
		// and Ctrl-C/Ctrl-D flow directly to the remote PTY.
		rawIn := (origIn &^ (windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT)) | windows.ENABLE_VIRTUAL_TERMINAL_INPUT
		if err := windows.SetConsoleMode(inH, rawIn); err != nil {
			// Fallback without ENABLE_VIRTUAL_TERMINAL_INPUT on older consoles.
			rawFallback := origIn &^ (windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT)
			_ = windows.SetConsoleMode(inH, rawFallback)
		}
	}

	var outH windows.Handle
	var origOut uint32
	hasOut := false
	if outFile, ok := stdout.(*os.File); ok && outFile != nil {
		outH = windows.Handle(outFile.Fd())
		if windows.GetConsoleMode(outH, &origOut) == nil {
			hasOut = true
			_ = windows.SetConsoleMode(outH, origOut|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
			if r, c, ok := getWindowsConsoleSize(outH); ok {
				rows, cols = r, c
			}
		}
	}

	stopCh := make(chan struct{})
	var ch chan [2]int
	if hasOut {
		ch = make(chan [2]int, 4)
		lastR, lastC := rows, cols
		go func() {
			ticker := time.NewTicker(250 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stopCh:
					return
				case <-ticker.C:
					if r, c, ok := getWindowsConsoleSize(outH); ok && (r != lastR || c != lastC) {
						lastR, lastC = r, c
						select {
						case ch <- [2]int{r, c}:
						default:
						}
					}
				}
			}
		}()
	}

	var once sync.Once
	restore = func() {
		once.Do(func() {
			close(stopCh)
			if hasIn {
				_ = windows.SetConsoleMode(inH, origIn)
			}
			if hasOut {
				_ = windows.SetConsoleMode(outH, origOut)
			}
		})
	}
	return rows, cols, ch, restore
}

func getWindowsConsoleSize(h windows.Handle) (rows, cols int, ok bool) {
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(h, &info); err != nil {
		return 0, 0, false
	}
	c := int(info.Window.Right - info.Window.Left + 1)
	r := int(info.Window.Bottom - info.Window.Top + 1)
	if r <= 0 || c <= 0 {
		return 0, 0, false
	}
	return r, c, true
}
