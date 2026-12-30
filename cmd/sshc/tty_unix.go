//go:build darwin || linux

package main

import (
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

func isTerminalReader(r io.Reader) (*os.File, bool) {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return nil, false
	}
	if _, err := unix.IoctlGetTermios(int(f.Fd()), ioctlReadTermios); err != nil {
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

	fd := int(inFile.Fd())
	orig, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return rows, cols, nil, restore
	}

	raw := *orig
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0
	_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, &raw)

	sizeFD := fd
	if outFile, ok := stdout.(*os.File); ok && outFile != nil {
		if ws, werr := unix.IoctlGetWinsize(int(outFile.Fd()), unix.TIOCGWINSZ); werr == nil && ws.Row > 0 && ws.Col > 0 {
			sizeFD = int(outFile.Fd())
			rows, cols = int(ws.Row), int(ws.Col)
		}
	}
	if rows == 24 && cols == 80 {
		if ws, werr := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ); werr == nil && ws.Row > 0 && ws.Col > 0 {
			rows, cols = int(ws.Row), int(ws.Col)
		}
	}

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGWINCH)
	ch := make(chan [2]int, 4)
	stopCh := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopCh:
				return
			case <-sigCh:
				if ws, werr := unix.IoctlGetWinsize(sizeFD, unix.TIOCGWINSZ); werr == nil && ws.Row > 0 && ws.Col > 0 {
					select {
					case ch <- [2]int{int(ws.Row), int(ws.Col)}:
					default:
					}
				}
			}
		}
	}()

	var once sync.Once
	restore = func() {
		once.Do(func() {
			signal.Stop(sigCh)
			close(stopCh)
			_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, orig)
		})
	}
	return rows, cols, ch, restore
}
