package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"ssh-continue/internal/ipc"
)

type scriptOptions struct {
	Target         ipc.TargetSpec
	Host           string
	User           string
	Port           int
	Quiet          bool
	Verbose        int
	NonInteractive bool
	File           string
	Interpreter    string
	Timeout        time.Duration
	ScriptArgs     []string
}

// scriptOpenFileFunc is overridable in tests to simulate slow/hanging opens
// (such as unreachable Windows UNC shares or stalled NFS mounts).
var scriptOpenFileFunc = defaultOpenAndVerifyScriptFile

func parseScriptArgs(args []string) (scriptOptions, error) {
	var (
		opts           scriptOptions
		flags          targetFlagState
		hasInterpreter bool
		endOfOpts      bool
	)
	i := 0

	parseLongOpt := func(tok string, idx int) (consumed int, handled bool, err error) {
		if c, h, perr := flags.parseLong(args, idx); h {
			return c, true, perr
		}
		switch {
		case tok == "--file":
			if idx+1 >= len(args) {
				return 0, true, errors.New("--file requires a path")
			}
			opts.File = args[idx+1]
			return 2, true, nil
		case strings.HasPrefix(tok, "--file="):
			opts.File = strings.TrimPrefix(tok, "--file=")
			return 1, true, nil
		case tok == "--interpreter":
			if idx+1 >= len(args) {
				return 0, true, errors.New("--interpreter requires a command")
			}
			val := strings.TrimSpace(args[idx+1])
			if val == "" {
				return 0, true, errors.New("--interpreter cannot be empty")
			}
			opts.Interpreter = val
			hasInterpreter = true
			return 2, true, nil
		case strings.HasPrefix(tok, "--interpreter="):
			val := strings.TrimSpace(strings.TrimPrefix(tok, "--interpreter="))
			if val == "" {
				return 0, true, errors.New("--interpreter cannot be empty")
			}
			opts.Interpreter = val
			hasInterpreter = true
			return 1, true, nil
		case tok == "--non-interactive":
			opts.NonInteractive = true
			return 1, true, nil
		}
		return 0, false, nil
	}

	for i < len(args) {
		a := args[i]
		if !endOfOpts && a == "--" {
			endOfOpts = true
			i++
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "--") {
			consumed, handled, perr := parseLongOpt(a, i)
			if perr != nil {
				return opts, perr
			}
			if !handled {
				return opts, fmt.Errorf("unsupported flag %q", a)
			}
			i += consumed
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "-") && len(a) > 1 {
			rest := a[1:]
			for j := 0; j < len(rest); j++ {
				ch := rest[j]
				if consumedRest, handled, err := flags.parseShort(ch, rest[j+1:], args, &i, false); handled {
					if err != nil {
						return opts, err
					}
					if consumedRest {
						break
					}
					continue
				}
				switch ch {
				case 'f':
					val := rest[j+1:]
					if val == "" {
						if i+1 >= len(args) {
							return opts, errors.New("-f requires a path")
						}
						i++
						val = args[i]
					}
					opts.File = val
					j = len(rest)
				case 'q':
					opts.Quiet = true
				case 'v':
					opts.Verbose++
				default:
					return opts, fmt.Errorf("unsupported flag -%c", ch)
				}
			}
			i++
			continue
		}

		opts.Host = a
		i++

		for i < len(args) {
			cur := args[i]
			if cur == "--" {
				opts.ScriptArgs = append([]string(nil), args[i+1:]...)
				break
			}
			if strings.HasPrefix(cur, "--") {
				consumed, handled, perr := parseLongOpt(cur, i)
				if perr != nil {
					return opts, perr
				}
				if !handled {
					return opts, fmt.Errorf("unsupported flag %q", cur)
				}
				i += consumed
				continue
			}
			if cur == "-f" {
				if i+1 >= len(args) {
					return opts, errors.New("-f requires a path")
				}
				opts.File = args[i+1]
				i += 2
				continue
			}
			if strings.HasPrefix(cur, "-f") && len(cur) > 2 {
				opts.File = cur[2:]
				i++
				continue
			}
			return opts, fmt.Errorf("unexpected argument %q after host (use -- before script arguments)", cur)
		}
		break
	}

	opts.Timeout = flags.Timeout
	target, beh, err := ipc.ParseTargetSpec(flags.toTargetInput(opts.Host))
	if err != nil {
		return opts, err
	}

	if !hasInterpreter {
		opts.Interpreter = "bash -s"
	}
	opts.Target = target
	opts.User = target.User
	opts.Port = target.Port
	if beh.Quiet {
		opts.Quiet = true
	}
	opts.Verbose += beh.VerboseDelta
	if beh.NonInteractive {
		opts.NonInteractive = true
	}
	return opts, nil
}

func buildScriptCommand(interpreter string, scriptArgs []string) string {
	interpreter = strings.TrimSpace(interpreter)
	if interpreter == "" {
		interpreter = "bash -s"
	}
	if len(scriptArgs) == 0 {
		return interpreter
	}
	fields := strings.Fields(interpreter)
	last := ""
	if len(fields) > 0 {
		last = fields[len(fields)-1]
	}
	var b strings.Builder
	b.WriteString(interpreter)
	if last != "--" && last != "-" {
		b.WriteString(" --")
	}
	for _, a := range scriptArgs {
		b.WriteByte(' ')
		b.WriteByte('\'')
		b.WriteString(strings.ReplaceAll(a, "'", `'\''`))
		b.WriteByte('\'')
	}
	return b.String()
}

type scriptNormReader struct {
	r         io.Reader
	bomDone   bool
	bomBuf    []byte
	pendingCR bool
	out       []byte
	eof       bool
	err       error
	scratch   [4096]byte
}

func normalizeScriptReader(r io.Reader) io.Reader {
	if r == nil {
		return strings.NewReader("")
	}
	return &scriptNormReader{r: r}
}

func (s *scriptNormReader) feed(chunk []byte) {
	for _, b := range chunk {
		if s.pendingCR {
			if b == '\n' {
				s.pendingCR = false
				s.out = append(s.out, '\n')
				continue
			}
			s.out = append(s.out, '\r')
			s.pendingCR = false
		}
		if b == '\r' {
			s.pendingCR = true
			continue
		}
		s.out = append(s.out, b)
	}
}

func (s *scriptNormReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if len(s.out) > 0 {
			n := copy(p, s.out)
			if n == len(s.out) {
				s.out = s.out[:0]
			} else {
				s.out = s.out[n:]
			}
			return n, nil
		}
		if s.eof {
			if s.pendingCR {
				s.pendingCR = false
				p[0] = '\r'
				return 1, nil
			}
			return 0, io.EOF
		}
		if s.err != nil {
			s.pendingCR = false
			return 0, s.err
		}

		if !s.bomDone {
			emptyReads := 0
			for len(s.bomBuf) < 3 {
				var tmp [3]byte
				n, err := s.r.Read(tmp[:3-len(s.bomBuf)])
				if err != nil && !errors.Is(err, io.EOF) {
					// Input failed (even if partial bytes n > 0 were returned):
					// never flush broken partial bytes into the remote script stream.
					s.bomBuf = nil
					s.out = s.out[:0]
					s.pendingCR = false
					s.err = err
					return 0, err
				}
				if n > 0 {
					s.bomBuf = append(s.bomBuf, tmp[:n]...)
					emptyReads = 0
				}
				if errors.Is(err, io.EOF) {
					s.eof = true
					break
				}
				if n == 0 {
					emptyReads++
					if emptyReads >= 100 {
						s.bomBuf = nil
						s.err = io.ErrNoProgress
						return 0, s.err
					}
				}
			}
			s.bomDone = true
			if len(s.bomBuf) >= 3 && s.bomBuf[0] == 0xEF && s.bomBuf[1] == 0xBB && s.bomBuf[2] == 0xBF {
				s.bomBuf = s.bomBuf[3:]
			}
			if len(s.bomBuf) > 0 {
				s.feed(s.bomBuf)
				s.bomBuf = nil
			}
			continue
		}

		n, err := s.r.Read(s.scratch[:])
		if err != nil && !errors.Is(err, io.EOF) {
			// Discard partial bytes returned alongside a non-EOF read error so broken
			// script fragments are never streamed to the remote interpreter.
			s.out = s.out[:0]
			s.pendingCR = false
			s.err = err
			return 0, err
		}
		if n > 0 {
			s.feed(s.scratch[:n])
		}
		if errors.Is(err, io.EOF) {
			s.eof = true
		} else if n == 0 {
			emptyReads := 1
			for emptyReads < 100 {
				n2, err2 := s.r.Read(s.scratch[:])
				if err2 != nil && !errors.Is(err2, io.EOF) {
					s.out = s.out[:0]
					s.pendingCR = false
					s.err = err2
					return 0, err2
				}
				if n2 > 0 {
					s.feed(s.scratch[:n2])
					break
				}
				if errors.Is(err2, io.EOF) {
					s.eof = true
					break
				}
				emptyReads++
			}
			if emptyReads >= 100 && !s.eof && s.err == nil && len(s.out) == 0 {
				s.err = io.ErrNoProgress
				return 0, s.err
			}
		}
	}
}

type boundedTailWriter struct {
	dst io.Writer
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedTailWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	if b.buf.Len() < b.max {
		rem := b.max - b.buf.Len()
		if len(p) <= rem {
			b.buf.Write(p)
		} else {
			b.buf.Write(p[:rem])
		}
	}
	b.mu.Unlock()
	if b.dst != nil {
		return b.dst.Write(p)
	}
	return len(p), nil
}

func (b *boundedTailWriter) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type scriptFileOpenResult struct {
	file *os.File
	code int
	err  error
}

func defaultOpenAndVerifyScriptFile(path string) (*os.File, int, error) {
	// Pre-check file type BEFORE calling open() so Unix FIFOs / sockets / devices
	// fail immediately without ever blocking on open(O_RDONLY).
	preInfo, serr := os.Stat(path)
	if serr != nil {
		return nil, 1, serr
	}
	if preInfo.IsDir() {
		return nil, 2, fmt.Errorf("%q is a directory, not a regular script file", path)
	}
	if !preInfo.Mode().IsRegular() {
		return nil, 2, fmt.Errorf("%q is not a regular file (mode=%s)", path, preInfo.Mode())
	}

	// Open non-blocking on Unix (defeating TOCTOU swap to FIFO) and re-verify on the open fd.
	f, ferr := openRegularNoBlock(path)
	if ferr != nil {
		return nil, 1, ferr
	}
	fInfo, fserr := f.Stat()
	if fserr != nil {
		_ = f.Close()
		return nil, 1, fserr
	}
	if fInfo.IsDir() {
		_ = f.Close()
		return nil, 2, fmt.Errorf("%q is a directory, not a regular script file", path)
	}
	if !fInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, 2, fmt.Errorf("%q is not a regular file (mode=%s)", path, fInfo.Mode())
	}

	// Pre-verify readability and seekability before launching any remote command.
	var probe [1]byte
	if _, rerr := f.Read(probe[:]); rerr != nil && !errors.Is(rerr, io.EOF) {
		_ = f.Close()
		return nil, 1, fmt.Errorf("read %q: %w", path, rerr)
	}
	if _, skerr := f.Seek(0, io.SeekStart); skerr != nil {
		_ = f.Close()
		return nil, 1, fmt.Errorf("seek %q: %w", path, skerr)
	}
	return f, 0, nil
}

// openRegularScriptFile enforces ctx timeout/cancellation across the entire file stat, open,
// and readability-probe phase (protecting against blocking FIFOs, stalled network mounts, or
// unreachable Windows UNC paths) and closes any late-opened handle without leaking FDs.
func openRegularScriptFile(ctx context.Context, path string) (*os.File, int, error) {
	if cerr := ctx.Err(); cerr != nil {
		ce := ipc.ClassifyError(cerr)
		ce.ResultUnknown = false
		return nil, ce.Code, ce
	}

	openFn := scriptOpenFileFunc
	ch := make(chan scriptFileOpenResult, 1)
	go func() {
		f, code, err := openFn(path)
		ch <- scriptFileOpenResult{file: f, code: code, err: err}
	}()

	select {
	case res := <-ch:
		return res.file, res.code, res.err
	case <-ctx.Done():
		go func() {
			if res := <-ch; res.file != nil {
				_ = res.file.Close()
			}
		}()
		ce := ipc.ClassifyError(ctx.Err())
		ce.ResultUnknown = false // never started any remote execution
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			ce.Code = 124
			ce.Message = fmt.Sprintf("open script file %q timed out: %v", path, ctx.Err())
		} else {
			ce.Code = 130
			ce.Message = fmt.Sprintf("open script file %q canceled: %v", path, ctx.Err())
		}
		return nil, ce.Code, ce
	}
}

func runScript(ctx context.Context, endpoint string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, err := parseScriptArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "ressh script: %v\n", err)
		if ce, ok := ipc.AsCodedError(err); ok && ce.Code != 0 {
			return ce.Code
		}
		return 2
	}

	// Start timeout immediately so the --timeout budget covers file stat/open/read as well as remote execution.
	execCtx, cancel := withOptionalTimeout(ctx, opts.Timeout)
	defer cancel()

	src := stdin
	if opts.File != "" && opts.File != "-" {
		f, fcode, ferr := openRegularScriptFile(execCtx, opts.File)
		if ferr != nil {
			if !opts.Quiet {
				fmt.Fprintf(stderr, "ressh script: %v\n", ferr)
			}
			if fcode != 0 {
				return fcode
			}
			return 1
		}
		defer f.Close()
		src = &ctxReader{ctx: execCtx, r: f}
	} else if opts.NonInteractive {
		if _, stdinIsTTY := isTerminalReaderFunc(stdin); stdinIsTTY {
			if !opts.Quiet {
				fmt.Fprintln(stderr, "ressh script: --non-interactive cannot read script from an interactive terminal (use --file <path> or pipe script via stdin)")
			}
			return 2
		}
	}

	cmdLine := buildScriptCommand(opts.Interpreter, opts.ScriptArgs)
	errTap := &boundedTailWriter{dst: stderr, max: 2048}

	client := ipc.NewClient(endpoint)
	code, err := client.Exec(execCtx, ipc.ExecRequest{
		Host:           opts.Host,
		User:           opts.User,
		Port:           opts.Port,
		Target:         opts.Target,
		Command:        cmdLine,
		RawCommand:     true,
		NonInteractive: true,
		TTY:            false,
		Stdin:          normalizeScriptReader(src),
		Stdout:         stdout,
		Stderr:         errTap,
	})
	if err != nil && !opts.Quiet {
		fmt.Fprintf(stderr, "ressh script: %v\n", err)
		if ce, ok := ipc.AsCodedError(err); ok && ce.Hint != "" {
			fmt.Fprintf(stderr, "ressh script: hint: %s\n", ce.Hint)
		}
	} else if code == 127 && !opts.Quiet {
		// Remote interpreter missing (e.g. bash or python3 not installed); guide user without switching shells automatically.
		interpBin := ""
		if fields := strings.Fields(opts.Interpreter); len(fields) > 0 {
			interpBin = fields[0]
		}
		if interpBin != "" {
			fmt.Fprintf(stderr, "ressh script: hint: remote interpreter %q returned exit 127 (not found); specify an installed interpreter explicitly, e.g. --interpreter \"sh -s\" or --interpreter \"python3 -\"\n", interpBin)
		}
	}
	return code
}
