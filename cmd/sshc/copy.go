package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"ssh-continue/internal/ipc"
)

// beforeDownloadReplaceHook allows tests to deterministically simulate timeout/cancellation
// immediately prior to local atomic file replacement.
var beforeDownloadReplaceHook func(ctx context.Context)

type copyOptions struct {
	Src          string
	Dst          string
	Recursive    bool
	Checksum     bool
	JSON         bool
	Quiet        bool
	ModePolicy   uploadModePolicy
	Flags        targetFlagState
}

func parseOctalFileMode(raw string) (os.FileMode, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, errors.New("--mode requires an octal permission (e.g. 0600 or 0644)")
	}
	v, err := strconv.ParseUint(raw, 8, 12)
	if err != nil || v > 0o777 {
		return 0, fmt.Errorf("invalid octal mode %q (expected 0000..0777)", raw)
	}
	return os.FileMode(v), nil
}

type transferredFile struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type transferFailure struct {
	Path          string        `json:"path"`
	Error         string        `json:"error"`
	ErrorKind     ipc.ErrorKind `json:"error_kind,omitempty"`
	ResultUnknown bool          `json:"result_unknown,omitempty"`
}

type copyReport struct {
	ProtocolVersion int               `json:"protocol_version"`
	Ready           bool              `json:"ready"`
	Direction       string            `json:"direction"`
	Recursive       bool              `json:"recursive"`
	Completed       []transferredFile `json:"completed"`
	Directories     []string          `json:"directories,omitempty"`
	SkippedSymlinks []string          `json:"skipped_symlinks,omitempty"`
	Failed          []transferFailure `json:"failed,omitempty"`
	ErrorKind       ipc.ErrorKind     `json:"error_kind,omitempty"`
	Retryable       bool              `json:"retryable"`
	ResultUnknown   bool              `json:"result_unknown,omitempty"`
	NextAction      string            `json:"next_action,omitempty"`
	Error           string            `json:"error,omitempty"`
}

func parseCopyArgs(args []string) (copyOptions, error) {
	var opts copyOptions
	endOfOpts := false
	var pos []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOfOpts && a == "--" {
			endOfOpts = true
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "--") {
			if consumed, handled, err := opts.Flags.parseLong(args, i); handled {
				if err != nil {
					return opts, err
				}
				i += consumed - 1
				continue
			}
			switch {
			case a == "--recursive":
				opts.Recursive = true
			case a == "--checksum" || a == "--verify-sha256":
				opts.Checksum = true
			case a == "--json":
				opts.JSON = true
			case a == "--mode":
				if i+1 >= len(args) {
					return opts, errors.New("--mode requires an octal permission")
				}
				i++
				m, merr := parseOctalFileMode(args[i])
				if merr != nil {
					return opts, merr
				}
				opts.ModePolicy = uploadModePolicy{Explicit: true, Mode: m}
			case strings.HasPrefix(a, "--mode="):
				m, merr := parseOctalFileMode(strings.TrimPrefix(a, "--mode="))
				if merr != nil {
					return opts, merr
				}
				opts.ModePolicy = uploadModePolicy{Explicit: true, Mode: m}
			default:
				return opts, fmt.Errorf("unsupported flag %q", a)
			}
			continue
		}
		if !endOfOpts && strings.HasPrefix(a, "-") && len(a) > 1 {
			rest := a[1:]
			for j := 0; j < len(rest); j++ {
				ch := rest[j]
				if consumedRest, handled, err := opts.Flags.parseShort(ch, rest[j+1:], args, &i, true); handled {
					if err != nil {
						return opts, err
					}
					if consumedRest {
						break
					}
					continue
				}
				switch ch {
				case 'r', 'R':
					opts.Recursive = true
				case 'q':
					opts.Quiet = true
				default:
					return opts, fmt.Errorf("unsupported flag -%c", ch)
				}
			}
			continue
		}
		pos = append(pos, a)
	}

	if len(pos) != 2 {
		return opts, errors.New("usage: ressh cp [-r] [-l user] [-p port] [-J jump] [-o opt] [--mode octal] [--timeout dur] [--checksum] [--json] <src> <dst>")
	}
	opts.Src = pos[0]
	opts.Dst = pos[1]
	return opts, nil
}

// splitRemoteSpec distinguishes local paths (including Windows drive paths, UNC paths,
// spaces, and Unicode paths) from remote specs (alias:path, single-char a:rel, user@host:path,
// host:port:path, [ipv6]:path, and user@[ipv6]:port:path).
func splitRemoteSpec(s string) (host, remotePath string, isRemote bool) {
	if s == "" {
		return "", "", false
	}
	// UNC paths (\\server\share\..., //server/share/..., \\?\C:\...) are always local.
	if strings.HasPrefix(s, `\\`) || strings.HasPrefix(s, "//") {
		return "", s, false
	}
	// Windows drive paths like C:\foo or D:/bar (or bare C:).
	if len(s) >= 2 && isASCIIAlpha(s[0]) && s[1] == ':' {
		if len(s) == 2 || s[2] == '\\' || s[2] == '/' {
			return "", s, false
		}
	}
	// Explicit local path prefixes.
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, `\`) || strings.HasPrefix(s, `.\`) || strings.HasPrefix(s, `..\`) {
		return "", s, false
	}

	// Bracketed IPv6 remote spec: [::1]:/path, user@[::1]:/path, [::1]:2222:/path, user@[::1]:2222:/path
	bracketStart := -1
	if strings.HasPrefix(s, "[") {
		bracketStart = 0
	} else if atIdx := strings.IndexByte(s, '@'); atIdx > 0 && atIdx+1 < len(s) && s[atIdx+1] == '[' {
		if !strings.ContainsAny(s[:atIdx], `/\:`) {
			bracketStart = atIdx + 1
		}
	}
	if bracketStart >= 0 {
		closeIdx := strings.IndexByte(s[bracketStart:], ']')
		if closeIdx < 0 {
			return "", s, false
		}
		closeAbs := bracketStart + closeIdx
		if closeAbs+1 >= len(s) || s[closeAbs+1] != ':' {
			return "", s, false
		}
		after := s[closeAbs+2:]
		if portPart, restPath, hasPort := splitLeadingPortColon(after); hasPort {
			return s[:closeAbs+1] + ":" + portPart, restPath, true
		}
		return s[:closeAbs+1], after, true
	}

	// Standard host:path or host:port:path
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", s, false
	}
	prefix := s[:idx]
	if strings.ContainsAny(prefix, `/\`) {
		return "", s, false
	}
	after := s[idx+1:]
	if portPart, restPath, hasPort := splitLeadingPortColon(after); hasPort {
		return prefix + ":" + portPart, restPath, true
	}
	return prefix, after, true
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func splitLeadingPortColon(after string) (portPart, rest string, ok bool) {
	colon := strings.IndexByte(after, ':')
	if colon <= 0 || colon > 5 {
		return "", "", false
	}
	pStr := after[:colon]
	for i := 0; i < len(pStr); i++ {
		if pStr[i] < '0' || pStr[i] > '9' {
			return "", "", false
		}
	}
	p, err := strconv.Atoi(pStr)
	if err != nil || p < 1 || p > 65535 {
		return "", "", false
	}
	return pStr, after[colon+1:], true
}

func runCopy(ctx context.Context, endpoint string, args []string, stdout, stderr io.Writer) int {
	opts, err := parseCopyArgs(args)
	if err != nil {
		if opts.JSON {
			writeCopyJSON(stdout, copyReport{
				ProtocolVersion: ipc.ProtocolVersion,
				Ready:           false,
				ErrorKind:       ipc.ErrInvalidArgs,
				Error:           err.Error(),
			})
		} else {
			fmt.Fprintf(stderr, "ressh cp: %v\n", err)
		}
		return 2
	}

	srcHost, srcPath, srcRemote := splitRemoteSpec(opts.Src)
	dstHost, dstPath, dstRemote := splitRemoteSpec(opts.Dst)
	if srcRemote == dstRemote {
		msg := "exactly one of <src> or <dst> must be remote (host:path)"
		if opts.JSON {
			writeCopyJSON(stdout, copyReport{
				ProtocolVersion: ipc.ProtocolVersion,
				Ready:           false,
				ErrorKind:       ipc.ErrInvalidArgs,
				Error:           msg,
			})
		} else {
			fmt.Fprintf(stderr, "ressh cp: %s\n", msg)
		}
		return 2
	}

	rawHost := dstHost
	direction := "upload"
	if srcRemote {
		rawHost = srcHost
		direction = "download"
	}

	target, beh, err := ipc.ParseTargetSpec(opts.Flags.toTargetInput(rawHost))
	if err != nil {
		ce := ipc.ClassifyError(err)
		if opts.JSON {
			writeCopyJSON(stdout, copyReport{
				ProtocolVersion: ipc.ProtocolVersion,
				Ready:           false,
				Direction:       direction,
				Recursive:       opts.Recursive,
				ErrorKind:       ce.Kind,
				Retryable:       ce.Retryable,
				NextAction:      ce.Hint,
				Error:           ce.Error(),
			})
		} else {
			fmt.Fprintf(stderr, "ressh cp: %v\n", err)
		}
		if ce.Code != 0 {
			return ce.Code
		}
		return 2
	}
	if beh.Quiet {
		opts.Quiet = true
	}

	opCtx, cancel := withOptionalTimeout(ctx, opts.Flags.Timeout)
	defer cancel()

	client := ipc.NewClient(endpoint)
	rep := copyReport{
		ProtocolVersion: ipc.ProtocolVersion,
		Ready:           true,
		Direction:       direction,
		Recursive:       opts.Recursive,
		Completed:       []transferredFile{},
	}

	var runErr error
	if direction == "upload" {
		runErr = executeUpload(opCtx, client, target, opts.Src, dstPath, opts.Recursive, opts.Checksum, opts.ModePolicy, &rep)
	} else {
		runErr = executeDownload(opCtx, client, target, srcPath, opts.Dst, opts.Recursive, opts.Checksum, &rep)
	}

	if runErr != nil {
		ce := ipc.ClassifyError(runErr)
		rep.Ready = false
		rep.ErrorKind = ce.Kind
		rep.Retryable = ce.Retryable
		rep.ResultUnknown = ce.ResultUnknown || rep.ResultUnknown
		rep.NextAction = ce.Hint
		rep.Error = ce.Error()
		if opts.JSON {
			writeCopyJSON(stdout, rep)
		} else if !opts.Quiet {
			fmt.Fprintf(stderr, "ressh cp: %v\n", runErr)
			if opts.Recursive || len(rep.Completed) > 0 || len(rep.SkippedSymlinks) > 0 {
				printCopySummary(stderr, rep)
			}
		}
		if ce.Code != 0 {
			return ce.Code
		}
		return 1
	}

	if opts.JSON {
		writeCopyJSON(stdout, rep)
	} else if !opts.Quiet {
		if opts.Checksum {
			for _, f := range rep.Completed {
				fmt.Fprintf(stdout, "%s  %s (%d bytes)\n", f.SHA256, f.Path, f.Bytes)
			}
		}
		if len(rep.SkippedSymlinks) > 0 {
			fmt.Fprintf(stderr, "ressh cp: skipped %d symlink(s) without following: %s\n", len(rep.SkippedSymlinks), strings.Join(rep.SkippedSymlinks, ", "))
		}
	}
	return 0
}

func writeCopyJSON(w io.Writer, rep copyReport) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
}

func printCopySummary(w io.Writer, rep copyReport) {
	fmt.Fprintf(w, "ressh cp summary: completed=%d dirs=%d skipped_symlinks=%d failed=%d result_unknown=%v\n",
		len(rep.Completed), len(rep.Directories), len(rep.SkippedSymlinks), len(rep.Failed), rep.ResultUnknown)
	for _, f := range rep.Completed {
		fmt.Fprintf(w, "  [ok] %s (%d bytes, sha256=%s)\n", f.Path, f.Bytes, f.SHA256)
	}
	for _, s := range rep.SkippedSymlinks {
		fmt.Fprintf(w, "  [skip-symlink] %s\n", s)
	}
	for _, fail := range rep.Failed {
		fmt.Fprintf(w, "  [fail] %s: %s (kind=%s unknown=%v)\n", fail.Path, fail.Error, fail.ErrorKind, fail.ResultUnknown)
	}
}

func executeDownload(
	ctx context.Context,
	client *ipc.Client,
	target ipc.TargetSpec,
	remoteSrc string,
	localDst string,
	recursive bool,
	strictChecksum bool,
	rep *copyReport,
) error {
	// Step 1: Validate target session & remote entry BEFORE creating or modifying any local file!
	st, err := client.SFTPStat(ctx, target, remoteSrc)
	if err != nil {
		return err
	}
	if st.IsSymlink {
		return &ipc.CodedError{
			Kind:      ipc.ErrSymlinkRejected,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("remote source %q is a symlink; refusing to follow symlink by default", remoteSrc),
			Hint:      "为避免越出目标目录，默认不跟随符号链接，请指定实际文件路径",
		}
	}
	if st.IsDir {
		if !recursive {
			return &ipc.CodedError{
				Kind:    ipc.ErrInvalidArgs,
				Code:    2,
				Message: fmt.Sprintf("remote source %q is a directory (pass -r / --recursive to transfer directories)", remoteSrc),
			}
		}
		return downloadDirectory(ctx, client, target, remoteSrc, localDst, strictChecksum, rep)
	}

	baseName := path.Base(remoteSrc)
	if err := validateEntryName(baseName); err != nil {
		return err
	}
	policy := detectLocalFSPolicyFunc(localDst)
	localTarget := localDst
	derivedFromRemote := false
	if strings.HasSuffix(localTarget, "/") || strings.HasSuffix(localTarget, `\`) {
		derivedFromRemote = true
		localTarget = filepath.Join(localTarget, baseName)
	} else if info, serr := os.Lstat(localTarget); serr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return &ipc.CodedError{
				Kind:    ipc.ErrSymlinkRejected,
				Code:    1,
				Message: fmt.Sprintf("local target %q is a symlink; refusing to overwrite symlink", localTarget),
			}
		}
		if info.IsDir() {
			derivedFromRemote = true
			localTarget = filepath.Join(localTarget, baseName)
		}
	}
	if derivedFromRemote {
		if err := validateEntryForPolicy(baseName, baseName, policy); err != nil {
			return err
		}
	} else if policy.WindowsNames {
		if err := validateEntryForPolicy(filepath.Base(localTarget), localTarget, policy); err != nil {
			return err
		}
	}

	tf, err := downloadSingleFile(ctx, client, target, remoteSrc, localTarget, st.Size, true, strictChecksum)
	if err != nil {
		ce := ipc.ClassifyError(err)
		rep.Failed = append(rep.Failed, transferFailure{
			Path:          remoteSrc,
			Error:         ce.Error(),
			ErrorKind:     ce.Kind,
			ResultUnknown: ce.ResultUnknown,
		})
		return err
	}
	rep.Completed = append(rep.Completed, tf)
	return nil
}

func downloadSingleFile(
	ctx context.Context,
	client *ipc.Client,
	target ipc.TargetSpec,
	remotePath string,
	localTarget string,
	expectedSize int64,
	hasExpectedSize bool,
	strictChecksum bool,
) (transferredFile, error) {
	var (
		existed      bool
		existingPerm os.FileMode
	)
	if info, lerr := os.Lstat(localTarget); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return transferredFile{}, &ipc.CodedError{
				Kind:      ipc.ErrSymlinkRejected,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("local target %q is a symlink; refusing to follow or overwrite symlink", localTarget),
			}
		}
		if info.IsDir() {
			return transferredFile{}, &ipc.CodedError{
				Kind:    ipc.ErrInvalidArgs,
				Code:    2,
				Message: fmt.Sprintf("local target %q is a directory", localTarget),
			}
		}
		existed = true
		existingPerm = info.Mode().Perm()
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return transferredFile{}, lerr
	}

	parentDir := filepath.Dir(localTarget)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return transferredFile{}, err
	}

	// Exclusively create a unique temp file in the destination directory (O_CREATE|O_EXCL, 0600).
	tmpFile, err := os.CreateTemp(parentDir, ".sshc-download-*.tmp")
	if err != nil {
		return transferredFile{}, err
	}
	tmpPath := tmpFile.Name()
	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	var written int64
	cw := &countingWriter{ctx: ctx, w: tmpFile, h: hasher, n: &written}

	res, err := client.SFTPGetSafe(ctx, ipc.SFTPGetRequest{
		Target:          target,
		RemotePath:      remotePath,
		Writer:          cw,
		RequireSHA256:   strictChecksum,
		NoFollowSymlink: true,
	})
	if err != nil {
		_ = tmpFile.Close()
		return transferredFile{}, err
	}

	localSHA := hex.EncodeToString(hasher.Sum(nil))
	if written != res.BytesRead {
		_ = tmpFile.Close()
		return transferredFile{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("download length mismatch for %q: wrote %d bytes, remote sent %d", localTarget, written, res.BytesRead),
			Hint:      "下载数据长度不一致，已拒绝提交并保留本地原件",
		}
	}
	if hasExpectedSize && written != expectedSize {
		_ = tmpFile.Close()
		return transferredFile{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("download truncated or source changed for %q: wrote %d bytes, stat declared %d", localTarget, written, expectedSize),
			Hint:      "下载字节数与源文件声明大小不一致，已拒绝提交并保留本地原件",
		}
	}
	if res.HasSourceSize && written != res.SourceSize {
		_ = tmpFile.Close()
		return transferredFile{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("download truncated for %q: wrote %d bytes, remote source size %d", localTarget, written, res.SourceSize),
			Hint:      "下载字节数与远端源大小不一致，已拒绝提交并保留本地原件",
		}
	}
	if hasExpectedSize && res.HasSourceSize && expectedSize != res.SourceSize {
		_ = tmpFile.Close()
		return transferredFile{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("remote source size changed during download for %q: stat=%d get=%d", localTarget, expectedSize, res.SourceSize),
			Hint:      "远端文件在下载过程中发生变化，已拒绝提交并保留本地原件",
		}
	}
	if strictChecksum && strings.TrimSpace(res.SHA256) == "" {
		_ = tmpFile.Close()
		return transferredFile{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("download strict checksum failed for %q: server did not return SHA-256", localTarget),
			Hint:      "严格校验模式要求服务端提供 SHA-256 摘要，缺失摘要已拒绝提交并保留本地原件",
		}
	}
	if strings.TrimSpace(res.SHA256) != "" && !strings.EqualFold(localSHA, res.SHA256) {
		_ = tmpFile.Close()
		return transferredFile{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("download SHA-256 mismatch for %q: local=%s remote=%s", localTarget, localSHA, res.SHA256),
			Hint:      "下载校验和不符，已拒绝提交并保留本地原件",
		}
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return transferredFile{}, fmt.Errorf("sync temp file %q: %w", tmpPath, err)
	}

	// Preserve existing target file permissions (including valid 000!) on overwrite
	// so access scope never widens.
	finalPerm := os.FileMode(0o644)
	if existed {
		finalPerm = existingPerm & 0o777
	} else if res.HasMode {
		finalPerm = res.Mode & 0o777
	}
	if runtime.GOOS != "windows" {
		if err := tmpFile.Chmod(finalPerm); err != nil {
			_ = tmpFile.Close()
			return transferredFile{}, fmt.Errorf("chmod temp file %q: %w", tmpPath, err)
		}
	}
	if err := tmpFile.Close(); err != nil {
		return transferredFile{}, fmt.Errorf("close temp file %q: %w", tmpPath, err)
	}

	if beforeDownloadReplaceHook != nil {
		beforeDownloadReplaceHook(ctx)
	}
	// Re-check cancellation/timeout right before committing local atomic replacement.
	if cerr := ctx.Err(); cerr != nil {
		ce := ipc.ClassifyError(cerr)
		ce.ResultUnknown = false
		return transferredFile{}, ce
	}

	if err := atomicReplaceFile(tmpPath, localTarget); err != nil {
		return transferredFile{}, err
	}
	removeTmp = false
	return transferredFile{
		Path:   localTarget,
		Bytes:  written,
		SHA256: localSHA,
	}, nil
}

func downloadDirectory(
	ctx context.Context,
	client *ipc.Client,
	target ipc.TargetSpec,
	remoteRoot string,
	localDst string,
	strictChecksum bool,
	rep *copyReport,
) error {
	cleanRemote := strings.TrimRight(remoteRoot, "/")
	if cleanRemote == "" {
		cleanRemote = "/"
	}
	remoteBase := path.Base(cleanRemote)
	localRoot := localDst
	appendedBase := false
	if strings.HasSuffix(localDst, "/") || strings.HasSuffix(localDst, `\`) {
		if err := validateEntryName(remoteBase); err != nil {
			return err
		}
		appendedBase = true
		localRoot = filepath.Join(localDst, remoteBase)
	} else if info, lerr := os.Lstat(localDst); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return &ipc.CodedError{
				Kind:    ipc.ErrSymlinkRejected,
				Code:    1,
				Message: fmt.Sprintf("local target %q is a symlink; refusing to traverse", localDst),
			}
		}
		if info.IsDir() {
			if err := validateEntryName(remoteBase); err != nil {
				return err
			}
			appendedBase = true
			localRoot = filepath.Join(localDst, remoteBase)
		} else {
			return &ipc.CodedError{
				Kind:    ipc.ErrFileExists,
				Code:    1,
				Message: fmt.Sprintf("local target %q already exists and is not a directory", localDst),
			}
		}
	}

	absLocalRoot, err := filepath.Abs(localRoot)
	if err != nil {
		return err
	}
	if info, lerr := os.Lstat(absLocalRoot); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return &ipc.CodedError{
				Kind:    ipc.ErrSymlinkRejected,
				Code:    1,
				Message: fmt.Sprintf("local root %q is a symlink; refusing to traverse", absLocalRoot),
			}
		}
		if !info.IsDir() {
			return &ipc.CodedError{
				Kind:    ipc.ErrPathConflict,
				Code:    1,
				Message: fmt.Sprintf("local target %q already exists and is not a directory", absLocalRoot),
			}
		}
	}

	policy := detectLocalFSPolicyFunc(absLocalRoot)
	if appendedBase {
		if err := validateEntryForPolicy(remoteBase, remoteBase, policy); err != nil {
			return err
		}
	}

	// Phase 1: Preflight-scan the entire remote directory tree before creating or modifying
	// any local files or directories.
	plan, err := planRemoteDownloadTree(ctx, client, target, cleanRemote)
	if err != nil {
		ce := ipc.ClassifyError(err)
		rep.Failed = append(rep.Failed, transferFailure{
			Path:          cleanRemote,
			Error:         ce.Error(),
			ErrorKind:     ce.Kind,
			ResultUnknown: ce.ResultUnknown,
		})
		return err
	}

	// Phase 2: Validate the complete tree against target filesystem rules (duplicate/case/Unicode
	// normalization collisions, file-vs-dir conflicts, Windows reserved names/illegal chars/trailing
	// dots or spaces, path escapes, and existing local conflicts) before touching disk.
	if failures := validateDownloadPlan(absLocalRoot, plan, policy); len(failures) > 0 {
		rep.Failed = append(rep.Failed, failures...)
		msgs := make([]string, 0, len(failures))
		primaryKind := failures[0].ErrorKind
		for _, f := range failures {
			msgs = append(msgs, f.Error)
			if f.ErrorKind == ipc.ErrPathConflict {
				primaryKind = ipc.ErrPathConflict
			}
		}
		if primaryKind == "" {
			primaryKind = ipc.ErrPathConflict
		}
		return &ipc.CodedError{
			Kind:      primaryKind,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("recursive download preflight failed with %d conflict(s): %s", len(failures), strings.Join(msgs, "; ")),
			Hint:      "预检发现目标文件系统路径冲突或非法文件名，已提前中止下载并保留本地原件",
		}
	}

	// Phase 3: Preflight passed; now materialize directories and transfer files atomically.
	if err := os.MkdirAll(absLocalRoot, 0o755); err != nil {
		return err
	}
	if info, lerr := os.Lstat(absLocalRoot); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return &ipc.CodedError{
			Kind:    ipc.ErrSymlinkRejected,
			Code:    1,
			Message: fmt.Sprintf("local root %q is a symlink; refusing to traverse", absLocalRoot),
		}
	}
	rep.Directories = append(rep.Directories, absLocalRoot)

	for _, ent := range plan.Entries {
		if err := ctx.Err(); err != nil {
			return ipc.ClassifyError(err)
		}
		if ent.IsSymlink {
			rep.SkippedSymlinks = append(rep.SkippedSymlinks, ent.RelPath)
			continue
		}
		childLocal := filepath.Join(absLocalRoot, filepath.FromSlash(ent.RelPath))
		if err := ensureWithinLocalRoot(absLocalRoot, childLocal); err != nil {
			ce := ipc.ClassifyError(err)
			rep.Failed = append(rep.Failed, transferFailure{Path: ent.RelPath, Error: ce.Error(), ErrorKind: ce.Kind})
			return err
		}
		if err := ensureNoSymlinkPrefix(absLocalRoot, childLocal); err != nil {
			ce := ipc.ClassifyError(err)
			rep.Failed = append(rep.Failed, transferFailure{Path: ent.RelPath, Error: ce.Error(), ErrorKind: ce.Kind})
			return err
		}

		if ent.IsDir {
			if err := os.MkdirAll(childLocal, 0o755); err != nil {
				rep.Failed = append(rep.Failed, transferFailure{Path: ent.RelPath, Error: err.Error(), ErrorKind: ipc.ErrIO})
				return err
			}
			rep.Directories = append(rep.Directories, ent.RelPath)
			continue
		}

		tf, err := downloadSingleFile(ctx, client, target, ent.RemotePath, childLocal, ent.Size, true, strictChecksum)
		if err != nil {
			ce := ipc.ClassifyError(err)
			rep.Failed = append(rep.Failed, transferFailure{
				Path:          ent.RelPath,
				Error:         ce.Error(),
				ErrorKind:     ce.Kind,
				ResultUnknown: ce.ResultUnknown,
			})
			return err
		}
		tf.Path = ent.RelPath
		rep.Completed = append(rep.Completed, tf)
	}
	return nil
}

type countingWriter struct {
	ctx context.Context
	w   io.Writer
	h   io.Writer
	n   *int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if c.ctx != nil {
		if err := c.ctx.Err(); err != nil {
			return 0, err
		}
	}
	nw, err := c.w.Write(p)
	if nw > 0 {
		_, _ = c.h.Write(p[:nw])
		*c.n += int64(nw)
	}
	if err != nil {
		return nw, err
	}
	if nw != len(p) {
		return nw, io.ErrShortWrite
	}
	return nw, nil
}

func validateEntryName(name string) error {
	if name == "" || name == "." || name == ".." {
		return &ipc.CodedError{
			Kind:    ipc.ErrPathEscape,
			Code:    1,
			Message: fmt.Sprintf("unsafe directory entry name %q", name),
		}
	}
	if strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return &ipc.CodedError{
			Kind:    ipc.ErrPathEscape,
			Code:    1,
			Message: fmt.Sprintf("unsafe path separator in entry name %q", name),
		}
	}
	if len(name) >= 2 && isASCIIAlpha(name[0]) && name[1] == ':' {
		return &ipc.CodedError{
			Kind:    ipc.ErrPathEscape,
			Code:    1,
			Message: fmt.Sprintf("unsafe drive prefix in entry name %q", name),
		}
	}
	return nil
}

func ensureWithinLocalRoot(absRoot, candidate string) error {
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absRoot, absCand)
	if err != nil {
		return &ipc.CodedError{
			Kind:    ipc.ErrPathEscape,
			Code:    1,
			Message: fmt.Sprintf("path %q escapes root %q: %v", candidate, absRoot, err),
		}
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return &ipc.CodedError{
			Kind:    ipc.ErrPathEscape,
			Code:    1,
			Message: fmt.Sprintf("path %q escapes destination root %q", candidate, absRoot),
		}
	}
	return nil
}

func ensureNoSymlinkPrefix(absRoot, candidate string) error {
	rel, err := filepath.Rel(absRoot, candidate)
	if err != nil || rel == "." {
		return nil
	}
	parts := strings.Split(rel, string(os.PathSeparator))
	cur := absRoot
	for i := 0; i < len(parts)-1; i++ {
		cur = filepath.Join(cur, parts[i])
		info, lerr := os.Lstat(cur)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return nil
			}
			return lerr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return &ipc.CodedError{
				Kind:    ipc.ErrPathEscape,
				Code:    1,
				Message: fmt.Sprintf("intermediate path %q is a symlink; refusing to escape destination root", cur),
			}
		}
	}
	return nil
}

func joinRemotePath(base, elem string) string {
	if base == "" || base == "." {
		return elem
	}
	if base == "/" {
		return "/" + strings.TrimLeft(elem, "/")
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(elem, "/")
}

func isFatalPrecheckKind(k ipc.ErrorKind) bool {
	switch k {
	case ipc.ErrNotConnected,
		ipc.ErrTargetMismatch,
		ipc.ErrTargetAmbiguous,
		ipc.ErrOptionConflict,
		ipc.ErrUnsupportedOption,
		ipc.ErrVersionIncompatible,
		ipc.ErrServiceUnavailable,
		ipc.ErrPermissionDenied,
		ipc.ErrTimeout,
		ipc.ErrCanceled:
		return true
	default:
		return false
	}
}
