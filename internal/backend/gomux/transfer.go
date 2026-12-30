package gomux

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"ssh-continue/internal/ipc"
)

// transferFaultHooks enables deterministic unit/integration fault injection in tests
// without adding production flags or modifying real remote systems.
type transferFaultHooks struct {
	disablePosixRename bool
	afterBytes         int64
	injectWriteErr     error
	injectTmpChmodErr   error
	injectChmodErr      error
	injectMkdirChmodErr error
	injectCloseErr      error
	injectRenameErr    error
	commitResponseLost bool
	onGetChunk         func(readSoFar int64)
	injectGetShortRead int64 // if > 0, stop SFTPGet after this many bytes without modifying remote file
}

func randomTempSuffix() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "fallback"
	}
	return hex.EncodeToString(b[:])
}

func cleanRemotePath(p string) (string, error) {
	if p == "" {
		return "", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: "remote path must not be empty"}
	}
	if strings.ContainsRune(p, 0) {
		return "", &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: "remote path contains NUL byte"}
	}
	return p, nil
}

func remoteTempPath(finalPath string) string {
	dir := path.Dir(finalPath)
	name := ".sshc-upload-" + randomTempSuffix() + ".tmp"
	if dir == "." || dir == "" {
		return name
	}
	if dir == "/" {
		return "/" + name
	}
	return dir + "/" + name
}

func isSFTPUnsupported(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sftp.ErrSSHFxOpUnsupported) {
		return true
	}
	var se *sftp.StatusError
	if errors.As(err, &se) {
		return se.Code == 8 // SSH_FX_OP_UNSUPPORTED
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "unsupported") || strings.Contains(low, "not supported")
}

func isSFTPNotExist(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, sftp.ErrSSHFxNoSuchFile)
}

func isSFTPPermission(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, os.ErrPermission) || errors.Is(err, sftp.ErrSSHFxPermissionDenied)
}

func isSFTPConnectionLost(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sftp.ErrSSHFxConnectionLost) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "connection lost") ||
		strings.Contains(low, "use of closed network connection") ||
		strings.Contains(low, "broken pipe") ||
		strings.Contains(low, "connection reset")
}

func newSFTPClientWithContext(ctx context.Context, sshClient *ssh.Client) (*sftp.Client, error) {
	type res struct {
		sc  *sftp.Client
		err error
	}
	ch := make(chan res, 1)
	go func() {
		sc, err := sftp.NewClient(sshClient)
		ch <- res{sc: sc, err: err}
	}()
	select {
	case r := <-ch:
		return r.sc, r.err
	case <-ctx.Done():
		go func() {
			if r := <-ch; r.sc != nil {
				_ = r.sc.Close()
			}
		}()
		ce := ipc.ClassifyError(ctx.Err())
		ce.ResultUnknown = false
		return nil, ce
	}
}

func (b *Backend) openSFTPForTarget(ctx context.Context, target ipc.TargetSpec) (*activeSession, *sftp.Client, func(), error) {
	sess, err := b.matchSession(target)
	if err != nil {
		return nil, nil, nil, err
	}
	release, err := sess.limiter.Acquire(ctx)
	if err != nil {
		return nil, nil, nil, err
	}

	sc, oerr := openChannelWithQuotaBackoff(b, ctx, sess, "start sftp client", newSFTPClientWithContext)
	if oerr != nil {
		release()
		return nil, nil, nil, oerr
	}
	cleanup := func() {
		_ = sc.Close()
		release()
	}
	return sess, sc, cleanup, nil
}

func resolveUploadMode(targetExisted bool, existingMode os.FileMode, req ipc.SFTPPutRequest) os.FileMode {
	if req.ExplicitMode {
		return req.Mode & 0o777
	}
	if targetExisted {
		// Preserve exact existing permission bits including valid 000 so access is never widened.
		return existingMode & 0o777
	}
	if req.HasMode {
		return req.Mode & 0o777
	}
	return 0o644
}

func applySafeDirMode(sc *sftp.Client, dirPath string, want os.FileMode, injectErr error) error {
	err := injectErr
	if err == nil {
		err = sc.Chmod(dirPath, want)
	}
	if err == nil {
		return nil
	}
	if !isSFTPUnsupported(err) {
		return &ipc.CodedError{
			Kind:    ipc.ErrPermissionDenied,
			Code:    1,
			Message: fmt.Sprintf("sftp mkdir chmod %q (%04o): %v", dirPath, want, err),
			Cause:   err,
		}
	}
	info, lerr := sc.Lstat(dirPath)
	if lerr != nil {
		return &ipc.CodedError{
			Kind:    ipc.ErrPermissionDenied,
			Code:    1,
			Message: fmt.Sprintf("sftp mkdir chmod unsupported and cannot verify permissions on %q: %v", dirPath, lerr),
			Cause:   err,
		}
	}
	actual := info.Mode().Perm()
	if (actual &^ want) != 0 {
		return &ipc.CodedError{
			Kind:      ipc.ErrPermissionDenied,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("sftp server does not support chmod for directory %q (actual=%04o wider than required=%04o); refusing to widen permissions", dirPath, actual, want),
			Hint:      "远端 SFTP 不支持收紧目录权限，已拒绝继续以免扩大访问范围",
			Cause:     err,
		}
	}
	return nil
}

func applySafeFileMode(sc *sftp.Client, f *sftp.File, tmpPath string, want os.FileMode, injectErr error, label string) error {
	err := injectErr
	if err == nil {
		err = f.Chmod(want)
	}
	if err == nil {
		return nil
	}
	if !isSFTPUnsupported(err) {
		return &ipc.CodedError{
			Kind:    ipc.ErrPermissionDenied,
			Code:    1,
			Message: fmt.Sprintf("sftp %s chmod %q (%04o): %v", label, tmpPath, want, err),
			Cause:   err,
		}
	}
	// If server reports Chmod unsupported, verify actual file permissions are NOT wider than want!
	info, lerr := sc.Lstat(tmpPath)
	if lerr != nil {
		return &ipc.CodedError{
			Kind:    ipc.ErrPermissionDenied,
			Code:    1,
			Message: fmt.Sprintf("sftp %s chmod unsupported and cannot verify permissions on %q: %v", label, tmpPath, lerr),
			Cause:   err,
		}
	}
	actual := info.Mode().Perm()
	if (actual &^ want) != 0 {
		return &ipc.CodedError{
			Kind:      ipc.ErrPermissionDenied,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("sftp server does not support chmod for %q (actual=%04o wider than required=%04o); refusing to widen permissions", tmpPath, actual, want),
			Hint:      "远端 SFTP 不支持设置更严格权限，已拒绝提交以免扩大访问范围",
			Cause:     err,
		}
	}
	return nil
}

// SFTPPut implements ipc.Handler with exclusive temp-file staging, length & SHA-256 verification,
// strict permission preservation (including 000), and atomic replacement without ever clobbering
// an existing file on failure.
func (b *Backend) SFTPPut(ctx context.Context, req ipc.SFTPPutRequest) (ipc.SFTPPutResult, error) {
	target, err := ipc.TargetFromLegacy(req.Target, req.Host, "", 0)
	if err != nil {
		return ipc.SFTPPutResult{}, err
	}
	remotePath, err := cleanRemotePath(req.RemotePath)
	if err != nil {
		return ipc.SFTPPutResult{}, err
	}
	if req.Reader == nil {
		return ipc.SFTPPutResult{}, &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: "nil upload reader"}
	}
	if req.RequireSHA256 && strings.TrimSpace(req.ExpectedSHA256) == "" {
		return ipc.SFTPPutResult{}, &ipc.CodedError{
			Kind:    ipc.ErrChecksumMismatch,
			Code:    1,
			Message: fmt.Sprintf("strict checksum requested for upload %q but expected SHA-256 is empty", remotePath),
		}
	}

	_, sc, cleanup, err := b.openSFTPForTarget(ctx, target)
	if err != nil {
		return ipc.SFTPPutResult{}, err
	}
	defer cleanup()

	// Cancel watcher closes SFTP channel immediately on context cancellation.
	done := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = sc.Close()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		<-watchDone
	}()

	// 1. Inspect existing remote target via Lstat (never silently follow symlinks).
	var (
		targetExisted bool
		existingMode  os.FileMode
	)
	if info, lerr := sc.Lstat(remotePath); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 && req.NoFollowSymlink {
			return ipc.SFTPPutResult{}, &ipc.CodedError{
				Kind:      ipc.ErrSymlinkRejected,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("remote target %q is a symlink; refusing to follow or overwrite symlink", remotePath),
				Hint:      "为避免越权覆盖或扩大访问范围，默认禁止覆盖符号链接目标，请指定常规文件路径",
			}
		}
		if info.IsDir() {
			return ipc.SFTPPutResult{}, &ipc.CodedError{
				Kind:      ipc.ErrInvalidArgs,
				Code:      2,
				Retryable: false,
				Message:   fmt.Sprintf("remote target %q is a directory", remotePath),
			}
		}
		targetExisted = true
		existingMode = info.Mode().Perm()
	} else if !isSFTPNotExist(lerr) {
		if isSFTPPermission(lerr) {
			return ipc.SFTPPutResult{}, &ipc.CodedError{Kind: ipc.ErrPermissionDenied, Code: 1, Message: fmt.Sprintf("sftp lstat %q: %v", remotePath, lerr), Cause: lerr}
		}
		return ipc.SFTPPutResult{}, fmt.Errorf("sftp lstat %q: %w", remotePath, lerr)
	}

	finalMode := resolveUploadMode(targetExisted, existingMode, req)

	// 2. Exclusively create a unique temporary file in the same remote directory.
	var (
		tmpPath string
		tmpFile *sftp.File
	)
	for attempt := 0; attempt < 8; attempt++ {
		if cerr := ctx.Err(); cerr != nil {
			ce := ipc.ClassifyError(cerr)
			ce.ResultUnknown = false
			return ipc.SFTPPutResult{}, ce
		}
		cand := remoteTempPath(remotePath)
		f, oerr := sc.OpenFile(cand, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if oerr == nil {
			tmpPath = cand
			tmpFile = f
			break
		}
		if errors.Is(oerr, os.ErrExist) {
			continue
		}
		if isSFTPPermission(oerr) {
			return ipc.SFTPPutResult{}, &ipc.CodedError{Kind: ipc.ErrPermissionDenied, Code: 1, Message: fmt.Sprintf("sftp create temp file for %q: %v", remotePath, oerr), Cause: oerr}
		}
		return ipc.SFTPPutResult{}, fmt.Errorf("sftp create temp file in %q: %w", path.Dir(remotePath), oerr)
	}
	if tmpFile == nil {
		return ipc.SFTPPutResult{}, fmt.Errorf("sftp create unique temp file for %q failed after retries", remotePath)
	}

	// Ensure only the temp file created by THIS call is cleaned up on pre-commit failure.
	removeTmp := true
	defer func() {
		if removeTmp && tmpPath != "" {
			_ = sc.Remove(tmpPath)
		}
	}()

	hooks := b.faultHooks

	// Strictly enforce restrictive 0600 permissions on staged temp file before writing payload.
	var tmpChmodInject error
	if hooks != nil {
		tmpChmodInject = hooks.injectTmpChmodErr
	}
	if err := applySafeFileMode(sc, tmpFile, tmpPath, 0o600, tmpChmodInject, "temp"); err != nil {
		_ = tmpFile.Close()
		return ipc.SFTPPutResult{}, err
	}

	hasher := sha256.New()
	var written int64
	buf := make([]byte, 32*1024)
	for {
		if cerr := ctx.Err(); cerr != nil {
			_ = tmpFile.Close()
			ce := ipc.ClassifyError(cerr)
			ce.ResultUnknown = false // pre-commit failure; original untouched
			return ipc.SFTPPutResult{}, ce
		}
		n, rerr := req.Reader.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if hooks != nil && hooks.injectWriteErr != nil && written >= hooks.afterBytes {
				_ = tmpFile.Close()
				return ipc.SFTPPutResult{}, &ipc.CodedError{
					Kind:      ipc.ErrIO,
					Code:      1,
					Retryable: false,
					Message:   fmt.Sprintf("sftp write %q: %v", tmpPath, hooks.injectWriteErr),
					Cause:     hooks.injectWriteErr,
				}
			}
			wn, werr := tmpFile.Write(chunk)
			if werr != nil {
				_ = tmpFile.Close()
				if ctxErr := ctx.Err(); ctxErr != nil {
					ce := ipc.ClassifyError(ctxErr)
					ce.ResultUnknown = false
					return ipc.SFTPPutResult{}, ce
				}
				return ipc.SFTPPutResult{}, &ipc.CodedError{
					Kind:      ipc.ErrIO,
					Code:      1,
					Retryable: false,
					Message:   fmt.Sprintf("sftp write %q: %v", tmpPath, werr),
					Cause:     werr,
				}
			}
			if wn != n {
				_ = tmpFile.Close()
				return ipc.SFTPPutResult{}, &ipc.CodedError{
					Kind:    ipc.ErrIO,
					Code:    1,
					Message: fmt.Sprintf("sftp short write to %q: wrote %d of %d bytes", tmpPath, wn, n),
					Cause:   io.ErrShortWrite,
				}
			}
			_, _ = hasher.Write(chunk)
			written += int64(wn)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			_ = tmpFile.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				ce := ipc.ClassifyError(ctxErr)
				ce.ResultUnknown = false
				return ipc.SFTPPutResult{}, ce
			}
			return ipc.SFTPPutResult{}, fmt.Errorf("read upload stream: %w", rerr)
		}
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))

	// 3. Verify byte length and optional/required SHA-256 before committing.
	if req.HasExpectedSize && written != req.ExpectedSize {
		_ = tmpFile.Close()
		return ipc.SFTPPutResult{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("upload length mismatch for %q: wrote %d bytes, expected %d", remotePath, written, req.ExpectedSize),
			Hint:      "传输被截断或源文件在读取期间变更；原目标文件未修改",
		}
	}
	if req.ExpectedSHA256 != "" && !strings.EqualFold(actualSHA, req.ExpectedSHA256) {
		_ = tmpFile.Close()
		return ipc.SFTPPutResult{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("upload SHA-256 mismatch for %q: got %s, want %s", remotePath, actualSHA, req.ExpectedSHA256),
			Hint:      "远端接收内容与本地校验不一致；原目标文件未修改",
		}
	}

	// 4. Apply final permissions (preserving 000 without widening!) and check Chmod + Close + remote size.
	var finalChmodInject error
	if hooks != nil {
		finalChmodInject = hooks.injectChmodErr
	}
	if err := applySafeFileMode(sc, tmpFile, tmpPath, finalMode, finalChmodInject, "final"); err != nil {
		_ = tmpFile.Close()
		return ipc.SFTPPutResult{}, err
	}

	closeErr := tmpFile.Close()
	if hooks != nil && hooks.injectCloseErr != nil {
		closeErr = hooks.injectCloseErr
	}
	if closeErr != nil {
		return ipc.SFTPPutResult{}, &ipc.CodedError{
			Kind:    ipc.ErrIO,
			Code:    1,
			Message: fmt.Sprintf("sftp close %q: %v", tmpPath, closeErr),
			Cause:   closeErr,
		}
	}

	if stInfo, serr := sc.Lstat(tmpPath); serr != nil {
		return ipc.SFTPPutResult{}, fmt.Errorf("sftp verify staged file %q: %w", tmpPath, serr)
	} else if stInfo.Size() != written {
		return ipc.SFTPPutResult{}, &ipc.CodedError{
			Kind:    ipc.ErrChecksumMismatch,
			Code:    1,
			Message: fmt.Sprintf("staged remote size mismatch for %q: stat=%d wrote=%d", remotePath, stInfo.Size(), written),
		}
	}

	// Re-check cancellation strictly BEFORE atomic commit so canceled/timed-out uploads do not commit.
	if cerr := ctx.Err(); cerr != nil {
		ce := ipc.ClassifyError(cerr)
		ce.ResultUnknown = false
		return ipc.SFTPPutResult{}, ce
	}

	// 5. Atomic commit: prefer posix-rename@openssh.com; NEVER delete-then-rename an existing target.
	commitRename := func() error {
		if hooks != nil {
			if hooks.commitResponseLost {
				_ = sc.PosixRename(tmpPath, remotePath)
				return sftp.ErrSSHFxConnectionLost
			}
			if hooks.injectRenameErr != nil {
				return hooks.injectRenameErr
			}
		}
		if hooks == nil || !hooks.disablePosixRename {
			err := sc.PosixRename(tmpPath, remotePath)
			if err == nil {
				return nil
			}
			if !isSFTPUnsupported(err) {
				return err
			}
		}
		if targetExisted {
			return &ipc.CodedError{
				Kind:      ipc.ErrFileExists,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("remote target %q already exists and SFTP server does not support atomic replace (posix-rename@openssh.com); refusing delete-then-rename", remotePath),
				Hint:      "原目标文件已保留未改；请上传到新文件名并核对哈希后再手动替换",
			}
		}
		if err := sc.Rename(tmpPath, remotePath); err != nil {
			return &ipc.CodedError{
				Kind:      ipc.ErrFileExists,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("sftp rename %q -> %q failed (target may already exist): %v", tmpPath, remotePath, err),
				Hint:      "请检查目标路径是否已存在或改传新文件名",
				Cause:     err,
			}
		}
		return nil
	}

	if err := commitRename(); err != nil {
		if _, ok := ipc.AsCodedError(err); ok {
			return ipc.SFTPPutResult{}, err
		}
		if isSFTPConnectionLost(err) || ctx.Err() != nil {
			removeTmp = false // uncertain whether rename already committed on server
			return ipc.SFTPPutResult{}, &ipc.CodedError{
				Kind:          ipc.ErrResultUnknown,
				Code:          1,
				Retryable:     false,
				ResultUnknown: true,
				Message:       fmt.Sprintf("remote atomic replace response lost for %q: %v", remotePath, err),
				Hint:          "替换提交响应丢失，远端目标文件状态未知；请先核对远端文件哈希与临时文件，勿盲目重试",
				Cause:         err,
			}
		}
		if isSFTPPermission(err) {
			return ipc.SFTPPutResult{}, &ipc.CodedError{
				Kind:    ipc.ErrPermissionDenied,
				Code:    1,
				Message: fmt.Sprintf("sftp commit rename %q: %v", remotePath, err),
				Cause:   err,
			}
		}
		return ipc.SFTPPutResult{}, &ipc.CodedError{
			Kind:    ipc.ErrIO,
			Code:    1,
			Message: fmt.Sprintf("sftp commit rename %q: %v", remotePath, err),
			Cause:   err,
		}
	}

	removeTmp = false
	return ipc.SFTPPutResult{
		BytesWritten: written,
		SHA256:       actualSHA,
		Replaced:     targetExisted,
	}, nil
}

// SFTPGet implements ipc.Handler by streaming remotePath via SFTP with Lstat symlink guard,
// pre/post source length & modification checks (detecting truncation or concurrent source mutation),
// and returning verified byte length, source size, SHA-256, and remote file mode (including 000).
func (b *Backend) SFTPGet(ctx context.Context, req ipc.SFTPGetRequest) (ipc.SFTPGetResult, error) {
	target, err := ipc.TargetFromLegacy(req.Target, req.Host, "", 0)
	if err != nil {
		return ipc.SFTPGetResult{}, err
	}
	remotePath, err := cleanRemotePath(req.RemotePath)
	if err != nil {
		return ipc.SFTPGetResult{}, err
	}
	if req.Writer == nil {
		return ipc.SFTPGetResult{}, &ipc.CodedError{Kind: ipc.ErrInvalidArgs, Code: 2, Message: "nil download writer"}
	}

	_, sc, cleanup, err := b.openSFTPForTarget(ctx, target)
	if err != nil {
		return ipc.SFTPGetResult{}, err
	}
	defer cleanup()

	done := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = sc.Close()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		<-watchDone
	}()

	preInfo, err := sc.Lstat(remotePath)
	if err != nil {
		if isSFTPNotExist(err) {
			return ipc.SFTPGetResult{}, &ipc.CodedError{Kind: ipc.ErrIO, Code: 1, Message: fmt.Sprintf("sftp stat %q: %v", remotePath, err), Cause: err}
		}
		if isSFTPPermission(err) {
			return ipc.SFTPGetResult{}, &ipc.CodedError{Kind: ipc.ErrPermissionDenied, Code: 1, Message: fmt.Sprintf("sftp stat %q: %v", remotePath, err), Cause: err}
		}
		return ipc.SFTPGetResult{}, fmt.Errorf("sftp lstat %q: %w", remotePath, err)
	}
	if preInfo.Mode()&os.ModeSymlink != 0 && req.NoFollowSymlink {
		return ipc.SFTPGetResult{}, &ipc.CodedError{
			Kind:      ipc.ErrSymlinkRejected,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("remote source %q is a symlink; refusing to follow symlink", remotePath),
			Hint:      "默认不跟随符号链接，请直接指定实际文件路径",
		}
	}
	if preInfo.IsDir() {
		return ipc.SFTPGetResult{}, &ipc.CodedError{
			Kind:      ipc.ErrInvalidArgs,
			Code:      2,
			Retryable: false,
			Message:   fmt.Sprintf("remote source %q is a directory (use -r / --recursive)", remotePath),
		}
	}

	preSize := preInfo.Size()
	preMod := preInfo.ModTime()

	f, err := sc.Open(remotePath)
	if err != nil {
		if isSFTPPermission(err) {
			return ipc.SFTPGetResult{}, &ipc.CodedError{Kind: ipc.ErrPermissionDenied, Code: 1, Message: fmt.Sprintf("sftp open %q: %v", remotePath, err), Cause: err}
		}
		return ipc.SFTPGetResult{}, fmt.Errorf("sftp open %q: %w", remotePath, err)
	}
	defer f.Close()

	hooks := b.faultHooks
	hasher := sha256.New()
	var total int64
	buf := make([]byte, 32*1024)
	for {
		if cerr := ctx.Err(); cerr != nil {
			ce := ipc.ClassifyError(cerr)
			ce.ResultUnknown = false
			return ipc.SFTPGetResult{}, ce
		}
		n, rerr := f.Read(buf)
		if n > 0 {
			if hooks != nil && hooks.injectGetShortRead > 0 && total+int64(n) >= hooks.injectGetShortRead {
				rem := hooks.injectGetShortRead - total
				if rem > 0 {
					chunk := buf[:rem]
					wn, werr := req.Writer.Write(chunk)
					if werr != nil {
						return ipc.SFTPGetResult{}, werr
					}
					_, _ = hasher.Write(chunk[:wn])
					total += int64(wn)
				}
				break
			}
			chunk := buf[:n]
			wn, werr := req.Writer.Write(chunk)
			if werr != nil {
				return ipc.SFTPGetResult{}, werr
			}
			if wn != n {
				return ipc.SFTPGetResult{}, io.ErrShortWrite
			}
			_, _ = hasher.Write(chunk)
			total += int64(wn)
			if hooks != nil && hooks.onGetChunk != nil {
				hooks.onGetChunk(total)
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				ce := ipc.ClassifyError(ctxErr)
				ce.ResultUnknown = false
				return ipc.SFTPGetResult{}, ce
			}
			return ipc.SFTPGetResult{}, fmt.Errorf("sftp read %q: %w", remotePath, rerr)
		}
	}

	// Verify exact byte count against pre-transfer stat AND re-Lstat remote source to catch
	// truncation or concurrent modification during download.
	if total != preSize {
		return ipc.SFTPGetResult{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("remote download truncated or changed for %q: read %d bytes, expected %d", remotePath, total, preSize),
			Hint:      "远端文件读取长度与源文件声明不符，已拒绝提交并保留本地原件",
		}
	}
	if postInfo, perr := sc.Lstat(remotePath); perr != nil {
		return ipc.SFTPGetResult{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("remote source %q disappeared or could not be re-verified after download: %v", remotePath, perr),
			Cause:     perr,
		}
	} else if postInfo.Size() != preSize || !postInfo.ModTime().Equal(preMod) {
		return ipc.SFTPGetResult{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("remote source %q changed during download (size %d->%d, mtime %s->%s)", remotePath, preSize, postInfo.Size(), preMod.UTC().Format(time.RFC3339Nano), postInfo.ModTime().UTC().Format(time.RFC3339Nano)),
			Hint:      "远端文件在下载期间被修改，已拒绝提交并保留本地原件",
		}
	}

	return ipc.SFTPGetResult{
		BytesRead:     total,
		SourceSize:    preSize,
		HasSourceSize: true,
		SHA256:        hex.EncodeToString(hasher.Sum(nil)),
		Mode:          preInfo.Mode().Perm(),
		HasMode:       true,
	}, nil
}

// SFTPStat performs a non-following Lstat on remotePath.
func (b *Backend) SFTPStat(ctx context.Context, target ipc.TargetSpec, remotePath string) (ipc.SFTPEntry, error) {
	p, err := cleanRemotePath(remotePath)
	if err != nil {
		return ipc.SFTPEntry{}, err
	}
	_, sc, cleanup, err := b.openSFTPForTarget(ctx, target)
	if err != nil {
		return ipc.SFTPEntry{}, err
	}
	defer cleanup()

	info, err := sc.Lstat(p)
	if err != nil {
		if isSFTPPermission(err) {
			return ipc.SFTPEntry{}, &ipc.CodedError{Kind: ipc.ErrPermissionDenied, Code: 1, Message: fmt.Sprintf("sftp lstat %q: %v", p, err), Cause: err}
		}
		return ipc.SFTPEntry{}, &ipc.CodedError{Kind: ipc.ErrIO, Code: 1, Message: fmt.Sprintf("sftp lstat %q: %v", p, err), Cause: err}
	}
	return fileInfoToSFTPEntry(p, info), nil
}

// SFTPList reads a remote directory without following symlinks.
func (b *Backend) SFTPList(ctx context.Context, target ipc.TargetSpec, remotePath string) ([]ipc.SFTPEntry, error) {
	p, err := cleanRemotePath(remotePath)
	if err != nil {
		return nil, err
	}
	_, sc, cleanup, err := b.openSFTPForTarget(ctx, target)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	info, err := sc.Lstat(p)
	if err != nil {
		return nil, fmt.Errorf("sftp lstat %q: %w", p, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, &ipc.CodedError{
			Kind:    ipc.ErrSymlinkRejected,
			Code:    1,
			Message: fmt.Sprintf("remote directory %q is a symlink; refusing to traverse", p),
		}
	}
	if !info.IsDir() {
		return nil, &ipc.CodedError{
			Kind:    ipc.ErrInvalidArgs,
			Code:    2,
			Message: fmt.Sprintf("remote path %q is not a directory", p),
		}
	}

	infos, err := sc.ReadDir(p)
	if err != nil {
		if isSFTPPermission(err) {
			return nil, &ipc.CodedError{Kind: ipc.ErrPermissionDenied, Code: 1, Message: fmt.Sprintf("sftp readdir %q: %v", p, err), Cause: err}
		}
		return nil, fmt.Errorf("sftp readdir %q: %w", p, err)
	}

	out := make([]ipc.SFTPEntry, 0, len(infos))
	for _, fi := range infos {
		childPath := path.Join(p, fi.Name())
		out = append(out, fileInfoToSFTPEntry(childPath, fi))
	}
	return out, nil
}

// SFTPMkdir creates remotePath (and any missing parents) while refusing to traverse symlinks.
func (b *Backend) SFTPMkdir(ctx context.Context, target ipc.TargetSpec, remotePath string, mode os.FileMode) error {
	p, err := cleanRemotePath(remotePath)
	if err != nil {
		return err
	}
	_, sc, cleanup, err := b.openSFTPForTarget(ctx, target)
	if err != nil {
		return err
	}
	defer cleanup()

	if info, lerr := sc.Lstat(p); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return &ipc.CodedError{
				Kind:    ipc.ErrSymlinkRejected,
				Code:    1,
				Message: fmt.Sprintf("remote directory %q is a symlink; refusing to traverse", p),
			}
		}
		if !info.IsDir() {
			return &ipc.CodedError{
				Kind:    ipc.ErrFileExists,
				Code:    1,
				Message: fmt.Sprintf("remote path %q already exists and is not a directory", p),
			}
		}
		return nil
	} else if !isSFTPNotExist(lerr) {
		return fmt.Errorf("sftp lstat %q: %w", p, lerr)
	}

	if err := sc.MkdirAll(p); err != nil {
		if isSFTPPermission(err) {
			return &ipc.CodedError{Kind: ipc.ErrPermissionDenied, Code: 1, Message: fmt.Sprintf("sftp mkdir %q: %v", p, err), Cause: err}
		}
		return fmt.Errorf("sftp mkdir %q: %w", p, err)
	}
	if mode != 0 {
		dirPerm := (mode & 0o777) | 0o700
		var injectErr error
		if b.faultHooks != nil {
			injectErr = b.faultHooks.injectMkdirChmodErr
		}
		if cerr := applySafeDirMode(sc, p, dirPerm, injectErr); cerr != nil {
			_ = sc.RemoveDirectory(p)
			return cerr
		}
	}
	return nil
}

func fileInfoToSFTPEntry(fullPath string, fi os.FileInfo) ipc.SFTPEntry {
	isSymlink := fi.Mode()&os.ModeSymlink != 0
	return ipc.SFTPEntry{
		Name:      fi.Name(),
		Path:      fullPath,
		Size:      fi.Size(),
		Mode:      fi.Mode(),
		IsDir:     fi.IsDir() && !isSymlink,
		IsSymlink: isSymlink,
		ModTime:   fi.ModTime(),
	}
}
