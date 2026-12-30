package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"ssh-continue/internal/ipc"
)

type uploadModePolicy struct {
	Explicit bool
	Mode     os.FileMode
}

// resolveLocalUploadFileMode converts local file permissions into safe remote POSIX permissions.
// On Windows, os.Stat synthesizes 0666/0444 without POSIX owner/group/other bits; uploading that
// verbatim would create world-writable files on Linux/macOS targets, so Windows defaults to 0644
// unless the user explicitly passes --mode. Unix preserves local permission bits (including 000).
// Existing remote files still retain their existing remote mode on the server unless --mode is set.
func resolveLocalUploadFileMode(goos string, localPerm os.FileMode, policy uploadModePolicy) os.FileMode {
	if policy.Explicit {
		return policy.Mode & 0o777
	}
	if goos == "windows" {
		return 0o644
	}
	return localPerm & 0o777
}

// resolveLocalUploadDirMode converts local directory permissions into safe remote POSIX directory
// permissions. On Windows, os.Stat synthesizes 0777; map to safe 0755 to avoid world-writable
// directories on Unix remotes. Unix preserves local permission bits (with owner rwx for traversal).
func resolveLocalUploadDirMode(goos string, localPerm os.FileMode) os.FileMode {
	if goos == "windows" {
		return 0o755
	}
	return (localPerm & 0o777) | 0o700
}

// resolveUploadSingleRemotePath resolves the final remote destination path for a single-file upload,
// preserving leading "/" when targeting the remote root directory.
func resolveUploadSingleRemotePath(
	ctx context.Context,
	client *ipc.Client,
	target ipc.TargetSpec,
	localSrc string,
	remoteDst string,
) (string, error) {
	base := filepath.Base(localSrc)
	if remoteDst == "" {
		return base, nil
	}
	if strings.HasSuffix(remoteDst, "/") {
		trimmed := strings.TrimRight(remoteDst, "/")
		if trimmed == "" {
			return joinRemotePath("/", base), nil
		}
		return joinRemotePath(trimmed, base), nil
	}

	st, serr := client.SFTPStat(ctx, target, remoteDst)
	if serr == nil {
		if st.IsSymlink {
			return "", &ipc.CodedError{
				Kind:    ipc.ErrSymlinkRejected,
				Code:    1,
				Message: fmt.Sprintf("remote target %q is a symlink; refusing to overwrite symlink", remoteDst),
			}
		}
		if st.IsDir {
			return joinRemotePath(remoteDst, base), nil
		}
		return remoteDst, nil
	}
	if ce, ok := ipc.AsCodedError(serr); ok && isFatalPrecheckKind(ce.Kind) {
		return "", serr
	}
	return remoteDst, nil
}

// resolveUploadDirRemoteRoot resolves the remote root directory for recursive upload (`cp -r`).
// Crucially, it distinguishes empty relative destination ("") from absolute remote root ("/" or "///"):
//   - ""         -> "<base>"
//   - "/"        -> "/<base>"
//   - "/tmp/"    -> "/tmp/<base>"
//   - "/tmp"     -> "/tmp/<base>" if /tmp is an existing dir, else "/tmp"
func resolveUploadDirRemoteRoot(
	ctx context.Context,
	client *ipc.Client,
	target ipc.TargetSpec,
	localBase string,
	remoteDst string,
) (string, error) {
	if remoteDst == "" {
		return localBase, nil
	}
	trimmed := strings.TrimRight(remoteDst, "/")
	if trimmed == "" && strings.HasPrefix(remoteDst, "/") {
		return joinRemotePath("/", localBase), nil
	}
	if strings.HasSuffix(remoteDst, "/") {
		return joinRemotePath(trimmed, localBase), nil
	}

	st, serr := client.SFTPStat(ctx, target, trimmed)
	if serr == nil {
		if st.IsSymlink {
			return "", &ipc.CodedError{
				Kind:    ipc.ErrSymlinkRejected,
				Code:    1,
				Message: fmt.Sprintf("remote target %q is a symlink; refusing to traverse", trimmed),
			}
		}
		if st.IsDir {
			return joinRemotePath(trimmed, localBase), nil
		}
		return "", &ipc.CodedError{
			Kind:    ipc.ErrFileExists,
			Code:    1,
			Message: fmt.Sprintf("remote target %q already exists and is not a directory", trimmed),
		}
	}
	if ce, ok := ipc.AsCodedError(serr); ok && isFatalPrecheckKind(ce.Kind) {
		return "", serr
	}
	return trimmed, nil
}

func executeUpload(
	ctx context.Context,
	client *ipc.Client,
	target ipc.TargetSpec,
	localSrc string,
	remoteDst string,
	recursive bool,
	strictChecksum bool,
	modePolicy uploadModePolicy,
	rep *copyReport,
) error {
	info, err := os.Lstat(localSrc)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return &ipc.CodedError{
			Kind:      ipc.ErrSymlinkRejected,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("local source %q is a symlink; refusing to follow symlink by default", localSrc),
			Hint:      "为避免越出源目录，默认不跟随符号链接，请直接指定实际文件或目录",
		}
	}
	if info.IsDir() {
		if !recursive {
			return &ipc.CodedError{
				Kind:    ipc.ErrInvalidArgs,
				Code:    2,
				Message: fmt.Sprintf("local source %q is a directory (pass -r / --recursive to transfer directories)", localSrc),
			}
		}
		return uploadDirectory(ctx, client, target, localSrc, remoteDst, strictChecksum, modePolicy, rep)
	}

	finalRemote, err := resolveUploadSingleRemotePath(ctx, client, target, localSrc, remoteDst)
	if err != nil {
		return err
	}

	tf, err := uploadSingleFile(ctx, client, target, localSrc, finalRemote, info.Mode().Perm(), strictChecksum, modePolicy)
	if err != nil {
		ce := ipc.ClassifyError(err)
		rep.Failed = append(rep.Failed, transferFailure{
			Path:          localSrc,
			Error:         ce.Error(),
			ErrorKind:     ce.Kind,
			ResultUnknown: ce.ResultUnknown,
		})
		return err
	}
	rep.Completed = append(rep.Completed, tf)
	return nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			ce := ipc.ClassifyError(err)
			ce.ResultUnknown = false
			return total, ce
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			total += int64(wn)
			if werr != nil {
				return total, werr
			}
			if wn != n {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func uploadSingleFile(
	ctx context.Context,
	client *ipc.Client,
	target ipc.TargetSpec,
	localPath string,
	remotePath string,
	localPerm os.FileMode,
	strictChecksum bool,
	modePolicy uploadModePolicy,
) (transferredFile, error) {
	f, err := os.Open(localPath)
	if err != nil {
		return transferredFile{}, err
	}
	defer f.Close()

	preInfo, err := f.Stat()
	if err != nil {
		return transferredFile{}, fmt.Errorf("stat local file %q: %w", localPath, err)
	}

	// Compute exact length and SHA-256 over the open file handle with context cancellation support,
	// and verify the source did not change while pre-hashing.
	h := sha256.New()
	size, err := copyWithContext(ctx, h, f)
	if err != nil {
		if _, ok := ipc.AsCodedError(err); ok {
			return transferredFile{}, err
		}
		return transferredFile{}, fmt.Errorf("hash local file %q: %w", localPath, err)
	}
	midInfo, err := f.Stat()
	if err != nil {
		return transferredFile{}, fmt.Errorf("re-stat local file %q: %w", localPath, err)
	}
	if size != preInfo.Size() || midInfo.Size() != preInfo.Size() || !midInfo.ModTime().Equal(preInfo.ModTime()) {
		return transferredFile{}, &ipc.CodedError{
			Kind:      ipc.ErrChecksumMismatch,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("local source %q changed during pre-hash (stat=%d->%d, hashed=%d)", localPath, preInfo.Size(), midInfo.Size(), size),
			Hint:      "本地源文件在读取校验期间被修改，已中止上传并保持远端文件不变",
		}
	}

	localSHA := hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return transferredFile{}, fmt.Errorf("rewind local file %q: %w", localPath, err)
	}

	sendMode := resolveLocalUploadFileMode(runtime.GOOS, localPerm, modePolicy)
	res, err := client.SFTPPutSafe(ctx, ipc.SFTPPutRequest{
		Target:          target,
		RemotePath:      remotePath,
		Reader:          &ctxReader{ctx: ctx, r: f},
		Mode:            sendMode,
		HasMode:         true,
		ExplicitMode:    modePolicy.Explicit,
		ExpectedSize:    size,
		HasExpectedSize: true,
		ExpectedSHA256:  localSHA,
		RequireSHA256:   strictChecksum,
		NoFollowSymlink: true,
	})
	if err != nil {
		return transferredFile{}, err
	}
	if res.BytesWritten != size {
		return transferredFile{}, &ipc.CodedError{
			Kind:    ipc.ErrChecksumMismatch,
			Code:    1,
			Message: fmt.Sprintf("upload length mismatch for %q: local=%d remote=%d", remotePath, size, res.BytesWritten),
		}
	}
	if strictChecksum && strings.TrimSpace(res.SHA256) == "" {
		return transferredFile{}, &ipc.CodedError{
			Kind:    ipc.ErrChecksumMismatch,
			Code:    1,
			Message: fmt.Sprintf("upload strict checksum failed for %q: server returned empty SHA-256", remotePath),
			Hint:    "严格校验模式要求服务端返回 SHA-256 摘要，已拒绝视作成功",
		}
	}
	if strings.TrimSpace(res.SHA256) != "" && !strings.EqualFold(res.SHA256, localSHA) {
		return transferredFile{}, &ipc.CodedError{
			Kind:    ipc.ErrChecksumMismatch,
			Code:    1,
			Message: fmt.Sprintf("upload SHA-256 mismatch for %q: local=%s remote=%s", remotePath, localSHA, res.SHA256),
		}
	}
	return transferredFile{
		Path:   remotePath,
		Bytes:  size,
		SHA256: localSHA,
	}, nil
}

func uploadDirectory(
	ctx context.Context,
	client *ipc.Client,
	target ipc.TargetSpec,
	localRoot string,
	remoteDst string,
	strictChecksum bool,
	modePolicy uploadModePolicy,
	rep *copyReport,
) error {
	absRoot, err := filepath.Abs(localRoot)
	if err != nil {
		return err
	}
	rootInfo, err := os.Lstat(absRoot)
	if err != nil {
		return err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return &ipc.CodedError{
			Kind:    ipc.ErrSymlinkRejected,
			Code:    1,
			Message: fmt.Sprintf("local source directory %q is a symlink; refusing to follow", localRoot),
		}
	}

	remoteRoot, err := resolveUploadDirRemoteRoot(ctx, client, target, filepath.Base(absRoot), remoteDst)
	if err != nil {
		return err
	}

	rootDirMode := resolveLocalUploadDirMode(runtime.GOOS, rootInfo.Mode().Perm())
	if err := client.SFTPMkdir(ctx, target, remoteRoot, rootDirMode); err != nil {
		return err
	}
	rep.Directories = append(rep.Directories, remoteRoot)

	var walkDir func(curLocal, relPosix string) error
	walkDir = func(curLocal, relPosix string) error {
		if err := ctx.Err(); err != nil {
			return ipc.ClassifyError(err)
		}
		entries, err := os.ReadDir(curLocal)
		if err != nil {
			return err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, de := range entries {
			if err := ctx.Err(); err != nil {
				return ipc.ClassifyError(err)
			}
			name := de.Name()
			if err := validateEntryName(name); err != nil {
				return err
			}
			childLocal := filepath.Join(curLocal, name)
			if err := ensureWithinLocalRoot(absRoot, childLocal); err != nil {
				return err
			}
			childRel := name
			if relPosix != "" {
				childRel = relPosix + "/" + name
			}
			childRemote := joinRemotePath(remoteRoot, childRel)

			fi, lerr := os.Lstat(childLocal)
			if lerr != nil {
				rep.Failed = append(rep.Failed, transferFailure{Path: childRel, Error: lerr.Error(), ErrorKind: ipc.ErrIO})
				return lerr
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				rep.SkippedSymlinks = append(rep.SkippedSymlinks, childRel)
				continue
			}
			if fi.IsDir() {
				dirMode := resolveLocalUploadDirMode(runtime.GOOS, fi.Mode().Perm())
				if err := client.SFTPMkdir(ctx, target, childRemote, dirMode); err != nil {
					ce := ipc.ClassifyError(err)
					rep.Failed = append(rep.Failed, transferFailure{
						Path:          childRel,
						Error:         ce.Error(),
						ErrorKind:     ce.Kind,
						ResultUnknown: ce.ResultUnknown,
					})
					return err
				}
				rep.Directories = append(rep.Directories, childRel)
				if err := walkDir(childLocal, childRel); err != nil {
					return err
				}
				continue
			}
			if !fi.Mode().IsRegular() {
				// Skip special files (pipes/sockets/devices) safely.
				continue
			}
			tf, err := uploadSingleFile(ctx, client, target, childLocal, childRemote, fi.Mode().Perm(), strictChecksum, modePolicy)
			if err != nil {
				ce := ipc.ClassifyError(err)
				rep.Failed = append(rep.Failed, transferFailure{
					Path:          childRel,
					Error:         ce.Error(),
					ErrorKind:     ce.Kind,
					ResultUnknown: ce.ResultUnknown,
				})
				return err
			}
			tf.Path = childRel
			rep.Completed = append(rep.Completed, tf)
		}
		return nil
	}

	return walkDir(absRoot, "")
}
