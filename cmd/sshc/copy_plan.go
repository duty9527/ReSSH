package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"golang.org/x/text/unicode/norm"

	"ssh-continue/internal/ipc"
)

// localFSPolicy describes path naming and collision rules enforced by the destination filesystem.
type localFSPolicy struct {
	CaseInsensitive  bool
	NormalizeUnicode bool
	WindowsNames     bool
}

type plannedDownloadEntry struct {
	RelPath    string
	RemotePath string
	Name       string
	Size       int64
	Mode       os.FileMode
	IsDir      bool
	IsSymlink  bool
}

type downloadPlan struct {
	Entries []plannedDownloadEntry
}

// detectLocalFSPolicyFunc is overridable in tests to verify cross-platform FS policies deterministically.
var detectLocalFSPolicyFunc = detectLocalFSPolicy

func defaultFSPolicyForOS(goos string) localFSPolicy {
	switch goos {
	case "windows":
		return localFSPolicy{
			CaseInsensitive:  true,
			NormalizeUnicode: false,
			WindowsNames:     true,
		}
	case "darwin":
		return localFSPolicy{
			CaseInsensitive:  true,
			NormalizeUnicode: true,
			WindowsNames:     false,
		}
	default:
		return localFSPolicy{
			CaseInsensitive:  false,
			NormalizeUnicode: false,
			WindowsNames:     false,
		}
	}
}

func nearestExistingDir(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	cur := abs
	for {
		if info, serr := os.Stat(cur); serr == nil && info.IsDir() {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func probeRandomToken() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return "probe"
}

// detectLocalFSPolicy probes the actual destination filesystem (falling back to safe OS defaults)
// so case-insensitive macOS APFS/HFS+, Unicode-normalizing macOS volumes, and Windows NTFS
// are detected accurately before any recursive download writes to disk.
func detectLocalFSPolicy(targetPath string) localFSPolicy {
	pol := defaultFSPolicyForOS(runtime.GOOS)
	dir := nearestExistingDir(targetPath)
	if dir == "" {
		return pol
	}

	tok := probeRandomToken()

	// 1. Probe case sensitivity with O_CREATE|O_EXCL (avoids lazy file-id lookup issues on Windows).
	upperPath := filepath.Join(dir, ".sshc-fsprobe-"+tok+"-Aa")
	lowerPath := filepath.Join(dir, ".sshc-fsprobe-"+tok+"-aa")
	if f1, err := os.OpenFile(upperPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		_ = f1.Close()
		defer os.Remove(upperPath)
		f2, err2 := os.OpenFile(lowerPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err2 == nil {
			_ = f2.Close()
			_ = os.Remove(lowerPath)
			pol.CaseInsensitive = false
		} else if errors.Is(err2, os.ErrExist) {
			pol.CaseInsensitive = true
		}
	}

	// 2. Probe Unicode NFC/NFD equivalence on non-Windows filesystems (notably macOS APFS/HFS+).
	if !pol.WindowsNames {
		nfcPath := filepath.Join(dir, ".sshc-fsprobe-"+tok+"-caf\u00e9")
		nfdPath := filepath.Join(dir, ".sshc-fsprobe-"+tok+"-cafe\u0301")
		if f1, err := os.OpenFile(nfcPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
			_ = f1.Close()
			defer os.Remove(nfcPath)
			f2, err2 := os.OpenFile(nfdPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err2 == nil {
				_ = f2.Close()
				_ = os.Remove(nfdPath)
				pol.NormalizeUnicode = false
			} else if errors.Is(err2, os.ErrExist) {
				pol.NormalizeUnicode = true
			}
		}
	}

	return pol
}

func isWindowsReservedDeviceName(name string) bool {
	// Windows reserves device names regardless of case, extension, or trailing spaces/dots.
	trimmed := strings.TrimRight(name, ". ")
	if trimmed == "" {
		return false
	}
	base := trimmed
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	base = strings.TrimRight(base, " ")
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

func validateEntryForPolicy(name, relPath string, policy localFSPolicy) error {
	if err := validateEntryName(name); err != nil {
		return err
	}
	if !policy.WindowsNames {
		return nil
	}
	label := relPath
	if label == "" {
		label = name
	}
	for _, r := range name {
		if r < 0x20 {
			return &ipc.CodedError{
				Kind:      ipc.ErrPathConflict,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("path %q contains Windows illegal control character 0x%02x", label, r),
				Hint:      "目标文件系统为 Windows，文件名不能包含控制字符；请先在远端重命名后再下载",
			}
		}
		if strings.ContainsRune(`<>:"/\|?*`, r) {
			return &ipc.CodedError{
				Kind:      ipc.ErrPathConflict,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("path %q contains Windows illegal character %q", label, r),
				Hint:      "目标文件系统为 Windows，文件名不能包含 <>:\"/\\|?*；请先在远端重命名后再下载",
			}
		}
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return &ipc.CodedError{
			Kind:      ipc.ErrPathConflict,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("path %q has trailing dot or space which is invalid on Windows", label),
			Hint:      "Windows 文件名不能以点或空格结尾，避免静默截断覆盖；请先在远端重命名后再下载",
		}
	}
	if isWindowsReservedDeviceName(name) {
		return &ipc.CodedError{
			Kind:      ipc.ErrPathConflict,
			Code:      1,
			Retryable: false,
			Message:   fmt.Sprintf("path %q uses Windows reserved device name %q", label, name),
			Hint:      "Windows 禁止使用 CON/PRN/AUX/NUL/COM1-9/LPT1-9 等保留设备名；请先在远端重命名后再下载",
		}
	}
	return nil
}

func canonicalSegmentKey(seg string, policy localFSPolicy) string {
	key := seg
	if policy.NormalizeUnicode {
		key = norm.NFC.String(key)
	}
	if policy.CaseInsensitive {
		key = strings.ToLower(key)
		if policy.NormalizeUnicode {
			key = norm.NFC.String(key)
		}
	}
	return key
}

func canonicalRelPath(rel string, policy localFSPolicy) string {
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		parts[i] = canonicalSegmentKey(p, policy)
	}
	return strings.Join(parts, "/")
}

func entryTypeLabel(isDir bool) string {
	if isDir {
		return "dir"
	}
	return "file"
}

// planRemoteDownloadTree walks the entire remote directory tree without touching local disk,
// collecting every entry for full-tree conflict and filename preflight validation.
func planRemoteDownloadTree(
	ctx context.Context,
	client *ipc.Client,
	target ipc.TargetSpec,
	cleanRemote string,
) (downloadPlan, error) {
	var plan downloadPlan

	var walk func(curRemote, relPosix string) error
	walk = func(curRemote, relPosix string) error {
		if err := ctx.Err(); err != nil {
			return ipc.ClassifyError(err)
		}
		entries, err := client.SFTPList(ctx, target, curRemote)
		if err != nil {
			return err
		}
		// Keep deterministic ordering across identical names without losing duplicates.
		sort.SliceStable(entries, func(i, j int) bool {
			if entries[i].Name != entries[j].Name {
				return entries[i].Name < entries[j].Name
			}
			if entries[i].IsDir != entries[j].IsDir {
				return entries[i].IsDir
			}
			return entries[i].Size < entries[j].Size
		})
		for _, ent := range entries {
			if err := ctx.Err(); err != nil {
				return ipc.ClassifyError(err)
			}
			childRel := ent.Name
			if relPosix != "" {
				childRel = relPosix + "/" + ent.Name
			}
			childRemote := joinRemotePath(curRemote, ent.Name)
			planned := plannedDownloadEntry{
				RelPath:    childRel,
				RemotePath: childRemote,
				Name:       ent.Name,
				Size:       ent.Size,
				Mode:       ent.Mode,
				IsDir:      ent.IsDir,
				IsSymlink:  ent.IsSymlink,
			}
			plan.Entries = append(plan.Entries, planned)
			if ent.IsDir && !ent.IsSymlink {
				// Only descend when segment name itself cannot escape remote traversal.
				if err := validateEntryName(ent.Name); err == nil {
					if err := walk(childRemote, childRel); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}

	if err := walk(cleanRemote, ""); err != nil {
		return plan, err
	}
	return plan, nil
}

// validateDownloadPlan checks the entire planned download tree against target filesystem rules
// BEFORE any local directory or file is created or modified. It rejects:
//   - unsafe/escaping entry names
//   - Windows reserved device names, illegal characters, control characters, trailing dots/spaces
//   - duplicate names, case-folding collisions, Unicode NFC/NFD collisions
//   - file-vs-directory conflicts within the remote tree or against pre-existing local entries
//   - pre-existing local symlinks along or at target paths
func validateDownloadPlan(absLocalRoot string, plan downloadPlan, policy localFSPolicy) []transferFailure {
	var failures []transferFailure
	seen := make(map[string]plannedDownloadEntry, len(plan.Entries))

	recordFail := func(relPath string, err error) {
		ce := ipc.ClassifyError(err)
		failures = append(failures, transferFailure{
			Path:      relPath,
			Error:     ce.Error(),
			ErrorKind: ce.Kind,
		})
	}

	for _, ent := range plan.Entries {
		// Validate every segment first (even symlinks must not escape root via "..").
		parts := strings.Split(ent.RelPath, "/")
		segmentInvalid := false
		for _, seg := range parts {
			if err := validateEntryName(seg); err != nil {
				recordFail(ent.RelPath, err)
				segmentInvalid = true
				break
			}
		}
		if segmentInvalid {
			continue
		}

		// Symlinks are skipped during download and never materialized locally.
		if ent.IsSymlink {
			continue
		}

		for _, seg := range parts {
			if err := validateEntryForPolicy(seg, ent.RelPath, policy); err != nil {
				recordFail(ent.RelPath, err)
				segmentInvalid = true
				break
			}
		}
		if segmentInvalid {
			continue
		}

		childLocal := filepath.Join(absLocalRoot, filepath.FromSlash(ent.RelPath))
		if err := ensureWithinLocalRoot(absLocalRoot, childLocal); err != nil {
			recordFail(ent.RelPath, err)
			continue
		}
		if err := ensureNoSymlinkPrefix(absLocalRoot, childLocal); err != nil {
			recordFail(ent.RelPath, err)
			continue
		}

		// Check ancestor prefixes for file-vs-directory conflict (e.g. file "foo" and "Foo/bar.txt").
		canonParts := make([]string, len(parts))
		for i, seg := range parts {
			canonParts[i] = canonicalSegmentKey(seg, policy)
		}
		for i := 1; i < len(canonParts); i++ {
			prefixKey := strings.Join(canonParts[:i], "/")
			if prev, exists := seen[prefixKey]; exists && !prev.IsDir {
				recordFail(ent.RelPath, &ipc.CodedError{
					Kind:      ipc.ErrPathConflict,
					Code:      1,
					Retryable: false,
					Message:   fmt.Sprintf("path conflict on target filesystem: %q (%s) collides with %q (%s)", prev.RelPath, entryTypeLabel(prev.IsDir), ent.RelPath, entryTypeLabel(ent.IsDir)),
					Hint:      "远端目录树存在文件与目录路径冲突，已中止下载并保留本地原件",
				})
				segmentInvalid = true
				break
			}
		}
		if segmentInvalid {
			continue
		}

		canonRel := strings.Join(canonParts, "/")
		if prev, exists := seen[canonRel]; exists {
			reason := "duplicate name"
			switch {
			case prev.IsDir != ent.IsDir:
				reason = "file/directory conflict"
			case prev.RelPath != ent.RelPath && policy.NormalizeUnicode && norm.NFC.String(prev.RelPath) == norm.NFC.String(ent.RelPath):
				reason = "Unicode normalization collision"
			case prev.RelPath != ent.RelPath && policy.CaseInsensitive:
				reason = "case-insensitive collision"
			}
			recordFail(ent.RelPath, &ipc.CodedError{
				Kind:      ipc.ErrPathConflict,
				Code:      1,
				Retryable: false,
				Message:   fmt.Sprintf("path conflict (%s) on target filesystem: %q (%s) collides with %q (%s)", reason, prev.RelPath, entryTypeLabel(prev.IsDir), ent.RelPath, entryTypeLabel(ent.IsDir)),
				Hint:      "目标文件系统无法同时容纳冲突路径，为防止静默覆盖丢文件已中止下载并保留本地原件",
			})
			continue
		}
		seen[canonRel] = ent

		// Check pre-existing local path conflicts (symlink, file-vs-dir, dir-vs-file) before touching disk.
		if info, lerr := os.Lstat(childLocal); lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				recordFail(ent.RelPath, &ipc.CodedError{
					Kind:      ipc.ErrSymlinkRejected,
					Code:      1,
					Retryable: false,
					Message:   fmt.Sprintf("local target %q for remote %q is a symlink; refusing to overwrite or traverse", childLocal, ent.RelPath),
				})
				continue
			}
			if ent.IsDir && !info.IsDir() {
				recordFail(ent.RelPath, &ipc.CodedError{
					Kind:      ipc.ErrPathConflict,
					Code:      1,
					Retryable: false,
					Message:   fmt.Sprintf("path conflict: remote dir %q collides with existing local file %q", ent.RelPath, childLocal),
					Hint:      "远端目录与本地已有文件冲突，已中止下载并保留本地原件",
				})
				continue
			}
			if !ent.IsDir && info.IsDir() {
				recordFail(ent.RelPath, &ipc.CodedError{
					Kind:      ipc.ErrPathConflict,
					Code:      1,
					Retryable: false,
					Message:   fmt.Sprintf("path conflict: remote file %q collides with existing local directory %q", ent.RelPath, childLocal),
					Hint:      "远端文件与本地已有目录冲突，已中止下载并保留本地原件",
				})
				continue
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			recordFail(ent.RelPath, lerr)
		}
	}

	return failures
}
