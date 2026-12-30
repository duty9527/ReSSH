//go:build windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	hwndBroadcast      = uintptr(0xffff)
	wmClose            = uintptr(0x0010)
	wmSettingChange    = uintptr(0x001A)
	smtoAbortIfHung    = uintptr(0x0002)
	gwOwner            = uintptr(4)
	stillActiveExitCode = uint32(259)
	maxPEBCmdLineBytes = 64 * 1024

	defaultRestartExitTimeout  = 8 * time.Second
	defaultRestartPollInterval = 150 * time.Millisecond
	defaultRestartLockWait     = 500 * time.Millisecond
)

var (
	user32DLL                      = windows.NewLazySystemDLL("user32.dll")
	procSendMessageTimeoutW        = user32DLL.NewProc("SendMessageTimeoutW")
	procEnumWindows                = user32DLL.NewProc("EnumWindows")
	procGetWindowThreadProcessId   = user32DLL.NewProc("GetWindowThreadProcessId")
	procIsWindowVisible            = user32DLL.NewProc("IsWindowVisible")
	procGetWindow                  = user32DLL.NewProc("GetWindow")
	procPostMessageW               = user32DLL.NewProc("PostMessageW")

	enumWindowsMu         sync.Mutex
	activeEnumWindowState *enumWindowCollector
	enumWindowsCbOnce     sync.Once
	enumWindowsCbPtr      uintptr
)

type enumWindowCollector struct {
	targetPIDs   map[uint32]struct{}
	rootVisible  []uintptr
	otherVisible []uintptr
}

func getEnumWindowsCallback() uintptr {
	enumWindowsCbOnce.Do(func() {
		enumWindowsCbPtr = windows.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
			st := activeEnumWindowState
			if st == nil {
				return 0
			}
			var pid uint32
			procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
			if pid == 0 {
				return 1
			}
			if _, ok := st.targetPIDs[pid]; !ok {
				return 1
			}
			vis, _, _ := procIsWindowVisible.Call(hwnd)
			if vis == 0 {
				return 1
			}
			owner, _, _ := procGetWindow.Call(hwnd, gwOwner)
			if owner == 0 {
				st.rootVisible = append(st.rootVisible, hwnd)
			} else {
				st.otherVisible = append(st.otherVisible, hwnd)
			}
			return 1
		})
	})
	return enumWindowsCbPtr
}

func collectVisibleTopWindows(pids map[uint32]struct{}) []uintptr {
	if len(pids) == 0 {
		return nil
	}
	cb := getEnumWindowsCallback()
	state := &enumWindowCollector{targetPIDs: pids}

	enumWindowsMu.Lock()
	activeEnumWindowState = state
	procEnumWindows.Call(cb, 0)
	activeEnumWindowState = nil
	enumWindowsMu.Unlock()

	if len(state.rootVisible) > 0 {
		return state.rootVisible
	}
	return state.otherVisible
}

func currentProcessSessionID() (uint32, bool) {
	var sid uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid); err != nil {
		return 0, false
	}
	return sid, true
}

func isSameProcessSession(pid uint32, mySession uint32, hasMySession bool) bool {
	if !hasMySession {
		return true
	}
	var sid uint32
	if err := windows.ProcessIdToSessionId(pid, &sid); err != nil {
		return true
	}
	return sid == mySession
}

func scanRunningAgentsOS() map[string]RunningAgentInfo {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return map[string]RunningAgentInfo{}
	}
	defer windows.CloseHandle(snap)

	mySession, hasMySession := currentProcessSessionID()

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return map[string]RunningAgentInfo{}
	}

	var entries []processSnapshotEntry
	for {
		exeName := windows.UTF16ToString(pe.ExeFile[:])
		if pe.ProcessID != 0 &&
			isCandidateProcessExeName(exeName) &&
			isSameProcessSession(pe.ProcessID, mySession, hasMySession) {
			fullPath, alive := queryProcessFullPathIfAlive(pe.ProcessID)
			if alive {
				var cmdLine string
				if strings.EqualFold(exeName, "node.exe") {
					cmdLine = readProcessCommandLinePEB(pe.ProcessID)
				}
				entries = append(entries, processSnapshotEntry{
					PID:         pe.ProcessID,
					ParentPID:   pe.ParentProcessID,
					ExeName:     exeName,
					FullPath:    fullPath,
					CommandLine: cmdLine,
				})
			}
		}
		pe.Size = uint32(unsafe.Sizeof(pe))
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return aggregateRunningAgents(entries)
}

func queryProcessFullPathIfAlive(pid uint32) (string, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		h, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			// Process may be protected/elevated; still treat snapshot entry as alive without path.
			return "", true
		}
	}
	defer windows.CloseHandle(h)

	if !isProcessHandleAlive(h) {
		return "", false
	}
	return queryProcessImagePath(h), true
}

func isProcessHandleAlive(h windows.Handle) bool {
	if ev, err := windows.WaitForSingleObject(h, 0); err == nil {
		return ev != windows.WAIT_OBJECT_0
	}
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err == nil {
		return code == stillActiveExitCode
	}
	return true
}

func queryProcessImagePath(h windows.Handle) string {
	for size := uint32(windows.MAX_PATH); size <= windows.MAX_LONG_PATH; size *= 2 {
		buf := make([]uint16, size)
		n := size
		err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n)
		if err == nil && n > 0 {
			return windows.UTF16ToString(buf[:n])
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return ""
		}
	}
	return ""
}

// readProcessCommandLinePEB reads a target 64-bit process's CommandLine directly
// from its PEB via NtQueryInformationProcess + ReadProcessMemory. Any permission,
// WOW64 architecture mismatch, or transient exit failure returns "" silently.
func readProcessCommandLinePEB(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	// Skip 32-bit WOW64 processes whose PEB layout uses 32-bit pointers.
	var isWow64 bool
	if err := windows.IsWow64Process(h, &isWow64); err != nil || isWow64 {
		return ""
	}

	var pbi windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(
		h,
		windows.ProcessBasicInformation,
		unsafe.Pointer(&pbi),
		uint32(unsafe.Sizeof(pbi)),
		nil,
	); err != nil || pbi.PebBaseAddress == nil {
		return ""
	}

	var peb windows.PEB
	var nRead uintptr
	if err := windows.ReadProcessMemory(
		h,
		uintptr(unsafe.Pointer(pbi.PebBaseAddress)),
		(*byte)(unsafe.Pointer(&peb)),
		unsafe.Sizeof(peb),
		&nRead,
	); err != nil || nRead < unsafe.Sizeof(peb) || peb.ProcessParameters == nil {
		return ""
	}

	var params windows.RTL_USER_PROCESS_PARAMETERS
	minParamsBytes := unsafe.Offsetof(params.CommandLine) + unsafe.Sizeof(params.CommandLine)
	if err := windows.ReadProcessMemory(
		h,
		uintptr(unsafe.Pointer(peb.ProcessParameters)),
		(*byte)(unsafe.Pointer(&params)),
		minParamsBytes,
		&nRead,
	); err != nil || nRead < minParamsBytes {
		return ""
	}

	byteLen := uintptr(params.CommandLine.Length)
	if byteLen < 2 || params.CommandLine.Buffer == nil {
		return ""
	}
	if byteLen > maxPEBCmdLineBytes {
		byteLen = maxPEBCmdLineBytes
	}
	byteLen &^= 1
	if byteLen < 2 {
		return ""
	}

	u16 := make([]uint16, byteLen/2)
	if err := windows.ReadProcessMemory(
		h,
		uintptr(unsafe.Pointer(params.CommandLine.Buffer)),
		(*byte)(unsafe.Pointer(&u16[0])),
		byteLen,
		&nRead,
	); err != nil || nRead < 2 {
		return ""
	}
	return windows.UTF16ToString(u16[:nRead/2])
}

func ensureUserPathOS(dir string) error {
	targetClean := cleanPathEntryMode(dir, true)
	if targetClean == "" {
		return errors.New("无效的目录路径")
	}

	k, _, err := registry.CreateKey(
		registry.CURRENT_USER,
		`Environment`,
		registry.QUERY_VALUE|registry.SET_VALUE|registry.WOW64_64KEY,
	)
	if err != nil {
		return fmt.Errorf("打开用户环境配置失败: %w", err)
	}
	defer k.Close()

	valName := "Path"
	if names, nerr := k.ReadValueNames(-1); nerr == nil {
		for _, name := range names {
			if strings.EqualFold(name, "Path") {
				valName = name
				break
			}
		}
	}

	existed := true
	existingRaw, valType, err := k.GetStringValue(valName)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			existed = false
			existingRaw = ""
			valType = registry.EXPAND_SZ
		} else {
			return fmt.Errorf("读取用户 PATH 配置失败: %w", err)
		}
	}

	hklmVars, _ := readRegistryEnvKey(
		registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\Environment`,
	)
	hkcuVars, _ := readRegistryEnvKey(
		registry.CURRENT_USER,
		`Environment`,
	)
	envUpper := mergeWindowsEnvMap(os.Environ(), hklmVars, hkcuVars)
	osExpand := func(s string) string {
		expanded, eerr := registry.ExpandString(s)
		if eerr != nil {
			return s
		}
		return expanded
	}

	newRaw, changed := mergeWindowsPathValue(existingRaw, targetClean, envUpper, osExpand)
	if changed {
		writeType := chooseRegistryPathValueType(valType, existed, newRaw)
		var werr error
		if writeType == registry.SZ {
			werr = k.SetStringValue(valName, newRaw)
		} else {
			werr = k.SetExpandStringValue(valName, newRaw)
		}
		if werr != nil {
			return fmt.Errorf("写入用户 PATH 配置失败: %w", werr)
		}
	}

	// Broadcast WM_SETTINGCHANGE so Explorer and newly launched shells refresh their environment.
	if envPtr, uerr := windows.UTF16PtrFromString("Environment"); uerr == nil {
		var sendResult uintptr
		procSendMessageTimeoutW.Call(
			hwndBroadcast,
			wmSettingChange,
			0,
			uintptr(unsafe.Pointer(envPtr)),
			smtoAbortIfHung,
			1000,
			uintptr(unsafe.Pointer(&sendResult)),
		)
		runtime.KeepAlive(envPtr)
	}

	// Synchronously update current process PATH so subsequent in-process checks immediately reflect it.
	if updatedProc, procChanged := appendDirToProcessPath(os.Getenv("PATH"), targetClean, true); procChanged {
		_ = os.Setenv("PATH", updatedProc)
	}
	return nil
}

func restartAgentOS(ctx context.Context, info RunningAgentInfo) error {
	cleanExecPath, err := validateRestartExecPath(info.ExecPath)
	if err != nil {
		return err
	}

	targetPIDs := findPIDsForExecutable(cleanExecPath)
	for _, pid := range info.PIDs {
		if pid != 0 {
			targetPIDs[pid] = struct{}{}
		}
	}

	// Post WM_CLOSE to visible top-level main windows only; never force-kill.
	hwnds := collectVisibleTopWindows(targetPIDs)
	for _, hwnd := range hwnds {
		procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}

	// Poll until every process matching cleanExecPath has exited (up to 8s default, respecting ctx).
	waitCtx, cancel := context.WithTimeout(ctx, defaultRestartExitTimeout)
	defer cancel()

	ticker := time.NewTicker(defaultRestartPollInterval)
	defer ticker.Stop()

	for {
		if len(findPIDsForExecutable(cleanExecPath)) == 0 {
			break
		}
		select {
		case <-waitCtx.Done():
			if errors.Is(ctx.Err(), context.Canceled) {
				return ctx.Err()
			}
			return errors.New(errMsgRestartCloseTimeout)
		case <-ticker.C:
		}
	}

	// Wait 500ms after full process exit so single-instance mutexes/named pipes release cleanly.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(defaultRestartLockWait):
	}

	cleanExecPath, err = validateRestartExecPath(cleanExecPath)
	if err != nil {
		return err
	}

	cmd := exec.Command(cleanExecPath)
	cmd.Dir = filepath.Dir(cleanExecPath)
	cmd.Env = buildRefreshedProcessEnviron(os.Environ(), defaultSystemPathEnv())
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动应用失败: %w", err)
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}

func findPIDsForExecutable(targetExecPath string) map[uint32]struct{} {
	normTarget := cleanPathEntryMode(targetExecPath, true)
	targetBase := filepath.Base(normTarget)
	out := make(map[uint32]struct{})
	if normTarget == "" {
		return out
	}

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)

	mySession, hasMySession := currentProcessSessionID()

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return out
	}

	for {
		exeName := windows.UTF16ToString(pe.ExeFile[:])
		if pe.ProcessID != 0 &&
			strings.EqualFold(exeName, targetBase) &&
			isSameProcessSession(pe.ProcessID, mySession, hasMySession) {
			fullPath, alive := queryProcessFullPathIfAlive(pe.ProcessID)
			if alive && fullPath != "" && strings.EqualFold(cleanPathEntryMode(fullPath, true), normTarget) {
				out[pe.ProcessID] = struct{}{}
			}
		}
		pe.Size = uint32(unsafe.Sizeof(pe))
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return out
}
