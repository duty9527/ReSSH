//go:build windows

package platform

import (
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const winLocaleNameMaxLength = 85

var (
	kernel32BrandDLL             = windows.NewLazySystemDLL("kernel32.dll")
	procGetUserDefaultLocaleName = kernel32BrandDLL.NewProc("GetUserDefaultLocaleName")
)

func detectOSLocale() string {
	if loc := queryWin32UserDefaultLocaleName(); loc != "" {
		return loc
	}
	return detectEnvLocale(os.Getenv)
}

func queryWin32UserDefaultLocaleName() string {
	if err := procGetUserDefaultLocaleName.Find(); err != nil {
		return ""
	}
	var buf [winLocaleNameMaxLength]uint16
	r0, _, _ := procGetUserDefaultLocaleName.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if r0 == 0 {
		return ""
	}
	return normalizeLocaleCandidate(strings.TrimSpace(windows.UTF16ToString(buf[:])))
}
