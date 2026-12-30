//go:build windows

package cred

import (
	"errors"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	credTypeGeneric = 1
)

var (
	advapi32           = windows.NewLazySystemDLL("advapi32.dll")
	procCredEnumerateW = advapi32.NewProc("CredEnumerateW")
	procCredFree       = advapi32.NewProc("CredFree")
)

// winCredential mirrors the Win32 CREDENTIALW struct layout.
type winCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

func enumeratePlatformCredentials(service string) ([]EnumeratedSecret, error) {
	if service == "" {
		return nil, nil
	}
	filter := service + "/*"
	filterPtr, err := windows.UTF16PtrFromString(filter)
	if err != nil {
		return nil, err
	}

	var count uint32
	var creds **winCredential
	r1, _, callErr := procCredEnumerateW.Call(
		uintptr(unsafe.Pointer(filterPtr)),
		0,
		uintptr(unsafe.Pointer(&count)),
		uintptr(unsafe.Pointer(&creds)),
	)
	if r1 == 0 {
		if errors.Is(callErr, windows.ERROR_NOT_FOUND) || callErr == syscall.Errno(1168) {
			return nil, nil
		}
		return nil, callErr
	}
	if creds == nil || count == 0 {
		return nil, nil
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(creds)))

	prefix := service + "/"
	items := unsafe.Slice(creds, int(count))
	out := make([]EnumeratedSecret, 0, len(items))
	for _, c := range items {
		if c == nil || c.Type != credTypeGeneric || c.TargetName == nil {
			continue
		}
		target := windows.UTF16PtrToString(c.TargetName)
		if !strings.HasPrefix(target, prefix) {
			continue
		}
		account := strings.TrimPrefix(target, prefix)
		var val []byte
		if c.CredentialBlobSize > 0 && c.CredentialBlob != nil {
			raw := unsafe.Slice(c.CredentialBlob, int(c.CredentialBlobSize))
			val = make([]byte, len(raw))
			copy(val, raw)
		}
		out = append(out, EnumeratedSecret{
			TargetName: target,
			Account:    account,
			Value:      val,
		})
	}
	return out, nil
}
