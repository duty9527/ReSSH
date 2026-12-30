//go:build windows

package cred

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const cryptProtectUIForbidden = 0x1

var (
	crypt32                = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")

	kernel32      = windows.NewLazySystemDLL("kernel32.dll")
	procLocalFree = kernel32.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func dpapiProtect(plain []byte) ([]byte, error) {
	var inBlob dataBlob
	if len(plain) > 0 {
		inBlob.cbData = uint32(len(plain))
		inBlob.pbData = &plain[0]
	}
	var outBlob dataBlob
	r1, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(plain)
	if r1 == 0 {
		return nil, err
	}
	if outBlob.pbData != nil {
		defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	}
	if outBlob.cbData == 0 || outBlob.pbData == nil {
		return nil, nil
	}
	out := make([]byte, int(outBlob.cbData))
	copy(out, unsafe.Slice(outBlob.pbData, int(outBlob.cbData)))
	return out, nil
}

func dpapiUnprotect(cipher []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, errors.New("empty dpapi payload")
	}
	inBlob := dataBlob{
		cbData: uint32(len(cipher)),
		pbData: &cipher[0],
	}
	var outBlob dataBlob
	r1, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&inBlob)),
		0,
		0,
		0,
		0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(cipher)
	if r1 == 0 {
		return nil, err
	}
	if outBlob.pbData != nil {
		defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))
	}
	if outBlob.cbData == 0 || outBlob.pbData == nil {
		return nil, nil
	}
	out := make([]byte, int(outBlob.cbData))
	copy(out, unsafe.Slice(outBlob.pbData, int(outBlob.cbData)))
	return out, nil
}

type dpapiVault struct {
	mu   sync.Mutex
	path string
}

func newDefaultFallbackVault(indexPath string) FallbackVault {
	if indexPath == "" {
		return nil
	}
	return &dpapiVault{
		path: filepath.Join(filepath.Dir(indexPath), "vault.dpapi"),
	}
}

func (v *dpapiVault) loadLocked() (map[string]string, bool, error) {
	raw, err := os.ReadFile(v.path)
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]string), false, nil
		}
		return nil, false, err
	}
	if len(raw) == 0 {
		return make(map[string]string), true, nil
	}
	plain, err := dpapiUnprotect(raw)
	if err != nil {
		return nil, true, err
	}
	var entries map[string]string
	if err := json.Unmarshal(plain, &entries); err != nil {
		return nil, true, err
	}
	if entries == nil {
		entries = make(map[string]string)
	}
	return entries, true, nil
}

func (v *dpapiVault) saveLocked(entries map[string]string) error {
	plain, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	cipher, err := dpapiProtect(plain)
	if err != nil {
		return err
	}
	return atomicWriteFile(v.path, cipher, 0o600, ".vault.dpapi-*.tmp")
}

func (v *dpapiVault) Get(key string) ([]byte, bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	entries, _, err := v.loadLocked()
	if err != nil {
		return nil, false, err
	}
	enc, ok := entries[key]
	if !ok {
		return nil, false, nil
	}
	dec, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, false, err
	}
	return dec, true, nil
}

func (v *dpapiVault) Set(key string, value []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	entries, _, err := v.loadLocked()
	if err != nil {
		return err
	}
	entries[key] = base64.StdEncoding.EncodeToString(value)
	return v.saveLocked(entries)
}

func (v *dpapiVault) Delete(key string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	entries, existed, err := v.loadLocked()
	if err != nil {
		return err
	}
	if _, ok := entries[key]; !ok {
		return nil
	}
	delete(entries, key)
	if !existed {
		return nil
	}
	return v.saveLocked(entries)
}

func (v *dpapiVault) ListKeys() ([]string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	entries, existed, err := v.loadLocked()
	if err != nil {
		if !existed {
			return nil, nil
		}
		return nil, err
	}
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}
