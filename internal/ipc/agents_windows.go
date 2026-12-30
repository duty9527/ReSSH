//go:build windows

package ipc

import (
	"os"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// defaultRegistryPathEnv reads ONLY the persisted Windows User (HKCU) and
// Machine (HKLM) registry PATH entries, expanding nested %VAR% references
// without mixing in the current process PATH.
func defaultRegistryPathEnv() string {
	hklmVars, hklmPath := readRegistryEnvKey(
		registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\Environment`,
	)
	hkcuVars, hkcuPath := readRegistryEnvKey(
		registry.CURRENT_USER,
		`Environment`,
	)
	envUpper := mergeWindowsEnvMap(os.Environ(), hklmVars, hkcuVars)
	return buildWindowsSystemPath(
		"",
		hkcuPath,
		hklmPath,
		envUpper,
		func(s string) string {
			expanded, err := registry.ExpandString(s)
			if err != nil {
				return s
			}
			return expanded
		},
	)
}

// defaultSystemPathEnv merges the current process PATH with the persisted
// Windows User (HKCU) and Machine (HKLM) registry PATH entries, expanding
// nested %VAR% references across registry and process environment variables
// while isolating each source from unclosed-quote pollution.
func defaultSystemPathEnv() string {
	hklmVars, hklmPath := readRegistryEnvKey(
		registry.LOCAL_MACHINE,
		`SYSTEM\CurrentControlSet\Control\Session Manager\Environment`,
	)
	hkcuVars, hkcuPath := readRegistryEnvKey(
		registry.CURRENT_USER,
		`Environment`,
	)
	envUpper := mergeWindowsEnvMap(os.Environ(), hklmVars, hkcuVars)
	return buildWindowsSystemPath(
		os.Getenv("PATH"),
		hkcuPath,
		hklmPath,
		envUpper,
		func(s string) string {
			expanded, err := registry.ExpandString(s)
			if err != nil {
				return s
			}
			return expanded
		},
	)
}

func readRegistryEnvKey(root registry.Key, subkey string) (map[string]string, string) {
	k, err := registry.OpenKey(root, subkey, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil, ""
	}
	defer k.Close()

	vars := make(map[string]string)
	var pathVal string
	if names, nerr := k.ReadValueNames(-1); nerr == nil {
		for _, name := range names {
			val, _, verr := k.GetStringValue(name)
			if verr != nil {
				continue
			}
			if strings.EqualFold(name, "Path") {
				pathVal = val
				continue
			}
			if strings.TrimSpace(name) != "" {
				vars[name] = val
			}
		}
	}
	if pathVal == "" {
		if raw, _, perr := k.GetStringValue("Path"); perr == nil {
			pathVal = raw
		}
	}
	return vars, pathVal
}
