//go:build windows

package importer

import (
	"errors"
	"sort"

	"golang.org/x/sys/windows/registry"
)

const puttySessionsRegPath = `Software\SimonTatham\PuTTY\Sessions`

func readPlatformPuTTYSessions() ([]PuTTYSession, error) {
	root, err := registry.OpenKey(registry.CURRENT_USER, puttySessionsRegPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer root.Close()

	names, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)

	sessions := make([]PuTTYSession, 0, len(names))
	for _, rawName := range names {
		sub, err := registry.OpenKey(root, rawName, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		// Strictly query only the 5 non-secret connection values; never read any password or proxy credential values.
		protocol, _, _ := sub.GetStringValue("Protocol")
		hostName, _, _ := sub.GetStringValue("HostName")
		userName, _, _ := sub.GetStringValue("UserName")
		portVal, _, _ := sub.GetIntegerValue("PortNumber")
		pubKeyFile, _, _ := sub.GetStringValue("PublicKeyFile")
		_ = sub.Close()

		sessions = append(sessions, PuTTYSession{
			Name:          rawName,
			HostName:      hostName,
			UserName:      userName,
			Port:          int(portVal),
			Protocol:      protocol,
			PublicKeyFile: pubKeyFile,
		})
	}
	return sessions, nil
}
