//go:build !windows

package importer

func readPlatformPuTTYSessions() ([]PuTTYSession, error) {
	return nil, nil
}
