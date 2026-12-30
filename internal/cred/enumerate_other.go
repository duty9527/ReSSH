//go:build !windows

package cred

func enumeratePlatformCredentials(service string) ([]EnumeratedSecret, error) {
	return nil, nil
}
