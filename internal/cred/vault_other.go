//go:build !windows

package cred

func newDefaultFallbackVault(indexPath string) FallbackVault {
	return nil
}
