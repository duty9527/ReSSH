package gomux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"ssh-continue/internal/core"
)

func defaultKnownHostsPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".ssh/known_hosts"
	}
	return filepath.Join(home, ".ssh", "known_hosts")
}

func (b *Backend) knownHostsPath() string {
	if b.opts.KnownHostsPath != "" {
		return expandHomePath(b.opts.KnownHostsPath)
	}
	return defaultKnownHostsPath()
}

func (b *Backend) hostKeyCallback(ctx context.Context, host core.HostEntry, prompter core.AuthPrompter, mu *sync.Mutex) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		khPath := b.knownHostsPath()

		mu.Lock()
		defer mu.Unlock()

		var checkErr error
		if _, statErr := os.Stat(khPath); statErr == nil {
			cb, err := knownhosts.New(khPath)
			if err != nil {
				return fmt.Errorf("load known_hosts %q: %w", khPath, err)
			}
			checkErr = cb(hostname, remote, key)
			if checkErr == nil {
				return nil
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("stat known_hosts %q: %w", khPath, statErr)
		}

		var revokedErr *knownhosts.RevokedError
		if errors.As(checkErr, &revokedErr) {
			return fmt.Errorf("host key for %s is revoked", hostname)
		}

		var keyErr *knownhosts.KeyError
		if errors.As(checkErr, &keyErr) && len(keyErr.Want) > 0 {
			// Strict MITM protection: never silently bypass or prompt on mismatch.
			return fmt.Errorf(
				"host key mismatch for %s (%s %s): remote key does not match %s; refusing connection",
				hostname, key.Type(), ssh.FingerprintSHA256(key), khPath,
			)
		}

		// Unknown host key: require explicit user confirmation.
		if prompter == nil {
			return fmt.Errorf("unknown host key for %s (%s %s) and no prompter available",
				hostname, key.Type(), ssh.FingerprintSHA256(key))
		}

		fp := ssh.FingerprintSHA256(key)
		promptText := fmt.Sprintf("Host %s (%s)\nFingerprint: %s\nTrust this host key?", hostname, key.Type(), fp)
		resp, err := prompter.Prompt(ctx, core.AuthRequest{
			HostAlias: host.Alias,
			Prompt:    promptText,
			Kind:      core.AuthHostKeyConfirm,
			Echo:      true,
			AllowSave: false,
		})
		if err != nil {
			return fmt.Errorf("host key confirmation failed: %w", err)
		}
		if !resp.Approved {
			return errors.New("host key rejected by user")
		}

		if err := appendKnownHost(khPath, hostname, key); err != nil {
			return fmt.Errorf("save known_hosts: %w", err)
		}
		return nil
	}
}

func appendKnownHost(khPath, hostname string, key ssh.PublicKey) error {
	dir := filepath.Dir(khPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(khPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	norm := knownhosts.Normalize(hostname)
	line := knownhosts.Line([]string{norm}, key)
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	_, err = f.WriteString(line)
	return err
}
