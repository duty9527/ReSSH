package gomux

import (
	"bufio"
	"context"
	"crypto/ed25519"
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

var (
	// Match modern OpenSSH host key preference (ed25519 first) instead of x/crypto/ssh's
	// legacy default that requests ecdsa-sha2-nistp256 before ssh-ed25519.
	defaultPreferredHostKeyAlgos = []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSA,
	}
	certHostKeyAlgos = []string{
		ssh.CertAlgoED25519v01,
		ssh.CertAlgoECDSA256v01,
		ssh.CertAlgoECDSA384v01,
		ssh.CertAlgoECDSA521v01,
		ssh.CertAlgoRSASHA256v01,
		ssh.CertAlgoRSASHA512v01,
		ssh.CertAlgoRSAv01,
	}

	probeKeyOnce sync.Once
	probePubKey  ssh.PublicKey
)

func knownHostsProbeKey() ssh.PublicKey {
	probeKeyOnce.Do(func() {
		// Deterministic dummy Ed25519 public key used solely to query matching entries
		// in known_hosts via knownhosts.New so we prioritize already-trusted algorithms.
		priv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
		if pub, err := ssh.NewPublicKey(priv.Public()); err == nil {
			probePubKey = pub
		}
	})
	return probePubKey
}

func hostKeyAlgosForType(keyType string) []string {
	switch keyType {
	case ssh.KeyAlgoED25519:
		return []string{ssh.KeyAlgoED25519}
	case ssh.KeyAlgoECDSA256:
		return []string{ssh.KeyAlgoECDSA256}
	case ssh.KeyAlgoECDSA384:
		return []string{ssh.KeyAlgoECDSA384}
	case ssh.KeyAlgoECDSA521:
		return []string{ssh.KeyAlgoECDSA521}
	case ssh.KeyAlgoRSA:
		// OpenSSH stores RSA host keys under "ssh-rsa", while modern sshd negotiates
		// rsa-sha2-256 / rsa-sha2-512 first and may disable legacy SHA-1 ssh-rsa.
		return []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA}
	case ssh.KeyAlgoSKED25519:
		return []string{ssh.KeyAlgoSKED25519}
	case ssh.KeyAlgoSKECDSA256:
		return []string{ssh.KeyAlgoSKECDSA256}
	default:
		if keyType != "" {
			return []string{keyType}
		}
		return nil
	}
}

func readCertAuthorityLines(khPath string) map[int]bool {
	f, err := os.Open(khPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	caLines := make(map[int]bool)
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "@cert-authority ") || strings.HasPrefix(line, "@cert-authority\t") {
			caLines[lineNum] = true
		}
	}
	return caLines
}

// hostKeyAlgorithmsFor mirrors OpenSSH's known_hosts-aware HostKeyAlgorithms ordering:
// any key algorithm already recorded for addr in known_hosts is requested first, preventing
// false "host key mismatch" rejections when sshd offers multiple host key types (e.g.
// known_hosts stores OpenSSH's ssh-ed25519 while x/crypto/ssh defaults to ecdsa first).
func (b *Backend) hostKeyAlgorithmsFor(addr string, remote net.Addr) []string {
	khPath := b.knownHostsPath()
	b.khMu.Lock()
	algos := knownHostKeyAlgorithms(khPath, addr, remote)
	b.khMu.Unlock()
	return algos
}

func knownHostKeyAlgorithms(khPath, addr string, remote net.Addr) []string {
	var prioritized []string
	seen := make(map[string]bool, len(defaultPreferredHostKeyAlgos)+len(certHostKeyAlgos))
	appendUnique := func(list ...string) {
		for _, a := range list {
			if a == "" || seen[a] {
				continue
			}
			seen[a] = true
			prioritized = append(prioritized, a)
		}
	}

	hasCertAuth := false
	if _, err := os.Stat(khPath); err == nil {
		if cb, err := knownhosts.New(khPath); err == nil {
			if probe := knownHostsProbeKey(); probe != nil {
				probeRemote := remote
				if probeRemote == nil {
					probeRemote = &net.TCPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 22}
				} else if _, _, splitErr := net.SplitHostPort(probeRemote.String()); splitErr != nil {
					probeRemote = &net.TCPAddr{IP: net.IPv4(0, 0, 0, 0), Port: 22}
				}
				checkErr := cb(addr, probeRemote, probe)
				var keyErr *knownhosts.KeyError
				if errors.As(checkErr, &keyErr) && len(keyErr.Want) > 0 {
					caLines := readCertAuthorityLines(khPath)
					for _, want := range keyErr.Want {
						if caLines[want.Line] {
							hasCertAuth = true
							continue
						}
						if want.Key != nil {
							appendUnique(hostKeyAlgosForType(want.Key.Type())...)
						}
					}
				}
			}
		}
	}

	if hasCertAuth {
		appendUnique(certHostKeyAlgos...)
	}
	appendUnique(defaultPreferredHostKeyAlgos...)
	appendUnique(certHostKeyAlgos...)
	return prioritized
}

func formatSSHKeygenTarget(norm string) string {
	if strings.ContainsAny(norm, "[] \t") {
		return `"` + norm + `"`
	}
	return norm
}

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
			norm := knownhosts.Normalize(hostname)
			wantDesc := ""
			if w := keyErr.Want[0]; w.Key != nil {
				wantDesc = fmt.Sprintf(" (known_hosts:%d expects %s %s)", w.Line, w.Key.Type(), ssh.FingerprintSHA256(w.Key))
			}
			return fmt.Errorf(
				"host key mismatch for %s: remote %s %s does not match %s%s; refusing connection (run: ssh-keygen -R %s)",
				hostname, key.Type(), ssh.FingerprintSHA256(key), khPath, wantDesc, formatSSHKeygenTarget(norm),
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
