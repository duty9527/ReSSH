package gomux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"ssh-continue/internal/core"
)

func expandHomePath(p string) string {
	if p == "" {
		return p
	}
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return p
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func defaultIdentityFiles() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return []string{
		filepath.Join(home, ".ssh", "id_ed25519"),
		filepath.Join(home, ".ssh", "id_ecdsa"),
		filepath.Join(home, ".ssh", "id_rsa"),
	}
}

func (b *Backend) buildAuthMethods(
	ctx context.Context,
	host core.HostEntry,
	user string,
	prompter core.AuthPrompter,
	creds core.CredStore,
) ([]ssh.AuthMethod, func()) {
	var cleanups []func()
	var cleanupMu sync.Mutex
	addCleanup := func(fn func()) {
		cleanupMu.Lock()
		cleanups = append(cleanups, fn)
		cleanupMu.Unlock()
	}

	var stateMu sync.Mutex
	var authCanceled bool
	var triedSavedPass bool
	var triedSavedTOTP bool
	var triedSavedKeyPass bool

	// 1. Public key authentication: ssh-agent + identity files.
	pubKeyMethod := ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
		var signers []ssh.Signer

		if agentConn, err := dialSSHAgent(ctx); err == nil {
			addCleanup(func() { _ = agentConn.Close() })
			ag := agent.NewClient(agentConn)
			if agSigners, err := ag.Signers(); err == nil {
				signers = append(signers, agSigners...)
			}
		}

		keyPaths := make([]string, 0, len(host.IdentityFiles))
		if len(host.IdentityFiles) > 0 {
			for _, p := range host.IdentityFiles {
				if p != "" {
					keyPaths = append(keyPaths, expandHomePath(p))
				}
			}
		} else {
			keyPaths = defaultIdentityFiles()
		}

		seen := make(map[string]struct{}, len(keyPaths))
		for _, kp := range keyPaths {
			if _, dup := seen[kp]; dup {
				continue
			}
			seen[kp] = struct{}{}

			pemBytes, err := os.ReadFile(kp)
			if err != nil {
				continue
			}
			signer, err := ssh.ParsePrivateKey(pemBytes)
			if err == nil {
				signers = append(signers, signer)
				continue
			}

			var passMissing *ssh.PassphraseMissingError
			if !errors.As(err, &passMissing) {
				continue
			}

			// Try saved passphrase once.
			stateMu.Lock()
			trySaved := !triedSavedKeyPass && creds != nil
			if trySaved {
				triedSavedKeyPass = true
			}
			canceled := authCanceled
			stateMu.Unlock()

			if trySaved {
				if savedPass, ok, gerr := creds.Get(host.Alias, core.CredPassphrase); gerr == nil && ok && savedPass != "" {
					if s, perr := ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(savedPass)); perr == nil {
						signers = append(signers, s)
						continue
					}
				}
			}

			if canceled || prompter == nil || ctx.Err() != nil {
				continue
			}

			for attempt := 0; attempt < 3; attempt++ {
				resp, perr := prompter.Prompt(ctx, core.AuthRequest{
					HostAlias:   host.Alias,
					Prompt:      fmt.Sprintf("Passphrase for key %s:", filepath.Base(kp)),
					Kind:        core.AuthPassphrase,
					Echo:        false,
					AllowSave:   creds != nil,
					SaveKeyHint: core.CredPassphrase,
				})
				if perr != nil || !resp.Approved {
					stateMu.Lock()
					authCanceled = true
					stateMu.Unlock()
					break
				}
				s, derr := ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(resp.Value))
				if derr == nil {
					if resp.Remember && creds != nil && resp.Value != "" {
						_ = creds.Set(host.Alias, core.CredPassphrase, resp.Value)
					}
					signers = append(signers, s)
					break
				}
			}
		}

		return signers, nil
	})

	// 2. Keyboard-Interactive (2FA / OTP / Duo / PAM password).
	kbdInner := ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
		if len(questions) == 0 {
			if instruction != "" && prompter != nil {
				prompter.Notify(host.Alias, core.AuthNotice, instruction, "")
			}
			return []string{}, nil
		}

		stateMu.Lock()
		canceled := authCanceled
		stateMu.Unlock()
		if canceled {
			return nil, errors.New("authentication canceled")
		}

		answers := make([]string, len(questions))
		for i, q := range questions {
			echo := false
			if i < len(echos) {
				echo = echos[i]
			}
			isOTP := looksLikeOTP(q, instruction)

			// Auto-try TOTP once per connection attempt.
			if isOTP && creds != nil && b.opts.GenerateTOTP != nil {
				stateMu.Lock()
				canTryTOTP := !triedSavedTOTP
				if canTryTOTP {
					triedSavedTOTP = true
				}
				stateMu.Unlock()

				if canTryTOTP {
					if secret, ok, gerr := creds.Get(host.Alias, core.CredTOTPSecret); gerr == nil && ok && secret != "" {
						if code, terr := b.opts.GenerateTOTP(secret); terr == nil && code != "" {
							answers[i] = code
							continue
						}
					}
				}
			}

			// Auto-try saved password once per connection attempt for non-echo non-OTP prompts.
			if !isOTP && !echo && creds != nil {
				stateMu.Lock()
				canTryPass := !triedSavedPass
				if canTryPass {
					triedSavedPass = true
				}
				stateMu.Unlock()

				if canTryPass {
					if pw, ok, gerr := creds.Get(host.Alias, core.CredPassword); gerr == nil && ok && pw != "" {
						answers[i] = pw
						continue
					}
				}
			}

			if prompter == nil {
				return nil, errors.New("interactive prompter unavailable for keyboard-interactive challenge")
			}

			promptText := q
			if promptText == "" {
				promptText = instruction
			}
			kind := core.AuthKeyboardInteractive
			allowSave := false
			var saveHint core.CredKind
			if isOTP {
				kind = core.AuthOTP
			} else if !echo && creds != nil {
				allowSave = true
				saveHint = core.CredPassword
			}

			resp, err := prompter.Prompt(ctx, core.AuthRequest{
				HostAlias:   host.Alias,
				Prompt:      promptText,
				Kind:        kind,
				Echo:        echo,
				AllowSave:   allowSave,
				SaveKeyHint: saveHint,
			})
			if err != nil {
				return nil, err
			}
			if !resp.Approved {
				stateMu.Lock()
				authCanceled = true
				stateMu.Unlock()
				return nil, errors.New("authentication canceled")
			}
			if allowSave && resp.Remember && creds != nil && resp.Value != "" {
				_ = creds.Set(host.Alias, core.CredPassword, resp.Value)
			}
			answers[i] = resp.Value
		}
		return answers, nil
	})
	kbdMethod := ssh.RetryableAuthMethod(kbdInner, 3)

	// 3. Password authentication.
	passInner := ssh.PasswordCallback(func() (string, error) {
		stateMu.Lock()
		canceled := authCanceled
		canTrySaved := !triedSavedPass && creds != nil
		if canTrySaved {
			triedSavedPass = true
		}
		stateMu.Unlock()

		if canceled {
			return "", errors.New("authentication canceled")
		}

		if canTrySaved {
			if pw, ok, err := creds.Get(host.Alias, core.CredPassword); err == nil && ok && pw != "" {
				return pw, nil
			}
		}

		if prompter == nil {
			return "", errors.New("no interactive prompter available for password")
		}
		resp, err := prompter.Prompt(ctx, core.AuthRequest{
			HostAlias:   host.Alias,
			Prompt:      fmt.Sprintf("Password for %s@%s:", user, host.EffectiveHostName()),
			Kind:        core.AuthPassword,
			Echo:        false,
			AllowSave:   creds != nil,
			SaveKeyHint: core.CredPassword,
		})
		if err != nil {
			return "", err
		}
		if !resp.Approved {
			stateMu.Lock()
			authCanceled = true
			stateMu.Unlock()
			return "", errors.New("authentication canceled")
		}
		if resp.Remember && creds != nil && resp.Value != "" {
			_ = creds.Set(host.Alias, core.CredPassword, resp.Value)
		}
		return resp.Value, nil
	})
	passMethod := ssh.RetryableAuthMethod(passInner, 3)

	cleanup := func() {
		cleanupMu.Lock()
		fns := cleanups
		cleanups = nil
		cleanupMu.Unlock()
		for _, fn := range fns {
			fn()
		}
	}

	return []ssh.AuthMethod{pubKeyMethod, kbdMethod, passMethod}, cleanup
}

func looksLikeOTP(question, instruction string) bool {
	combined := strings.ToLower(question + " " + instruction)
	for _, kw := range []string{
		"verification code",
		"one-time",
		"totp",
		"otp",
		"2fa",
		"authenticator",
		"passcode",
		"token",
		"duo",
		"security code",
	} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	return false
}
