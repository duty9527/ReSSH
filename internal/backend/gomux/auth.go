package gomux

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"ssh-continue/internal/core"
	"ssh-continue/internal/sshcfg"
)

var defaultIdentityKeyNames = []string{
	"id_ed25519",
	"id_ecdsa",
	"id_rsa",
	"id_ed25519_sk",
	"id_ecdsa_sk",
}

type authDiagnostics struct {
	mu               sync.Mutex
	explicitIssues   []string
	defaultIssues    []string
	signersLoaded    int
	passwordOrKbdHit bool
}

func (d *authDiagnostics) resetPubKey() {
	d.mu.Lock()
	d.explicitIssues = nil
	d.defaultIssues = nil
	d.signersLoaded = 0
	d.mu.Unlock()
}

func (d *authDiagnostics) addIssue(isExplicit bool, msg string) {
	if msg == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if isExplicit {
		d.explicitIssues = appendUniqueStr(d.explicitIssues, msg)
	} else {
		d.defaultIssues = appendUniqueStr(d.defaultIssues, msg)
	}
}

func (d *authDiagnostics) setSignersLoaded(n int) {
	d.mu.Lock()
	d.signersLoaded = n
	d.mu.Unlock()
}

func (d *authDiagnostics) markPasswordOrKbdHit() {
	d.mu.Lock()
	d.passwordOrKbdHit = true
	d.mu.Unlock()
}

func (d *authDiagnostics) snapshot() (explicitIssues, defaultIssues []string, signers int, passwordHit bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	explicitIssues = append([]string(nil), d.explicitIssues...)
	defaultIssues = append([]string(nil), d.defaultIssues...)
	signers = d.signersLoaded
	passwordHit = d.passwordOrKbdHit
	return
}

func appendUniqueStr(list []string, item string) []string {
	for _, s := range list {
		if s == item {
			return list
		}
	}
	return append(list, item)
}

func expandHomePath(p string) string {
	home, _ := os.UserHomeDir()
	return sshcfg.ExpandSSHPath(p, home, runtime.GOOS)
}

func defaultIdentityFiles() []string {
	home, _ := os.UserHomeDir()
	return defaultIdentityFilesForOS(runtime.GOOS, home, os.Getenv("USERPROFILE"), os.Getenv("HOME"))
}

func defaultIdentityFilesForOS(goos, home, userProfile, homeEnv string) []string {
	if goos == "" {
		goos = runtime.GOOS
	}
	var baseDirs []string
	seenDirs := make(map[string]struct{}, 2)
	addDir := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		norm := strings.TrimRight(dir, `\/`)
		if goos == "windows" {
			norm = strings.ToLower(strings.ReplaceAll(norm, "/", `\`))
		}
		if _, dup := seenDirs[norm]; dup {
			return
		}
		seenDirs[norm] = struct{}{}
		baseDirs = append(baseDirs, dir)
	}

	if goos == "windows" {
		if strings.TrimSpace(userProfile) != "" {
			addDir(userProfile)
		} else {
			addDir(home)
		}
		addDir(homeEnv)
	} else {
		if strings.TrimSpace(home) != "" {
			addDir(home)
		} else {
			addDir(homeEnv)
		}
	}

	if len(baseDirs) == 0 {
		return nil
	}

	out := make([]string, 0, len(baseDirs)*len(defaultIdentityKeyNames))
	seenKeys := make(map[string]struct{}, len(baseDirs)*len(defaultIdentityKeyNames))
	for _, base := range baseDirs {
		for _, name := range defaultIdentityKeyNames {
			var p string
			if goos == runtime.GOOS {
				p = filepath.Join(base, ".ssh", name)
			} else if goos == "windows" {
				p = strings.TrimRight(strings.ReplaceAll(base, "/", `\`), `\`) + `\.ssh\` + name
			} else {
				p = strings.TrimRight(strings.ReplaceAll(base, `\`, "/"), "/") + "/.ssh/" + name
			}
			keyNorm := p
			if goos == "windows" {
				keyNorm = strings.ToLower(p)
			}
			if _, dup := seenKeys[keyNorm]; dup {
				continue
			}
			seenKeys[keyNorm] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

func hasPublicKeyPrefix(raw []byte) bool {
	s := strings.TrimLeft(string(raw), "\r\n\t \xef\xbb\xbf")
	for _, prefix := range []string{"ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-"} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func isPPKFormat(raw []byte) bool {
	s := strings.TrimLeft(string(raw), "\r\n\t \xef\xbb\xbf")
	return strings.HasPrefix(s, "PuTTY-User-Key-File")
}

func (b *Backend) buildAuthMethods(
	ctx context.Context,
	host core.HostEntry,
	user string,
	prompter core.AuthPrompter,
	creds core.CredStore,
) ([]ssh.AuthMethod, *authDiagnostics, func()) {
	var cleanups []func()
	var cleanupMu sync.Mutex
	addCleanup := func(fn func()) {
		cleanupMu.Lock()
		cleanups = append(cleanups, fn)
		cleanupMu.Unlock()
	}

	diag := &authDiagnostics{}

	var stateMu sync.Mutex
	var authCanceled bool
	var triedSavedPass bool
	var triedSavedTOTP bool
	var triedSavedKeyPass bool

	// 1. Public key authentication: ssh-agent + explicit identity files + default identity files.
	pubKeyMethod := ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
		diag.resetPubKey()
		var signers []ssh.Signer

		if agentConn, err := dialSSHAgent(ctx); err == nil {
			addCleanup(func() { _ = agentConn.Close() })
			ag := agent.NewClient(agentConn)
			if agSigners, err := ag.Signers(); err == nil {
				signers = append(signers, agSigners...)
			}
		}

		type keyCandidate struct {
			path     string
			explicit bool
		}
		var candidates []keyCandidate
		seen := make(map[string]struct{})
		addCandidate := func(kp string, explicit bool) {
			if kp == "" {
				return
			}
			if _, dup := seen[kp]; dup {
				return
			}
			seen[kp] = struct{}{}
			candidates = append(candidates, keyCandidate{path: kp, explicit: explicit})
		}

		for _, p := range host.IdentityFiles {
			if expanded := expandHomePath(p); expanded != "" {
				addCandidate(expanded, true)
			}
		}
		for _, p := range defaultIdentityFiles() {
			addCandidate(p, false)
		}

		loadPrivateKeyFile := func(kp string, isExplicit bool) ssh.Signer {
			pemBytes, err := os.ReadFile(kp)
			if err != nil {
				if os.IsNotExist(err) {
					if isExplicit {
						diag.addIssue(true, fmt.Sprintf("私钥文件不存在: %s", kp))
					}
					return nil
				}
				diag.addIssue(isExplicit, fmt.Sprintf("私钥加载失败: %s: %v", kp, err))
				return nil
			}

			isPubExt := strings.HasSuffix(strings.ToLower(kp), ".pub")
			isPubContent := hasPublicKeyPrefix(pemBytes)
			if isPubExt || isPubContent {
				if isPubExt {
					privPath := kp[:len(kp)-4]
					if _, statErr := os.Stat(privPath); statErr == nil {
						if _, already := seen[privPath]; !already {
							seen[privPath] = struct{}{}
							privBytes, rerr := os.ReadFile(privPath)
							if rerr == nil && !hasPublicKeyPrefix(privBytes) && !isPPKFormat(privBytes) {
								if s, perr := ssh.ParsePrivateKey(privBytes); perr == nil {
									return s
								} else {
									var passMissing *ssh.PassphraseMissingError
									if errors.As(perr, &passMissing) {
										kp = privPath
										pemBytes = privBytes
										goto handlePassphrase
									}
									diag.addIssue(isExplicit, fmt.Sprintf("私钥加载失败: %s: %v", privPath, perr))
									return nil
								}
							} else if rerr != nil {
								diag.addIssue(isExplicit, fmt.Sprintf("私钥加载失败: %s: %v", privPath, rerr))
								return nil
							} else if isPPKFormat(privBytes) {
								diag.addIssue(isExplicit, fmt.Sprintf("不支持 PuTTY .ppk 格式私钥，请转换为 OpenSSH 格式: %s", privPath))
								return nil
							}
						} else {
							return nil
						}
					}
				}
				if isExplicit {
					diag.addIssue(true, fmt.Sprintf("配置了公钥文件(.pub)，请改选对应私钥: %s", kp))
				}
				return nil
			}

			if isPPKFormat(pemBytes) {
				diag.addIssue(isExplicit, fmt.Sprintf("不支持 PuTTY .ppk 格式私钥，请转换为 OpenSSH 格式: %s", kp))
				return nil
			}

			if signer, perr := ssh.ParsePrivateKey(pemBytes); perr == nil {
				return signer
			} else {
				var passMissing *ssh.PassphraseMissingError
				if !errors.As(perr, &passMissing) {
					diag.addIssue(isExplicit, fmt.Sprintf("私钥加载失败: %s: %v", kp, perr))
					return nil
				}
			}

		handlePassphrase:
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
						return s
					}
				}
			}

			if canceled || prompter == nil || ctx.Err() != nil {
				diag.addIssue(isExplicit, fmt.Sprintf("私钥口令错误或已取消: %s", kp))
				return nil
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
					diag.addIssue(isExplicit, fmt.Sprintf("私钥口令错误或已取消: %s", kp))
					return nil
				}
				s, derr := ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(resp.Value))
				if derr == nil {
					if resp.Remember && creds != nil && resp.Value != "" {
						_ = creds.Set(host.Alias, core.CredPassphrase, resp.Value)
					}
					return s
				}
			}
			diag.addIssue(isExplicit, fmt.Sprintf("私钥口令错误或已取消: %s", kp))
			return nil
		}

		for _, cand := range candidates {
			if signer := loadPrivateKeyFile(cand.path, cand.explicit); signer != nil {
				signers = append(signers, signer)
			}
		}

		diag.setSignersLoaded(len(signers))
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
		diag.markPasswordOrKbdHit()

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
		diag.markPasswordOrKbdHit()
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

	return []ssh.AuthMethod{pubKeyMethod, kbdMethod, passMethod}, diag, cleanup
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
