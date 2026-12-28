package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"ssh-continue/internal/backend/gomux"
	"ssh-continue/internal/backend/openssh"
	"ssh-continue/internal/core"
	"ssh-continue/internal/cred"
	"ssh-continue/internal/ipc"
	"ssh-continue/internal/platform"
	"ssh-continue/internal/sshcfg"
	"ssh-continue/internal/trayui"
)

const envBackend = "SSH_CONTINUE_BACKEND"

func main() {
	// Self-executing SSH_ASKPASS helper mode must run and exit immediately before any GUI setup.
	if os.Getenv(openssh.EnvAskpassMode) == "1" {
		os.Exit(openssh.RunAskpassClient(os.Args[1:]))
	}

	rt, err := setupRuntime(runtimeOptions{
		backendEnv: os.Getenv(envBackend),
		endpoint:   os.Getenv("SSH_CONTINUE_ENDPOINT"),
		goos:       runtime.GOOS,
	})
	if err != nil {
		log.Fatalf("ssh-continue init: %v", err)
	}
	defer rt.cleanup()

	if err := trayui.Run(rt.uiConfig); err != nil {
		log.Fatalf("ssh-continue run: %v", err)
	}
}

type runtimeOptions struct {
	configPath  string
	profilePath string
	backendEnv  string
	endpoint    string
	goos        string
	credStore   core.CredStore
}

type appRuntime struct {
	manager  *core.Manager
	backend  core.Backend
	uiConfig trayui.Config
	cleanup  func()
}

func selectBackendKind(envVal, goos string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(envVal))
	switch v {
	case "":
		if goos == "windows" {
			return "gomux", nil
		}
		return "openssh", nil
	case "openssh", "gomux":
		return v, nil
	default:
		return "", fmt.Errorf("unsupported %s=%q (expected \"openssh\" or \"gomux\")", envBackend, envVal)
	}
}

func setupRuntime(opts runtimeOptions) (*appRuntime, error) {
	goos := opts.goos
	if goos == "" {
		goos = runtime.GOOS
	}

	kind, err := selectBackendKind(opts.backendEnv, goos)
	if err != nil {
		return nil, err
	}

	loader := sshcfg.NewLoader(opts.configPath)
	cfgPath := loader.ConfigPath()

	baseStore := opts.credStore
	if baseStore == nil {
		baseStore = newDefaultCredStore()
	}
	store := &totpNormalizingStore{inner: baseStore}

	var (
		backend core.Backend
		cleanup = func() {}
	)

	switch kind {
	case "gomux":
		gm := gomux.NewBackend(gomux.Options{
			Endpoint:    strings.TrimSpace(opts.endpoint),
			ResolveHost: loader.Resolve,
			GenerateTOTP: func(secret string) (string, error) {
				return cred.GenerateTOTP(secret, time.Now())
			},
		})
		srvCtx, srvCancel := context.WithCancel(context.Background())
		if err := gm.StartServer(srvCtx); err != nil {
			srvCancel()
			return nil, fmt.Errorf("start gomux ipc server: %w", err)
		}
		backend = gm
		cleanup = func() {
			srvCancel()
			_ = gm.StopServer()
		}

	default:
		backend = openssh.NewBackend(openssh.Options{
			ConfigFile: strings.TrimSpace(opts.configPath),
		})
	}

	mgr := core.NewManager(loader, backend, store, nil)
	_ = mgr.RefreshHosts()

	profileOverride := opts.profilePath
	uiCfg := trayui.Config{
		AppName:        "SSH Continue",
		Manager:        mgr,
		OpenTerminal:   platform.OpenInTerminal,
		AIRuleSnippet:  ipc.AIRuleSnippet,
		PS7ShimSnippet: ipc.PS7ShimSnippet,
		InstallPS7Shim: func() (string, error) {
			target := profileOverride
			if target == "" {
				var perr error
				target, perr = ipc.DefaultPS7ProfilePath()
				if perr != nil {
					return "", perr
				}
			}
			if err := ipc.InstallPS7Shim(target); err != nil {
				return "", err
			}
			return target, nil
		},
		ConfigWatchDir: filepath.Dir(cfgPath),
		IsWindows:      goos == "windows",
	}

	return &appRuntime{
		manager:  mgr,
		backend:  backend,
		uiConfig: uiCfg,
		cleanup:  cleanup,
	}, nil
}

func newDefaultCredStore() core.CredStore {
	primary := cred.NewMyGoStore()
	if primary == nil {
		return cred.NewMemoryStore()
	}
	return &fallbackCredStore{
		primary:  primary,
		fallback: cred.NewMemoryStore(),
	}
}

// totpNormalizingStore validates and normalizes raw Base32 or otpauth://totp/... URIs
// before storing CredTOTPSecret values.
type totpNormalizingStore struct {
	inner core.CredStore
}

func (s *totpNormalizingStore) Get(alias string, kind core.CredKind) (string, bool, error) {
	return s.inner.Get(alias, kind)
}

func (s *totpNormalizingStore) Set(alias string, kind core.CredKind, value string) error {
	if kind == core.CredTOTPSecret {
		normalized, err := cred.ParseOTPAuthURI(value)
		if err != nil {
			return err
		}
		value = normalized
	}
	return s.inner.Set(alias, kind, value)
}

func (s *totpNormalizingStore) Delete(alias string, kind core.CredKind) error {
	return s.inner.Delete(alias, kind)
}

func (s *totpNormalizingStore) DeleteAll(alias string) error {
	return s.inner.DeleteAll(alias)
}

func (s *totpNormalizingStore) Has(alias string, kind core.CredKind) bool {
	return s.inner.Has(alias, kind)
}

// fallbackCredStore delegates to primary (OS Keychain / Credential Manager) and
// falls back to an in-memory store for the active session if OS secret storage is unavailable.
type fallbackCredStore struct {
	primary  core.CredStore
	fallback *cred.MemoryStore
}

func (s *fallbackCredStore) Get(alias string, kind core.CredKind) (string, bool, error) {
	if val, ok, err := s.fallback.Get(alias, kind); err == nil && ok {
		return val, true, nil
	}
	val, ok, err := s.primary.Get(alias, kind)
	if err != nil {
		return s.fallback.Get(alias, kind)
	}
	return val, ok, nil
}

func (s *fallbackCredStore) Set(alias string, kind core.CredKind, value string) error {
	if err := s.primary.Set(alias, kind, value); err != nil {
		return s.fallback.Set(alias, kind, value)
	}
	_ = s.fallback.Delete(alias, kind)
	return nil
}

func (s *fallbackCredStore) Delete(alias string, kind core.CredKind) error {
	_ = s.fallback.Delete(alias, kind)
	return s.primary.Delete(alias, kind)
}

func (s *fallbackCredStore) DeleteAll(alias string) error {
	_ = s.fallback.DeleteAll(alias)
	return s.primary.DeleteAll(alias)
}

func (s *fallbackCredStore) Has(alias string, kind core.CredKind) bool {
	return s.primary.Has(alias, kind) || s.fallback.Has(alias, kind)
}
