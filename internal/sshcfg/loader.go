package sshcfg

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"ssh-continue/internal/core"
)

var _ core.HostLoader = (*Loader)(nil)

// DefaultConfigPath returns the standard user OpenSSH config path (~/.ssh/config).
func DefaultConfigPath() string {
	home := userHomeDir()
	if home == "" {
		return filepath.Join(".ssh", "config")
	}
	return filepath.Join(home, ".ssh", "config")
}

// Loader loads and resolves SSH hosts from an OpenSSH configuration file.
type Loader struct {
	configPath      string
	explicitPath    bool
	enableSSHG      bool
	sshBinary       string
	sshGTimeout     time.Duration
}

// NewLoader creates a HostLoader for configPath. When configPath is empty, DefaultConfigPath() is used.
func NewLoader(configPath string) *Loader {
	trimmed := strings.TrimSpace(configPath)
	explicit := trimmed != ""
	enableSSHG := !explicit
	if explicit {
		home := userHomeDir()
		expanded := expandTilde(trimmed, home)
		if filepath.Clean(expanded) == filepath.Clean(DefaultConfigPath()) {
			enableSSHG = true
		}
		trimmed = expanded
	}
	return &Loader{
		configPath:   trimmed,
		explicitPath: explicit,
		enableSSHG:   enableSSHG,
		sshBinary:    "ssh",
		sshGTimeout:  2 * time.Second,
	}
}

// ConfigPath returns the effective path to the root SSH config file.
func (l *Loader) ConfigPath() string {
	if !l.explicitPath || l.configPath == "" {
		return DefaultConfigPath()
	}
	return expandTilde(l.configPath, userHomeDir())
}

// LoadHosts parses the SSH config (including Include directives) and returns
// concrete selectable host entries with wildcard defaults merged.
func (l *Loader) LoadHosts() ([]core.HostEntry, error) {
	home := userHomeDir()
	cfgPath := l.ConfigPath()

	blocks, aliases, err := parseRootConfig(cfgPath, home)
	if err != nil {
		if os.IsNotExist(err) {
			return []core.HostEntry{}, nil
		}
		return nil, err
	}

	managed := managedAliasesSet(ManagedConfigPath(cfgPath), home)
	entries := make([]core.HostEntry, 0, len(aliases))
	for _, alias := range aliases {
		entry := resolveFromBlocks(blocks, alias, false)
		if _, isManaged := managed[alias]; isManaged {
			entry.Source = "managed"
			if entry.User == "" {
				entry.User = "root"
			}
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// Resolve resolves the full effective HostEntry for alias.
// Supports both ~/.ssh/config aliases and ad-hoc specs like "user@host" or "user@host:2222".
// On macOS/Linux with the default config, it optionally enriches settings via `ssh -G`
// while safely falling back to pure-Go parsing.
func (l *Loader) Resolve(alias string) (core.HostEntry, error) {
	alias = strings.TrimSpace(alias)
	home := userHomeDir()
	cfgPath := l.ConfigPath()

	blocks, _, err := parseRootConfig(cfgPath, home)
	if err != nil && !os.IsNotExist(err) {
		return core.HostEntry{}, err
	}

	if isAdhocAlias(alias) {
		if parsed, parseErr := core.ParseAdhocSpec(alias); parseErr == nil {
			explicitPort := hasExplicitSpecPort(alias)
			entry := resolveFromBlocks(blocks, parsed.HostName, true)
			entry.Alias = parsed.Alias
			entry.Source = "adhoc"
			if entry.HostName == "" || entry.HostName == parsed.HostName {
				entry.HostName = parsed.HostName
			}
			if parsed.User != "" {
				entry.User = parsed.User
			}
			if explicitPort {
				entry.Port = parsed.Port
			}

			if l.shouldUseSSHG(parsed.HostName) {
				if enriched, ok := l.enrichWithSSHG(parsed.Alias, parsed.HostName, parsed.User, parsed.Port, explicitPort, "adhoc", home, entry); ok {
					return enriched, nil
				}
			}
			return entry, nil
		}
	}

	managed := managedAliasesSet(ManagedConfigPath(cfgPath), home)
	src := "ssh_config"
	if _, isManaged := managed[alias]; isManaged {
		src = "managed"
	}

	entry := resolveFromBlocks(blocks, alias, true)
	entry.Source = src
	explicitUser := ""
	if src == "managed" && entry.User == "" {
		entry.User = "root"
		explicitUser = "root"
	}

	if l.shouldUseSSHG(alias) {
		if enriched, ok := l.enrichWithSSHG(alias, alias, explicitUser, 0, false, src, home, entry); ok {
			return enriched, nil
		}
	}
	return entry, nil
}

func isAdhocAlias(raw string) bool {
	return strings.ContainsAny(raw, "@:") || strings.HasPrefix(raw, "ssh://")
}

func hasExplicitSpecPort(raw string) bool {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "ssh://")
	if idx := strings.LastIndex(s, "@"); idx >= 0 {
		s = s[idx+1:]
	}
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		return end >= 0 && end+1 < len(s) && s[end+1] == ':'
	}
	return strings.Count(s, ":") == 1
}

func (l *Loader) shouldUseSSHG(alias string) bool {
	if !l.enableSSHG || runtime.GOOS == "windows" {
		return false
	}
	if alias == "" || strings.HasPrefix(alias, "-") {
		return false
	}
	if strings.ContainsAny(alias, " \t\r\n\x00") {
		return false
	}
	return true
}

var defaultOpenSSHIdentityFiles = map[string]struct{}{
	"~/.ssh/id_rsa":            {},
	"~/.ssh/id_dsa":            {},
	"~/.ssh/id_ecdsa":          {},
	"~/.ssh/id_ecdsa_sk":       {},
	"~/.ssh/id_ed25519":        {},
	"~/.ssh/id_ed25519_sk":     {},
	"~/.ssh/id_xmss":           {},
	"~/.ssh/id_mldsa44_ed25519": {},
}

func (l *Loader) enrichWithSSHG(
	alias string,
	target string,
	explicitUser string,
	explicitPortNum int,
	explicitPort bool,
	source string,
	home string,
	fallback core.HostEntry,
) (core.HostEntry, bool) {
	bin := l.sshBinary
	if bin == "" {
		bin = "ssh"
	}
	timeout := l.sshGTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	args := []string{"-G"}
	if explicitUser != "" {
		if strings.HasPrefix(explicitUser, "-") || strings.ContainsAny(explicitUser, " \t\r\n\x00") {
			return fallback, false
		}
		args = append(args, "-l", explicitUser)
	}
	if explicitPort && explicitPortNum > 0 {
		args = append(args, "-p", strconv.Itoa(explicitPortNum))
	}
	args = append(args, "--", target)

	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return fallback, false
	}

	out := fallback
	var sshGIdentities []string
	var sawNonDefaultIdentity bool

	lines := strings.Split(stdout.String(), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		key, val, hasVal := splitKeywordValue(line)
		if !hasVal {
			continue
		}
		switch strings.ToLower(key) {
		case "hostname":
			if val != "" {
				out.HostName = val
			}
		case "user":
			if val != "" {
				out.User = val
			}
		case "port":
			if p, err := strconv.Atoi(val); err == nil && p >= 1 && p <= 65535 {
				out.Port = p
			}
		case "identityfile":
			if val != "" && !strings.EqualFold(val, "none") {
				if _, isDef := defaultOpenSSHIdentityFiles[val]; !isDef {
					sawNonDefaultIdentity = true
				}
				expanded := ExpandSSHPath(val, home, runtime.GOOS)
				if expanded != "" {
					sshGIdentities = appendUnique(sshGIdentities, expanded)
				}
			}
		case "proxyjump":
			if strings.EqualFold(val, "none") {
				out.ProxyJump = ""
			} else if val != "" {
				out.ProxyJump = val
			}
		case "proxycommand":
			if strings.EqualFold(val, "none") {
				out.ProxyCommand = ""
			} else if val != "" {
				out.ProxyCommand = val
			}
		case "controlmaster":
			switch strings.ToLower(val) {
			case "false", "no":
				if out.ControlMaster == "" {
					out.ControlMaster = "no"
				}
			case "true":
				out.ControlMaster = "yes"
			default:
				if val != "" {
					out.ControlMaster = val
				}
			}
		case "controlpath":
			if strings.EqualFold(val, "none") {
				out.ControlPath = ""
			} else if val != "" {
				out.ControlPath = expandTilde(val, home)
			}
		case "controlpersist":
			if strings.EqualFold(val, "no") || strings.EqualFold(val, "false") {
				if out.ControlPersist == "" {
					out.ControlPersist = "no"
				}
			} else if strings.EqualFold(val, "true") {
				out.ControlPersist = "yes"
			} else if val != "" {
				out.ControlPersist = val
			}
		}
	}

	if len(fallback.IdentityFiles) > 0 || sawNonDefaultIdentity {
		out.IdentityFiles = sshGIdentities
	}

	if out.HostName == "" {
		out.HostName = target
	}
	if explicitUser != "" {
		out.User = explicitUser
	}
	if explicitPort && explicitPortNum > 0 {
		out.Port = explicitPortNum
	}
	if out.Port <= 0 {
		out.Port = 22
	}
	out.Alias = alias
	if source != "" {
		out.Source = source
	} else {
		out.Source = "ssh_config"
	}
	return out, true
}

func userHomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return os.Getenv("USERPROFILE")
}
