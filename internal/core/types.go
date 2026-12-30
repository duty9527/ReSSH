package core

import (
	"context"
	"time"
)

// HostEntry describes an SSH target loaded from ~/.ssh/config or created ad-hoc.
type HostEntry struct {
	Alias          string   `json:"alias"`
	HostName       string   `json:"hostname"`
	User           string   `json:"user,omitempty"`
	Port           int      `json:"port,omitempty"`
	IdentityFiles  []string `json:"identity_files,omitempty"`
	ProxyJump      string   `json:"proxy_jump,omitempty"`
	ProxyCommand   string   `json:"proxy_command,omitempty"`
	ControlMaster  string   `json:"control_master,omitempty"`
	ControlPath    string   `json:"control_path,omitempty"`
	ControlPersist string   `json:"control_persist,omitempty"`
	Source         string   `json:"source"` // "ssh_config" or "adhoc"
}

// EffectivePort returns Port if valid (>0), otherwise 22.
func (h HostEntry) EffectivePort() int {
	if h.Port > 0 {
		return h.Port
	}
	return 22
}

// EffectiveHostName returns HostName if set, otherwise Alias.
func (h HostEntry) EffectiveHostName() string {
	if h.HostName != "" {
		return h.HostName
	}
	return h.Alias
}

// ConnState represents the lifecycle state of a multiplexed SSH connection.
type ConnState string

const (
	StateDisconnected ConnState = "disconnected"
	StateConnecting   ConnState = "connecting"
	StateWaitingAuth  ConnState = "waiting_auth"
	StateConnected    ConnState = "connected"
	StateError        ConnState = "error"
)

// ConnStatus captures live status for a single HostEntry.
type ConnStatus struct {
	Alias       string    `json:"alias"`
	State       ConnState `json:"state"`
	Backend     string    `json:"backend,omitempty"`
	Detail      string    `json:"detail,omitempty"`
	ControlPath string    `json:"control_path,omitempty"`
	ConnectedAt time.Time `json:"connected_at,omitempty"`
	AuthURL     string    `json:"auth_url,omitempty"`
	PID         int       `json:"pid,omitempty"`
	HostName    string    `json:"hostname,omitempty"`
	User        string    `json:"user,omitempty"`
	Port        int       `json:"port,omitempty"`
	ProxyJump   string    `json:"proxy_jump,omitempty"`
}

// AuthKind identifies the kind of interactive prompt required during SSH login.
type AuthKind string

const (
	AuthPassword            AuthKind = "password"
	AuthPassphrase          AuthKind = "passphrase"
	AuthOTP                 AuthKind = "otp"
	AuthKeyboardInteractive AuthKind = "keyboard_interactive"
	AuthHostKeyConfirm      AuthKind = "hostkey_confirm"
	AuthNotice              AuthKind = "notice"      // Non-blocking status notice (e.g. FIDO2 touch / Duo push)
	AuthBrowserURL          AuthKind = "browser_url" // SSO / OIDC URL detected in stderr
)

// AuthRequest represents an authentication prompt shown to the user.
type AuthRequest struct {
	HostAlias   string
	Prompt      string
	Kind        AuthKind
	Echo        bool
	AllowSave   bool
	SaveKeyHint CredKind
	URL         string
}

// AuthResponse represents the user's reply to an AuthRequest.
type AuthResponse struct {
	Approved bool
	Value    string
	Remember bool
}

// AuthPrompter handles user-facing interactive authentication and notices.
type AuthPrompter interface {
	Prompt(ctx context.Context, req AuthRequest) (AuthResponse, error)
	Notify(hostAlias string, kind AuthKind, message string, url string)
}

// CredKind categorizes stored secrets per host alias.
type CredKind string

const (
	CredPassword   CredKind = "password"
	CredPassphrase CredKind = "passphrase"
	CredTOTPSecret CredKind = "totp_secret"
)

// CredStore persists optional per-host credentials (Keychain / Credential Manager).
type CredStore interface {
	Get(alias string, kind CredKind) (string, bool, error)
	Set(alias string, kind CredKind, value string) error
	Delete(alias string, kind CredKind) error
	DeleteAll(alias string) error
	Has(alias string, kind CredKind) bool
}

// HostLoader loads and resolves SSH host configurations.
type HostLoader interface {
	LoadHosts() ([]HostEntry, error)
	Resolve(alias string) (HostEntry, error)
}

// HostStore persists user-created hosts managed by the application.
type HostStore interface {
	SaveHost(entry HostEntry) error
	DeleteHost(alias string) error
}

// HostRenamer is an optional HostStore extension supporting atomic host alias renames.
type HostRenamer interface {
	RenameHost(oldAlias string, entry HostEntry) error
}

// Backend manages the underlying SSH multiplexed connections (OpenSSH ControlMaster or Go mux).
type Backend interface {
	Name() string
	Connect(ctx context.Context, host HostEntry, prompter AuthPrompter, creds CredStore) error
	Disconnect(ctx context.Context, host HostEntry) error
	Check(ctx context.Context, host HostEntry) (ConnStatus, error)
	CloseAll(ctx context.Context) error
}

// HostView combines static host metadata with live connection status and saved credential flags.
type HostView struct {
	Host            HostEntry  `json:"host"`
	Status          ConnStatus `json:"status"`
	HasSavedPass    bool       `json:"has_saved_pass"`
	HasSavedTOTP    bool       `json:"has_saved_totp"`
	HasSavedKeyPass bool       `json:"has_saved_key_pass"`
}
