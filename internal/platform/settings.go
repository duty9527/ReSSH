package platform

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	TerminalAuto   = "auto"
	TerminalCustom = "custom"

	WindowModePopover    = "popover"
	WindowModePinned     = "pinned"
	WindowModeStandalone = "standalone"

	settingsSchemaVersion = 2
)

var settingsMu sync.Mutex

// TerminalOption describes an available terminal emulator choice in Settings.
type TerminalOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path,omitempty"`
}

// TerminalConfig stores the user's preferred terminal app or custom executable path.
type TerminalConfig struct {
	AppID      string `json:"terminal_app"`
	CustomPath string `json:"terminal_custom_path,omitempty"`
}

// Normalize returns a cleaned TerminalConfig defaulting empty AppID to "auto".
func (c TerminalConfig) Normalize() TerminalConfig {
	c.AppID = strings.TrimSpace(c.AppID)
	c.CustomPath = strings.TrimSpace(c.CustomPath)
	if c.AppID == "" {
		c.AppID = TerminalAuto
	}
	return c
}

// WindowConfig stores the panel's window mode ("popover", "pinned", "standalone")
// and remembered screen coordinates when moved by the user.
type WindowConfig struct {
	Mode   string `json:"window_mode,omitempty"`
	X      int    `json:"window_x,omitempty"`
	Y      int    `json:"window_y,omitempty"`
	HasPos bool   `json:"has_window_pos,omitempty"`
}

// NormalizeWindowMode returns a canonical window mode, defaulting unknown values to WindowModePopover.
func NormalizeWindowMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case WindowModePinned:
		return WindowModePinned
	case WindowModeStandalone:
		return WindowModeStandalone
	default:
		return WindowModePopover
	}
}

// Normalize returns a cleaned WindowConfig with canonical Mode and zeroed coordinates when !HasPos.
func (c WindowConfig) Normalize() WindowConfig {
	c.Mode = NormalizeWindowMode(c.Mode)
	if !c.HasPos {
		c.X = 0
		c.Y = 0
	}
	return c
}

// GuideConfig stores whether the first-use onboarding guide has been completed or skipped.
type GuideConfig struct {
	Completed bool `json:"guide_completed,omitempty"`
}

// AppSettings is the unified settings.json schema.
// TerminalConfig fields remain at the top level for 100% backward compatibility with v1 settings.json.
type AppSettings struct {
	Version            int    `json:"version,omitempty"`
	TerminalApp        string `json:"terminal_app"`
	TerminalCustomPath string `json:"terminal_custom_path,omitempty"`
	WindowMode         string `json:"window_mode,omitempty"`
	WindowX            int    `json:"window_x,omitempty"`
	WindowY            int    `json:"window_y,omitempty"`
	HasWindowPos       bool   `json:"has_window_pos,omitempty"`
	GuideCompleted     bool   `json:"guide_completed,omitempty"`
}

// Normalize cleans all terminal, window, and guide settings fields in AppSettings.
func (s AppSettings) Normalize() AppSettings {
	tc := TerminalConfig{
		AppID:      s.TerminalApp,
		CustomPath: s.TerminalCustomPath,
	}.Normalize()
	wc := WindowConfig{
		Mode:   s.WindowMode,
		X:      s.WindowX,
		Y:      s.WindowY,
		HasPos: s.HasWindowPos,
	}.Normalize()
	ver := s.Version
	if ver < settingsSchemaVersion {
		ver = settingsSchemaVersion
	}
	return AppSettings{
		Version:            ver,
		TerminalApp:        tc.AppID,
		TerminalCustomPath: tc.CustomPath,
		WindowMode:         wc.Mode,
		WindowX:            wc.X,
		WindowY:            wc.Y,
		HasWindowPos:       wc.HasPos,
		GuideCompleted:     s.GuideCompleted,
	}
}

func (s AppSettings) terminalConfig() TerminalConfig {
	return TerminalConfig{
		AppID:      s.TerminalApp,
		CustomPath: s.TerminalCustomPath,
	}.Normalize()
}

func (s AppSettings) windowConfig() WindowConfig {
	return WindowConfig{
		Mode:   s.WindowMode,
		X:      s.WindowX,
		Y:      s.WindowY,
		HasPos: s.HasWindowPos,
	}.Normalize()
}

func (s AppSettings) guideConfig() GuideConfig {
	return GuideConfig{
		Completed: s.GuideCompleted,
	}
}

// DefaultIdentityFileHint returns the platform-appropriate default SSH private key placeholder path.
func DefaultIdentityFileHint(isWindows bool) string {
	if isWindows {
		return `%USERPROFILE%\.ssh\id_ed25519`
	}
	return "~/.ssh/id_ed25519"
}

// DefaultSettingsPath returns the per-user settings JSON path (e.g. ~/.config/ssh-continue/settings.json
// or ~/Library/Application Support/ssh-continue/settings.json on macOS).
func DefaultSettingsPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return "", errors.New("cannot determine user config directory")
	}
	return filepath.Join(dir, "ssh-continue", "settings.json"), nil
}

// LoadTerminalConfig reads TerminalConfig from path (or DefaultSettingsPath if empty).
// Missing files cleanly return TerminalConfig{AppID: TerminalAuto}.
func LoadTerminalConfig(path string) (TerminalConfig, error) {
	settingsMu.Lock()
	defer settingsMu.Unlock()

	s, err := loadAppSettingsLocked(path)
	if err != nil {
		return TerminalConfig{AppID: TerminalAuto}, err
	}
	return s.terminalConfig(), nil
}

// SaveTerminalConfig atomically writes TerminalConfig to path (or DefaultSettingsPath if empty)
// while preserving any existing WindowConfig in settings.json.
func SaveTerminalConfig(path string, cfg TerminalConfig) error {
	cfg = cfg.Normalize()
	if cfg.AppID == TerminalCustom && cfg.CustomPath == "" {
		return errors.New("请输入终端路径")
	}
	if strings.ContainsAny(cfg.CustomPath, "\r\n\x00") {
		return errors.New("终端路径无效")
	}
	resolved, err := resolveSettingsPath(path)
	if err != nil {
		return err
	}

	settingsMu.Lock()
	defer settingsMu.Unlock()

	cur, err := readExistingSettingsForMergeLocked(resolved)
	if err != nil {
		return err
	}
	cur.Version = settingsSchemaVersion
	cur.TerminalApp = cfg.AppID
	cur.TerminalCustomPath = cfg.CustomPath
	return writeAppSettingsAtomicLocked(resolved, cur.Normalize())
}

// LoadWindowConfig reads WindowConfig from path (or DefaultSettingsPath if empty).
// Missing files cleanly return WindowConfig{Mode: WindowModePopover}.
func LoadWindowConfig(path string) (WindowConfig, error) {
	settingsMu.Lock()
	defer settingsMu.Unlock()

	s, err := loadAppSettingsLocked(path)
	if err != nil {
		return WindowConfig{Mode: WindowModePopover}, err
	}
	return s.windowConfig(), nil
}

// SaveWindowConfig atomically writes WindowConfig to path (or DefaultSettingsPath if empty)
// while preserving any existing TerminalConfig in settings.json.
func SaveWindowConfig(path string, cfg WindowConfig) error {
	cfg = cfg.Normalize()
	resolved, err := resolveSettingsPath(path)
	if err != nil {
		return err
	}

	settingsMu.Lock()
	defer settingsMu.Unlock()

	cur, err := readExistingSettingsForMergeLocked(resolved)
	if err != nil {
		return err
	}
	cur.Version = settingsSchemaVersion
	cur.WindowMode = cfg.Mode
	cur.WindowX = cfg.X
	cur.WindowY = cfg.Y
	cur.HasWindowPos = cfg.HasPos
	return writeAppSettingsAtomicLocked(resolved, cur.Normalize())
}

// LoadGuideConfig reads GuideConfig from path (or DefaultSettingsPath if empty).
// Missing files cleanly return GuideConfig{Completed: false}.
func LoadGuideConfig(path string) (GuideConfig, error) {
	settingsMu.Lock()
	defer settingsMu.Unlock()

	s, err := loadAppSettingsLocked(path)
	if err != nil {
		return GuideConfig{}, err
	}
	return s.guideConfig(), nil
}

// SaveGuideConfig atomically writes GuideConfig to path (or DefaultSettingsPath if empty)
// while preserving any existing TerminalConfig and WindowConfig in settings.json.
func SaveGuideConfig(path string, cfg GuideConfig) error {
	resolved, err := resolveSettingsPath(path)
	if err != nil {
		return err
	}

	settingsMu.Lock()
	defer settingsMu.Unlock()

	cur, err := readExistingSettingsForMergeLocked(resolved)
	if err != nil {
		return err
	}
	cur.Version = settingsSchemaVersion
	cur.GuideCompleted = cfg.Completed
	return writeAppSettingsAtomicLocked(resolved, cur.Normalize())
}

func resolveSettingsPath(path string) (string, error) {
	if p := strings.TrimSpace(path); p != "" {
		return p, nil
	}
	return DefaultSettingsPath()
}

func loadAppSettingsLocked(path string) (AppSettings, error) {
	def := AppSettings{
		Version:     settingsSchemaVersion,
		TerminalApp: TerminalAuto,
		WindowMode:  WindowModePopover,
	}
	if strings.TrimSpace(path) == "" {
		p, err := DefaultSettingsPath()
		if err != nil {
			return def, nil
		}
		path = p
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return def, nil
		}
		return def, err
	}
	var s AppSettings
	if err := json.Unmarshal(data, &s); err != nil {
		return def, err
	}
	return s.Normalize(), nil
}

func readExistingSettingsForMergeLocked(resolvedPath string) (AppSettings, error) {
	def := AppSettings{
		Version:     settingsSchemaVersion,
		TerminalApp: TerminalAuto,
		WindowMode:  WindowModePopover,
	}
	data, err := os.ReadFile(resolvedPath)
	if err != nil {
		if os.IsNotExist(err) {
			return def, nil
		}
		return def, err
	}
	var s AppSettings
	if err := json.Unmarshal(data, &s); err != nil {
		// Recover cleanly with defaults if the existing file was malformed so user saves still succeed.
		return def, nil
	}
	return s.Normalize(), nil
}

func writeAppSettingsAtomicLocked(path string, s AppSettings) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	tmp, err := os.CreateTemp(dir, ".settings-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
