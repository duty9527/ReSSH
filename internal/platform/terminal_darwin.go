//go:build darwin

package platform

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// darwinTerminalAppleScript avoids the classic macOS double-window bug:
// when Terminal.app is not running or has 0 open windows, `activate` creates a fresh
// default window, so we wait briefly for that window and reuse it with `in front window`
// instead of creating a second window.
const darwinTerminalAppleScript = `on run argv
	set cmdParts to {"exec"}
	repeat with a in argv
		set end of cmdParts to quoted form of (contents of a)
	end repeat
	set AppleScript's text item delimiters to " "
	set shellCmd to cmdParts as text
	set hadWindows to false
	if application "Terminal" is running then
		tell application "Terminal"
			if (count of windows) > 0 then set hadWindows to true
		end tell
	end if
	tell application "Terminal"
		if hadWindows then
			do script shellCmd
			activate
		else
			activate
			repeat 20 times
				if (count of windows) > 0 then exit repeat
				delay 0.05
			end repeat
			if (count of windows) > 0 then
				do script shellCmd in front window
			else
				do script shellCmd
			end if
		end if
	end tell
end run`

// darwinGhosttyAppleScript opens a single new SSH window inside an already-running
// Ghostty (1.3+/1.4+ with AppleScript support) without spawning a duplicate Dock instance.
const darwinGhosttyAppleScript = `on run argv
	set cmdParts to {}
	repeat with a in argv
		set end of cmdParts to quoted form of (contents of a)
	end repeat
	set AppleScript's text item delimiters to " "
	set shellCmd to cmdParts as text
	tell application "Ghostty"
		set cfg to new surface configuration
		set command of cfg to shellCmd
		set win to new window with configuration cfg
		activate window win
		activate
	end tell
end run`

const darwinITermAppleScript = `on run argv
	set cmdParts to {}
	repeat with a in argv
		set end of cmdParts to quoted form of (contents of a)
	end repeat
	set AppleScript's text item delimiters to " "
	set shellCmd to cmdParts as text
	tell application "iTerm"
		create window with default profile command shellCmd
		activate
	end tell
end run`

type darwinTerminalSpec struct {
	id         string
	name       string
	bundleName string
}

var darwinKnownTerminals = []darwinTerminalSpec{
	{id: "ghostty", name: "Ghostty", bundleName: "Ghostty.app"},
	{id: "iterm2", name: "iTerm2", bundleName: "iTerm.app"},
	{id: "wezterm", name: "WezTerm", bundleName: "WezTerm.app"},
	{id: "kitty", name: "kitty", bundleName: "kitty.app"},
	{id: "alacritty", name: "Alacritty", bundleName: "Alacritty.app"},
	{id: "warp", name: "Warp", bundleName: "Warp.app"},
	{id: "terminal", name: "Terminal", bundleName: "Terminal.app"},
}

func detectPlatformTerminals() []TerminalOption {
	var out []TerminalOption
	for _, spec := range darwinKnownTerminals {
		if p := findMacAppBundle(spec.bundleName); p != "" {
			out = append(out, TerminalOption{
				ID:   spec.id,
				Name: spec.name,
				Path: p,
			})
		}
	}
	return out
}

func findMacAppBundle(bundleName string) string {
	home, _ := os.UserHomeDir()
	candidates := []string{
		filepath.Join("/Applications", bundleName),
		filepath.Join("/System/Applications/Utilities", bundleName),
		filepath.Join("/System/Applications", bundleName),
	}
	if home != "" {
		candidates = append(candidates, filepath.Join(home, "Applications", bundleName))
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			return p
		}
	}
	return ""
}

func openTerminalWithSSH(sshArgs []string, cfg TerminalConfig) error {
	return openTerminalWithCommand(resolveSSHBinary(), sshArgs, cfg)
}

func openTerminalWithCommand(cmdBin string, cmdArgs []string, cfg TerminalConfig) error {
	switch cfg.AppID {
	case "", TerminalAuto:
		// Prefer the first installed modern terminal (e.g. Ghostty / iTerm2 / WezTerm) before Terminal.app.
		for _, opt := range detectPlatformTerminals() {
			if err := launchDarwinTerminalByID(opt.ID, opt.Path, cmdBin, cmdArgs); err == nil {
				return nil
			}
		}
		return launchDarwinTerminalAppCmd(cmdBin, cmdArgs)

	case TerminalCustom:
		return launchDarwinCustomCmd(cfg.CustomPath, cmdBin, cmdArgs)

	default:
		path := ""
		for _, opt := range detectPlatformTerminals() {
			if opt.ID == cfg.AppID {
				path = opt.Path
				break
			}
		}
		if path == "" && cfg.AppID != "terminal" {
			return fmt.Errorf("未找到终端应用: %s", cfg.AppID)
		}
		return launchDarwinTerminalByID(cfg.AppID, path, cmdBin, cmdArgs)
	}
}

func launchDarwinTerminalByID(id, appPath, cmdBin string, cmdArgs []string) error {
	switch id {
	case "terminal":
		return launchDarwinTerminalAppCmd(cmdBin, cmdArgs)

	case "iterm2":
		return launchDarwinITermCmd(cmdBin, cmdArgs)

	case "ghostty":
		return launchDarwinGhostty(appPath, cmdBin, cmdArgs)

	case "wezterm":
		bin := filepath.Join(appPath, "Contents", "MacOS", "wezterm")
		if _, err := os.Stat(bin); err != nil {
			if lp, lerr := exec.LookPath("wezterm"); lerr == nil {
				bin = lp
			} else {
				return err
			}
		}
		args := make([]string, 0, 3+len(cmdArgs))
		args = append(args, "start", "--", cmdBin)
		args = append(args, cmdArgs...)
		return exec.Command(bin, args...).Start()

	case "kitty":
		bin := filepath.Join(appPath, "Contents", "MacOS", "kitty")
		if _, err := os.Stat(bin); err != nil {
			if lp, lerr := exec.LookPath("kitty"); lerr == nil {
				bin = lp
			} else {
				return err
			}
		}
		args := make([]string, 0, 2+len(cmdArgs))
		args = append(args, "--", cmdBin)
		args = append(args, cmdArgs...)
		return exec.Command(bin, args...).Start()

	case "alacritty":
		bin := filepath.Join(appPath, "Contents", "MacOS", "alacritty")
		if _, err := os.Stat(bin); err != nil {
			if lp, lerr := exec.LookPath("alacritty"); lerr == nil {
				bin = lp
			} else {
				return err
			}
		}
		args := make([]string, 0, 2+len(cmdArgs))
		args = append(args, "-e", cmdBin)
		args = append(args, cmdArgs...)
		return exec.Command(bin, args...).Start()

	case "warp":
		return launchDarwinAppWithCommandFile(appPath, cmdBin, cmdArgs)

	default:
		return fmt.Errorf("不支持的终端: %s", id)
	}
}

func launchDarwinCustomCmd(customPath, cmdBin string, cmdArgs []string) error {
	p := strings.TrimSpace(customPath)
	if p == "" {
		return errors.New("未配置自定义终端路径")
	}
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			p = filepath.Join(home, p[2:])
		}
	}
	info, err := os.Stat(p)
	if err != nil {
		return fmt.Errorf("终端路径不存在: %s", p)
	}

	lowBase := strings.ToLower(filepath.Base(p))
	if info.IsDir() && strings.HasSuffix(lowBase, ".app") {
		switch {
		case strings.Contains(lowBase, "ghostty"):
			return launchDarwinTerminalByID("ghostty", p, cmdBin, cmdArgs)
		case strings.Contains(lowBase, "iterm"):
			return launchDarwinITermCmd(cmdBin, cmdArgs)
		case strings.Contains(lowBase, "wezterm"):
			return launchDarwinTerminalByID("wezterm", p, cmdBin, cmdArgs)
		case strings.Contains(lowBase, "kitty"):
			return launchDarwinTerminalByID("kitty", p, cmdBin, cmdArgs)
		case strings.Contains(lowBase, "alacritty"):
			return launchDarwinTerminalByID("alacritty", p, cmdBin, cmdArgs)
		case strings.Contains(lowBase, "terminal"):
			return launchDarwinTerminalAppCmd(cmdBin, cmdArgs)
		case strings.Contains(lowBase, "warp"):
			return launchDarwinAppWithCommandFile(p, cmdBin, cmdArgs)
		default:
			args := make([]string, 0, 5+len(cmdArgs))
			args = append(args, "-na", p, "--args", "-e", cmdBin)
			args = append(args, cmdArgs...)
			return exec.Command("open", args...).Start()
		}
	}

	args := make([]string, 0, 2+len(cmdArgs))
	args = append(args, "-e", cmdBin)
	args = append(args, cmdArgs...)
	return exec.Command(p, args...).Start()
}

func launchDarwinGhostty(appPath, sshBin string, sshArgs []string) error {
	bundle := appPath
	if bundle == "" {
		bundle = findMacAppBundle("Ghostty.app")
	}
	if bundle == "" {
		bundle = "Ghostty.app"
	}

	running := isDarwinAppRunning("Ghostty")
	// If Ghostty is already running and ships its AppleScript dictionary (Ghostty 1.3+/1.4+),
	// create a new window in the existing instance so macOS doesn't spawn a second Dock icon.
	if running && hasGhosttyScriptingDictionary(bundle) {
		args := make([]string, 0, 3+len(sshArgs))
		args = append(args, "-e", darwinGhosttyAppleScript, sshBin)
		args = append(args, sshArgs...)
		if err := exec.Command("osascript", args...).Run(); err == nil {
			return nil
		}
	}

	// macOS `open -a ... --args` only passes `--args` when launching a fresh process;
	// if Ghostty is already running (without AppleScript support or permission), use `-na`.
	openFlag := "-a"
	if running {
		openFlag = "-na"
	}
	openArgs := make([]string, 0, 5+len(sshArgs))
	openArgs = append(openArgs, openFlag, bundle, "--args", "-e", sshBin)
	openArgs = append(openArgs, sshArgs...)
	return exec.Command("open", openArgs...).Start()
}

func isDarwinAppRunning(appName string) bool {
	out, err := exec.Command("osascript", "-e", fmt.Sprintf(`application %q is running`, appName)).Output()
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "true"
}

func hasGhosttyScriptingDictionary(bundlePath string) bool {
	if bundlePath == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(bundlePath, "Contents", "Resources", "Ghostty.sdef"))
	return err == nil
}

func launchDarwinTerminalAppCmd(cmdBin string, cmdArgs []string) error {
	args := make([]string, 0, 3+len(cmdArgs))
	args = append(args, "-e", darwinTerminalAppleScript, cmdBin)
	args = append(args, cmdArgs...)
	return exec.Command("osascript", args...).Run()
}

func launchDarwinITermCmd(cmdBin string, cmdArgs []string) error {
	args := make([]string, 0, 3+len(cmdArgs))
	args = append(args, "-e", darwinITermAppleScript, cmdBin)
	args = append(args, cmdArgs...)
	return exec.Command("osascript", args...).Run()
}

func launchDarwinAppWithCommandFile(appPath, sshBin string, sshArgs []string) error {
	dir := filepath.Join(os.TempDir(), "ssh-continue-term")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "launch-*.command")
	if err != nil {
		return err
	}
	scriptPath := f.Name()
	var b strings.Builder
	b.WriteString("#!/bin/sh\nrm -f ")
	b.WriteString(posixSingleQuote(scriptPath))
	b.WriteString("\nexec ")
	b.WriteString(posixSingleQuote(sshBin))
	for _, a := range sshArgs {
		b.WriteByte(' ')
		b.WriteString(posixSingleQuote(a))
	}
	b.WriteByte('\n')

	if _, err := f.WriteString(b.String()); err != nil {
		_ = f.Close()
		_ = os.Remove(scriptPath)
		return err
	}
	if err := f.Chmod(0o700); err != nil {
		_ = f.Close()
		_ = os.Remove(scriptPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(scriptPath)
		return err
	}
	if err := exec.Command("open", "-a", appPath, scriptPath).Start(); err != nil {
		_ = os.Remove(scriptPath)
		return err
	}
	return nil
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func resolveSSHBinary() string {
	if p, err := exec.LookPath("ssh"); err == nil && p != "" {
		return p
	}
	return "/usr/bin/ssh"
}
