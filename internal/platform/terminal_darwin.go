//go:build darwin

package platform

import "os/exec"

// darwinTerminalAppleScript receives discrete SSH arguments via `on run argv`
// and POSIX-quotes every element via AppleScript's built-in `quoted form of`,
// avoiding both AppleScript source injection and shell injection.
const darwinTerminalAppleScript = `on run argv
	set cmdParts to {"exec", "ssh"}
	repeat with a in argv
		set end of cmdParts to quoted form of (contents of a)
	end repeat
	set AppleScript's text item delimiters to " "
	set shellCmd to cmdParts as text
	tell application "Terminal"
		activate
		do script shellCmd
	end tell
end run`

func openTerminalWithSSH(sshArgs []string) error {
	args := make([]string, 0, 2+len(sshArgs))
	args = append(args, "-e", darwinTerminalAppleScript)
	args = append(args, sshArgs...)
	return exec.Command("osascript", args...).Run()
}
