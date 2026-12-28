package ipc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	ps7StartMarker = "# >>> ssh-continue >>>"
	ps7EndMarker   = "# <<< ssh-continue <<<"
)

// PS7ShimSnippet returns the PowerShell 7 $PROFILE snippet defining a transparent ssh wrapper.
func PS7ShimSnippet() string {
	return strings.TrimSpace(`
# >>> ssh-continue >>>
function ssh {
    $realSsh = (Get-Command ssh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $realSsh) { $realSsh = 'ssh.exe' }
    $sshcCmd = (Get-Command sshc -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $sshcCmd) {
        & $realSsh @args
        return
    }

    $disallowed = @('G','V','N','L','R','D','W','O')
    $valueFlags = @('b','c','D','E','e','F','I','i','J','L','l','m','O','o','p','Q','R','S','W','w','B')
    $allowedValueFlags = @('l','p')
    $allowedBoolFlags  = @('T','t','q')

    $targetHost = $null
    $canForward = $true
    $endOfOpts = $false
    $i = 0
    while ($i -lt $args.Count) {
        $arg = [string]$args[$i]
        if (-not $endOfOpts -and $arg -eq '--') {
            $endOfOpts = $true
            $i++
            continue
        }
        if (-not $endOfOpts -and $arg.StartsWith('-') -and $arg.Length -gt 1) {
            $rest = $arg.Substring(1)
            $first = $rest.Substring(0, 1)
            if ($disallowed -ccontains $first) {
                $canForward = $false
                break
            }
            if ($valueFlags -ccontains $first) {
                if (-not ($allowedValueFlags -ccontains $first)) {
                    $canForward = $false
                    break
                }
                if ($rest.Length -eq 1) {
                    $i += 2
                } else {
                    $i++
                }
                continue
            }
            foreach ($ch in $rest.ToCharArray()) {
                $c = [string]$ch
                if (($disallowed -ccontains $c) -or (-not ($allowedBoolFlags -ccontains $c))) {
                    $canForward = $false
                    break
                }
            }
            if (-not $canForward) { break }
            $i++
            continue
        }
        $targetHost = $arg
        break
    }

    if ($canForward -and $targetHost) {
        & $sshcCmd status $targetHost *> $null
        if ($LASTEXITCODE -eq 0) {
            & $sshcCmd exec @args
            return
        }
    }

    & $realSsh @args
}
# <<< ssh-continue <<<`) + "\n"
}

// DefaultPS7ProfilePath returns the default PowerShell 7 $PROFILE path for the current platform.
func DefaultPS7ProfilePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	if runtime.GOOS == "windows" {
		if up := os.Getenv("USERPROFILE"); up != "" {
			home = up
		}
		return filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"), nil
	}
	return filepath.Join(home, ".config", "powershell", "Microsoft.PowerShell_profile.ps1"), nil
}

// InstallPS7Shim idempotently installs or updates the ssh-continue shim block in profilePath.
func InstallPS7Shim(profilePath string) error {
	if profilePath == "" {
		var err error
		profilePath, err = DefaultPS7ProfilePath()
		if err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(profilePath), 0o755); err != nil {
		return fmt.Errorf("create profile dir: %w", err)
	}

	existing := ""
	if data, err := os.ReadFile(profilePath); err == nil {
		existing = string(data)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read profile: %w", err)
	}

	snippet := strings.TrimRight(PS7ShimSnippet(), "\r\n")
	updated := upsertShimBlock(existing, snippet)
	if err := os.WriteFile(profilePath, []byte(updated), 0o644); err != nil {
		return fmt.Errorf("write profile: %w", err)
	}
	return nil
}

// UninstallPS7Shim idempotently removes the ssh-continue shim block from profilePath.
func UninstallPS7Shim(profilePath string) error {
	if profilePath == "" {
		var err error
		profilePath, err = DefaultPS7ProfilePath()
		if err != nil {
			return err
		}
	}
	data, err := os.ReadFile(profilePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read profile: %w", err)
	}

	updated := removeShimBlock(string(data))
	if err := os.WriteFile(profilePath, []byte(updated), 0o644); err != nil {
		return fmt.Errorf("write profile: %w", err)
	}
	return nil
}

func upsertShimBlock(content, snippet string) string {
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	startIdx := strings.Index(norm, ps7StartMarker)
	endIdx := strings.Index(norm, ps7EndMarker)
	if startIdx >= 0 && endIdx > startIdx {
		afterEnd := endIdx + len(ps7EndMarker)
		if afterEnd < len(norm) && norm[afterEnd] == '\n' {
			afterEnd++
		}
		prefix := norm[:startIdx]
		suffix := norm[afterEnd:]
		out := prefix + snippet + "\n" + suffix
		return out
	}

	trimmed := strings.TrimRight(norm, "\n")
	if trimmed == "" {
		return snippet + "\n"
	}
	return trimmed + "\n\n" + snippet + "\n"
}

func removeShimBlock(content string) string {
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	startIdx := strings.Index(norm, ps7StartMarker)
	endIdx := strings.Index(norm, ps7EndMarker)
	if startIdx < 0 || endIdx <= startIdx {
		return content
	}
	afterEnd := endIdx + len(ps7EndMarker)
	for afterEnd < len(norm) && norm[afterEnd] == '\n' {
		afterEnd++
	}
	prefix := strings.TrimRight(norm[:startIdx], "\n")
	suffix := strings.TrimLeft(norm[afterEnd:], "\n")
	switch {
	case prefix == "" && suffix == "":
		return ""
	case prefix == "":
		return suffix
	case suffix == "":
		return prefix + "\n"
	default:
		return prefix + "\n\n" + suffix
	}
}
