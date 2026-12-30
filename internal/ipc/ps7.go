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
// It validates native-only flags before invoking ressh, passes explicit target flags (-l/-p) to
// `ressh status`, NEVER falls back to native ssh.exe on target mismatch/ambiguity/conflict/exec failure,
// and scopes UTF-8 output encoding locally when forwarding pipeline input without mutating global state.
func PS7ShimSnippet() string {
	return strings.TrimSpace(`
# >>> ssh-continue >>>
function ssh {
    $realSsh = (Get-Command ssh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $realSsh) { $realSsh = 'ssh.exe' }
    $resshCmd = (Get-Command ressh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $resshCmd) {
        if ($MyInvocation.ExpectingInput) {
            $input | & $realSsh @args
        } else {
            & $realSsh @args
        }
        return
    }

    $disallowed = @('G','V','N','f','L','R','D','W','O','S','M','s')
    $valueFlags = @('b','B','c','D','E','e','F','I','i','J','L','l','m','O','o','p','Q','R','S','W','w')
    $allowedValueFlags = @('l','p')
    $allowedBoolFlags  = @('T','t','q')

    $targetHost = $null
    $statusArgs = @('status')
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
            $consumedNext = $false
            for ($j = 0; $j -lt $rest.Length; $j++) {
                $c = $rest.Substring($j, 1)
                if ($disallowed -ccontains $c) {
                    $canForward = $false
                    break
                }
                if ($valueFlags -ccontains $c) {
                    if (-not ($allowedValueFlags -ccontains $c)) {
                        $canForward = $false
                        break
                    }
                    $flagVal = $null
                    if ($j + 1 -lt $rest.Length) {
                        $flagVal = $rest.Substring($j + 1)
                    } else {
                        if ($i + 1 -ge $args.Count) {
                            $canForward = $false
                            break
                        }
                        $flagVal = [string]$args[$i + 1]
                        $consumedNext = $true
                    }
                    $statusArgs += "-$c"
                    $statusArgs += $flagVal
                    break
                }
                if (-not ($allowedBoolFlags -ccontains $c)) {
                    $canForward = $false
                    break
                }
            }
            if (-not $canForward) { break }
            if ($consumedNext) {
                $i += 2
            } else {
                $i++
            }
            continue
        }
        $targetHost = $arg
        break
    }

    if ($canForward -and $targetHost) {
        $statusArgs += '--'
        $statusArgs += $targetHost
        $statusErr = & $resshCmd @statusArgs 2>&1
        $stCode = $LASTEXITCODE
        if ($stCode -eq 0) {
            if ($MyInvocation.ExpectingInput) {
                $prevEnc = $OutputEncoding
                try {
                    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
                    $input | & $resshCmd exec @args
                } finally {
                    $OutputEncoding = $prevEnc
                }
            } else {
                & $resshCmd exec @args
            }
            return
        }
        # Exit codes 2 (arg/option conflict) and 3 (target mismatch/ambiguous/version incompatible)
        # MUST NOT fall back to native ssh.exe.
        if ($stCode -eq 2 -or $stCode -eq 3) {
            foreach ($line in $statusErr) {
                [Console]::Error.WriteLine([string]$line)
            }
            $global:LASTEXITCODE = $stCode
            return
        }
    }

    if ($MyInvocation.ExpectingInput) {
        $input | & $realSsh @args
    } else {
        & $realSsh @args
    }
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
	if err := writeFileAtomic(profilePath, []byte(updated), 0o644); err != nil {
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
	if err := writeFileAtomic(profilePath, []byte(updated), 0o644); err != nil {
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
