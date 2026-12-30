package ipc

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPS7ShimSnippetContent(t *testing.T) {
	s := PS7ShimSnippet()
	for _, want := range []string{
		ps7StartMarker,
		ps7EndMarker,
		"function ssh",
		"Get-Command ssh -CommandType Application",
		"Get-Command ressh -CommandType Application",
		"-ccontains",
		"& $resshCmd exec @args",
		"status",
		"$MyInvocation.ExpectingInput",
		"$input | & $resshCmd exec @args",
		"$input | & $realSsh @args",
		"'G','V','N','f','L','R','D','W','O','S','M','s'",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("PS7ShimSnippet missing %q", want)
		}
	}
	if strings.Contains(s, " -contains ") {
		t.Fatalf("PS7ShimSnippet must use case-sensitive -ccontains instead of -contains")
	}
}

func TestPS7ShimBehaviorWithPwsh(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mock POSIX shell executables test runs on Unix pwsh")
	}
	pwshPath, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed; skipping live PowerShell 7 shim test")
	}

	binDir := t.TempDir()
	logDir := t.TempDir()
	sshcLog := filepath.Join(logDir, "sshc.log")
	realSshLog := filepath.Join(logDir, "real_ssh.log")

	// Mock sshc executable:
	// - "status ... [--] <host>" -> exit 0 for prod/exit42host (unless -l wrong), exit 3 for mismatch/ambig, exit 1 for offline
	// - "exec ..." -> logs args & stdin, returns 42 if args contain exit42
	sshcScript := strings.ReplaceAll(`#!/bin/sh
set -eu
LOG=__LOG__
echo "CALL:$*" >> "$LOG"
sub="${1:-}"
if [ "$sub" = "status" ]; then
  shift
  user=""
  host=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --) shift; host="${1:-}"; break ;;
      -l) shift; user="${1:-}" ;;
      -p) shift ;;
      *) host="$1" ;;
    esac
    shift || true
  done
  if [ "$user" = "wrong" ] || [ "$host" = "ambig" ]; then
    echo "target mismatch or ambiguous" >&2
    exit 3
  fi
  case "$host" in
    prod|exit42host) exit 0 ;;
    *) exit 1 ;;
  esac
fi
if [ "$sub" = "exec" ]; then
  shift
  printf 'ARGS:' >> "$LOG"
  for a in "$@"; do
    printf '[%s]' "$a" >> "$LOG"
  done
  printf '\n' >> "$LOG"
  if [ -t 0 ]; then
    echo "STDIN_TTY" >> "$LOG"
  else
    stdin_data="$(cat)"
    printf 'STDIN:%s\n' "$stdin_data" >> "$LOG"
  fi
  for a in "$@"; do
    if [ "$a" = "exit42" ]; then
      echo "remote-fail" >&2
      exit 42
    fi
  done
  echo "sshc-ok"
  exit 0
fi
exit 1
`, "__LOG__", fmt.Sprintf("%q", sshcLog))

	realSshScript := strings.ReplaceAll(`#!/bin/sh
set -eu
LOG=__LOG__
printf 'REAL_ARGS:' >> "$LOG"
for a in "$@"; do
  printf '[%s]' "$a" >> "$LOG"
done
printf '\n' >> "$LOG"
if [ ! -t 0 ]; then
  stdin_data="$(cat)"
  printf 'REAL_STDIN:%s\n' "$stdin_data" >> "$LOG"
fi
echo "real-ssh-ok"
exit 9
`, "__LOG__", fmt.Sprintf("%q", realSshLog))

	if err := os.WriteFile(filepath.Join(binDir, "ressh"), []byte(sshcScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(realSshScript), 0o755); err != nil {
		t.Fatal(err)
	}

	runPwsh := func(t *testing.T, scriptBody string) (string, int) {
		t.Helper()
		_ = os.Remove(sshcLog)
		_ = os.Remove(realSshLog)
		fullScript := PS7ShimSnippet() + "\n" + scriptBody
		cmd := exec.Command(pwshPath, "-NoProfile", "-NonInteractive", "-Command", fullScript)
		cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("pwsh exec failed: %v\n%s", err, string(out))
			}
		}
		return string(out), code
	}

	t.Run("pipeline_input_forwarded_to_sshc_without_consuming_in_status", func(t *testing.T) {
		out, code := runPwsh(t, `
"line1", "line2" | ssh -l alice -p2222 -T prod bash -s
exit $LASTEXITCODE
`)
		if code != 0 || !strings.Contains(out, "sshc-ok") {
			t.Fatalf("code=%d out=%q", code, out)
		}
		slog, _ := os.ReadFile(sshcLog)
		if !strings.Contains(string(slog), "ARGS:[-l][alice][-p2222][-T][prod][bash][-s]") {
			t.Fatalf("unexpected sshc args log:\n%s", string(slog))
		}
		if !strings.Contains(string(slog), "STDIN:line1\nline2") {
			t.Fatalf("pipeline stdin lost or consumed by status:\n%s", string(slog))
		}
		if _, err := os.Stat(realSshLog); !os.IsNotExist(err) {
			t.Fatalf("real ssh must not be called when sshc succeeded")
		}
	})

	t.Run("pipeline_input_forwarded_on_fallback_to_real_ssh", func(t *testing.T) {
		out, code := runPwsh(t, `
"fallback-data" | ssh offline cat
exit $LASTEXITCODE
`)
		if code != 9 || !strings.Contains(out, "real-ssh-ok") {
			t.Fatalf("code=%d out=%q", code, out)
		}
		rlog, _ := os.ReadFile(realSshLog)
		if !strings.Contains(string(rlog), "REAL_STDIN:fallback-data") {
			t.Fatalf("fallback stdin missing:\n%s", string(rlog))
		}
	})

	t.Run("nonzero_remote_exit_never_retries_real_ssh", func(t *testing.T) {
		out, code := runPwsh(t, `
ssh exit42host exit42
exit $LASTEXITCODE
`)
		if code != 42 {
			t.Fatalf("code=%d, want 42; out=%q", code, out)
		}
		if _, err := os.Stat(realSshLog); !os.IsNotExist(err) {
			rlog, _ := os.ReadFile(realSshLog)
			t.Fatalf("real ssh MUST NOT run after sshc exec returned non-zero! log:\n%s", string(rlog))
		}
	})

	t.Run("non_whitelist_flags_fallback_directly_to_real_ssh", func(t *testing.T) {
		cases := []string{
			"ssh -G prod",
			"ssh -V",
			"ssh -N -L 8080:127.0.0.1:80 prod",
			"ssh -f prod sleep 1",
			"ssh -J bastion prod uname",
			"ssh -i /tmp/key prod uname",
			"ssh -o BatchMode=yes prod uname",
			"ssh -F /tmp/cfg prod uname",
			"ssh -X prod xclock",
			"ssh -A prod uname",
			"ssh -v prod uname",
			"ssh -4 prod uname",
			"ssh -l",
			"ssh -p",
		}
		var sb strings.Builder
		for idx, c := range cases {
			fmt.Fprintf(&sb, "%s *> $null\nif ($LASTEXITCODE -ne 9) { Write-Error \"case %d failed: $LASTEXITCODE\"; exit 1 }\n", c, idx)
		}
		out, code := runPwsh(t, sb.String())
		if code != 0 {
			t.Fatalf("fallback batch failed code=%d out=%q", code, out)
		}
		if _, err := os.Stat(sshcLog); !os.IsNotExist(err) {
			slog, _ := os.ReadFile(sshcLog)
			t.Fatalf("non-whitelist flags should bypass sshc completely, got log:\n%s", string(slog))
		}
	})

	t.Run("target_mismatch_or_ambiguous_never_falls_back_to_real_ssh", func(t *testing.T) {
		out, code := runPwsh(t, `
ssh -l wrong prod uname
exit $LASTEXITCODE
`)
		if code != 3 {
			t.Fatalf("mismatch code=%d, want 3; out=%q", code, out)
		}
		if _, err := os.Stat(realSshLog); !os.IsNotExist(err) {
			rlog, _ := os.ReadFile(realSshLog)
			t.Fatalf("real ssh MUST NOT run on target mismatch (exit 3)! log:\n%s", string(rlog))
		}

		out2, code2 := runPwsh(t, `
ssh ambig uname
exit $LASTEXITCODE
`)
		if code2 != 3 {
			t.Fatalf("ambig code=%d, want 3; out=%q", code2, out2)
		}
		if _, err := os.Stat(realSshLog); !os.IsNotExist(err) {
			rlog, _ := os.ReadFile(realSshLog)
			t.Fatalf("real ssh MUST NOT run on ambiguous target (exit 3)! log:\n%s", string(rlog))
		}
	})

	t.Run("whitelisted_clustered_flags_forward_to_sshc", func(t *testing.T) {
		out, code := runPwsh(t, `
ssh -qTl alice -p 2222 prod uname
exit $LASTEXITCODE
`)
		if code != 0 || !strings.Contains(out, "sshc-ok") {
			t.Fatalf("code=%d out=%q", code, out)
		}
		slog, _ := os.ReadFile(sshcLog)
		if !strings.Contains(string(slog), "ARGS:[-qTl][alice][-p][2222][prod][uname]") {
			t.Fatalf("unexpected clustered flag forwarding:\n%s", string(slog))
		}
	})
}

func TestInstallAndUninstallPS7ShimIdempotent(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "PowerShell", "Microsoft.PowerShell_profile.ps1")

	initial := "# my custom prompt\nSet-Alias ll Get-ChildItem\n"
	if err := os.MkdirAll(filepath.Dir(profile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profile, []byte(initial), 0o644); err != nil {
		t.Fatal(err)
	}

	// Install twice; should remain idempotent and preserve existing content.
	if err := InstallPS7Shim(profile); err != nil {
		t.Fatalf("InstallPS7Shim 1: %v", err)
	}
	after1, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(after1), initial) {
		t.Fatalf("existing profile content lost:\n%s", string(after1))
	}
	if strings.Count(string(after1), ps7StartMarker) != 1 {
		t.Fatalf("expected 1 start marker, got:\n%s", string(after1))
	}

	if err := InstallPS7Shim(profile); err != nil {
		t.Fatalf("InstallPS7Shim 2: %v", err)
	}
	after2, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if string(after1) != string(after2) {
		t.Fatalf("install is not idempotent:\n---1---\n%s\n---2---\n%s", string(after1), string(after2))
	}

	// Uninstall twice; should restore original content cleanly.
	if err := UninstallPS7Shim(profile); err != nil {
		t.Fatalf("UninstallPS7Shim 1: %v", err)
	}
	un1, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(un1), ps7StartMarker) || strings.Contains(string(un1), ps7EndMarker) {
		t.Fatalf("markers still present after uninstall:\n%s", string(un1))
	}
	if strings.TrimSpace(string(un1)) != strings.TrimSpace(initial) {
		t.Fatalf("profile mismatch after uninstall: got %q, want %q", string(un1), initial)
	}

	if err := UninstallPS7Shim(profile); err != nil {
		t.Fatalf("UninstallPS7Shim 2: %v", err)
	}
	un2, err := os.ReadFile(profile)
	if err != nil {
		t.Fatal(err)
	}
	if string(un1) != string(un2) {
		t.Fatalf("uninstall is not idempotent")
	}
}
