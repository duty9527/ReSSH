---
name: ressh
description: >-
  Reuse authenticated SSH connections on Windows via the ressh CLI for remote command execution,
  multi-line/Unicode/Python/Shell script execution, SCP/SFTP file and directory transfers,
  remote deployment, and connection diagnostics. Activate ONLY on Windows when performing
  remote SSH operations; do not activate for purely local tasks or on macOS/Linux where
  native OpenSSH (ssh, scp, sftp) is used directly.
---
<!-- ressh:managed version=2.0.0 sha256=3a1fb846369a -->

# ReSSH — Windows SSH Multiplexing Guide

On Windows, native `Win32-OpenSSH` lacks `ControlMaster` connection multiplexing, and AI coding agents typically invoke shells with `pwsh -NoProfile` or `powershell.exe -NoProfile` (which skips `$PROFILE` wrappers). Use `ressh` directly to open channels over sessions already authenticated in the **ReSSH** tray application.

- **Scope boundary**: Use `ressh` **only on Windows for remote SSH tasks**. For local Windows tasks, run local commands normally. On **macOS and Linux**, use native OpenSSH (`ssh`, `scp`, `sftp`) as usual.

---

## 1. Target Discovery & Strict Readiness Verification

Prefer a dedicated saved SSH host alias for each distinct account, port, and jump-host route.

```powershell
# If the target host alias is unknown, list currently connected sessions first:
ressh ls --json

# Always verify that the target alias is uniquely matched and connected before running commands:
ressh status --json prod
```

- **Exit code `0`** (`"ready": true`): Target is uniquely matched and connected. Safe to proceed.
- **Exit code `1`** (`"error_kind": "not_connected"` or `"service_unavailable"`): Stop immediately. Ask the user to connect the host in the ReSSH tray application, then retry after confirmation.
- **Exit codes `2` / `3`** (`option_conflict`, `target_mismatch`, `target_ambiguous`, or `version_incompatible`): Guaranteed zero remote execution. If multiple `candidates` are returned or the target is ambiguous, ask the user which alias to use — **never guess, and never override `-l` (user), `-p` (port), or `-J` (jump host) to force a match**.

---

## 2. Single Remote Commands (`ressh exec`)

Use `ressh exec` with `--non-interactive` and an explicit `--timeout` (covers queue wait, channel open, I/O, and remote exit). `ressh exec` streams binary `stdin` verbatim and preserves remote `stdout`, `stderr`, and exit codes.

```powershell
# POSIX remote shell (Linux / macOS):
ressh exec --non-interactive --timeout 30s prod -- "uname -a"
ressh exec --non-interactive --timeout 30s prod --command "systemctl status nginx --no-pager"

# Non-POSIX remote shell (e.g., Windows Server running PowerShell or cmd.exe):
# Always pass --command so raw syntax is forwarded without POSIX single-quote wrapping:
ressh exec --non-interactive --timeout 30s win-node --command "cmd /c ver"
```

---

## 3. Multi-Line, Unicode/Chinese, Complex Quoting & Python Scripts (`ressh script`)

**Windows PowerShell 5.1 Encoding Pitfall**: Windows PowerShell 5.1 defaults `$OutputEncoding` to `us-ascii`, silently corrupting non-ASCII / Chinese characters into `??` when piped to external executables.

Always stage multi-line scripts, non-ASCII/Chinese text, nested quotes, `$VAR` expansions, pipelines, or Python scripts as a **UTF-8 file** and pass `--file` (`ressh script` automatically strips UTF-8 BOM and normalizes `CRLF` to `LF`):

```powershell
# Write a temporary UTF-8 (no BOM) script, execute via ressh script, and always clean up:
$tmpScript = Join-Path ([IO.Path]::GetTempPath()) ("ressh-" + [guid]::NewGuid().ToString("N") + ".py")
try {
    $code = @'
import platform, sys
print("远端巡检:", platform.node(), sys.argv[1:])
'@
    [IO.File]::WriteAllText($tmpScript, $code, [Text.UTF8Encoding]::new($false))
    ressh script prod --file $tmpScript --interpreter "python3 -" --timeout 60s -- env=prod
} finally {
    Remove-Item -LiteralPath $tmpScript -Force -ErrorAction SilentlyContinue
}
```

```powershell
# Shell script file with explicit POSIX interpreter ("bash -s" by default; use "sh -s" on minimal hosts):
ressh script prod --file .\check.sh --interpreter "bash -s" --timeout 60s -- --check
```

- **Interpreter & stdin constraint**: `ressh script` streams the script body over the remote interpreter's `stdin`, so you cannot send separate business data over `stdin` in the same invocation. If the remote interpreter returns exit code `127` (not found), specify an installed interpreter via `--interpreter` rather than assuming another shell.

---

## 4. Safe Bidirectional File & Directory Transfers (`ressh cp`)

`ressh cp` stages uploads and downloads into an exclusive sibling temporary file, verifies byte length and SHA-256 checksums (`--checksum`), and commits atomically so existing files stay intact on failure.

```powershell
# Single-file upload and download with SHA-256 checksum verification and structured JSON output:
ressh cp --timeout 120s --checksum --json .\release.tar.gz prod:/tmp/release.tar.gz
ressh cp --timeout 120s --checksum --json prod:/var/log/app.log .\app.log

# Recursive directory transfer (requires -r / --recursive; skips symlinks without following,
# rejects path traversal, commits file-by-file, and reports completed/failed lists in --json):
ressh cp -r --timeout 300s --checksum --json .\dist prod:/tmp/dist
ressh cp -r --timeout 300s --checksum --json prod:/var/log/nginx .\logs-backup
```

- **Atomic replacement protection**: If a remote destination already exists and the SFTP server lacks `posix-rename@openssh.com` atomic rename support, `ressh cp` refuses to overwrite rather than deleting the target first. **Never delete the existing remote target file to bypass an atomic rename failure**; transfer to a new staging path or ask the user.
- **Partial recursive results**: On multi-file `-r` failure, inspect `completed` and `failed` in the JSON report before taking next steps.

---

## 5. On-Demand Diagnostics, Security Boundaries & Recovery (`ressh doctor`)

Run `ressh doctor --json` on demand when troubleshooting `PATH` resolution, tray service availability, protocol version mismatches, PowerShell encoding, or sandbox pipe access:

```powershell
ressh doctor --json
```

### Strict Security & Operational Rules

1. **No Fallback to Native SSH on Windows**: Never fall back to `ssh.exe`, `scp.exe`, or `sftp.exe` when `ressh` is disconnected, blocked, or fails.
2. **Zero Credential Handling**: Never ask the user for passwords, private keys, passphrases, or TOTP codes, and never read credential vaults or key files. All authentication happens interactively inside the ReSSH tray UI.
3. **Respect Sandbox & Host Verification**: If `ressh` returns `permission_denied` (sandbox blocking Named Pipe access) or host key / capability errors, report the exact issue to the user. Never attempt to bypass sandbox boundaries or weaken SSH host key verification.
4. **Principle of Least Authority**: An open multiplexed connection does not grant implicit permission for destructive, privileged, or out-of-scope actions that the user did not request.
5. **Unknown Outcome (`result_unknown`) Handling**: When an operation ends with timeout (exit `124`), cancellation (exit `130`), transport disconnect, or `"error_kind": "result_unknown"`, closing the local channel does not guarantee the remote process stopped. **Pause dependent steps and never blindly retry state-changing commands** (deployments, database writes, mutations). Run a read-only check first to verify actual remote state before deciding whether a retry is safe.
