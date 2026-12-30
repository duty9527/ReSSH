## ReSSH

When running SSH commands or transferring files from Windows:
- Use `ressh` to reuse authenticated SSH connections.
- Load the `ressh` skill when available.
- Verify the target with `ressh status --json <alias>` before executing remote operations. Proceed only when the target is uniquely matched and ready.
- Use `ressh exec` for commands, `ressh script` for scripts, and `ressh cp` for file transfers.
- Never fall back to native ssh, scp, or sftp when ReSSH is unavailable or fails.
- Never request, read, or pass plaintext credentials.
- Do not automatically retry state-changing operations when the remote execution result is unknown.
- If authentication is required, ask the user to connect through the ReSSH tray application.

On macOS and Linux, use native OpenSSH as usual.
