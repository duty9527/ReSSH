; Manage user PATH entry for $INSTDIR\bin so ressh.exe is directly available in
; PowerShell 7 (-NoProfile) and AI agents immediately after installation,
; without NSIS's 1024-char registry string truncation limit, and terminate any
; running ReSSH.exe / ressh.exe processes upfront before install or uninstall
; so file replacement never blocks or stalls 10s.
;
; UPGRADE & DATA PRESERVATION GUARANTEE:
; Neither customInit / customInstall (including in-place upgrades) nor
; customUnInstallBefore / customUnInstall deletes:
;   - %APPDATA%\ssh-continue (cred_index.json, vault.dpapi, settings.json)
;   - %USERPROFILE%\.ssh (SSH config, config.d\ssh-continue.conf, keys, known_hosts)
;   - Windows Credential Manager entries (io.sshcontinue.app/*, ssh-continue/*)
; Only the User PATH entry for $INSTDIR\bin is managed by this script.

!macro _resshKillRunning TAG
  Push $0
  Push $1
  Push $2
  StrCpy $2 "0"
  StrCpy $0 "$WINDIR\Sysnative\taskkill.exe"
  IfFileExists $0 _ressh_tk_ok_${TAG}
  StrCpy $0 "$SYSDIR\taskkill.exe"
  IfFileExists $0 _ressh_tk_ok_${TAG} _ressh_tk_ps_${TAG}
_ressh_tk_ok_${TAG}:
  nsExec::Exec '"$0" /F /T /IM "ReSSH.exe"'
  Pop $1
  StrCmp $1 "0" 0 +2
  StrCpy $2 "1"
  nsExec::Exec '"$0" /F /T /IM "ressh.exe"'
  Pop $1
  StrCmp $1 "0" 0 +2
  StrCpy $2 "1"
  StrCmp $2 "1" 0 _ressh_kill_done_${TAG}
  ; Brief wait for Windows kernel handle rundown to release .exe & Named Pipe locks.
  Sleep 350
  nsExec::Exec '"$0" /F /T /IM "ReSSH.exe"'
  Pop $1
  nsExec::Exec '"$0" /F /T /IM "ressh.exe"'
  Pop $1
  Sleep 150
  Goto _ressh_kill_done_${TAG}
_ressh_tk_ps_${TAG}:
  StrCpy $0 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists $0 _ressh_ps_kill_${TAG}
  StrCpy $0 "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists $0 _ressh_ps_kill_${TAG} _ressh_kill_done_${TAG}
_ressh_ps_kill_${TAG}:
  nsExec::Exec '"$0" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "if (Get-Process -Name ReSSH,ressh -ErrorAction SilentlyContinue) { Stop-Process -Name ReSSH,ressh -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 400 }"'
  Pop $1
_ressh_kill_done_${TAG}:
  ClearErrors
  Pop $2
  Pop $1
  Pop $0
!macroend

!macro _resshUpdateUserPath OP
  Push $0
  Push $1
  Push $2
  StrCpy $0 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists $0 _ressh_ps_ok_${OP}
  StrCpy $0 "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists $0 _ressh_ps_ok_${OP} _ressh_ps_done_${OP}
_ressh_ps_ok_${OP}:
  InitPluginsDir
  FileOpen $2 "$PLUGINSDIR\ressh-path.ps1" w
  FileWrite $2 "$$dir = [string]$$env:RESSH_BIN_DIR$\r$\n"
  FileWrite $2 "$$op  = [string]$$env:RESSH_PATH_OP$\r$\n"
  FileWrite $2 "if (-not $$dir) { exit 0 }$\r$\n"
  FileWrite $2 "$$norm = $$dir.Trim().TrimEnd([char]92)$\r$\n"
  FileWrite $2 "if (-not $$norm) { exit 0 }$\r$\n"
  FileWrite $2 "$$cur = [Environment]::GetEnvironmentVariable('Path', 'User')$\r$\n"
  FileWrite $2 "$$items = @()$\r$\n"
  FileWrite $2 "if ($$cur) { $$items = @($$cur -split ';' | Where-Object { $$_.Trim() -ne '' }) }$\r$\n"
  FileWrite $2 "$$kept = @()$\r$\n"
  FileWrite $2 "$$found = $$false$\r$\n"
  FileWrite $2 "foreach ($$it in $$items) {$\r$\n"
  FileWrite $2 "  if ($$it.Trim().TrimEnd([char]92).ToLowerInvariant() -eq $$norm.ToLowerInvariant()) {$\r$\n"
  FileWrite $2 "    $$found = $$true$\r$\n"
  FileWrite $2 "    if ($$op -eq 'add') { $$kept += $$it }$\r$\n"
  FileWrite $2 "  } else {$\r$\n"
  FileWrite $2 "    $$kept += $$it$\r$\n"
  FileWrite $2 "  }$\r$\n"
  FileWrite $2 "}$\r$\n"
  FileWrite $2 "if ($$op -eq 'add' -and -not $$found) {$\r$\n"
  FileWrite $2 "  $$kept += $$norm$\r$\n"
  FileWrite $2 "  [Environment]::SetEnvironmentVariable('Path', ($$kept -join ';'), 'User')$\r$\n"
  FileWrite $2 "} elseif ($$op -eq 'remove' -and $$found) {$\r$\n"
  FileWrite $2 "  [Environment]::SetEnvironmentVariable('Path', ($$kept -join ';'), 'User')$\r$\n"
  FileWrite $2 "}$\r$\n"
  FileClose $2
  System::Call 'Kernel32::SetEnvironmentVariable(t "RESSH_BIN_DIR", t "$INSTDIR\bin")'
  System::Call 'Kernel32::SetEnvironmentVariable(t "RESSH_PATH_OP", t "${OP}")'
  nsExec::Exec '"$0" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\ressh-path.ps1"'
  Pop $1
  System::Call 'Kernel32::SetEnvironmentVariable(t "RESSH_BIN_DIR", t "")'
  System::Call 'Kernel32::SetEnvironmentVariable(t "RESSH_PATH_OP", t "")'
_ressh_ps_done_${OP}:
  Pop $2
  Pop $1
  Pop $0
!macroend

!macro customInit
  !insertmacro _resshKillRunning "init"
!macroend

!macro customInstall
  !insertmacro _resshUpdateUserPath "add"
!macroend

!macro customUnConfirmLeave
  !insertmacro _resshKillRunning "unconfirm"
!macroend

!macro customUnInstallBefore
  !insertmacro _resshKillRunning "unbefore"
!macroend

!macro customUnInstall
  !insertmacro _resshUpdateUserPath "remove"
!macroend
