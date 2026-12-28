---
name: ssh-continue
description: >-
  在 Windows 上通过 sshc 复用 SSH Continue 托盘已认证的 SSH 长连接执行远端命令与 SFTP 传输。
  当在 Windows 环境下需要通过 SSH 访问远程主机、上传/下载文件或检查已放行 SSH 主机时激活，
  避免直接调用系统 ssh.exe 在 pwsh -NoProfile 下绕过复用并卡在密码输入。
---

# SSH Continue（Windows 复用指南）

Windows 原生 `Win32-OpenSSH` 不支持 `ControlMaster`，且 AI 调用 `pwsh -NoProfile` 不会加载 `$PROFILE`。
因此 Windows 下统一通过轻量命令 `sshc` 连接托盘程序 `ssh-continue.exe` 暴露的本机 Named Pipe 复用通道（macOS/Linux 仍直接使用原生 `ssh`）。

## 标准步骤

1. **先确认已放行主机**：
   ```powershell
   sshc ls
   sshc status <host>
   ```
   - 退出码 `0` 表示该主机已在托盘连接就绪，可直接复用。
   - 若返回非 `0` 或提示无法连接本地管道：**立即停止，不要尝试原生 `ssh.exe`，严禁向用户索要密码或尝试明文传密码**，直接提示用户在托盘里打开 `<host>` 的连接开关后重试。

2. **执行远端命令**（自动流式返回 stdout/stderr 与精确退出码）：
   ```powershell
   sshc exec <host> -- "uname -a"
   sshc exec <host> -- "systemctl status nginx --no-pager"
   ```

3. **传输文件（SFTP over 复用通道）**：
   ```powershell
   # 上传本地文件到远端
   sshc cp .\local.conf <host>:/tmp/local.conf

   # 从远端下载文件到本地
   sshc cp <host>:/var/log/app.log .\app.log
   ```

## 约束

- 始终优先用 `sshc exec <host> -- ...` 形式，避免主机名与子命令（如 `ls`、`status`、`cp`）重名。
- 凭据仅由用户在托盘内手动认证或托管于系统凭据库，AI 永不读取、索要或传递明文密码。
