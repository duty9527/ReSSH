package ipc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const skillDirName = "ssh-continue"

// AIRuleSnippet returns a concise rule block suitable for AGENTS.md, GEMINI.md,
// CLAUDE.md, or Cursor Rules on Windows so AI coding agents use `sshc` directly
// instead of relying on PowerShell $PROFILE or hitting interactive password prompts.
func AIRuleSnippet() string {
	return strings.TrimSpace(`
## Windows SSH 连接复用（ssh-continue）

- Windows 环境下执行 SSH 远端命令或文件传输时，**不要**直接调用系统 `+"`ssh.exe`"+`（AI 执行 `+"`pwsh -NoProfile`"+` 不会加载 `+"`$PROFILE`"+`，容易卡在密码输入），改用 `+"`sshc`"+` 复用托盘中已认证的长连接：
  - `+"`sshc ls`"+`：查看用户已在托盘中连接放行的主机列表
  - `+"`sshc status <host>`"+`：检查目标主机是否已连接（退出码 `+"`0`"+` 表示已就绪）
  - `+"`sshc exec <host> -- <cmd>`"+`：在复用通道上执行远端命令（透传 stdout/stderr 与退出码）
  - `+"`sshc cp <src> <dst>`"+`：通过 SFTP 传输文件（如 `+"`sshc cp .\\a.txt host:/tmp/a.txt`"+`）
- 若 `+"`sshc status <host>`"+` 返回非 `+"`0`"+`（未连接）或本地服务未启动，**严禁向用户索要密码或尝试明文传密码**，直接提示用户「请在系统托盘打开 `+"`<host>`"+` 的连接开关后再继续」。
`) + "\n"
}

// AISkillContent returns a standard SKILL.md document compatible with AI coding
// agents (Antigravity, Claude Code, Codex, Cursor, etc.).
func AISkillContent() string {
	return strings.TrimSpace(`
---
name: ssh-continue
description: >-
  在 Windows 上通过 sshc 复用 SSH Continue 托盘已认证的 SSH 长连接执行远端命令与 SFTP 传输。
  当在 Windows 环境下需要通过 SSH 访问远程主机、上传/下载文件或检查已放行 SSH 主机时激活，
  避免直接调用系统 ssh.exe 在 pwsh -NoProfile 下绕过复用并卡在密码输入。
---

# SSH Continue（Windows 复用指南）

Windows 原生 `+"`Win32-OpenSSH`"+` 不支持 `+"`ControlMaster`"+`，且 AI 调用 `+"`pwsh -NoProfile`"+` 不会加载 `+"`$PROFILE`"+`。
因此 Windows 下统一通过轻量命令 `+"`sshc`"+` 连接托盘程序 `+"`ssh-continue.exe`"+` 暴露的本机 Named Pipe 复用通道（macOS/Linux 仍直接使用原生 `+"`ssh`"+`）。

## 标准步骤

1. **先确认已放行主机**：
   `+"```powershell"+`
   sshc ls
   sshc status <host>
   `+"```"+`
   - 退出码 `+"`0`"+` 表示该主机已在托盘连接就绪，可直接复用。
   - 若返回非 `+"`0`"+` 或提示无法连接本地管道：**立即停止，不要尝试原生 `+"`ssh.exe`"+`，严禁向用户索要密码或尝试明文传密码**，直接提示用户在托盘里打开 `+"`<host>`"+` 的连接开关后重试。

2. **执行远端命令**（自动流式返回 stdout/stderr 与精确退出码）：
   `+"```powershell"+`
   sshc exec <host> -- "uname -a"
   sshc exec <host> -- "systemctl status nginx --no-pager"
   `+"```"+`

3. **传输文件（SFTP over 复用通道）**：
   `+"```powershell"+`
   # 上传本地文件到远端
   sshc cp .\local.conf <host>:/tmp/local.conf

   # 从远端下载文件到本地
   sshc cp <host>:/var/log/app.log .\app.log
   `+"```"+`

## 约束

- 始终优先用 `+"`sshc exec <host> -- ...`"+` 形式，避免主机名与子命令（如 `+"`ls`"+`、`+"`status`"+`、`+"`cp`"+`）重名。
- 凭据仅由用户在托盘内手动认证或托管于系统凭据库，AI 永不读取、索要或传递明文密码。
`) + "\n"
}

// DefaultAISkillDirs returns existing standard AI agent skill roots under the user's
// home directory. If none exist yet, it falls back to ~/.agents/skills.
func DefaultAISkillDirs() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return nil, errors.New("cannot determine user home directory")
	}

	candidates := []struct {
		parent string
		skills string
	}{
		{filepath.Join(home, ".agents"), filepath.Join(home, ".agents", "skills")},
		{filepath.Join(home, ".gemini", "config"), filepath.Join(home, ".gemini", "config", "skills")},
		{filepath.Join(home, ".claude"), filepath.Join(home, ".claude", "skills")},
		{filepath.Join(home, ".codex"), filepath.Join(home, ".codex", "skills")},
		{filepath.Join(home, ".cursor"), filepath.Join(home, ".cursor", "skills")},
	}

	var found []string
	for _, c := range candidates {
		if info, statErr := os.Stat(c.parent); statErr == nil && info.IsDir() {
			found = append(found, c.skills)
		}
	}
	if len(found) == 0 {
		found = append(found, filepath.Join(home, ".agents", "skills"))
	}
	return found, nil
}

// InstallAISkill writes <dir>/ssh-continue/SKILL.md into each skill root directory.
// When dirs is empty, DefaultAISkillDirs() is used. Existing unrelated files are untouched.
func InstallAISkill(dirs []string, dryRun bool) ([]string, error) {
	targets, err := resolveSkillRoots(dirs)
	if err != nil {
		return nil, err
	}

	content := []byte(AISkillContent())
	installed := make([]string, 0, len(targets))
	for _, root := range targets {
		skillDir := filepath.Join(root, skillDirName)
		skillFile := filepath.Join(skillDir, "SKILL.md")
		if !dryRun {
			if err := os.MkdirAll(skillDir, 0o755); err != nil {
				return installed, fmt.Errorf("create skill dir %s: %w", skillDir, err)
			}
			if err := os.WriteFile(skillFile, content, 0o644); err != nil {
				return installed, fmt.Errorf("write skill %s: %w", skillFile, err)
			}
		}
		installed = append(installed, skillFile)
	}
	return installed, nil
}

// UninstallAISkill removes <dir>/ssh-continue/SKILL.md (and the ssh-continue dir if empty).
func UninstallAISkill(dirs []string) ([]string, error) {
	targets, err := resolveSkillRoots(dirs)
	if err != nil {
		return nil, err
	}

	var removed []string
	for _, root := range targets {
		skillDir := filepath.Join(root, skillDirName)
		skillFile := filepath.Join(skillDir, "SKILL.md")
		if _, statErr := os.Stat(skillFile); statErr != nil {
			if os.IsNotExist(statErr) {
				continue
			}
			return removed, fmt.Errorf("stat skill %s: %w", skillFile, statErr)
		}
		if err := os.Remove(skillFile); err != nil {
			return removed, fmt.Errorf("remove skill %s: %w", skillFile, err)
		}
		// Remove directory only if empty so user files (if any) are never lost.
		_ = os.Remove(skillDir)
		removed = append(removed, skillFile)
	}
	return removed, nil
}

func resolveSkillRoots(dirs []string) ([]string, error) {
	if len(dirs) == 0 {
		return DefaultAISkillDirs()
	}
	seen := make(map[string]struct{}, len(dirs))
	out := make([]string, 0, len(dirs))
	for _, raw := range dirs {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		clean := filepath.Clean(d)
		if _, dup := seen[clean]; dup {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	if len(out) == 0 {
		return nil, errors.New("no valid skill directory specified")
	}
	return out, nil
}
