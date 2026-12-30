<div align="center">

<img src="resources/icon.png" alt="ReSSH 常连" width="84" />

# ReSSH · 常连

**一次认证，处处复用。** · *Connect once. Reuse everywhere.*

跨平台菜单栏 / 系统托盘 SSH 连接复用管理工具<br />
纯 Go 原生 GPU UI（无 CGO、无 WebView），一次完成密码、私钥、2FA/TOTP、FIDO2 或 SSO 认证后，<br />
本机终端、脚本与 AI Coding Agent 即可毫秒级无感复用活跃长连接。

[![CI](https://github.com/duty9527/ReSSH/actions/workflows/ci.yml/badge.svg)](https://github.com/duty9527/ReSSH/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/duty9527/ReSSH?include_prereleases&label=Release&color=10b981)](https://github.com/duty9527/ReSSH/releases)
![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-0f172a)
![Go](https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go&logoColor=white)
[![License](https://img.shields.io/badge/License-MIT-34d399)](LICENSE)

[演示视频](#演示视频) · [快速安装](#快速安装) · [核心特性](#核心特性) · [架构概览](#架构概览) · [Windows 与 AI Agent](#windows-与-ai-agent-集成ressh) · [安全边界](#安全边界) · [从源码构建](#从源码构建)

</div>

---

## 演示视频

<p align="center">
  <a href="docs/ressh-ai-agent-promo.mp4">
    <img src="docs/ressh-promo-cover.jpg" alt="ReSSH 常连宣传演示视频（1080p · 62s）" width="860" />
  </a>
  <br />
  <sub>点击封面观看完整演示（1080p · 30fps · 62s · 1.9 MB）· <a href="docs/ressh-ai-agent-promo.mp4">打开 MP4 视频</a></sub>
</p>

---

## 为什么选择 ReSSH（常连）

- **一次交互认证，全机无感复用**：在托盘完成密码、私钥口令、TOTP 动态码、FIDO2 触碰或 SSO 浏览器登录后，后续任意终端、脚本与自动化工具均可直接复用活跃连接，告别反复输密。
- **专治 Windows AI Agent SSH 断层**：Windows 下 AI Coding Agent 常以 `-NoProfile` 启动命令，原生 `ssh.exe` 不支持复用且容易卡死在认证提示。ReSSH 通过纯 Go 多路复用引擎 + 本地隔离 Named Pipe + `ressh` CLI 与 7 大 Agent 单一源托管，让 AI 安全、毫秒级地执行命令、运行中文脚本与校验传输文件。
- **原生轻量、开箱即用**：基于纯 Go [MyGo](https://github.com/egoist/mygo) 原生 GPU UI 构建，无 Electron / WebView 内存负担；中文系统显示 **常连**，英文及其他语言系统显示 **ReSSH**。

---

## 快速安装

前往 [GitHub Releases](https://github.com/duty9527/ReSSH/releases) 下载对应平台与架构的安装包（每次发版均附带 `SHA256SUMS.txt` 校验文件）：

| 平台与架构 | 安装包 | 说明 |
| :--- | :--- | :--- |
| **macOS (Apple Silicon / arm64)** | `ReSSH-<version>-macOS-arm64.dmg` / `.pkg` | 默认使用原生 OpenSSH `ControlMaster` 后端 |
| **macOS (Intel / amd64)** | `ReSSH-<version>-macOS-amd64.dmg` / `.pkg` | 默认使用原生 OpenSSH `ControlMaster` 后端 |
| **Windows (x64 / amd64)** | `ReSSH-<version>-Windows-amd64-Setup.exe` | 内置 `gomux` 复用服务与 `bin\ressh.exe` CLI |
| **Windows (ARM64 / arm64)** | `ReSSH-<version>-Windows-arm64-Setup.exe` | 原生 ARM64 托盘与 CLI，无需仿真层 |

> **安装说明**：Windows 安装程序会在安装/升级前自动检测并结束运行中的 `ReSSH.exe` / `ressh.exe`；命令行工具独立安装至 `%LOCALAPPDATA%\Programs\ReSSH\bin\ressh.exe`，并仅将 `bin` 目录写入用户 `PATH`。安装包统一采用英文命名，运行界面自动跟随系统语言。

---

## 核心特性

- **全场景认证矩阵**
  - 系统 `ssh-agent`（Unix `SSH_AUTH_SOCK` / Windows `\\.\pipe\openssh-ssh-agent`）
  - 未加密与加密私钥（`ed25519` / `ecdsa` / `rsa` 等，支持口令弹窗与凭据库保存）
  - 密码认证与多轮 `keyboard-interactive`（PAM / Duo / 2FA 动态问答）
  - **RFC 6238 TOTP 自动填充**：支持绑定 Base32 密钥或 `otpauth://totp/...` 链接，认证挑战到来时自动计算并填入 6 位验证码
  - **SSO / OIDC 与硬件密钥提示**：自动捕获登录 URL 并提供一键打开；支持 FIDO2 / YubiKey 触碰非阻塞通知
  - **严格 `known_hosts` 指纹校验**：未知主机弹窗核验算法与 SHA-256 指纹，指纹变更立即阻断以防 MITM
- **7 大 SSH 客户端一键导入**
  - 在「首次配置向导」或「设置」中自动扫描并按软件分组导入 **Xshell、MobaXterm、PuTTY、FinalShell、Tabby、WindTerm、SecureCRT** 的主机配置，同时支持手动导入 OpenSSH 配置文件。
  - 仅导入主机连接元数据（别名、地址、端口、用户、密钥/跳板等），**绝不读取或提取外部软件保存的密码**。
- **双轨引导与流畅日常管理**
  - 内置 **配置向导**、**使用指南** 与 **帮助目录**，上手零门槛。
  - **macOS / Linux 一键开启 SSH 复用**：自动检测 `~/.ssh/config` 全局复用配置，未开启时可一键安全追加带起止标记的 `Host *` 配置块（`ControlMaster auto` / `ControlPath ~/.ssh/cm/%C` / `ControlPersist 10m`），不改动已有主机项且支持随时一键移除。
  - **无损配置托管与热更新**：纯 Go 解析 `~/.ssh/config`（支持 `Include`、通配符、`!negation`、多跳 `ProxyJump`、`ProxyCommand`）并监听变更热刷新；托盘新建/编辑的主机统一写入 `~/.ssh/config.d/ssh-continue.conf`，自动识别本机主流终端（Ghostty / iTerm2 / WezTerm / kitty / Alacritty / Warp / 系统终端 / Windows Terminal / PowerShell 7 等），并在系统休眠唤醒与网络恢复后自动重检连接。
- **Windows AI Agent 单一源无损配置**
  - 自动发现并托管 **Codex、Claude Code、Antigravity、Cursor、WorkBuddy AI、TRAE、Qoder** 7 大 AI 工具的用户级 Rule 与 Skill，支持运行状态检测、冲突保护、一键配置/更新/恢复与一键重启。

---

## 架构概览

`ReSSH` 根据不同操作系统的原生 SSH 生态采用双后端架构（可通过 `SSH_CONTINUE_BACKEND=openssh|gomux` 显式切换）：

| 维度 | macOS / Linux（默认 `openssh` 后端） | Windows + PowerShell 7（默认 `gomux` 后端） |
| :--- | :--- | :--- |
| **复用机制** | 原生 OpenSSH `ControlMaster`（`ssh -MN` 托管子进程 + `ssh -O check/exit`） | 纯 Go `golang.org/x/crypto/ssh` 多路复用长连接 + 本地 Named Pipe IPC v2 |
| **控制通道** | `~/.ssh/cm/sc-<16hex>`（`0700` 目录，路径 `< 104` 字节）或遵循用户 `ControlPath` | `\\.\pipe\ssh-continue-<user>`（仅限当前用户 SID 访问）或 Unix Socket（`0700`/`0600`） |
| **终端与工具复用** | 任意终端直接执行原生 `ssh` / `scp` / `sftp` / `git` 自动复用 | 通过轻量 CLI `ressh` 毫秒开通道执行命令、脚本与校验传输；可选 PS7 `ssh` 透明包装 |
| **认证弹窗桥接** | 自执行 `SSH_ASKPASS` 本地临时 Unix Socket + 32 字节一次性令牌 | Go SSH 握手回调直连托盘原生认证弹窗 |

---

## Windows 与 AI Agent 集成（`ressh`）

### 1. 常用 CLI 工作流

在 Windows（或启用 `gomux` 后端的环境）中，`ressh` 直接在已认证的多路复用连接上打开新通道，毫秒级直达远端且全程无需重复认证：

```powershell
# 环境诊断（检查 CLI、PATH、协议兼容性、PowerShell 编码与 Agent 状态；不含凭据）
ressh doctor --json

# 查看当前活跃连接与严格校验目标就绪状态（0=就绪，1=未连接，2/3=冲突/歧义/不兼容）
ressh ls --json
ressh status --json prod-web

# 非交互单条远程命令（强制超时，防止意外进入交互 Shell）
ressh exec --non-interactive --timeout 30s prod-web -- "uname -a"
ressh exec --non-interactive --timeout 30s prod-web --command "systemctl status nginx --no-pager"

# 中文、多行或 Python 脚本：首选 UTF-8 文件模式，避免 PS 5.1 默认 ASCII 管道乱码
ressh script prod-web --file .\check.sh --timeout 60s -- env=prod
ressh script prod-web --file .\inspect.py --interpreter "python3 -" --timeout 60s

# 安全双向文件与目录传输（独占临时文件 + 长度/SHA-256 校验 + 原子提交；失败保留原件）
ressh cp --timeout 120s --checksum .\release.tar.gz prod-web:/tmp/release.tar.gz
ressh cp -r --timeout 300s .\dist prod-web:/tmp/dist
```

### 2. AI Agent 自动配置与 `ressh agent` CLI（推荐）

ReSSH 使用嵌入单一内容源（[skills/ressh/RULE.md](skills/ressh/RULE.md) 与 [skills/ressh/SKILL.md](skills/ressh/SKILL.md)，版本独立追踪）同步驱动托盘 GUI 与 CLI，统一管理 **Codex、Claude Code、Antigravity、Cursor、WorkBuddy AI、TRAE、Qoder** 的用户级规则与技能：

- **无损边界与指纹校验**：共享 Markdown（`AGENTS.md` / `CLAUDE.md` / `GEMINI.md` / `user_rules.md`）使用 `<!-- ressh:begin -->` … `<!-- ressh:end -->` 与 SHA-256 托管指纹，完整保留 UTF-8 BOM、CRLF/LF 与用户自定义内容；独立规则（`ressh.mdc` / `ressh.md`）与 `SKILL.md` 均受冲突保护，用户手改或同名非托管文件标记为 `conflict`，绝不覆盖误删。
- **平滑迁移与事务回滚**：自动识别并清理历史 `ssh-continue` 托管块与旧 Skill；写入或校验失败时通过内存快照完整回滚，不留 `.bak` 残留。

```powershell
ressh agent list --json              # 查看所有支持 Agent 的检测与配置概览
ressh agent status --all             # 查看 Rule/Skill 版本、路径、冲突原因与重启需求
ressh agent install --dry-run --all  # 干跑预览即将写入或迁移的文件
ressh agent install --all            # 一键配置所有已检测到的 Agent（可指定 cursor codex）
ressh agent update --all             # 升级待更新或待迁移的 Agent 配置
ressh agent uninstall --all          # 无损移除托管内容（保留用户原有规则）
ressh agent rule --format cursor     # 预览标准/指定格式规则正文（或 ressh agent skill）
ressh agent doctor --json            # 运行完整 Agent 与运行环境诊断
```

<details>
<summary><strong>展开查看：PowerShell 5.1 管道编码、目标选择边界与 PowerShell 7 透明包装</strong></summary>

#### PowerShell 5.1 局部 UTF-8 管道示例

确需在 Windows PowerShell 5.1 经管道传入中文时，仅在当前调用局部设置 UTF-8 并立即恢复：

```powershell
$prev = $OutputEncoding
try {
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    "echo '你好'" | ressh script prod-web --timeout 30s
} finally {
    $OutputEncoding = $prev
}
```

#### 目标选择、编码、并发与能力边界

- **严格目标匹配与零静默忽略**：先精确匹配别名，再校验 `-l`、`-p`、`-J`/`--proxy-jump`、`-4`/`-6` 及支持的 `-o` 选项；别名冲突不会改搜其他会话，地址回退仅在唯一匹配时执行，多匹配仅返回候选别名且零执行。不支持的参数直接报错拒绝，绝不静默忽略。
- **Shell 与编码边界**：`ressh exec` 透传二进制 stdin，非 POSIX 远端（如 Windows PowerShell / `cmd.exe`）请使用 `--command "<raw>"`；`ressh script` 自动去除 UTF-8 BOM 并转 LF，远端缺少解释器时返回 `127` 并提示显式指定 `--interpreter`。
- **超时与并发保护**：每条主连接内置并发上限与可取消 FIFO 队列；超时（`124`）、取消（`130`）或提交响应丢失（`result_unknown`）时不自动重试状态变更操作，需先只读核验远端状态。
- **后续排期范围（P2）**：端口转发（`-L`/`-R`/`-D`）、文件进度与断点续传、Git/rsync 透明适配属后续规划，需要时请直接使用原生 `ssh.exe`。

#### PowerShell 7 透明 `ssh` 包装（可选，适合人工交互终端）

可在托盘「设置 -> PS7」一键配置，或通过命令行管理当前用户的 `$PROFILE`：

```powershell
ressh ps7-shim       # 预览将注入的 PowerShell 包装函数
ressh ps7-install    # 幂等写入/更新 $PROFILE（保留用户原有配置）
ressh ps7-uninstall  # 干净移除包装块
```

安装后在 PowerShell 7 执行 `ssh <host> <cmd>`：原生专用参数（`-L`/`-R`/`-D`/`-N`/`-W`/`-O`/`-G`/`-V` 等）自动透传给原生 `ssh.exe`；兼容命令经 `ressh status` 校验就绪且唯一匹配后走 `ressh exec`，目标冲突、歧义或执行失败时**绝不自动回退 `ssh.exe` 重跑**。

</details>

---

## 安全边界

1. **凭据零明文落盘**：密码、私钥口令与 TOTP 密钥全部托管于系统原生机密库（macOS Keychain / Windows Credential Manager / Linux Secret Service，服务标识 `io.sshcontinue.app`）；本地仅保存 `0600` 权限的无密存在性索引，避免频繁触发系统授权弹窗。
2. **本地 IPC 严格权限隔离**：Windows Named Pipe 使用显式 SDDL `D:P(A;;GA;;;<当前用户 SID>)`，拒绝同机其他账户读写；Unix Socket 与 `SSH_ASKPASS` 回调桥创建于 `0700` 私有目录并强制 `0600` 权限，每次连接额外校验一次性 32 字节密码学随机令牌。
3. **防主机欺骗、防注入与防误重试**：双后端均严格校验 `known_hosts`，指纹变更即拒绝连接；终端启动器过滤控制字符与选项注入；AI 规则与 CLI 明确约束未连接或失败时绝不静默回退原生 `ssh.exe`，也不在结果未知时盲目重试写入操作。

---

## 从源码构建

需要 **Go 1.27+**（使用 `mise` 时请确保 `shims` 在 `PATH` 中）：

```bash
# 运行全部单元测试（含竞态检测与无头原生 UI 测试）
make test

# 交叉编译 macOS (arm64) 与 Windows (amd64) 二进制
make build

# 分别打包 macOS (arm64 / amd64) 与 Windows (arm64 / amd64) 安装包
make package-mac-all     # 输出 build/darwin-{arm64,amd64}/ReSSH-<ver>-macOS-{arch}.{dmg,pkg}
make package-win-all     # 输出 build/windows-{arm64,amd64}/ReSSH-<ver>-Windows-{arch}-Setup.exe

# 一键打包全部 4 个平台架构
make package-all

# 本地开发模式（MyGo 热重载）
make dev
```

<details>
<summary><strong>可选环境变量与单架构打包目标</strong></summary>

- **单架构打包**：`make package-mac-arm64`、`make package-mac-amd64`、`make package-mac-universal`、`make package-win-arm64`、`make package-win-amd64`
- **`SSH_CONTINUE_BACKEND`**：强制指定后端（`openssh` 或 `gomux`）
- **`SSH_CONTINUE_ENDPOINT`**：覆盖 `gomux` 本地 IPC 监听地址（默认 Windows 为 `\\.\pipe\ssh-continue-<user>`，Unix 为用户运行时目录下的 `ipc.sock`）

</details>

---

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
