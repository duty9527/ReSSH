# ReSSH（常连）

> **一次认证，处处复用。** · *Connect once. Reuse everywhere.*

跨平台菜单栏 / 系统托盘 SSH 连接复用管理工具（中文系统显示 **常连**，英文及其他语言系统显示 **ReSSH**；基于纯 Go [MyGo](https://github.com/egoist/mygo) 原生 GPU UI 构建，无 CGO、无 WebView 依赖）。一次完成交互认证（密码、私钥口令、2FA/TOTP、FIDO2 触碰或 SSO 浏览器登录）后，系统内终端、脚本与 AI Coding Agent 即可无感复用活跃的长连接会话。

---

## 架构概览

`ReSSH` 针对不同操作系统的原生 SSH 生态采用双后端架构（可通过环境变量 `SSH_CONTINUE_BACKEND=openssh|gomux` 显式切换）：

| 维度 | macOS / Linux（默认 `openssh` 后端） | Windows + PowerShell 7（默认 `gomux` 后端） |
| :--- | :--- | :--- |
| **复用机制** | 原生 OpenSSH `ControlMaster`（`ssh -MN` 托管子进程 + `ssh -O check/exit`） | 纯 Go `golang.org/x/crypto/ssh` 多路复用长连接 + 本地 Named Pipe IPC |
| **控制通道** | `~/.ssh/cm/sc-<16hex>`（`0700` 目录，路径长度严格 `< 104` 字节，按 `user/host/port` 隔离）或遵循用户配置的 `ControlPath` | `\\.\pipe\ssh-continue-<user>`（Windows 仅限当前用户 SID 访问）或 Unix Socket（`0700`/`0600`） |
| **终端体验** | 任意终端（Terminal / iTerm2 / Warp / VS Code 等）执行原生 `ssh`/`scp`/`sftp`/`git` 自动复用（配合 `ControlMaster auto` 或一致 `ControlPath`） | 通过轻量 CLI `ressh`（安装于 `$INSTDIR\bin\ressh.exe`）执行远程命令与 SFTP 传输；可选一键注入 PowerShell 7 `$PROFILE` `ssh` 透明包装函数 |
| **交互认证桥接** | 自执行 `SSH_ASKPASS` 本地临时 Unix Socket + 随机 32 字节一次性令牌回调至托盘原生弹窗 | Go SSH 握手回调直连托盘原生认证弹窗 |

---

## 支持的认证与连接特性

- **SSH 配置解析**：纯 Go 解析 `~/.ssh/config`，支持 `Include`（相对/绝对路径、通配符与循环保护）、多模式 `Host`（`*`、`?`、`!negation`）、`HostName`、`User`、`Port`、`IdentityFile`、`ProxyJump`（多跳链式代理）、`ProxyCommand`、`ControlPath`，在 macOS/Linux 默认配置下可选结合 `ssh -G` 增强解析；监听 `~/.ssh` 文件变更自动热刷新。
- **全场景认证**：
  - 系统 `ssh-agent`（Unix `SSH_AUTH_SOCK` 及 Windows `\\.\pipe\openssh-ssh-agent`）
  - 未加密与加密私钥（`id_ed25519` / `id_ecdsa` / `id_rsa` 等，支持加密私钥口令弹窗与可选保存）
  - 密码认证与多轮 `keyboard-interactive`（PAM / Duo / 动态口令 / 2FA 问答）
  - **RFC 6238 TOTP 自动填充**：支持在「设置」中为主机绑定 Base32 密钥或 `otpauth://totp/...` 链接，挑战到来时自动计算 6 位动态验证码
  - **SSO / OIDC 与硬件密钥提示**：自动捕获认证标准错误流中的登录 URL 并在系统通知与主机行提供「打开链接」；支持 FIDO2 / YubiKey 触碰非阻塞通知
  - **严格 `known_hosts` 主机指纹校验**：首次连接未知主机弹出算法与 SHA256 指纹确认（信任后写入 `known_hosts`）；指纹变更时严格阻断连接以防范中间人攻击
- **SSH 复用检测与一键开启（macOS / Linux）**：自动通过 `ssh -G` 与配置解析检测 `~/.ssh/config` 是否已开启全局 `ControlPath` 复用；若未开启，在主面板与「设置 -> SSH 复用」提供一键开启，自动创建 `0700` 权限的 `~/.ssh/cm` 目录并在 `~/.ssh/config` 底部安全追加带起止标记的 `Host *` 复用配置（`ControlMaster auto`、`ControlPath ~/.ssh/cm/%C`、`ControlPersist 10m`），不覆盖你已有的任何主机配置，且支持随时一键移除。
- **主机管理与终端配置**：支持直接在托盘中新建、编辑与删除主机，持久化写入 `~/.ssh/config.d/ssh-continue.conf` 并在 `~/.ssh/config` 顶部幂等引入 `Include config.d/ssh-continue.conf`（不改动原有配置块），任意终端与 AI 均可直接复用短别名；「设置」中支持自动检测本机已安装终端（Ghostty / iTerm2 / WezTerm / kitty / Alacritty / Warp / 系统终端 / Windows Terminal / PowerShell 7 等）或手动填写自定义终端路径；持有活跃连接期间启用 `Power.KeepRunning`，系统休眠唤醒与网络恢复后自动重检连接状态。

---

## 构建与运行

需要 **Go 1.27+**（使用 `mise` 时请确保 `shims` 在 `PATH` 中）：

```bash
# 运行全部单元测试（含竞态检测与无头原生 UI 测试）
make test

# 同时交叉编译 macOS (darwin/arm64) 与 Windows (windows/amd64, CGO_ENABLED=0) 产物
make build

# 仅编译 macOS 托盘应用与 ressh CLI（输出至 bin/ressh-app 与 bin/ressh）
make build-mac

# 打包 macOS 安装包（Apple Silicon / Intel，中文系统自动本地化显示「常连」）
# 输出 build/darwin-arm64/ReSSH-<version>-macOS-arm64.{dmg,pkg} 与 build/darwin-amd64/ReSSH-<version>-macOS-amd64.{dmg,pkg}
make package-mac-arm64
make package-mac-amd64
make package-mac-all

# 仅编译 Windows 托盘应用与 ressh.exe CLI（输出至 bin/ressh-app.exe 与 bin/ressh.exe）
make build-win

# 打包 Windows 安装程序（输出 build/windows-{arm64,amd64}/ReSSH-<version>-Windows-{arm64,amd64}-Setup.exe）
make package-win-arm64
make package-win-amd64
make package-win-all

# 一键打包全部 4 个平台架构（macOS arm64/amd64 + Windows arm64/amd64）
make package-all

# 开发模式运行（MyGo 热重载）
make dev
```

### 可选环境变量

- `SSH_CONTINUE_BACKEND`：强制指定后端（`openssh` 或 `gomux`）。
- `SSH_CONTINUE_ENDPOINT`：覆盖 `gomux` 本地 IPC 监听地址（默认 Windows 为 `\\.\pipe\ssh-continue-<user>`，Unix 为用户运行时目录下的 `ipc.sock`）。

---

## Windows 与 PowerShell 集成（`ressh`）

在 Windows（或启用 `gomux` 后端的任意平台）上，`ressh`（默认安装于 `%LOCALAPPDATA%\Programs\ReSSH\bin\ressh.exe`）通过本地 IPC（协议 v2 能力协商）直接在已认证的多路复用 SSH 连接上打开新通道，毫秒级响应且无需重复输入密码或 2FA：

```powershell
# 环境诊断（检查 CLI、PATH、服务端协议兼容性、PowerShell 5.1/7 编码、Profile 与 AI Agent；不含凭据）
ressh doctor
ressh doctor --json

# 查看当前活跃的复用连接（支持 --json 输出稳定机器可读字段）
ressh ls
ressh ls --json

# 严格校验目标主机就绪状态（与 exec/script/cp/PS7 共享同一目标匹配规则；0=就绪，1=未连接，2/3=冲突/不匹配/歧义/版本不兼容）
ressh status prod-web
ressh status --json -l deploy -p 2222 prod-web

# 单条远程命令（--non-interactive 禁止意外进入交互 Shell；--timeout 覆盖排队、开通道与等待退出）
ressh exec --non-interactive --timeout 30s prod-web -- "uname -a"
ressh exec --non-interactive --timeout 30s prod-web --command "systemctl status nginx --no-pager"
ressh -l deploy -p 2222 10.0.1.10 -- systemctl status nginx

# 中文或复杂脚本：首选 UTF-8 文件模式（避免 Windows PowerShell 5.1 默认 US-ASCII 管道把中文变成问号）
ressh script prod-web --file .\check.sh --timeout 60s -- env=prod
ressh script prod-web --file .\inspect.py --interpreter "python3 -" --timeout 60s

# 确需在 PowerShell 5.1 经管道传入中文时，仅在当前调用局部设置 UTF-8 并立即恢复（勿全局改 Profile）
$prev = $OutputEncoding
try {
    $OutputEncoding = [System.Text.UTF8Encoding]::new($false)
    "echo '你好'" | ressh script prod-web --timeout 30s
} finally {
    $OutputEncoding = $prev
}

# 安全双向文件传输（同目录独占临时文件 + 长度/SHA-256 校验 + 原子提交；失败保留原件）
ressh cp --timeout 120s --checksum .\release.tar.gz prod-web:/tmp/release.tar.gz
ressh cp --timeout 120s --checksum prod-web:/var/log/app.log .\app.log

# 递归目录传输（需显式 -r/--recursive；默认不跟随符号链接、拒绝越界路径、逐文件提交并报告部分完成清单）
ressh cp -r --timeout 300s .\dist prod-web:/tmp/dist
ressh cp -r --timeout 300s prod-web:/var/log/app .\logs-backup
```

### 目标选择、编码、并发与兼容边界

- **严格目标匹配与零静默忽略**：优先为每个账号、端口和跳板路径保存独立别名。先精确匹配别名再校验显式 `-l`、`-p`、`-J`/`--proxy-jump`、`-4`/`-6` 及支持的 `-o` 选项；别名冲突不会改搜其他会话，地址回退仅在唯一匹配时执行，多匹配仅返回候选别名且零执行。不支持的参数（如 `-C`、`-A` 及无法在已建连接上临时生效的 `-o` 选项）直接报错拒绝，绝不静默忽略。混合版本（旧 CLI 配新服务或新 CLI 配旧服务）无法兑现约束时明确拒绝并提示升级。
- **Shell 与编码边界**：
  - `ressh exec` 透传二进制 stdin（不做 BOM/CRLF 转换），多参数模式使用 POSIX 单引号转义；若远端默认 Shell 为 Windows PowerShell 或 `cmd.exe` 等非 POSIX Shell，请使用 `--command "<raw>"` 原文直传。
  - `ressh script` 自动去除 UTF-8 BOM 并将 CRLF 转为 LF；脚本正文占用远端解释器 stdin，不能同时用同一 stdin 传业务数据；远端缺少 `bash`/`python3` 时返回退出码 `127` 并提示显式指定 `--interpreter`，不擅自改用其他 Shell。
- **超时、取消与并发**：每条主连接内置并发上限与可取消 FIFO 排队队列；通道配额被拒（如 `MaxSessions`）或策略拒绝时保留健康主连接，仅确认传输断开时移除对应实例。支持带外取消防止大输入反压阻塞。发生超时（`124`）、取消（`130`）或提交响应丢失（`result_unknown`）时不自动重试写入操作，请先核对远端状态。
- **后续排期范围（P2，当前未声明替代原生 OpenSSH）**：端口转发（`-L`/`-R`/`-D`）、文件进度与断点续传、Git/rsync 透明适配及远端非 POSIX 专用转义属后续 P2 范围，需要时请直接使用原生 `ssh.exe`。

### Windows Agent 自动检测、一键配置与 `ressh agent` CLI（推荐）

AI Coding Agent 在 Windows 上执行命令常以 `pwsh -NoProfile` 或 `powershell.exe -NoProfile` 启动（不会加载 `$PROFILE` 中的 `ssh` 包装函数，而直接调用系统 `ssh.exe` 会绕过复用并卡在密码输入）。ReSSH 采用单一嵌入内容源（[skills/ressh/RULE.md](skills/ressh/RULE.md) 与 [skills/ressh/SKILL.md](skills/ressh/SKILL.md)，版本独立追踪），统一驱动托盘 GUI 与 `ressh agent` CLI：

- **7 大主流 AI Agent 用户级无损托管**：自动检测本机 **Codex**（`~/.codex`）、**Claude Code**（`~/.claude`）、**Antigravity**（`~/.gemini` / `~/.agents`）、**Cursor**（`~/.cursor`）、**WorkBuddy AI**（`~/.workbuddy` / `~/.codebuddy`）、**TRAE**（`~/.trae` / `~/.trae-cn`）与 **Qoder**（`$QODER_CONFIG_DIR` / `~/.qoder`）。
- **版本指纹、冲突保护与事务性迁移**：
  - 共享 Markdown 规则文件（`AGENTS.md` / `CLAUDE.md` / `GEMINI.md` / `user_rules.md`）使用 `<!-- ressh:begin -->` … `<!-- ressh:end -->` 边界与 `<!-- ressh:managed version=... sha256=... -->` 指纹，完整保留原文件 UTF-8 BOM、CRLF/LF 换行及用户自定义内容。
  - 独立规则文件（`rules/ressh.mdc` / `rules/ressh.md` / `user_rules/ressh.md`）与 `skills/ressh/SKILL.md` 均带托管指纹；检测到用户手改或同名非托管文件时标记 `conflict`（绝不覆盖、绝不误删）。
  - 自动识别并无缝迁移清理旧版 `ssh-continue` 托管块与 `skills/ssh-continue/SKILL.md`；任何写入或验证异常均通过内存快照完整回滚（不留 `.bak` 备份）。
- **环境检测**：实时检查 `CLI`（`ressh.exe`）、`PATH`（确保 `-NoProfile` 可直接调用 `ressh`）、`复用服务`（本地 Named Pipe 在线与协议兼容性状态）与 `PS7`（`$PROFILE` 脚本配置/待更新状态）。

可通过 `ressh agent` 子命令查询、预览、干跑、安装、更新、卸载或诊断所有 Agent 配置：

```powershell
# 查看所有支持 Agent 的检测状态与配置概览（支持 --json）
ressh agent list
ressh agent list --json

# 查看指定或全部 Agent 的 Rule / Skill 版本、路径、冲突原因与重启需求
ressh agent status --all
ressh agent status --json cursor claude

# 干跑预览或执行安装/迁移（自动跳过未安装 Agent，或显式指定 Agent ID）
ressh agent install --dry-run --all
ressh agent install --all
ressh agent install cursor codex

# 更新已配置或待迁移的 Agent
ressh agent update --all

# 无损卸载托管的 Skill 与 Rule（保留用户原有内容、UTF-8 BOM 与 CRLF/LF）
ressh agent uninstall --all

# 预览各格式规则模板与标准 SKILL.md（兼容旧命令 ai-rule / ai-skill / ai-install / ai-uninstall）
ressh agent rule --format raw
ressh agent rule --format cursor
ressh agent skill

# 运行完整 Agent + 运行时环境诊断
ressh agent doctor
ressh agent doctor --json
```

### PowerShell 7 透明 `ssh` 包装（可选，适合人工交互终端）

可在托盘面板「设置 -> PS7」中配置，也可通过命令行一键写入或卸载 PowerShell 7 `$PROFILE`：

```powershell
# 查看将注入的 PowerShell 函数脚本
ressh ps7-shim

# 幂等写入/更新当前用户的 PowerShell 7 $PROFILE（保留原有配置）
ressh ps7-install

# 从 $PROFILE 中干净移除 ssh-continue 包装块
ressh ps7-uninstall
```

安装后，在 PowerShell 7 中直接输入 `ssh <host> <cmd>`：先在发送前识别不适合复用的原生参数（如 `-L`、`-R`、`-D`、`-N`、`-W`、`-O`、`-G`、`-V` 等）直接透传给原生 `ssh.exe`；兼容命令将连同 `-l`/`-p` 一起送入 `ressh status` 严格校验，若已连接且唯一匹配则走 `ressh exec`（管道输入局部设置 UTF-8 并在 `finally` 恢复）；若目标不匹配、歧义、参数冲突、版本不兼容或远端执行失败，**绝不自动改调 `ssh.exe` 重跑**。

---

## 安全边界

1. **凭据存储零明文落盘**：所有用户选择「记住凭据」的密码、私钥口令与 TOTP 密钥均存入系统原生机密库（macOS Keychain / Windows Credential Manager / Linux Secret Service，服务标识 `io.sshcontinue.app`）；本地仅维护 `0600` 权限的无密存在性索引（仅记录某主机存在何种凭据类型，绝不存密钥值），避免 UI 刷新时反复触发系统钥匙串授权弹窗。
2. **本地 IPC 严格访问控制**：
   - Windows Named Pipe 使用显式 SDDL 安全描述符 `D:P(A;;GA;;;<当前进程用户 SID>)`，仅当前登录用户进程可读写管道，拒绝同机其他账户访问。
   - macOS / Linux Unix Domain Socket（包括 `SSH_ASKPASS` 临时回调桥与 `gomux` 套接字）均创建于 `0700` 私有目录内并强制 `0600` 权限，`SSH_ASKPASS` 每次连接尝试额外校验一次性 32 字节密码学随机令牌（常量时间比对）。
3. **防主机欺骗与防参数注入**：`gomux` 与 `openssh` 均强制校验 `known_hosts`，对密钥不匹配（疑似 MITM）直接拒绝连接；「终端」启动器严格过滤控制字符、Shell 元字符与前导 `-` 选项注入，绝不拼接未转义的 Shell 字符串。

---

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
