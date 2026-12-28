# SSH Continue

跨平台菜单栏 / 系统托盘 SSH 连接复用管理工具（基于纯 Go [MyGo](https://github.com/egoist/mygo) 原生 GPU UI 构建，无 CGO、无 WebView 依赖）。一次完成交互认证（密码、私钥口令、2FA/TOTP、FIDO2 触碰或 SSO 浏览器登录）后，系统内终端与脚本即可无感复用活跃的长连接会话。

---

## 架构概览

`ssh-continue` 针对不同操作系统的原生 SSH 生态采用双后端架构（可通过环境变量 `SSH_CONTINUE_BACKEND=openssh|gomux` 显式切换）：

| 维度 | macOS / Linux（默认 `openssh` 后端） | Windows + PowerShell 7（默认 `gomux` 后端） |
| :--- | :--- | :--- |
| **复用机制** | 原生 OpenSSH `ControlMaster`（`ssh -MN` 托管子进程 + `ssh -O check/exit`） | 纯 Go `golang.org/x/crypto/ssh` 多路复用长连接 + 本地 Named Pipe IPC |
| **控制通道** | `~/.ssh/cm/sc-<16hex>`（`0700` 目录，路径长度严格 `< 104` 字节，按 `user/host/port` 隔离）或遵循用户配置的 `ControlPath` | `\\.\pipe\ssh-continue-<user>`（Windows 仅限当前用户 SID 访问）或 Unix Socket（`0700`/`0600`） |
| **终端体验** | 任意终端（Terminal / iTerm2 / Warp / VS Code 等）执行原生 `ssh`/`scp`/`sftp`/`git` 自动复用（配合 `ControlMaster auto` 或一致 `ControlPath`） | 通过轻量 CLI `sshc` 执行远程命令与 SFTP 传输；可选一键注入 PowerShell 7 `$PROFILE` `ssh` 透明包装函数 |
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
- **临时连接与电源网络感知**：支持 `user@host:port` 快速建立临时复用会话；持有活跃连接期间启用 `Power.KeepRunning`，系统休眠唤醒与网络恢复后自动重检连接状态。

---

## 构建与运行

需要 **Go 1.27+**（使用 `mise` 时请确保 `shims` 在 `PATH` 中）：

```bash
# 运行全部单元测试（含竞态检测与无头原生 UI 测试）
make test

# 同时交叉编译 macOS (darwin/arm64) 与 Windows (windows/amd64, CGO_ENABLED=0) 产物
make build

# 仅编译 macOS 托盘应用与 sshc CLI（输出至 bin/ssh-continue 与 bin/sshc）
make build-mac

# 仅编译 Windows 托盘应用与 sshc.exe CLI（输出至 bin/ssh-continue.exe 与 bin/sshc.exe）
make build-win

# 开发模式运行（MyGo 热重载）
make dev
```

### 可选环境变量

- `SSH_CONTINUE_BACKEND`：强制指定后端（`openssh` 或 `gomux`）。
- `SSH_CONTINUE_ENDPOINT`：覆盖 `gomux` 本地 IPC 监听地址（默认 Windows 为 `\\.\pipe\ssh-continue-<user>`，Unix 为用户运行时目录下的 `mux.sock`）。

---

## Windows 与 PowerShell 7 集成（`sshc`）

在 Windows（或启用 `gomux` 后端的任意平台）上，`sshc` 通过本地 IPC 直接在已认证的多路复用 SSH 连接上打开新通道，毫秒级响应且无需重复输入密码或 2FA：

```powershell
# 查看当前活跃的复用连接
sshc ls

# 检查指定主机是否已建立复用连接（已连接退出码为 0，否则为 1）
sshc status prod-web

# 在复用连接上执行远程命令或进入交互会话（透传标准输入/输出/错误与远程退出码）
sshc prod-web uname -a
sshc -l deploy -p 2222 10.0.1.10 -- systemctl status nginx

# 通过复用连接的 SFTP 通道上传或下载文件
sshc cp ./release.tar.gz prod-web:/tmp/release.tar.gz
sshc cp prod-web:/var/log/app.log ./app.log
```

### 给 AI 配置 Windows 复用规则（推荐）

AI Coding Agent 在 Windows 上执行 PowerShell 7 命令时常带有 `-NoProfile`（不会加载 `$PROFILE`），推荐直接让 AI 使用独立命令 `sshc`：

```powershell
# 打印精简版 AI 规则（可粘贴到 AGENTS.md / GEMINI.md / CLAUDE.md / Cursor Rules）
sshc ai-rule

# 打印或一键安装标准 AgentSkill（SKILL.md）到本机已检测到的 Agent Skills 目录
sshc ai-skill
sshc ai-install --dry-run
sshc ai-install

# 卸载已安装的 Skill
sshc ai-uninstall
```

也可以在 Windows 托盘面板「设置 -> AI 规则」中点击「复制规则」一键复制；仓库内的 [skills/ssh-continue/SKILL.md](skills/ssh-continue/SKILL.md) 提供了完整 Skill 定义。

### PowerShell 7 透明 `ssh` 包装（可选，适合人工交互终端）

可在托盘面板「设置 -> PS7」中点击「安装脚本」（或「复制脚本」），也可通过命令行一键写入或卸载 PowerShell 7 `$PROFILE`：

```powershell
# 查看将注入的 PowerShell 函数脚本
sshc ps7-shim

# 幂等写入/更新当前用户的 PowerShell 7 $PROFILE（保留原有配置）
sshc ps7-install

# 从 $PROFILE 中干净移除 ssh-continue 包装块
sshc ps7-uninstall
```

安装后，在 PowerShell 7 中直接输入 `ssh <host> <cmd>`：若该主机已在托盘中处于「已连接」状态且参数为常规远程执行，将自动走 `sshc` 复用通道；若未连接或包含端口转发/探测参数（如 `-L`、`-R`、`-D`、`-N`、`-W`、`-O`、`-G`、`-V`），则原样透传给系统原生 `ssh.exe`。

---

## 安全边界

1. **凭据存储零明文落盘**：所有用户选择「记住凭据」的密码、私钥口令与 TOTP 密钥均存入系统原生机密库（macOS Keychain / Windows Credential Manager / Linux Secret Service，服务标识 `io.sshcontinue.app`）；本地仅维护 `0600` 权限的无密存在性索引（仅记录某主机存在何种凭据类型，绝不存密钥值），避免 UI 刷新时反复触发系统钥匙串授权弹窗。
2. **本地 IPC 严格访问控制**：
   - Windows Named Pipe 使用显式 SDDL 安全描述符 `D:P(A;;GA;;;<当前进程用户 SID>)`，仅当前登录用户进程可读写管道，拒绝同机其他账户访问。
   - macOS / Linux Unix Domain Socket（包括 `SSH_ASKPASS` 临时回调桥与 `gomux` 套接字）均创建于 `0700` 私有目录内并强制 `0600` 权限，`SSH_ASKPASS` 每次连接尝试额外校验一次性 32 字节密码学随机令牌（常量时间比对）。
3. **防主机欺骗与防参数注入**：`gomux` 与 `openssh` 均强制校验 `known_hosts`，对密钥不匹配（疑似 MITM）直接拒绝连接；「终端」启动器严格过滤控制字符、Shell 元字符与前导 `-` 选项注入，绝不拼接未转义的 Shell 字符串。
