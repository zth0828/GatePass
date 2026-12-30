# GatePass

[![Release](https://img.shields.io/github/v/release/zth0828/GatePass?display_name=tag&color=2563eb)](https://github.com/zth0828/GatePass/releases/latest)
[![CI](https://github.com/zth0828/GatePass/actions/workflows/ci.yml/badge.svg)](https://github.com/zth0828/GatePass/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-v0.4.0-2563eb)](./CHANGELOG.md)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](./go.mod)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows-334155)](#平台提权组件安装与验证)
[![License](https://img.shields.io/badge/license-MIT-16a34a)](./LICENSE)

**零常驻后台的手机指纹（WebAuthn / Passkey）单次审批网关 + 根信任特权验签 + 隔离暂存防 TOCTOU + Windows UAC 安全桌面穿透 MCP Server（纯 Go，macOS + Windows，默认运行于 Tailscale HTTPS）。**

> [核心价值](#与-computer-usegui-自动化协同工作) · [界面预览](#界面预览) · [v0.4.0 根信任架构](#v040-根信任安全架构) · [快速开始](#快速开始) · [MCP 工具](#接入-mcp-客户端与零轮询回调) · [平台安装](#平台提权组件安装与验证) · [其他组网方式](./docs/NETWORKING.md) · [变更日志](./CHANGELOG.md)

当 AI Agent 需要执行高权限操作（预置白名单命令、一次性提权/普通命令、新增白名单规则，或确认 Windows UAC 安全桌面弹窗）时，AI **无法**自行审批或绕过。GatePass 按需拉起临时 HTTPS 审批网关，将**做什么（`summary`）、为什么（`reason`）、精确 `argv`、关联脚本/安装包内容与 SHA-256 指纹**完整呈现在手机页面上。机主按压手机指纹（WebAuthn `UserVerification=Required`）单次签名批准后，特权端（macOS `root` LaunchDaemon / Windows `LocalSystem` `GatePassSecDesk`）**独立重验签名并隔离暂存文件**，执行完即刻通过零轮询通道唤醒调用方，结案宽限期后**自动优雅退出，恢复 0 常驻后台进程**。

---

## 与 Computer Use（GUI 自动化）协同工作

普通的 Computer Use / 屏幕自动化 Agent 在遇到系统提权边界时存在两个根本问题：

1. **物理盲区**：Windows UAC 会切换到独立的 **`Winlogon` 安全桌面**，受 UIPI（用户界面特权隔离）保护，普通截图工具黑屏、普通键鼠注入无效。
2. **安全盲区**：即使 GUI Agent 能看到 `sudo` 密码框或安装授权弹窗，也不应把系统管理员密码交给模型，更不能让 AI 无人值守盲点「允许」。

GatePass 与 Computer Use 形成互补的 **Human-in-the-Loop 闭环**：

```mermaid
flowchart LR
    CU1["Computer Use<br/>普通桌面自动化"] -->|"遇到 UAC / 提权动作"| GP["GatePass MCP<br/>按需拉起 HTTPS 网关"]
    GP -->|"Winlogon 实时截图 +<br/>意图 / argv / SHA-256"| Phone["机主手机浏览器<br/>Passkey 指纹单次签名"]
    Phone -->|"WebAuthn 断言<br/>(UV=Required)"| Helper["根信任特权端<br/>macOS root / Win LocalSystem"]
    Helper -->|"独立验签 + 隔离暂存<br/>执行 Alt+Y 或白名单命令"| Result["零轮询回执唤醒<br/>(wait / callback_url)"]
    Result -->|"提权完成，回到普通桌面"| CU2["Computer Use<br/>继续后续 GUI 操作"]
```

- **普通步骤**继续交给 Computer Use；
- **触及 UAC / `root` / `SYSTEM` 边界**时暂停，调用 `gatepass_uac_request` 或 `gatepass_request_action`；
- **机主手机上亲眼确认截图、意图、参数与文件哈希**后指纹放行；
- **特权端完成放行**后立即回执并自动退出网关，Computer Use 顺畅接续后续界面任务。

---

## 界面预览

以下截图均来自真实 GatePass v0.4.0 前端模板与脱敏演示数据（`mac-studio.local` / `DESK-DEMO` / 合成 UAC 示意图，不含任何真实主机信息或个人桌面内容）：

### macOS · `root` LaunchDaemon 按需提权

<table>
  <tr>
    <th align="center">提权命令与脚本摘要</th>
    <th align="center">手机端逐行脚本审阅</th>
    <th align="center">指纹批准与执行回执</th>
  </tr>
  <tr>
    <td align="center">
      <img src="./docs/screenshots/mac-approve-command.png" alt="macOS root command approval" width="260" />
    </td>
    <td align="center">
      <img src="./docs/screenshots/mac-script-viewer.png" alt="macOS script content viewer" width="260" />
    </td>
    <td align="center">
      <img src="./docs/screenshots/mac-approve-receipt.png" alt="macOS approved execution receipt" width="260" />
    </td>
  </tr>
  <tr>
    <td align="center"><sub>高亮「做什么 / 为什么」、精确 <code>argv</code>、真实路径与 SHA-256 指纹。</sub></td>
    <td align="center"><sub>展开查看不可变内存快照，完整核对将要以 <code>root</code> 执行的脚本内容。</sub></td>
    <td align="center"><sub>单次指纹验签后完成隔离暂存与执行，回执立即呈现 <code>uid=0(root)</code> 输出。</sub></td>
  </tr>
</table>

### Windows · `GatePassSecDesk` 与 `Winlogon` UAC 穿透

<table>
  <tr>
    <th align="center">Windows 临时命令与脚本审阅</th>
    <th align="center">Windows UAC 安全桌面审批</th>
    <th align="center">TOCTOU 篡改拦截回执</th>
  </tr>
  <tr>
    <td align="center">
      <img src="./docs/screenshots/win-adhoc-script-review.png" alt="Windows ad-hoc script review" width="260" />
    </td>
    <td align="center">
      <img src="./docs/screenshots/win-uac-approval.png" alt="Windows UAC approval" width="260" />
    </td>
    <td align="center">
      <img src="./docs/screenshots/win-toctou-blocked.png" alt="TOCTOU blocked receipt" width="260" />
    </td>
  </tr>
  <tr>
    <td align="center"><sub>高亮「做什么 / 为什么」、精确 <code>argv</code>、锁定脚本 SHA-256 与「查看完整文件内容」按钮。</sub></td>
    <td align="center"><sub>穿透 <code>Winlogon</code> 捕获合成演示弹窗，核对后再指纹放行 <code>Alt+Y</code> 或指定坐标点击。</sub></td>
    <td align="center"><sub>签名后若文件被改动，特权端在执行前立即以 <code>tamper_detected</code>（9 ms）零执行中止。</sub></td>
  </tr>
</table>

---

## v0.4.0 根信任安全架构

v0.4.0 将信任根从用户态 `gatepass serve` 彻底上移到特权端（macOS `root` / Windows `LocalSystem`）：

1. **权威 `credentials.json` v2（根信任凭证）**
   - 由管理员执行 `gatepass enroll --root` 写入系统只写路径（macOS: `/etc/gatepass/credentials.json`；Windows: `C:\ProgramData\GatePass\credentials.json`）。
   - 内嵌权威 `rp_id` 与 `rp_origins`，防止用户态服务伪造来源或替换 Passkey 列表。
2. **特权侧独立 WebAuthn 验签与协议 v2**
   - Windows `GatePassSecDesk` 升级至协议 **`Version = 2`**：命名管道仅允许只读 `OpHello` / `OpState` / `OpGrab` 未鉴权；所有特权操作**必须**走 `OpMintChallenge (10)` → `OpExecuteSigned (11)`。
   - **彻底禁用**旧版未鉴权写/执行操作码（`OpInput` / `OpSAS` / `OpInputSecure` / `OpExecAction` / `OpExecAdhoc` / `OpAddAction`），统一返回 `ErrUnauthenticatedOpDisabled`。
   - 一次性 Challenge 经 OS 排他锁（Unix `flock` / Windows `LockFileEx`）原子持久化于仅特权账号可访问的 `state\` 目录，并发重放必败。
3. **隔离暂存防 TOCTOU（`StageAndVerifyBindings`）**
   - 特权端独立发现并哈希关联文件，签发 WebAuthn `challenge = SHA-256(request_id || "|" || challenge_id || "|" || payload_sha256 || "|" || nonce)`。
   - 验签通过后，通过 Unix `O_NOFOLLOW` 或 Windows `FILE_SHARE_READ` + `FILE_FLAG_OPEN_REPARSE_POINT` 将绑定文件拷贝至仅特权账号可访问的 `staging\` 目录并二次核对全量 SHA-256，重写命令参数指向暂存副本后执行。任何修改、删除或符号链接调包均以 `tamper_detected` 中止。
4. **安全默认值与兼容性**
   - `configs/actions.example.yaml` 与 `scripts/install-windows.ps1` 生成的默认配置均设置 `allow_adhoc: false`、`allow_add_action: false`（按需显式开启）。
   - **Android / OPPO Find X8 Ultra Passkey 兼容**：`HelperSigned` 流程完整透传 `allowCredentials[].transports`（如 `["hybrid", "internal"]`），并为旧版 helper 提供安全回退，避免部分机型报「未发现任何通行密钥」。
   - **防篡改审计链 + 回调可靠性**：`audit.jsonl`（SHA-256 哈希链）支持 `gatepass audit-verify` 校验；`DeliverCallback` 纳入 `WaitGroup` 与 `IdleTracker`，确保异步回执投递完成后网关才优雅退出。
   - **零常驻后台**：`gatepass_status` / `gatepass_list_actions` 0 进程只读；审批时通过 `serve.lock` 按需拉起，结案宽限期后自动退出。
   - **SSRF 与监听红线**：严禁绑定 `0.0.0.0` / `::`；`callback_url` 仅允许 loopback 或 Tailscale（`100.64.0.0/10` / `fd7a:115c:a1e0::/48` / `*.ts.net`）；Windows 本地 IPC `dialLoopback` 严格校验 `127.0.0.1` / `::1`。

---

## 快速开始

### 1. 获取二进制（推荐直接下载预编译 Release，无需安装 Go）

#### 方式一（推荐）：下载 GitHub Release 预编译包

前往 [GitHub Releases](https://github.com/zth0828/GatePass/releases/latest) 下载对应平台的压缩包与 `SHA256SUMS.txt`（纯 Go `CGO_ENABLED=0` 静态构建，内含二进制、平台安装脚本与 `configs/actions.example.yaml`）：

| 平台 | 架构 | 预编译归档文件名 |
| --- | --- | --- |
| macOS（Apple Silicon） | `darwin/arm64` | `gatepass_<tag>_darwin_arm64.tar.gz` |
| macOS（Intel） | `darwin/amd64` | `gatepass_<tag>_darwin_amd64.tar.gz` |
| Windows（x64） | `windows/amd64` | `gatepass_<tag>_windows_amd64.zip` |
| Windows（ARM64） | `windows/arm64` | `gatepass_<tag>_windows_arm64.zip` |

**macOS（Apple Silicon / Intel）下载、校验并安装：**

```bash
# 1. 指定版本并自动识别芯片架构（arm64 / amd64）
TAG="v0.4.0"
ARCH="$(uname -m | sed 's/x86_64/amd64/')"
ARCHIVE="gatepass_${TAG}_darwin_${ARCH}.tar.gz"
BASE_URL="https://github.com/zth0828/GatePass/releases/download/${TAG}"

# 2. 下载归档与 SHA-256 校验清单
curl -fL -o "${ARCHIVE}" "${BASE_URL}/${ARCHIVE}"
curl -fL -o SHA256SUMS.txt "${BASE_URL}/SHA256SUMS.txt"
grep "${ARCHIVE}" SHA256SUMS.txt | shasum -a 256 -c -

# 3. 解压（若未做 Apple 公证导致 Gatekeeper 拦截，先清除 quarantine 属性）
tar -xzf "${ARCHIVE}"
cd "gatepass_${TAG}_darwin_${ARCH}"
xattr -dr com.apple.quarantine ./gatepass 2>/dev/null || true

# 4. 安装用户态 CLI（供 MCP 客户端调用）并验证版本
mkdir -p "$HOME/.local/bin"
install -m 0755 ./gatepass "$HOME/.local/bin/gatepass"
# 如需全局可用，也可改为：sudo install -m 0755 ./gatepass /usr/local/bin/gatepass
"$HOME/.local/bin/gatepass" version
```

**Windows（`windows/amd64`，ARM64 同理替换为 `windows_arm64`）下载、校验并安装：**

```powershell
# 1. 下载预编译压缩包与 SHA256SUMS.txt
$Tag = "v0.4.0"
$Archive = "gatepass_${Tag}_windows_amd64.zip"
$BaseUrl = "https://github.com/zth0828/GatePass/releases/download/${Tag}"

Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $Archive
Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile "SHA256SUMS.txt"

# 2. 校验 SHA-256
$Expected = (Select-String -Path "SHA256SUMS.txt" -Pattern ([regex]::Escape($Archive))).Line.Split()[0]
$Actual = (Get-FileHash -Algorithm SHA256 -Path $Archive).Hash.ToLower()
if ($Actual -ne $Expected.ToLower()) { throw "SHA256 mismatch: $Actual != $Expected" }

# 3. 解除下载标记（浏览器下载时常用）并解压
Unblock-File -Path $Archive
Expand-Archive -Path $Archive -DestinationPath . -Force
Set-Location "gatepass_${Tag}_windows_amd64"
.\gatepass.exe version

# 4. （可选，需管理员 PowerShell）安装 GatePassSecDesk 服务并拷贝至 C:\Program Files\GatePass\gatepass.exe
.\scripts\install-windows.ps1 -BinaryPath .\gatepass.exe
```

#### 方式二：从源码编译（需要 Go 1.26+）

```bash
# 当前平台（纯 Go，无需 CGO）
CGO_ENABLED=0 go build -trimpath -o ./gatepass ./cmd/gatepass

# Windows amd64
CGO_ENABLED=0 go build -trimpath -o ./gatepass.exe ./cmd/gatepass

# 跨平台交叉编译验证
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath ./cmd/gatepass
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath ./cmd/gatepass
```

### 2. 开启 Tailscale HTTPS（默认推荐）

在 [https://login.tailscale.com/admin/dns](https://login.tailscale.com/admin/dns) 开启 **MagicDNS** 与 **HTTPS Certificates**。

| TLS 模式 | 启动命令 | 说明 |
| --- | --- | --- |
| `tailscale-cert`（默认） | `./gatepass serve` | 自动调用 `tailscale cert <host>.<tailnet>.ts.net` 签发证书，绑定 Tailscale IPv4 |
| `tailscale-serve` | `tailscale serve --bg https / http://127.0.0.1:8443`<br>`./gatepass serve --behind-tailscale-serve` | 由 `tailscale serve` 终结 HTTPS，GatePass 仅监听 `127.0.0.1:8443` |
| `custom-tls` | `./gatepass serve --tls-cert cert.pem --tls-key key.pem --rp-id <fqdn>` | 使用自定义可信 HTTPS 证书 |
| `dev-local` | `./gatepass serve --dev-local` | 仅监听 `127.0.0.1:8443`（`http://localhost:8443`），用于本机调试 |

> 想使用 Headscale、ZeroTier/WireGuard + Caddy/Nginx 或 Cloudflare Tunnel？见 [docs/NETWORKING.md](./docs/NETWORKING.md)。

### 3. 准备白名单配置

参考 [configs/actions.example.yaml](./configs/actions.example.yaml)（默认 `allow_adhoc: false`、`allow_add_action: false`）：

- macOS 系统白名单：`/etc/gatepass/actions.yaml`
- Windows 系统白名单：`C:\ProgramData\GatePass\actions.yaml`（由 `scripts\install-windows.ps1` 自动生成安全纯 Windows 模板）
- 仅本机非提权体验：`~/.config/gatepass/actions.yaml`

### 4. 绑定手机指纹（Passkey）

```bash
# 非提权用户级绑定（写入 ~/.config/gatepass/credentials.json）
./gatepass enroll

# 生产根信任绑定（写入系统目录 credentials.json v2，含权威 rp_id / rp_origins）
sudo ./gatepass enroll --root          # macOS
.\gatepass.exe enroll --root           # Windows（管理员 PowerShell）
```

用同一组网内的手机扫码打开链接并点击 **「绑定本机指纹 / Passkey」** 即可。

---

## 接入 MCP 客户端与零轮询回调

GatePass 提供标准 MCP stdio JSON-RPC 2.0 Server（`gatepass mcp`），暴露 **8 个工具**：

| 工具 | 进程行为 | 说明 |
| --- | --- | --- |
| `gatepass_status` | **0 后台进程** | 只读查询网关态、Tailscale URL、Passkey 数、Helper 状态及 `actions_error` |
| `gatepass_list_actions` | **0 后台进程** | 只读列出当前平台白名单动作 |
| `gatepass_request_action` | 按需拉起 | 提交预置白名单动作审批（必填 `summary` + `reason`，支持 `args`、`inspect_files`、`wait_seconds`、`callback_url`） |
| `gatepass_uac_request` | 按需拉起 | Windows 专用：截取 `Winlogon`/UAC 安全桌面截图并提交手机指纹审批（`mode: "yes"` 发送 `Alt+Y`，或 `mode: "click"` 归一化坐标点击） |
| `gatepass_request_adhoc` | 按需拉起 | 一次性临时命令（绝对路径 `command` + `args`，无 Shell 插值 + 硬安全带 + TOCTOU 复验） |
| `gatepass_request_add_action` | 按需拉起 | 提议新增永久白名单规则（审批后原子写入并热加载；需 `allow_add_action: true`） |
| `gatepass_check_request` | 不拉起 | 查询请求状态、绑定文件指纹与执行输出 |
| `gatepass_wait_request` | 不拉起 | **事件驱动零轮询**阻塞等待结案（`timeout_seconds`: 1–600，默认 300） |

### 一句话让 AI 帮你安装并配置

直接将下面这段话复制给 **Claude Code / Cursor / Codex / Orca**，让 AI 自动下载校验当前平台对应的 Release 二进制并写入 MCP 配置（涉及管理员提权安装与手机扫码绑定 Passkey 的步骤会自动交回给你手动完成）：

```text
请帮我安装并配置 GatePass MCP（仓库：https://github.com/zth0828/GatePass）：
1. 检测当前操作系统和 CPU 架构，从 GitHub Releases 最新版本下载对应预编译包（darwin_arm64 / darwin_amd64 / windows_amd64 / windows_arm64）与 SHA256SUMS.txt，核对 SHA-256 校验和后解压安装二进制（macOS 若遇 Gatekeeper 拦截请执行 xattr -dr com.apple.quarantine，并安装到 ~/.local/bin/gatepass 或 /usr/local/bin/gatepass；Windows 请解压到本机目录或提示我以管理员运行 scripts\install-windows.ps1）。
2. 将 `gatepass mcp` 配置到你当前所在的 MCP 客户端（Claude Code / Cursor / Codex / Claude Desktop / Orca）。
3. 配置完成后调用 `gatepass_status` 验证 0 后台进程只读联通，并告诉我下一步需要我手动执行哪条命令来完成特权组件安装与 `gatepass enroll --root` 手机指纹绑定。
```

### 主流 MCP 客户端配置（macOS & Windows）

> 以下路径假设 macOS 将二进制安装在 `/usr/local/bin/gatepass`（如安装在 `~/.local/bin/gatepass`，请替换为实际绝对路径），Windows 通过 `scripts\install-windows.ps1` 安装在 `C:\Program Files\GatePass\gatepass.exe`。

#### 1. Claude Code（CLI + `.mcp.json`）

```bash
# macOS（用户级）
claude mcp add --transport stdio --scope user gatepass -- /usr/local/bin/gatepass mcp
```

```powershell
# Windows PowerShell（用户级）
claude mcp add --transport stdio --scope user gatepass -- "C:\Program Files\GatePass\gatepass.exe" mcp
```

或写入项目根目录 `.mcp.json`：

```json
{
  "mcpServers": {
    "gatepass": {
      "type": "stdio",
      "command": "/usr/local/bin/gatepass",
      "args": ["mcp"]
    }
  }
}
```

Windows `.mcp.json` 将 `"command"` 改为 `"C:\\Program Files\\GatePass\\gatepass.exe"` 即可。

#### 2. Cursor（`.cursor/mcp.json` 或 `~/.cursor/mcp.json`）

```json
{
  "mcpServers": {
    "gatepass": {
      "command": "/usr/local/bin/gatepass",
      "args": ["mcp"]
    }
  }
}
```

Windows 将 `"command"` 改为 `"C:\\Program Files\\GatePass\\gatepass.exe"`。

#### 3. Codex（`~/.codex/config.toml`）

```toml
# macOS
[mcp_servers.gatepass]
command = "/usr/local/bin/gatepass"
args = ["mcp"]
```

```toml
# Windows（TOML 单引号字面量无需双反斜杠）
[mcp_servers.gatepass]
command = 'C:\Program Files\GatePass\gatepass.exe'
args = ["mcp"]
```

#### 4. Claude Desktop（`claude_desktop_config.json`）

- macOS 配置文件：`~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows 配置文件：`%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "gatepass": {
      "command": "/usr/local/bin/gatepass",
      "args": ["mcp"]
    }
  }
}
```

Windows 将 `"command"` 改为 `"C:\\Program Files\\GatePass\\gatepass.exe"`，保存后重启 Claude Desktop。

#### 5. Orca（`orca bot tools add`）

```bash
# macOS
orca bot tools add "/usr/local/bin/gatepass mcp" --name gatepass
```

```powershell
# Windows PowerShell（路径含空格时保留内层双引号）
orca bot tools add '"C:\Program Files\GatePass\gatepass.exe" mcp' --name gatepass
# 若已将 C:\Program Files\GatePass 加入 PATH，也可简写为：
# orca bot tools add "gatepass.exe mcp" --name gatepass
```

配置后可用 `orca bot tools` 确认 `gatepass` 已就绪（Orca 也会自动继承你在 Claude Code / Codex 中配置的 MCP Server）。

### 端到端 MCP 工具调用示例

以下展示一次典型的零轮询审批链路（全部使用代码中的真实工具名与参数字段）：

**Step 1 — 只读探活（`gatepass_status`，0 后台进程）：**

```json
// Tool: gatepass_status
{}
```

```json
{
  "ok": true,
  "gateway_running": false,
  "gateway_mode": "on-demand",
  "os": "darwin",
  "tls_mode": "tailscale-cert",
  "public_base_url": "https://demo-host.example-tailnet.ts.net:8443",
  "rp_id": "demo-host.example-tailnet.ts.net",
  "enrolled_passkeys": 1,
  "helper_available": true,
  "helper_mode": "launchd-socket:/var/run/gatepass-helper.sock",
  "actions_loaded": 3
}
```

**Step 2A — 发起预置白名单动作审批（`gatepass_request_action`，按需自动拉起网关）：**

```json
// Tool: gatepass_request_action
{
  "action_id": "restart_service",
  "args": {
    "service_label": "com.tailscale.tailscaled"
  },
  "summary": "重启本机 Tailscale 系统服务",
  "reason": "更新网络配置后需要重启 tailscaled 使新路由生效"
}
```

**Step 2B — 或发起 Windows UAC 安全桌面审批（`gatepass_uac_request`）：**

```json
// Tool: gatepass_uac_request
{
  "mode": "yes",
  "summary": "确认 Windows 安装程序 UAC 提权弹窗",
  "reason": "安装签名版工具包时触发了 Winlogon UAC 提示，需要机主核对截图后放行 Alt+Y"
}
```

两类请求都会立即返回 `request_id` 与机主手机审批链接 `approval_url`（若传 `wait_seconds` 如 `300`，也可单次调用直接阻塞至结案）：

```json
{
  "request_id": "req_0195f3c8a1b2",
  "kind": "action",
  "status": "pending",
  "approval_url": "https://demo-host.example-tailnet.ts.net:8443/approve/req_0195f3c8a1b2?t=<token>",
  "action_id": "restart_service",
  "title": "Restart macOS LaunchDaemon Service",
  "summary": "重启本机 Tailscale 系统服务",
  "risk": "medium",
  "payload_sha256": "8c2e...9a41",
  "expires_at": "2026-12-30T12:05:00Z"
}
```

**Step 3 — 事件驱动零轮询等待结案（`gatepass_wait_request`）：**

```json
// Tool: gatepass_wait_request
{
  "request_id": "req_0195f3c8a1b2",
  "timeout_seconds": 300
}
```

机主在手机按压指纹批准后，立即返回执行回执，宽限期后网关自动退出恢复 0 常驻后台：

```json
{
  "request_id": "req_0195f3c8a1b2",
  "kind": "action",
  "status": "completed",
  "action_id": "restart_service",
  "approved_by": "Owner Phone",
  "credential_id_prefix": "a1b2c3d4",
  "result": {
    "exit_code": 0,
    "stdout": "",
    "duration_ms": 420
  }
}
```

### CLI 辅助命令

```bash
# 直接启动 MCP stdio Server
gatepass mcp

# CLI 零轮询等待结案（completed=0，其他终态/错误=1）
gatepass wait <request_id> --timeout 5m

# 校验审计日志哈希链完整性
gatepass audit-verify
```

---

## 平台提权组件安装与验证

### macOS（零常驻 LaunchDaemon）

```bash
go build -o ./gatepass ./cmd/gatepass
sudo bash scripts/install-macos.sh ./gatepass ./configs/actions.example.yaml
sudo ./gatepass enroll --root
```

- 安装 `/usr/local/libexec/gatepass-helper`（`root:wheel 0755`）、`/etc/gatepass/actions.yaml` 与 `/Library/LaunchDaemons/com.gatepass.helper.plist`；
- 通过 `launchd` `inetdCompatibility` Unix Socket `/var/run/gatepass-helper.sock` 按需拉起，执行完即退出，**空闲 0 常驻 root 进程**；
- 内核级 `LOCAL_PEERCRED` 校验连接方 UID。
- 若需常驻用户级网关（可选），见 `scripts/install-gateway-macos.sh`。

### Windows（`GatePassSecDesk` + `Winlogon` UAC 安全桌面）

在 **管理员 PowerShell** 中运行：

```powershell
# 1. 编译
go build -o .\gatepass.exe .\cmd\gatepass

# 2. 使用语言无关 SID 先锁 ACL 再部署服务与安全默认配置
.\scripts\install-windows.ps1 -BinaryPath .\gatepass.exe

# 3. 绑定根信任 Passkey（写入 C:\ProgramData\GatePass\credentials.json）
& "C:\Program Files\GatePass\gatepass.exe" enroll --root
```

`scripts\install-windows.ps1` 会：
- 使用语言无关 well-known SID（`*S-1-5-18` / `*S-1-5-32-544` / `*S-1-5-32-545`）**先建目录并锁定 ACL，再复制文件**，每条 `icacls` 与安装命令均校验 `$LASTEXITCODE`；
- 为 `state\`、`staging\`、`certs\` 设置仅 `SYSTEM` + `Administrators` 访问的私有 ACL（**无 `Users` ACE**），防止挑战状态、暂存文件与 TLS 私钥被普通用户读取；
- 生成纯 Windows、默认关闭 `allow_adhoc` / `allow_add_action` 的 `C:\ProgramData\GatePass\actions.yaml`（UTF-8 无 BOM）；
- 注册并启动 `GatePassSecDesk`（`LocalSystem` 服务，协议 v2）。

#### Windows 常用验证步骤

```powershell
# 1. 确认服务运行与私有目录无 Users 权限
Get-Service GatePassSecDesk
icacls "C:\ProgramData\GatePass\state"
icacls "C:\ProgramData\GatePass\staging"
icacls "C:\ProgramData\GatePass\certs"

# 2. 验证二进制版本与 0 常驻 MCP 识别 SecDesk
.\gatepass.exe version
'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gatepass_status","arguments":{}}}' | .\gatepass.exe mcp

# 3. 启动网关并测试（例如触发一次无害 UAC 弹窗后调用 gatepass_uac_request）
.\gatepass.exe serve --ttl 5m

# 4. 如需卸载 Windows 服务（保留日志与目录，需管理员）
.\gatepass.exe secdesk-uninstall
```

---

## 相关文档与脚本

- 变更日志：[CHANGELOG.md](./CHANGELOG.md)
- 其他组网方式（Headscale / ZeroTier / WireGuard / Cloudflare Tunnel）：[docs/NETWORKING.md](./docs/NETWORKING.md)
- 默认配置模板：[configs/actions.example.yaml](./configs/actions.example.yaml)
- 安装脚本：[scripts/install-windows.ps1](./scripts/install-windows.ps1) · [scripts/install-macos.sh](./scripts/install-macos.sh) · [scripts/install-gateway-macos.sh](./scripts/install-gateway-macos.sh)
- 第三方声明与许可证：[THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) · [LICENSE](./LICENSE)

---

## 许可证与致谢

- 本项目采用 **MIT License** 开源，详见 [LICENSE](./LICENSE)。
- Windows `internal/secdesk/` 安全桌面穿透架构与二进制帧协议参考并改编自 [yetone/alma](https://github.com/yetone/alma)（MIT License），详见 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。
