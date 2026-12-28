# GatePass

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

### 1. 编译单文件二进制

```bash
# 当前平台
go build -o ./gatepass ./cmd/gatepass

# Windows amd64
go build -o ./gatepass.exe ./cmd/gatepass

# 在 Windows/Linux 上交叉验证 macOS 编译
GOOS=darwin go build ./...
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
| `gatepass_request_action` | 按需拉起 | 提交预置白名单动作审批（必填 `summary` + `reason`，支持 `inspect_files`、`wait_seconds`、`callback_url`） |
| `gatepass_uac_request` | 按需拉起 | Windows 专用：截取 `Winlogon`/UAC 安全桌面截图并提交手机指纹审批（`Alt+Y` 或归一化点击） |
| `gatepass_request_adhoc` | 按需拉起 | 一次性临时命令（绝对路径 + `argv`，无 Shell 插值 + 硬安全带 + TOCTOU 复验） |
| `gatepass_request_add_action` | 按需拉起 | 提议新增永久白名单规则（审批后原子写入并热加载；需 `allow_add_action: true`） |
| `gatepass_check_request` | 不拉起 | 查询请求状态、绑定文件指纹与执行输出 |
| `gatepass_wait_request` | 不拉起 | **事件驱动零轮询**阻塞等待结案（最长 600s） |

```bash
# 接入示例（任意 MCP 客户端）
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
