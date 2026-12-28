# GatePass v0.3.0

**零常驻后台的手机指纹（WebAuthn / Passkey）单次审批网关 + WYSIWYS 所见即所签 + TOCTOU SHA-256 防篡改 + 按需提权 / Windows UAC 安全桌面穿透 MCP Server（纯 Go，跨平台 macOS + Windows，运行于 Tailscale HTTPS）。**

当 AI Agent 需要执行高权限操作（预置白名单命令、一次性临时 `sudo`/普通命令、新增永久白名单规则，或点击 Windows UAC 安全桌面弹窗）时，AI **无法**自行审批或绕过；GatePass 按需拉起临时 HTTPS 审批网关并签发短期审批链接，将**操作意图（做什么 / 为什么）、精确 `argv` 参数以及关联脚本/安装包内容与 SHA-256 指纹**完整呈现在手机页面上。机主在手机按压原生指纹（WebAuthn `UserVerification=Required`）单次签名批准后，执行器在运行前一刻再次核验所有文件 SHA-256 与路径（防 TOCTOU 调包），并通过**零轮询事件通道**瞬时唤醒等待方（`gatepass wait` / `gatepass_wait_request` / `callback_url`），结案宽限期（默认 30s）后**自动优雅退出，恢复 0 常驻后台进程**。

---

## 核心安全架构（v0.3.0）

### 1. WYSIWYS（所见即所签）与 Artifact Inspection
- **强制意图披露**：所有提权审批 MCP 工具（`gatepass_request_action`、`gatepass_uac_request`、`gatepass_request_adhoc`、`gatepass_request_add_action`）均强制要求同时填写 `summary`（做什么）与 `reason`（为什么），并在手机审批页顶部高亮展示。
- **自动关联文件快照**：创建审批请求时，`internal/artifact` 自动发现并快照关联文件（包括显式 `inspect_files`、目标可执行文件、路径参数及命令参数引用的常规文件，单请求最多 10 个文件，最大支持 512 MiB 全量哈希）。
- **手机端可审阅代码与签名**：UTF-8 文本/脚本文件在建单瞬间截留不可变内存预览（最大 256 KiB），手机页支持展开逐行审阅；二进制/安装包（`.pkg` / `.msi` / `.exe` 等）展示完整 SHA-256 指纹、字节大小、权限及平台代码签名摘要（macOS `codesign`/`pkgutil`、Windows Authenticode）。

### 2. TOCTOU SHA-256 全链路防篡改
- **密码学载荷绑定**：每次审批签名的 WebAuthn `challenge` 为 `SHA-256(request_id || "|" || canonical_payload || "|" || random_nonce)`，将 `action` / `uac` / `adhoc` / `add_action` 载荷以及全部 `artifact` 规范绑定（`path`、`resolved_path`、`sha256`、`size_bytes`）一次性密码学锁定。
- **执行前二次复验（Pre-Execution Verify）**：无论是本地执行器、macOS Root LaunchDaemon Helper，还是 Windows `GatePassSecDesk` LocalSystem 服务，在真正启动子进程前一刻都会重新解析真实路径（防符号链接调包）并重新计算每个绑定文件的全量 SHA-256；若建单后发生任何修改、删除或替换，立即以 `tamper_detected` 中止执行并记录审计日志。

### 3. 强制生物识别与权限物理隔离
- **强制原生生物识别**：Passkey 注册与单次审批均强制 `UserVerification: required`，Android / iOS 必定唤起系统原生指纹或面容/锁屏验证。
- **MCP 与审批面隔离**：`gatepass mcp` 连接的本地 IPC（Unix Socket `0600` + Bearer Token / Windows Loopback + Bearer Token）**仅暴露只读查询、提交与事件等待接口**，物理上不存在审批或 Passkey 注册端点。
- **零常驻后台（On-Demand + Idle Auto-Exit）**：
  - `gatepass_status` / `gatepass_list_actions` 在网关未运行时直接本地只读检查，**不启动任何后台进程**；
  - 发起审批请求时自动通过文件锁（`serve.lock`）按需拉起 `gatepass serve --idle-timeout 2m --post-decision-grace 30s --ttl 5m`；
  - 存在 `pending`/`approved`/`executing` 请求期间空闲计时器绝不触发；全部请求结案并留出 30s 给手机页拉取回执后，网关自动优雅退出并清理 `ipc.sock` / `ipc.token` / `admin.sock` / `serve.lock`。
- **硬安全带 + 禁止 Shell 插值**：临时命令（`gatepass_request_adhoc`）与新增规则（`gatepass_request_add_action`）均严格使用绝对路径 + `argv` 数组直调 `exec.Command`（禁用 `sh`/`bash`/`cmd.exe`/`powershell` 等 Shell 解释器），内置硬安全带拦截 `rm -rf /`、`mkfs`、`dd of=/dev/disk*`、`shutdown`/`reboot` 等高危破坏性命令。
- **SSRF 防护回调 + 禁止公网监听**：`gatepass serve` 严格禁止绑定 `0.0.0.0` / `::`；可选 `callback_url` 仅允许 loopback（`127.0.0.1` / `localhost`）或 Tailscale（`100.64.0.0/10` / `*.ts.net`）。
- **防篡改脱敏审计链**：所有事件以 JSONL + SHA-256 哈希链写入 `~/.config/gatepass/audit.jsonl`（权限 `0600`），自动脱敏凭据/私钥/Token，可用 `gatepass audit-verify` 校验完整性。

---

## 快速开始

### 1. 编译单文件二进制

```bash
# macOS / 当前平台
go build -o ./gatepass ./cmd/gatepass

# 交叉编译 Windows amd64
GOOS=windows GOARCH=amd64 go build -o ./gatepass.exe ./cmd/gatepass
```

### 2. 开启 Tailscale HTTPS（推荐，仅需一步）

如果 `tailscale status --json` 中 `CertDomains` 为空：

1. 打开 Tailscale 控制台：[https://login.tailscale.com/admin/dns](https://login.tailscale.com/admin/dns)
2. 开启 **MagicDNS** 与 **HTTPS Certificates**。

GatePass 支持 4 种 TLS 模式：

| 模式 | 启动命令 | 说明 |
| --- | --- | --- |
| `tailscale-cert`（默认） | `./gatepass serve` | 自动调用 `tailscale cert <your-host>.<your-tailnet>.ts.net` 签发并缓存证书至 `~/.config/gatepass/certs/`，绑定 Tailscale IPv4 |
| `tailscale-serve` | `tailscale serve --bg https / http://127.0.0.1:8443`<br>`./gatepass serve --behind-tailscale-serve` | 由 `tailscale serve` 终结 443 HTTPS，GatePass 仅监听 `127.0.0.1:8443` |
| `custom-tls` | `./gatepass serve --tls-cert cert.pem --tls-key key.pem --rp-id <your-host>.<your-tailnet>.ts.net` | 使用自定义 TLS 证书 |
| `dev-local` | `./gatepass serve --dev-local` | 绑定 `127.0.0.1:8443`（`http://localhost:8443`），便于本机浏览器直接测试 WebAuthn |

### 3. 准备动作白名单与策略

```bash
mkdir -p ~/.config/gatepass
cp configs/actions.example.yaml ~/.config/gatepass/actions.yaml
```

`actions.yaml` 支持两条顶层策略开关：
- `allow_adhoc: true`：允许通过手机指纹单次批准提权临时命令（`gatepass_request_adhoc`）；
- `allow_add_action: true`：允许通过手机指纹批准向 `actions.yaml` 原子追加新规则并立即热加载（`gatepass_request_add_action`）。

> 生产提权请将白名单安装到 root / Administrator 只写的系统目录（macOS: `/etc/gatepass/actions.yaml`，Windows: `C:\ProgramData\GatePass\actions.yaml`）。

### 4. 绑定手机指纹（Passkey，无需手动常驻 `serve`）

直接运行：

```bash
./gatepass enroll
```

`gatepass enroll` 会按需拉起临时审批网关（或在 `--standalone` 模式下启动一次性绑定服务）并打印 5 分钟有效 HTTPS 链接与终端二维码。用连入同一 Tailscale 网络的手机扫码并点击 **「绑定本机指纹 / Passkey」** 即可完成注册，完成后网关自动退出。

---

## 接入 MCP 客户端与零轮询自动回调

GatePass 提供标准 MCP stdio JSON-RPC 2.0 Server（`gatepass mcp`），暴露 **8 个工具**：

| 工具 | 进程行为 | 说明 |
| --- | --- | --- |
| `gatepass_status` | **0 后台进程** | 只读查询网关运行态（`gateway_running`、`gateway_mode`）、Tailscale URL、Passkey 数量与提权 Helper 状态 |
| `gatepass_list_actions` | **0 后台进程** | 只读列出当前机器配置的白名单动作 |
| `gatepass_request_action` | 按需拉起 | 提交预置白名单动作审批（必填 `summary` + `reason`，支持 `inspect_files`、`wait_seconds` 与 `callback_url`） |
| `gatepass_uac_request` | 按需拉起 | Windows 专用：截取当前 `Winlogon`/UAC 安全桌面截图并提交手机指纹审批（`Alt+Y` 或归一化坐标点击） |
| `gatepass_request_adhoc` | 按需拉起 | 提交一次性临时命令（`elevated: true/false`，强制绝对路径 + `argv`，支持 `inspect_files`，无 Shell + 硬安全带 + TOCTOU 复验） |
| `gatepass_request_add_action` | 按需拉起 | 提议新增永久白名单规则（手机指纹批准后原子写入 `actions.yaml` 并热加载） |
| `gatepass_check_request` | 不拉起 | 查询已提交请求的当前状态、绑定文件指纹与执行输出 |
| `gatepass_wait_request` | 不拉起 | **事件驱动零轮询**阻塞等待请求结案（最长 600s） |

接入示例（任意 MCP 客户端或 Orca）：

```bash
orca bot tools add gatepass --command /path/to/gatepass --args mcp
```

### 事件驱动自动唤醒流程

1. Agent 调用 `gatepass_request_action` / `gatepass_request_adhoc` / `gatepass_request_add_action` / `gatepass_uac_request`（提供清晰的 `summary` 与 `reason`，可选 `inspect_files`），获得 `request_id` 与 Tailscale HTTPS 审批链接并发送给机主；
2. 同时运行零轮询等待命令：
   ```bash
   ./gatepass wait <request_id> --timeout 5m
   ```
   或调用 MCP 工具 `gatepass_wait_request`（亦可在提交时附带 `callback_url` 接收异步 JSON Webhook）；
3. 机主在手机审阅操作意图、精确命令及文件内容/哈希后按压指纹批准；执行前完成 TOCTOU SHA-256 复验并执行，完成的**同一毫秒**后端关闭该请求的 `done` 通道，`gatepass wait` 立刻打印完整 JSON 回执并退出（`completed` 退出码 `0`，`denied`/`expired`/`failed` 退出码 `1`）；
4. 结案 30 秒后，`gatepass serve` 自动优雅退出，主机恢复 **0 常驻后台进程**。

---

## 平台提权组件安装与验证

### macOS（零常驻推荐模型）

1. **日常审批网关（默认：0 常驻，无需安装任何 LaunchAgent）**
   - 直接使用 `gatepass mcp` / `gatepass enroll` 即可自动按需拉起并在空闲/结案 30s 后自动退出。
   - 如确有需求保持常驻网关，可选用非 `sudo` 用户级脚本 `bash scripts/install-gateway-macos.sh`（卸载：`bash scripts/install-gateway-macos.sh --uninstall`）。
2. **按需提权 Root LaunchDaemon（仅需执行 `requires_helper: true` / `elevated: true` 动作时一次性 `sudo` 安装）**

```bash
go build -o ./gatepass ./cmd/gatepass
sudo bash scripts/install-macos.sh ./gatepass ./configs/actions.example.yaml
```

脚本会安装并配置：
- `/usr/local/libexec/gatepass-helper`（`root:wheel 0755`）
- `/etc/gatepass/actions.yaml`（`root:wheel 0644`，helper 严格校验 root 所有权与不可被非 root 写入）
- `/Library/LaunchDaemons/com.gatepass.helper.plist`（通过 `launchd` `inetdCompatibility` Unix Socket `/var/run/gatepass-helper.sock` 按需拉起，执行完即退出，空闲 **0 常驻 root 进程**）
- **内核级 Peer UID 鉴权**：自动绑定当前非 root 用户的 UID（可通过第 3 参数或 `GATEPASS_ALLOWED_UID` 指定），通过 `LOCAL_PEERCRED` 强制仅允许 `root (0)` 与授权用户 UID 连接提权 Socket。

验证 macOS LaunchDaemon 安装：

```bash
# 检查 socket 已由 launchd 创建且空闲时无常驻 helper 进程
ls -la /var/run/gatepass-helper.sock
pgrep -fl gatepass-helper || echo "0 idle helper processes"

# 检查 helper 状态（应报告 helper_available: true）
printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gatepass_status","arguments":{}}}\n' | ./gatepass mcp
```

### Windows（Winlogon / UAC 安全桌面穿透服务）

以 **管理员身份** 运行 PowerShell：

```powershell
# 1. 编译（或将交叉编译好的 gatepass.exe 拷贝至 Windows 主机）
go build -o .\gatepass.exe .\cmd\gatepass

# 2. 安装并启动 GatePassSecDesk（LocalSystem 服务）与管理员只写白名单目录
.\scripts\install-windows.ps1 -BinaryPath .\gatepass.exe
```

脚本会完成：
- 将二进制复制到 `C:\Program Files\GatePass\gatepass.exe`；
- 将白名单安装到 `C:\ProgramData\GatePass\actions.yaml` 并锁定 ACL（仅 `SYSTEM` 与 `Administrators` 可写，普通用户只读）；
- 注册并启动 `GatePassSecDesk`（`LocalSystem` 服务），自动拉起控制台会话 `SYSTEM` Agent（`secdesk-agent`），通过 `WinSta0` + `OpenInputDesktop`/`SetThreadDesktop` 穿透 `Winlogon` 安全桌面。

支持能力：
- 实时识别 `Winlogon`（UAC / 锁屏）与 `Default` 桌面；
- GDI `CreateDIBSection` + `StretchBlt` 实时截取 UAC 画面并嵌入手机审批页；
- 手机指纹批准后，仅在确认当前仍处于安全桌面（`OpInputSecure`）时发送 `Alt+Y` 或点击指定归一化坐标；
- 支持通过 `OpExecAction` / `OpExecAdhoc` / `OpAddAction` 执行白名单动作、临时提权命令与原子规则追加（执行前同样执行 TOCTOU SHA-256 校验）。

#### Windows `secdesk` UAC 端到端验证步骤

```powershell
# 1. 确认 GatePassSecDesk 服务处于 Running 状态
Get-Service GatePassSecDesk

# 2. 验证 MCP 状态查询可识别 Windows SecDesk 管道（\\.\pipe\GatePassSecDesk）
'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gatepass_status","arguments":{}}}' | .\gatepass.exe mcp

# 3. 绑定手机 Passkey（若尚未绑定）
.\gatepass.exe enroll

# 4. 触发任意 UAC 弹窗（例如以管理员运行一个安装程序或 `Start-Process cmd -Verb RunAs`）
#    随后由 Agent 调用 MCP 工具 `gatepass_uac_request`（传入 mode="yes"、summary 与 reason）：
#    - 手机打开审批链接即可看到实时 UAC 安全桌面截图与操作意图；
#    - 按压手机指纹批准后，GatePassSecDesk 校验仍处于 Winlogon 安全桌面并发送 Alt+Y 自动通过 UAC。

# 5. 如需卸载 Windows 服务（管理员 PowerShell）：
.\gatepass.exe secdesk-uninstall
```

---

## 审计日志校验

```bash
./gatepass audit-verify
```

校验 `~/.config/gatepass/audit.jsonl` 的每条记录 SHA-256 哈希链是否连续完整、未被篡改。

---

## 许可证与致谢

- 本项目采用 **MIT License** 开源，详见 [LICENSE](./LICENSE)。
- Windows `internal/secdesk/` 安全桌面穿透架构与二进制帧协议参考并改编自 `yetone/alma`（MIT License），完整第三方许可证与声明见 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。
