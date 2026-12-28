# Changelog

All notable changes to GatePass are documented in this file.

## v0.4.0 (2026-12-28)

v0.4.0 将特权审批信任根从用户态 `gatepass serve` 彻底上移至特权端（macOS `root` LaunchDaemon / Windows `LocalSystem` `GatePassSecDesk`），并完成 Windows 11 与 OPPO Find X8 Ultra 全链路实机验收。

### Security & Root-of-Trust Architecture
- **`credentials.json` v2**：新增 `gatepass enroll --root`，在系统只写目录（`/etc/gatepass/credentials.json`、`C:\ProgramData\GatePass\credentials.json`）固化权威 `rp_id`、`rp_origins` 与 Passkey 凭证。
- **特权端独立 WebAuthn 验签**：新增共享引擎 `internal/helper/verifier.go`（`PrivilegedVerifier`），在特权边界内独立生成 challenge、验签 `UV=1` 断言、发现并哈希关联文件，仅执行特权侧保存的规范载荷。
- **Windows `GatePassSecDesk` 协议 v2**：新增 `OpMintChallenge (10)` 与 `OpExecuteSigned (11)`；命名管道仅保留只读 `OpHello` / `OpState` / `OpGrab` 未鉴权，彻底禁用旧未鉴权操作码（`OpInput`、`OpSAS`、`OpInputSecure`、`OpExecAction`、`OpExecAdhoc`、`OpAddAction`），统一返回 `ErrUnauthenticatedOpDisabled`。
- **防重放 Challenge 持久化**：新增 `internal/auth/challenge_store.go`，基于 OS 排他锁（Unix `flock` / Windows `LockFileEx`）原子单次消费，限制并发数量与 TTL（30s–300s）。
- **隔离暂存防 TOCTOU（`StageAndVerifyBindings`）**：验签通过后以 Unix `O_NOFOLLOW` 或 Windows `FILE_SHARE_READ` + `FILE_FLAG_OPEN_REPARSE_POINT` 将绑定文件拷贝并复算 SHA-256 至特权私有 `staging\` 目录，重写命令参数指向暂存副本；发现任何篡改立即以 `tamper_detected` 零执行中止。
- **安全默认值**：`configs/actions.example.yaml` 与 `scripts/install-windows.ps1` 生成的默认配置均将 `allow_adhoc`、`allow_add_action` 设为 `false`；无 `actions.yaml` 启动兜底同样默认 `false`。
- **Windows 私有目录 ACL 加固**：`scripts/install-windows.ps1` 改用语言无关 well-known SID（`*S-1-5-18`、`*S-1-5-32-544`、`*S-1-5-32-545`），先锁 ACL 再落盘，并为 `state\`、`staging\`、`certs\` 设置仅 `SYSTEM` + `Administrators` 可访问的私有权限（无 `Users` ACE），同时校验每条 `icacls` 与安装命令退出码。
- **Windows 本地 IPC 防外发**：`internal/ipc/transport_windows.go` 中 `dialLoopback` 严格校验目标地址仅限 `127.0.0.1:<port>` 或 `[::1]:<port>`。
- **参数 SHA-256 失败闭合**：特权端对配置了 `sha256` 的 `path` 参数强制校验，防止调用方省略 `ExpectedArtifacts` 或路径消失时绕过检查。

### Compatibility & Reliability Fixes
- **Android / OPPO Passkey `transports` 透传修复**：`MintChallengeResponse` 新增可选 `allowed_credential_transports`，`handleApproveBegin` 原样下发 `transports`（并在旧版 helper/服务缺失该字段时安全回退 `["hybrid", "internal"]`），解决 OPPO Find X8 Ultra（`oplusfido-ps-001`）在 `HelperSigned` 流程下报「未发现任何通行密钥」的问题。
- **透传 `--ttl` 至特权 Challenge**：4 处 `MintPrivilegedChallenge` 调用均显式传递 `TTLSeconds: int(g.Approvals.DefaultTTL().Seconds())`（受 `ClampChallengeTTL` 5 分钟上限约束）。
- **跨平台路径与 Windows 测试修复**：
  - `isAbsoluteCrossPlatform` 兼容 POSIX `/` 绝对路径，解决 Windows 加载含 macOS 条目的 `actions.example.yaml` 失败问题；
  - Windows `allowed_prefixes` 改为大小写无关前缀匹配；
  - `internal/config/config_test.go` 在无 symlink 权限的 Windows 环境显式 `t.Skip`；
  - `internal/mcp/server_test.go` 在 Windows 为测试二进制补齐 `.exe` 后缀。
- **Windows 稳定性与编码**：
  - 子进程输出改为 16 KB 有界缓冲并集成零依赖 `kernel32.MultiByteToWideChar` 自动解码（支持中文 Win11 CP936/GBK → UTF-8）；
  - `broker.serve` 停止时主动唤醒阻塞的 `ConnectNamedPipe`；
  - 统一多显示器 `PrimaryRect` / `VirtualRect` 坐标映射，修复 `ApproveUACClick` 多屏负坐标偏移；
  - `agent_windows.go` 桌面名比较改用 `strings.EqualFold`，补充 `SetProcessWindowStation`、`SendInput` 与 `SoftwareSASGeneration` 检查；
  - `install_windows.go` 使用 `os.CreateTemp` 避免固定 `.new` 冲突并检查 `SetRecoveryActions` 错误。
- **回调与空闲退出竞态修复**：`DeliverCallback` 纳入 `callbacksWG` 与 `IdleTracker.AddActiveCounter`，避免 `post-decision-grace` 过短时提前退出截断异步 Webhook 回调。
- **可观测性**：`gatepass_status` 新增向后兼容字段 `actions_error`（不再静默吞掉 `actions.yaml` 解析错误）；MCP `serverInfo.version` 统一升级至 `0.4.0`。

### Live Verification Matrix
- **Windows 11（`windows/amd64` + 手机 Passkey）**：
  - `go vet ./...`、`go test -count=1 ./...`（10/10 有测试包全绿）、`GOOS=darwin go build ./...`、`scripts/install-windows.ps1` AST 校验全部通过；
  - 0 常驻 `gatepass mcp` 只读验证通过（`serverInfo.version: 0.4.0`，中文 UTF-8 正常）；
  - 端到端实机验证通过：手机指纹弹出并验签、TOCTOU `tamper_detected`（9 ms 零执行拦截）、真实 `Winlogon` UAC 截图 + `Alt+Y` 放行（8 ms）、18 条审计哈希链校验全部 OK。
- **macOS（`darwin/arm64` + LaunchDaemon + 手机 Passkey）**：
  - 核心单测与 `PrivilegedVerifier` 全流程端到端验证通过；
  - 实机自升级验证通过（`0` Mac 密码弹窗、`1.1s` 指纹自升级完成、未鉴权 socket 拒连、21 条审计哈希链校验 OK、结案后恢复 `0` 常驻进程）。

## v0.3.0 (2026-12-28)

- 初始开源版本：零常驻后台的 WebAuthn 单次审批网关与 MCP Server。
- WYSIWYS（强制 `summary` + `reason`）、`internal/artifact` 自动发现与文件快照、载荷绑定 challenge 与执行前 SHA-256 复验。
- MCP stdio 8 工具（`gatepass_status` / `gatepass_list_actions` 0 后台进程，写入工具按需拉起 + 空闲自动退出）、`gatepass wait` 零轮询事件通道与 `callback_url`（SSRF 防护）。
- 支持 macOS `launchd` `inetdCompatibility` Socket 按需提权 Helper 与 Windows `GatePassSecDesk` 安全桌面穿透服务。
- 防篡改 JSONL SHA-256 审计链与 `gatepass audit-verify`。
