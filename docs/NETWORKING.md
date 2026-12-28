# 其他组网方式指南

GatePass 的核心安全前提是：**绝不直接监听公网 `0.0.0.0` / `::`，且手机 WebAuthn 必须运行在可信 HTTPS 域名上**。除了默认推荐的 Tailscale 外，还可以按如下方式接入其他私网或反向代理。

## 1. Tailscale（默认推荐）

开启 **MagicDNS** 与 **HTTPS Certificates** 后零配置运行：

```bash
gatepass serve
```

如需交由 `tailscale serve` 终结 443 HTTPS（网关仅监听回环）：

```bash
tailscale serve --bg https / http://127.0.0.1:8443
gatepass serve --behind-tailscale-serve
```

## 2. Headscale（自建控制平面）

客户端加入自建 Headscale 网络后同样获得 `100.64.0.0/10` 地址与 MagicDNS 域名。若控制平面已支持签发证书，可直接使用默认 `tailscale-cert` 模式；否则配合 `custom-tls` 或本地反代：

```bash
gatepass serve --tls-mode custom-tls \
  --bind <your-headscale-ip> \
  --tls-cert /path/to/fullchain.pem \
  --tls-key /path/to/privkey.pem \
  --rp-id <your-host.example.ts.net>
```

## 3. ZeroTier / WireGuard + Caddy 或 Nginx

GatePass 的 `ValidateBindHost` 仅允许绑定回环地址（`127.0.0.1` / `::1`）或 Tailscale CGNAT/ULA 地址。使用 ZeroTier 或 WireGuard 时，请让 GatePass **仅监听 `127.0.0.1:8443`**，再由 Caddy / Nginx 监听私网接口并终结可信 HTTPS：

```bash
gatepass serve --tls-mode tailscale-serve --rp-id gatepass.internal.example.com
```

示例 Caddyfile（仅监听私网 IP，勿暴露到公网）：

```caddyfile
gatepass.internal.example.com {
    bind <your-wg-or-zt-ip>
    reverse_proxy 127.0.0.1:8443
}
```

## 4. Cloudflare Tunnel（务必叠加 Zero Trust）

> [!WARNING]
> 若通过 Cloudflare Tunnel 暴露至公网域名，**必须**先配置 **Cloudflare Access（Zero Trust）** 访问策略（仅放行机主邮箱/设备），切勿将 GatePass 直接裸露给公网匿名访问。

1. 启动 GatePass 仅监听本机回环：
   ```bash
   gatepass serve --tls-mode tailscale-serve \
     --rp-id gatepass.example.com \
     --rp-origin https://gatepass.example.com
   ```
2. 在 `cloudflared` 中将 `https://gatepass.example.com` 指向 `http://127.0.0.1:8443`；
3. 为 `gatepass.example.com` 启用 Cloudflare Access 策略，再执行 `gatepass enroll --root`（保持 `rp_id` 与访问域名严格一致）。

## Webhook `callback_url` 注意事项

为防止 SSRF，`ValidateCallbackURL` 仅放行回环（`127.0.0.1` / `::1` / `localhost`）与 Tailscale 网段/`*.ts.net`。使用其他组网方式时，建议将回调接收端放在本机回环 `http://127.0.0.1:<port>/...` 或改用 `gatepass wait <request_id>`。
