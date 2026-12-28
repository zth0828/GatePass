# Third-Party Notices

GatePass incorporates architectural patterns and code adaptations from the following open-source projects, as well as Go module dependencies declared in `go.mod`.

---

## yetone/alma (MIT License)

The Windows secure-desktop (`Winlogon` / UAC) penetration architecture and framing protocol in `internal/secdesk/` are adapted from `yetone/alma` (`desktop-native/internal/secdesk/`), specifically the LocalSystem Windows Service + Console-Session SYSTEM Agent design, `OpenInputDesktop` / `SetThreadDesktop` desktop switching, GDI `CreateDIBSection` + `StretchBlt` screen capture, named pipe console-session verification, and length-prefixed binary framing protocol.

```text
MIT License

Copyright (c) 2025-2026 yetone

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## Direct Go Module Dependencies

- `github.com/go-webauthn/webauthn` (BSD-3-Clause License) — FIDO2/WebAuthn server verification.
- `golang.org/x/sys` (BSD-3-Clause License) — OS-level syscall bindings (Unix / Windows).
- `gopkg.in/yaml.v3` (MIT / Apache-2.0 License) — YAML allowlist configuration parser.
- `github.com/skip2/go-qrcode` (MIT License) — Terminal QR code generation for enrollment URLs.
