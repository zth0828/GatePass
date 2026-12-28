#!/usr/bin/env bash
set -euo pipefail

# GatePass v0.4 macOS Privileged Helper Installer (Root-of-Trust WebAuthn + TOCTOU Staging)
# Installs:
#   1. /usr/local/libexec/gatepass-helper       (root:wheel 0755)
#   2. /etc/gatepass/actions.yaml               (root:wheel 0644, root-owned allowlist)
#   3. /etc/gatepass/credentials.json           (root:wheel 0644, authoritative v2 RP/passkeys)
#   4. /var/run/gatepass-helper/                (root:wheel 0700, single-use challenge state)
#   5. /var/run/gatepass-helper/stage/          (root:wheel 0700, anti-TOCTOU staging dir)
#   6. /Library/LaunchDaemons/com.gatepass.helper.plist (socket-activated, zero idle daemon)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BIN_SRC="${1:-${REPO_ROOT}/gatepass}"
ACTIONS_SRC="${2:-${REPO_ROOT}/configs/actions.example.yaml}"
ALLOWED_UID="${3:-${GATEPASS_ALLOWED_UID:-}}"

HELPER_DST="/usr/local/libexec/gatepass-helper"
ETC_DIR="/etc/gatepass"
ACTIONS_DST="${ETC_DIR}/actions.yaml"
CREDS_DST="${ETC_DIR}/credentials.json"
STATE_DIR="/var/run/gatepass-helper"
STAGE_DIR="${STATE_DIR}/stage"
PLIST_DST="/Library/LaunchDaemons/com.gatepass.helper.plist"
SOCKET_PATH="/var/run/gatepass-helper.sock"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: install-macos.sh must be run on macOS." >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: please run with sudo:" >&2
  echo "  sudo bash scripts/install-macos.sh [path/to/gatepass] [path/to/actions.yaml] [allowed_uid]" >&2
  exit 1
fi

if [[ ! -x "${BIN_SRC}" ]]; then
  echo "Error: compiled gatepass binary not found or not executable at: ${BIN_SRC}" >&2
  echo "Build first with: go build -o gatepass ./cmd/gatepass" >&2
  exit 1
fi

if [[ ! -f "${ACTIONS_SRC}" ]]; then
  echo "Error: actions config not found at: ${ACTIONS_SRC}" >&2
  exit 1
fi

# Resolve the non-root owner UID permitted to dial the root helper socket.
# Supports explicit 3rd arg, GATEPASS_ALLOWED_UID, sudo (SUDO_UID), file owner of ACTIONS_SRC,
# or the active console user (for osascript `with administrator privileges`).
if [[ -z "${ALLOWED_UID}" ]]; then
  if [[ -n "${SUDO_UID:-}" && "${SUDO_UID}" != "0" ]]; then
    ALLOWED_UID="${SUDO_UID}"
  else
    SRC_UID="$(stat -f %u "${ACTIONS_SRC}" 2>/dev/null || echo 0)"
    if [[ "${SRC_UID}" != "0" && -n "${SRC_UID}" ]]; then
      ALLOWED_UID="${SRC_UID}"
    else
      ALLOWED_UID="$(stat -f %u /dev/console 2>/dev/null || echo 0)"
    fi
  fi
fi

if ! [[ "${ALLOWED_UID}" =~ ^[0-9]+$ ]] || [[ "${ALLOWED_UID}" == "0" ]]; then
  echo "Error: could not determine non-root allowed UID (got '${ALLOWED_UID}')." >&2
  echo "Pass it explicitly as the 3rd argument: sudo bash scripts/install-macos.sh <bin> <actions.yaml> <uid>" >&2
  exit 1
fi

# Resolve owner home directory to optionally migrate existing user credentials.json during upgrade.
OWNER_USER="$(id -un "${ALLOWED_UID}" 2>/dev/null || true)"
OWNER_HOME=""
if [[ -n "${OWNER_USER}" ]]; then
  OWNER_HOME="$(dscl . -read "/Users/${OWNER_USER}" NFSHomeDirectory 2>/dev/null | awk '{print $2}' || true)"
fi

echo "==> Installing root-owned helper binary to ${HELPER_DST}"
install -d -m 0755 -o root -g wheel /usr/local/libexec
install -m 0755 -o root -g wheel "${BIN_SRC}" "${HELPER_DST}"

echo "==> Installing root-owned allowlist config to ${ACTIONS_DST}"
install -d -m 0755 -o root -g wheel "${ETC_DIR}"
if [[ -f "${ACTIONS_DST}" ]]; then
  echo "    Existing ${ACTIONS_DST} preserved (backup copy written to ${ACTIONS_DST}.example)."
  install -m 0644 -o root -g wheel "${ACTIONS_SRC}" "${ACTIONS_DST}.example"
else
  install -m 0644 -o root -g wheel "${ACTIONS_SRC}" "${ACTIONS_DST}"
fi

echo "==> Provisioning root-owned credentials store at ${CREDS_DST}"
if [[ -f "${CREDS_DST}" ]]; then
  chown root:wheel "${CREDS_DST}"
  chmod 0644 "${CREDS_DST}"
  echo "    Existing ${CREDS_DST} preserved (root:wheel 0644)."
elif [[ -n "${OWNER_HOME}" && -f "${OWNER_HOME}/.config/gatepass/credentials.json" ]] && command -v python3 >/dev/null 2>&1; then
  USER_CREDS="${OWNER_HOME}/.config/gatepass/credentials.json"
  DETECTED_RP_ID="${GATEPASS_RP_ID:-}"
  DETECTED_RP_ORIGIN="${GATEPASS_RP_ORIGIN:-}"
  if [[ -z "${DETECTED_RP_ID}" ]] && command -v tailscale >/dev/null 2>&1; then
    DETECTED_RP_ID="$(tailscale status --json 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print((d.get("Self",{}).get("DNSName") or "").rstrip("."))' 2>/dev/null || true)"
  fi
  if [[ -z "${DETECTED_RP_ORIGIN}" && -n "${DETECTED_RP_ID}" ]]; then
    DETECTED_RP_ORIGIN="https://${DETECTED_RP_ID}:8443"
  fi
  python3 - "${USER_CREDS}" "${CREDS_DST}" "${DETECTED_RP_ID}" "${DETECTED_RP_ORIGIN}" <<'PYEOF'
import json, sys

src, dst, rp_id, rp_origin = sys.argv[1:5]
with open(src, "r", encoding="utf-8") as f:
    data = json.load(f)

data["version"] = 2
if rp_id and not data.get("rp_id"):
    data["rp_id"] = rp_id
if rp_origin and not data.get("rp_origins"):
    data["rp_origins"] = [rp_origin]

with open(dst, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PYEOF
  chown root:wheel "${CREDS_DST}"
  chmod 0644 "${CREDS_DST}"
  if [[ -n "${DETECTED_RP_ID}" ]]; then
    echo "    Migrated existing passkeys from ${USER_CREDS} -> ${CREDS_DST} (rp_id=${DETECTED_RP_ID}, root:wheel 0644)."
  else
    echo "    Copied passkeys from ${USER_CREDS} -> ${CREDS_DST}, but could not auto-detect rp_id."
    echo "    Run: sudo ${HELPER_DST} enroll --root   (to record authoritative rp_id/rp_origins)"
  fi
else
  echo "    No existing credentials migrated. After install, enroll your phone passkey as root:"
  echo "      sudo ${HELPER_DST} enroll --root"
fi

echo "==> Provisioning root-only helper state & anti-TOCTOU staging directories"
install -d -m 0700 -o root -g wheel "${STATE_DIR}"
install -d -m 0700 -o root -g wheel "${STAGE_DIR}"

echo "==> Writing socket-activated LaunchDaemon plist to ${PLIST_DST} (allowed peer UID: ${ALLOWED_UID})"
cat > "${PLIST_DST}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.gatepass.helper</string>

  <key>ProgramArguments</key>
  <array>
    <string>${HELPER_DST}</string>
    <string>helper</string>
    <string>--inetd</string>
    <string>--config</string>
    <string>${ACTIONS_DST}</string>
    <string>--credentials</string>
    <string>${CREDS_DST}</string>
    <string>--state-dir</string>
    <string>${STATE_DIR}</string>
    <string>--staging-dir</string>
    <string>${STAGE_DIR}</string>
    <string>--allowed-uid</string>
    <string>${ALLOWED_UID}</string>
  </array>

  <key>UserName</key>
  <string>root</string>

  <key>GroupName</key>
  <string>wheel</string>

  <key>KeepAlive</key>
  <false/>

  <key>inetdCompatibility</key>
  <dict>
    <key>Wait</key>
    <false/>
  </dict>

  <key>Sockets</key>
  <dict>
    <key>Listeners</key>
    <dict>
      <key>SockFamily</key>
      <string>Unix</string>
      <key>SockPathName</key>
      <string>${SOCKET_PATH}</string>
      <key>SockPathMode</key>
      <integer>438</integer>
    </dict>
  </dict>

  <key>StandardErrorPath</key>
  <string>/var/log/gatepass-helper.err.log</string>
</dict>
</plist>
EOF

chown root:wheel "${PLIST_DST}"
chmod 0644 "${PLIST_DST}"
plutil -lint "${PLIST_DST}"

echo "==> Reloading com.gatepass.helper LaunchDaemon"
launchctl bootout system/com.gatepass.helper 2>/dev/null || launchctl bootout system "${PLIST_DST}" 2>/dev/null || true
rm -f "${SOCKET_PATH}"
launchctl bootstrap system "${PLIST_DST}"

if [[ ! -S "${SOCKET_PATH}" ]]; then
  echo "Error: LaunchDaemon loaded but socket ${SOCKET_PATH} was not created." >&2
  exit 1
fi

echo ""
echo "GatePass v0.4 macOS helper installed successfully!"
echo "  Binary:      ${HELPER_DST}"
echo "  Actions:     ${ACTIONS_DST} (root:wheel 0644)"
echo "  Credentials: ${CREDS_DST} (root:wheel 0644)"
echo "  State Dir:   ${STATE_DIR} (root:wheel 0700)"
echo "  Stage Dir:   ${STAGE_DIR} (root:wheel 0700)"
echo "  Socket:      ${SOCKET_PATH} (on-demand launchd socket activation; v0.4 signed-only)"
echo "  Peer Auth:   kernel LOCAL_PEERCRED restricted to root (0) and UID ${ALLOWED_UID} + WebAuthn UV=1"
