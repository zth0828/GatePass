#!/usr/bin/env bash
set -euo pipefail

# GatePass macOS User-Level Gateway LaunchAgent Installer (NO sudo!)
# Installs:
#   1. ~/.local/bin/gatepass                            (0755 user binary)
#   2. ~/Library/LaunchAgents/com.gatepass.serve.plist  (RunAtLoad=true, KeepAlive=true, --ttl 5m)
#   3. Logs to ~/.config/gatepass/serve.log
#
# Usage:
#   bash scripts/install-gateway-macos.sh [path/to/gatepass] [--ttl 5m]
#   bash scripts/install-gateway-macos.sh --uninstall

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

LABEL="com.gatepass.serve"
LAUNCH_AGENTS_DIR="${HOME}/Library/LaunchAgents"
PLIST_DST="${LAUNCH_AGENTS_DIR}/${LABEL}.plist"
BIN_DIR="${HOME}/.local/bin"
BIN_DST="${BIN_DIR}/gatepass"
CONFIG_DIR="${HOME}/.config/gatepass"
LOG_PATH="${CONFIG_DIR}/serve.log"

BIN_SRC="${REPO_ROOT}/gatepass"
TTL="5m"
UNINSTALL=0

usage() {
  cat <<EOF
GatePass macOS User-Level Gateway Installer (LaunchAgent, no sudo)

Usage:
  bash scripts/install-gateway-macos.sh [path/to/gatepass] [--ttl <duration>]
  bash scripts/install-gateway-macos.sh --uninstall

Options:
  --bin <path>     Path to compiled gatepass binary (default: ${REPO_ROOT}/gatepass)
  --ttl <duration> Approval request TTL passed to gatepass serve (default: 5m)
  --uninstall      Stop and remove the user LaunchAgent plist
  -h, --help       Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    --bin)
      if [[ $# -lt 2 ]]; then
        echo "Error: --bin requires a path argument." >&2
        exit 2
      fi
      BIN_SRC="$2"
      shift 2
      ;;
    --ttl)
      if [[ $# -lt 2 ]]; then
        echo "Error: --ttl requires a duration argument (e.g. 5m)." >&2
        exit 2
      fi
      TTL="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "Error: unknown flag: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      BIN_SRC="$1"
      shift
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: install-gateway-macos.sh must be run on macOS." >&2
  exit 1
fi

if [[ "${EUID}" -eq 0 ]]; then
  echo "Error: do NOT run install-gateway-macos.sh with sudo." >&2
  echo "This script installs a user-level LaunchAgent in ~/Library/LaunchAgents." >&2
  echo "For the optional root privileged helper, use: sudo bash scripts/install-macos.sh" >&2
  exit 1
fi

UID_NUM="$(id -u)"
DOMAIN_TARGET="gui/${UID_NUM}"
SERVICE_TARGET="${DOMAIN_TARGET}/${LABEL}"

if [[ "${UNINSTALL}" -eq 1 ]]; then
  echo "==> Stopping and removing ${LABEL} LaunchAgent"
  launchctl bootout "${SERVICE_TARGET}" 2>/dev/null || true
  launchctl bootout "${DOMAIN_TARGET}" "${PLIST_DST}" 2>/dev/null || true
  rm -f "${PLIST_DST}"
  echo "GatePass user LaunchAgent uninstalled."
  echo "Note: User config and Passkeys in ${CONFIG_DIR} were preserved."
  exit 0
fi

if [[ ! -x "${BIN_SRC}" ]]; then
  echo "Error: compiled gatepass binary not found or not executable at: ${BIN_SRC}" >&2
  echo "Build first with: go build -o ./gatepass ./cmd/gatepass" >&2
  exit 1
fi

echo "==> Preparing user directories"
mkdir -p "${LAUNCH_AGENTS_DIR}" "${BIN_DIR}" "${CONFIG_DIR}"
chmod 700 "${CONFIG_DIR}"

echo "==> Installing gatepass binary to ${BIN_DST}"
install -m 0755 "${BIN_SRC}" "${BIN_DST}"

echo "==> Writing user LaunchAgent plist to ${PLIST_DST}"
cat > "${PLIST_DST}" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${LABEL}</string>

  <key>ProgramArguments</key>
  <array>
    <string>${BIN_DST}</string>
    <string>serve</string>
    <string>--ttl</string>
    <string>${TTL}</string>
  </array>

  <key>RunAtLoad</key>
  <true/>

  <key>KeepAlive</key>
  <true/>

  <key>ThrottleInterval</key>
  <integer>5</integer>

  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/Applications/Tailscale.app/Contents/MacOS:/usr/bin:/bin:/usr/sbin:/sbin</string>
    <key>HOME</key>
    <string>${HOME}</string>
  </dict>

  <key>StandardOutPath</key>
  <string>${LOG_PATH}</string>

  <key>StandardErrorPath</key>
  <string>${LOG_PATH}</string>
</dict>
</plist>
EOF

chmod 0644 "${PLIST_DST}"
plutil -lint "${PLIST_DST}" >/dev/null

echo "==> Loading ${LABEL} into ${DOMAIN_TARGET}"
launchctl bootout "${SERVICE_TARGET}" 2>/dev/null || true
launchctl bootout "${DOMAIN_TARGET}" "${PLIST_DST}" 2>/dev/null || true
launchctl bootstrap "${DOMAIN_TARGET}" "${PLIST_DST}"

echo ""
echo "GatePass user LaunchAgent installed and started!"
echo "  Label:  ${LABEL}"
echo "  Binary: ${BIN_DST}"
echo "  Plist:  ${PLIST_DST}"
echo "  TTL:    ${TTL}"
echo "  Log:    ${LOG_PATH}"
echo ""
echo "Useful commands:"
echo "  Status:    launchctl list | grep gatepass"
echo "  Logs:      tail -f ${LOG_PATH}"
echo "  Uninstall: bash scripts/install-gateway-macos.sh --uninstall"
