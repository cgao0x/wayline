#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--uninstall" ]]; then
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Please run with sudo: sudo $0 --uninstall" >&2
    exit 1
  fi
  systemctl disable --now wl-daemon.service 2>/dev/null || true
  rm -f /etc/systemd/system/wl-daemon.service /usr/local/bin/wl-daemon
  systemctl daemon-reload
  echo "wl-daemon uninstalled."
  exit 0
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Please run with sudo: sudo $0 [path-to-wl-daemon]" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DAEMON_SRC="${1:-$REPO_ROOT/target/release/wl-daemon}"

if [[ ! -f "$DAEMON_SRC" ]]; then
  echo "wl-daemon binary not found at: $DAEMON_SRC" >&2
  exit 1
fi

MIHOMO_BIN="${WAYLINE_MIHOMO_BIN:-}"
if [[ -z "$MIHOMO_BIN" ]]; then
  for candidate in \
    "$REPO_ROOT/target/release/mihomo" \
    "/usr/local/bin/mihomo" \
    "/usr/bin/mihomo" \
    "/usr/local/bin/verge-mihomo" \
    "/usr/bin/verge-mihomo"; do
    if [[ -e "$candidate" ]]; then
      MIHOMO_BIN="$(readlink -f "$candidate" || echo "$candidate")"
      break
    fi
  done
fi

if [[ -z "$MIHOMO_BIN" ]]; then
  echo "Could not locate mihomo or verge-mihomo binary." >&2
  exit 1
fi

TARGET_UID="${WAYLINE_ALLOWED_UID:-${SUDO_UID:-${PKEXEC_UID:-1000}}}"

install -Dm755 "$DAEMON_SRC" /usr/local/bin/wl-daemon
mkdir -p /etc/systemd/system /var/lib/wayline

cat > /etc/systemd/system/wl-daemon.service <<EOF
[Unit]
Description=Wayline Privileged Network Watchdog Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/wl-daemon
Restart=on-failure
RestartSec=2s
RuntimeDirectory=wayline
RuntimeDirectoryMode=0755
StateDirectory=wayline
Environment=WAYLINE_DAEMON_IPC=/run/wayline/daemon.sock
Environment=WAYLINE_ALLOWED_UID=${TARGET_UID}
Environment=WAYLINE_MIHOMO_BIN=${MIHOMO_BIN}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now wl-daemon.service
echo "wl-daemon.service installed and started (UID=${TARGET_UID}, mihomo=${MIHOMO_BIN})."
