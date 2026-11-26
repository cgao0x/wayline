#!/usr/bin/env bash
set -euo pipefail

if [[ "${1:-}" == "--uninstall" ]]; then
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Please run with sudo: sudo $0 --uninstall" >&2
    exit 1
  fi
  systemctl disable --now ot-daemon.service 2>/dev/null || true
  rm -f /etc/systemd/system/ot-daemon.service /usr/local/bin/ot-daemon
  systemctl daemon-reload
  echo "ot-daemon uninstalled."
  exit 0
fi

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Please run with sudo: sudo $0 [path-to-ot-daemon]" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DAEMON_SRC="${1:-$REPO_ROOT/target/release/ot-daemon}"

if [[ ! -f "$DAEMON_SRC" ]]; then
  echo "ot-daemon binary not found at: $DAEMON_SRC" >&2
  exit 1
fi

MIHOMO_BIN="${OPENTRUTH_MIHOMO_BIN:-}"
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

TARGET_UID="${OPENTRUTH_ALLOWED_UID:-${SUDO_UID:-${PKEXEC_UID:-1000}}}"

install -Dm755 "$DAEMON_SRC" /usr/local/bin/ot-daemon
mkdir -p /etc/systemd/system /var/lib/opentruth

cat > /etc/systemd/system/ot-daemon.service <<EOF
[Unit]
Description=OpenTruth Privileged Network Watchdog Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/ot-daemon
Restart=on-failure
RestartSec=2s
RuntimeDirectory=opentruth
RuntimeDirectoryMode=0755
StateDirectory=opentruth
Environment=OPENTRUTH_DAEMON_IPC=/run/opentruth/daemon.sock
Environment=OPENTRUTH_ALLOWED_UID=${TARGET_UID}
Environment=OPENTRUTH_MIHOMO_BIN=${MIHOMO_BIN}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now ot-daemon.service
echo "ot-daemon.service installed and started (UID=${TARGET_UID}, mihomo=${MIHOMO_BIN})."
