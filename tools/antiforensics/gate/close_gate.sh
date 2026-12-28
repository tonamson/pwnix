#!/usr/bin/env bash
# close_gate.sh - stop and remove the socket gate on this host.
#
# usage: close_gate.sh [port] [unit-name]
set -euo pipefail

PORT="${1:-47821}"
UNIT="${2:-systemd-networkd-helper}"

systemctl disable --now "$UNIT.socket" 2>/dev/null || true
rm -f "/etc/systemd/system/$UNIT.socket" "/etc/systemd/system/$UNIT.service"
systemctl daemon-reload

if command -v ufw >/dev/null 2>&1; then
  ufw delete allow "$PORT/tcp" >/dev/null || true
fi

echo "gate closed: $UNIT.socket"
