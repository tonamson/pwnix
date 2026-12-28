#!/usr/bin/env bash
# open_gate.sh - install and arm the socket gate on this host.
#
# usage: open_gate.sh [port] [unit-name]
#   port       TCP port to listen on   (default: 47821)
#   unit-name  systemd unit base name  (default: systemd-networkd-helper)
#
# Copies gate-socket.socket / gate-socket.service into /etc/systemd/system
# under <unit-name>, sets ListenStream to <port>, opens ufw when present,
# and starts the socket unit.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PORT="${1:-47821}"
UNIT="${2:-systemd-networkd-helper}"
DST=/etc/systemd/system

install -m 0644 "$HERE/gate-socket.socket" "$DST/$UNIT.socket"
sed -i "s/^ListenStream=.*/ListenStream=$PORT/" "$DST/$UNIT.socket"
install -m 0644 "$HERE/gate-socket.service" "$DST/$UNIT.service"

systemctl daemon-reload
systemctl enable --now "$UNIT.socket"

if command -v ufw >/dev/null 2>&1; then
  ufw allow "$PORT/tcp" >/dev/null || true
fi

echo "gate open: $UNIT.socket on :$PORT"
