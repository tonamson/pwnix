#!/usr/bin/env bash
# gate_listen.sh - open an on-demand TCP shell gate on the host.
#
# A single socat listener; every connection spawns an interactive shell.
# Stop with: pkill -f gate_listen.sh   (or kill the socat pid)
#
# usage: gate_listen.sh [port] [bind-address]
#   default: 47821 0.0.0.0
#
# Requires socat (Ubuntu: apt install socat).
set -euo pipefail

PORT="${1:-47821}"
BIND="${2:-0.0.0.0}"
SHELL_BIN="${SHELL_BIN:-/bin/bash}"

command -v socat >/dev/null 2>&1 || {
  echo 'gate_listen.sh: socat missing (apt install socat)' >&2
  exit 1
}

exec socat "TCP-LISTEN:${PORT},bind=${BIND},reuseaddr,fork" \
  "EXEC:${SHELL_BIN},pty,stderr,setsid,sigint,sane"
