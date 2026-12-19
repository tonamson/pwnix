#!/usr/bin/env bash
# Operator helper for an externally provided GOAD checkout (V2 APT lab).
#
# GOAD is NOT bundled, vendored, or added as a compose profile in this repo.
# The operator clones a GOAD release/checkout, provisions its own VMs or Docker
# provider on an ISOLATED lab network, and points RT_LAB_GOAD_DIR at it.
# up/down are additionally gated by RT_LAB_GOAD_LIVE=1 and target a dedicated
# compose project so they can never touch the rt-research dind/rtd/rtw stack.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GOAD_PROJECT="${RT_LAB_GOAD_PROJECT:-rt-lab-goad}"

usage() {
  cat <<'USAGE'
RT Research — external GOAD lab helper (no bundled GOAD)

Usage: ./scripts/rt-lab-goad.sh <command>

Commands:
  up       Start the external GOAD compose project (requires RT_LAB_GOAD_LIVE=1)
  down     Stop the external GOAD compose project (requires RT_LAB_GOAD_LIVE=1)
  status   Show the external GOAD compose project status (read-only)
  help     Show this help

Required:
  RT_LAB_GOAD_DIR   Absolute path to an operator-supplied GOAD checkout that
                    contains docker-compose.yml / docker-compose.yaml /
                    compose.yaml (checked in the root or ./docker). The path
                    must be a real directory, not a symlink, and never / or $HOME.

Gates and scope:
  RT_LAB_GOAD_LIVE=1  Required for up/down. Without it the script prints an
                      explicit SKIP and exits 0 for up/down.
  RT_LAB_GOAD_PROJECT Dedicated compose project name (default rt-lab-goad).
  The GOAD compose file must use an isolated lab subnet supplied by the
  operator (for example 172.34.10.0/24) that does not overlap rt-research
  lab-net (172.31.240.0/24), lab-apt-net (172.33.10.0/24), dind-net, or the
  host LAN. This repo does not create or attach that network.

Resources / warnings:
  GOAD can require 16-32 GB RAM and 100+ GB disk depending on the provider and
  domain count. Start it only on a dedicated lab host. This helper never runs a
  global `docker compose down`; down targets only RT_LAB_GOAD_PROJECT.
USAGE
}

fail() {
  echo "[rt-lab-goad] $*" >&2
  exit 2
}

resolve_checkout() {
  local dir="${RT_LAB_GOAD_DIR:-}"
  if [ -z "$dir" ]; then
    fail "RT_LAB_GOAD_DIR is required (operator-supplied GOAD checkout; GOAD is not bundled)"
  fi
  case "$dir" in
    /*) ;;
    *) fail "RT_LAB_GOAD_DIR must be an absolute path: $dir" ;;
  esac
  if [ -L "$dir" ]; then
    fail "RT_LAB_GOAD_DIR must not be a symlink: $dir"
  fi
  if [ ! -d "$dir" ]; then
    fail "RT_LAB_GOAD_DIR is not a directory: $dir"
  fi
  local resolved
  resolved="$(cd "$dir" && pwd -P)"
  if [ "$resolved" = "/" ] || [ "$resolved" = "$HOME" ]; then
    fail "RT_LAB_GOAD_DIR is unsafe (refusing / or \$HOME): $resolved"
  fi
  local candidate
  for candidate in \
    "$resolved/docker-compose.yml" \
    "$resolved/docker-compose.yaml" \
    "$resolved/compose.yaml" \
    "$resolved/docker/docker-compose.yml" \
    "$resolved/docker/docker-compose.yaml" \
    "$resolved/docker/compose.yaml"; do
    if [ -f "$candidate" ] && [ ! -L "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  fail "no operator-provided GOAD compose file found under $resolved (root or ./docker)"
}

need_docker() {
  command -v docker >/dev/null 2>&1 || fail "docker not found on PATH"
  docker info >/dev/null 2>&1 || fail "Docker daemon is not running"
}

case "${1:-}" in
  ""|-h|--help|help) usage ;;
  up|down|status) ;;
  *)
    echo "[rt-lab-goad] unknown command: $1" >&2
    usage >&2
    exit 2
    ;;
esac

if [ "${1:-}" = "help" ] || [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ] || [ -z "${1:-}" ]; then
  exit 0
fi

compose_file="$(resolve_checkout)"
need_docker

if [ "$1" = "status" ]; then
  docker compose -p "$GOAD_PROJECT" -f "$compose_file" ps
  exit 0
fi

if [ "${RT_LAB_GOAD_LIVE:-0}" != "1" ]; then
  echo "[rt-lab-goad] SKIP: RT_LAB_GOAD_LIVE not set; external GOAD $1 not performed" >&2
  exit 0
fi

case "$1" in
  up)
    echo "[rt-lab-goad] starting external GOAD project ${GOAD_PROJECT} (isolated operator network only)"
    docker compose -p "$GOAD_PROJECT" -f "$compose_file" up -d
    echo "[rt-lab-goad] GOAD start requested; verify its subnet does not overlap rt-research lab networks"
    ;;
  down)
    echo "[rt-lab-goad] stopping external GOAD project ${GOAD_PROJECT} only"
    docker compose -p "$GOAD_PROJECT" -f "$compose_file" down
    echo "[rt-lab-goad] GOAD stopped (compose volumes preserved; remove them manually if desired)"
    ;;
esac
