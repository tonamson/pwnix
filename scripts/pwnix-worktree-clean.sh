#!/usr/bin/env bash
# pwnix-worktree-clean.sh — remove the per-compose-project Docker resources a git
# worktree created, after `git worktree remove <path>`.
#
# WHY: every worktree is a distinct compose project (COMPOSE_PROJECT_NAME =
# worktree dir basename). Running tests/builds there creates per-project networks
# (`<proj>_control`, `<proj>_lab-v4-iap`, `<proj>_lab-v4-xenforo`) and, for the
# non-shared volumes, `<proj>_dind-data` / `<proj>_pwnix-lab-vm-images`. Left
# behind, networks exhaust Docker's address pool and volumes fill the Docker VM
# disk. The module/npm caches are now fixed-name SHARED volumes
# (rt-research-go-mod / rt-research-web-node-modules / rt-research-npm-cache,
# see compose.yaml) and are intentionally NEVER removed here.
#
# This removes resources by EXPLICIT name only — no `docker ... prune` and no
# label/dangling filters — so it works in restricted/sandboxed environments.
#
# Usage:
#   scripts/pwnix-worktree-clean.sh <compose-project-name>
#   e.g. scripts/pwnix-worktree-clean.sh rt-research-wt-m8-t5
#
# Run it AFTER `git worktree remove ... && git branch -D ...` in the per-task
# cleanup step (see docs/superpowers/prompts/*-handoff-prompt.md).
set -euo pipefail

usage() {
  echo "usage: $0 <compose-project-name>   e.g. rt-research-wt-m8-t5" >&2
  exit 2
}

proj="${1:-}"
[ -n "$proj" ] || usage

# Never touch the primary projects or the shared caches.
case "$proj" in
  rt-research | pwnix | "")
    echo "refusing to clean primary/empty project: '$proj'" >&2
    exit 2
    ;;
  rt-research-go-mod | rt-research-web-node-modules | rt-research-npm-cache)
    echo "refusing: '$proj' is a shared cache volume, not a worktree project" >&2
    exit 2
    ;;
esac

if ! command -v docker >/dev/null 2>&1; then
  echo "docker not found; nothing to clean" >&2
  exit 0
fi

for net in "${proj}_control" "${proj}_lab-v4-iap" "${proj}_lab-v4-xenforo"; do
  if docker network rm "$net" >/dev/null 2>&1; then
    echo "removed network $net"
  fi
done

for vol in "${proj}_dind-data" "${proj}_pwnix-lab-vm-images"; do
  if docker volume rm "$vol" >/dev/null 2>&1; then
    echo "removed volume $vol"
  fi
done

echo "worktree-clean done for ${proj} (shared caches preserved)"
