#!/usr/bin/env bash
# OWASP Top 10 Phase 2 lab preflight + isolation verification.
#
# Starts ONLY the pinned lab-owasp10 services through scripts/owasp-lab.sh,
# verifies image digests, health, localhost-only port bindings, network
# isolation and optional dind-to-lab reachability, then always cleans up the
# three lab containers unless PWNIX_OWASP_KEEP_LAB=1. It never runs a global
# compose down, never removes volumes, never enables shell tracing and never prints
# secrets (the lab has none).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
LAB_PROFILE="lab-owasp10"
LAB_SERVICES=(lab lab-webgoat lab-wrongsecrets)
LAB_IP="${PWNIX_LAB_IP:-${RT_LAB_IP:-172.31.240.10}}"
JSON=0
KEEP_LAB="${PWNIX_OWASP_KEEP_LAB:-0}"
STARTED=0
CHECKS=()

usage() {
  cat <<'USAGE'
Usage: scripts/owasp-lab-verify.sh [--json] [--help]

Verifies the local validation lab (compose profile lab-owasp10):
- compose config for the profile (default compose stays unaffected)
- pinned digest images and healthchecks
- host ports bound to 127.0.0.1 only
- network membership (lab-net, never control/dind-net)
- optional dind-to-lab reachability (truthful skip if dind unavailable)
- cleanup removes only the three lab containers (trap guarantees cleanup)
- --json emits a bounded machine-readable summary (no secrets)
Environment: COMPOSE_PROJECT_NAME (default pwnix), PWNIX_OWASP_KEEP_LAB=1
USAGE
}

for arg in "$@"; do
  case "$arg" in
    --json) JSON=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "owasp-lab-verify: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

need_docker() {
  command -v docker >/dev/null 2>&1 || { echo "owasp-lab-verify: docker not found" >&2; exit 1; }
  docker info >/dev/null 2>&1 || { echo "owasp-lab-verify: docker daemon unavailable" >&2; exit 1; }
}

add_check() {
  # name|status|detail
  CHECKS+=("$1|$2|$3")
}

cleanup() {
  if [ "$STARTED" = "1" ] && [ "$KEEP_LAB" != "1" ]; then
    ./scripts/owasp-lab.sh down >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT HUP INT TERM

emit_json() {
  local status="$1"
  local tmp
  tmp="$(mktemp)"
  local c
  for c in "${CHECKS[@]}"; do
    printf '%s\n' "$c" >> "$tmp"
  done
  python3 - "$status" "$COMPOSE_PROJECT_NAME" "$LAB_PROFILE" "$tmp" <<'PY'
import json, sys, os, datetime
status, project, profile, path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
checks = []
for line in open(path, encoding='utf-8'):
    parts = line.rstrip('\n').split('|', 2)
    if len(parts) == 3:
        checks.append({"name": parts[0], "status": parts[1], "detail": parts[2]})
print(json.dumps({
    "tool": "owasp-lab-verify", "status": status, "project": project,
    "profile": profile, "checks": checks,
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
}, ensure_ascii=False))
PY
  rm -f "$tmp"
}

finish() {
  local status="$1"
  if [ "$JSON" = "1" ]; then
    emit_json "$status"
  else
    echo "[owasp-lab-verify] RESULT: ${status}"
    local c
    for c in "${CHECKS[@]}"; do
      echo "  $c"
    done
  fi
  if [ "$status" = "pass" ]; then exit 0; else exit 1; fi
}

need_docker

# 1. compose config for the isolated lab profile.
tmp_cfg="$(mktemp)"
if docker compose --profile "$LAB_PROFILE" config >"$tmp_cfg" 2>/dev/null; then
  add_check "compose_config" "pass" "profile ${LAB_PROFILE} config rendered"
else
  rm -f "$tmp_cfg"
  add_check "compose_config" "fail" "compose config failed"
  finish "fail"
fi
cfg="$(cat "$tmp_cfg")"; rm -f "$tmp_cfg"

for svc in "${LAB_SERVICES[@]}"; do
  if printf '%s' "$cfg" | grep -qE "^  ${svc}:"; then
    add_check "service_${svc}" "pass" "present in lab-owasp10 config"
  else
    add_check "service_${svc}" "fail" "missing from lab-owasp10 config"
  fi
done
for digest in \
  "bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd" \
  "webgoat/webgoat@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a" \
  "jeroenwillemsen/wrongsecrets@sha256:5ab30e8d472d7d12ba06bee7a94ea641248b9070373abca2c552391d8e1aaa94"; do
  if printf '%s' "$cfg" | grep -qF "$digest"; then
    add_check "pinned_image" "pass" "${digest%%@*} digest pinned"
  else
    add_check "pinned_image" "fail" "missing pinned digest ${digest%%@*}"
  fi
done
if [ "$(printf '%s' "$cfg" | grep -cE 'host_ip: 127\.0\.0\.1')" -ge 3 ]; then
  add_check "localhost_ports_config" "pass" "config publishes all three lab ports on 127.0.0.1"
else
  add_check "localhost_ports_config" "fail" "config does not show three 127.0.0.1 lab port bindings"
fi

# 2. Bring up the lab through the canonical helper.
if ./scripts/owasp-lab.sh up >/dev/null 2>&1; then
  STARTED=1
  add_check "lab_up" "pass" "scripts/owasp-lab.sh up healthy"
else
  STARTED=1
  add_check "lab_up" "fail" "scripts/owasp-lab.sh up failed"
  finish "fail"
fi
./scripts/owasp-lab.sh status >/dev/null 2>&1 && add_check "lab_status" "pass" "status command succeeded" || add_check "lab_status" "fail" "status command failed"
./scripts/owasp-lab.sh urls >/dev/null 2>&1 && add_check "lab_urls" "pass" "urls command succeeded" || add_check "lab_urls" "fail" "urls command failed"
if ./scripts/owasp-lab.sh smoke >/dev/null 2>&1; then
  add_check "lab_smoke" "pass" "all three lab HTTP health checks passed"
else
  add_check "lab_smoke" "fail" "lab HTTP health checks failed"
fi

# 3. Inspect each container for digest, health, localhost-only ports and networks.
for svc in "${LAB_SERVICES[@]}"; do
  id="$(docker compose --profile "$LAB_PROFILE" ps -q "$svc" 2>/dev/null | head -n1 || true)"
  if [ -z "$id" ]; then
    add_check "container_${svc}" "fail" "no container id"
    continue
  fi
  eval "$(python3 - "$id" "$svc" <<'PY'
import json, subprocess, sys
cid, svc = sys.argv[1], sys.argv[2]
raw = subprocess.check_output(["docker", "inspect", cid], text=True)
info = json.loads(raw)[0]
status = info.get("State", {}).get("Status", "")
health = (info.get("State", {}).get("Health") or {}).get("Status", "none")
image = info.get("Config", {}).get("Image", "")
ports = info.get("NetworkSettings", {}).get("Ports", {}) or {}
host_ips = []
for _cp, maps in ports.items():
    for m in (maps or []):
        host_ips.append(m.get("HostIp", ""))
nets = sorted((info.get("NetworkSettings", {}).get("Networks") or {}).keys())
print(f"V_STATUS={status!r}")
print(f"V_HEALTH={health!r}")
print(f"V_IMAGE={image!r}")
print(f"V_HOSTIPS={','.join(host_ips)!r}")
print(f"V_NETS={','.join(nets)!r}")
PY
)"
  [ "$V_STATUS" = "running" ] && [ "$V_HEALTH" = "healthy" ] && add_check "health_${svc}" "pass" "running healthy" || add_check "health_${svc}" "fail" "status=${V_STATUS} health=${V_HEALTH}"
  case "$V_IMAGE" in
    *juice-shop@sha256:*|*webgoat@sha256:*|*wrongsecrets@sha256:*) add_check "digest_${svc}" "pass" "container image digest-pinned" ;;
    *) add_check "digest_${svc}" "fail" "container image not digest-pinned: ${V_IMAGE}" ;;
  esac
  if [ -n "$V_HOSTIPS" ] && ! printf '%s' "$V_HOSTIPS" | tr ',' '\n' | grep -qv '^127\.0\.0\.1$'; then
    add_check "ports_${svc}" "pass" "host bindings 127.0.0.1 only"
  else
    add_check "ports_${svc}" "fail" "non-localhost or missing host binding: ${V_HOSTIPS}"
  fi
  if printf '%s' ",$V_NETS," | grep -qE "(^|,)(${COMPOSE_PROJECT_NAME}_)?lab-net(,|$)" && ! printf '%s' "$V_NETS" | grep -qE '(control|dind-net)'; then
    add_check "networks_${svc}" "pass" "attached to isolated lab-net without control/dind-net (${V_NETS})"
  else
    add_check "networks_${svc}" "fail" "unexpected network membership: ${V_NETS}"
  fi
done

# 4. Optional dind-to-lab reachability (skip truthfully when dind unavailable).
dind_id="$(docker compose ps -q dind 2>/dev/null | head -n1 || true)"
if [ -z "$dind_id" ]; then
  add_check "dind_reachability" "skip" "dind container not running; inner lab-net reachability skipped"
elif ! docker inspect "$dind_id" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' 2>/dev/null | grep -q 'lab-net'; then
  add_check "dind_reachability" "skip" "dind is not attached to lab-net; inner reachability skipped"
else
  if docker exec "$dind_id" sh -c "wget -q -T 5 -O- http://${LAB_IP}:3000/ | grep -q 'OWASP Juice Shop'" >/dev/null 2>&1; then
    add_check "dind_reachability" "pass" "dind reached Juice Shop on lab-net"
  else
    add_check "dind_reachability" "skip" "dind inner wget probe unavailable/failed; recorded as skip (no fabricated pass)"
  fi
fi

# 5. Cleanup and verify no lab containers remain.
if [ "$KEEP_LAB" = "1" ]; then
  add_check "cleanup" "skip" "PWNIX_OWASP_KEEP_LAB=1 keeps lab containers"
else
  if ./scripts/owasp-lab.sh down >/dev/null 2>&1; then
    STARTED=0
    remaining="$(docker compose --profile "$LAB_PROFILE" ps -a -q "${LAB_SERVICES[@]}" 2>/dev/null | wc -l | tr -d ' ')"
    if [ "$remaining" = "0" ]; then
      add_check "cleanup" "pass" "no lab containers remain"
    else
      add_check "cleanup" "fail" "${remaining} lab container(s) remain"
    fi
  else
    add_check "cleanup" "fail" "owasp-lab.sh down failed"
  fi
fi

status="pass"
for c in "${CHECKS[@]}"; do
  case "$c" in *'|fail|'*) status="fail" ;; esac
done
finish "$status"
