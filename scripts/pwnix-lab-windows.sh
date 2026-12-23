#!/usr/bin/env bash
# QEMU Windows lab preflight/lifecycle scaffolding (V2 U2/U3 shared).
#
# U2 owns validation/preflight and the compose contract (profile-gated
# qemu-windows service, network_mode none, never on control/dind-net).
# U3 extends this with actual guest boot, WinRM provisioning, hostname/domain
# join and snapshot reset through the U1 QEMU runtime.
#
# The base image is operator-supplied: put windows.qcow2 and
# windows.qcow2.sha256 into the compose volume <project>_pwnix-lab-vm-images
# (PWNIX_LAB_VM_VOLUME overrides). This script never accepts a host filesystem
# path, never redistributes Windows, and never runs a global compose down.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
WINDOWS_SERVICE="qemu-windows"
WINDOWS_VOLUME="${RT_LAB_VM_VOLUME:-${COMPOSE_PROJECT_NAME}_pwnix-lab-vm-images}"
PREFLIGHT_IMAGE="${PWNIX_LAB_WINDOWS_PREFLIGHT_IMAGE:-${RT_LAB_WINDOWS_PREFLIGHT_IMAGE:-alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f}}"

usage() {
  cat <<'USAGE'
Pwnix — QEMU Windows lab preflight (U2) / provisioning scaffolding (U3)

Usage: ./scripts/pwnix-lab-windows.sh <command>

Commands:
  validate     Check the qemu-windows compose contract and the operator-provided
               windows.qcow2 checksum inside the Docker volume. Never starts a VM.
  up           Start the qemu-windows compose service (requires PWNIX_LAB_WINDOWS_LIVE=1)
  down         Stop/remove only the qemu-windows container (requires PWNIX_LAB_WINDOWS_LIVE=1)
  kill-switch  Emergency stop/remove of only the qemu-windows container
               (never touches the VM volume or other compose services; no live flag needed)
  status       Show qemu-windows compose/container status (read-only)
  help         Show this help

U3 Windows-native integration (Rubeus, Mimikatz, SharpHound):
  - rtw creates the isolated internal dind network rt-labwin-<engagementID>
    (no host ports, no host/control/dind-net attachment) and attaches the QEMU
    Windows runner at a static RunnerIP. WinRM listens only at RunnerIP:5985
    inside that internal network; QEMU forwards TCP 5985 inside the runner
    container only (-netdev user,id=n0,hostfwd=tcp:0.0.0.0:5985-:5985) and
    never publishes a host port.
  - services.EnsureWindowsVMTopology registers segment lab-windows-<engagement>
    and asset qemu-windows (kind vm, address RunnerIP, winrm_port 5985) plus an
    explicit scope rule for RunnerIP:5985. internal/winrm rejects any target
    that does not match that registered asset in environment=lab.
  - Windows-native tool runs require shared step-up approvals and caps; the
    helper image pwnix-lab-wine:local is built lazily via dind (no host fallback).
    Live validation is gated by PWNIX_LAB_WINDOWS_LIVE=1; skipped checks report
    SKIP with the reason and never fake success.

Required volume contents:
  windows.qcow2          operator-supplied Windows base image (never bundled)
  windows.qcow2.sha256   `sha256sum` line for the image
  windows.meta.json      optional metadata (source, license, build); printed
                         when present and never redistributed by this repo

Environment:
  PWNIX_LAB_WINDOWS_LIVE=1       gate for up/down (unset => SKIP exit 0)
  PWNIX_LAB_VM_VOLUME            Docker volume name (default <project>_pwnix-lab-vm-images)
  PWNIX_LAB_WINDOWS_PREFLIGHT_IMAGE  small helper image for checksumming
                                  (default pinned alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f; must already be local
                                  or pullable on the lab host)
  PWNIX_LAB_WINDOWS_HOST_PATH    refused: host-path fallback is not supported
  COMPOSE_PROJECT_NAME        compose project (default pwnix)

Contract / caveats:
  - qemu-windows is profile "qemu-windows" only, network_mode none, and is
    never attached to control or dind-net.
  - A Windows license is the operator's responsibility; this repo does not
    redistribute images or license keys.
  - KVM is used when the host exposes /dev/kvm AND the U3 provider wires the
    device into the service. The U1/U2 skeleton has no KVM device, so it runs
    TCG (software emulation), which is much slower; expect long boots.
  - Guest boot, WinRM enablement, hostname/domain join and snapshot reset are
    U3 work. This script only preflights and starts/stops the service.
USAGE
}

fail() {
  echo "[pwnix-lab-windows] FAIL: $*" >&2
  exit 1
}

pass() {
  echo "[pwnix-lab-windows] PASS: $*"
}

need_docker() {
  command -v docker >/dev/null 2>&1 || fail "docker not found on PATH"
  docker info >/dev/null 2>&1 || fail "Docker daemon is not running"
}

compose() {
  docker compose "$@"
}

assert_compose_contract() {
  local default_services profile_services service_count
  default_services="$(compose config --services 2>/dev/null || true)"
  profile_services="$(compose --profile qemu-windows config --services 2>/dev/null || true)"
  if printf '%s\n' "$default_services" | grep -qx "$WINDOWS_SERVICE"; then
    fail "qemu-windows must be profile-gated and absent from the default compose set"
  fi
  if ! printf '%s\n' "$profile_services" | grep -qx "$WINDOWS_SERVICE"; then
    fail "qemu-windows compose service is missing from the qemu-windows profile"
  fi
  service_count="$(printf '%s\n' "$profile_services" | grep -c . || true)"
  [ "$service_count" -ge 1 ] || fail "could not read compose services"

  local block
  block="$(compose --profile qemu-windows config 2>/dev/null | awk '
    /^  qemu-windows:[[:space:]]*$/ { inside=1; print; next }
    inside && /^  [A-Za-z0-9_.-]+:[[:space:]]*$/ { exit }
    inside { print }
  ')"
  printf '%s\n' "$block" | grep -q '^    network_mode: none$' \
    || fail "qemu-windows must keep network_mode: none"
  if printf '%s\n' "$block" | grep -Eq '^    networks:|^      - (control|dind-net)$'; then
    fail "qemu-windows must not be attached to control or dind-net"
  fi
  if printf '%s\n' "$block" | grep -Eq '^    ports:|^    privileged: true$'; then
    fail "qemu-windows must not publish host ports or run privileged"
  fi
  if printf '%s\n' "$block" | grep -q '/var/run/docker.sock'; then
    fail "qemu-windows must not mount the host Docker socket"
  fi
}

verify_image_volume() {
  if ! docker volume inspect "$WINDOWS_VOLUME" >/dev/null 2>&1; then
    echo "[pwnix-lab-windows] FAIL: Docker volume ${WINDOWS_VOLUME} is absent; provision windows.qcow2 + windows.qcow2.sha256" >&2
    exit 2
  fi

  local checksum_out
  if ! checksum_out="$(docker run --rm -v "${WINDOWS_VOLUME}:/data:ro" "$PREFLIGHT_IMAGE" sh -c '
    set -e
    [ -f /data/windows.qcow2 ] || { echo "missing windows.qcow2" >&2; exit 3; }
    [ -s /data/windows.qcow2 ] || { echo "windows.qcow2 is empty" >&2; exit 4; }
    [ -f /data/windows.qcow2.sha256 ] || { echo "missing windows.qcow2.sha256 (sha256sum format)" >&2; exit 5; }
    image_sha="$(sha256sum /data/windows.qcow2 | awk "{print \$1}")"
    expected="$(awk "\$2 == \"windows.qcow2\" || \$2 == \"*windows.qcow2\" {print \$1; exit}" /data/windows.qcow2.sha256 | tr "A-F" "a-f")"
    [ -n "$expected" ] || { echo "windows.qcow2.sha256 has no windows.qcow2 entry" >&2; exit 6; }
    [ "$image_sha" = "$expected" ] || { echo "checksum mismatch for windows.qcow2" >&2; exit 7; }
    echo "image_sha256=$image_sha"
    if [ -f /data/windows.meta.json ]; then
      echo "metadata:"
      cat /data/windows.meta.json
    else
      echo "metadata=absent (optional)"
    fi
    ls -l /data/windows.qcow2
  ' 2>&1)"; then
    fail "windows.qcow2 preflight failed: ${checksum_out}"
  fi
  echo "[pwnix-lab-windows] PASS: windows.qcow2 checksum verified in volume ${WINDOWS_VOLUME}"
  printf '%s\n' "$checksum_out" | sed 's/^/[pwnix-lab-windows] /'
}

cmd_validate() {
  if [ -n "${PWNIX_LAB_WINDOWS_HOST_PATH:-${RT_LAB_WINDOWS_HOST_PATH:-}}" ]; then
    fail "host-path fallback (PWNIX_LAB_WINDOWS_HOST_PATH) is not supported; provision windows.qcow2 into the Docker volume"
  fi
  need_docker
  assert_compose_contract
  pass "qemu-windows compose contract (profile-gated, network_mode none, no control/dind-net)"

  if [ -e /dev/kvm ]; then
    echo "[pwnix-lab-windows] INFO: host exposes /dev/kvm; U3 must wire the KVM device. U2 skeleton uses TCG."
  else
    echo "[pwnix-lab-windows] INFO: /dev/kvm absent; QEMU runs TCG (slow, long boot times)."
  fi

  verify_image_volume
}

cmd_up() {
  need_docker
  if [ "${PWNIX_LAB_WINDOWS_LIVE:-${RT_LAB_WINDOWS_LIVE:-0}}" != "1" ]; then
    echo "[pwnix-lab-windows] SKIP: PWNIX_LAB_WINDOWS_LIVE not set; qemu-windows not started" >&2
    exit 0
  fi
  assert_compose_contract
  verify_image_volume
  echo "[pwnix-lab-windows] starting qemu-windows (U3 guest/WinRM provisioning is not implemented in U2)"
  compose --profile qemu-windows up -d "$WINDOWS_SERVICE"
  echo "[pwnix-lab-windows] qemu-windows start requested; TCG boot is slow and WinRM is not enabled by U2"
}

cmd_down() {
  need_docker
  if [ "${PWNIX_LAB_WINDOWS_LIVE:-${RT_LAB_WINDOWS_LIVE:-0}}" != "1" ]; then
    echo "[pwnix-lab-windows] SKIP: PWNIX_LAB_WINDOWS_LIVE not set; qemu-windows not stopped (use kill-switch for emergency teardown)" >&2
    exit 0
  fi
  stop_windows_only
}

stop_windows_only() {
  compose --profile qemu-windows stop "$WINDOWS_SERVICE" >/dev/null 2>&1 || true
  compose --profile qemu-windows rm -f "$WINDOWS_SERVICE" >/dev/null 2>&1 || true
  echo "[pwnix-lab-windows] qemu-windows stopped (volume ${WINDOWS_VOLUME} preserved)"
}

cmd_kill_switch() {
  need_docker
  stop_windows_only
}

cmd_status() {
  need_docker
  compose --profile qemu-windows ps "$WINDOWS_SERVICE" || true
}

case "${1:-}" in
  ""|-h|--help|help) usage ;;
  validate) cmd_validate ;;
  up) cmd_up ;;
  down) cmd_down ;;
  kill-switch) cmd_kill_switch ;;
  status) cmd_status ;;
  *)
    echo "[pwnix-lab-windows] unknown command: $1" >&2
    usage >&2
    exit 2
    ;;
esac
