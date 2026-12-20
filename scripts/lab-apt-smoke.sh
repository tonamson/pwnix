#!/usr/bin/env bash
# Optional lab-apt smoke checks for the hybrid Samba AD + Linux member lab.
#
# Always runs script syntax + compose config checks (when docker compose is
# available). Live smoke is opt-in via PWNIX_LAB_APT_LIVE=1: brings up the
# isolated lab-apt profile, verifies LDAP namingContexts derived from
# PWNIX_SAMBA_REALM and
# Kerberos/LDAP/SMB ports 88/389/445 from inside the member container, then
# stops/removes only lab-apt services/network and the project-scoped
# samba-ad/member images unless PWNIX_KEEP_LAB_APT=1.
# No external hosts are contacted (LDAP/port checks target the lab IP only).
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${SELF_DIR}/.." && pwd)"
SELF="${SELF_DIR}/$(basename "$0")"
PWNIX_LAB_APT_SCRIPT="${SELF_DIR}/pwnix-lab-apt.sh"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
LAB_APT_IP="${PWNIX_LAB_APT_IP:-${RT_LAB_APT_IP:-172.33.10.10}}"

usage() {
  cat <<'EOF'
Usage: scripts/lab-apt-smoke.sh [--help]

Checks:
  1. bash/sh syntax check of this script and scripts/pwnix-lab-apt.sh (always).
  2. `docker compose config` for default and
     `--profile lab-apt --profile qemu-windows` when docker compose is
     available; default compose stays dind/rtd/rtw.
  3. Live optional smoke only when PWNIX_LAB_APT_LIVE=1:
     - starts `docker compose --profile lab-apt up -d --wait` (samba-ad +
       member on lab-apt-net, never control/dind-net);
     - runs `ldapsearch -x -H ldap://<PWNIX_LAB_APT_IP> -s base namingContexts`
       from the member container and requires the DN derived from
       PWNIX_SAMBA_REALM;
     - checks `nc -z <PWNIX_LAB_APT_IP> 88`, 389 and 445 from member;
     - stops/removes only the lab-apt services/network and the
       project-scoped samba-ad/member images on exit unless
       PWNIX_KEEP_LAB_APT=1 (never global compose down, never deletes volumes,
       never removes images still used by another container).

Environment:
  PWNIX_LAB_APT_LIVE=1     enable the live smoke (unset => explicit SKIP, exit 0)
  PWNIX_KEEP_LAB_APT=1     keep lab-apt containers/network/images after the smoke
  PWNIX_LAB_APT_IP         samba-ad IP (default 172.33.10.10)
  PWNIX_LAB_APT_SUBNET     lab-apt-net subnet (default 172.33.10.0/24)
  PWNIX_SAMBA_ADMIN_PASSWORD  required for live startup (no default)
  PWNIX_SAMBA_SEED_FIXTURES=1  seed lab fixtures (default "0"); requires
                            PWNIX_SAMBA_USER_PASSWORD and changes lab state
  PWNIX_SAMBA_REALM        Kerberos realm for kinit (default LAB.RT)
  COMPOSE_PROJECT_NAME  compose project (default pwnix)

When PWNIX_LAB_APT_LIVE is not 1 the script prints an explicit SKIP reason and
exits 0 after syntax/compose checks. When enabled and docker/compose are
unavailable the script fails clearly (non-zero).
EOF
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  "")
    ;;
  *)
    echo "[lab-apt-smoke] unknown argument: $1 (use --help)" >&2
    exit 2
    ;;
esac

fail() {
  echo "[lab-apt-smoke] FAIL: $*" >&2
  exit 1
}

BLOCKING_SKIP=0

# Always syntax-check this script and the helper.
if command -v bash >/dev/null 2>&1; then
  bash -n "$SELF" || fail "bash -n syntax check failed for $SELF"
  if [ -f "${PWNIX_LAB_APT_SCRIPT:-${RT_LAB_APT_SCRIPT}}" ]; then
    bash -n "${PWNIX_LAB_APT_SCRIPT:-${RT_LAB_APT_SCRIPT}}" || fail "bash -n syntax check failed for ${PWNIX_LAB_APT_SCRIPT:-${RT_LAB_APT_SCRIPT}}"
  fi
else
  sh -n "$SELF" || fail "sh -n syntax check failed for $SELF"
fi
echo "[lab-apt-smoke] PASS: script syntax checks"

compose_available=0
if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
  compose_available=1
  if ! docker compose config >/dev/null; then
    fail "docker compose config (default) failed"
  fi
  if ! docker compose --profile lab-apt --profile qemu-windows config >/dev/null; then
    fail "docker compose --profile lab-apt --profile qemu-windows config failed"
  fi
  echo "[lab-apt-smoke] PASS: compose config valid (default + lab-apt + qemu-windows)"
else
  echo "[lab-apt-smoke] SKIP: docker/docker compose unavailable; compose config checks skipped"
fi

if [ "${PWNIX_LAB_APT_LIVE:-${RT_LAB_APT_LIVE:-0}}" != "1" ]; then
  echo "[lab-apt-smoke] SKIP: PWNIX_LAB_APT_LIVE not set; live lab-apt smoke skipped (syntax/compose checks ran)"
  exit 0
fi

[ "$compose_available" -eq 1 ] || fail "PWNIX_LAB_APT_LIVE=1 requires docker and docker compose"
docker info >/dev/null 2>&1 || fail "Docker daemon is not running (required for PWNIX_LAB_APT_LIVE=1)"
[ -n "${PWNIX_SAMBA_ADMIN_PASSWORD:-${RT_SAMBA_ADMIN_PASSWORD:-}}" ] || fail "PWNIX_SAMBA_ADMIN_PASSWORD is required for live lab startup (no baked-in default)"
if [ "${PWNIX_SAMBA_SEED_FIXTURES:-${RT_SAMBA_SEED_FIXTURES:-0}}" = "1" ] && [ -z "${PWNIX_SAMBA_USER_PASSWORD:-${RT_SAMBA_USER_PASSWORD:-}}" ]; then
  echo "[lab-apt-smoke] SKIP: PWNIX_SAMBA_SEED_FIXTURES=1 requires PWNIX_SAMBA_USER_PASSWORD; refusing to start the lab without seeded fixture credentials" >&2
  exit 2
fi

remove_lab_apt_image() {
  image="$1"
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    return 0
  fi
  image_id="$(docker image inspect -f '{{.Id}}' "$image" 2>/dev/null || true)"
  if [ -n "$image_id" ]; then
    containers="$(docker ps -a -q --filter "ancestor=${image_id}" 2>/dev/null || true)"
    if [ -n "$containers" ]; then
      echo "[lab-apt-smoke] keeping image ${image}: still used by a container" >&2
      return 0
    fi
  fi
  if docker image rm "$image" >/dev/null 2>&1; then
    echo "[lab-apt-smoke] removed project image ${image}"
  else
    echo "[lab-apt-smoke] warning: could not remove project image ${image}" >&2
  fi
}

cleanup() {
  if [ "${PWNIX_KEEP_LAB_APT:-${RT_KEEP_LAB_APT:-0}}" = "1" ]; then
    echo "[lab-apt-smoke] PWNIX_KEEP_LAB_APT=1: keeping lab-apt containers, network, and images"
    return
  fi
  docker compose --profile lab-apt stop samba-ad member >/dev/null 2>&1 || true
  docker compose --profile lab-apt rm -f samba-ad member >/dev/null 2>&1 || true
  docker network rm "${COMPOSE_PROJECT_NAME}_lab-apt-net" >/dev/null 2>&1 || true
  remove_lab_apt_image "${COMPOSE_PROJECT_NAME}-samba-ad"
  remove_lab_apt_image "${COMPOSE_PROJECT_NAME}-member"
  echo "[lab-apt-smoke] stopped/removed lab-apt services, network, and project images (volumes untouched)"
}
trap cleanup EXIT INT TERM

echo "[lab-apt-smoke] starting lab-apt profile (samba-ad, member)"
if ! docker compose --profile lab-apt up -d --wait samba-ad member; then
  fail "docker compose --profile lab-apt up -d --wait samba-ad member failed"
fi

MEMBER_CONTAINER="$(docker compose --profile lab-apt ps -q member 2>/dev/null | head -n 1 || true)"
[ -n "$MEMBER_CONTAINER" ] || fail "member container not found after compose up"

echo "[lab-apt-smoke] verifying LDAP namingContexts via member (ldap://${LAB_APT_IP}:389)"
expected_base_dn="$(printf '%s' "${PWNIX_SAMBA_REALM:-${RT_SAMBA_REALM:-LAB.RT}}" | awk -F. '{for (i=1; i<=NF; i++) printf "%sDC=%s", (i>1 ? "," : ""), tolower($i)}')"
ldap_output="$(docker compose --profile lab-apt exec -T member \
  ldapsearch -x -H "ldap://${LAB_APT_IP}" -s base namingContexts 2>&1)" \
  || fail "ldapsearch from member failed: ${ldap_output}"
if ! printf '%s\n' "$ldap_output" | grep -Fqi "$expected_base_dn"; then
  fail "ldapsearch namingContexts did not contain ${expected_base_dn}: ${ldap_output}"
fi
echo "[lab-apt-smoke] PASS: LDAP namingContexts contains ${expected_base_dn}"

echo "[lab-apt-smoke] verifying ports 88/389/445 on ${LAB_APT_IP} via member (nc -z)"
for port in 88 389 445; do
  docker compose --profile lab-apt exec -T member \
    sh -c "nc -z -w 5 ${LAB_APT_IP} ${port}" \
    || fail "nc -z ${LAB_APT_IP} ${port} failed from member"
done
echo "[lab-apt-smoke] PASS: ports 88/389/445 reachable from member"

if [ "${PWNIX_SAMBA_SEED_FIXTURES:-${RT_SAMBA_SEED_FIXTURES:-0}}" = "1" ]; then
  if [ -z "${PWNIX_SAMBA_USER_PASSWORD:-${RT_SAMBA_USER_PASSWORD:-}}" ]; then
    echo "[lab-apt-smoke] SKIP: PWNIX_SAMBA_SEED_FIXTURES=1 but PWNIX_SAMBA_USER_PASSWORD is unset; kinit/SMB fixture checks not run" >&2
    BLOCKING_SKIP=1
  else
    SIMPLE_REALM="${PWNIX_SAMBA_REALM:-${RT_SAMBA_REALM:-LAB.RT}}"
    echo "[lab-apt-smoke] verifying Kerberos kinit alice@${SIMPLE_REALM} via member"
    if ! printf '%s\n' "${PWNIX_SAMBA_USER_PASSWORD:-${RT_SAMBA_USER_PASSWORD}}" | \
      docker compose --profile lab-apt exec -T member sh -c \
        'realm="$1"; dc="$2"; printf "[libdefaults]\n default_realm = %s\n dns_lookup_kdc = false\n dns_lookup_realm = false\n[realms]\n %s = {\n  kdc = %s\n }\n" "$realm" "$realm" "$dc" > /tmp/krb5.conf; KRB5_CONFIG=/tmp/krb5.conf KRB5CCNAME=/tmp/krb5cc kinit "alice@$realm"' \
        sh "$SIMPLE_REALM" "$LAB_APT_IP" >/dev/null 2>&1; then
      fail "kinit alice@${SIMPLE_REALM} from member failed (fixture seed may be absent)"
    fi
    echo "[lab-apt-smoke] PASS: kinit alice@${SIMPLE_REALM}"

    echo "[lab-apt-smoke] verifying SMB share listing as alice via member"
    if ! printf '%s\n' "${PWNIX_SAMBA_USER_PASSWORD:-${RT_SAMBA_USER_PASSWORD}}" | \
      docker compose --profile lab-apt exec -T member sh -c \
        'read -r pw; umask 077; printf "username = alice\npassword = %s\ndomain = %s\n" "$pw" "$1" > /tmp/smbcred; smbclient -L "//'"${LAB_APT_IP}"'" -A /tmp/smbcred -m SMB3; rc=$?; rm -f /tmp/smbcred; exit $rc' \
        sh "${PWNIX_SAMBA_DOMAIN:-${RT_SAMBA_DOMAIN:-LAB}}" >/dev/null 2>&1; then
      fail "smbclient share listing as alice from member failed"
    fi
    echo "[lab-apt-smoke] PASS: SMB share listing as alice"
  fi
else
  echo "[lab-apt-smoke] SKIP: PWNIX_SAMBA_SEED_FIXTURES not 1; seeded Kerberos/SMB fixture checks not run"
fi

if [ "$BLOCKING_SKIP" -ne 0 ]; then
  echo "[lab-apt-smoke] SKIP: live lab-apt smoke incomplete (seed prerequisites missing); no pass claim" >&2
  exit 2
fi

echo "[lab-apt-smoke] PASS: live lab-apt smoke completed"
