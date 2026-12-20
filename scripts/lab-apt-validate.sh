#!/usr/bin/env bash
# Lab validation for the V2 APT lab (Samba AD + optional GOAD + QEMU Windows
# preflight + gated playbook pass/fail/cleanup suite).
#
# Always checks: shell syntax, compose config for default/lab-apt/qemu-windows,
# profile isolation and the "seeding is off by default" contract.
# Live checks are opt-in (PWNIX_LAB_APT_LIVE=1) and only touch the isolated
# lab-apt services/network (never a global compose down, never dind/rtd/rtw).
# PWNIX_LAB_APT_ATTACH_DIND=1 additionally attaches the already-running dind
# container to lab-apt-net for gateway reachability and detaches it afterwards
# (trusted host orchestration only).
#
# Playbook E2E is gated by PWNIX_LAB_APT_LIVE=1 AND PWNIX_LAB_APT_PLAYBOOKS=1 and
# exports PWNIX_SAMBA_SEED_FIXTURES=1 for that invocation (it changes lab state).
# TestLabAPTPlaybookE2ELive runs with fixture tool execution by default; set
# PWNIX_LAB_APT_REAL_DIND=1 to require a reachable real dind and fail closed with
# "lab dependency unavailable" when it cannot be reached.
set -uo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SELF_DIR}/.." && pwd)"
cd "$ROOT"

export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-pwnix}"
LAB_APT_IP="${PWNIX_LAB_APT_IP:-${RT_LAB_APT_IP:-172.33.10.10}}"
SAMBA_SERVICES=(samba-ad member)
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pwnix-lab-apt-validate.XXXXXX")"
FAILS=0
BLOCKING_SKIPS=0
CLEANUP_LAB=0
ATTACHED_DIND=0
PLAYBOOK_RUNNER_CONTAINER=""
DOCUMENTED_SKIP=0

usage() {
  cat <<'EOF'
Usage: scripts/lab-apt-validate.sh [--help]

Always:
  - bash -n on lab-apt-validate.sh, pwnix-lab-goad.sh, pwnix-lab-windows.sh,
    pwnix-lab-apt.sh, lab-apt-smoke.sh;
  - docker compose config (default + lab-apt + qemu-windows profiles);
  - profile isolation assertions (lab-apt/qemu-windows profile-gated,
    qemu-windows has network_mode none and is never on control/dind-net);
  - PWNIX_SAMBA_SEED_FIXTURES defaults to "0" and admin/user passwords have no
    baked-in default; a restart self-test proves the seed is idempotent;
  - safe refusal checks for GOAD (external checkout required) and the QEMU
    Windows image volume.

Live (PWNIX_LAB_APT_LIVE=1):
  - requires PWNIX_SAMBA_ADMIN_PASSWORD (live startup has no default);
  - starts only samba-ad + member on lab-apt-net and waits healthy;
  - checks LDAP namingContexts derived from PWNIX_SAMBA_REALM from member;
  - checks ports 88/389/445 from member;
  - when PWNIX_SAMBA_SEED_FIXTURES=1 and PWNIX_SAMBA_USER_PASSWORD is set, checks
    kinit alice@<realm> and an authenticated SMB share listing from member;
  - optional PWNIX_LAB_APT_ATTACH_DIND=1 idempotently connects the running dind
    container to lab-apt-net and disconnects it afterwards (trusted host only);
  - cleans up lab-apt containers/network/images unless PWNIX_KEEP_LAB_APT=1.

Playbook suite (PWNIX_LAB_APT_LIVE=1 and PWNIX_LAB_APT_PLAYBOOKS=1):
  runs `docker compose run --rm gotool go test ./internal/engine
  -run TestLabAPTPlaybookE2ELive -count=1` with PWNIX_SAMBA_SEED_FIXTURES=1
  exported for the invocation (lab state changes). The test is skipped unless
  both gates are set. PWNIX_LAB_APT_REAL_DIND=1 uses a dedicated gotool container
  attached to lab-apt-net and dind-net so both dependencies are reachable.

Exit codes: 0 pass or documented skip with no env gate; 1 FAIL;
2 when an explicit env gate is set but a prerequisite is missing (never a
pass claim).

Environment:
  PWNIX_LAB_APT_LIVE=1          enable live Samba AD checks
  PWNIX_LAB_APT_PLAYBOOKS=1     enable the gated Go playbook E2E (requires LIVE)
  PWNIX_LAB_APT_REAL_DIND=1     require real dind for the E2E (else fixture mode)
  PWNIX_LAB_APT_ATTACH_DIND=1   attach/detach dind to lab-apt-net for live checks
  PWNIX_SAMBA_SEED_FIXTURES=1   seed svc_sql/alice/bob/rt_operator fixtures
  PWNIX_SAMBA_USER_PASSWORD     required when seeding (no default)
  PWNIX_SAMBA_ADMIN_PASSWORD    required lab admin password (no default)
  PWNIX_SAMBA_REALM/DOMAIN      realm/domain (defaults LAB.RT / LAB)
  PWNIX_KEEP_LAB_APT=1          keep lab containers/network/images after checks
  PWNIX_LAB_APT_IP              samba-ad IP (default 172.33.10.10)
  PWNIX_LAB_APT_SUBNET          lab-apt-net subnet (default 172.33.10.0/24)
  COMPOSE_PROJECT_NAME       compose project (default pwnix)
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
    echo "[lab-apt-validate] unknown argument: $1 (use --help)" >&2
    exit 2
    ;;
esac

pass() { echo "[lab-apt-validate] PASS: $*"; }
pass_if_clean() {
  local before="$1"
  shift
  if [ "$FAILS" -eq "$before" ]; then
    pass "$*"
  fi
}
fail() {
  echo "[lab-apt-validate] FAIL: $*" >&2
  FAILS=$((FAILS + 1))
}
skip() {
  echo "[lab-apt-validate] SKIP: $*" >&2
  BLOCKING_SKIPS=$((BLOCKING_SKIPS + 1))
}

finish() {
  if [ "$FAILS" -gt 0 ]; then
    echo "[lab-apt-validate] RESULT: FAIL (${FAILS} failure(s), ${BLOCKING_SKIPS} blocking skip(s))" >&2
    exit 1
  fi
  if [ "$BLOCKING_SKIPS" -gt 0 ]; then
    echo "[lab-apt-validate] RESULT: SKIP (${BLOCKING_SKIPS} prerequisite skip(s)); no pass claim" >&2
    exit 2
  fi
  if [ "$DOCUMENTED_SKIP" -eq 1 ]; then
    echo "[lab-apt-validate] RESULT: SKIP (live suite not requested; always checks passed)"
    exit 0
  fi
  echo "[lab-apt-validate] RESULT: PASS"
  exit 0
}

compose() {
  docker compose "$@"
}

realm_base_dn() {
  local realm="$1"
  printf '%s' "$realm" | awk -F. '{for (i=1; i<=NF; i++) printf "%sDC=%s", (i>1 ? "," : ""), tolower($i)}'
}

service_list() {
  compose "$@" config --services 2>/dev/null | sed '/^[[:space:]]*$/d' | sort -u
}

assert_service() {
  local want="$1" flag="$2" list="$3"
  if printf '%s\n' "$list" | grep -qx "$want"; then
    if [ "$flag" = "absent" ]; then
      fail "service ${want} must not be enabled in this profile set"
    fi
  else
    if [ "$flag" = "present" ]; then
      fail "service ${want} missing from the expected profile set"
    fi
  fi
}

cleanup_lab() {
  if [ "$CLEANUP_LAB" -ne 1 ]; then
    return 0
  fi
  if [ -n "${PLAYBOOK_RUNNER_CONTAINER:-}" ]; then
    docker rm -f "$PLAYBOOK_RUNNER_CONTAINER" >/dev/null 2>&1 || true
    PLAYBOOK_RUNNER_CONTAINER=""
  fi
  if [ "$ATTACHED_DIND" -eq 1 ]; then
    local dind
    dind="$(compose ps -q dind 2>/dev/null | head -n 1 || true)"
    if [ -n "$dind" ]; then
      docker network disconnect "${COMPOSE_PROJECT_NAME}_lab-apt-net" "$dind" >/dev/null 2>&1 || true
      echo "[lab-apt-validate] detached dind from lab-apt-net"
    fi
  fi
  if [ "${PWNIX_KEEP_LAB_APT:-${RT_KEEP_LAB_APT:-0}}" = "1" ]; then
    echo "[lab-apt-validate] PWNIX_KEEP_LAB_APT=1: keeping lab-apt containers, network and images"
    return 0
  fi
  compose --profile lab-apt stop "${SAMBA_SERVICES[@]}" >/dev/null 2>&1 || true
  compose --profile lab-apt rm -f "${SAMBA_SERVICES[@]}" >/dev/null 2>&1 || true
  docker network rm "${COMPOSE_PROJECT_NAME}_lab-apt-net" >/dev/null 2>&1 || true
  for image in "${COMPOSE_PROJECT_NAME}-samba-ad" "${COMPOSE_PROJECT_NAME}-member"; do
    if docker image inspect "$image" >/dev/null 2>&1; then
      local image_id containers
      image_id="$(docker image inspect -f '{{.Id}}' "$image" 2>/dev/null || true)"
      containers=""
      if [ -n "$image_id" ]; then
        containers="$(docker ps -a -q --filter "ancestor=${image_id}" 2>/dev/null || true)"
      fi
      if [ -z "$containers" ]; then
        docker image rm "$image" >/dev/null 2>&1 || true
      fi
    fi
  done
  echo "[lab-apt-validate] stopped/removed lab-apt services, network and unused project images (volumes untouched)"
}

trap 'rm -rf "$TMP_DIR"; cleanup_lab' EXIT INT TERM

# Seed idempotency self-test: fake samba-tool prints SPNs with the leading
# whitespace Samba uses and refuses a duplicate spn add. The entrypoint must
# survive a second startup without adding the SPN twice.
run_seed_idempotency_check() {
  local dir out1 out2 adds=0
  dir="${TMP_DIR}/seed-idempotency"
  rm -rf "$dir"
  mkdir -p "$dir/bin" "$dir/state/private"
  : >"$dir/state/private/sam.ldb"
  cat >"$dir/bin/samba-tool" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
state="${PWNIX_SAMBA_FAKE_STATE:?}"
cmd="${1:-}"
shift || true
case "$cmd" in
  user)
    sub="${1:-}"; shift || true
    case "$sub" in
      list) cat "$state/users" 2>/dev/null || true ;;
      create)
        name="${1:?}"; shift || true
        if grep -qxF "$name" "$state/users" 2>/dev/null; then exit 1; fi
        printf '%s\n' "$name" >>"$state/users"
        ;;
    esac
    ;;
  group)
    sub="${1:-}"; shift || true
    case "$sub" in
      list) cat "$state/groups" 2>/dev/null || true ;;
      add) printf '%s\n' "${1:?}" >>"$state/groups" ;;
      listmembers)
        group="${1:?}"
        cat "$state/members" 2>/dev/null | awk -F: -v g="$group" '$1 == g {print $2}'
        ;;
      addmembers) printf '%s:%s\n' "${1:?}" "${2:?}" >>"$state/members" ;;
    esac
    ;;
  spn)
    sub="${1:-}"; shift || true
    case "$sub" in
      list)
        cat "$state/spns" 2>/dev/null | while IFS= read -r spn; do printf '\t %s\n' "$spn"; done
        ;;
      add)
        spn="${1:?}"
        if grep -qxF "$spn" "$state/spns" 2>/dev/null; then
          echo "SPN already present" >&2
          exit 1
        fi
        printf '%s\n' "$spn" >>"$state/spns"
        printf 'add\n' >>"$state/spn_adds"
        ;;
    esac
    ;;
esac
FAKE
  chmod +x "$dir/bin/samba-tool"
  printf '#!/usr/bin/env bash\nexit 0\n' >"$dir/bin/samba"
  chmod +x "$dir/bin/samba"

  if ! out1="$(PATH="$dir/bin:$PATH" \
    PWNIX_SAMBA_FAKE_STATE="$dir/state" \
    PWNIX_SAMBA_STATE_DIR="$dir/state" \
    PWNIX_SAMBA_SEED_FIXTURES=1 \
    PWNIX_SAMBA_USER_PASSWORD=seed-test-user \
    PWNIX_SAMBA_ADMIN_PASSWORD=seed-test-admin \
    PWNIX_SAMBA_REALM=LAB.RT PWNIX_SAMBA_DOMAIN=LAB \
    bash docker/lab-samba-ad-entrypoint.sh 2>&1)"; then
    fail "Samba seed first startup failed: ${out1}"
    return 1
  fi
  if ! out2="$(PATH="$dir/bin:$PATH" \
    PWNIX_SAMBA_FAKE_STATE="$dir/state" \
    PWNIX_SAMBA_STATE_DIR="$dir/state" \
    PWNIX_SAMBA_SEED_FIXTURES=1 \
    PWNIX_SAMBA_USER_PASSWORD=seed-test-user \
    PWNIX_SAMBA_ADMIN_PASSWORD=seed-test-admin \
    PWNIX_SAMBA_REALM=LAB.RT PWNIX_SAMBA_DOMAIN=LAB \
    bash docker/lab-samba-ad-entrypoint.sh 2>&1)"; then
    fail "Samba seed restart failed (not idempotent): ${out2}"
    return 1
  fi
  if [ -f "$dir/state/spn_adds" ]; then
    adds="$(wc -l <"$dir/state/spn_adds" | tr -d ' ')"
  fi
  if [ "$adds" -ne 1 ]; then
    fail "Samba seed restart added the fixture SPN ${adds} times (expected 1); output: ${out2}"
    return 1
  fi
  return 0
}

# --- Always checks ---------------------------------------------------------

echo "[lab-apt-validate] always: bash syntax checks"
syntax_before="$FAILS"
for script in scripts/lab-apt-validate.sh scripts/pwnix-lab-goad.sh scripts/pwnix-lab-windows.sh scripts/pwnix-lab-apt.sh scripts/lab-apt-smoke.sh; do
  if ! bash -n "$script"; then
    fail "bash -n ${script}"
  fi
done
pass_if_clean "$syntax_before" "bash -n syntax checks"

echo "[lab-apt-validate] always: Samba seed restart idempotency"
seed_before="$FAILS"
run_seed_idempotency_check
pass_if_clean "$seed_before" "Samba seed restart is idempotent (single SPN add)"

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  if [ "${PWNIX_LAB_APT_LIVE:-${RT_LAB_APT_LIVE:-0}}" = "1" ] || [ "${PWNIX_LAB_APT_PLAYBOOKS:-${RT_LAB_APT_PLAYBOOKS:-0}}" = "1" ]; then
    skip "docker and docker compose v2 are required for the requested live suites"
    finish
  fi
  fail "docker and docker compose v2 are required for always checks"
  finish
fi
if ! docker info >/dev/null 2>&1; then
  if [ "${PWNIX_LAB_APT_LIVE:-${RT_LAB_APT_LIVE:-0}}" = "1" ] || [ "${PWNIX_LAB_APT_PLAYBOOKS:-${RT_LAB_APT_PLAYBOOKS:-0}}" = "1" ]; then
    skip "Docker daemon is not running; requested live suites cannot start"
    finish
  fi
  fail "Docker daemon is not running"
  finish
fi
pass "docker compose available"

echo "[lab-apt-validate] always: compose config checks"
if ! compose config >"${TMP_DIR}/default.yaml" 2>"${TMP_DIR}/default.err"; then
  fail "docker compose config (default) failed: $(tr '\n' ' ' <"${TMP_DIR}/default.err")"
elif ! compose --profile lab-apt --profile qemu-windows config >"${TMP_DIR}/both.yaml" 2>"${TMP_DIR}/both.err"; then
  fail "docker compose config (lab-apt + qemu-windows) failed: $(tr '\n' ' ' <"${TMP_DIR}/both.err")"
elif ! PWNIX_SAMBA_SEED_FIXTURES=0 PWNIX_SAMBA_USER_PASSWORD= \
  compose --profile lab-apt config >"${TMP_DIR}/seed-default.yaml" 2>"${TMP_DIR}/seed-default.err"; then
  fail "docker compose config (forced seed default) failed: $(tr '\n' ' ' <"${TMP_DIR}/seed-default.err")"
else
  pass "compose config valid (default + lab-apt + qemu-windows + forced seed default)"
fi

config_before="$FAILS"
default_services="$(service_list)"
lab_services="$(service_list --profile lab-apt)"
windows_services="$(service_list --profile qemu-windows)"
assert_service samba-ad absent "$default_services"
assert_service member absent "$default_services"
assert_service qemu-windows absent "$default_services"
assert_service samba-ad present "$lab_services"
assert_service member present "$lab_services"
assert_service qemu-windows absent "$lab_services"
assert_service qemu-windows present "$windows_services"
assert_service samba-ad absent "$windows_services"
assert_service member absent "$windows_services"

qemu_block="${TMP_DIR}/qemu.block"
awk '
  /^  qemu-windows:[[:space:]]*$/ { inside=1; print; next }
  inside && /^  [A-Za-z0-9_.-]+:[[:space:]]*$/ { exit }
  inside { print }
' "${TMP_DIR}/both.yaml" >"$qemu_block"
if ! grep -q '^    network_mode: none$' "$qemu_block"; then
  fail "qemu-windows must keep network_mode: none"
fi
if grep -Eq '^    networks:|^      - (control|dind-net)$' "$qemu_block"; then
  fail "qemu-windows must not be attached to control or dind-net"
fi

samba_block="${TMP_DIR}/samba.block"
awk '
  /^  samba-ad:[[:space:]]*$/ { inside=1; print; next }
  inside && /^  [A-Za-z0-9_.-]+:[[:space:]]*$/ { exit }
  inside { print }
' "${TMP_DIR}/seed-default.yaml" >"$samba_block"
if ! grep -q 'PWNIX_SAMBA_SEED_FIXTURES: "0"' "$samba_block"; then
  fail "PWNIX_SAMBA_SEED_FIXTURES must default to \"0\" (seeding is opt-in)"
fi
if ! grep -q 'PWNIX_SAMBA_USER_PASSWORD: ""' "$samba_block"; then
  fail "PWNIX_SAMBA_USER_PASSWORD must render empty when no fixture password is supplied"
fi
pass_if_clean "$config_before" "profile isolation, qemu network_mode and seed defaults"

echo "[lab-apt-validate] always: external lab helpers refuse unsafe defaults"
helpers_before="$FAILS"
if PWNIX_LAB_GOAD_DIR= bash scripts/pwnix-lab-goad.sh status >"${TMP_DIR}/goad.out" 2>&1; then
  fail "pwnix-lab-goad.sh status must refuse a missing PWNIX_LAB_GOAD_DIR"
elif ! grep -q 'PWNIX_LAB_GOAD_DIR' "${TMP_DIR}/goad.out"; then
  fail "pwnix-lab-goad.sh refusal must name PWNIX_LAB_GOAD_DIR"
fi
if PWNIX_LAB_WINDOWS_LIVE= PWNIX_LAB_VM_VOLUME="${COMPOSE_PROJECT_NAME}-lab-validate-absent-$$" \
  bash scripts/pwnix-lab-windows.sh validate >"${TMP_DIR}/windows.out" 2>&1; then
  fail "pwnix-lab-windows.sh validate must fail closed when windows.qcow2 is absent"
elif ! grep -Eqi 'windows\.qcow2|volume' "${TMP_DIR}/windows.out"; then
  fail "pwnix-lab-windows.sh validate refusal must explain the missing image volume"
fi
pass_if_clean "$helpers_before" "GOAD checkout and QEMU Windows volume preflights fail closed"

# --- Gate checks -----------------------------------------------------------

if [ "${PWNIX_LAB_APT_PLAYBOOKS:-${RT_LAB_APT_PLAYBOOKS:-0}}" = "1" ] && [ "${PWNIX_LAB_APT_LIVE:-${RT_LAB_APT_LIVE:-0}}" != "1" ]; then
  skip "PWNIX_LAB_APT_PLAYBOOKS=1 requires PWNIX_LAB_APT_LIVE=1; playbook E2E not run"
fi

if [ "${PWNIX_LAB_APT_LIVE:-${RT_LAB_APT_LIVE:-0}}" != "1" ]; then
  echo "[lab-apt-validate] SKIP: PWNIX_LAB_APT_LIVE not set; live Samba AD and playbook suites skipped (always checks ran)" >&2
  echo "[lab-apt-validate] SKIP: PWNIX_LAB_APT_LIVE and PWNIX_LAB_APT_PLAYBOOKS not set; live lab playbook suite not run" >&2
  DOCUMENTED_SKIP=1
  finish
fi

if [ -z "${PWNIX_SAMBA_ADMIN_PASSWORD:-${RT_SAMBA_ADMIN_PASSWORD:-}}" ]; then
  skip "PWNIX_SAMBA_ADMIN_PASSWORD is required for live lab startup (no baked-in default)"
  finish
fi

if [ "${PWNIX_SAMBA_SEED_FIXTURES:-${RT_SAMBA_SEED_FIXTURES:-0}}" = "1" ] && [ -z "${PWNIX_SAMBA_USER_PASSWORD:-${RT_SAMBA_USER_PASSWORD:-}}" ]; then
  skip "PWNIX_SAMBA_SEED_FIXTURES=1 requires PWNIX_SAMBA_USER_PASSWORD; live seed checks and playbook E2E not run"
  finish
fi

if [ "${PWNIX_LAB_APT_PLAYBOOKS:-${RT_LAB_APT_PLAYBOOKS:-0}}" = "1" ] && [ "${PWNIX_SAMBA_SEED_FIXTURES:-${RT_SAMBA_SEED_FIXTURES:-0}}" != "1" ]; then
  skip "PWNIX_LAB_APT_PLAYBOOKS=1 requires PWNIX_SAMBA_SEED_FIXTURES=1; playbook E2E not run"
  finish
fi

# --- Live checks -----------------------------------------------------------

CLEANUP_LAB=1
echo "[lab-apt-validate] live: starting lab-apt profile (samba-ad, member)"
if ! compose --profile lab-apt up -d --wait "${SAMBA_SERVICES[@]}"; then
  fail "docker compose --profile lab-apt up -d --wait failed"
  finish
fi

MEMBER_CONTAINER="$(compose --profile lab-apt ps -q member 2>/dev/null | head -n 1 || true)"
if [ -z "$MEMBER_CONTAINER" ]; then
  fail "member container not found after compose up"
  finish
fi

echo "[lab-apt-validate] live: LDAP namingContexts (ldap://${LAB_APT_IP}:389)"
expected_base_dn="$(realm_base_dn "${PWNIX_SAMBA_REALM:-${RT_SAMBA_REALM:-LAB.RT}}")"
if ! ldap_output="$(compose --profile lab-apt exec -T member ldapsearch -x -H "ldap://${LAB_APT_IP}" -s base namingContexts 2>&1)"; then
  fail "ldapsearch from member failed: ${ldap_output}"
elif ! printf '%s\n' "$ldap_output" | grep -Fqi "$expected_base_dn"; then
  fail "namingContexts does not contain ${expected_base_dn}: ${ldap_output}"
else
  pass "LDAP namingContexts contains ${expected_base_dn}"
fi

ports_ok=1
for port in 88 389 445; do
  if ! compose --profile lab-apt exec -T member sh -c "nc -z -w 5 ${LAB_APT_IP} ${port}"; then
    fail "nc -z ${LAB_APT_IP} ${port} from member failed"
    ports_ok=0
  fi
done
if [ "$ports_ok" -eq 1 ]; then
  pass "ports 88/389/445 reachable from member"
fi

if [ "${PWNIX_SAMBA_SEED_FIXTURES:-${RT_SAMBA_SEED_FIXTURES:-0}}" = "1" ]; then
  SIMPLE_REALM="${PWNIX_SAMBA_REALM:-${RT_SAMBA_REALM:-LAB.RT}}"
  echo "[lab-apt-validate] live: kinit alice@${SIMPLE_REALM} from member"
  if ! printf '%s\n' "${PWNIX_SAMBA_USER_PASSWORD:-${RT_SAMBA_USER_PASSWORD}}" | \
    compose --profile lab-apt exec -T member sh -c \
      'realm="$1"; dc="$2"; printf "[libdefaults]\n default_realm = %s\n dns_lookup_kdc = false\n dns_lookup_realm = false\n[realms]\n %s = {\n  kdc = %s\n }\n" "$realm" "$realm" "$dc" > /tmp/krb5.conf; KRB5_CONFIG=/tmp/krb5.conf KRB5CCNAME=/tmp/krb5cc kinit "alice@$realm"' \
      sh "$SIMPLE_REALM" "$LAB_APT_IP" >/dev/null 2>&1; then
    fail "kinit alice@${SIMPLE_REALM} from member failed"
  else
    pass "Kerberos kinit alice@${SIMPLE_REALM} from member"
  fi

  echo "[lab-apt-validate] live: SMB share listing as alice from member"
  if ! printf '%s\n' "${PWNIX_SAMBA_USER_PASSWORD:-${RT_SAMBA_USER_PASSWORD}}" | \
    compose --profile lab-apt exec -T member sh -c \
      'read -r pw; umask 077; printf "username = alice\npassword = %s\ndomain = %s\n" "$pw" "$1" > /tmp/smbcred; smbclient -L "//'"${LAB_APT_IP}"'" -A /tmp/smbcred -m SMB3; rc=$?; rm -f /tmp/smbcred; exit $rc' \
      sh "${PWNIX_SAMBA_DOMAIN:-${RT_SAMBA_DOMAIN:-LAB}}" >/dev/null 2>&1; then
    fail "smbclient share listing as alice from member failed"
  else
    pass "SMB share listing as alice from member"
  fi
else
  echo "[lab-apt-validate] live: SMB share listing as Administrator from member (fixtures not seeded)"
  admin_password="${PWNIX_SAMBA_ADMIN_PASSWORD:-${RT_SAMBA_ADMIN_PASSWORD:-}}"
  if [ -z "$admin_password" ]; then
    skip "PWNIX_SAMBA_ADMIN_PASSWORD is unset; Administrator SMB listing not run"
  elif ! printf '%s\n' "$admin_password" | \
    compose --profile lab-apt exec -T member sh -c \
      'read -r pw; umask 077; printf "username = Administrator\npassword = %s\ndomain = %s\n" "$pw" "$1" > /tmp/smbcred; smbclient -L "//'"${LAB_APT_IP}"'" -A /tmp/smbcred -m SMB3; rc=$?; rm -f /tmp/smbcred; exit $rc' \
      sh "${PWNIX_SAMBA_DOMAIN:-${RT_SAMBA_DOMAIN:-LAB}}" >/dev/null 2>&1; then
    fail "smbclient share listing as Administrator from member failed"
  else
    pass "SMB share listing as Administrator from member"
  fi
fi

if [ "${PWNIX_LAB_APT_ATTACH_DIND:-${RT_LAB_APT_ATTACH_DIND:-0}}" = "1" ]; then
  DIND_CONTAINER="$(compose ps -q dind 2>/dev/null | head -n 1 || true)"
  if [ -z "$DIND_CONTAINER" ]; then
    fail "PWNIX_LAB_APT_ATTACH_DIND=1 but no running dind container was found"
  else
    network="${COMPOSE_PROJECT_NAME}_lab-apt-net"
    if docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$DIND_CONTAINER" 2>/dev/null | grep -qw "$network"; then
      pass "dind already attached to ${network}"
    elif docker network connect "$network" "$DIND_CONTAINER" >/dev/null 2>&1; then
      ATTACHED_DIND=1
      pass "dind attached to ${network} (will be detached during cleanup)"
    else
      fail "could not attach dind to ${network}"
    fi
  fi
fi

if [ "${PWNIX_LAB_APT_PLAYBOOKS:-${RT_LAB_APT_PLAYBOOKS:-0}}" = "1" ]; then
  echo "[lab-apt-validate] live: gated playbook E2E (exports PWNIX_SAMBA_SEED_FIXTURES=1; lab state changes)"
  playbook_env=(
    -e PWNIX_LAB_APT_LIVE=1
    -e PWNIX_LAB_APT_PLAYBOOKS=1
    -e PWNIX_SAMBA_SEED_FIXTURES=1
    -e "PWNIX_SAMBA_REALM=${PWNIX_SAMBA_REALM:-${RT_SAMBA_REALM:-LAB.RT}}"
    -e "PWNIX_SAMBA_DOMAIN=${PWNIX_SAMBA_DOMAIN:-${RT_SAMBA_DOMAIN:-LAB}}"
    -e "PWNIX_LAB_APT_IP=${LAB_APT_IP}"
    -e PWNIX_SAMBA_USER_PASSWORD
  )
  if [ "${PWNIX_LAB_APT_REAL_DIND:-${RT_LAB_APT_REAL_DIND:-0}}" = "1" ]; then
    # Real-dind preconditions: the runner must reach both the lab DC
    # (lab-apt-net) and dind (dind-net). `docker compose run` cannot take an
    # extra network, so start a dedicated gotool container and attach both.
    gotool_image="${COMPOSE_PROJECT_NAME}-gotool"
    dind_net="${COMPOSE_PROJECT_NAME}_dind-net"
    lab_net="${COMPOSE_PROJECT_NAME}_lab-apt-net"
    if ! docker image inspect "$gotool_image" >/dev/null 2>&1; then
      fail "PWNIX_LAB_APT_REAL_DIND=1 requires image ${gotool_image}; run docker compose --profile dev build gotool"
    elif ! docker network inspect "$dind_net" >/dev/null 2>&1; then
      fail "PWNIX_LAB_APT_REAL_DIND=1 requires network ${dind_net} (start dind first)"
    else
      PLAYBOOK_RUNNER_CONTAINER="${COMPOSE_PROJECT_NAME}-lab-apt-playbook-$$"
      if ! docker run -d --name "$PLAYBOOK_RUNNER_CONTAINER" \
        -v "$ROOT:/src" \
        -v "${COMPOSE_PROJECT_NAME}_go-mod:/go/pkg/mod" \
        -v "${COMPOSE_PROJECT_NAME}_go-build:/root/.cache/go-build" \
        -w /src --network "$lab_net" \
        "$gotool_image" sleep 900 >/dev/null; then
        fail "could not start real-dind playbook runner"
        PLAYBOOK_RUNNER_CONTAINER=""
      elif ! docker network connect "$dind_net" "$PLAYBOOK_RUNNER_CONTAINER" >/dev/null 2>&1; then
        fail "could not attach playbook runner to ${dind_net}"
      elif ! docker exec \
        -e PWNIX_LAB_APT_LIVE=1 \
        -e PWNIX_LAB_APT_PLAYBOOKS=1 \
        -e PWNIX_LAB_APT_REAL_DIND=1 \
        -e PWNIX_SAMBA_SEED_FIXTURES=1 \
        -e "PWNIX_SAMBA_REALM=${PWNIX_SAMBA_REALM:-${RT_SAMBA_REALM:-LAB.RT}}" \
        -e "PWNIX_SAMBA_DOMAIN=${PWNIX_SAMBA_DOMAIN:-${RT_SAMBA_DOMAIN:-LAB}}" \
        -e "PWNIX_LAB_APT_IP=${LAB_APT_IP}" \
        -e PWNIX_DIND_HOST=tcp://dind:2375 \
        -e PWNIX_SAMBA_USER_PASSWORD \
        "$PLAYBOOK_RUNNER_CONTAINER" \
        go test ./internal/engine -run TestLabAPTPlaybookE2ELive -count=1 -v; then
        fail "TestLabAPTPlaybookE2ELive failed (real-dind preconditions)"
      else
        pass "TestLabAPTPlaybookE2ELive (real-dind preconditions: dind + lab DC reachable)"
      fi
    fi
  else
    if ! compose --profile dev run --rm "${playbook_env[@]}" gotool \
      go test ./internal/engine -run TestLabAPTPlaybookE2ELive -count=1 -v; then
      fail "TestLabAPTPlaybookE2ELive failed"
    else
      pass "TestLabAPTPlaybookE2ELive (fixture gateway)"
    fi
  fi
else
  echo "[lab-apt-validate] SKIP: PWNIX_LAB_APT_PLAYBOOKS not set; gated playbook E2E not run" >&2
fi

finish
