#!/usr/bin/env bash
# Provision a disposable Samba AD DC on first start (isolated lab-apt profile
# only). Credentials come from environment variables; no secret is baked into
# this image or script.
#
# Deterministic fixtures are opt-in: when PWNIX_SAMBA_SEED_FIXTURES=1 the script
# seeds svc_sql (with an MSSQL SPN), alice, bob, rt_operator and the
# RT-Lab-Operators/RT-Lab-SQL groups. PWNIX_SAMBA_USER_PASSWORD must be supplied;
# the script fails the seed step instead of inventing a password.
set -euo pipefail

: "${PWNIX_SAMBA_REALM:=LAB.RT}"
: "${PWNIX_SAMBA_DOMAIN:=LAB}"
: "${PWNIX_SAMBA_SEED_FIXTURES:=0}"
# State dir override exists only for the seed idempotency self-test; production
# containers use the Samba default.
: "${PWNIX_SAMBA_STATE_DIR:=/var/lib/samba}"

if [ -z "${PWNIX_SAMBA_ADMIN_PASSWORD:-}" ]; then
  echo "lab-samba-ad: PWNIX_SAMBA_ADMIN_PASSWORD must be set (lab-only credential)" >&2
  exit 1
fi

seed_fixture_principals() {
  if [ "${PWNIX_SAMBA_SEED_FIXTURES}" != "1" ]; then
    return 0
  fi
  if [ -z "${PWNIX_SAMBA_USER_PASSWORD:-}" ]; then
    echo "lab-samba-ad: PWNIX_SAMBA_SEED_FIXTURES=1 requires PWNIX_SAMBA_USER_PASSWORD (lab-only credential)" >&2
    exit 1
  fi

  local realm_lc spn
  realm_lc="$(printf '%s' "${PWNIX_SAMBA_REALM}" | tr '[:upper:]' '[:lower:]')"
  spn="MSSQLSvc/svc_sql.${realm_lc}:1433"

  user_exists() {
    samba-tool user list 2>/dev/null | grep -qxF "$1"
  }
  group_exists() {
    samba-tool group list 2>/dev/null | grep -qxF "$1"
  }
  create_user() {
    local name="$1" password="$2"
    if user_exists "${name}"; then
      echo "lab-samba-ad: fixture user ${name} already exists"
      return 0
    fi
    samba-tool user create "${name}" "${password}" \
      --description="RT lab fixture (${name})" >/dev/null
    echo "lab-samba-ad: seeded fixture user ${name}"
  }
  create_group() {
    local name="$1"
    if group_exists "${name}"; then
      return 0
    fi
    samba-tool group add "${name}" >/dev/null
    echo "lab-samba-ad: seeded fixture group ${name}"
  }
  add_member() {
    local group="$1" member="$2"
    if samba-tool group listmembers "${group}" 2>/dev/null | grep -qxF "${member}"; then
      return 0
    fi
    samba-tool group addmembers "${group}" "${member}" >/dev/null
  }

  create_user alice "${PWNIX_SAMBA_USER_PASSWORD}"
  create_user bob "${PWNIX_SAMBA_USER_PASSWORD}"
  create_user svc_sql "${PWNIX_SAMBA_USER_PASSWORD}"
  create_user rt_operator "${PWNIX_SAMBA_ADMIN_PASSWORD}"

  create_group "RT-Lab-Operators"
  create_group "RT-Lab-SQL"
  add_member "RT-Lab-Operators" alice
  add_member "RT-Lab-Operators" bob
  add_member "RT-Lab-SQL" svc_sql
  add_member "Domain Admins" rt_operator

  if ! samba-tool spn list svc_sql 2>/dev/null \
    | sed 's/^[[:space:]]*//' \
    | grep -qxF "${spn}"; then
    samba-tool spn add "${spn}" svc_sql >/dev/null
    echo "lab-samba-ad: seeded fixture SPN ${spn}"
  fi
}

if [ ! -f "${PWNIX_SAMBA_STATE_DIR}/private/sam.ldb" ]; then
  # The Debian samba package ships a standalone smb.conf; provision refuses
  # to overwrite it, so remove it before generating the AD DC config.
  rm -f /etc/samba/smb.conf
  samba-tool domain provision \
    --use-rfc2307 \
    --realm="$PWNIX_SAMBA_REALM" \
    --domain="$PWNIX_SAMBA_DOMAIN" \
    --adminpass="$PWNIX_SAMBA_ADMIN_PASSWORD" \
    --dns-backend=SAMBA_INTERNAL \
    --server-role=dc \
    --option="dns forwarder=1.1.1.1" \
    --option="vfs objects = xattr_tdb"
fi

seed_fixture_principals

exec samba -i -M single
