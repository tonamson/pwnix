#!/usr/bin/env bash
# Provision a disposable Samba AD DC on first start (isolated lab-apt profile
# only). Credentials come from environment variables; no secret is baked into
# this image or script.
set -euo pipefail

: "${RT_SAMBA_REALM:=LAB.RT}"
: "${RT_SAMBA_DOMAIN:=LAB}"

if [ -z "${RT_SAMBA_ADMIN_PASSWORD:-}" ]; then
  echo "lab-samba-ad: RT_SAMBA_ADMIN_PASSWORD must be set (lab-only credential)" >&2
  exit 1
fi

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  # The Debian samba package ships a standalone smb.conf; provision refuses
  # to overwrite it, so remove it before generating the AD DC config.
  rm -f /etc/samba/smb.conf
  samba-tool domain provision \
    --use-rfc2307 \
    --realm="$RT_SAMBA_REALM" \
    --domain="$RT_SAMBA_DOMAIN" \
    --adminpass="$RT_SAMBA_ADMIN_PASSWORD" \
    --dns-backend=SAMBA_INTERNAL \
    --server-role=dc \
    --option="dns forwarder=1.1.1.1" \
    --option="vfs objects = xattr_tdb"
fi

exec samba -i -M single
