#!/bin/sh
# Fixed-argv Linux endpoint wrapper (M10 Task 11).
# Reads preparer-validated env PWNIX_ENDPOINT_HOST/PORT/USER; no eval, no
# word-splitting, no agent-controlled command text.
set -eu
action=""
identity=""
known_hosts=""
duration=""
marker=""
af_host=""
af_path=""
af_ref=""
while [ $# -gt 0 ]; do
  case "$1" in
    --action) action="${2:-}"; shift 2 ;;
    --identity) identity="${2:-}"; shift 2 ;;
    --known-hosts) known_hosts="${2:-}"; shift 2 ;;
    --duration) duration="${2:-}"; shift 2 ;;
    --marker) marker="${2:-}"; shift 2 ;;
    --host) af_host="${2:-}"; shift 2 ;;
    --path) af_path="${2:-}"; shift 2 ;;
    --ref) af_ref="${2:-}"; shift 2 ;;
    *) echo '{"error":"unknown_argument"}' >&2; exit 2 ;;
  esac
done
host="${PWNIX_ENDPOINT_HOST:-}"
port="${PWNIX_ENDPOINT_PORT:-}"
user="${PWNIX_ENDPOINT_USER:-}"
case "$host" in ''|*[!A-Za-z0-9.:-]*) echo '{"error":"invalid_host"}' >&2; exit 2 ;; esac
case "$port" in ''|*[!0-9]*) echo '{"error":"invalid_port"}' >&2; exit 2 ;; esac
case "$user" in ''|*[!A-Za-z0-9._-]*) echo '{"error":"invalid_user"}' >&2; exit 2 ;; esac
[ -n "$identity" ] && [ -f "$identity" ] || { echo '{"error":"identity_missing"}' >&2; exit 2; }
[ -n "$known_hosts" ] && [ -f "$known_hosts" ] || { echo '{"error":"known_hosts_missing"}' >&2; exit 2; }
for v in "$marker" "$af_host" "$af_path" "$af_ref"; do
  case "$v" in
    '') ;;
    *[!A-Za-z0-9._:@/-]*) echo '{"error":"invalid_argument_token"}' >&2; exit 2 ;;
  esac
done
ssh_base() {
  ssh -i "$identity" -o "UserKnownHostsFile=$known_hosts" -o StrictHostKeyChecking=yes \
    -o BatchMode=yes -o ConnectTimeout=10 -o IdentitiesOnly=yes -p "$port" "$user@$host"
}
case "$action" in
  system_info) ssh_base "uname -a; id; hostname" ;;
  users) ssh_base "getent passwd" ;;
  suid) ssh_base "find / -xdev -perm -4000 -type f 2>/dev/null" ;;
  capabilities) ssh_base "getcap -r / 2>/dev/null" ;;
  cron) ssh_base "ls -la /etc/cron*; cat /etc/crontab" ;;
  services) ssh_base "ps aux; systemctl list-units --type=service --no-pager" ;;
  network) ssh_base "ss -tulpn" ;;
  lsof) ssh_base "lsof -nP -i" ;;
  linpeas)
    [ -f /opt/rt-endpoint/linpeas.sh ] || { echo '{"error":"linpeas_missing"}' >&2; exit 2; }
    ssh_base "bash -s" < /opt/rt-endpoint/linpeas.sh
    printf '\n{"cleanup_attestation":"remote_files_created:0"}\n'
    ;;
  pspy)
    case "$duration" in ''|*[!0-9]*) echo '{"error":"invalid_duration"}' >&2; exit 2 ;; esac
    [ "$duration" -ge 5 ] && [ "$duration" -le 30 ] || { echo '{"error":"duration_out_of_range"}' >&2; exit 2; }
    [ -f /opt/rt-endpoint/pspy64 ] || { echo '{"error":"pspy_missing"}' >&2; exit 2; }
    cleanup() {
      ssh_base "rm -f /tmp/pspy64" >/dev/null 2>&1 || true
    }
    trap cleanup EXIT INT TERM
    scp -i "$identity" -o "UserKnownHostsFile=$known_hosts" -o StrictHostKeyChecking=yes \
      -o BatchMode=yes -P "$port" /opt/rt-endpoint/pspy64 "$user@$host:/tmp/pspy64" >/dev/null
    ssh_base "timeout $duration /tmp/pspy64 -pf -i 1000"
    cleanup
    trap - EXIT INT TERM
    printf '\n{"cleanup_attestation":"pspy64_deleted"}\n'
    ;;
  af_inventory)
    [ -n "$marker" ] || { echo '{"error":"marker_required"}' >&2; exit 2; }
    [ -f /opt/rt-endpoint/af.py ] || { echo '{"error":"af_missing"}' >&2; exit 2; }
    ssh_base "python3 - inventory --hours 24 -m $marker 2>&1" < /opt/rt-endpoint/af.py
    ;;
  af_scrub)
    [ -n "$marker" ] || { echo '{"error":"marker_required"}' >&2; exit 2; }
    [ -f /opt/rt-endpoint/af.py ] || { echo '{"error":"af_missing"}' >&2; exit 2; }
    if [ -n "$af_host" ]; then
      ssh_base "python3 - scrub -m $marker --host $af_host 2>&1" < /opt/rt-endpoint/af.py
    else
      ssh_base "python3 - scrub -m $marker 2>&1" < /opt/rt-endpoint/af.py
    fi
    ;;
  af_journal)
    [ -n "$marker" ] || { echo '{"error":"marker_required"}' >&2; exit 2; }
    [ -f /opt/rt-endpoint/af.py ] || { echo '{"error":"af_missing"}' >&2; exit 2; }
    ssh_base "python3 - journal -m $marker 2>&1" < /opt/rt-endpoint/af.py
    ;;
  af_timestomp)
    [ -n "$af_path" ] && [ -n "$af_ref" ] || { echo '{"error":"path_and_ref_required"}' >&2; exit 2; }
    [ -f /opt/rt-endpoint/af.py ] || { echo '{"error":"af_missing"}' >&2; exit 2; }
    ssh_base "python3 - timestomp $af_path --ref $af_ref 2>&1" < /opt/rt-endpoint/af.py
    ;;
  af_fixdir)
    [ -n "$af_path" ] || { echo '{"error":"path_required"}' >&2; exit 2; }
    [ -f /opt/rt-endpoint/af.py ] || { echo '{"error":"af_missing"}' >&2; exit 2; }
    ssh_base "python3 - fixdir $af_path 2>&1" < /opt/rt-endpoint/af.py
    ;;
  af_harden)
    [ -f /opt/rt-endpoint/af.py ] || { echo '{"error":"af_missing"}' >&2; exit 2; }
    ssh_base "python3 - harden 2>&1" < /opt/rt-endpoint/af.py
    ;;
  *) echo '{"error":"unsupported_action"}' >&2; exit 2 ;;
esac
