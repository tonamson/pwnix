#!/bin/sh
# Fixed-contract, rate-limited Kerbrute wrapper for the pinned APT image.
#
# The kerbrute_enum builder always invokes this file with the same fixed
# arguments:
#
#   pwnix-kerbrute-run.sh userenum --domain <fqdn> --dc <host> --rate <1..50> \
#       --users /work/data/<id>
#   pwnix-kerbrute-run.sh passwordspray --domain <fqdn> --dc <host> --rate <1..50> \
#       --users /work/data/<id> --passwords /work/data/<id>
#
# The subcommand, flags, threads, and delay are fixed. Wordlists must be
# absolute paths under /work/data/ and may not be symlinks. There is no
# arbitrary kerbrute argument passthrough. Output is scrubbed of ANSI escape
# sequences/control bytes, password lines are redacted, and an overall timeout
# bounds the passwordspray loop.

set -u
umask 077

MAX_RATE=50
DEFAULT_TIMEOUT_S=600
delay_ms=0
redact_value=""
tmpdir=""

usage() {
    cat <<'EOF'
Usage:
  pwnix-kerbrute-run.sh userenum --domain <fqdn> --dc <host> --rate <1..50> --users /work/data/<id>
  pwnix-kerbrute-run.sh passwordspray --domain <fqdn> --dc <host> --rate <1..50> --users /work/data/<id> [--passwords /work/data/<id>]

Fixed internal invocation:
  kerbrute <subcommand> --domain <fqdn> --dc <host> --threads 1 --delay <ms>

Wordlists must live under /work/data/ and may not be symlinks.
EOF
}

die() {
    printf 'rt-kerbrute-run: %s\n' "$*" >&2
    exit 2
}

cleanup() {
    if [ -n "${tmpdir:-}" ]; then
        rm -rf "$tmpdir"
    fi
}
trap cleanup EXIT HUP INT TERM

if [ "$#" -eq 0 ]; then
    usage >&2
    exit 2
fi

case "$1" in
    -h|--help)
        usage
        exit 0
        ;;
    userenum|passwordspray)
        subcommand=$1
        shift
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac

domain=""
dc=""
rate=""
users=""
passwords=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --domain)
            [ "$#" -ge 2 ] || die "missing value for --domain"
            domain=$2
            shift 2
            ;;
        --domain=*)
            domain=${1#*=}
            shift
            ;;
        --dc)
            [ "$#" -ge 2 ] || die "missing value for --dc"
            dc=$2
            shift 2
            ;;
        --dc=*)
            dc=${1#*=}
            shift
            ;;
        --rate)
            [ "$#" -ge 2 ] || die "missing value for --rate"
            rate=$2
            shift 2
            ;;
        --rate=*)
            rate=${1#*=}
            shift
            ;;
        --users)
            [ "$#" -ge 2 ] || die "missing value for --users"
            users=$2
            shift 2
            ;;
        --users=*)
            users=${1#*=}
            shift
            ;;
        --passwords)
            [ "$#" -ge 2 ] || die "missing value for --passwords"
            passwords=$2
            shift 2
            ;;
        --passwords=*)
            passwords=${1#*=}
            shift
            ;;
        *)
            die "unexpected argument"
            ;;
    esac
done

[ -n "$domain" ] || die "missing --domain"
[ -n "$dc" ] || die "missing --dc"
[ -n "$rate" ] || die "missing --rate"

case "$domain" in
    *[!A-Za-z0-9.-]*|.*|*.|*..*|-*)
        die "invalid --domain"
        ;;
esac
[ "${#domain}" -le 253 ] || die "invalid --domain"

case "$dc" in
    *[!A-Za-z0-9.:-]*|.*|*.|*..*|-*)
        die "invalid --dc"
        ;;
esac
[ "${#dc}" -le 253 ] || die "invalid --dc"

case "$rate" in
    ''|*[!0-9]*)
        die "invalid --rate"
        ;;
esac
[ "$rate" -ge 1 ] || die "invalid --rate"
[ "$rate" -le "$MAX_RATE" ] || die "invalid --rate"

validate_wordlist() {
    path_value=$1
    label_value=$2
    [ -n "$path_value" ] || die "missing --${label_value}"
    case "$path_value" in
        /work/data/*)
            ;;
        *)
            die "--${label_value} must be under /work/data/"
            ;;
    esac
    case "$path_value" in
        *[!A-Za-z0-9._/-]*|*..*|*//*)
            die "invalid --${label_value}"
            ;;
    esac
    [ -L "$path_value" ] && die "--${label_value} may not be a symlink"
    [ -f "$path_value" ] || die "--${label_value} is not a file"
    [ -r "$path_value" ] || die "--${label_value} is not readable"
}

validate_wordlist "$users" "users"
if [ "$subcommand" = "passwordspray" ]; then
    validate_wordlist "$passwords" "passwords"
else
    [ -z "$passwords" ] || die "--passwords is only valid for passwordspray"
fi

command -v kerbrute >/dev/null 2>&1 || die "kerbrute is not installed"

delay_ms=$((1000 / rate))
if [ "$delay_ms" -lt 20 ]; then
    delay_ms=20
fi

timeout_s=${PWNIX_KERBRUTE_TIMEOUT_S:-$DEFAULT_TIMEOUT_S}
case "$timeout_s" in
    ''|*[!0-9]*)
        die "invalid PWNIX_KERBRUTE_TIMEOUT_S"
        ;;
esac
[ "$timeout_s" -ge 1 ] || die "invalid PWNIX_KERBRUTE_TIMEOUT_S"
deadline=$(( $(date +%s) + timeout_s ))

tmpdir=$(mktemp -d "${TMPDIR:-/tmp}/rt-kerbrute.XXXXXX") || die "cannot create temporary directory"

sanitize_stream() {
    awk '{
        gsub(/\r/, "");
        gsub(/\033\[[0-9;?]*[ -\/]*[@-~]/, "");
        gsub(/[[:cntrl:]]/, "");
        print
    }'
}

redact_stream() {
    if [ -n "${redact_value:-}" ]; then
        redact_value_clean=$(printf '%s' "$redact_value" | sanitize_stream)
        PWNIX_REDACT="$redact_value" PWNIX_REDACT_CLEAN="$redact_value_clean" awk '
            BEGIN { raw = ENVIRON["PWNIX_REDACT"]; clean = ENVIRON["PWNIX_REDACT_CLEAN"] }
            {
                line = $0
                out = ""
                while (raw != "" && (idx = index(line, raw)) > 0) {
                    out = out substr(line, 1, idx - 1) "[REDACTED]"
                    line = substr(line, idx + length(raw))
                }
                line = out line
                out = ""
                while (clean != "" && (idx = index(line, clean)) > 0) {
                    out = out substr(line, 1, idx - 1) "[REDACTED]"
                    line = substr(line, idx + length(clean))
                }
                print out line
            }
        '
    else
        cat
    fi
}

emit_streams() {
    if [ -s "$tmpdir/stdout" ]; then
        redact_stream < "$tmpdir/stdout" | sanitize_stream
    fi
    if [ -s "$tmpdir/stderr" ]; then
        redact_stream < "$tmpdir/stderr" | sanitize_stream >&2
    fi
}

sleep_between() {
    remaining=$((deadline - $(date +%s)))
    [ "$remaining" -le 0 ] && return 0
    if [ "$delay_ms" -ge 1000 ]; then
        sleep "$((delay_ms / 1000))"
    else
        sleep "0.$(printf '%03d' "$delay_ms")"
    fi
}

run_kerbrute() {
    redact_value=${1:-}
    remaining=$((deadline - $(date +%s)))
    if [ "$remaining" -le 0 ]; then
        printf 'rt-kerbrute-run: overall timeout exceeded\n' >&2
        return 124
    fi

    set -- "$subcommand" --domain "$domain" --dc "$dc" --threads 1 --delay "$delay_ms" -- "$users"
    if [ "$subcommand" = "passwordspray" ]; then
        set -- "$@" "$redact_value"
    fi

    if command -v timeout >/dev/null 2>&1; then
        timeout "$remaining" kerbrute "$@" >"$tmpdir/stdout" 2>"$tmpdir/stderr"
        rc=$?
    else
        kerbrute "$@" >"$tmpdir/stdout" 2>"$tmpdir/stderr"
        rc=$?
    fi
    emit_streams
    rm -f "$tmpdir/stdout" "$tmpdir/stderr"
    return "$rc"
}

if [ "$subcommand" = "userenum" ]; then
    run_kerbrute ""
    exit "$?"
fi

final_rc=0
first_password=1
while IFS= read -r password || [ -n "$password" ]; do
    password=$(printf '%s' "$password" | tr -d '\r')
    [ -n "$password" ] || continue
    if [ "$first_password" -eq 0 ]; then
        sleep_between
    fi
    run_kerbrute "$password"
    rc=$?
    if [ "$rc" -eq 124 ]; then
        final_rc=124
        break
    fi
    if [ "$rc" -ne 0 ] && [ "$final_rc" -eq 0 ]; then
        final_rc=$rc
    fi
    first_password=0
done < "$passwords"

exit "$final_rc"
