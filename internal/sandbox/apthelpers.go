package sandbox

// The helper scripts are fixed-argv wrappers copied into /opt/rt/bin/ by the
// canonical rt-tools-apt:local Dockerfile. Keep these embedded constants
// byte-for-byte identical to the docker/rt-* files; TestAPTHelperFilesMatchEmbeddedAndPinnedImage
// and the M6 apttools embedded-sync test enforce the equality.
//
// The NSE allowlist is also written to /opt/rt-nse/allowlist.json by the
// Dockerfile. This exact JSON array is consumed by the nmap manifest and the
// U2 APT parser allowlist; do not add scripts without a corresponding pinned
// extraction and manifest update.

const aptNSEAllowlistJSON = `["http-title","http-headers","smb-os-discovery","smb-security-mode","smb2-security-mode","ldap-rootdse","ssl-cert","krb5-enum-users"]`

var aptNSEAllowlistIDs = []string{
	"http-title",
	"http-headers",
	"smb-os-discovery",
	"smb-security-mode",
	"smb2-security-mode",
	"ldap-rootdse",
	"ssl-cert",
	"krb5-enum-users",
}

const aptHelperWinRMPS = `#!/opt/venv/bin/python3
"""Fixed-contract WinRM PowerShell helper for the pinned APT image.

The winrm_powershell manifest builder always invokes this file with the same
fixed flags:

  rt-winrm-ps.py --host <ip> --user <user> --password <password> \
      --port 5985 --script-b64 <base64(script)>

The password is only present in the runtime argv produced by toolexec
placeholder substitution. This helper never prints its argv, the password, or
the script. It emits one bounded JSON object:

  {"status_code": <int|null>, "stdout": "...", "stderr": "...", "error": null}

The pinned pywinrm 0.5.0 Session.run_ps API does not accept a timeout
argument; connection/read/operation timeouts are passed to the Protocol
through the Session constructor and a bounded worker join also enforces the
overall deadline. Kerberos ccache material is intentionally unsupported here:
the U2 winrm_powershell builder is password-only and hash/ccache material
fails closed before this helper is invoked.
"""

import argparse
import base64
import binascii
import inspect
import json
import os
import re
import shutil
import sys
import tempfile
import threading
from xml.etree import ElementTree

MAX_SCRIPT_BYTES = 4096
MAX_B64_CHARS = 8192
MAX_STREAM_CHARS = 512 * 1024
DEFAULT_TIMEOUT_S = 120
MAX_HOST_CHARS = 253
MAX_USER_CHARS = 256

HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
CLIXML_HEADER_RE = re.compile(r"^[ \t]*#<[ \t]*CLIXML[ \t]*\r?\n", re.IGNORECASE)


class HelperError(Exception):
    """A validation or WinRM failure that is safe to return to the caller."""


def _reject_control(value, label):
    if not isinstance(value, str) or not value:
        raise HelperError("missing " + label)
    if len(value) > MAX_USER_CHARS:
        raise HelperError(label + " is too long")
    if CONTROL_RE.search(value) or "\x00" in value or "\r" in value or "\n" in value:
        raise HelperError(label + " contains control characters")


def validate_host(value):
    if not isinstance(value, str) or not value or len(value) > MAX_HOST_CHARS:
        raise HelperError("invalid host")
    if not HOST_RE.match(value):
        raise HelperError("invalid host")
    return value


def validate_port(value):
    if not isinstance(value, int) or value < 1 or value > 65535:
        raise HelperError("invalid port")
    return value


def decode_script(encoded):
    if not isinstance(encoded, str) or not encoded or len(encoded) > MAX_B64_CHARS:
        raise HelperError("invalid script-b64")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        raise HelperError("invalid script-b64")
    if not raw or len(raw) > MAX_SCRIPT_BYTES:
        raise HelperError("script exceeds 4096 bytes")
    if b"\x00" in raw:
        raise HelperError("script contains NUL")
    try:
        script = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HelperError("script must be UTF-8")
    if not script.strip():
        raise HelperError("script is empty")
    return script


def _strip_clixml(text):
    stripped = CLIXML_HEADER_RE.sub("", text, count=1)
    if "<Objs" not in stripped:
        return stripped
    start = stripped.find("<Objs")
    candidate = stripped[start:]
    try:
        root = ElementTree.fromstring(candidate)
    except ElementTree.ParseError:
        return stripped
    parts = []
    for node in root.iter("S"):
        text_part = "".join(node.itertext())
        if text_part:
            parts.append(text_part)
    if not parts:
        return stripped
    return "\n".join(parts)


def sanitize_text(value, secret=None, limit=MAX_STREAM_CHARS):
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    text = str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _strip_clixml(text)
    text = ANSI_RE.sub("", text)
    text = CONTROL_RE.sub("", text)
    if secret:
        text = text.replace(secret, "[REDACTED]")
    if limit is not None and limit >= 0 and len(text) > limit:
        text = text[:limit]
    return text


def _run_ps(session, script):
    run_ps = session.run_ps
    timeout_supported = False
    try:
        timeout_supported = "timeout" in inspect.signature(run_ps).parameters
    except (TypeError, ValueError):
        timeout_supported = False
    if timeout_supported:
        return run_ps(script, timeout=DEFAULT_TIMEOUT_S)
    return run_ps(script)


def run_winrm(host, user, password, port, script):
    try:
        import winrm
    except ImportError:
        raise HelperError("pywinrm is not installed")

    endpoint = "http://%s:%d/wsman" % (host, port)
    session = winrm.Session(
        endpoint,
        auth=(user, password),
        transport="ntlm",
        read_timeout_sec=DEFAULT_TIMEOUT_S,
        operation_timeout_sec=DEFAULT_TIMEOUT_S,
    )

    result = {}

    def call():
        try:
            result["response"] = _run_ps(session, script)
        except BaseException as exc:  # returned as sanitized JSON, never raised
            result["exception"] = exc

    worker = threading.Thread(target=call, daemon=True)
    worker.start()
    worker.join(DEFAULT_TIMEOUT_S)
    if worker.is_alive():
        raise HelperError("winrm operation timed out")
    if "exception" in result:
        raise result["exception"]
    response = result.get("response")
    if response is None:
        raise HelperError("winrm returned no response")
    return response


def build_payload(response, secret):
    status_code = getattr(response, "status_code", None)
    if not isinstance(status_code, int):
        status_code = None
    stdout = sanitize_text(getattr(response, "std_out", b""), secret)
    stderr = sanitize_text(getattr(response, "std_err", b""), secret)
    return {
        "status_code": status_code,
        "stdout": stdout,
        "stderr": stderr,
        "error": None,
    }


def error_payload(message, secret):
    return {
        "status_code": None,
        "stdout": "",
        "stderr": "",
        "error": sanitize_text(message, secret, limit=1024),
    }


def main(argv):
    parser = argparse.ArgumentParser(
        description="Fixed-contract WinRM PowerShell helper for rt-tools-apt"
    )
    parser.add_argument("--host", required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--port", type=int, default=5985)
    parser.add_argument("--script-b64", required=True, dest="script_b64")
    args = parser.parse_args(argv)

    password = args.password
    tempdir = None
    try:
        host = validate_host(args.host)
        port = validate_port(args.port)
        _reject_control(args.user, "user")
        if not isinstance(password, str) or not password:
            raise HelperError("missing password")
        if len(password) > 4096 or CONTROL_RE.search(password) or "\x00" in password:
            raise HelperError("invalid password")
        script = decode_script(args.script_b64)

        # Kept for parity with the helper contract: pywinrm may create transient
        # runtime files and the sandbox always provides a writable /tmp tmpfs.
        try:
            tempdir = tempfile.mkdtemp(prefix="rt-winrm-", dir="/tmp")
        except OSError:
            tempdir = None

        response = run_winrm(host, args.user, password, port, script)
        payload = build_payload(response, password)
        sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
        return 0
    except HelperError as exc:
        sys.stdout.write(json.dumps(error_payload(str(exc), password), ensure_ascii=True) + "\n")
        return 1
    except Exception as exc:  # no traceback or argv in output
        message = "winrm helper failed: " + exc.__class__.__name__
        detail = sanitize_text(str(exc), password, limit=1024)
        if detail:
            message += ": " + detail
        sys.stdout.write(json.dumps(error_payload(message, password), ensure_ascii=True) + "\n")
        return 1
    finally:
        if tempdir:
            shutil.rmtree(tempdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
`

const aptHelperImpacketSMBCLIENTLS = `#!/opt/venv/bin/python3
"""List-only Impacket SMB helper for the pinned APT image.

The impacket_action smbclient_ls builder always invokes this file with fixed
flags:

  rt-impacket-smbclient-ls.py --target <ip> --share <name> --path <path> \
      --user <user> --domain <domain> --cred-file /work/.rt/cred.json

Only SMBConnection.listPath is called. There is no get, put, delete, recurse,
or arbitrary command path. The password or NT hash is read from the staged
credential JSON and is never printed; errors are sanitized before being
emitted as one JSON object:

  {"entries": [{"name": "...", "is_dir": false, "size": 0}], "error": null}
"""

import argparse
import json
import os
import re
import sys

MAX_CRED_BYTES = 16384
MAX_OUTPUT_ENTRIES = 4096
MAX_HOST_CHARS = 253
MAX_PATH_CHARS = 512
CRED_FILE = "/work/.rt/cred.json"

HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
SHARE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._$-]{0,127}$")
PATH_COMPONENT_RE = re.compile(r"^[A-Za-z0-9._$@%+\- ]{1,255}$")
ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class HelperError(Exception):
    """A validation or SMB failure that is safe to return to the caller."""


def sanitize_text(value, secrets=(), limit=1024):
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    text = ANSI_RE.sub("", text)
    text = CONTROL_RE.sub("", text)
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    if limit is not None and len(text) > limit:
        text = text[:limit]
    return text


def validate_host(value):
    if not isinstance(value, str) or not value or len(value) > MAX_HOST_CHARS:
        raise HelperError("invalid target")
    if not HOST_RE.match(value):
        raise HelperError("invalid target")
    return value


def validate_share(value):
    if not isinstance(value, str) or not value:
        raise HelperError("missing share")
    if not SHARE_RE.match(value):
        raise HelperError("invalid share")
    return value


def validate_path(value):
    if value is None:
        value = ""
    if not isinstance(value, str) or len(value) > MAX_PATH_CHARS:
        raise HelperError("invalid path")
    if CONTROL_RE.search(value) or "\x00" in value:
        raise HelperError("invalid path")
    if not value:
        return ""
    if value.startswith("/") or value.startswith("\\"):
        raise HelperError("path must be relative")
    normalized = value.replace("\\", "/")
    parts = normalized.split("/")
    for part in parts:
        if not part or part in (".", ".."):
            raise HelperError("invalid path")
        if not PATH_COMPONENT_RE.match(part):
            raise HelperError("invalid path")
    return "/".join(parts)


def validate_user(value):
    if not isinstance(value, str) or not value or len(value) > 256:
        raise HelperError("missing user")
    if CONTROL_RE.search(value) or "\x00" in value or "\r" in value or "\n" in value:
        raise HelperError("invalid user")
    return value


def validate_domain(value):
    if value is None:
        value = ""
    if not isinstance(value, str) or len(value) > 253:
        raise HelperError("invalid domain")
    if CONTROL_RE.search(value) or "\x00" in value or "\r" in value or "\n" in value:
        raise HelperError("invalid domain")
    if value and not DOMAIN_RE.match(value):
        raise HelperError("invalid domain")
    return value


def read_credentials(path):
    if os.path.normpath(path) != CRED_FILE:
        raise HelperError("credential file must be " + CRED_FILE)
    if os.path.islink(path):
        raise HelperError("credential file may not be a symlink")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise HelperError("credential file is unavailable")
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            raw = handle.read(MAX_CRED_BYTES + 1)
    except (OSError, UnicodeDecodeError):
        raise HelperError("credential file is unreadable")
    if len(raw) > MAX_CRED_BYTES:
        raise HelperError("credential file is too large")
    try:
        data = json.loads(raw)
    except ValueError:
        raise HelperError("credential file is not valid JSON")
    if not isinstance(data, dict):
        raise HelperError("credential file is not an object")

    password = data.get("password", "")
    nthash = data.get("nthash", "")
    kind = data.get("kind", "")
    if password is None:
        password = ""
    if nthash is None:
        nthash = ""
    if kind is None:
        kind = ""
    if not isinstance(password, str) or not isinstance(nthash, str) or not isinstance(kind, str):
        raise HelperError("credential fields must be strings")
    if CONTROL_RE.search(password) or "\x00" in password:
        raise HelperError("invalid password material")
    if CONTROL_RE.search(nthash) or "\x00" in nthash:
        raise HelperError("invalid hash material")
    kind = kind.strip().lower()

    if kind in ("password", "plaintext"):
        if not password:
            raise HelperError("password material is required")
        return {"password": password, "nthash": ""}
    if kind in ("ntlm_hash", "ntlm", "hash", "nthash"):
        if not re.match(r"^[0-9a-fA-F]{32}$", nthash):
            raise HelperError("NT hash material is required")
        return {"password": "", "nthash": nthash.lower()}
    if kind:
        raise HelperError("unsupported credential kind")
    if password:
        return {"password": password, "nthash": ""}
    if re.match(r"^[0-9a-fA-F]{32}$", nthash):
        return {"password": "", "nthash": nthash.lower()}
    raise HelperError("credential contains no usable password or NT hash")


def list_share(target, share, path, user, domain, credentials):
    try:
        from impacket.smbconnection import SMBConnection
    except ImportError:
        raise HelperError("impacket is not installed")

    connection = SMBConnection(target, target, sess_port=445, timeout=30)
    try:
        if credentials["nthash"]:
            connection.login(user, "", domain, "", credentials["nthash"])
        else:
            connection.login(user, credentials["password"], domain)
        list_path = "\\" + path.replace("/", "\\") + "\\*" if path else "\\*"
        file_entries = connection.listPath(share, list_path)
        entries = []
        for entry in file_entries:
            name = entry.get_longname()
            if isinstance(name, bytes):
                name = name.decode("utf-8", "replace")
            name = sanitize_text(name, limit=1024)
            try:
                size = int(entry.get_filesize())
            except (TypeError, ValueError):
                size = 0
            if size < 0:
                size = 0
            entries.append(
                {
                    "name": name,
                    "is_dir": bool(entry.is_directory() > 0),
                    "size": size,
                }
            )
            if len(entries) > MAX_OUTPUT_ENTRIES:
                raise HelperError("too many directory entries")
        return entries
    finally:
        try:
            connection.close()
        except Exception:
            pass


def main(argv):
    parser = argparse.ArgumentParser(
        description="List-only Impacket SMB helper for rt-tools-apt"
    )
    parser.add_argument("--target", required=True)
    parser.add_argument("--share", required=True)
    parser.add_argument("--path", default="")
    parser.add_argument("--user", required=True)
    parser.add_argument("--domain", default="")
    parser.add_argument("--cred-file", required=True, dest="cred_file")
    args = parser.parse_args(argv)

    secrets = []
    try:
        target = validate_host(args.target)
        share = validate_share(args.share)
        path = validate_path(args.path)
        user = validate_user(args.user)
        domain = validate_domain(args.domain)
        credentials = read_credentials(args.cred_file)
        secrets = [value for value in (credentials.get("password"), credentials.get("nthash")) if value]
        entries = list_share(target, share, path, user, domain, credentials)
        payload = {"entries": entries, "error": None}
        sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
        return 0
    except HelperError as exc:
        payload = {"entries": [], "error": sanitize_text(str(exc), secrets)}
        sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
        return 1
    except Exception as exc:
        message = "smb list failed: " + exc.__class__.__name__
        detail = sanitize_text(str(exc), secrets)
        if detail:
            message += ": " + detail
        payload = {"entries": [], "error": sanitize_text(message, secrets)}
        sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
`

const aptHelperKerbruteRun = `#!/bin/sh
# Fixed-contract, rate-limited Kerbrute wrapper for the pinned APT image.
#
# The kerbrute_enum builder always invokes this file with the same fixed
# arguments:
#
#   rt-kerbrute-run.sh userenum --domain <fqdn> --dc <host> --rate <1..50> \
#       --users /work/data/<id>
#   rt-kerbrute-run.sh passwordspray --domain <fqdn> --dc <host> --rate <1..50> \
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
  rt-kerbrute-run.sh userenum --domain <fqdn> --dc <host> --rate <1..50> --users /work/data/<id>
  rt-kerbrute-run.sh passwordspray --domain <fqdn> --dc <host> --rate <1..50> --users /work/data/<id> [--passwords /work/data/<id>]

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

timeout_s=${RT_KERBRUTE_TIMEOUT_S:-$DEFAULT_TIMEOUT_S}
case "$timeout_s" in
    ''|*[!0-9]*)
        die "invalid RT_KERBRUTE_TIMEOUT_S"
        ;;
esac
[ "$timeout_s" -ge 1 ] || die "invalid RT_KERBRUTE_TIMEOUT_S"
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
        RT_REDACT="$redact_value" awk '
            BEGIN { secret = ENVIRON["RT_REDACT"] }
            {
                line = $0
                out = ""
                while (secret != "" && (idx = index(line, secret)) > 0) {
                    out = out substr(line, 1, idx - 1) "[REDACTED]"
                    line = substr(line, idx + length(secret))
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
        sanitize_stream < "$tmpdir/stdout" | redact_stream
    fi
    if [ -s "$tmpdir/stderr" ]; then
        sanitize_stream < "$tmpdir/stderr" | redact_stream >&2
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

    set -- "$subcommand" --domain "$domain" --dc "$dc" --threads 1 --delay "$delay_ms" "$users"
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
`

const aptHelperCertipyAuth = `#!/opt/venv/bin/python3
"""Fixed-contract Certipy certificate-auth helper for the pinned APT image.

The certipy_action auth builder always invokes this file with fixed flags:

  rt-certipy-auth.py --target <ip> --pfx /work/.rt/cert.pfx \
      --cred-file /work/.rt/cred.json --json

The PFX password is read only from the staged credential JSON. The helper
passes the runtime password to the pinned Certipy auth command through an argv
list (never a shell), captures stdout, ignores any generated ccache path, and
removes its private temporary working directory. It never reads or emits the
PFX, private keys, ccache bytes, NT hashes, or Kerberos tickets.

Certipy 5.1.0's auth subcommand does not implement the -stdout/-json output
flags (they exist for the find command). The helper probes the pinned binary's
auth help at runtime; if both flags are available it uses the JSON path,
otherwise it uses the supported core flags and parses only non-secret status
and account information from stdout. The Docker build smoke verifies the core
flags that are actually required: -pfx, -password, and -dc-ip.

Output is one sanitized JSON object:

  {"status": "success|failed|error", "account": <string|null>, "error": <string|null>}
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

PFX_FILE = "/work/.rt/cert.pfx"
CRED_FILE = "/work/.rt/cred.json"
MAX_CRED_BYTES = 16384
MAX_PFX_BYTES = 2 * 1024 * 1024
CERTIPY_TIMEOUT_S = 120
MAX_HOST_CHARS = 253

HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
ACCOUNT_PATTERNS = (
    re.compile(r"Using principal:\s*'([^']+)'"),
    re.compile(r"Got hash for\s+'([^']+)'"),
    re.compile(r"Trying to retrieve NT hash for\s+'([^']+)'"),
    re.compile(r"Authentication succeeded for\s+'([^']+)'"),
)
SUCCESS_MARKERS = (
    "Got TGT",
    "Got hash",
    "Retrieved NT hash",
    "Saved credential cache",
)


class HelperError(Exception):
    """A validation or Certipy failure that is safe to return to the caller."""


def sanitize_text(value, secrets=(), limit=1024):
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    text = str(value).replace("\r\n", "\n").replace("\r", "\n")
    text = ANSI_RE.sub("", text)
    text = CONTROL_RE.sub("", text)
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    if limit is not None and len(text) > limit:
        text = text[:limit]
    return text


def validate_target(value):
    if not isinstance(value, str) or not value or len(value) > MAX_HOST_CHARS:
        raise HelperError("invalid target")
    if not HOST_RE.match(value):
        raise HelperError("invalid target")
    return value


def validate_resource(path, expected, label, max_size):
    if os.path.normpath(path) != expected:
        raise HelperError(label + " must be " + expected)
    if os.path.islink(path):
        raise HelperError(label + " may not be a symlink")
    try:
        stat_result = os.stat(path)
    except OSError:
        raise HelperError(label + " is unavailable")
    if not os.path.isfile(path):
        raise HelperError(label + " is not a file")
    if stat_result.st_size <= 0 or stat_result.st_size > max_size:
        raise HelperError(label + " has an invalid size")


def read_cert_password(path):
    if os.path.normpath(path) != CRED_FILE:
        raise HelperError("credential file must be " + CRED_FILE)
    if os.path.islink(path):
        raise HelperError("credential file may not be a symlink")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise HelperError("credential file is unavailable")
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            raw = handle.read(MAX_CRED_BYTES + 1)
    except (OSError, UnicodeDecodeError):
        raise HelperError("credential file is unreadable")
    if len(raw) > MAX_CRED_BYTES:
        raise HelperError("credential file is too large")
    try:
        data = json.loads(raw)
    except ValueError:
        raise HelperError("credential file is not valid JSON")
    if not isinstance(data, dict):
        raise HelperError("credential file is not an object")
    password = data.get("cert_password", "")
    if not isinstance(password, str) or not password:
        raise HelperError("cert_password is required")
    if len(password) > 4096 or CONTROL_RE.search(password) or "\x00" in password:
        raise HelperError("invalid cert_password")
    return password


def find_certipy():
    binary = shutil.which("certipy")
    if not binary:
        fallback = "/opt/venv/bin/certipy"
        if os.path.isfile(fallback) and os.access(fallback, os.X_OK):
            return fallback
        raise HelperError("certipy is not installed")
    return binary


def certipy_auth_help(binary):
    try:
        completed = subprocess.run(
            [binary, "auth", "-h"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise HelperError("cannot inspect certipy auth flags")
    return sanitize_text(
        completed.stdout.decode("utf-8", "replace")
        + "\n"
        + completed.stderr.decode("utf-8", "replace"),
        limit=MAX_CRED_BYTES,
    )


def extract_account(text):
    for pattern in ACCOUNT_PATTERNS:
        match = pattern.search(text)
        if match:
            account = sanitize_text(match.group(1), limit=256)
            if account:
                return account
    return None


def parse_json_result(stdout, returncode):
    try:
        data = json.loads(stdout)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    error_value = data.get("error")
    if error_value is None:
        error_value = data.get("message")
    status_value = data.get("status")
    account_value = None
    for key in ("account", "username", "principal", "upn", "identity"):
        candidate = data.get(key)
        if isinstance(candidate, str) and candidate:
            account_value = candidate
            break
    failed = bool(error_value) or (
        isinstance(status_value, str) and status_value.lower() in ("failed", "error")
    )
    if returncode != 0 or failed:
        status = "failed"
        error = sanitize_text(error_value or "certipy auth failed")
    else:
        status = "success"
        error = None
    return {
        "status": status,
        "account": sanitize_text(account_value, limit=256) if account_value else None,
        "error": error,
    }


def parse_text_result(stdout, stderr, returncode):
    clean_stdout = sanitize_text(stdout, limit=MAX_CRED_BYTES)
    account = extract_account(clean_stdout)
    succeeded = returncode == 0 and any(marker in clean_stdout for marker in SUCCESS_MARKERS)
    if succeeded:
        return {"status": "success", "account": account, "error": None}
    error_source = stderr or stdout
    clean_error = sanitize_text(error_source, limit=1024).strip()
    if not clean_error:
        clean_error = "certipy auth failed"
    return {"status": "failed", "account": account, "error": clean_error}


def run_certipy(binary, target, pfx, cert_password):
    help_text = certipy_auth_help(binary)
    json_mode = "-stdout" in help_text and "-json" in help_text

    args = [binary, "auth", "-pfx", pfx, "-password", cert_password, "-dc-ip", target]
    if json_mode:
        args.extend(["-stdout", "-json"])

    tempdir = tempfile.mkdtemp(prefix="rt-certipy-", dir="/tmp")
    env = os.environ.copy()
    env["HOME"] = tempdir
    env["TMPDIR"] = tempdir
    env.pop("KRB5CCNAME", None)
    try:
        completed = subprocess.run(
            args,
            cwd=tempdir,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=CERTIPY_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise HelperError("certipy auth timed out")
    except OSError:
        raise HelperError("certipy auth could not start")
    finally:
        shutil.rmtree(tempdir, ignore_errors=True)

    stdout = completed.stdout.decode("utf-8", "replace")
    stderr = completed.stderr.decode("utf-8", "replace")
    if json_mode:
        parsed = parse_json_result(stdout, completed.returncode)
        if parsed is not None:
            return parsed
        return {
            "status": "failed",
            "account": None,
            "error": "certipy auth JSON output was invalid",
        }
    return parse_text_result(stdout, stderr, completed.returncode)


def main(argv):
    parser = argparse.ArgumentParser(
        description="Fixed-contract Certipy certificate-auth helper for rt-tools-apt"
    )
    parser.add_argument("--target", required=True)
    parser.add_argument("--pfx", required=True)
    parser.add_argument("--cred-file", required=True, dest="cred_file")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        target = validate_target(args.target)
        validate_resource(args.pfx, PFX_FILE, "pfx", MAX_PFX_BYTES)
        cert_password = read_cert_password(args.cred_file)
        binary = find_certipy()
        result = run_certipy(binary, target, PFX_FILE, cert_password)
        result["error"] = sanitize_text(result.get("error"), [cert_password]) or None
        sys.stdout.write(json.dumps(result, ensure_ascii=True) + "\n")
        return 0 if result["status"] == "success" else 1
    except HelperError as exc:
        payload = {
            "status": "error",
            "account": None,
            "error": sanitize_text(str(exc)),
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
        return 1
    except Exception as exc:
        message = "certipy auth helper failed: " + exc.__class__.__name__
        detail = sanitize_text(str(exc))
        if detail:
            message += ": " + detail
        payload = {
            "status": "error",
            "account": None,
            "error": sanitize_text(message),
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
`

// aptHelperBuildFiles returns the fixed helper source files added to the APT
// image build context. The names are relative safe paths; no separate image or
// requirements file is introduced.
func aptHelperBuildFiles() map[string][]byte {
	return map[string][]byte{
		"rt-winrm-ps.py":              []byte(aptHelperWinRMPS),
		"rt-impacket-smbclient-ls.py": []byte(aptHelperImpacketSMBCLIENTLS),
		"rt-kerbrute-run.sh":          []byte(aptHelperKerbruteRun),
		"rt-certipy-auth.py":          []byte(aptHelperCertipyAuth),
	}
}
