#!/opt/venv/bin/python3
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
