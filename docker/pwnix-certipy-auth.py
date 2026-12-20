#!/opt/venv/bin/python3
"""Fixed-contract Certipy certificate-auth helper for the pinned APT image.

The certipy_action auth builder always invokes this file with fixed flags:

  pwnix-certipy-auth.py --target <ip> --pfx /work/.rt/cert.pfx \
      --cred-file /work/.rt/cred.json --json

The PFX password is optional and is read only from the staged credential JSON;
when absent/empty the helper omits -password so passwordless PFX material is
supported. The helper invokes the pinned Certipy auth command with fixed,
supported flags only:

  certipy auth -pfx <pfx> [-password <runtime>] -dc-ip <target> -no-save -no-hash

Certipy 5.1.0's auth subcommand does not implement -stdout/-json; those flags
are not part of the fixed auth invocation used here. This helper therefore
emits its own sanitized JSON and never probes for or passes unsupported flags.
-no-save and -no-hash prevent ccache/NT-hash generation. A private temporary
working directory is always removed; the PFX, private keys, ccache paths, NT
hashes, Kerberos tickets and raw stdout/stderr are never collected or returned.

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
NT_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32}(?::[0-9a-fA-F]{32})*\b")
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
    text = NT_HASH_RE.sub("[REDACTED-HASH]", text)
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
    if password is None:
        password = ""
    if not isinstance(password, str):
        raise HelperError("cert_password must be a string")
    if password and (len(password) > 4096 or CONTROL_RE.search(password) or "\x00" in password):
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


def extract_account(text):
    for pattern in ACCOUNT_PATTERNS:
        match = pattern.search(text)
        if match:
            account = sanitize_text(match.group(1), limit=256)
            if account:
                return account
    return None


def sanitize_error_lines(stdout, stderr, secrets):
    candidates = []
    for stream in (stdout, stderr):
        cleaned = sanitize_text(stream, secrets, limit=MAX_CRED_BYTES)
        for line in cleaned.splitlines():
            text = line.strip()
            if not text:
                continue
            lower = text.lower()
            if text.startswith("[-]") or "failed" in lower or "error" in lower:
                candidates.append(text)
    if not candidates:
        return "certipy auth failed"
    return sanitize_text(candidates[-1], secrets, limit=512)


def parse_text_result(stdout, stderr, returncode, secrets):
    clean_stdout = sanitize_text(stdout, secrets, limit=MAX_CRED_BYTES)
    account = extract_account(clean_stdout)
    succeeded = returncode == 0 and any(marker in clean_stdout for marker in SUCCESS_MARKERS)
    if succeeded:
        return {"status": "success", "account": account, "error": None}
    return {
        "status": "failed",
        "account": account,
        "error": sanitize_error_lines(stdout, stderr, secrets),
    }


def run_certipy(binary, target, pfx, cert_password):
    args = [binary, "auth", "-pfx", pfx]
    if cert_password:
        args.extend(["-password", cert_password])
    args.extend(["-dc-ip", target, "-no-save", "-no-hash"])

    tempdir = tempfile.mkdtemp(prefix="pwnix-certipy-", dir="/tmp")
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
    return parse_text_result(stdout, stderr, completed.returncode, [cert_password])


def main(argv):
    parser = argparse.ArgumentParser(
        description="Fixed-contract Certipy certificate-auth helper for pwnix-tools-apt"
    )
    parser.add_argument("--target", required=True)
    parser.add_argument("--pfx", required=True)
    parser.add_argument("--cred-file", required=True, dest="cred_file")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    cert_password = ""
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
            "error": sanitize_text(str(exc), [cert_password]),
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
        return 1
    except Exception as exc:
        message = "certipy auth helper failed: " + exc.__class__.__name__
        detail = sanitize_text(str(exc), [cert_password])
        if detail:
            message += ": " + detail
        payload = {
            "status": "error",
            "account": None,
            "error": sanitize_text(message, [cert_password]),
        }
        sys.stdout.write(json.dumps(payload, ensure_ascii=True) + "\n")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
