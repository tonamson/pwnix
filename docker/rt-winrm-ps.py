#!/opt/venv/bin/python3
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
