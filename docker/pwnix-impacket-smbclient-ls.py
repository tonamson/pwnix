#!/opt/venv/bin/python3
"""List-only Impacket SMB helper for the pinned APT image.

The impacket_action smbclient_ls builder always invokes this file with fixed
flags:

  pwnix-impacket-smbclient-ls.py --target <ip> --share <name> --path <path> \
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
        description="List-only Impacket SMB helper for pwnix-tools-apt"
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
