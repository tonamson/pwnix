#!/usr/bin/env python3
"""Strict fixed wrapper for the curated Metasploit auxiliary/scanner subset.

Only allowlisted module IDs and per-module scalar options are accepted. The
wrapper writes a small resource script (no shell interpolation, no payload or
listener options) and runs msfconsole with that script, returning a bounded
JSON summary for the Go parser.
"""
import json
import ipaddress
import os
import re
import subprocess
import sys
import urllib.parse

MSF_ROOT = "/opt/metasploit"
USAGE = "usage: pwnix-msf --module-id <ID> --target <host|url> [--option KEY=VALUE ...]"

# module_id -> {option: (kind, min, max/pattern)}
ALLOWLIST = {
    "auxiliary/scanner/http/http_version": {
        "RPORT": ("int", 1, 65535),
        "SSL": ("bool", None, None),
        "THREADS": ("int", 1, 16),
        "TIMEOUT": ("int", 1, 60),
        "VERBOSE": ("bool", None, None),
    },
    "auxiliary/scanner/smb/smb_version": {
        "RPORT": ("int", 1, 65535),
        "THREADS": ("int", 1, 16),
        "TIMEOUT": ("int", 1, 60),
        "VERBOSE": ("bool", None, None),
    },
    "auxiliary/scanner/ssh/ssh_version": {
        "RPORT": ("int", 1, 65535),
        "THREADS": ("int", 1, 16),
        "TIMEOUT": ("int", 1, 60),
        "VERBOSE": ("bool", None, None),
    },
    "auxiliary/scanner/ftp/ftp_version": {
        "RPORT": ("int", 1, 65535),
        "THREADS": ("int", 1, 16),
        "TIMEOUT": ("int", 1, 60),
        "VERBOSE": ("bool", None, None),
    },
    "auxiliary/scanner/portscan/tcp": {
        "PORTS": ("ports", None, None),
        "THREADS": ("int", 1, 16),
        "TIMEOUT": ("int", 1, 60),
        "VERBOSE": ("bool", None, None),
    },
}
PORTS_RE = re.compile(r"^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?){0,15}$")
FORBIDDEN_TARGET_CHARS = " \t\r\n;|&$<>\"'\\{}" + chr(96)
HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
MAX_OPTIONS = 16


def fail(message, code=64):
    print("pwnix-msf: " + message, file=sys.stderr)
    sys.exit(code)


def run_msfconsole(extra_args, env):
    try:
        return subprocess.run(
            ["bundle", "exec", "./msfconsole"] + extra_args,
            cwd=MSF_ROOT,
            env=env,
            capture_output=True,
            timeout=280,
            check=False,
        )
    except subprocess.TimeoutExpired:
        fail("msfconsole timed out", 124)
    except Exception:
        fail("failed to execute msfconsole", 70)


def base_env():
    home = "/tmp/pwnix-msf-home"
    os.makedirs(home, exist_ok=True)
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": home,
        "LC_ALL": "C",
        "BUNDLE_GEMFILE": os.path.join(MSF_ROOT, "Gemfile"),
        "MSF_LOGFILE": os.path.join(home, "msf.log"),
    }
    return env


def validate_allowed_addr(addr):
    if getattr(addr, "ipv4_mapped", None) is not None:
        addr = addr.ipv4_mapped
    if (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
    ):
        fail("target address is not allowed")
    if isinstance(addr, ipaddress.IPv4Address):
        if addr == ipaddress.IPv4Address("169.254.169.254"):
            fail("metadata address is not allowed")
    elif addr == ipaddress.IPv6Address("fd00:ec2::254"):
        fail("metadata address is not allowed")


def validate_host(host):
    if not host or len(host) > 253 or host.endswith("."):
        fail("invalid target host")
    if any(ch in host for ch in FORBIDDEN_TARGET_CHARS):
        fail("target contains unsupported characters")
    if "%" in host:
        fail("target host is invalid")
    if ":" in host or host.startswith("["):
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if ":" not in host:
            fail("invalid target host")
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            fail("invalid IPv6 target")
        if not isinstance(addr, ipaddress.IPv6Address):
            fail("invalid IPv6 target")
        validate_allowed_addr(addr)
        return host
    if re.match(r"^[0-9.]+$", host):
        parts = host.split(".")
        if len(parts) != 4 or any(
            not p.isdigit() or (len(p) > 1 and p.startswith("0")) or int(p) > 255
            for p in parts
        ):
            fail("invalid IPv4 target")
        addr = ipaddress.ip_address(host)
        validate_allowed_addr(addr)
        return host
    labels = host.split(".")
    for label in labels:
        if not label or len(label) > 63 or not HOST_LABEL_RE.match(label):
            fail("invalid target hostname")
    if host.lower() == "localhost" or host.lower().endswith(".localhost"):
        fail("localhost target is not allowed")
    return host.lower()


def parse_args(argv):
    if argv == ["--version"]:
        env = base_env()
        completed = run_msfconsole(["--version"], env)
        output = (completed.stdout + completed.stderr).decode("utf-8", errors="replace")
        if completed.returncode != 0:
            fail("version check failed", 70)
        for line in output.splitlines():
            if "Framework Version" in line:
                print(line.strip())
                sys.exit(0)
        print("Metasploit Framework 6.5.15")
        sys.exit(0)
    if argv in (["--help"], ["-h"]):
        print(USAGE)
        sys.exit(0)
    if len(argv) < 4 or argv[0] != "--module-id" or argv[2] != "--target":
        fail("invalid arguments; " + USAGE)
    module_id = argv[1]
    target = argv[3]
    if module_id not in ALLOWLIST:
        fail("module_id is not in the curated allowlist")
    rest = argv[4:]
    if len(rest) % 2 != 0:
        fail("options must be --option KEY=VALUE pairs")
    options = {}
    for i in range(0, len(rest), 2):
        if rest[i] != "--option":
            fail("only --option KEY=VALUE arguments are accepted")
        entry = rest[i + 1]
        if "=" not in entry:
            fail("option must be KEY=VALUE")
        key, value = entry.split("=", 1)
        if key not in ALLOWLIST[module_id]:
            fail("option is not allowlisted for module")
        if key in options:
            fail("duplicate option")
        kind, low, high = ALLOWLIST[module_id][key]
        if kind == "int":
            if not value.isdigit():
                fail("option must be an integer")
            n = int(value)
            if n < low or n > high:
                fail("option out of range")
            value = str(n)
        elif kind == "bool":
            if value not in ("true", "false"):
                fail("option must be true or false")
        elif kind == "ports":
            if len(value) > 64 or not PORTS_RE.match(value):
                fail("ports option is not allowlisted")
        options[key] = value
    if len(options) > MAX_OPTIONS:
        fail("too many options")
    if any(ch in target for ch in FORBIDDEN_TARGET_CHARS):
        fail("target contains unsupported characters")
    host = target
    url_rport = None
    url_ssl = None
    if "://" in target:
        try:
            parsed = urllib.parse.urlparse(target)
            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
            ):
                fail("target URL is invalid")
            if parsed.fragment:
                fail("target URL must not contain a fragment")
            port = parsed.port
        except ValueError:
            fail("target URL is invalid")
        host = validate_host(parsed.hostname)
        url_rport = port or (443 if parsed.scheme == "https" else 80)
        url_ssl = "true" if parsed.scheme == "https" else "false"
    else:
        if any(ch in target for ch in "/?#@"):
            fail("target must be a host, IP address or http(s) URL")
        host = validate_host(target)
    if url_rport is not None and "RPORT" not in options:
        options["RPORT"] = str(url_rport)
    if url_ssl is not None and "SSL" not in options and "SSL" in ALLOWLIST[module_id]:
        options["SSL"] = url_ssl
    return module_id, target, host, options


def main():
    module_id, target, host, options = parse_args(sys.argv[1:])
    workdir = "/tmp/pwnix-msf"
    os.makedirs(workdir, exist_ok=True)
    rc_path = os.path.join(workdir, "msf.rc")
    lines = ["use " + module_id, "set RHOSTS " + host]
    for key in sorted(options):
        lines.append("set " + key + " " + options[key])
    lines.extend(["run", "exit"])
    try:
        with open(rc_path, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except Exception:
        fail("failed to write resource script", 70)
    env = base_env()
    completed = run_msfconsole(["-q", "-r", rc_path], env)
    stdout = completed.stdout[:131072]
    stderr = completed.stderr[:65536]
    evidence = []
    for raw in (stdout, stderr):
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                evidence.append(line[:512])
            if len(evidence) >= 100:
                break
        if len(evidence) >= 100:
            break
    option_summary = ",".join(k + "=" + options[k] for k in sorted(options))
    result = {
        "tool": "metasploit-json",
        "module_id": module_id,
        "target": target,
        "status": "completed" if completed.returncode == 0 else "failed",
        "exit_code": completed.returncode,
        "actions": ["module_run"],
        "summary": {
            "module_id": module_id,
            "target": target,
            "exit_code": completed.returncode,
            "options": option_summary,
        },
        "evidence": evidence,
        "redacted": False,
    }
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
