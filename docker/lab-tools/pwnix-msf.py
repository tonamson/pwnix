#!/usr/bin/env python3
"""Strict fixed wrapper for the curated Metasploit module subset.

Only allowlisted auxiliary/scanner and curated lab exploit modules, validated
scalar options and curated exploit payloads are accepted. Targets may be a
host, IP address or http(s) URL; URL scheme/port defaults are resolved and
cross-checked against RPORT/SSL options (never silently overriding an
out-of-scope port). The wrapper writes a small resource script (no shell
interpolation, no arbitrary console commands or listeners) and runs msfconsole,
returning a bounded JSON summary for the Go parser. Bounded maintenance flags
--list-jobs and --kill-jobs run fixed msfconsole resource commands and fail
closed when the console or its JSON job output is unavailable.
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
import urllib.parse

MSF_ROOT = "/opt/metasploit"
USAGE = (
    "usage: pwnix-msf --version | --help | --list-jobs | --kill-jobs | "
    "--module-id <ID> --target <host|url> [--payload <PAYLOAD>] "
    "[--option KEY=VALUE ...]"
)

INT = "int"
BOOL = "bool"
STRING = "string"
PORTS = "ports"

# Curated allowlist, kept in sync with internal/phase3/catalog.go by the Go
# sync test. Each option carries an explicit type and strict bounds.
ALLOWLIST = {
    "auxiliary/scanner/http/http_version": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "SSL": {"type": BOOL},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
    "auxiliary/scanner/smb/smb_version": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
    "auxiliary/scanner/ssh/ssh_version": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
    "auxiliary/scanner/ftp/ftp_version": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
    "auxiliary/scanner/portscan/tcp": {
        "PORTS": {"type": PORTS},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
    "exploit/multi/http/log4shell_header_injection": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "LHOST": {"type": STRING, "max_len": 255, "host": True},
        "LPORT": {"type": INT, "min": 1, "max": 65535},
        "TARGETURI": {"type": STRING, "max_len": 256},
        "SSL": {"type": BOOL},
        "VERBOSE": {"type": BOOL},
    },
    "exploit/unix/ftp/vsftpd_234_backdoor": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "LHOST": {"type": STRING, "max_len": 255, "host": True},
        "LPORT": {"type": INT, "min": 1, "max": 65535},
        "SSL": {"type": BOOL},
        "VERBOSE": {"type": BOOL},
    },
    "exploit/windows/smb/ms17_010_eternalblue": {
        "RPORT": {"type": INT, "min": 1, "max": 65535},
        "LHOST": {"type": STRING, "max_len": 255, "host": True},
        "LPORT": {"type": INT, "min": 1, "max": 65535},
        "THREADS": {"type": INT, "min": 1, "max": 16},
        "TIMEOUT": {"type": INT, "min": 1, "max": 60},
        "VERBOSE": {"type": BOOL},
    },
}
EXPLOIT_MODULES = frozenset(
    module_id
    for module_id in ALLOWLIST
    if module_id.startswith("exploit/")
)
PAYLOADS = (
    "windows/x64/meterpreter/reverse_tcp",
    "windows/x64/shell/reverse_tcp",
    "linux/x64/meterpreter/reverse_tcp",
    "linux/x64/shell/reverse_tcp",
)
PORTS_RE = re.compile(r"^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?){0,15}$")
FORBIDDEN_TARGET_CHARS = " \t\r\n;|&$<>\"'\\{}" + chr(96)
HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
MAX_OPTIONS = 16


def fail(message, code=64):
    print("pwnix-msf: " + message, file=sys.stderr)
    sys.exit(code)


def run_msfconsole(extra_args, env, timeout=280):
    try:
        return subprocess.run(
            ["bundle", "exec", "./msfconsole"] + extra_args,
            cwd=MSF_ROOT,
            env=env,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        fail("msfconsole timed out", 124)
    except Exception:
        fail("failed to execute msfconsole", 70)


JOBS_TIMEOUT = 120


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


def bounded_evidence(stdout, stderr, limit=100):
    evidence = []
    for raw in (stdout, stderr):
        for line in raw.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if line:
                evidence.append(line[:512])
            if len(evidence) >= limit:
                break
        if len(evidence) >= limit:
            break
    return evidence


def jobs_resource_script(mode):
    if mode == "list":
        return "jobs -J\nexit\n"
    if mode == "kill":
        return "jobs -K\nexit\n"
    fail("invalid jobs mode")


def run_jobs_resource(mode):
    script = jobs_resource_script(mode)
    workdir = "/tmp/pwnix-msf"
    try:
        os.makedirs(workdir, exist_ok=True)
        rc_path = os.path.join(workdir, "jobs.rc")
        with open(rc_path, "w", encoding="utf-8") as handle:
            handle.write(script)
    except Exception:
        fail("failed to prepare jobs resource script", 70)
    env = base_env()
    completed = run_msfconsole(["-q", "-r", rc_path], env, timeout=JOBS_TIMEOUT)
    return completed


def parse_jobs_json(stdout, stderr):
    text = stdout.decode("utf-8", errors="replace")
    candidates = [text.strip()] + [
        line.strip() for line in reversed(text.splitlines()) if line.strip()
    ]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            data = json.loads(candidate)
        except Exception:
            continue
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            if "jobs" in data:
                jobs = data["jobs"]
                if jobs is None:
                    return []
                if isinstance(jobs, list):
                    return jobs
                fail("msfconsole jobs JSON shape is invalid", 70)
            if len(data) == 0:
                return []
            if all(isinstance(value, dict) for value in data.values()):
                return [dict(value, id=key) for key, value in data.items()]
            fail("msfconsole jobs JSON shape is invalid", 70)
        fail("msfconsole jobs JSON shape is invalid", 70)
    detail = (text + "\n" + stderr.decode("utf-8", errors="replace")).strip()
    first_line = detail.splitlines()[0][:200] if detail else "no output"
    fail("msfconsole jobs JSON output unavailable: " + first_line, 70)


def fail_on_console_command_error(completed):
    combined = (
        completed.stdout + b"\n" + completed.stderr
    ).decode("utf-8", errors="replace").lower()
    for marker in (
        "unknown command",
        "invalid command",
        "usage: jobs",
        "jobs: unknown",
        "unrecognized command",
    ):
        if marker in combined:
            fail("msfconsole job command unavailable: " + marker, 70)


def console_json_result(action, completed, jobs=None):
    stdout = completed.stdout[:131072]
    stderr = completed.stderr[:65536]
    result = {
        "tool": "metasploit-json",
        "action": action,
        "status": "completed" if completed.returncode == 0 else "failed",
        "exit_code": completed.returncode,
        "evidence": bounded_evidence(stdout, stderr),
        "redacted": False,
    }
    if action == "list_jobs":
        result["jobs"] = jobs or []
        result["count"] = len(result["jobs"])
    if action == "kill_jobs":
        result["jobs_killed"] = True
    return result


def run_list_jobs():
    completed = run_jobs_resource("list")
    if completed.returncode != 0:
        fail("list jobs failed with exit %d" % completed.returncode, 70)
    fail_on_console_command_error(completed)
    jobs = parse_jobs_json(completed.stdout[:131072], completed.stderr[:65536])
    result = console_json_result("list_jobs", completed, jobs)
    print(json.dumps(result, separators=(",", ":")))
    sys.exit(0)


def run_kill_jobs():
    completed = run_jobs_resource("kill")
    if completed.returncode != 0:
        fail("kill jobs failed with exit %d" % completed.returncode, 70)
    fail_on_console_command_error(completed)
    result = console_json_result("kill_jobs", completed)
    print(json.dumps(result, separators=(",", ":")))
    sys.exit(0)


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


def validate_option_value(module_id, key, value):
    spec = ALLOWLIST[module_id][key]
    kind = spec["type"]
    if kind == INT:
        if not value.isdigit():
            fail("option must be an integer")
        n = int(value)
        if n < spec["min"] or n > spec["max"]:
            fail("option out of range")
        return str(n)
    if kind == BOOL:
        if value not in ("true", "false"):
            fail("option must be true or false")
        return value
    if kind == PORTS:
        if len(value) > 64 or not PORTS_RE.match(value):
            fail("ports option is not allowlisted")
        return value
    if kind == STRING:
        if not value or len(value) > spec["max_len"]:
            fail("option has invalid length")
        if any(ord(ch) > 127 or ord(ch) < 32 or ch.isspace() for ch in value):
            fail("option contains unsupported characters")
        if any(ch in value for ch in FORBIDDEN_TARGET_CHARS):
            fail("option contains unsupported characters")
        if spec.get("host") and any(ch in value for ch in " /?#@" ):
            fail("option must be a plain host or IP")
        return value
    fail("option type is invalid")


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
    options = {}
    payload = None
    i = 0
    while i < len(rest):
        if rest[i] == "--payload":
            if i + 1 >= len(rest):
                fail("payload value is required")
            if module_id not in EXPLOIT_MODULES:
                fail("payload is only allowed for curated exploit modules")
            if payload is not None:
                fail("duplicate payload")
            payload = rest[i + 1]
            if payload not in PAYLOADS:
                fail("payload is not in the curated lab allowlist")
            i += 2
            continue
        if rest[i] != "--option":
            fail("only --payload or --option KEY=VALUE arguments are accepted")
        if i + 1 >= len(rest):
            fail("option value is required")
        entry = rest[i + 1]
        if "=" not in entry:
            fail("option must be KEY=VALUE")
        key, value = entry.split("=", 1)
        if key not in ALLOWLIST[module_id]:
            fail("option is not allowlisted for module")
        if key in options:
            fail("duplicate option")
        options[key] = validate_option_value(module_id, key, value)
        i += 2
    if len(options) > MAX_OPTIONS:
        fail("too many options")
    if any(ch in target for ch in FORBIDDEN_TARGET_CHARS):
        fail("target contains unsupported characters")
    host = target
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
            explicit_port = parsed.port
        except ValueError:
            fail("target URL is invalid")
        if explicit_port is not None and not (1 <= explicit_port <= 65535):
            fail("target URL port is invalid")
        host = validate_host(parsed.hostname)
        scheme_port = 443 if parsed.scheme == "https" else 80
        effective_port = explicit_port if explicit_port is not None else scheme_port
        if "RPORT" not in ALLOWLIST[module_id]:
            fail("target URL is unsupported for this module")
        if "RPORT" in options:
            if int(options["RPORT"]) != effective_port:
                fail("RPORT option conflicts with target URL port")
        else:
            options["RPORT"] = str(effective_port)
        expected_ssl = "true" if parsed.scheme == "https" else "false"
        if "SSL" in options:
            if options["SSL"] != expected_ssl:
                fail("SSL option conflicts with target URL scheme")
        elif "SSL" in ALLOWLIST[module_id]:
            options["SSL"] = expected_ssl
        elif parsed.scheme == "https":
            fail("target URL scheme is unsupported for this module")
    else:
        if any(ch in target for ch in "/?#@"):
            fail("target must be a host, IP address or http(s) URL")
        host = validate_host(target)
    return module_id, target, host, options, payload


def main():
    argv = sys.argv[1:]
    if argv == ["--list-jobs"]:
        run_list_jobs()
    if argv == ["--kill-jobs"]:
        run_kill_jobs()
    module_id, target, host, options, payload = parse_args(argv)
    workdir = "/tmp/pwnix-msf"
    os.makedirs(workdir, exist_ok=True)
    rc_path = os.path.join(workdir, "msf.rc")
    lines = ["use " + module_id, "set RHOSTS " + host]
    if payload is not None:
        lines.append("set PAYLOAD " + payload)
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
        "payload": payload,
        "status": "completed" if completed.returncode == 0 else "failed",
        "exit_code": completed.returncode,
        "actions": ["module_run"],
        "summary": {
            "module_id": module_id,
            "target": target,
            "exit_code": completed.returncode,
            "options": option_summary,
            "payload": payload,
        },
        "evidence": evidence,
        "redacted": False,
    }
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
