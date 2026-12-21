package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"pwnix/internal/phase3"
)

// LabWineImage is the canonical U3 Windows-native helper/transfer image. It
// contains rt-winrm-helper and the pinned Rubeus/Mimikatz/SharpHound PE
// binaries uploaded over WinRM to the isolated QEMU Windows lab VM.
const LabWineImage = phase3.ImageLabWine

const labWineBaseImageRef = "python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2"

const labWineDockerfile = `# Pinned pwnix-lab-wine:local transfer/helper image for U3 Windows-native
# execution. Contains rt-winrm-helper (pywinrm WSMan Send/Receive helper over
# the isolated rt-labwin-<engagementID> network) and the verified Windows PE
# tool binaries uploaded to the QEMU Windows lab VM at run time. Every tool and
# archive is pinned by URL/commit/version and SHA-256 and verified at build.
# The image never includes Windows itself, credentials or a host fallback.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONUNBUFFERED=1

RUN set -eux; \
    groupadd --gid 65532 rt; \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin rt; \
    mkdir -p /work /opt/rt-windows-tools /usr/local/bin; \
    chown -R 65532:65532 /work; \
    chmod 0755 /work

COPY windows-tools/requirements.txt /tmp/windows-tools-requirements.txt
RUN set -eux; \
    python3 -m pip install --no-cache-dir --disable-pip-version-check --no-deps --require-hashes -r /tmp/windows-tools-requirements.txt; \
    rm -f /tmp/windows-tools-requirements.txt

COPY windows-tools/rt-winrm-helper /usr/local/bin/rt-winrm-helper
COPY windows-tools/fetch-tools.py /tmp/fetch-tools.py
COPY windows-tools/staged /tmp/staged
RUN set -eux; \
    chmod 0755 /usr/local/bin/rt-winrm-helper /tmp/fetch-tools.py; \
    python3 /tmp/fetch-tools.py /tmp/staged; \
    chmod -R a+rX /opt/rt-windows-tools; \
    rm -rf /tmp/fetch-tools.py /tmp/staged

LABEL org.opencontainers.image.title="pwnix-lab-wine" \
      org.opencontainers.image.description="Pinned U3 Windows-native WinRM helper and tool transfer image (Rubeus, Mimikatz, SharpHound); no Windows image, no credentials, no host fallback" \
      org.opencontainers.image.version="rubeus=1.6.4,mimikatz=2.2.0-20220919,sharphound=2.18.0,pywinrm=0.5.0" \
      org.opencontainers.image.licenses="BSD-3-Clause,CC-BY-4.0,GPL-3.0,MIT" \
      org.pwnix.license-notes="Rubeus BSD-3-Clause (GhostPack/Rubeus, built artifact pinned via SharpCollection commit a6c0808); Mimikatz CC-BY-4.0 (gentilkiwi/mimikatz trunk); SharpHound GPL-3.0 (SpecterOps/SharpHound); pywinrm MIT; internal-only, not redistributed; Windows guest image is operator-supplied" \
      org.opencontainers.image.source="https://github.com/GhostPack/Rubeus,https://github.com/gentilkiwi/mimikatz,https://github.com/SpecterOps/SharpHound,https://github.com/Flangvik/SharpCollection"

WORKDIR /work
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rt-winrm-helper"]
`

const labWineWinRMHelper = `#!/usr/bin/env python3
"""Bounded internal WinRM helper for the U3 QEMU Windows lab VM.

Invoked only by internal/winrm inside a short-lived hardened helper container
on the isolated rt-labwin-<engagementID> network. Reads the transient 0400
credential file mounted by runtime SecretBindings (never argv/env secrets),
uses pywinrm's WSMan Send/Receive transport over HTTP 5985 with bounded
chunking, uploads the pinned tool binary from /opt/rt-windows-tools/<sha256>/
and declared input files, runs the fixed command in the remote work dir,
downloads declared output files, and verifies remote cleanup in a finally
block.
"""
import base64
import hashlib
import json
import os
import sys
import uuid

MAX_UPLOAD = 64 * 1024 * 1024
MAX_DOWNLOAD = 32 * 1024 * 1024
MAX_OUTPUT = 1024 * 1024
# PyWinRM Session.run_ps sends the script as base64(UTF-16LE) inside a WSMan
# CommandLine SOAP envelope whose default MaxEnvelopeSize is 153600 bytes.
# Bound each upload PowerShell request well below that limit, including a
# conservative SOAP/XML envelope allowance.
MAX_ENVELOPE_BYTES = 153600
SOAP_ENVELOPE_OVERHEAD_BYTES = 16 * 1024
MAX_UPLOAD_CHUNK_BYTES = 16 * 1024
TOOL_ROOT = "/opt/rt-windows-tools"
WORK_ROOT = r"C:\ProgramData\rt"
DEFAULT_TIMEOUT = 120


def fail(message, code=64):
    print(message, file=sys.stderr)
    sys.exit(code)


def validate_rel_path(raw):
    if not isinstance(raw, str) or not raw or len(raw) > 256:
        fail("invalid work path", 67)
    if raw != raw.strip() or raw.startswith("/") or raw.startswith("\\"):
        fail("invalid work path", 67)
    if ".." in raw or "\\" in raw or ":" in raw or "\x00" in raw or "\r" in raw or "\n" in raw:
        fail("invalid work path", 67)
    parts = raw.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail("invalid work path", 67)
    return "/".join(parts)


def validate_request(req):
    if not isinstance(req, dict):
        fail("invalid request", 65)
    host = req.get("host")
    if not isinstance(host, str) or not host or any(c in host for c in " \t\r\n/\\:?#@"):
        fail("invalid host", 67)
    port = req.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or port != 5985:
        fail("invalid winrm port", 67)
    action = req.get("action")
    if not isinstance(action, str) or not action or len(action) > 64:
        fail("invalid action", 67)
    username = req.get("username")
    if not isinstance(username, str) or not username or len(username) > 256 or any(c in username for c in "\x00\r\n"):
        fail("invalid username", 67)
    domain = req.get("domain", "")
    if domain is None:
        domain = ""
    if not isinstance(domain, str) or len(domain) > 256 or any(c in domain for c in "\x00\r\n"):
        fail("invalid domain", 67)
    timeout_ms = req.get("timeout_ms", DEFAULT_TIMEOUT * 1000)
    if timeout_ms is None:
        timeout_ms = DEFAULT_TIMEOUT * 1000
    if not isinstance(timeout_ms, int) or timeout_ms <= 0 or timeout_ms > 600000:
        fail("invalid timeout", 67)
    binary_name = req.get("binary_name", "") or ""
    binary_sha = req.get("binary_sha256", "") or ""
    if not isinstance(binary_name, str) or not isinstance(binary_sha, str):
        fail("invalid binary", 67)
    if binary_name:
        validate_rel_path(binary_name)
        if "/" in binary_name:
            fail("invalid binary name", 67)
        if len(binary_sha) != 64 or any(c not in "0123456789abcdef" for c in binary_sha):
            fail("invalid binary sha256", 67)
    command = req.get("command") or []
    if not isinstance(command, list) or len(command) > 32:
        fail("invalid command", 67)
    for arg in command:
        if not isinstance(arg, str) or len(arg) > 4096 or any(c in arg for c in "\x00\r\n"):
            fail("invalid command argument", 67)
    input_files = req.get("input_files") or {}
    if not isinstance(input_files, dict) or len(input_files) > 16:
        fail("invalid input files", 67)
    decoded_inputs = {}
    total = 0
    for raw_path, encoded in input_files.items():
        rel = validate_rel_path(raw_path)
        if not isinstance(encoded, str):
            fail("invalid input file encoding", 67)
        try:
            data = base64.b64decode(encoded, validate=True)
        except Exception:
            fail("invalid input file encoding", 67)
        total += len(data)
        if len(data) > MAX_UPLOAD or total > MAX_UPLOAD:
            fail("upload size limit exceeded", 67)
        decoded_inputs[rel] = data
    download_paths = req.get("download_paths") or []
    if not isinstance(download_paths, list) or len(download_paths) > 16:
        fail("invalid download paths", 67)
    downloads = []
    for raw_path in download_paths:
        path = validate_rel_path(raw_path)
        if path not in downloads:
            downloads.append(path)
    max_output = req.get("max_output_bytes", MAX_OUTPUT)
    if max_output is None or not isinstance(max_output, int) or max_output <= 0:
        max_output = MAX_OUTPUT
    max_output = min(max_output, MAX_OUTPUT)
    return {
        "host": host,
        "port": port,
        "action": action,
        "username": username,
        "domain": domain,
        "timeout_s": max(1, min(600, timeout_ms // 1000)),
        "binary_name": binary_name,
        "binary_sha256": binary_sha,
        "command": command,
        "inputs": decoded_inputs,
        "downloads": downloads,
        "max_output": max_output,
    }


def read_credential(path):
    if not isinstance(path, str) or not path or not os.path.isfile(path):
        fail("credential file unavailable", 66)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            value = handle.read().strip("\r\n")
    except Exception:
        fail("credential file unavailable", 66)
    if not value:
        fail("credential file empty", 66)
    return value


def make_session(req, password):
    try:
        import winrm
    except Exception:
        fail("pywinrm unavailable in helper image", 70)
    user = req["username"]
    if req["domain"] and "\\" not in user and "@" not in user:
        user = req["domain"] + "\\" + user
    endpoint = "http://%s:%d/wsman" % (req["host"], req["port"])
    try:
        return winrm.Session(
            endpoint,
            auth=(user, password),
            transport="ntlm",
            read_timeout_sec=req["timeout_s"],
            operation_timeout_sec=req["timeout_s"],
        )
    except TypeError:
        return winrm.Session(endpoint, auth=(user, password), transport="ntlm")


def run_ps(session, script, timeout_s):
    try:
        response = session.run_ps(script)
    except Exception as exc:
        raise RuntimeError("winrm WSMan operation failed: " + exc.__class__.__name__)
    return response


def response_parts(response):
    status = getattr(response, "status_code", None)
    if not isinstance(status, int):
        status = 1
    stdout = getattr(response, "std_out", b"") or b""
    stderr = getattr(response, "std_err", b"") or b""
    if isinstance(stdout, str):
        stdout = stdout.encode("utf-8", "replace")
    if isinstance(stderr, str):
        stderr = stderr.encode("utf-8", "replace")
    return status, stdout, stderr


def ps_single_quote(value):
    return value.replace("'", "''")


def run_ps_envelope_bytes(script):
    """Estimate the WSMan request envelope bytes for a run_ps script.

    pywinrm encodes PowerShell scripts as base64 UTF-16 little-endian in the
    powershell.exe CommandLine argument. Add conservative SOAP/XML overhead
    so callers can prove every request stays below MaxEnvelopeSize.
    """
    encoded_ps = base64.b64encode(script.encode("utf-16-le"))
    return len(encoded_ps) + SOAP_ENVELOPE_OVERHEAD_BYTES


def upload_chunk_script(remote_path, chunk, first):
    encoded = base64.b64encode(chunk).decode("ascii")
    parent = remote_path.rsplit("\\", 1)[0]
    if first:
        writer = "New-Item -ItemType Directory -Force -Path '%s' | Out-Null; [IO.File]::WriteAllBytes('%s', [Convert]::FromBase64String('%s'))" % (
            ps_single_quote(parent), ps_single_quote(remote_path), encoded)
    else:
        writer = "$b=[Convert]::FromBase64String('%s'); $fs=[IO.File]::Open('%s',[IO.FileMode]::Append); try { $fs.Write($b,0,$b.Length) } finally { $fs.Close() }" % (
            encoded, ps_single_quote(remote_path))
    script = "$ErrorActionPreference='Stop'; " + writer
    if run_ps_envelope_bytes(script) >= MAX_ENVELOPE_BYTES:
        raise RuntimeError("winrm upload chunk exceeds WSMan envelope limit")
    return script


def upload_bytes(session, remote_path, data, timeout_s):
    chunk_size = MAX_UPLOAD_CHUNK_BYTES
    if chunk_size <= 0:
        raise RuntimeError("winrm upload chunk size is invalid")
    chunks = []
    for offset in range(0, len(data), chunk_size):
        chunks.append(data[offset:offset + chunk_size])
    if not chunks:
        chunks = [b""]
    for index, chunk in enumerate(chunks):
        script = upload_chunk_script(remote_path, chunk, index == 0)
        status, _, stderr = response_parts(run_ps(session, script, timeout_s))
        if status != 0:
            raise RuntimeError("upload failed: " + stderr.decode("utf-8", "replace")[:200])


def remote_file_sha256(session, remote_path, timeout_s):
    script = "$ErrorActionPreference='Stop'; (Get-FileHash -Algorithm SHA256 -LiteralPath '%s').Hash.ToLowerInvariant()" % ps_single_quote(remote_path)
    status, stdout, stderr = response_parts(run_ps(session, script, timeout_s))
    if status != 0:
        raise RuntimeError("remote checksum failed: " + stderr.decode("utf-8", "replace")[:200])
    return stdout.decode("utf-8", "replace").strip().lower()


def build_command_script(remote_exe, args, work_dir):
    encoded_exe = base64.b64encode(remote_exe.encode("utf-8")).decode("ascii")
    arg_b64 = [base64.b64encode(a.encode("utf-8")).decode("ascii") for a in args]
    lines = [
        "$ErrorActionPreference='Stop'",
        "Set-Location -LiteralPath '%s'" % ps_single_quote(work_dir),
        "$exe = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))" % encoded_exe,
        "$decoded = @()",
    ]
    for encoded in arg_b64:
        lines.append("$decoded += [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))" % encoded)
    lines.append("& $exe @decoded")
    lines.append("exit $LASTEXITCODE")
    return "\n".join(lines)


def download_bytes(session, remote_path, timeout_s, size_limit):
    script = "$ErrorActionPreference='Stop'; $p='%s'; if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { exit 3 }; $len=(Get-Item -LiteralPath $p).Length; if ($len -gt %d) { exit 4 }; [Convert]::ToBase64String([IO.File]::ReadAllBytes($p))" % (
        ps_single_quote(remote_path), size_limit)
    status, stdout, stderr = response_parts(run_ps(session, script, timeout_s))
    if status != 0:
        if status == 3:
            raise FileNotFoundError(remote_path)
        raise RuntimeError("download failed: " + stderr.decode("utf-8", "replace")[:200])
    try:
        data = base64.b64decode(b"".join(stdout.split()), validate=True)
    except Exception:
        raise RuntimeError("download encoding invalid")
    if len(data) > size_limit:
        raise RuntimeError("download size limit exceeded")
    return data


def cleanup_remote(session, remote_dir, timeout_s):
    script = "$ErrorActionPreference='Stop'; $p='%s'; if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop }; if (Test-Path -LiteralPath $p) { exit 1 }; exit 0" % ps_single_quote(remote_dir)
    try:
        status, _, _ = response_parts(run_ps(session, script, timeout_s))
    except Exception:
        return False
    return status == 0


def sanitize_text(data, password, limit):
    text = data.decode("utf-8", "replace")
    if password:
        text = text.replace(password, "[REDACTED]")
    encoded = text.encode("utf-8")
    if len(encoded) > limit:
        encoded = encoded[:limit]
        return encoded.decode("utf-8", "ignore"), True
    return text, False


def main():
    args = sys.argv[1:]
    request_b64 = None
    credential_file = None
    i = 0
    while i < len(args):
        if args[i] == "--request-b64" and i + 1 < len(args):
            request_b64 = args[i + 1]
            i += 2
            continue
        if args[i] == "--credential-file" and i + 1 < len(args):
            credential_file = args[i + 1]
            i += 2
            continue
        fail("unsupported argument")
    if not request_b64 or not credential_file:
        fail("missing arguments")
    try:
        req = json.loads(base64.b64decode(request_b64, validate=True))
    except Exception:
        fail("invalid request", 65)
    req = validate_request(req)
    password = read_credential(credential_file)
    session = make_session(req, password)

    remote_dir = WORK_ROOT + "\\" + (req["binary_sha256"] or "script")
    work_dir = remote_dir + "\\work"
    binary_src = ""
    if req["binary_name"]:
        binary_src = os.path.join(TOOL_ROOT, req["binary_sha256"], req["binary_name"])
        if not os.path.isfile(binary_src):
            fail("pinned tool binary unavailable", 68)
        with open(binary_src, "rb") as handle:
            data = handle.read()
        if hashlib.sha256(data).hexdigest() != req["binary_sha256"]:
            fail("pinned tool binary checksum mismatch", 68)
    result = {
        "exit_code": 1,
        "stdout": "",
        "stderr": "",
        "files": {},
        "truncated": False,
        "cleanup_verified": False,
    }
    cleanup_verified = False
    try:
        # Create remote dir and work dir.
        script = "$ErrorActionPreference='Stop'; New-Item -ItemType Directory -Force -Path '%s' | Out-Null; New-Item -ItemType Directory -Force -Path '%s' | Out-Null" % (
            ps_single_quote(remote_dir), ps_single_quote(work_dir))
        status, _, stderr = response_parts(run_ps(session, script, req["timeout_s"]))
        if status != 0:
            raise RuntimeError("prepare remote directory failed: " + stderr.decode("utf-8", "replace")[:200])
        if binary_src:
            with open(binary_src, "rb") as handle:
                binary_data = handle.read()
            remote_binary = remote_dir + "\\" + req["binary_name"]
            upload_bytes(session, remote_binary, binary_data, req["timeout_s"])
            remote_sha = remote_file_sha256(session, remote_binary, req["timeout_s"])
            if remote_sha != req["binary_sha256"]:
                raise RuntimeError("remote tool binary checksum mismatch")
        for rel, data in sorted(req["inputs"].items()):
            remote_path = work_dir + "\\" + rel.replace("/", "\\")
            upload_bytes(session, remote_path, data, req["timeout_s"])
        if binary_src:
            remote_binary = remote_dir + "\\" + req["binary_name"]
            cmd = req["command"]
            if not cmd:
                raise RuntimeError("command is required")
            if cmd[0] != req["binary_name"] and cmd[0].rsplit("\\", 1)[-1] != req["binary_name"]:
                raise RuntimeError("command must invoke the uploaded tool binary")
            script = build_command_script(remote_binary, cmd[1:], work_dir)
        else:
            raise RuntimeError("binary_name is required for execution")
        response = run_ps(session, script, req["timeout_s"])
        exit_code, stdout, stderr = response_parts(response)
        out_text, out_trunc = sanitize_text(stdout, password, req["max_output"])
        err_text, err_trunc = sanitize_text(stderr, password, req["max_output"])
        result["exit_code"] = exit_code
        result["stdout"] = out_text
        result["stderr"] = err_text
        result["truncated"] = bool(out_trunc or err_trunc)
        total_download = 0
        for rel in req["downloads"]:
            remote_path = work_dir + "\\" + rel.replace("/", "\\")
            data = download_bytes(session, remote_path, req["timeout_s"], MAX_DOWNLOAD)
            total_download += len(data)
            if total_download > MAX_DOWNLOAD:
                raise RuntimeError("download size limit exceeded")
            result["files"][rel] = base64.b64encode(data).decode("ascii")
    except FileNotFoundError as exc:
        result["stderr"] = "declared output missing: " + str(exc)
        result["exit_code"] = 3
    except Exception as exc:
        safe = str(exc)
        if password:
            safe = safe.replace(password, "[REDACTED]")
        result["stderr"] = safe[:1024]
        result["exit_code"] = 1
    finally:
        cleanup_verified = cleanup_remote(session, remote_dir, req["timeout_s"])
        result["cleanup_verified"] = cleanup_verified
    sys.stdout.write(json.dumps(result, ensure_ascii=True, separators=(",", ":")) + "\n")
    if not cleanup_verified:
        return 71
    return 0


if __name__ == "__main__":
    sys.exit(main())
`

const labWineRequirements = `certifi==2026.11.20 \
    --hash=sha256:7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f \
    --hash=sha256:af1cb240a8133f105aa52684a3a3258339d7f2fd0bd4e2812698ff5cf5588c4e
cffi==2.1.1 \
    --hash=sha256:208f941bb9d18e768138677f0a6d2ce01f590df56043dda1df1535ac57c88517 \
    --hash=sha256:210019b6c7cf07f081b4c54635c8cf744377001350e29cc0f81c4377b4797735 \
    --hash=sha256:dd31f52ea1086513bb9df30f8fcee9b8918323ae067a3d5b78bc826a000712be
charset-normalizer==3.5.3 \
    --hash=sha256:1b2704f4651539eab50ba104a975b96c3cd5246011aa0755d2dd71ac12546644 \
    --hash=sha256:366f5efe95a6149ecbcebf779c2594a6a4ff6fc116402826c72ed0eccd6aabe9 \
    --hash=sha256:87f7d6c595465a25d33fa3d5215a571a98c4cad00ead3ad18ebfb62adb3d3e6e \
    --hash=sha256:3e8da696ef1935a019c10ec16555a062183ddf6d5901e296edeca4b2a8f84e1d \
    --hash=sha256:96e268b0cbda016ac519513294fcd17032264085b600abaac58b93049477e132 \
    --hash=sha256:a250888753faa289e2997962fbb17c4960cbdb58575533ca6fceee68c224bdff
cryptography==42.0.8 \
    --hash=sha256:2346b911eb349ab547076f47f2e035fc8ff2c02380a7cbbf8d87114fa0f1c583 \
    --hash=sha256:ad803773e9df0b92e0a817d22fd8a3675493f690b96130a5e24f1b8fabbea9c7 \
    --hash=sha256:2f66d9cd9147ee495a8374a45ca445819f8929a3efcd2e3df6428e46c3cbb10b \
    --hash=sha256:d45b940883a03e19e944456a558b67a41160e367a719833c53de6911cabba2b7 \
    --hash=sha256:fff12c88a672ab9c9c1cf7b0c80e3ad9e2ebd9d828d955c126be4fd3e5578c9e \
    --hash=sha256:cafb92b2bc622cd1aa6a1dce4b93307792633f4c5fe1f46c6b97cf67073ec961 \
    --hash=sha256:31f721658a29331f895a5a54e7e82075554ccfb8b163a18719d342f5ffe5ecb1 \
    --hash=sha256:b297f90c5723d04bcc8265fc2a0f86d4ea2e0f7ab4b6994459548d3a6b992a14 \
    --hash=sha256:8d09d05439ce7baa8e9e95b07ec5b6c886f548deb7e0f69ef25f64b3bce842f2
idna==3.22 \
    --hash=sha256:31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4 \
    --hash=sha256:136575f565152762663bf6bd8c7f11b78fc2e31c9b7bc2305c5a7bc61b7788ed
pycparser==3.12 \
    --hash=sha256:a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e \
    --hash=sha256:f03387877eab82ce01bbdfd0ba7252ee55a90b1c708d5129e2ce915475cf1db6
pyspnego==0.13.0 \
    --hash=sha256:4a07cc2ad81db26518ba9e0103afd2564a99be51e3bf1b546d3a8095506fc53b \
    --hash=sha256:3ceefba404f1e861d0bc5b1c4ab650a02d05c74fddcdc260d424eabf2e351ffa
pywinrm==0.5.0 \
    --hash=sha256:c267046d281de613fc7c8a528cdd261564d9b99bdb7c2926221eff3263b700c8 \
    --hash=sha256:5428eb1e494af7954546cd4ff15c9ef1a30a75e05b25a39fd606cef22201e9f1
requests==2.32.5 \
    --hash=sha256:2462f94637a34fd532264295e186976db0f5d453d1cdd31473c85a6a161affb6 \
    --hash=sha256:dbba0bac56e100853db0ea71b82b4dfd5fe2bf6d3754a8893c3af500cec7d7cf
requests-ntlm==1.3.0 \
    --hash=sha256:4c7534a7d0e482bb0928531d621be4b2c74ace437e88c5a357ceb7452d25a510 \
    --hash=sha256:b29cc2462623dffdf9b88c43e180ccb735b4007228a542220e882c58ae56c668
six==1.17.0 \
    --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274 \
    --hash=sha256:ff70335d468e7eb6ec65b95b99d3a2836546063f63acc5171de367e834932a81
urllib3==2.8.1 \
    --hash=sha256:12e17a1ecf5a4b92c85b50e43c624b039033bf0ffadb98f77cd8e53fa57b0435 \
    --hash=sha256:e7d3300530d62cdca7358781619e2d9ec169098e948ec0a2c5bef45b652f6b95
xmltodict==1.1.1 \
    --hash=sha256:6bf5d7f787c3faa3d6925421162bc403bc8bc8294a915cbf710b23f3b7beed96 \
    --hash=sha256:3a039b00d42d599c1d558cfde30e53b803f3cb4328631b56cd2b154f86998445
`

const labWineFetchTools = `#!/usr/bin/env python3
"""Fetch and verify pinned Windows-native lab tool binaries at image build."""
import hashlib
import os
import shutil
import sys
import urllib.request
import zipfile

TOOLS = [
    {
        "tool": "rubeus",
        "binary": "Rubeus.exe",
        "sha256": "aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1",
        "url": "https://raw.githubusercontent.com/Flangvik/SharpCollection/a6c080806ee75bc79ad9fb89e93c17a8392c8daf/NetFramework_4.7_Any/Rubeus.exe",
        "archive_sha256": None,
        "member": None,
    },
    {
        "tool": "mimikatz",
        "binary": "Mimikatz.exe",
        "sha256": "61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1",
        "url": "https://github.com/gentilkiwi/mimikatz/releases/download/2.2.0-20220919/mimikatz_trunk.zip",
        "archive_sha256": "7accd179e8a6b2fc907e7e8d087c52a7f48084852724b03d25bebcada1acbca5",
        "member": "x64/mimikatz.exe",
    },
    {
        "tool": "sharphound",
        "binary": "SharpHound.exe",
        "sha256": "5bf434555c0a7ab718f1e30f8cdf7c6754faa7d67df7a36fe7df688663d11475",
        "url": "https://github.com/SpecterOps/SharpHound/releases/download/v2.18.0/SharpHound_v2.18.0_windows_x86.zip",
        "archive_sha256": "e2338709ee9d4b11c17ae965dfec121a97927c4510b0a32f7a48e5b0a082c169",
        "member": "SharpHound.exe",
    },
]
ROOT = "/opt/rt-windows-tools"
STAGED = sys.argv[1] if len(sys.argv) > 1 else "/tmp/staged"


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def read_staged_checksums():
    checksums = {}
    path = os.path.join(STAGED, "checksums.txt")
    if not os.path.isfile(path):
        return checksums
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != 2 or len(parts[0]) != 64:
                raise SystemExit("invalid staged checksums.txt line")
            checksums[parts[1].lstrip("*")] = parts[0].lower()
    return checksums


def download(url):
    os.makedirs("/tmp/windows-tools-dl", exist_ok=True)
    target = os.path.join("/tmp/windows-tools-dl", hashlib.sha256(url.encode()).hexdigest())
    with urllib.request.urlopen(url, timeout=120) as response, open(target, "wb") as out:
        shutil.copyfileobj(response, out)
    return target


def install(data, binary, expected):
    actual = sha256_bytes(data)
    if actual != expected:
        raise SystemExit("binary checksum mismatch for " + binary)
    dest_dir = os.path.join(ROOT, expected)
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, binary)
    with open(dest, "wb") as handle:
        handle.write(data)
    os.chmod(dest, 0o644)
    return {"tool": binary.lower(), "binary": binary, "sha256": expected, "path": os.path.join(expected, binary)}


def main():
    staged = read_staged_checksums()
    manifest = []
    for spec in TOOLS:
        staged_path = os.path.join(STAGED, spec["binary"])
        if os.path.isfile(staged_path):
            with open(staged_path, "rb") as handle:
                data = handle.read()
            expected = staged.get(spec["binary"], "")
            if not expected or expected != spec["sha256"]:
                raise SystemExit("staged " + spec["binary"] + " must match the pinned checksum in checksums.txt and DefaultWindowsToolSpecs")
            manifest.append(install(data, spec["binary"], expected))
            continue
        path = download(spec["url"])
        with open(path, "rb") as handle:
            raw = handle.read()
        if spec["archive_sha256"] is not None:
            if sha256_bytes(raw) != spec["archive_sha256"]:
                raise SystemExit("archive checksum mismatch for " + spec["binary"])
            with zipfile.ZipFile(path) as zf:
                try:
                    data = zf.read(spec["member"])
                except KeyError:
                    raise SystemExit("required member missing from archive for " + spec["binary"])
        else:
            data = raw
        manifest.append(install(data, spec["binary"], spec["sha256"]))
    os.makedirs(ROOT, exist_ok=True)
    import json
    with open(os.path.join(ROOT, "manifest.json"), "w", encoding="utf-8") as handle:
        json.dump({"tools": manifest}, handle, indent=2, sort_keys=True)
    shutil.rmtree("/tmp/windows-tools-dl", ignore_errors=True)


if __name__ == "__main__":
    main()
`

const labWineStagedReadme = `# Operator-staged Windows tool binaries

pwnix-lab-wine:local fetches the pinned Mimikatz, SharpHound and Rubeus
release artifacts at image build time and verifies every archive and binary
SHA-256. To stage a verified operator-supplied replacement, place the .exe
files here together with a checksums.txt (<sha256>  <filename> lines) and
update the matching DefaultWindowsToolSpecs/WindowsRunner.Tools override
to the same verified checksum. Unverified or checksum-mismatched binaries fail
the build/run closed; nothing is executed on the host.
`

func labWineToolImageSpec() ToolImageSpec {
	sum := sha256.Sum256([]byte(labWineDockerfile))
	return ToolImageSpec{
		ImageRef:     LabWineImage,
		BaseImageRef: labWineBaseImageRef,
		Dockerfile:   labWineDockerfile,
		BuildFiles: map[string][]byte{
			"windows-tools/rt-winrm-helper":  []byte(labWineWinRMHelper),
			"windows-tools/requirements.txt": []byte(labWineRequirements),
			"windows-tools/fetch-tools.py":   []byte(labWineFetchTools),
			"windows-tools/staged/README.md": []byte(labWineStagedReadme),
		},
		Checksum: "sha256:" + hex.EncodeToString(sum[:]),
		RequiredLabels: map[string]string{
			"org.opencontainers.image.title": "pwnix-lab-wine",
		},
	}
}

// EnsureLabWineImage lazily builds/ensures pwnix-lab-wine:local.
func (m *Manager) EnsureLabWineImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, LabWineImage)
}

func init() {
	spec := labWineToolImageSpec()
	if _, skipped := LabImageSkipFor(spec.ImageRef); skipped {
		return
	}
	if err := RegisterToolImage(spec); err != nil {
		panic(fmt.Sprintf("sandbox: register %s: %v", spec.ImageRef, err))
	}
}
