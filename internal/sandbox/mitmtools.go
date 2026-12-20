package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
)

// V4 MITM lazy tool image reference and pinned values. The embedded Dockerfile
// and addon.py must stay byte-equal to docker/mitm/{Dockerfile,addon.py};
// tests assert sync and checksums.
const (
	MITMToolsImageRef     = "pwnix-mitm:local"
	MITMToolsBaseImageRef = "python@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2"
	MITMProxyVersion      = "12.3.2"
	MITMWheelSHA256       = "96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291"
	MITMAddonSHA256       = "sha256:da33e17d6d088ec3b44215f284859e4ccb66e4a0632737ce8f77f94a8d007e1d"
	MITMBaseImageDigest   = "sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2"
)

// mitmDockerfile is the embedded build context for the pinned MITM capture
// image (mitmproxy 12.3.2 on python:3.12-slim-bookworm, non-root, read-only
// addon, no host mounts/network/operator environment).
const mitmDockerfile = `# Pinned lab MITM capture image (pwnix-mitm:local) built lazily inside dind
# by the sandbox manager. The image runs mitmproxy on an isolated lab network
# only: no host networking, no host mounts, no Docker socket, no operator
# environment and no direct host egress. The scope allowlist (aligned with the
# Go scope.Matcher semantics), per-engagement CA fingerprint verification,
# bounded HAR/JSONL/WebSocket capture, metadata-only gRPC handling and atomic
# bounded output are enforced by the baked read-only addon.py. Raw capture is
# staged as untrusted bounded data with no operator secrets and is sanitized /
# handed to encrypted evidence storage before report use.
#
# Pin verification (2026-12-20):
#   - Base image: python:3.12-slim-bookworm
#     Docker Hub OCI index digest:
#     sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2
#   - Package: mitmproxy 12.3.2 (MIT)
#     PyPI wheel mitmproxy-12.3.2-py3-none-any.whl sha256:
#     96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291
#   - addon.py sha256:
#     sha256:da33e17d6d088ec3b44215f284859e4ccb66e4a0632737ce8f77f94a8d007e1d
#   - Limitation (documented truthfully): the mitmproxy wheel and addon are
#     SHA-256 pinned and the base image is digest pinned, but transitive Python
#     dependencies resolved by pip and the ca-certificates/passwd apt packages
#     are installed from the pinned base image's configured indexes at build
#     time and are not individually hash-pinned in this Dockerfile.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

LABEL org.opencontainers.image.title="pwnix-mitm" \
      org.opencontainers.image.description="Pinned mitmproxy 12.3.2 scoped lab MITM capture image (metadata-only gRPC, bounded HTTP/WS)" \
      org.opencontainers.image.version="mitmproxy=12.3.2" \
      org.opencontainers.image.licenses="MIT" \
      org.pwnix.mitm.tool="mitm" \
      org.pwnix.mitm.image="mitm" \
      org.pwnix.mitm.version="12.3.2" \
      org.pwnix.mitm.wheel_sha256="96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291" \
      org.pwnix.mitm.base_digest="sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2" \
      org.pwnix.mitm.addon_sha256="sha256:da33e17d6d088ec3b44215f284859e4ccb66e4a0632737ce8f77f94a8d007e1d" \
      org.pwnix.mitm.dockerfile_sha256="sha256:3ddf2fa67f41c62ae3a1c561e5105a908e277609f4082d57fba5f9b1e9855214"

ARG MITMPROXY_VERSION=12.3.2
ARG MITMPROXY_WHEEL_SHA256=96b1f0e549b3a27b16256c47a2c6ffb9f016912f15ebbe1170c373a0fa967291

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates passwd; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*

# Download the exact mitmproxy wheel, verify its SHA-256 digest, install it and
# verify the pinned CLI version reports 12.3.2. Transitive Python dependencies
# are resolved from the pinned base image index at build time (documented
# limitation above); the mitmproxy wheel itself is hash verified.
RUN set -eu; \
    work="$(mktemp -d)"; \
    trap 'rm -rf "$work"' EXIT; \
    pip download --no-deps --dest "$work" "mitmproxy==${MITMPROXY_VERSION}"; \
    wheel="$work/mitmproxy-${MITMPROXY_VERSION}-py3-none-any.whl"; \
    test -s "$wheel"; \
    echo "${MITMPROXY_WHEEL_SHA256}  $wheel" | sha256sum -c -; \
    pip install --no-cache-dir "$wheel"; \
    mitmdump --version | grep -F "${MITMPROXY_VERSION}"; \
    rm -rf "$work"

# Minimal non-root runtime matching the sandbox hardened uid/gid 65532.
# addon.py is baked read-only (0444); capture output stays under /work/out.
RUN set -eu; \
    groupadd --gid 65532 rt; \
    useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin rt; \
    mkdir -p /opt/pwnix/mitm /etc/pwnix-mitm /work/out/mitm /work/pwnix-mitm/conf /work/pwnix-mitm/ca; \
    chown -R 65532:65532 /work/out /work/pwnix-mitm; \
    chmod 0555 /opt/pwnix/mitm /etc/pwnix-mitm; \
    chmod 0755 /work /work/out /work/out/mitm /work/pwnix-mitm; \
    chmod 0750 /work/pwnix-mitm/conf; \
    chmod 0700 /work/pwnix-mitm/ca; \
    chmod 1777 /tmp; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /root/.cache

COPY addon.py /opt/pwnix/mitm/addon.py
RUN chmod 0444 /opt/pwnix/mitm/addon.py

WORKDIR /work/out
USER 65532:65532

# The sandbox runtime overrides Cmd with the same fixed argv shape using the
# per-engagement CA directory injected under /work. body_size_limit and
# stream_large_bodies bound buffered request/response bodies before the addon
# reads them.
ENTRYPOINT ["mitmdump"]
CMD ["--quiet", "--listen-host", "0.0.0.0", "--listen-port", "8080", "--set", "confdir=/work/pwnix-mitm/conf", "--set", "cadir=/work/pwnix-mitm/ca", "--set", "body_size_limit=32768", "--set", "stream_large_bodies=32768", "--scripts", "/opt/pwnix/mitm/addon.py"]
`

// mitmAddonPy is the embedded scoped capture addon baked read-only into the
// image and mounted as addon.py in the build context.
const mitmAddonPy = `"""Pwnix V4 scoped MITM capture addon for mitmproxy.

The addon is baked read-only into the pinned pwnix-mitm image and loaded by the
fixed mitmdump entrypoint. It reads one fixed JSON config file, verifies the
per-engagement CA certificate fingerprint, enforces the engagement scope
allowlist BEFORE connect/request/capture (aligned with the Go scope.Matcher
semantics, including decoded/normalized path prefixes and host-only SNI
rules), and writes bounded HAR/JSONL and WebSocket artifacts.

Capture artifacts are staged as untrusted, bounded raw capture data. The
container has no operator secrets or host environment; request content,
headers, tokens and secrets are never written to stdout/stderr. HTTP/2 gRPC
calls are captured as metadata only and message bodies are discarded. There is
no dynamic code loading or shell execution. Callers must pass raw capture
through scope filtering, encrypted evidence handoff and report sanitization
before any non-evidence use.
"""

import base64
import hashlib
import ipaddress
import json
import os
import sys
import time
from urllib.parse import unquote, urlsplit

CONFIG_PATH = "/etc/pwnix-mitm/config.json"
WORK_OUT = "/work/out"
DEFAULT_CAPTURE_DIR = "/work/out/mitm"
DEFAULT_CA_CERT_PATH = "/etc/pwnix-mitm/ca-cert.pem"
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_BODY_BYTES = 32 * 1024
DEFAULT_MAX_WS_FRAMES = 256
DEFAULT_MAX_WS_FRAME_BYTES = 16 * 1024
READY_FILE = "ready.json"
MAX_HEADERS = 64
MAX_HEADER_VALUE = 4096
MAX_RECORDS = 1024
MAX_CONFIG_BYTES = 64 * 1024 * 1024


def _cert_pem_to_der_sha256(path):
    with open(path, "rb") as fh:
        pem_data = fh.read()
    lines = []
    in_block = False
    for raw_line in pem_data.decode("ascii", errors="replace").splitlines():
        line = raw_line.strip()
        if line.startswith("-----BEGIN CERTIFICATE-----"):
            in_block = True
            continue
        if line.startswith("-----END CERTIFICATE-----"):
            in_block = False
            continue
        if in_block:
            lines.append(line)
    if not lines:
        raise RuntimeError("per-engagement CA certificate is missing")
    der = base64.b64decode("".join(lines), validate=True)
    return "sha256:" + hashlib.sha256(der).hexdigest()


def _norm_host(host):
    value = str(host or "").strip()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    value = value.lower().rstrip(".")
    if not value:
        return ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value


def _parse_ports(text):
    if text is None or str(text).strip() == "":
        return None
    ports = set()
    for part in str(text).split(","):
        token = part.strip()
        if not token or not token.isdigit():
            raise ValueError("invalid port list in scope rule")
        port = int(token)
        if port < 1 or port > 65535:
            raise ValueError("scope rule port out of range")
        ports.add(port)
    return ports


def _is_hex_char(c):
    return ("0" <= c <= "9") or ("a" <= c <= "f") or ("A" <= c <= "F")


def _decode_and_normalize_path(raw_path):
    """Mirror Go scope.ParseTarget/normalizeURLPath: strict percent decoding,
    dot-segment resolution, repeated slash collapse and trailing-slash rules."""
    if raw_path == "":
        return ""
    i = 0
    while i < len(raw_path):
        if raw_path[i] == "%":
            if i + 2 >= len(raw_path) or not _is_hex_char(raw_path[i + 1]) or not _is_hex_char(raw_path[i + 2]):
                raise ValueError("invalid URL escape")
            i += 3
        else:
            if raw_path[i] in "\x00\r\n":
                raise ValueError("invalid URL path character")
            i += 1
    decoded = unquote(raw_path)
    segments = []
    for segment in decoded.split("/"):
        if segment == "" or segment == ".":
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    cleaned = "/" + "/".join(segments)
    if cleaned == "/":
        return "/"
    ends_with_dot = decoded in (".", "..") or decoded.endswith("/.") or decoded.endswith("/..")
    if decoded.endswith("/") or ends_with_dot:
        cleaned += "/"
    return cleaned


def _parse_scope_url(raw_url):
    if not isinstance(raw_url, str) or raw_url == "" or raw_url != raw_url.strip():
        raise ValueError("invalid URL")
    if any(ch in raw_url for ch in "\x00\r\n"):
        raise ValueError("invalid URL")
    parsed = urlsplit(raw_url)
    scheme = (parsed.scheme or "").lower()
    if scheme == "ws":
        scheme = "http"
    elif scheme == "wss":
        scheme = "https"
    if scheme not in ("http", "https"):
        raise ValueError("unsupported URL scheme")
    host = _norm_host(parsed.hostname)
    if not host:
        raise ValueError("missing URL host")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("invalid URL port") from exc
    if not (1 <= port <= 65535):
        raise ValueError("invalid URL port")
    path = _decode_and_normalize_path(parsed.path or "")
    return scheme, host, port, path


def _path_prefix_match(prefix, path):
    if not prefix:
        return True
    if path == prefix:
        return True
    if not path.startswith(prefix):
        return False
    return prefix.endswith("/") or path[len(prefix)] == "/"


def _normalize_domain(raw):
    value = _norm_host(raw)
    if not value:
        raise ValueError("empty domain")
    try:
        ipaddress.ip_address(value)
        raise ValueError("IP literal is not a domain")
    except ValueError as exc:
        if "IP literal" in str(exc):
            raise
    if any(ch in value for ch in "/?#@ \t") or ".." in value or value.startswith("."):
        raise ValueError("invalid domain")
    return value


def _safe_capture_dir(raw):
    if not isinstance(raw, str) or not raw.startswith(WORK_OUT + "/"):
        raise RuntimeError("capture_dir must be under /work/out")
    if "\x00" in raw or "\r" in raw or "\n" in raw:
        raise RuntimeError("capture_dir is invalid")
    os.makedirs(WORK_OUT, mode=0o755, exist_ok=True)
    lexical_root = os.path.abspath(WORK_OUT)
    candidate = os.path.abspath(raw)
    if os.path.commonpath([lexical_root, candidate]) != lexical_root or candidate == lexical_root:
        raise RuntimeError("capture_dir escapes /work/out")
    os.makedirs(candidate, mode=0o700, exist_ok=True)
    real_root = os.path.realpath(WORK_OUT)
    real_candidate = os.path.realpath(candidate)
    if os.path.commonpath([real_root, real_candidate]) != real_root or real_candidate == real_root:
        raise RuntimeError("capture_dir escapes /work/out")
    return real_candidate


def _safe_capture_path(capture_dir, filename):
    if filename in ("", ".", "..") or "/" in filename or "\\" in filename or "\x00" in filename:
        raise RuntimeError("invalid capture filename")
    real_dir = os.path.realpath(capture_dir)
    path = os.path.join(real_dir, filename)
    real_path = os.path.realpath(path)
    if os.path.commonpath([real_dir, real_path]) != real_dir:
        raise RuntimeError("capture path escapes capture directory")
    return path


class ScopeFilter:
    """Fail-closed scope allowlist aligned with Go scope.Matcher semantics.

    Exclude rules win; port rules are global constraints; domain rules match
    the exact host and subdomains; wildcard rules match subdomains only; URL
    rules match scheme/host/port and normalized path prefix on a segment
    boundary and never match host-only (SNI) checks; IP/CIDR rules match host
    literals for both URL and host checks.
    """

    def __init__(self, rules):
        if not isinstance(rules, list) or not rules:
            raise ValueError("scope allowlist must not be empty")
        self.allow = []
        self.excludes = []
        self.port_rules = set()
        for rule in rules:
            if not isinstance(rule, dict):
                raise ValueError("scope rule must be an object")
            rtype = str(rule.get("Type") or rule.get("type") or "").strip().lower()
            value = str(rule.get("Value") or rule.get("value") or "").strip()
            ports = _parse_ports(rule.get("Ports", rule.get("ports")))
            if not rtype or not value:
                raise ValueError("scope rule requires type and value")
            if rtype == "port":
                if not value.isdigit() or not (1 <= int(value) <= 65535):
                    raise ValueError("invalid port rule")
                self.port_rules.add(int(value))
            elif rtype == "exclude":
                self.excludes.append(self._compile_exclude(value, ports))
            elif rtype == "url":
                self.allow.append(self._compile_url(value, ports))
            elif rtype in ("domain", "wildcard", "ip", "cidr"):
                self.allow.append(self._compile_host_rule(rtype, value, ports))
            else:
                raise ValueError("unsupported scope rule type")
        if not self.allow:
            raise ValueError("scope allowlist requires at least one allow rule")

    @staticmethod
    def _compile_url(value, ports):
        scheme, host, port, path = _parse_scope_url(value)
        return {
            "type": "url", "scheme": scheme, "host": host, "port": port,
            "path": path, "ports": ports,
        }

    @staticmethod
    def _compile_host_rule(rtype, value, ports):
        if rtype == "wildcard":
            lowered = value.lower()
            if not lowered.startswith("*.") or len(lowered) <= 2:
                raise ValueError("wildcard scope rule must be *.domain")
            return {"type": rtype, "suffix": _normalize_domain(lowered[2:]), "ports": ports}
        if rtype == "domain":
            return {"type": rtype, "host": _normalize_domain(value), "ports": ports}
        if rtype == "ip":
            return {"type": rtype, "ip": ipaddress.ip_address(value), "ports": ports}
        if rtype == "cidr":
            return {"type": rtype, "network": ipaddress.ip_network(value, strict=False), "ports": ports}
        raise ValueError("unsupported host rule")

    @staticmethod
    def _compile_exclude(value, ports):
        lowered = value.lower()
        if "://" in value:
            scheme, host, port, path = _parse_scope_url(value)
            return {
                "type": "exclude_url", "scheme": scheme, "host": host,
                "port": port, "path": path, "ports": ports,
            }
        if lowered.startswith("*."):
            return {"type": "wildcard", "suffix": _normalize_domain(lowered[2:]), "ports": ports}
        if "/" in lowered:
            return {"type": "cidr", "network": ipaddress.ip_network(lowered, strict=False), "ports": ports}
        try:
            return {"type": "ip", "ip": ipaddress.ip_address(lowered), "ports": ports}
        except ValueError:
            return {"type": "domain", "host": _normalize_domain(lowered), "ports": ports}

    @staticmethod
    def _ports_ok(ports, port):
        return ports is None or port in ports

    @staticmethod
    def _host_rule_matches(rule, host, addr):
        rtype = rule["type"]
        if rtype == "domain":
            return addr is None and (host == rule["host"] or host.endswith("." + rule["host"]))
        if rtype == "wildcard":
            return addr is None and host.endswith("." + rule["suffix"])
        if rtype == "ip":
            return addr is not None and addr == rule["ip"]
        if rtype == "cidr":
            return addr is not None and addr in rule["network"]
        return False

    def host_allowed(self, host, port):
        host = _norm_host(host)
        if not host or not isinstance(port, int) or not (1 <= port <= 65535):
            return False
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        # Excludes are evaluated first and always win.
        for rule in self.excludes:
            if not self._ports_ok(rule.get("ports"), port):
                continue
            if rule["type"] == "exclude_url":
                if host == rule["host"] and port == rule["port"]:
                    return False
                continue
            if self._host_rule_matches(rule, host, addr):
                return False
        if self.port_rules and port not in self.port_rules:
            return False
        for rule in self.allow:
            if rule["type"] == "url":
                continue
            if not self._ports_ok(rule.get("ports"), port):
                continue
            if self._host_rule_matches(rule, host, addr):
                return True
        return False

    def url_allowed(self, raw_url):
        try:
            scheme, host, port, path = _parse_scope_url(raw_url)
        except ValueError:
            return False
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            addr = None
        target_path = path if path else "/"
        for rule in self.excludes:
            if not self._ports_ok(rule.get("ports"), port):
                continue
            if rule["type"] == "exclude_url":
                if (rule["scheme"] == scheme and rule["host"] == host and
                        rule["port"] == port and _path_prefix_match(rule["path"], target_path)):
                    return False
                continue
            if self._host_rule_matches(rule, host, addr):
                return False
        if self.port_rules and port not in self.port_rules:
            return False
        for rule in self.allow:
            if not self._ports_ok(rule.get("ports"), port):
                continue
            if rule["type"] == "url":
                if (rule["scheme"] == scheme and rule["host"] == host and
                        rule["port"] == port and _path_prefix_match(rule["path"], target_path)):
                    return True
                continue
            if self._host_rule_matches(rule, host, addr):
                return True
        return False


class PwnixMITMAddon:
    def __init__(self, config_path=CONFIG_PATH):
        self.enabled = False
        self._loaded = False
        self._config_path = config_path
        self.limitations = []
        self.http_records = []
        self.ws_records = []
        self.total_bytes = 0
        self.flow_index = {}
        self.scope = None
        self.ca_ref = ""
        self.ca_fingerprint = ""
        self.engagement_id = ""
        self.capture_dir = DEFAULT_CAPTURE_DIR
        self.max_bytes = DEFAULT_MAX_BYTES
        self.max_body_bytes = DEFAULT_MAX_BODY_BYTES
        self.max_ws_frames = DEFAULT_MAX_WS_FRAMES
        self.max_ws_frame_bytes = DEFAULT_MAX_WS_FRAME_BYTES

    def _ensure_loaded(self):
        if self._loaded:
            return self.enabled
        self._loaded = True
        try:
            self._load_config(self._config_path)
            self.enabled = True
        except Exception:
            # Fail closed: never capture or echo config content when the
            # per-engagement config/CA is missing, malformed or mismatched.
            self.enabled = False
        return self.enabled

    @staticmethod
    def _fail_closed():
        try:
            sys.stderr.write("pwnix-mitm: addon configuration/CA/scope readiness failed; exiting\n")
            sys.stderr.flush()
        except Exception:
            pass
        os._exit(2)

    def _write_ready_file(self):
        payload = {
            "ready": True,
            "engagement_id": self.engagement_id,
            "ca_ref": self.ca_ref,
            "ca_fingerprint_sha256": self.ca_fingerprint,
            "max_bytes": self.max_bytes,
            "max_body_bytes": self.max_body_bytes,
            "max_ws_frames": self.max_ws_frames,
            "max_ws_frame_bytes": self.max_ws_frame_bytes,
            "pid": os.getpid(),
        }
        path = _safe_capture_path(self.capture_dir, READY_FILE)
        tmp_path = path + ".tmp"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, separators=(",", ":"), ensure_ascii=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def running(self):
        # Config/CA/scope failures terminate the proxy process instead of
        # silently disabling capture while the runtime reports running.
        if not self._ensure_loaded():
            self._fail_closed()
        try:
            self._write_ready_file()
        except Exception:
            self._fail_closed()

    def _limitation(self, message):
        if message not in self.limitations and len(self.limitations) < 256:
            self.limitations.append(message[:512])

    def _load_config(self, config_path):
        with open(config_path, "r", encoding="utf-8") as fh:
            config = json.load(fh)
        if not isinstance(config, dict):
            raise RuntimeError("MITM addon config must be an object")
        engagement_id = str(config.get("engagement_id", "")).strip()
        if not engagement_id or "*" in engagement_id or any(ord(c) < 0x20 for c in engagement_id):
            raise RuntimeError("MITM addon config requires an engagement_id")
        self.engagement_id = engagement_id
        ca_ref = str(config.get("ca_ref", "")).strip()
        expected_fp = str(config.get("ca_fingerprint_sha256", "")).strip()
        if not ca_ref or not expected_fp.startswith("sha256:"):
            raise RuntimeError("MITM addon requires a per-engagement CA ref and fingerprint")
        ca_cert_path = str(config.get("ca_cert_path") or DEFAULT_CA_CERT_PATH)
        if not ca_cert_path.startswith("/"):
            raise RuntimeError("CA cert path must be absolute inside the lab container")
        actual_fp = _cert_pem_to_der_sha256(ca_cert_path)
        if actual_fp != expected_fp:
            raise RuntimeError("per-engagement CA fingerprint mismatch")
        self.ca_ref = ca_ref
        self.ca_fingerprint = expected_fp
        self.capture_dir = _safe_capture_dir(str(config.get("capture_dir") or DEFAULT_CAPTURE_DIR))
        self.max_bytes = self._positive_int(config.get("max_bytes"), DEFAULT_MAX_BYTES)
        body_bytes = self._positive_int(config.get("max_body_bytes"), DEFAULT_MAX_BODY_BYTES)
        self.max_body_bytes = min(body_bytes, self.max_bytes)
        frame_bytes = self._positive_int(config.get("max_ws_frame_bytes"), DEFAULT_MAX_WS_FRAME_BYTES)
        self.max_ws_frame_bytes = min(frame_bytes, self.max_bytes)
        frames = self._positive_int(config.get("max_ws_frames"), DEFAULT_MAX_WS_FRAMES)
        # Cap WebSocket frame count by both the frame count limit and the byte
        # budget so a tiny max_bytes cannot authorize unbounded writes.
        self.max_ws_frames = max(1, min(frames, MAX_RECORDS, self.max_bytes))
        self.scope = ScopeFilter(config.get("scope_rules", []))

    @staticmethod
    def _positive_int(value, default):
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return default
        if parsed <= 0 or parsed > MAX_CONFIG_BYTES:
            return default
        return parsed

    @staticmethod
    def _limit_text(text, max_bytes):
        raw = str(text or "").encode("utf-8", errors="replace")
        if len(raw) <= max_bytes:
            return raw.decode("utf-8", errors="replace"), False
        return raw[:max_bytes].decode("utf-8", errors="ignore"), True

    def _safe_headers(self, headers):
        out = []
        items = list(headers.items())
        for name, value in items[:MAX_HEADERS]:
            safe_name, _ = self._limit_text(name, 256)
            safe_value, _ = self._limit_text(value, MAX_HEADER_VALUE)
            out.append({"name": safe_name, "value": safe_value})
        if len(items) > MAX_HEADERS:
            self._limitation("headers_truncated")
        return out

    def _write_jsonl(self, filename, record):
        if self.total_bytes >= self.max_bytes:
            self._limitation("max_bytes_reached")
            return False
        try:
            line = json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n"
        except (TypeError, ValueError):
            self._limitation("record_serialization_failed")
            return False
        encoded = line.encode("utf-8")
        if self.total_bytes + len(encoded) > self.max_bytes:
            self._limitation("max_bytes_reached")
            return False
        path = _safe_capture_path(self.capture_dir, filename)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, encoded)
        finally:
            os.close(fd)
        self.total_bytes += len(encoded)
        return True

    def _in_scope_flow(self, flow):
        if not self._ensure_loaded() or self.scope is None:
            return False
        request = flow.request
        try:
            pretty_url = str(getattr(request, "pretty_url", ""))
        except Exception:
            return False
        if not self.scope.url_allowed(pretty_url):
            return False
        host = _norm_host(getattr(request, "host", ""))
        port = getattr(request, "port", None)
        if not isinstance(port, int):
            port = 443 if str(getattr(request, "scheme", "https")).lower() in ("https", "wss") else 80
        if not self.scope.host_allowed(host, port):
            return False
        sni = ""
        try:
            sni = getattr(flow.client_conn, "sni", "") or ""
        except Exception:
            sni = ""
        if sni:
            sni_host = _norm_host(sni)
            if sni_host and sni_host != host and not self.scope.host_allowed(sni_host, port):
                return False
        return True

    def http_connect(self, flow):
        if not self._in_scope_flow(flow):
            self._deny(flow)

    def request(self, flow):
        if not self._in_scope_flow(flow):
            self._deny(flow)

    @staticmethod
    def _deny(flow):
        from mitmproxy import http
        flow.response = http.Response.make(
            403,
            b"denied by Pwnix scope filter\n",
            {"Content-Type": "text/plain"},
        )

    def _is_grpc(self, flow):
        try:
            value = str(flow.request.headers.get("content-type", "")) + " " + str(flow.response.headers.get("content-type", ""))
        except Exception:
            value = ""
        return "application/grpc" in value.lower()

    def response(self, flow):
        if not self._ensure_loaded() or flow.response is None or not self._in_scope_flow(flow):
            return
        if len(self.http_records) >= MAX_RECORDS:
            self._limitation("http_record_limit")
            return
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            status_code = int(flow.response.status_code)
            url = str(flow.request.pretty_url)
            method = str(flow.request.method)
        except Exception:
            return
        if self._is_grpc(flow):
            request_headers = self._safe_headers(flow.request.headers)
            response_headers = self._safe_headers(flow.response.headers)
            record = {
                "startedDateTime": started,
                "time": 0,
                "request": {
                    "method": method,
                    "url": url,
                    "httpVersion": str(getattr(flow.request, "http_version", "")),
                    "headers": request_headers,
                    "postData": {"mimeType": "application/grpc", "text": ""},
                },
                "response": {
                    "status": status_code,
                    "httpVersion": str(getattr(flow.response, "http_version", "")),
                    "headers": response_headers,
                    "content": {"size": 0, "mimeType": "application/grpc", "text": ""},
                },
                "_pwnix_grpc_metadata_only": True,
                "_webSocketMessages": [],
            }
            self._limitation("grpc_body_omitted")
        else:
            req_text, req_truncated = self._bounded_body_text(flow.request)
            resp_text, resp_truncated = self._bounded_body_text(flow.response)
            if req_truncated or resp_truncated:
                self._limitation("http_body_truncated")
            record = {
                "startedDateTime": started,
                "time": 0,
                "request": {
                    "method": method,
                    "url": url,
                    "httpVersion": str(getattr(flow.request, "http_version", "")),
                    "headers": self._safe_headers(flow.request.headers),
                    "postData": {"mimeType": str(flow.request.headers.get("content-type", "")), "text": req_text},
                },
                "response": {
                    "status": status_code,
                    "httpVersion": str(getattr(flow.response, "http_version", "")),
                    "headers": self._safe_headers(flow.response.headers),
                    "content": {
                        "size": self._declared_length(flow.response),
                        "mimeType": str(flow.response.headers.get("content-type", "")),
                        "text": resp_text,
                    },
                },
                "_webSocketMessages": [],
            }
        if not self._write_jsonl("http.jsonl", record):
            return
        self.http_records.append(record)
        try:
            self.flow_index[flow.id] = record
        except Exception:
            pass

    @staticmethod
    def _declared_length(message):
        try:
            raw = str(message.headers.get("content-length", "")).strip()
            value = int(raw)
            return value if value >= 0 else 0
        except (TypeError, ValueError, AttributeError):
            return 0

    def _bounded_body_text(self, message):
        declared = None
        try:
            raw_len = str(message.headers.get("content-length", "")).strip()
            if raw_len:
                declared = int(raw_len)
        except (TypeError, ValueError, AttributeError):
            declared = None
        if declared is not None and declared > self.max_body_bytes:
            return "", True
        try:
            raw = getattr(message, "raw_content", None)
        except Exception:
            return "", True
        if raw is None:
            return "", False
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            try:
                raw = bytes(raw)
            except Exception:
                return "", True
        raw = bytes(raw)
        if len(raw) > self.max_body_bytes:
            raw = raw[:self.max_body_bytes]
            return raw.decode("utf-8", errors="ignore"), True
        return raw.decode("utf-8", errors="replace"), False

    def _bound_ws_payload(self, raw, is_text):
        raw = bytes(raw)
        if is_text:
            truncated = len(raw) > self.max_ws_frame_bytes
            if truncated:
                raw = raw[:self.max_ws_frame_bytes]
                self._limitation("ws_frame_truncated")
            return raw.decode("utf-8", errors="ignore"), truncated
        max_decoded = (self.max_ws_frame_bytes // 4) * 3
        truncated = len(raw) > max_decoded
        if truncated:
            raw = raw[:max_decoded]
            self._limitation("ws_frame_truncated")
        encoded = base64.b64encode(raw).decode("ascii")
        # Bound the encoded base64 string too so it never exceeds the frame
        # budget or becomes truncated mid-base64 (which would be invalid).
        if len(encoded) > self.max_ws_frame_bytes:
            keep = (self.max_ws_frame_bytes // 4) * 4
            encoded = encoded[:keep]
            truncated = True
            self._limitation("ws_frame_truncated")
        return encoded, truncated

    def websocket_message(self, flow):
        if not self._ensure_loaded() or not self._in_scope_flow(flow):
            return
        if len(self.ws_records) >= self.max_ws_frames:
            self._limitation("ws_frames_truncated")
            return
        try:
            message = flow.websocket.messages[-1]
        except Exception:
            return
        is_text = bool(getattr(message, "is_text", False))
        try:
            payload, truncated = self._bound_ws_payload(bytes(getattr(message, "content", b"")), is_text)
        except Exception:
            return
        direction = "client_to_server" if getattr(message, "from_client", False) else "server_to_client"
        try:
            url = str(flow.request.pretty_url)
        except Exception:
            return
        frame = {
            "url": url,
            "opcode": "text" if is_text else "binary",
            "direction": direction,
            "payload": payload,
            "truncated": truncated,
            "time": time.time(),
        }
        if not self._write_jsonl("ws.jsonl", frame):
            return
        self.ws_records.append(frame)
        ws_message = {
            "type": "send" if direction == "client_to_server" else "receive",
            "opcode": 1 if is_text else 2,
            "data": payload,
        }
        record = self.flow_index.get(getattr(flow, "id", ""))
        if record is not None and len(record["_webSocketMessages"]) < self.max_ws_frames:
            record["_webSocketMessages"].append(ws_message)
            return
        if len(self.http_records) >= MAX_RECORDS:
            self._limitation("http_record_limit")
            return
        self._limitation("ws_orphan_frame")
        ws_record = {
            "startedDateTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "time": 0,
            "request": {
                "method": "GET", "url": url,
                "httpVersion": "HTTP/1.1", "headers": [],
                "postData": {"mimeType": "", "text": ""},
            },
            "response": {
                "status": 101, "httpVersion": "HTTP/1.1", "headers": [],
                "content": {"size": 0, "mimeType": "", "text": ""},
            },
            "_webSocketMessages": [ws_message],
        }
        self.http_records.append(ws_record)

    def done(self):
        if not self._ensure_loaded():
            return
        records = list(self.http_records)
        har = None
        while records:
            candidate = {
                "log": {
                    "version": "1.2",
                    "creator": {"name": "pwnix-mitm", "version": "1"},
                    "pwnix": {
                        "engagement_id": self.engagement_id,
                        "ca_ref": self.ca_ref,
                        "limitations": self.limitations,
                    },
                    "entries": records,
                }
            }
            encoded = json.dumps(candidate, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            if len(encoded) <= self.max_bytes:
                har = candidate
                break
            records = records[:-1]
            self._limitation("har_truncated")
            har = None
        if not records or har is None:
            return
        path = _safe_capture_path(self.capture_dir, "capture.har")
        tmp_path = path + ".tmp"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(har, fh, separators=(",", ":"), ensure_ascii=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise


addons = [PwnixMITMAddon()]
`

const mitmDockerfileChecksumLabel = "org.pwnix.mitm.dockerfile_sha256"

var mitmDockerfileChecksumPattern = regexp.MustCompile(`(?m)^(\s*org\.pwnix\.mitm\.dockerfile_sha256=")[^"]*(".*)$`)

func mitmToolsChecksum() string {
	sum := sha256.Sum256([]byte(mitmDockerfile))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func mitmToolsProvenanceChecksum(dockerfile string) string {
	normalized := mitmDockerfileChecksumPattern.ReplaceAllString(dockerfile, `${1}${2}`)
	sum := sha256.Sum256([]byte(normalized))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// MITMToolsProvenanceLabels returns the required reproducible provenance
// labels embedded in docker/mitm/Dockerfile.
func MITMToolsProvenanceLabels() map[string]string {
	return map[string]string{
		"org.pwnix.mitm.tool":         "mitm",
		"org.pwnix.mitm.image":        "mitm",
		"org.pwnix.mitm.version":      MITMProxyVersion,
		"org.pwnix.mitm.wheel_sha256": MITMWheelSHA256,
		"org.pwnix.mitm.base_digest":  MITMBaseImageDigest,
		"org.pwnix.mitm.addon_sha256": MITMAddonSHA256,
		mitmDockerfileChecksumLabel:   mitmToolsProvenanceChecksum(mitmDockerfile),
	}
}

func mitmToolsImageSpec() ToolImageSpec {
	return ToolImageSpec{
		ImageRef:     MITMToolsImageRef,
		BaseImageRef: MITMToolsBaseImageRef,
		Dockerfile:   mitmDockerfile,
		BuildFiles: map[string][]byte{
			"addon.py": []byte(mitmAddonPy),
		},
		Checksum:       mitmToolsChecksum(),
		RequiredLabels: MITMToolsProvenanceLabels(),
	}
}

func init() {
	if err := RegisterToolImage(mitmToolsImageSpec()); err != nil {
		panic(fmt.Sprintf("sandbox: register MITM image: %v", err))
	}
}

// EnsureMITMToolsImage lazily builds/ensures pwnix-mitm:local through the
// generic tool image registry. Worker startup/EnsureImages never builds it.
func (m *Manager) EnsureMITMToolsImage(ctx context.Context) error {
	return m.EnsureToolImage(ctx, MITMToolsImageRef)
}
