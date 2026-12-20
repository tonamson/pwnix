"""Pwnix V4 scoped MITM capture addon for mitmproxy.

The addon is baked read-only into the pinned pwnix-mitm image and loaded by the
fixed mitmdump entrypoint. It reads one fixed JSON config file, verifies the
per-engagement CA certificate fingerprint, enforces the engagement scope
allowlist BEFORE connect/request/capture, and writes bounded HAR/JSONL and
WebSocket artifacts. No request content, headers, tokens or operator secrets
are written to stdout/stderr. HTTP/2 gRPC calls are captured as metadata only;
message bodies are discarded. There is no dynamic code loading or shell
execution.
"""

import base64
import hashlib
import ipaddress
import json
import os
import time
from urllib.parse import urlsplit

CONFIG_PATH = "/etc/pwnix-mitm/config.json"
DEFAULT_CAPTURE_DIR = "/work/out/mitm"
DEFAULT_CA_CERT_PATH = "/etc/pwnix-mitm/ca-cert.pem"
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_BODY_BYTES = 32 * 1024
DEFAULT_MAX_WS_FRAMES = 256
DEFAULT_MAX_WS_FRAME_BYTES = 16 * 1024
MAX_HEADERS = 64
MAX_HEADER_VALUE = 4096
MAX_RECORDS = 1024


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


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
    return str(host or "").strip().lower().rstrip(".")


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


def _path_prefix_match(prefix, path):
    if not prefix:
        return True
    if path == prefix:
        return True
    if not path.startswith(prefix):
        return False
    return prefix.endswith("/") or path[len(prefix)] == "/"


class ScopeFilter:
    """Fail-closed scope allowlist matching URL/domain/wildcard/ip/cidr/url."""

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
            item = {"type": rtype, "value": value.lower(), "ports": ports}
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
        parsed = urlsplit(value)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise ValueError("url scope rule requires http/https")
        host = _norm_host(parsed.hostname)
        if not host:
            raise ValueError("url scope rule requires host")
        port = parsed.port or (443 if scheme == "https" else 80)
        return {
            "type": "url", "scheme": scheme, "host": host, "port": port,
            "path": parsed.path or "", "ports": ports,
        }

    @staticmethod
    def _compile_host_rule(rtype, value, ports):
        if rtype == "wildcard":
            if not value.startswith("*.") or len(value) <= 2:
                raise ValueError("wildcard scope rule must be *.domain")
            return {"type": rtype, "suffix": _norm_host(value[2:]), "ports": ports}
        if rtype == "domain":
            return {"type": rtype, "host": _norm_host(value), "ports": ports}
        if rtype == "ip":
            return {"type": rtype, "ip": ipaddress.ip_address(value), "ports": ports}
        if rtype == "cidr":
            return {"type": rtype, "network": ipaddress.ip_network(value, strict=False), "ports": ports}
        raise ValueError("unsupported host rule")

    @staticmethod
    def _compile_exclude(value, ports):
        lowered = value.lower()
        if "://" in lowered:
            parsed = urlsplit(value)
            host = _norm_host(parsed.hostname)
            port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
            return {"type": "exclude_url", "host": host, "port": port, "ports": ports}
        if lowered.startswith("*."):
            return {"type": "wildcard", "suffix": _norm_host(lowered[2:]), "ports": ports}
        try:
            if "/" in lowered:
                return {"type": "cidr", "network": ipaddress.ip_network(lowered, strict=False), "ports": ports}
            return {"type": "ip", "ip": ipaddress.ip_address(lowered), "ports": ports}
        except ValueError:
            return {"type": "domain", "host": _norm_host(lowered), "ports": ports}

    @staticmethod
    def _ports_ok(ports, port):
        if ports is not None and port not in ports:
            return False
        return True

    @staticmethod
    def _host_matches(rule, host, addr):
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
        if self.port_rules and port not in self.port_rules:
            return False
        for rule in self.excludes:
            if not self._ports_ok(rule.get("ports"), port):
                continue
            if rule["type"] == "exclude_url":
                if host == rule["host"] and port == rule["port"]:
                    return False
                continue
            if self._host_matches(rule, host, addr):
                return False
        for rule in self.allow:
            if not self._ports_ok(rule.get("ports"), port):
                continue
            if rule["type"] == "url":
                if host == rule["host"] and port == rule["port"]:
                    return True
                continue
            if self._host_matches(rule, host, addr):
                return True
        return False

    def url_allowed(self, raw_url):
        try:
            parsed = urlsplit(raw_url)
        except Exception:
            return False
        scheme = (parsed.scheme or "").lower()
        if scheme == "ws":
            scheme = "http"
        elif scheme == "wss":
            scheme = "https"
        if scheme not in ("http", "https"):
            return False
        host = _norm_host(parsed.hostname)
        if not host:
            return False
        port = parsed.port or (443 if scheme == "https" else 80)
        if not self.host_allowed(host, port):
            return False
        path = parsed.path or "/"
        matched_url = False
        matched_host = False
        for rule in self.allow:
            if not self._ports_ok(rule.get("ports"), port):
                continue
            if rule["type"] == "url":
                if rule["scheme"] == scheme and rule["host"] == host and rule["port"] == port:
                    if _path_prefix_match(rule["path"], path):
                        matched_url = True
                        break
                    return False
            else:
                if rule["type"] in ("domain", "wildcard"):
                    if host == rule.get("host") or host.endswith("." + rule.get("suffix", rule.get("host", ""))):
                        matched_host = True
        return matched_url or matched_host


class PwnixMITMAddon:
    def __init__(self, config_path=CONFIG_PATH):
        self.enabled = False
        self.limitations = []
        self.http_records = []
        self.ws_records = []
        self.total_bytes = 0
        self.flow_index = {}
        self.scope = None
        self.ca_ref = ""
        self.engagement_id = ""
        self.capture_dir = DEFAULT_CAPTURE_DIR
        self.mitm_scope = None
        self._load_config(config_path)
        self.enabled = True

    def _limitation(self, message):
        if message not in self.limitations and len(self.limitations) < 256:
            self.limitations.append(message[:512])

    def _load_config(self, config_path):
        with open(config_path, "r", encoding="utf-8") as fh:
            config = json.load(fh)
        if not isinstance(config, dict):
            raise RuntimeError("MITM addon config must be an object")
        engagement_id = str(config.get("engagement_id", "")).strip()
        if not engagement_id or "*" in engagement_id:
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
        capture_dir = str(config.get("capture_dir") or DEFAULT_CAPTURE_DIR)
        if not capture_dir.startswith("/work/out/"):
            raise RuntimeError("capture_dir must be under /work/out")
        self.capture_dir = capture_dir
        os.makedirs(self.capture_dir, mode=0o700, exist_ok=True)
        self.max_bytes = self._positive_int(config.get("max_bytes"), DEFAULT_MAX_BYTES)
        self.max_body_bytes = self._positive_int(config.get("max_body_bytes"), DEFAULT_MAX_BODY_BYTES)
        self.max_ws_frames = self._positive_int(config.get("max_ws_frames"), DEFAULT_MAX_WS_FRAMES)
        self.max_ws_frame_bytes = self._positive_int(config.get("max_ws_frame_bytes"), DEFAULT_MAX_WS_FRAME_BYTES)
        scope_rules = config.get("scope_rules", [])
        self.scope = ScopeFilter(scope_rules)

    @staticmethod
    def _positive_int(value, default):
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return default
        if parsed <= 0 or parsed > 64 * 1024 * 1024:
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
        for name, value in list(headers.items())[:MAX_HEADERS]:
            safe_name, _ = self._limit_text(name, 256)
            safe_value, _ = self._limit_text(value, MAX_HEADER_VALUE)
            out.append({"name": safe_name, "value": safe_value})
        if len(list(headers.items())) > MAX_HEADERS:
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
        path = os.path.join(self.capture_dir, filename)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, encoded)
        finally:
            os.close(fd)
        self.total_bytes += len(encoded)
        return True

    def _in_scope_flow(self, flow):
        if not self.enabled or self.scope is None:
            return False
        request = flow.request
        host = _norm_host(getattr(request, "host", ""))
        port = getattr(request, "port", None)
        if not isinstance(port, int):
            port = 443 if str(getattr(request, "scheme", "https")).lower() in ("https", "wss") else 80
        if not self.scope.url_allowed(str(getattr(request, "pretty_url", ""))):
            return False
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
        for header in ("content-type",):
            try:
                value = str(flow.request.headers.get(header, "")) + " " + str(flow.response.headers.get(header, ""))
            except Exception:
                value = ""
            if "application/grpc" in value.lower():
                return True
        return False

    def response(self, flow):
        if not self.enabled or flow.response is None or not self._in_scope_flow(flow):
            return
        if len(self.http_records) >= MAX_RECORDS:
            self._limitation("http_record_limit")
            return
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if self._is_grpc(flow):
            request_headers = self._safe_headers(flow.request.headers)
            response_headers = self._safe_headers(flow.response.headers)
            record = {
                "startedDateTime": started,
                "time": 0,
                "request": {
                    "method": str(flow.request.method),
                    "url": str(flow.request.pretty_url),
                    "httpVersion": str(getattr(flow.request, "http_version", "")),
                    "headers": request_headers,
                    "postData": {"mimeType": "application/grpc", "text": ""},
                },
                "response": {
                    "status": int(flow.response.status_code),
                    "httpVersion": str(getattr(flow.response, "http_version", "")),
                    "headers": response_headers,
                    "content": {"size": 0, "mimeType": "application/grpc", "text": ""},
                },
                "_pwnix_grpc_metadata_only": True,
                "_webSocketMessages": [],
            }
            self._limitation("grpc_body_omitted")
        else:
            request_body = b""
            response_body = b""
            try:
                request_body = flow.request.raw_content or b""
            except Exception:
                request_body = b""
            try:
                response_body = flow.response.raw_content or b""
            except Exception:
                response_body = b""
            req_text, req_truncated = self._limit_body(request_body)
            resp_text, resp_truncated = self._limit_body(response_body)
            if req_truncated or resp_truncated:
                self._limitation("http_body_truncated")
            record = {
                "startedDateTime": started,
                "time": 0,
                "request": {
                    "method": str(flow.request.method),
                    "url": str(flow.request.pretty_url),
                    "httpVersion": str(getattr(flow.request, "http_version", "")),
                    "headers": self._safe_headers(flow.request.headers),
                    "postData": {"mimeType": str(flow.request.headers.get("content-type", "")), "text": req_text},
                },
                "response": {
                    "status": int(flow.response.status_code),
                    "httpVersion": str(getattr(flow.response, "http_version", "")),
                    "headers": self._safe_headers(flow.response.headers),
                    "content": {"size": len(response_body), "mimeType": str(flow.response.headers.get("content-type", "")), "text": resp_text},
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

    def _limit_body(self, raw_bytes):
        if len(raw_bytes) <= self.max_body_bytes:
            return raw_bytes.decode("utf-8", errors="replace"), False
        return raw_bytes[:self.max_body_bytes].decode("utf-8", errors="ignore"), True

    def websocket_message(self, flow):
        if not self.enabled or not self._in_scope_flow(flow):
            return
        if len(self.ws_records) >= self.max_ws_frames:
            self._limitation("ws_frames_truncated")
            return
        try:
            message = flow.websocket.messages[-1]
        except Exception:
            return
        raw = bytes(getattr(message, "content", b""))
        truncated = len(raw) > self.max_ws_frame_bytes
        if truncated:
            raw = raw[:self.max_ws_frame_bytes]
            self._limitation("ws_frame_truncated")
        is_text = bool(getattr(message, "is_text", False))
        payload = raw.decode("utf-8", errors="replace") if is_text else base64.b64encode(raw).decode("ascii")
        direction = "client_to_server" if getattr(message, "from_client", False) else "server_to_client"
        frame = {
            "url": str(flow.request.pretty_url),
            "opcode": "text" if is_text else "binary",
            "direction": direction,
            "payload": payload,
            "truncated": truncated,
            "time": time.time(),
        }
        if not self._write_jsonl("ws.jsonl", frame):
            return
        self.ws_records.append(frame)
        record = self.flow_index.get(getattr(flow, "id", ""))
        if record is not None and len(record["_webSocketMessages"]) < self.max_ws_frames:
            record["_webSocketMessages"].append({
                "type": "send" if direction == "client_to_server" else "receive",
                "opcode": 1 if is_text else 2,
                "data": payload,
            })
        else:
            # Keep a standalone WebSocket entry so the HAR export still
            # contains bounded frames when the handshake was not captured.
            self._limitation("ws_orphan_frame")
            ws_record = {
                "startedDateTime": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "time": 0,
                "request": {
                    "method": "GET", "url": frame["url"],
                    "httpVersion": "HTTP/1.1", "headers": [],
                    "postData": {"mimeType": "", "text": ""},
                },
                "response": {
                    "status": 101, "httpVersion": "HTTP/1.1", "headers": [],
                    "content": {"size": 0, "mimeType": "", "text": ""},
                },
                "_webSocketMessages": [{
                    "type": "send" if direction == "client_to_server" else "receive",
                    "opcode": 1 if is_text else 2,
                    "data": payload,
                }],
            }
            self.http_records.append(ws_record)

    def done(self):
        if not self.enabled:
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
        path = os.path.join(self.capture_dir, "capture.har")
        tmp_path = path + ".tmp"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(har, fh, separators=(",", ":"), ensure_ascii=True)
                fh.flush()
                os.fsync(fh.fileno())
        finally:
            if os.path.exists(tmp_path):
                os.replace(tmp_path, path)


addons = [PwnixMITMAddon()]
