#!/usr/bin/env python3
"""gate_server.py - minimal control endpoint for gate_beacon.sh.

Keeps one task queue and one result slot per host id, protected by a shared
token sent in the X-Gate-Token header.

Usage:
  python3 gate_server.py --host 0.0.0.0 --port 8443 --token SECRET \
      [--cert cert.pem --key key.pem]

Endpoints (all require the token header):
  POST /task?host=ID      body = bash script, queued for that host
  GET  /task?host=ID      200 script | 204 no work
  POST /result?host=ID    body = output of the last task
  GET  /result?host=ID    200 output | 204 none yet
  GET  /hosts             JSON list of known host ids
"""

import argparse
import hmac
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LOCK = threading.Lock()
QUEUES = {}    # host -> list[str]
RESULTS = {}   # host -> str
TOKEN = ''


class Handler(BaseHTTPRequestHandler):
    server_version = 'gate'

    def log_message(self, fmt, *args):  # keep stdout quiet
        pass

    def _authed(self):
        got = self.headers.get('X-Gate-Token', '')
        return bool(TOKEN) and hmac.compare_digest(got, TOKEN)

    def _host(self):
        q = parse_qs(urlparse(self.path).query)
        return (q.get('host') or [''])[0]

    def _send(self, code, body=b'', ctype='text/plain'):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if not self._authed():
            return self._send(401)
        path = urlparse(self.path).path
        host = self._host()

        if path == '/hosts':
            with LOCK:
                return self._send(200, json.dumps(sorted(set(QUEUES) | set(RESULTS))).encode())

        if path == '/task' and host:
            with LOCK:
                q = QUEUES.get(host)
                if not q:
                    return self._send(204)
                data = q.pop(0).encode()
            return self._send(200, data)

        if path == '/result' and host:
            with LOCK:
                data = RESULTS.get(host)
            if data is None:
                return self._send(204)
            return self._send(200, data.encode())

        return self._send(404)

    def do_POST(self):
        if not self._authed():
            return self._send(401)
        path = urlparse(self.path).path
        host = self._host()
        if not host:
            return self._send(400)

        n = int(self.headers.get('Content-Length', '0') or 0)
        body = self.rfile.read(n) if n > 0 else b''

        if path == '/task':
            with LOCK:
                QUEUES.setdefault(host, []).append(body.decode('utf-8', 'replace'))
            return self._send(200, b'queued\n')

        if path == '/result':
            with LOCK:
                RESULTS[host] = body.decode('utf-8', 'replace')
            return self._send(200, b'ok\n')

        return self._send(404)


def main():
    global TOKEN
    ap = argparse.ArgumentParser()
    ap.add_argument('--host', default='127.0.0.1')
    ap.add_argument('--port', type=int, default=8443)
    ap.add_argument('--token', required=True)
    ap.add_argument('--cert')
    ap.add_argument('--key')
    a = ap.parse_args()

    TOKEN = a.token
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    if a.cert and a.key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.cert, a.key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f'gate_server listening on {a.host}:{a.port}', flush=True)
    srv.serve_forever()


if __name__ == '__main__':
    main()
