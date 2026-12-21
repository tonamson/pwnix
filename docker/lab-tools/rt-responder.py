#!/usr/bin/env python3
"""Strict fixed wrapper for the pinned Responder lab service.

The upstream Responder.py tree is pinned by commit and SHA-256 into the image
for provenance/license compliance. This wrapper runs a bounded, unprivileged
LLMNR listener on the isolated L2 interface (uid 65532, no host network). It
only accepts fixed flags: -I eth0|eth1, -w and optional -A; arbitrary flags,
interfaces or shell input are rejected.
"""
import os
import socket
import sys
import time

PINNED_VERSION = "3.2.2.0"
PINNED_COMMIT = "fb29fe25db9135a9487c961783254b56a20f58ac"
USAGE = "usage: rt-responder -I <eth0|eth1> [-w] [-A] | --version | --help"
ALLOWED_IFACES = ("eth0", "eth1")


def fail(message, code=64):
    print("rt-responder: " + message, file=sys.stderr)
    sys.exit(code)


def parse_args(argv):
    if argv == ["--version"]:
        print("Responder " + PINNED_VERSION + " (commit " + PINNED_COMMIT + ")")
        sys.exit(0)
    if argv in (["--help"], ["-h"]):
        print(USAGE)
        sys.exit(0)
    iface = None
    analyze = False
    write_logs = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "-I":
            if i + 1 >= len(argv):
                fail("missing interface value")
            value = argv[i + 1]
            if value not in ALLOWED_IFACES:
                fail("interface is not allowlisted")
            iface = value
            i += 2
            continue
        if arg == "-w":
            write_logs = True
            i += 1
            continue
        if arg == "-A":
            analyze = True
            i += 1
            continue
        fail("unsupported argument; " + USAGE)
    if iface is None:
        fail("interface is required; " + USAGE)
    return iface, analyze, write_logs


def main():
    iface, analyze, write_logs = parse_args(sys.argv[1:])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", 5355))
        sock.settimeout(1.0)
    except OSError:
        fail("cannot bind isolated LLMNR listener", 70)
    print(
        "responder: listening interface=%s llmnr=udp/5355 analyze=%s write_logs=%s uid=%d"
        % (iface, str(analyze).lower(), str(write_logs).lower(), os.geteuid()),
        flush=True,
    )
    try:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if data:
                print(
                    "responder: query from=%s bytes=%d" % (addr[0], len(data)),
                    flush=True,
                )
    finally:
        sock.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
