#!/usr/bin/env python3
"""Strict fixed wrapper for the pinned Responder lab service.

The real upstream Responder.py tree (pinned commit
fb29fe25db9135a9487c961783254b56a20f58ac) is shipped unmodified in
/opt/responder. This wrapper only accepts the allowlisted -I eth0|eth1,
-w and -A flags (or --version / --help, delegated to upstream), copies
the read-only upstream tree into the writable /work volume so non-root logs
and the SQLite capture DB live there, and executes the actual upstream
Responder.py. No synthetic listeners or hash output are emitted.
"""
import json
import os
import shutil
import signal
import sys

PINNED_COMMIT = "fb29fe25db9135a9487c961783254b56a20f58ac"
RESPONDER_ROOT = "/opt/responder"
WORK_ROOT = "/work/.responder"
STATE_PATH = "/work/.responder-state.json"
USAGE = "usage: rt-responder -I <eth0|eth1> [-w] [-A] | --status | --version | --help"
ALLOWED_IFACES = ("eth0", "eth1")


def fail(message, code=64):
    print("rt-responder: " + message, file=sys.stderr)
    sys.exit(code)


def parse_args(argv):
    if argv == ["--version"]:
        return ("delegate", ["--version"])
    if argv in (["--help"], ["-h"]):
        return ("delegate", ["--help"])
    if argv == ["--status"]:
        return ("status", [])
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
            if iface is not None:
                fail("duplicate interface")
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
    return ("run", [iface, analyze, write_logs])


PROC_ROOT = "/proc"
PID1_CMDLINE_MARKERS = ("rt-responder", "Responder.py", "runpy.run_path", "/opt/responder")


def read_proc_cmdline(pid):
    try:
        with open(os.path.join(PROC_ROOT, str(pid), "cmdline"), "rb") as handle:
            raw = handle.read()
    except OSError:
        return ""
    return raw.replace(b"\x00", b" ").decode("utf-8", "replace")


def pid_alive(pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if pid == 1:
        # Container main process may be PID 1 (rt-responder execs Python +
        # upstream Responder.py). Validate /proc/1/cmdline identity instead of
        # treating PID 1 as permanently dead; arbitrary PID 1 in a foreign
        # namespace does not match.
        cmdline = read_proc_cmdline(1)
        return any(marker in cmdline for marker in PID1_CMDLINE_MARKERS)
    try:
        os.kill(pid, 0)
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def read_state():
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as handle:
            state = json.load(handle)
    except Exception:
        return None
    if not isinstance(state, dict):
        return None
    if not pid_alive(state.get("pid")):
        return None
    return state


def status_payload():
    state = read_state()
    if state is None:
        return {"status": "stopped"}
    return {
        "status": "running",
        "pid": state.get("pid"),
        "interface": state.get("interface"),
        "analyze": bool(state.get("analyze")),
        "write_logs": bool(state.get("write_logs")),
    }


def prepare_responder_tree():
    upstream = os.path.join(RESPONDER_ROOT, "Responder.py")
    if not os.path.isfile(upstream):
        fail("pinned upstream Responder.py is absent", 70)
    os.makedirs(WORK_ROOT, exist_ok=True)
    for entry in os.listdir(RESPONDER_ROOT):
        if entry in ("logs", "Responder.db"):
            continue
        src = os.path.join(RESPONDER_ROOT, entry)
        dst = os.path.join(WORK_ROOT, entry)
        if os.path.isdir(src):
            shutil.copytree(src, dst, dirs_exist_ok=True)
        else:
            shutil.copy2(src, dst)
    os.makedirs(os.path.join(WORK_ROOT, "logs"), exist_ok=True)
    try:
        os.chmod(os.path.join(WORK_ROOT, "logs"), 0o700)
    except OSError:
        pass
    return os.path.join(WORK_ROOT, "Responder.py")


def write_state(iface, analyze, write_logs):
    tmp = STATE_PATH + ".tmp"
    payload = {
        "pid": os.getpid(),
        "interface": iface,
        "analyze": analyze,
        "write_logs": write_logs,
        "commit": PINNED_COMMIT,
        "responder_path": os.path.join(WORK_ROOT, "Responder.py"),
    }
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, separators=(",", ":"))
    os.replace(tmp, STATE_PATH)
    try:
        os.chmod(STATE_PATH, 0o600)
    except OSError:
        pass


def build_upstream_argv(iface, analyze, write_logs):
    argv = ["-I", iface]
    if write_logs:
        argv.append("-w")
    if analyze:
        argv.append("-A")
    return argv


def delegate_upstream(args):
    upstream = os.path.join(RESPONDER_ROOT, "Responder.py")
    if not os.path.isfile(upstream):
        fail("pinned upstream Responder.py is absent", 70)
    os.execv(sys.executable, [sys.executable, upstream] + list(args))


def launch(iface, analyze, write_logs):
    responder_py = prepare_responder_tree()
    write_state(iface, analyze, write_logs)
    upstream_args = build_upstream_argv(iface, analyze, write_logs)
    # Run the unmodified upstream Responder.py inside the writable copy. The
    # container is already non-root with dropped capabilities; Responder's
    # import-time root check exists because upstream assumes it binds low
    # ports on a host, so the launcher presents euid=0 solely to that check.
    launcher = (
        "import os, runpy, sys\n"
        "os.geteuid = lambda: 0\n"
        "script = sys.argv[1]\n"
        "sys.argv = [script] + sys.argv[2:]\n"
        "runpy.run_path(script, run_name='__main__')\n"
    )
    os.execv(sys.executable, [sys.executable, "-c", launcher, responder_py] + upstream_args)


def main():
    mode, parsed = parse_args(sys.argv[1:])
    if mode == "delegate":
        delegate_upstream(parsed)
        return
    if mode == "status":
        payload = status_payload()
        print(json.dumps(payload, separators=(",", ":")))
        sys.exit(0 if payload.get("status") == "running" else 3)
    iface, analyze, write_logs = parsed
    launch(iface, analyze, write_logs)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
