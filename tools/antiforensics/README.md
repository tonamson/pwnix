# Host Anti-Forensics & Reconnect Gate

Post-exploitation cleanup and detection-evasion toolkit for authorized
engagements: prove a host was touched, then leave nothing behind that a
defender's first triage pass would find. All scripts, comments and messages
are English-only. The step-by-step operator playbook is in
[`GUIDE.vi.md`](GUIDE.vi.md) (Vietnamese).

## Layout

| file | platform | purpose |
|---|---|---|
| `af.py` | Linux (root) | inventory / scrub logs, wtmp, lastlog, btmp, auditd, histories, journal; timestomp; fixdir; rootkit install; harden |
| `libhide.c` | Linux | LD_PRELOAD hider: hides files/paths/processes from readdir, stat, open, access, readlink, unlink |
| `af.ps1` | Windows (admin) | event log purge/shrink, audit + PSP logging off, user artifacts, prefetch, USN, VSS, Amcache, WMI/task/COM persistence, AMSI/ETW patch |
| `gate/gate_listen.sh` | Linux | on-demand socat shell listener (no systemd) |
| `gate/gate-socket.socket` + `gate/gate-socket.service` | Linux | socket-activated shell: no process until a client connects |
| `gate/gate_beacon.sh` + `gate-beacon.service` + `gate-beacon.timer` | Linux | outbound beacon gate: polls a control endpoint, runs one task, posts the output |
| `gate/gate_server.py` | operator | minimal control endpoint for the beacon (task queue + result slot) |
| `gate/open_gate.sh` / `gate/close_gate.sh` | Linux | install + arm / stop + remove the socket gate in one command |
| `gate/reconnect.sh` | operator | tries the gates in order and lands an interactive session |

## Order of operations

1. **pre-stage** (before the operation) — `af.py harden`, install `libhide.so`,
   plant persistence and the gate.
2. **operate** — keep one-shot commands; no interactive shell if avoidable.
3. **persistence** — SSH key and/or gate (see `GUIDE.vi.md` §4).
4. **verify from outside** — the key/gate must work before cleanup.
5. **scrub** — files -> timestamps -> wtmp/lastlog/btmp -> auth/syslog ->
   audit -> journal -> histories.
6. **verify** — `af.py inventory -m <marker>` must come back at zero.
   Do not touch the host again after that; every touch writes a new record.

`af.py scrub` and `af.py journal` accept `--dry` to preview what would drop.

## Quick start (Linux)

```bash
sudo apt-get install -y python3 build-essential e2fsprogs socat
make                                   # builds libhide.so

python3 af.py harden
python3 af.py rootkit install --so ./libhide.so \
    --hide systemd-networkd-helper --hide /var/lib/systemd/.keys

# ... operation ...

python3 af.py inventory -m '10.0.0.5' -m 'implant' --hours 24
python3 af.py scrub     -m '10.0.0.5' -m 'implant' --host '10.0.0.5' --dry
python3 af.py scrub     -m '10.0.0.5' -m 'implant' --host '10.0.0.5'
python3 af.py journal   -m '10.0.0.5' -m 'implant'
python3 af.py fixdir    /var/www/html/uploads
```

Do not pass `--user root` to `scrub` unless you mean it: `scrub` matches
`--user` OR `--host`, so it would drop every root login record including the
legitimate ones. Use `--host <ip>`.

Ubuntu notes (20.04 / 22.04 / 24.04) are in `GUIDE.vi.md` §7:
`auditctl` is absent on Desktop, `systemd-journal-remote` is a separate
package, `/var/log/journal` may be volatile, and glibc 2.31 (20.04) needs the
`__xstat` hooks that are already in `libhide.c`.

## Reconnect gates

Three ways back into the host, tried in this order by `gate/reconnect.sh`:

1. **SSH key** — hidden `authorized_keys` entry (`GUIDE.vi.md` §4.1).
2. **Socket gate** — `open_gate.sh` arms a systemd socket unit; no shell
   process exists until someone connects; connect with
   `socat - TCP:<host>:47821` (`GUIDE.vi.md` §4.2).
3. **Beacon gate** — outbound only; the host polls a control endpoint every
   60 s, runs one queued task and posts the output back. Use it when no
   inbound port can be opened (`GUIDE.vi.md` §4.3).

## Residual exposure

These cannot be scrubbed from the host and must be planned for: network
logs (NGFW/NDR/DNS/DHCP), DC and IdP events, EDR telemetry already shipped,
pagefile/hiberfil/swap and crash dumps, `$MFT`/`$LogFile` (USN reset does not
clear MFT records, `$SI` vs `$FN` mismatch after API timestomp), and the
behaviour of the cleanup itself (1102 on Windows, disabled `auditd`, changed
journal size, `/etc/ld.so.preload` presence).
