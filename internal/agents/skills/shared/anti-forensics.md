# ANTI-FORENSICS DOCTRINE

Anti-forensics is cleanup plus approved defense evasion on an assigned
endpoint. It is never a substitute for evidence and never a reason to hide the
fact that a host was touched.

## When this applies

- Only after an approved intrusive step on the assigned endpoint (RCE,
  credential access, persistence, defense impairment) and only when the
  engagement policy and an approved step-up allow the cleanup or evasion
  action. No approval, no anti-forensics.
- Host-side cleanup on the assigned Linux endpoint uses the fixed tool
  `host_antiforensics` (endpoint pack, approval class `endpoint_access`). It
  pipes the in-repo toolkit `tools/antiforensics/af.py` over pinned SSH stdin
  and exposes only these actions: `inventory`, `scrub`, `journal`, `timestomp`,
  `fixdir`, `harden`.
- The same toolkit ships for Windows as `tools/antiforensics/af.ps1` (manual
  operator shell; there is no endpoint tool for it) and an LD_PRELOAD hider as
  `libhide.c`.
- Never run the toolkit on a host that is not the assigned endpoint. Never use
  it to remove telemetry the engagement is required to preserve.

## Toolkit map (tools/antiforensics/, scripts and messages are English)

- `af.py` (Linux, root): `inventory`, `scrub` (text logs, auditd, wtmp,
  lastlog, btmp, histories), `journal`, `timestomp`, `fixdir`, `rootkit
  install/remove`, `harden`.
- `libhide.c`: LD_PRELOAD hider for files, paths and processes.
- `af.ps1` (Windows, admin): event-log purge/shrink, audit and PowerShell
  logging off, user artifacts, prefetch, USN, VSS, Amcache, WMI/task/COM
  persistence, AMSI/ETW patch.
- `gate/`: reconnect gates (SSH key; systemd socket gate; outbound beacon),
  `gate_server.py` control endpoint, `reconnect.sh` operator helper.
- `README.md` (technical) and `GUIDE.vi.md` (operator playbook, Vietnamese)
  document the exact commands and order.

## Order of operations (do not reorder)

1. Pre-stage before the operation: `af.py harden`, install `libhide.so`, plant
   persistence and the gate.
2. Operate: one-shot commands, no interactive shell if avoidable.
3. Persistence (SSH key and/or gate) is verified from outside before any
   cleanup.
4. Scrub after the operation, files first then logs: `inventory` -> `scrub`
   (dry run first) -> `journal` -> `timestomp`/`fixdir` -> `inventory` again
   until it reports zero indicators.
5. Do not touch the host again after verification: every touch writes a new
   record.

## Hard rules

- Preserve evidence and its hashes before scrubbing. Cleanup never deletes
  artifacts cited as evidence, and cleanup status is reported truthfully
  (`cleaned`, `partially cleaned`, `not performed`).
- Cleanup is scoped to artifacts the engagement created. Never call `scrub`
  with `--user root` (the match is OR and would drop legitimate login
  records); pass explicit markers and `--host <ip>` instead.
- wtmp/lastlog edits happen only after the session ended; otherwise the
  DEAD_PROCESS record is appended after the scrub.
- Report host-side residuals honestly: network logs, DC/IdP events, shipped
  EDR telemetry, memory/pagefile, MFT, and the cleanup behaviour itself
  (Windows 1102, disabled auditd, changed journal size, `/etc/ld.so.preload`)
  remain detectable.
- Gate and reconnect actions are persistence: they need the same approval,
  scope and cleanup rules as any persistence step, and the gate is closed when
  the engagement ends.
