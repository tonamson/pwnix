# Command guard rules in the database

## Intent
Owner adds, edits, disables and deletes dangerous-command rules on
`settings/command-guard` without code changes or rebuilds. The shipped list is
much larger and protects both the pentester's machines and the victim.

## Approaches
- **A (chosen):** word-based rules live in SQLite; the few that need real logic
  stay in code and show as locked rows.
- B: everything as regex in the database. Rejected: `rm -rf` and `curl | sh`
  are easy to bypass in regex, and one typo opens or closes everything.

## Design
- Migration `00044`: `command_rules(id, kind, pattern, category, scope,
  description, enabled, created_at, updated_at)`, seeded with the list below.
- `kind`: `command` (name plus arguments, any order), `prefix`, `contains`.
- `category`: `destructive` (hard block) or `persistence` (needs approval).
- `scope`: `local` = tools that run on our hosts (today's behaviour);
  `all` = also payloads sent to the target. **New:** today nothing sent to the
  target is checked.
- For `all`, the gate also checks the URL-decoded form.
- API: list, create, update, delete; logged-in user only, changes audited.
- `pwnixd` and `pwnixw` both read the rules and pick up changes without restart.
  If the rules cannot be read, keep the last loaded set; never run with none.
- Seeded rows can be disabled or deleted like any other.
- `PWNIX_EXTRA_DESTRUCTIVE_PATTERNS` keeps working.
- Locked in code: `rm -rf` flag forms, `remove-item -recurse`, `del /`,
  `cipher /w`, `vssadmin delete`, `reg` rules, `schtasks /create`, fetch piped
  into a shell, `eval`.

## Added to the seed list
Scope `all` (harms the victim):
`drop database|table|schema|view|user`, `truncate table`, `alter table ... drop`,
`delete from` without `where`, `update ... set` without `where`,
`xp_cmdshell`, `shutdown --` / `shutdown with nowait` (SQL), `flushall`,
`flushdb`, `dropDatabase(`, `deleteMany({})`, `rm -rf`, `mkfs`,
`> /dev/sd*`, fork bomb.

The two "without `where`" rows need logic and are locked in code.

Scope `local`:
- Disk: `mkswap`, `swapoff`, `losetup -d`, `dmsetup remove`, `mdadm --zero-superblock`.
- Files: `rm -r`, `unlink` of system paths, `mv ... /dev/null`, `chattr +i`.
- Processes and services: `pkill -9`, `killall -9`, `systemctl stop|disable|mask`, `service ... stop`.
- Network (can lock us out): `ip link delete`, `ifconfig ... down`, `route del`.
- Anti-forensics: `journalctl --vacuum-time`, `auditctl -D`, `setenforce 0`.
- Ransomware-like: `wbadmin delete`, `wmic shadowcopy delete`, `gpg --batch -c`, `openssl enc`.
- Containers and cloud: `kubectl drain`, `docker compose down -v`, `aws iam delete-user`, `az vm delete`.
- Packages: `apt-get purge`, `yum remove`, `apk del`.
- Publishing: `npm publish`, `git branch -D`, `git filter-branch`.

## Non-goals
Catching every obfuscation. This is a static safety net, not a sandbox;
network egress rules (`rtnet`) remain the containment layer.

## Left to the builder
Table layout in the UI, API paths, reload mechanism.
