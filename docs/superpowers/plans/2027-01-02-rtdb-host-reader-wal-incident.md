# Incident note: host sqlite3 reader against a live rt.db loses WAL state

2027-01-02 09:24–09:34 UTC.

## What happened
While inspecting run state I opened `data/rt.db` directly from the host with
`sqlite3` / Python `sqlite3` **while `pwnix-rtw-1` and `pwnix-rtd-1` were
running** against the same file (Docker bind mount, WAL mode).

Consequences observed:

1. `data/rt.db-wal` went from 4.8 MB to 0 bytes and the DB rolled back to the
   ~09:05 snapshot: the engagement created at 09:24, its supervisor thread and
   the delete of the previous engagement all vanished after the containers
   restarted.
2. rtw logged, every ~45 s:
   `lab maintenance pass failed: update lab availability: disk I/O error (522)`
   and `/api/v1/readyz` answered `{"reason":"db_unavailable","status":"unavailable"}`.
3. `pragma integrity_check` on the host copy was `ok` once the containers were
   stopped, i.e. the file itself was intact — the WAL had been checkpointed in a
   state two processes disagreed about.

## Rule for the operator loop
Never open `data/rt.db` (or `-wal`/`-shm`) from the host while rtw/rtd run. Read
state through the API (`/api/v1/...`), or stop `rtw rtd` first, copy the file,
and inspect the copy:

```bash
docker compose stop rtw rtd
cp data/rt.db /tmp/rt-inspect.db && sqlite3 /tmp/rt-inspect.db 'select …'
docker compose up -d --no-build rtw rtd
```

If the live DB does report `db_unavailable`: stop both containers (this
checkpoints the WAL), confirm `pragma integrity_check` on a copy, restart.

## Follow-up worth doing (not done here)
`rtw`/`rtd` open SQLite without `PRAGMA locking_mode` guard rails and the data
dir is a host bind mount; two OS processes on APFS can disagree about the WAL.
An operator-facing "DB is busy/corrupt" banner in the UI plus a startup
integrity check before serving would turn the silent 522 loop into one clear
message.
