# XenForo-style lab fixture (`lab-xenforo`)

Owner-built, lab-only forum fixture for Pwnix V4 Task 11. It is deliberately
vulnerable and is **not** a third-party target, real XenForo deployment or
real-user service. It never loads external hosts and makes no outbound
third-party network requests.

## Endpoints

- `GET /healthz`
- `POST /reset` (deterministic SQLite schema/seed reset)
- `GET|POST /login`, `POST /register`, `GET /session`
- `GET /forum/{id}`, `GET /thread/{id}`
- `POST /post`, `GET|POST /report`
- `GET /admin`, `GET|POST /admin/user/{id}`, `GET /admin/state`
- `POST /admin/bot/visit` (owner-controlled simulation trigger)

## Lab weaknesses exercised

- Stored XSS: `POST /post` persists raw HTML; `GET /thread/{id}` renders it
  unescaped.
- Predictable/fixated sessions: seeded `xfsess-<username>` tokens and
  caller-chosen `session` on `/login`.
- Admin takeover: reports and stored payloads drive admin state changes.

## Execution mode (simulation only)

`AdminBotVisit` is a **deterministic server-side simulation**: it parses
stored `<script>fetch(...)</script>` payloads and applies only allowlisted
relative `/admin` actions, recording every attempt with
`mode="simulation"`, `result="simulated"` or `blocked_*`, and actor
`admin_bot_simulation`. It is **not** a real browser/WebView victim execution
and must not be cited as browser execution proof. Real victim browser
execution is unavailable in this owner-built fixture and fails closed with
`capability_skip` (`RealAdminBotVisit`). See `XenForoManifest()` and
`MaskedProofSummary`.

## Isolation and isolated networks

Compose profile `lab-v4-xenforo` (service `lab-xenforo`) attaches the fixture
to:

- `lab-v4-xenforo` (internal-only; `gotool` joins this network so the gated
  live command can probe `http://lab-xenforo:8080`); and
- `lab-v4-xenforo-loopback` (bridge with IP masquerade disabled, used only
  for the loopback-published port `127.0.0.1:18091:8080`, because Docker
  suppresses published ports on `internal: true` networks).

No host mounts, no privileged mode, non-root read-only runtime, tmpfs SQLite
database, and no third-party egress. The Android WebView client fixture lives
in `docker/lab-xenforo-apk`.

## Evidence capture approval binding

Target evidence capture uses `CaptureSource="lab-xenforo"` and an approved
`tool: "platform_evidence_capture"` proposal with approval class
`mobile_dynamic` (matching `LabProfileXenForo.Approval`), `capture_source:
lab-xenforo`, `lab_profile: lab-xenforo`, and matching `artifact_id`/`scope_ref`.
The production `ScopeCaptureBinder` rejects `rea_static` or any other
mismatched class/tool/source for lab captures. Owner lab seed accounts
(`alice`/`bob`/`admin`) are deterministic fixture-only credentials; never
reuse them outside the isolated lab.
