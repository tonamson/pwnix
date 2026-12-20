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

## Isolation and internal-only network

Compose profile `lab-v4-xenforo` (service `lab-xenforo`) attaches the fixture
only to the `lab-v4-xenforo` network (`internal: true`). There is **no**
published host port, no loopback bridge and no extra network path, so the
fixture has no third-party egress path (not even via a loopback publish
bridge). `gotool` joins `lab-v4-xenforo` so the gated live test runs from the
internal network and probes `http://lab-xenforo:8080`:

```sh
docker compose --profile lab-v4-xenforo up -d --wait lab-xenforo
docker compose --profile dev --profile lab-v4-xenforo run --rm \
  --env PWNIX_V4_LIVE=1 gotool go test ./internal/labfixtures -run TestXenForoLive -count=1 -v
```

Host Go has no published loopback port to reach `http://127.0.0.1:18091`; it
honestly skips unless an operator supplies an explicit `PWNIX_XENFORO_URL`
reachable from that context. No host mounts, no privileged mode, non-root
read-only runtime, tmpfs SQLite database, and no third-party egress. The
Android WebView client fixture lives in `docker/lab-xenforo-apk`.

## Evidence capture approval binding

Target evidence capture uses `CaptureSource="lab-xenforo"` and an approved
`tool: "platform_evidence_capture"` proposal with approval class
`mobile_dynamic` (matching `LabProfileXenForo.Approval`), `capture_source:
lab-xenforo`, `lab_profile: lab-xenforo`, and matching `artifact_id`/`scope_ref`.
The production `ScopeCaptureBinder` rejects `rea_static` or any other
mismatched class/tool/source for lab captures. Owner lab seed accounts
(`alice`/`bob`/`admin`) are deterministic fixture-only credentials; never
reuse them outside the isolated lab.
