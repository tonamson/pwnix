# V4 Platform Lab Guide — Mobile, Desktop, MITM, Game/IAP and XenForo

This guide is the operator entry point for the Pwnix V4 platform workstream
(`docs/superpowers/specs/2026-12-19-pwnix-mobile-desktop-game-iap-addendum.md`,
plan `docs/superpowers/plans/2026-12-19-pwnix-mobile-desktop-game-iap-rea.md`).
It covers the pinned REA static tier, the optional dynamic tiers, platform lab
profiles, approvals/capability skips, Docker Compose profiles and commands,
live-gate skip behaviour, cleanup and evidence boundaries.

Related guides:

- [Evidence capture and authorized target evidence](evidence-capture.md)
- [Game/IAP lab fixture](iap-lab.md)
- [V4 Task 1 baseline contract and reconciliation matrix](../superpowers/reports/2026-12-19-pwnix-v4-baseline-contract.md)
- [V4 acceptance evidence](../superpowers/reports/2026-12-19-pwnix-v4-acceptance.md)

## 1. What works without a device or emulator

The baseline tier is server/API-first and always available when its pins,
capabilities, scope and (where required) approvals are valid:

1. Upload an owner-authorized app artifact (APK/AAB, IPA, Electron ASAR/zip,
   native ELF/Mach-O/PE, game/IAP fixture bundle) through
   `POST /api/v1/app-artifacts` (multipart, max 2 GiB). Bytes are hashed,
   type-detected, stored as untrusted artifacts and never executed.
2. Run static analysis through the pinned REA adapter
   (`rea-agents@7.1.0`, Node `24.22.1`, image `pwnix-tools-rea:local`).
   REA validates the version, Node runtime, npm integrity
   (`sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg==`)
   and recorded image digest before any analysis. `latest`, empty, mismatched or
   unverified pins fail closed (`rea_version_unverified`,
   `rea_node_unsupported`, `rea_integrity_mismatch`,
   `rea_provider_unavailable`). There is no host REA binary, host MCP server
   or host PATH fallback.
3. Import bounded, untrusted evidence (8 MiB normalized JSON, 5,000 facts,
   depth 64, 256 keys/object, 4 KiB/string, 1,024 limitations). Raw target
   proof found by REA is captured through the encrypted evidence pipeline
   (e.g. keys, tokens, flags) and its summary is redacted; the model sees a
   nonce-wrapped, data-only envelope. Prompt-injection markers are rejected
   with `prompt_injection_blocked`.
4. Replay server/API business logic against the owner-provided IAP fixture and
   record server-side ledger proof (see `docs/guides/iap-lab.md`).
5. Capture/verify target evidence, record impact proofs and use the V3
   campaign coverage/convergence, trigger and Telegram summary systems.

Optional dynamic tiers are lazy: no worker start-up pulls or builds Android,
Frida, desktop, MITM or lab images. First authorized use triggers a per-image
verification/capability registration, and an unavailable tier is an explicit
`capability_skip`, never a fabricated pass.

## 2. Dedicated `rea_analyst` role

`rea_analyst` is registered by V3 and consumed unchanged by V4 (role constant,
`ValidWorkerRole`, planner enum, model routing and embedded skill composition).
V4 adds only adapter/evidence doctrine to
`internal/agents/skills/rea_analyst.md`. The role's allowed tools are
`rea_analyze_artifact`, `rea_query_evidence` and `app_capability_status` plus
read-only artifact/evidence queries. It cannot call exploit, shell, payment,
live-target or evidence-capture tools; it never promotes a finding or verifies
a goal. Capture is performed by `exploit`/`verifier` under approval and the
analyst receives evidence IDs and masked previews only.

## 3. Canonical capabilities and provider/license rules

`internal/platform` owns the canonical capability contract. The registry has
10 names (persisted in `capability_registry`):

| Capability | Meaning | Unavailable error |
|---|---|---|
| `rea_provider` | Pinned REA adapter/runtime ready | `rea_provider_unavailable` |
| `android_device` | Authorized external ADB device/emulator | `android_device_unavailable` |
| `android_emulator` | Authorized Linux KVM/redroid/emulator lab | `android_emulator_unavailable` |
| `frida_instrument` | Pinned Frida scripts/client available | `frida_unavailable` |
| `ui_automation` | Fixed-flow Appium/uiautomator2/Maestro lab | `ui_automation_unavailable` |
| `desktop_lab` | Electron/CEF CDP / native lab available | `desktop_lab_unavailable` |
| `lab_replay` | V3 lab replay runtime + fixture available | `lab_replay_unavailable` |
| `mitm_proxy` | Pinned mitmproxy lab proxy available | `mitm_proxy_unavailable` |
| `ios_device` | Authorized iOS host/device lab available | `ios_device_unavailable` |
| `iap_fixture` | Owner mock game/IAP fixture available | `iap_fixture_unavailable` |

Statuses are exactly `available`, `unavailable`, `license_gated`, `unverified`
or `skipped`. Rules enforced in code/tests:

- An `available` row requires a probe hash and `verified_at`; an unverified or
  empty pin is never `available`.
- `unavailable`/`license_gated`/`skipped` require a human-readable reason.
- Missing rows fail closed with the capability-specific error code;
  unavailable probes fail with `capability_probe_failed`; non-available
  `license_gated` rows fail with `provider_license_unverified`;
  `unverified`/`skipped` rows fail with `capability_skip`.
- Invoking a tool/profile whose required capability is not `available` fails
  closed and emits `capability_skip`; it never silently falls back to host
  tooling, `latest`, a host MCP server or an unacknowledged commercial
  provider.
- Commercial providers (Hopper, IDA, JEB) are optional and license-gated. V4
  never bundles them, never uploads a license file and never reads a host
  license into a container. License acknowledgment is recorded per provider
  through `PUT /api/v1/settings/rea`; an unacknowledged commercial provider
  remains `license_gated`. The GET settings response exposes `providers`,
  `license_gated` rows, pins and `lab_limits`.
- Open-source licenses are recorded in each tool manifest (`license`,
  `license_note`) and in this guide: REA (MIT), JADX/JDK
  (Apache-2.0/GPL-2.0-with-Classpath-Exception), Ghidra (Apache-2.0),
  GNU binutils/objdump (GPL-3.0), Rizin (LGPL-3.0), `adb`/platform-tools
  (Apache-2.0), Frida (wxWindows/LGPL-2.1-or-later), tshark (GPL-2.0),
  Playwright/Chromium (BSD-3-Clause), mitmproxy (MIT), Appium/uiautomator2/
  Maestro (open-source as pinned in the mobile-lab image), `objection`
  (GPL-3.0, internal-only). The MITM manifest notes that transitive pip/apt
  dependencies are resolved from the pinned base image at build time and are
  not individually hash-pinned.

Settings tab `/settings/platforms` and the API expose the same statuses with
honest reasons; the UI never infers `available` from a filename or stale
cache.

## 4. Tool manifests and lazy images

V4 adds 11 tool manifests under `internal/toolcatalog/manifests/`:

| Manifest | Image | Required capabilities | Approval class |
|---|---|---|---|
| `apk_static` | `pwnix-android-tools:local` | `rea_provider` | `rea_static` |
| `ipa_static` | `pwnix-android-tools:local` | `rea_provider` | `rea_static` |
| `adb_action` | `pwnix-android-tools:local` | `android_device` | `mobile_dynamic` |
| `frida_action` | `pwnix-android-tools:local` | `android_device`, `frida_instrument` | `mobile_dynamic` |
| `objection_action` | `pwnix-android-tools:local` | `android_device`, `frida_instrument` | `mobile_dynamic` |
| `android_ui_action` | `pwnix-mobile-lab:local` | `android_device`, `ui_automation` | `mobile_dynamic` |
| `mitm_capture` | `pwnix-mitm:local` | `mitm_proxy` | `mitm_capture` |
| `electron_asar_inspect` | `pwnix-desktop-tools:local` | `rea_provider` | `rea_static` |
| `electron_cdp_probe` | `pwnix-desktop-tools:local` | `desktop_lab` | `desktop_dynamic` |
| `desktop_native_analyze` | `pwnix-tools-rea:local` | `rea_provider` | `rea_static` |
| `iap_server_replay` | `pwnix-lab-iap:local` | `iap_fixture` | `iap_replay` |

Each manifest carries `image`, `version`, `checksum` (SHA-256), `license`,
`license_note`, `network_mode`, `sandbox_limits`, `allowed_roles`,
`requires_approval`, `action_classes` (and `requires_capabilities`). Images are
registered lazily in `internal/sandbox` (`mobiletools.go`,
`desktoptools.go`, `reatools.go`, `mitmtools.go`/`mitmruntime.go`); worker
start-up never builds or pulls them. `POST /api/v1/settings/tool-profiles/{name}/verify`
performs a single on-demand build/pull/digest verification and records the
result (`declared → pulling → verified → available|unavailable|license_gated|skipped`).
An `available` profile requires a `sha256:` digest.

Notable adapter boundaries:

- Android actions are fixed argv allowlists (package info, bounded logcat,
  install/uninstall only the authorized test package, uiautomator dump,
  screenshot, file pull from allowlisted app sandbox paths). There is no
  arbitrary shell, device wipe or contacts/SMS/call-log collection except an
  explicitly approved target-evidence capture handled through
  `docs/guides/evidence-capture.md`. Frida runs only embedded, version-pinned,
  license-audited scripts by ID; arbitrary scripts are denied with
  `frida_script_denied`. Objection exposes fixed actions only.
- Desktop static inspection parses ASAR without executing Node/Electron/npm.
  CDP probing accepts loopback endpoints only. Native analysis dispatches to
  pinned REA/Ghidra/objdump/Rizin providers; Windows QEMU/Wine and macOS
  native limits are explicit capability rows and skip honestly when absent.
- MITM capture runs mitmproxy inside the isolated lab network with a
  per-engagement CA destroyed at cleanup. HTTP/1.1, HTTP/2, WebSocket frames
  and gRPC metadata are bounded and sanitized; out-of-scope hosts are denied
  before capture (`scope_denied`); operator secrets are redacted; target proof
  is retained only in the encrypted evidence store.
- IAP replay performs proof-only HTTP replay against the owner mock fixture;
  no real payment provider, charge, refund or money movement is supported.
- The XenForo-style web/APK fixture is owner-built and lab-only. Its admin bot
  is deterministic server-side **simulation** (`execution_mode=simulation`),
  not a real browser/WebView victim run; real victim browser execution fails
  closed with `capability_skip`. The Android WebView APK is static-only unless
  the opt-in Android SDK lane is built.

## 5. Platform lab profiles and chain orchestration

`internal/platformapp/profiles.go` declares lazy lab profiles (no pull at
init):

| Profile | Target kind | Image | Network | Required capability | Approval |
|---|---|---|---|---|---|
| `lab-android-emulator` | `mobile_android` | `pwnix-mobile-lab:local` | `lab-v4-android` | `android_emulator` | `mobile_dynamic` |
| `lab-android-device` | `mobile_android` | `pwnix-android-tools:local` | `lab-v4-android` | `android_device` | `mobile_dynamic` |
| `lab-ios-static` | `mobile_ios` | `pwnix-tools-rea:local` | none | `rea_provider` | `rea_static` |
| `lab-electron` | `desktop_electron` | `pwnix-desktop-tools:local` | `lab-v4-desktop` | `desktop_lab` | `desktop_dynamic` |
| `lab-windows-qemu` | `desktop_native` | `pwnix-qemu-runner:local` | `lab-v4-desktop` | `desktop_lab` | `desktop_dynamic` |
| `lab-linux-native` | `desktop_native` | `pwnix-desktop-tools:local` | `lab-v4-desktop` | `desktop_lab` | `desktop_dynamic` |
| `lab-game-iap` | `game_iap` | `pwnix-lab-iap:local` | `lab-v4-iap` | `iap_fixture` | `iap_replay` |
| `lab-xenforo` | `mobile_android` | `pwnix-lab-xenforo:local` | `lab-v4-xenforo` | `lab_replay` | `mobile_dynamic` |

There is no dedicated Compose service for the desktop profile yet;
`pwnix-desktop-tools:local` is built lazily by the sandbox manager, while
Windows QEMU/Wine reuse the existing runner profiles/services.

Platform labs reuse the V3 `campaign_labs` table, `campaign_lab_replay` job,
lab action routes and trigger notifier. A `PlatformLabSpec` (stored in
`campaign_labs.spec_json`) selects `kind` (`mobile|desktop|iap|xenforo`),
optional `target_id`, `app_artifact_id`, `profile`, `iap_fixture_id`, bounded
`steps` (`role: exploit|verifier`, allowlisted `tool`, `action`, `script_id`,
`flow_id`, `evidence_kind`, `expect`) and `required_goals` (V4 impact goal IDs).
There are no separate `platform_labs` action routes; use the V3 routes:

- `POST /api/v1/campaigns/{id}/labs` creates the lab spec.
- `POST /api/v1/campaigns/{id}/labs/{lab_id}/start|replay|stop` enqueues the
  shared V3 `campaign_lab_replay` job.

A chain is verified only when:

1. the engagement is active/authorized and every required capability probes
   `available` (otherwise the chain returns `capability_skip` with the exact
   reason and still runs cleanup);
2. at least one `exploit` step and one `verifier` step pass, in that order;
3. server-side proof values were captured as encrypted
   `SecretClassTargetEvidence` through the production evidence binder;
4. each required goal has a verified `impact_proofs` row backed by evidence of
   a goal-required kind and verified custody;
5. cleanup succeeds and is recorded in the cleanup attestation
   (`cleanup_status=succeeded`, event `platform_lab_cleanup`).

Live promotion is denied unless the lab chain is verified, the operator owner
confirmed, OPSEC plan/scope/approval/caps are valid and the one-shot
`live_promotion` approval matches; failures return `live_promotion_denied`.
V4 never signs, sweeps, transfers or moves mainnet assets (V5 owns crypto
impact proof).

## 6. Approvals, scope, permissions and capability skips

- All operator APIs require authentication. Scoped tokens are default-deny;
  `GET /api/v1/evidence/{id}/raw` additionally requires `evidence_raw:read`
  and `POST /api/v1/evidence/{id}/verify` requires `evidence:verify`. The
  primary operator token has full access.
- Dynamic/live actions are bound to an engagement, validated app artifact,
  scope rule/approved brief, unexpired approved approval, executor role,
  policy caps and cleanup. `ScopeCaptureBinder` binds approval class/tool,
  artifact ID, scope ref and capture source; mismatched artifacts, scope or
  approvals fail closed with `target_evidence_scope_denied` /
  `approval_required` / `scope_denied`.
- Approval classes: `rea_static` (medium), `mobile_dynamic` (high),
  `frida_instrument` (high), `mitm_capture` (high), `desktop_dynamic` (high),
  `iap_replay` (medium/high by action), `live_promotion` (critical, step-up),
  `evidence_purge` (high; documented policy/approval class only — no purge API
  route or approval binding is wired yet).
- Missing capability is always an explicit `capability_skip` with the exact
  provider/status/reason, visible in API, UI, coverage, events and reports.
  Screenshots/client claims never satisfy a platform impact goal
  (`evidence_proof_required`).

## 7. Docker Compose profiles and common commands

Compose profiles are opt-in and isolated. Nothing in this section is required
for the static/API baseline tier.

| Profile | Service(s) | Notes |
|---|---|---|
| unprofiled (default) | `dind`, `rtd`, `rtw` | Default services selected with no profile (`docker compose config --services` lists these three). `rtw` is attached to `control`, `dind-net`, and `lab-v4-iap` (not `lab-v4-xenforo`); `rtd` is on `control`; `dind` is on `dind-net` and `lab-net`. |
| `dev` | `gotool`, `web` | Go tests/CLI and web shell. `gotool` is attached to `control`, `lab-v4-iap`, and `lab-v4-xenforo` (can reach both lab fixtures over internal networks); `web` is on `control`. |
| `dind` | `gotool-dind` | Real Docker-in-Docker test runner on `control` and `dind-net` (reaches `tcp://dind:2375`); the unprofiled `dind` service provides the daemon. |
| `lab-v4-android` | `mobile-lab` | Internal-only network, no host ports, read-only, no privileged mode, no device passthrough |
| `lab-v4-iap` | `lab-iap` | Loopback-only publish `127.0.0.1:${PWNIX_IAP_HOST_PORT:-18090}:8080`; internal network disables masquerade; no real payment provider |
| `lab-v4-xenforo` | `lab-xenforo` | Internal-only `lab-v4-xenforo` network with **no** published host ports; intentionally vulnerable lab fixture |
| `lab-v4-xenforo-apk` | `lab-xenforo-apk` | Build-only Android WebView fixture; `PWNIX_V4_ANDROID_LIVE=1` opts into the Android SDK lane |

Network attachment summary: `gotool` (`dev`) joins `control`, `lab-v4-iap`,
and `lab-v4-xenforo`; `rtw` (unprofiled default) joins `control`, `dind-net`,
and `lab-v4-iap` only. `gotool-dind` (`dind`) joins `control` and `dind-net`.

Run from the repository root. Worktrees use their own Compose project name
(derived from the directory); do not reuse the main stack's `pwnix` project.

```sh
# Compose validation
docker compose config --services
docker compose --profile lab-v4-iap --profile lab-v4-xenforo config >/dev/null

# Go gates (full suite)
docker compose run --rm gotool sh -c \
  'go test -p 1 ./... -count=1 && go vet ./... && go build ./... && test -z "$(gofmt -l .)"'

# IAP fixture live check
docker compose --profile lab-v4-iap up -d lab-iap
docker compose run --rm --env PWNIX_V4_IAP_LIVE=1 gotool \
  go test ./internal/iaplab -run TestIAPLive -count=1

# XenForo fixture live check (internal network only)
docker compose --profile lab-v4-xenforo up -d --wait lab-xenforo
docker compose --profile dev --profile lab-v4-xenforo run --rm \
  --env PWNIX_V4_LIVE=1 gotool go test ./internal/labfixtures \
  -run TestXenForoLive -count=1 -v

# XenForo Android SDK/APK lane (opt-in)
PWNIX_V4_ANDROID_LIVE=1 docker compose --profile lab-v4-xenforo-apk build lab-xenforo-apk
PWNIX_V4_ANDROID_LIVE=1 go test ./internal/labfixtures \
  -run TestXenForoAndroidLive -count=1

# REA image build/doctor/static smoke in real dind (opt-in)
docker compose --profile dind up -d dind
docker compose --profile dind run --rm gotool-dind sh -c \
  'PWNIX_V4_LIVE=1 go test ./internal/sandbox -run TestREAImageLive -count=1'
```

Clean up lab services after use:

```sh
docker compose --profile lab-v4-iap down --remove-orphans
docker compose --profile lab-v4-xenforo down --remove-orphans
```

Platform lab chains also perform automatic cleanup attestation through the
platform lab cleaner (containers, volumes, networks, fixture state, per-session
CA) and emit `platform_lab_cleanup`. A cleanup failure fails the chain and is
never silent.

## 8. Live gates and truthful skips

All live checks are opt-in environment gates. With a gate unset, or when a
gate is enabled but its required fixture/device/license is unavailable, the
test **skips** with an exact reason and exits 0; it never reports a pass. The
same behaviour is asserted by `TestV4LiveGateSkipHonest`
(`internal/e2e/v4_e2e_test.go`).

| Gate | Test | Required environment / fixture | True skip example |
|---|---|---|---|
| `PWNIX_V4_LIVE=1` | `TestREAImageLive` (`internal/sandbox`) | Real dind reachable, pinned image build/digest/provenance | `PWNIX_V4_LIVE is not set; live REA image build/smoke skipped ...`; with dind unreachable: `PWNIX_V4_LIVE=1 but dind is unavailable: ...` |
| `PWNIX_V4_LIVE=1` | `TestXenForoLive` (`internal/labfixtures`) | `lab-xenforo` on internal network or explicit lab-only `PWNIX_XENFORO_URL` | `PWNIX_V4_LIVE not set: live lab-xenforo fixture check skipped`; unreachable: `lab-xenforo live fixture unreachable ...` |
| `PWNIX_V4_ANDROID_LIVE=1` | `TestXenForoAndroidLive` (`internal/labfixtures`) | Built WebView fixture APK (`PWNIX_XENFORO_APK_PATH` or image/build output) | `PWNIX_V4_ANDROID_LIVE not set: Android SDK live APK lane skipped`; unbuilt: `Android SDK lane unavailable: WebView APK not built ...` |
| `PWNIX_V4_ANDROID_LIVE=1` | `TestAndroidLiveSmoke` (`internal/mobiletools`) | `PWNIX_V4_ANDROID_ENDPOINT`, `PWNIX_V4_ANDROID_SERIAL`, `PWNIX_V4_ANDROID_PACKAGE`, pinned adb binary and reachable authorized device | `PWNIX_V4_ANDROID_LIVE is not set; live Android device smoke skipped ...`; missing env/binary/device: explicit skip naming the missing item |
| `PWNIX_V4_DESKTOP_LIVE=1` | `TestDesktopLiveFixture` (`internal/desktoptools`) | `PWNIX_V4_DESKTOP_CDP_ENDPOINT` (loopback), optional `PWNIX_V4_DESKTOP_CDP_TARGET` | `PWNIX_V4_DESKTOP_LIVE is not set; live desktop fixture skipped ...`; gate on without endpoint: `PWNIX_V4_DESKTOP_LIVE=1 but PWNIX_V4_DESKTOP_CDP_ENDPOINT is not configured; no live desktop fixture environment available` |
| `PWNIX_V4_MITM_LIVE=1` | `TestMITMLiveFixture` (`internal/mitm`) | `PWNIX_V4_MITM_FIXTURE_HAR` from a running mitmproxy lab fixture | `PWNIX_V4_MITM_LIVE not set (live lab-v4-xenforo MITM fixture not running)`; gate on without HAR: `PWNIX_V4_MITM_LIVE=1 but PWNIX_V4_MITM_FIXTURE_HAR is not set ...` |
| `PWNIX_V4_IAP_LIVE=1` | `TestIAPLive` (`internal/iaplab`) | Reachable `lab-iap` (`http://lab-iap:8080` inside Compose or loopback `127.0.0.1:18090`/`PWNIX_V4_IAP_URL`) | `PWNIX_V4_IAP_LIVE=1 is not set; live lab-iap fixture was not requested`; unreachable: `PWNIX_V4_IAP_LIVE=1 but no live lab-iap fixture is reachable (...)` |

Environment limits to expect and report honestly:

- **Android emulator/device:** macOS Docker Desktop normally cannot run a
  hardware-accelerated Linux KVM/redroid emulator; internal-only `mobile-lab`
  has no privileged mode or device passthrough by default. Without an
  operator-authorized external ADB endpoint the honest outcome is a
  `capability_skip`/`android_device_unavailable`.
- **iOS dynamic:** macOS + Xcode + authorized device only; on Linux/CI the
  honest outcome is `ios_device_unavailable`/`capability_skip`.
- **Desktop:** Windows QEMU/Wine and macOS native are host-bound; without a
  verified lab/endpoint the result is `desktop_lab_unavailable` /
  `qemu_unavailable` / `wine_unavailable` / `capability_skip`.
- **XenForo:** the admin bot is simulation only; real browser/WebView execution
  is not provided by the fixture. The Android SDK lane is skipped by default.
- **IAP:** promo codes and refunds are intentionally not modeled by the
  fixture; only owner mock purchase/receipt/grant flows and the listed
  vulnerability classes are exercised. No real payment provider is contacted.

## 9. Cleanup and evidence boundary

- Cleanup is part of the platform chain contract: containers, anonymous
  volumes, runtime-created networks, fixture state and per-engagement CA are
  removed; cleanup success/failure is persisted in the lab runtime state and
  emitted as `platform_lab_cleanup`. Cleanup failures fail the chain.
- Target evidence captured by REA/static analysis, MITM handoff, IAP replay,
  XenForo capture or platform steps is `SecretClassTargetEvidence` retained
  raw (encrypted) with provenance, hashes, custody and audit. See
  [evidence-capture.md](evidence-capture.md).
- `SecretClassOperator`, `SecretClassLabSeed` and unrelated third-party values
  are never captured as target evidence. Telegram stays summary-only; report
  non-evidence text remains redacted; only report appendices include raw target
  proof under the scoped exemption.
- No screenshots, client claims or self-reported balances prove a goal; every
  V4 impact goal requires verified target evidence and an independent verifier
  pass (`evidence_proof_required`).

## 10. M10/M11 reconciliation and current limitations

- V4 owns the canonical `platform_targets`, `mobile_devices`,
  `mobile_app_authorizations`, `capability_registry`, `tool_profiles`,
  `target_evidence`, `evidence_access_log`, `impact_proofs`, `iap_*` tables,
  the V4 manifests above and the `internal/{platform,platformapp,reaadapter,
  evidence,mobiletools,desktoptools,mitm,iaplab,labfixtures}` packages. M10 and
  M11 must consume these contracts rather than recreate them; M10 mobile
  workstream/lab rules and M11 Tor/flag consumers are recorded in the Task 1
  baseline report and asserted by `TestV4M10M11Reconciliation`.
- V4 adds no second campaign/coverage/lab/notifier/skill system; the V3
  `campaign_*` tables and `campaign_lab_replay` job remain canonical.
- Task 1 baseline gaps remain truthful: V3 Tasks 9–13 (campaign API routes/UI/
  Playwright/review job/docs) are not part of V4 and were not invented by V4;
  V4 registers only its spec §13.1 routes additively.
- Live provider/image/device/browser checks are opt-in and were not claimed
  unless actually run; record exact skip reasons from §8. The full acceptance
  evidence, including task commits, migration mapping, exact gate results and
  residuals, is in the [V4 acceptance report](../superpowers/reports/2026-12-19-pwnix-v4-acceptance.md).
