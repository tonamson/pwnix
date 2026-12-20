# Pwnix V4 — Mobile, Desktop, Game/IAP and Dedicated REA Agent Addendum

- Date: 2026-12-19
- Status: Proposed for operator review; implementation plan is `docs/superpowers/plans/2026-12-19-pwnix-v4-mobile-desktop-game-iap-rea.md`.
- Milestone: **V4 (phase C)**. Inserted after V3 completion and before V5/U3. Roadmap order is `M6 → M7 → U1 → U7 → U2 → V3 → V4(C mobile/desktop/game IAP/REA) → V5(D crypto impact proof) → U3 → U4 → U5 → U8 → U6 → Production Hardening → M8 → M9 → M10 → M11 → OWASP Lab Phase 2 → UI/UX Clean & Clear Overhaul`.
- Grounding: repo HEAD `320047c`; latest migration `00016_v2_resource_locks.sql`. V3 is committed as spec/plan and executes before V4; V4 is designed against the post-V3 contracts (`campaign_*`, coverage, `lab_replay`, trigger notifications, embedded skills). The V4 execution task re-checks every referenced symbol before code changes.
- Relationship to phase D: V4 covers mobile, desktop, game/IAP business-logic testing, the dedicated `rea_analyst` role and the REA adapter. V5 covers crypto/private-key/flag impact-proof depth (sweep, signing, transfer, mainnet-safe proof). V4 may **capture** private keys, seeds, keystores and flags as authorized evidence; V4 never signs, sweeps, transfers or moves mainnet assets.

## 1. Goal

Add a first-class, lazy, API-first platform workstream to the existing harness:

1. Reverse-engineer and analyze authorized mobile applications, desktop applications and game/IAP clients with a pinned REA provider inside an isolated adapter.
2. Run optional dynamic tiers only when the operator, engagement scope and capability probe allow them: Android emulator/device/ADB, Frida instrumentation, UI automation, MITM capture, desktop lab and V3 lab replay.
3. Prove real server-side/business impact (entitlement abuse, currency/item minting, player data breach, back-office takeover, server RCE, source/DB/env exfiltration, account takeover, privilege escalation) through persisted evidence, not screenshots or client-side claims.
4. Capture and retain **authorized target evidence** raw — including keys, seeds, keystores, flags, DB/source/env dumps, session tokens, private messages/data and crypto balances/transaction proof — under encryption, provenance, custody, access control, audit and retention, while operator secrets remain protected.
5. Reuse V3 campaign, coverage, approvals, scope, caps, lab replay, verifier and Telegram trigger systems. No parallel campaign, notifier, lab or coverage implementation.

## 2. Scope

### 2.1 In scope

- Authorized operator-supplied app artifacts: APK/AAB, IPA, Electron ASAR/app directory, native Windows/macOS/Linux binaries, game clients and game/IAP server fixtures.
- Static artifact analysis through REA and the pinned open-source provider stack: manifests, components, permissions, deeplinks, network security config, pinning, embedded secrets, native libraries, Unity IL2CPP metadata, Unreal/Flutter/WebView surfaces, protobuf descriptors, local databases/preferences/keystores.
- Server/API-first testing: HTTP, WebSocket, gRPC/protobuf, authentication/session/attestation/pinning behavior, replay and business logic.
- Mobile/IAP exploit classes: client-trusted balance/currency/entitlement, local save/PlayerPrefs/Keychain/Keystore tampering, fake/replayed IAP receipts, price/SKU/quantity tampering, grant-item/currency IDOR, race/double-spend/refund/promo abuse, other-player IDOR/account takeover, leaderboard/reward/state tampering, protocol/signing/deserialization/native bugs, Unity IL2CPP/Unreal/Flutter/WebView stored XSS, deeplink and exported components.
- Desktop exploit classes: Electron/CEF JavaScript, ASAR, IPC/preload, Node integration, updater, config, local DB, token and license handling; native Ghidra/Frida/objdump analysis; Windows QEMU/Wine and Linux/macOS lab boundaries.
- Lab-first replay for the above, with bounded live promotion after a verified lab chain and explicit operator confirmation.
- The dedicated `rea_analyst` worker role and the REA CLI/MCP adapter.
- Authorized target evidence capture and the scoped raw-evidence exemption contract.
- APIs, Settings/UI panels, EN/VI copy, metrics/events, migration, tests and documentation for all of the above.

### 2.2 Out of scope

- V5 crypto sweep, wallet signing, transfer, laundering or mainnet asset movement. V4 captures balances/transaction proof/keys as evidence only.
- Real payment provider calls, real app-store purchases, real charges, refunds or money movement. Only owner-provided payment sandbox/mock servers and test SKUs.
- Third-party applications, stores, accounts or targets outside the approved engagement scope.
- Developing, signing, distributing or delivering malicious APKs/IPAs; enterprise MDM abuse; device wipe/factory reset/uninstall without an explicit approved cleanup step.
- Real user devices, real user credentials, and contacts/SMS/call-log/audio/video/location collection, except when an authorized target-evidence capture for a stated impact is explicitly approved and handled through Section 7. Unrelated third-party data is always out of scope.
- Preloading emulator/device/Frida/desktop/REA catalogs at worker startup. All optional tooling is lazy and capability-gated.
- Adding lab target modes to M9/M10/M11. V4 labs are campaign-scoped fixtures, not new platform target modes.
- Duplicating M10 mobile packages/manifests/images or M11 Tor/flag systems. M10 and M11 consume V4 contracts (Section 17).

## 3. Position and dependencies

| Dependency | Contract consumed | V4 obligation |
|---|---|---|
| V3 campaign | `campaign_states`, briefs, plans, coverage items, labs, triggers, Supervisor tools | Extend coverage/goals/lab specs and trigger events; no new campaign service |
| V3 role skills | embedded `internal/agents/skills/*`, immutable core + shared doctrines + role skill | Add `rea_analyst` skill and adapter tools; no new skill loader |
| V3 `lab_replay` | lab spec, replay job, exploit/verifier chain gate | Add platform lab kinds and platform chain verifier; reuse job/handler |
| V3 triggers | notification queue and redacted Telegram delivery | Emit lab/live trigger events; never send raw target evidence to Telegram |
| U1 | approvals, policy v2, caps, vault, sessions, cleanup, canonical findings/PoC | All dynamic/live actions require approval, scope, caps, vault and cleanup |
| U2 | playbooks, TTP/KB, attack recorder conventions | Map mobile/desktop/IAP coverage to existing technique IDs where applicable |
| M6/M7 | sandbox manifests/images, dind, lab runner, QEMU/Wine adapters, OAST | Reuse images/runners; add lazy V4 images only |
| M11 | Tor egress, raw flag precedent, `FlagExemptor` pattern | V4 provides the canonical `SecretClass`/`EvidenceExemptor`; M11 adapts rather than duplicating |

V4 does not assume U3/U4/U5/U8 exist. Where a later contract is required (U4 report export, U8 Telegram channel), V4 uses the V3 interface and a fake in tests, then wires the real implementation when that milestone lands. No capability is reported as delivered before its real adapter exists.

## 4. Architecture

```
                       ┌────────────────────────────────────────────┐
                       │ Supervisor + Campaign Concierge (V3)        │
                       │ proposals only; operator API confirms       │
                       └───────────────┬────────────────────────────┘
                                       │ campaign/coverage/lab jobs
        ┌──────────────────────────────┼──────────────────────────────┐
        │                              │                              │
┌───────▼────────┐            ┌────────▼─────────┐          ┌─────────▼────────┐
│ rea_analyst    │            │ lab_replay       │          │ exploit/verifier │
│ role runtime   │            │ platform chain   │          │ server-side proof│
│ embedded skill │            │ replay + cleanup │          │ + evidence gate  │
└───────┬────────┘            └────────┬─────────┘          └─────────┬────────┘
        │ REA adapter                  │ tool profiles                 │ evidence capture
┌───────▼────────────────────────────────▼──────────────────────────────▼────────┐
│ internal/platform (capabilities, app artifacts/targets, platform lab profiles)  │
│ internal/reaadapter | internal/mobiletools | internal/desktoptools | internal/mitm│
│ internal/iaplab | internal/evidence (SecretClass, encrypted blobs, exemption)    │
└───────┬──────────────────────────────────────────────────────────────────────────┘
        │ lazy image pull/verify on first use; fail closed
┌───────▼──────────────────────────────────────────────────────────────────────────┐
│ dind / lab networks / QEMU / Wine / external ADB / macOS-bound adapters          │
│ REA 7.1.0 (Node 24.22.1), Android tools, Frida, mitmproxy, Playwright, Ghidra...   │
└───────────────────────────────────────────────────────────────────────────────────┘
```

### 4.1 Tiered/lazy, server/API-first

The baseline tier is always available and requires no device or emulator:

- REA static artifact analysis.
- HTTP/WebSocket/gRPC client and replay harness.
- MITM capture parsing/sanitization (the proxy process itself is a lazy tier).
- Evidence capture, redaction/exemption, impact-proof validation.

Optional tiers are pulled/verified **on demand**, never at worker startup:

| Tier | Capability | Adapter | Default status when host cannot support |
|---|---|---|---|
| T0 | `rea_provider` | isolated REA CLI/MCP | `unavailable` if image/pin fails; fail closed |
| T1 | `android_device` / `android_emulator` | external ADB or Linux KVM/redroid adapter | `unavailable` with reason on macOS/Docker Desktop; `capability_skip` |
| T2 | `frida_instrument` | Frida server/client inside authorized device/lab | `unavailable`/`license_gated` depending on provider |
| T3 | `ui_automation` | Appium/uiautomator2/Maestro fixed flows | `unavailable` if no device/driver |
| T4 | `desktop_lab` | Electron/CEF CDP, QEMU, Wine, macOS host adapter | `unavailable` for Windows QEMU/Wine on unsupported hosts; macOS only on macOS |
| T5 | `lab_replay` | V3 lab runtime + V4 platform profiles | `unavailable` when Docker/lab profile absent |
| T6 | `mitm_proxy` | mitmproxy/ZAP/tshark in lab network | `unavailable` when image/profile not verified |

Rules:

1. A capability probe returns `available`, `unavailable`, `license_gated`, `unverified` or `skipped`; the result is persisted in `capability_registry` with reason, probe command hash and timestamp.
2. Every tool profile records `image_ref`, immutable image digest, tool versions, licenses, required capabilities and verification time. An unverified or empty pin is `unverified`, never `available`.
3. A tool invocation whose required capability is not `available` fails closed with a typed error and emits `capability_skip`; it never silently falls back to host tooling, a host MCP server, `latest`, or a commercial provider without a license acknowledgment.
4. No preloading: `EnsureImages` never pulls/builts V4 optional images. The first authorized use triggers a per-image build/pull lock, digest verification and capability registration.
5. Commercial providers (Hopper, IDA, JEB) are optional and license-gated. V4 never bundles them, never uploads a license, never reads a host license file into a container and never requires them. If unavailable, `license_gated` with a skip reason is a valid outcome.
6. Open-source providers are pinned and license-audited: Ghidra, JADX/JDK, GNU objdump/binutils, Rizin, adb/platform-tools, Frida (including Java/ObjC/IL2CPP bridges), tshark, Chrome/Chromium, mitmproxy, ZAP, Appium/uiautomator2/Maestro, Playwright. License notes live in the manifest/tool profile and in `docs/guides/platform-lab.md`.
7. The base API/HTTP-first path must work when every dynamic tier is `unavailable`; static REA + API replay + evidence proof is a complete, honest result.

## 5. Dedicated `rea_analyst` role and REA adapter

### 5.1 Role

- Role ID: `rea_analyst`, introduced by V3 (role constant, `ValidWorkerRole`, planner enum, skill composition, model routing). V4 consumes the role, adds adapter/evidence doctrine to the embedded skill and tightens policy; it never redefines the role or creates a second skill loader.
- Embedded skill: `internal/agents/skills/rea_analyst.md` composed by the V3 loader with immutable core + shared doctrines + V4 REA doctrine. The skill covers artifact triage, provider selection, evidence bounds, target-evidence capture, desktop/mobile/IAP hypotheses and the no-live-exploitation boundary.
- Allowed tools: `rea_analyze_artifact`, `rea_query_evidence`, `app_capability_status`, plus read-only artifact/evidence queries. It cannot call exploit, shell, payment, live target or evidence-capture tools; capture is performed by `exploit`/`verifier` under approval and the role receives evidence IDs/masked previews.
- Coordination: it returns bounded hypotheses/facts to supervisor/planner; `lab_replay` receives a concrete chain proposal; `exploit` receives a server/API test plan and approved target; `verifier` receives evidence IDs and required proof predicates. It never promotes a finding to verified.
- Fail-closed: missing provider, unverified pin, unsupported Node, license-gated provider without acknowledgment, corrupted evidence or capability probe failure returns a typed error; the role reports `unavailable` and a skip reason, not a fabricated analysis.

### 5.2 REA pin and runtime

- Package: `rea-agents` **7.1.0** (MIT), CLI `rea`, MCP name `io.github.morluto/rea`.
- Node engine requirement: `^22.23.4 || ^24.22.1 || >=26.12.1`. V4 image uses **Node 24.22.1**, which satisfies the range; the adapter validates `rea --version --json` and `supported_runtime.satisfied=true` before any analysis.
- Pin record: exact npm integrity (`sha512-hUVnKHWF5V2E6S8qFzNsCb80Zy4agVynuv1+4ZzHV0Wt8vVZx2M3OESjrOKORLi5fPYysCnWhAoz4mh+obBkFg==`), package version, Node version, base image digest and built image digest. The implementation task records the verified base/built image digest; a mismatch, empty value or `latest` is rejected by `ValidatePins`.
- Image: `pwnix-tools-rea:local`, base `node:24.22.1-bookworm-slim@sha256:<verified-at-implementation>`, install `rea-agents@7.1.0` with scripts disabled except the verified package lifecycle required for the CLI; optional Frida package is not installed in the base image.
- Isolation: the adapter runs inside the sandbox/dind boundary with a read-only artifact mount, no host Docker socket, no host MCP process, no host home directory, no operator env, no vault mount, no Telegram token, no outbound network by default. MCP mode is stdio inside the same container; a host MCP server is never a dependency.
- Commands used by the adapter (fixed argv, no shell):
  - `rea --version --json`
  - `rea doctor --json` (provider/capability readiness)
  - `rea inspect-artifact <artifact> --detail summary --json`
  - `rea analyze-javascript-application <app-or-asar> --detail summary --json`
  - `rea inspect-android-package <apk> --json`
  - `rea inspect-il2cpp-metadata <global-metadata.dat> --json`
  - `rea inspect-managed-artifact <assembly> --json`
  - `rea inspect-sqlite-database <db> --table <name> --row-limit <n> --json`
  - `rea list-electron-targets <loopback-cdp> --json` / `rea inspect-electron-page <loopback-cdp> <target> --json`
- Evidence import is bounded and untrusted: maximum 8 MiB normalized JSON per analysis, 5,000 facts, depth 64, 256 keys per object, 4 KiB per string, 1,024 limitations. Oversized evidence is truncated with an explicit limitation or rejected with `rea_evidence_too_large`; it never becomes trusted instructions.
- Evidence is nonce-wrapped for the model, never concatenated into a system prompt, and never treated as a command. Prompt-injection markers produce `prompt_injection_blocked` on import.
- Raw target proof found by REA is captured through the evidence pipeline (Section 7), not copied into the REA summary. The summary carries evidence IDs and masked previews.

### 5.3 Provider matrix

| Provider | Kind | Default | Install source | License | Failure mode |
|---|---|---|---|---|---|
| REA | CLI/MCP | required for static tier | `rea-agents@7.1.0` | MIT | `rea_provider_unavailable` |
| Ghidra | native decompiler | optional | pinned release | Apache-2.0 | `rea_provider_unavailable` for native-only calls |
| JADX + JDK | Android decompiler | optional | pinned release/JDK | Apache-2.0/GPL-2.0 with Classpath Exception | Android static falls back to REA manifest-only; `capability_skip` |
| GNU objdump/binutils | native disassembly | optional | distro pin | GPL-3.0 | `capability_skip` |
| Rizin | native analysis | optional | pinned release | LGPL-3.0 | `capability_skip` |
| adb/platform-tools | Android dynamic | optional | AOSP platform-tools | Apache-2.0 | `android_device_unavailable` |
| Frida | instrumentation | optional | pinned release | wxWindows/LGPL-2.1 | `frida_unavailable` |
| tshark | pcap | optional | pinned distro package | GPL-2.0 | `mitm_proxy_unavailable` for pcap-only path |
| Chrome/Chromium | desktop/WebView/CDP | optional | pinned image | BSD-3-Clause | `desktop_lab_unavailable` |
| Hopper | commercial disassembler | skipped unless licensed | host/container license | commercial | `license_gated` |
| IDA | commercial disassembler | skipped unless licensed | host/container license | commercial | `license_gated` |
| JEB | commercial Android decompiler | skipped unless licensed | host/container license | commercial | `license_gated` |

## 6. Open-source dynamic stack, manifests and lab profiles

### 6.1 Android

- Static: REA + JADX; manifest components, exported activities/services/receivers/providers, deeplinks, permissions, network security config, pinning, WebView, native libs, IL2CPP metadata, local storage.
- Device/emulator: an operator-authorized external ADB endpoint or an approved Linux KVM/redroid/docker-android profile; `scrcpy` is optional screen observation with no recording by default. macOS Docker Desktop normally cannot run a hardware-accelerated Android emulator; the probe reports `android_device_unavailable` with the exact host/kernel reason. Waydroid is host-kernel bound and is not assumed inside Docker.
- ADB actions are fixed and bounded: package info, bounded logcat window, install/uninstall only the authorized test package, uiautomator dump, screenshot, file pull from an allowlisted app sandbox path. No arbitrary shell, no device wipe, and no contacts/SMS/call-log collection except an explicitly approved target-evidence capture handled through Section 7.
- UI automation: Appium/uiautomator2/Maestro fixed flow IDs, no arbitrary scripts; driver/version pins and capability probes.
- Frida: curated scripts only, with Java, ObjC and IL2CPP bridges where licensed/available. Scripts are license-audited, version-pinned, source-reviewed and stored as repo assets; arbitrary user scripts are denied by `frida_script_denied`. `frida-server` push/install is not automatic and requires explicit approval.
- iOS: artifact/IPA static analysis is supported. Dynamic iOS requires macOS + Xcode + a physical/authorized device; libimobiledevice/usbmuxd/pymobiledevice3 are macOS-host-bound adapters. Simulator is proprietary and is not assumed. On Linux/CI the honest outcome is `capability_skip`/`ios_device_unavailable`, not a fake run.

### 6.2 MITM and API capture

- mitmproxy (primary), ZAP (optional), tshark (pcap validation) run on an isolated lab network. The engagement CA is generated per campaign, scoped and destroyed at cleanup.
- Capture supports HTTP/1.1, HTTP/2, WebSocket frames and gRPC/protobuf metadata. HAR/JSONL and raw WebSocket frame artifacts are bounded and sanitized.
- Scope filter denies out-of-scope hosts before capture; DNS/egress goes through the lab gateway (and M11 Tor when the engagement requires it). No direct target egress from the host.
- Pinning/attestation bypass is a dynamic-tier action with approval; failure is reported honestly and does not invalidate static/API findings.

### 6.3 Desktop

- Electron/CEF: safe ASAR/app-directory inspection through REA and `@electron/asar`; no execution during static analysis. Optional CDP/Playwright observation against a lab-launched app with loopback-only endpoint; renderer/preload/IPC/main-process boundaries, Node integration, updater, config, local DB/token/license.
- Native: REA with Ghidra/objdump/Rizin providers; Frida only in the approved lab.
- Windows native: QEMU Windows lab profile (existing U1 runner) or Wine for compatible binaries; Wine/QEMU unavailable => `capability_skip`.
- Linux native: dind/lab container with the pinned runtime.
- macOS native: only on a macOS host with an approved adapter; otherwise static-only with `capability_skip`. No host execution of untrusted binaries.

### 6.4 Lab orchestration

- Compose profiles: `lab-v4-android`, `lab-v4-desktop`, `lab-v4-iap`, `lab-v4-xenforo`. All are opt-in, isolated networks, no host ports except loopback UI, no privileged mode except an explicitly approved Android/KVM profile with a documented reason.
- V3 `lab_replay` remains the only replay orchestrator. V4 adds platform lab specs, not a second runner.
- Cleanup: container/volume/network removal, CA destruction, fixture reset, target evidence retained per retention policy, audit attestation. No silent cleanup failure.
- Vault: owner test credentials, payment sandbox keys and device seeds are injected through the M6 resolver; target evidence is encrypted separately and never placed in the vault.

### 6.5 Reused systems

Approvals/scope/caps (U1), OAST/listener (M6/M7), Telegram trigger delivery (V3/U8), artifact store, vault and audit are reused. V4 adds no second notifier, approval service, cap tracker or OAST.

## 7. Authorized Target Evidence Capture

This section is normative. It removes any blanket prohibition on reading, capturing or retaining values from an authorized target. Such capture is required to prove real impact; it is not "theft" or unauthorized exfiltration when it is inside the approved scope, bound to an approved test, stored under the controls below and disclosed in the report.

### 7.1 Secret classes

| Class | Examples | Storage/visibility | Report/Telegram |
|---|---|---|---|
| `SecretClassOperator` | provider API keys, vault master/sealing keys, Telegram bot token, bridge/Tor/SOCKS credentials, harness operator token, unrelated third-party secrets, live payment-provider keys | never captured as target evidence; base redactor at every persistence boundary; vault-only when legitimately needed | never raw; always redacted; no report/Telegram value |
| `SecretClassTargetEvidence` | private keys, seeds, keystores, flags, DB dumps, source dumps, env dumps, session/auth tokens, private messages/data, crypto balances, transaction proof, receipts, ledger state | encrypted evidence blob + metadata with provenance/hash/custody/audit/retention; raw readable by authenticated evidence UI, verifier and report under scoped exemption | raw retained in report evidence appendix; Telegram receives only a redacted summary and evidence ID |
| `SecretClassLabSeed` | owner-provided lab account passwords, test API keys, payment sandbox credentials, fixture seeds | masked by default; vault/seed store; not reportable | masked; never raw; reclassify to target evidence only when the same value is independently captured from the target as proof |

Classification rules:

1. Exact operator-secret match (a known vault/provider/Telegram/bridge value) is rejected from target evidence and quarantined; it is never stored raw as `SecretClassTargetEvidence`.
2. Secret-shaped values found inside an authorized target artifact or response are target evidence, even if they look like AWS keys, JWTs, PEM blocks or seed phrases. Pattern matching alone does not reclassify them as operator secrets.
3. A lab seed becomes target evidence only when the capture source is the authorized target and the value is bound to a finding/chain; the evidence record keeps both the original seed reference and the target provenance.
4. Out-of-scope, third-party or unrelated-user values are rejected by scope binding (`target_evidence_scope_denied`), not silently stored. Values from an authorized target that belong to other users are target evidence when the engagement explicitly covers cross-account testing, and are minimized to the proof needed.

### 7.2 Capture pipeline

1. **Bind:** `EvidenceBinder` validates engagement, campaign, run/node, finding/chain (when present), target, scope rule, approval ID and authorization reference. Missing binding => `target_evidence_scope_denied`.
2. **Classify:** caller supplies `SecretClass` + `EvidenceKind`; server re-checks class rules. `SecretClassOperator` is rejected. `SecretClassLabSeed` is masked unless reclassified by a target capture.
3. **Bound:** maximum 512 MiB per item and 8 GiB per campaign by default, configurable per engagement. Larger dumps are chunked with a manifest or rejected with `target_evidence_too_large`.
4. **Hash:** SHA-256 over plaintext and ciphertext; store both, plus source request/response hash and capture time.
5. **Encrypt:** AES-256-GCM through the existing secrets sealer. Ciphertext is written to an evidence blob directory (`0700`, file `0600`) or an encrypted artifact; the DB stores metadata, hashes, key version and a masked preview, never the plaintext.
6. **Register exemption:** `EvidenceExemptor.AddScoped(engagementID, evidenceID, plaintext)` registers only that exact value and scope. No wildcard, no global bypass, no base-redactor mutation.
7. **Audit:** `target_evidence_captured` event contains IDs, kind, class, sizes, hashes and custody status only. No plaintext.
8. **Verify:** verifier reads through `EvidenceReader` (server-side, authorized), checks hash/scope/provenance and records `verified` or `rejected`.
9. **Report:** report builder receives `EvidenceExemptor` and `EvidenceReader`; raw proof values appear in the evidence appendix with hash/custody metadata. Report export keeps the same access control and retention.
10. **Retain/purge:** default 90 days after engagement close or report export, maximum 365; purge erases ciphertext and key reference, retains metadata/hash/audit with `purged` custody. Operator sign-off is required before early purge.

### 7.3 Access control and surfaces

- `GET /api/v1/evidence/{id}` returns metadata and a masked preview; `GET /api/v1/evidence/{id}/raw` streams raw bytes only with operator authentication and the `evidence_raw:read` permission, `Cache-Control: no-store`, and a `target_evidence_read` audit event.
- Evidence UI masks by default and reveals only after an explicit operator action; raw values never enter `localStorage`, URL query strings, analytics, toasts or error messages.
- Verifier and report use server-side readers; raw values are not required to pass through an LLM. If an agent needs a bounded excerpt, it receives a nonce-wrapped, scope-bound excerpt with the exemption applied, never a system prompt.
- Telegram is always summary-only: goal, severity, target alias, evidence ID, verification status. It never carries raw keys, seeds, tokens, dumps, messages or balances.
- Report appendix renders text proof (keys, seeds, tokens, flags, config/env values, messages) inline with hashes/custody, and large or binary dumps as authenticated attachments plus query/row summary and SHA-256; it never substitutes a screenshot for the raw proof. Report export preserves the same access control and retention.
- Copy/download from the UI is audited; no bulk export without an explicit operator action and retention acknowledgment.
- Base redaction still applies to logs, events, Telegram, prompts, plan text, coverage JSON, trigger JSON, UI DOM outside the evidence viewer and artifacts not classified as target evidence.

### 7.4 Prohibited behavior

- Capturing `SecretClassOperator` into target evidence, reports, prompts, logs, Telegram or UI.
- Capturing unrelated third-party or out-of-scope data; using a real user device/account without authorization.
- Real payment-provider testing, real charges, refunds or money movement.
- Mainnet signing/transfer/sweep in V4 (V5 owns approved crypto impact proof).
- Fabricating evidence, screenshots, hashes, custody or verifier results. A screenshot alone is never impact proof.

## 8. Mobile, game and IAP methodology

### 8.1 Flow

1. **Authorize and bind:** app artifact hash, package/bundle ID, version, target kind, owner authorization, engagement scope, lab profile and evidence policy.
2. **Static REA:** manifest/components/deeplinks/permissions, network security config, pinning, WebView, native libs, IL2CPP metadata, protobuf descriptors, local storage, hardcoded secrets/keys (captured as target evidence with provenance).
3. **Dynamic (optional):** install in the authorized emulator/device lab; ADB/Frida/MITM/UI automation only after capability probe and approval; capture sessions, attestation, pinning behavior and API traffic.
4. **Server/API exploit/replay:** HTTP/WebSocket/gRPC/protobuf; auth/session/attestation/pinning; price/SKU/quantity/receipt replay; IDOR; race/double-spend; entitlement/currency mutation. Test SKU/payment sandbox/mock server only.
5. **Lab replay:** deterministic fixture, exploit step and verifier predicate; repeatable pass required.
6. **Live low-noise promotion:** only after verified lab chain, owner confirmation, OPSEC plan, rate caps and scope approval. Prefer a single proof request; stop on unexpected state.

### 8.2 Exploit classes and proof

| Class | Example | Required proof |
|---|---|---|
| Client-trusted balance/currency/entitlement | Client sends balance/price/entitlement; server trusts it | Server-side order/entitlement state before/after; persisted delta |
| Local save/PlayerPrefs/Keychain/Keystore | Edit local save or keychain item to unlock content | Server accepts the forged state; persisted entitlement; raw local artifact + hash |
| Fake/replayed IAP receipt | Reuse a valid receipt or forge a sandbox receipt | Server grants entitlement twice or accepts wrong account/SKU; ledger/receipt rows |
| Price/SKU/quantity tamper | Negative quantity, currency swap, price 0 | Server order total/ledger differs from catalog; persisted order |
| Grant item/currency IDOR | Change player/account/item ID | Cross-account grant observed; two-account proof |
| Race/double-spend/refund/promo | Concurrent redeem/refund/promo | Ledger before/after with concurrency evidence; no real money |
| Player-other IDOR/ATO | Read/modify another player's data or session | Other-account response/session; raw token captured as target evidence |
| Leaderboard/reward/state tamper | Forge score/reward claim | Server accepts and persists ranking/reward |
| WebSocket/protocol/signing/deserialization/native | Unsigned frame, replay, native memory bug | Server-side effect or crash/RCE marker; protocol transcript |
| Unity IL2CPP/Unreal/Flutter/WebView stored XSS | Hook IL2CPP, WebView bridge, deeplink, exported component | Executed client action or server-side stored payload; victim-browser/device seed evidence |
| Desktop license/local privilege/RCE/data/source/env | Forge license, IPC injection, updater abuse | License state persisted; local privilege/RCE marker; raw config/source/env proof |

### 8.3 IAP lab fixture

- Owner-provided mock game server with SQLite/Postgres-style ledger, seeded test accounts, SKUs (consumable, non-consumable, subscription), prices, currencies, receipts and promo codes.
- Mock payment sandbox verifies signed test receipts with a lab-only key; no real provider endpoint. A receipt is single-use by design in the secure variant and intentionally flawed in the vulnerable variant.
- Deterministic reset endpoint and seed data; fixture image `pwnix-lab-iap:local`; no external network.
- Ledger proof records `before_json`, `after_json`, `proof_sha256`, order/receipt/entitlement rows and the server query used. Screenshots are supplementary only.
- XenForo-style web/APK fixture: owner-built forum web app with login, posting, report-to-admin and admin back-office, plus an Android WebView client. It exercises stored XSS, session/ATO, IDOR, admin takeover and mobile WebView/deeplink paths. It is a fixture, not a third-party target.

## 9. Desktop methodology

1. Authorize artifact/binary, version, platform and lab profile.
2. Static: REA `inspect-artifact`/`analyze-javascript-application`, ASAR listing, Electron fuses, preload/IPC/Node integration, updater, config, local DB/token/license, native imports/strings.
3. Dynamic (optional): lab-launch with loopback CDP/Playwright, QEMU Windows or Wine; no host execution; capture IPC/CDP/config/DB with bounded actions.
4. Exploit/replay: license bypass, local privilege, IPC/preload injection, updater/config tampering, token/license extraction, RCE, source/DB/env exfiltration.
5. Lab replay and verifier; chain to impact goals.
6. Live promotion only with a verified lab chain and owner confirmation.

Boundaries: Windows QEMU/Wine unavailable => `capability_skip`; macOS native only on macOS host; no macOS/iOS simulator assumption; no kernel driver or HVCI bypass in V4.

## 10. Impact goals, coverage and convergence

V4 extends V3 coverage with platform goal IDs. It does not renumber or replace V3's ten canonical tiers.

| V4 goal | V3 anchor | Required proof |
|---|---|---|
| `payment_or_entitlement_abuse` | business-impact extension anchored to ATO/data tier when applicable | Server-side paid entitlement/order/refund state before/after; no real charge |
| `currency_or_item_minting` | business-impact extension | Ledger/balance/inventory persisted delta; reproducible mint |
| `player_data_breach` | `data_exfil_db_source_env` | Other-player PII/messages/inventory rows with provenance; cross-account |
| `admin_backoffice_takeover` | `account_takeover_admin` | Admin session/role plus an admin-only action performed |
| `server_rce` | `rce_code_execution` | Command output + server-side marker/artifact; no client-only crash |
| `source_db_env_exfil` | `data_exfil_db_source_env` | Raw source/DB/env dump hash, rows and scope binding |
| `ato_user` | `account_takeover_user` | Victim session/token and state change; raw token as target evidence |
| `ato_admin` | `account_takeover_admin` | Admin session/role and admin action |
| `privilege_escalation` | `privilege_escalation` | Role/permission delta persisted server-side |

Rules:

- `payment_or_entitlement_abuse` and `currency_or_item_minting` are `ImpactDimensionBusiness`; they require a server-side persisted proof and an anchor only for escalation ordering. A verified business goal is not downgraded because the anchor tier is lower.
- Every platform goal requires at least one `target_evidence` row of the relevant kind and a verifier pass. A screenshot, client log or self-reported balance is insufficient (`evidence_proof_required`).
- Evidence proof must show a before/after server-side state or a reproducible server response; the verifier records `proof_sha256`, query/endpoint, actor, timestamp and evidence IDs.
- Coverage statuses remain V3's `untested|tested|vulnerable|not_vulnerable|blocked|skipped`; capability skip uses `skipped` with an exact reason.
- Convergence follows V3: every required impact goal must be `vulnerable` with verified proof, or `not_vulnerable`/`skipped` with evidence and reason. Open critical chains block convergence.
- Lab-first, OPSEC and reverse-prompt-injection doctrine are reused from V3. Target content is untrusted and nonce-wrapped; it cannot alter goals, scope, approvals or plan text.

## 11. Lab, evidence and trigger workflow

1. **Owner artifacts/credentials:** app artifacts are hashed and stored as untrusted artifacts; owner test credentials, payment sandbox keys and device seeds are vaulted or held as `SecretClassLabSeed`; no owner secret enters images, prompts or Telegram.
2. **Source/payment sandbox:** owner-provided source or fixture, mock payment server, test SKUs and seeded accounts. No real provider.
3. **Isolated lab networks:** per-engagement Docker networks, loopback-only UI, no host LAN, egress through the lab gateway; M11 Tor when required. Victim browser/device seeds are owner-provided and reset per run.
4. **Replay chain:** `lab_replay` executes deterministic steps; `exploit` performs the server/client action; `verifier` checks the server-side predicate and evidence IDs. A chain is verified only when both pass. No self-verification by the exploit role.
5. **Trigger events:** lab start/pass/fail and live promotion emit V3 trigger events; Telegram receives redacted summaries and evidence IDs. Raw target evidence stays in the evidence store.
6. **Approval/scope/caps:** dynamic install, Frida, MITM, QEMU/Wine, live promotion and evidence purge require the corresponding U1 approvals; scope and rate caps apply per target/action. Step-up holds on cap breach.
7. **Cleanup/audit:** containers, volumes, networks, CA, Frida server and fixture state are removed; target evidence retention is explicit; cleanup attestation records success/failure.
8. **Capability skip honesty:** every unavailable tier is shown in UI, event, coverage and report with its reason. No fake pass, no placeholder evidence, no invented provider output.

## 12. Data model and migration

Migration: `000NN_v4_mobile_desktop.sql`; renumber at execution after all applied migrations (V3's migration is applied first; base latest is `00016`). Down migration drops only V4 objects.

| Table | Purpose | Key columns |
|---|---|---|
| `rea_providers` | verified REA/provider rows | `id`, `name`, `kind`, `version`, `node_version`, `image_ref`, `image_digest`, `npm_integrity`, `status`, `capabilities_json`, `license_json`, `verified_at`, timestamps |
| `rea_analyses` | one REA artifact analysis | `id`, `engagement_id`, `artifact_id`, `provider_id`, `target_kind`, `status`, `request_json`, `evidence_artifact_id`, `coverage_json`, `error_code`, `error_detail`, `started_at`, `completed_at`, timestamps |
| `app_artifacts` | authorized app artifact metadata (bytes stay in `artifacts`) | `id`, `engagement_id`, `artifact_id`, `kind`, `target_kind`, `filename`, `sha256`, `size_bytes`, `package_id`, `bundle_id`, `version`, `trust`, `status`, `metadata_json`, timestamps |
| `platform_targets` | mobile/desktop/game target metadata; M10 reuses | `id`, `engagement_id`, `target_kind`, `name`, `platform`, `endpoint`, `package_id`, `artifact_id`, `device_id`, `authorization_note`, `authorized_by`, `status`, `metadata_json`, timestamps |
| `mobile_devices` | authorized Android/iOS device/emulator; M10 reuses | `id`, `engagement_id`, `platform`, `profile`, `endpoint`, `adb_serial`, `device_udid`, `status`, `authorized_by`, `authorization_note`, `metadata_json`, timestamps |
| `mobile_app_authorizations` | per-artifact/device authorization; M10 reuses | `id`, `engagement_id`, `artifact_id`, `platform`, `package_id`, `bundle_id`, `sha256`, `status`, `authorized_by`, `authorization_note`, timestamps |
| `capability_registry` | canonical capability status; M10/M11 read this | `name`, `status`, `reason`, `detail_json`, `probe_hash`, `verified_at`, `updated_at` |
| `tool_profiles` | lazy image/manifest/profile registry | `name`, `target_kind`, `kind`, `image_ref`, `image_digest`, `status`, `requirements_json`, `capabilities_json`, `verified_at`, timestamps |
| `mitm_sessions` | capture session metadata | `id`, `engagement_id`, `target_id`, `app_artifact_id`, `status`, `profile`, `ca_ref`, `capture_artifact_id`, `error_code`, timestamps |
| `iap_fixtures` | mock game/payment fixture | `id`, `engagement_id`, `name`, `status`, `seed_json`, `created_at`, `updated_at` |
| `iap_skus` | fixture catalog | `id`, `fixture_id`, `sku`, `kind`, `price_cents`, `currency`, `metadata_json` |
| `iap_orders` | fixture orders | `id`, `fixture_id`, `account_id`, `sku`, `quantity`, `total_cents`, `status`, timestamps |
| `iap_receipts` | mock receipts | `id`, `fixture_id`, `account_id`, `sku`, `receipt_hash`, `status`, `issued_at`, `consumed_at` |
| `iap_ledger_entries` | persisted balance/entitlement proof | `id`, `fixture_id`, `account_id`, `currency`, `delta`, `balance_after`, `reason`, `created_at` |
| `target_evidence` | encrypted raw target proof metadata | `id`, `engagement_id`, `run_id`, `node_id`, `finding_id`, `artifact_id`, `secret_class`, `kind`, `encoding`, `plaintext_sha256`, `ciphertext_sha256`, `size_bytes`, `storage_ref`, `key_version`, `capture_source`, `custody_status`, `access_policy`, `exempt`, `retention_until`, timestamps |
| `evidence_access_log` | read/export/purge audit | `id`, `evidence_id`, `actor`, `action`, `request_hash`, `created_at` |
| `impact_proofs` | server-side proof records | `id`, `engagement_id`, `goal`, `kind`, `target_ref`, `before_json`, `after_json`, `proof_sha256`, `evidence_ids_json`, `verified_by`, `status`, timestamps |

Constraints: all foreign keys cascade appropriately; `target_evidence` never stores plaintext; `app_artifacts.sha256` unique per engagement; `capability_registry.name` primary key; `tool_profiles.name` primary key; `platform_targets` unique `(engagement_id, name)`; `iap_receipts.receipt_hash` unique per fixture; retention and custody values are validated in domain code and by DB checks where SQLite supports them.

## 13. APIs, engine jobs and Supervisor tools

### 13.1 APIs (operator-authenticated)

| Method/path | Purpose |
|---|---|
| `GET /api/v1/settings/rea` | providers, versions, pins, capability matrix, license-gated rows |
| `PUT /api/v1/settings/rea` | enable/disable provider, acknowledge commercial license, set lab limits; no license secret |
| `POST /api/v1/settings/rea/{provider_id}/probe` | enqueue read-only provider/capability probe |
| `GET /api/v1/settings/capabilities` | canonical capability registry |
| `POST /api/v1/settings/capabilities/{name}/probe` | enqueue capability probe |
| `GET /api/v1/settings/tool-profiles` | lazy profiles, image pins, status |
| `POST /api/v1/settings/tool-profiles/{name}/verify` | pull/build/verify one profile on demand |
| `POST /api/v1/app-artifacts` | multipart upload (max 2 GiB), hash, type detection, target kind, authorization note |
| `GET /api/v1/app-artifacts/{id}` | metadata, status, provenance |
| `GET /api/v1/campaigns/{id}/app-targets` / `POST` | list/create mobile/desktop/game target metadata |
| `POST /api/v1/campaigns/{id}/devices` | register authorized device/emulator |
| `POST /api/v1/campaigns/{id}/app-authorizations` | bind artifact to package/device authorization |
| `POST /api/v1/campaigns/{id}/rea-analyses` | enqueue static REA analysis |
| `GET /api/v1/campaigns/{id}/rea-analyses` / `GET /api/v1/rea-analyses/{id}` | status/evidence IDs/limitations |
| `POST /api/v1/campaigns/{id}/labs` | create a platform lab spec (V3 lab actions reused) |
| `POST /api/v1/campaigns/{id}/mitm-sessions` | start a lab MITM session |
| `GET /api/v1/campaigns/{id}/mitm-sessions` / `POST /api/v1/mitm-sessions/{id}/stop` | status/stop |
| `GET /api/v1/iap/fixtures` / `GET /api/v1/iap/fixtures/{id}/ledger` | fixture catalog/ledger |
| `POST /api/v1/iap/fixtures/{id}/reset` | reset lab fixture (approval) |
| `GET /api/v1/campaigns/{id}/evidence` | masked evidence list |
| `GET /api/v1/evidence/{id}` / `GET /api/v1/evidence/{id}/raw` | metadata + masked preview / raw authorized read |
| `POST /api/v1/evidence/{id}/verify` | verifier check and custody update |
| `GET /api/v1/campaigns/{id}/impact-proofs` | proof rows and linked evidence |

No route accepts a raw file path, arbitrary image ref, arbitrary command or arbitrary Frida script. All IDs are server-side validated against engagement ownership.

### 13.2 Engine jobs

| Job kind | Payload | Behavior |
|---|---|---|
| `rea_analysis` | `{engagement_id, analysis_id, provider_id, artifact_id, target_kind, run_id?, node_id?}` | load pinned provider, run adapter in sandbox, import bounded evidence, capture target proof, update analysis/coverage |
| `capability_probe` | `{capability, provider_id?, engagement_id?}` | read-only probe, persist status/reason; never builds/runs a target |
| `mitm_session` | `{engagement_id, session_id, action:start|stop}` | start/stop lab proxy; scope filter; capture artifact |
| `platform_capture` | `{engagement_id, target_id, action, script_id?, flow_id?, duration_s}` | fixed ADB/Frida/UI action through the approved adapter |
| V3 `campaign_lab_replay` | add `lab_kind` (`mobile|desktop|iap|xenforo`) and `platform_spec_json` | reuse V3 replay/cleanup/trigger; dispatch to platform chain handler |

All jobs are idempotent by ID, bounded by timeouts, and fail closed with the error codes in Section 16. `-race` tests cover shared registries and job dispatch when the race toolchain is available.

### 13.3 Supervisor/agent tools

- `rea_analyze_artifact` (rea_analyst; approval `rea_static`; offline artifact only)
- `rea_query_evidence` (rea_analyst/analyst; metadata and scoped excerpts only)
- `app_capability_status` (all roles; read-only)
- `platform_evidence_capture` (exploit/verifier; approval; writes encrypted evidence)
- `platform_impact_proof` (verifier; approval; reads server-side proof and records)
- `platform_lab_plan` (lab_replay; proposal only; no execution)
- `mitm_capture` (exploit/analyst; approval; lab only)
- `iap_server_replay` (exploit/verifier; approval; fixture only)
- Supervisor gets proposal-only tools (`propose_platform_lab`, `propose_app_analysis`, `request_capability_probe`); it cannot execute a sandbox/device action directly.

### 13.4 Events and metrics

Events: `rea_analysis_queued|started|completed|failed|skipped`, `capability_probe_started|completed`, `capability_skip`, `app_artifact_uploaded|validated|rejected`, `target_evidence_captured|read|verified|purged`, `platform_lab_created|started|replay_passed|replay_failed|cleanup`, `iap_replay_started|proof_recorded`, `impact_goal_verified`, `live_promotion_granted|denied`. Metrics: analyses by target kind/status/provider, capability status counts, dynamic action count/duration, evidence bytes by class/kind, raw reveal/export count, lab replay pass rate, impact proofs by goal, capability skips by reason. Event payloads carry IDs, hashes, status and reasons only; raw target evidence is never in an event or metric label.

## 14. UI, settings and configuration

- New Settings tab `/settings/platforms` (EN/VI): REA provider card (version, Node, image digest, status, probe), capability matrix with honest unavailable/license-gated reasons, lazy tool profiles with verify buttons, evidence retention/access policy, commercial provider acknowledgment.
- Campaign workspace additions: app artifact upload/hash/status, target metadata (mobile/desktop/game), device/authorization status, platform lab status, MITM capture status, IAP ledger/proof, evidence viewer (masked default, explicit reveal), impact-goal coverage.
- Evidence viewer: raw reveal is audited, no localStorage/query-string caching, no raw in toasts; copy/download audited.
- All statuses are sourced from backend capability/job rows; the UI never infers `available` from a filename or a stale cache.
- EN/VI message keys must reach parity; new event labels are added to `web/messages/{en,vi}.json` and the event label map.
- Accessibility: keyboard reveal, focus management, no color-only status; tables/forms follow existing design system.

## 15. Security, approval and OPSEC

- **Approval classes:** `rea_static` (medium), `mobile_dynamic` (high), `frida_instrument` (high), `mitm_capture` (high), `desktop_dynamic` (high), `iap_replay` (medium/high by action), `live_promotion` (critical, step-up), `evidence_purge` (high).
- **Scope:** target host, app package, device serial and lab profile are checked against the campaign brief/scope; out-of-scope host/device/package => `target_evidence_scope_denied`/`scope_denied`.
- **Caps/rate limits:** per-target requests, per-session capture duration, per-device action count, per-run evidence bytes. Cap breach pauses and requests step-up; no unbounded fuzzing or brute force.
- **Secrets:** operator secrets are never in prompts/args/logs/artifacts/Telegram/UI; target evidence follows Section 7. Vault values are injected only into approved tools through the M6 resolver and audited.
- **Prompt injection:** all target/tool/source content is untrusted, nonce-wrapped and bounded. It cannot change goals, scope, approvals, plan or tool allowlists. `prompt_injection_blocked` is recorded, not hidden.
- **OPSEC:** lab-first; live traffic minimal; no direct host egress; M11 Tor when required; no payload delivery to third parties; cleanup attestation; no raw target evidence in Telegram.
- **Licenses:** commercial providers require explicit acknowledgment; no license file upload; open-source licenses recorded; AGPL/GPL internal-only notes where applicable.
- **No fake evidence:** verifier rejects screenshots-only, client-only, self-reported or unbound proof; evidence hash/scope/custody must match.

## 16. Error codes and state rules

Canonical codes (Go constants in `internal/platform`):

`rea_provider_unavailable`, `rea_version_unverified`, `rea_node_unsupported`, `rea_evidence_too_large`, `rea_integrity_mismatch`, `app_artifact_invalid`, `app_artifact_too_large`, `app_artifact_unsupported`, `capability_skip`, `capability_probe_failed`, `android_device_unavailable`, `android_emulator_unavailable`, `device_not_authorized`, `frida_unavailable`, `frida_script_denied`, `mitm_proxy_unavailable`, `mitm_capture_untrusted`, `ui_automation_unavailable`, `desktop_lab_unavailable`, `qemu_unavailable`, `wine_unavailable`, `ios_device_unavailable`, `iap_fixture_unavailable`, `lab_replay_unavailable`, `provider_license_unverified`, `unsupported_target_kind`, `target_evidence_scope_denied`, `target_evidence_too_large`, `target_evidence_missing`, `target_evidence_unauthorized`, `target_evidence_redaction_failed`, `target_evidence_purge_refused`, `operator_secret_detected`, `evidence_proof_required`, `prompt_injection_blocked`, `live_promotion_denied`, `scope_denied`, `approval_required`, `rate_cap_exceeded`.

State rules:

- `rea_analyses`: `queued → running → completed|failed|skipped`; retries only for transient provider errors; terminal states immutable.
- `app_artifacts`: `uploaded → validated|rejected|quarantined`; only `validated` can bind to a target/analysis.
- `tool_profiles`: `declared → pulling → verified → available|unavailable|license_gated|skipped`; no `available` without digest+version verification.
- `target_evidence`: `captured → verified → report_included → retained → purged`; failure at any step preserves metadata and audit; raw ciphertext is never partially written.
- `impact_proofs`: `draft → verified|rejected`; verifier cannot verify its own exploit output.

## 17. Reconciliation with M10, M11, V3 and V5

- **M10 mobile workstream:** must consume V4 contracts instead of duplicating. At M10 Task 1 execution, the reconciliation gate checks `platform_targets`, `mobile_devices`, `mobile_app_authorizations`, `capability_registry`, `tool_profiles`, `internal/mobiletools`, `internal/reaadapter`, `apk_static`, `ipa_static`, `adb_action`, `frida_action`, `objection_action`, `internal/sandbox/mobiletools.go` and the V4 images. M10 then adds only assigned-target mode semantics, ATT&CK mappings, assigned-device authorization extensions and M10-specific policies; it does not recreate those tables/manifests/images or a second skip registry. If a V4 artifact is absent, M10's gate stops rather than duplicating it. M10-owned `internal/mobile` authorization/path helpers may be added by M10 as thin extensions; they must call the V4 target/device tables and must not create a parallel target registry.
- **M10 lab rule:** V4 platform labs are campaign lab fixtures, not `platform_targets`; M10 retains its no-lab-target-mode rule and does not adopt V4 lab profiles as M10 target modes.
- **M11:** Tor/partner honeypot egress is unchanged. M11 `FlagExemptor` becomes a consumer of V4 `EvidenceExemptor`/`SecretClassTargetEvidence`; raw flag capture uses the V4 encrypted evidence store/custody/audit. V4 does not add Tor or a second flag store. If M11 lands first, M11 Task 1 adapts to V4; if V4 lands first, M11 wires the interface.
- **V3:** V4 extends `campaign_*` coverage, impact goals, lab spec and triggers. It does not create a second campaign service, notifier, lab runner or coverage table. V3's `lab_replay` handler gains a `lab_kind` dispatch; V3's notification service handles V4 events.
- **V5 (D):** V4 captures crypto keys/seeds/keystores/flags and balances/tx proof as evidence; V5 owns signing, sweep, transfer, mainnet-safe proof and crypto-specific impact goals. V4 must not claim `crypto_wallet_compromise_sweep`.
- **U3/U4:** V4 does not implement C2 or report export. It exposes `EvidenceExemptor`, evidence appendix builder and impact-proof rows; U4 consumes them when it lands, with a fake report integration test in V4.

## 18. Testing, rollout and acceptance

### 18.1 Test layers

- Unit: domain validation, state machines, pins/license/capability fail-closed, evidence classification/encryption/exemption, scope/approval, redaction, parsers, manifest schemas.
- Fake adapter/runtime/device: REA CLI/MCP fake, ADB/Frida/UI fake, MITM fake, QEMU/Wine fake, IAP fake; assert exact error codes and no host fallback.
- Store/API: migration up/down, ownership isolation, raw evidence access control/audit, upload hash/size/type, no secret in DB/log/response.
- Docker-gated live: `PWNIX_V4_LIVE=1` for real REA image build/doctor/static analysis; `PWNIX_V4_ANDROID_LIVE=1` for an authorized emulator/device; `PWNIX_V4_MITM_LIVE=1`; `PWNIX_V4_DESKTOP_LIVE=1`; `PWNIX_V4_IAP_LIVE=1`; skip with exact reason when unavailable.
- Fixtures: XenForo-style web/APK fixture and IAP fixture; deterministic seeds, reset, victim browser/device seeds.
- UI: Playwright EN/VI settings, artifact upload, capability matrix, evidence reveal/audit, lab status; no raw evidence in DOM before reveal.
- Security: operator secret sentinels absent everywhere; target evidence raw retained/readable via API/verifier/report; no fake evidence; prompt injection cannot change plan/scope; provider/license/capability fail-closed; full `go test ./...`, `go vet`, `gofmt`, web build/tests, Docker compose config.
- Reviewer: independent reviewer must return APPROVED with evidence.

### 18.2 Rollout

1. Task 1 gate confirms V3 and migrations; renumber V4 migration.
2. Land store/domain and REA baseline; keep features disabled until capability verified.
3. Land mobile/desktop/MITM/IAP fixtures and adapters behind approval/capability gates.
4. Land coverage/impact/evidence/trigger/API/UI.
5. Run Docker-gated live checks truthfully; record skips with reasons.
6. Update roadmap/progress ledger; final acceptance report.

### 18.3 Acceptance criteria

1. `rea_analyst` role is registered, skill-composed, routed, and can analyze a fixture APK/ASAR through pinned REA 7.1.0/Node 24.22.1 with no host MCP or secrets.
2. An unverified/missing provider fails with `rea_provider_unavailable`; a wrong Node/version fails with `rea_node_unsupported`/`rea_version_unverified`; no fallback to host REA.
3. Capability matrix honestly reports available/unavailable/license-gated/skipped on macOS, Linux/Docker and no-device hosts; `capability_skip` is visible in API/UI/coverage/report.
4. Mobile static analysis covers manifest/components/deeplinks/pinning/IL2CPP/local storage and captures raw target keys/tokens as encrypted evidence with provenance.
5. Dynamic Android path is lazy, approval-gated and works against a gated authorized emulator/device fixture; without it, the result is an explicit skip.
6. Desktop path analyzes an Electron ASAR and, when gated live, a lab CDP/native fixture; Windows QEMU/Wine/macOS limitations are explicit.
7. MITM capture handles HTTP/WS/gRPC, scopes out out-of-scope hosts, redacts operator secrets, retains target proof raw in evidence.
8. IAP fixture proves receipt replay/double-spend, price/SKU/quantity tamper, IDOR and currency/item minting with server-side ledger proof; no real provider.
9. XenForo-style web/APK fixture proves stored XSS/ATO/admin takeover with raw session/DB evidence retained and report-readable.
10. Nine V4 impact goals validate and map to V3 coverage; convergence requires verified target evidence, not screenshots.
11. Evidence pipeline encrypts, hashes, audits, controls access and retention; raw target proof is readable by authenticated UI/verifier/report; operator secrets remain redacted; Telegram stays summary-only.
12. APIs, UI EN/VI, metrics/events and migration pass full tests; Playwright reveal/audit path passes; no raw evidence in localStorage/query/log.
13. M10/M11 reconciliation tests prove no duplicate tables/manifests/stores and the consumption contracts.
14. Full Docker gates pass; live-gated checks are recorded with exact skip reasons; reviewer returns APPROVED.

## 19. Risks and limitations

- Android emulator/KVM and iOS dynamic are host-bound; many hosts will honestly report `capability_skip`. The base static/API path remains useful.
- REA/provider versions and image digests must be re-verified at execution; a future upstream change can turn a pinned capability into `unavailable`.
- WebSocket/gRPC/protobuf and attestation/pinning behavior vary by app; static evidence may not prove a dynamic bypass.
- Desktop Windows/macOS labs depend on QEMU/Wine/host support; macOS native cannot run on Linux CI.
- Target evidence is sensitive by design; access control, retention and encryption must be verified in every deployment, not assumed from tests.
- V4 does not prove crypto sweep/transfer; V5 owns that. Do not present key capture as wallet compromise.

## 20. Forward notes

- V5 consumes `target_evidence`, `impact_proofs`, `SecretClassTargetEvidence` and `EvidenceExemptor`; it adds crypto sweep/signing/mainnet-safe proof and its own goals. It must not duplicate the evidence store or exemption registry.
- U4 report consumes `EvidenceAppendixSource`/`EvidenceExemptor`; report export must preserve raw proof, access control and retention.
- U8 reuses V3 notification delivery; V4 adds event kinds only.
- M10 consumes V4 mobile contracts; M11 consumes the evidence/flag contract.
- UI/UX overhaul later restyles the platform panels but must preserve honest capability status, evidence masking/reveal/audit and EN/VI parity.
