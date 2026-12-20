# Pwnix M9 — ATT&CK Coverage Expansion Addendum

- Date: 2026-12-18
- Status: Active implementation addendum to `docs/superpowers/specs/2026-12-16-pwnix-design.md`, `docs/superpowers/specs/2026-12-17-pwnix-m2-m3-delivery-addendum.md`, and `docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md`.
- Ordering: M9 executes after M8 and before M10/M11: `M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6 → Production hardening → M8 → M9 → M10 → M11`.
- Implementation plan: `docs/superpowers/plans/2026-12-18-pwnix-m9-attack-coverage.md`.
- Grounding: the plan's **Codebase & Contract Grounding (planning HEAD 38699e1)** section labels every referenced file/symbol **EXISTING** (verified at committed HEAD `38699e1`) or **PLANNED** (dependency from a named prior-phase plan with an execution-time verification gate). M9 adds no migration; every unexecuted plan uses `000NN_*` placeholders and the migration baseline is whatever `ls internal/store/migrations` shows at execution after all earlier plans (renumber together, never hardcode numbers).
- **V5 reconciliation (2026-12-20, V5 Task 1 baseline gate on `main@622b614`):** V5 executes before M9 per roadmap order. `ApprovalKindImpactConfirmation`/`impact_confirmation` is **absent** on `main@622b614` and is therefore **owned by V5** (V5 Task 8 adds `domain.ApprovalKindImpactConfirmation = "impact_confirmation"`). M9 reuses this exact V5-owned constant/kind for destructive impact and never re-adds a duplicate kind/table or second two-key engine. V5 does not call `impact_simulate` or alter M9's destructive-impact action allowlist/preconditions/restore semantics. Details: `docs/superpowers/reports/2026-12-20-pwnix-v5-baseline-gate.md`.

## 1. Goal

Close the remaining ATT&CK coverage gaps that the delivered harness does not exercise, without duplicating M6/M7/U1–U8/M8 work. Every target-facing action runs directly against the **assigned target** for the engagement: the operator-provided, authorized endpoint set (partner-provided sandbox, honeypot or server) recorded in the engagement authorization. M9 deploys no local laboratory and has no lab target mode.

1. **Collection (TA0009)** through authorized sessions against the assigned target with strict path allowlists, byte/file caps, provenance, redaction and bounded staging/archiving.
2. **Exfiltration (TA0010) simulation** to harness-controlled or operator-provided target destinations only, using synthetic canary data, bounded size/time, explicit approval, cleanup, audit and measurable channel/byte metrics.
3. **Stealth / defense impairment (TA0005 / TA0112)** against the assigned target through an authorized session, with step-up approval, cleanup/restore and attestation.
4. **Purple-team detection validation**: Sigma rule ingestion into the existing KB, curated Atomic execution against the assigned target, telemetry collection, Sigma matching, and a coverage report plus ATT&CK Navigator layer.
5. **Impact simulation (TA0040)**, non-destructive by default, against an assigned sandbox/honeypot target: canary file/config/service actions with backup, restore and attestation; destructive mode only behind explicit engagement policy, a dedicated owner confirmation *plus* per-invocation approval, and verified collection/decryption preconditions. Irreversible real-system destruction stays out of scope.
6. **Initial Access (TA0001)** against operator-provided services of the assigned target: phishing simulation through the target's assigned mail/landing endpoints, credential testing against assigned remote services (SSH/SMB/WinRM/RDP), valid-account reuse through the U1 vault, and supply-chain simulation against the target's assigned package-registry endpoint. Inert payload markers only; no real domains, emails, credentials or external ecosystem contact; a capability with no safe assigned endpoint is a documented skip.
7. **APT deepening**: curated ATT&CK-mapped campaign playbooks (AD, phishing-initiation, Windows-native) built on the U2 playbook system, plus allowlist deepening of already planned tools (Impacket, NetExec/WinRM via `winrm_powershell`) with no new unpinned tools and no real malware or zero-day. Pinned evil-winrm 4.1 has no non-interactive `-x`/`--exec`, so `evil_winrm_exec` is omitted/fail-closed and `winrm_powershell` is the supported remote-exec transport. Certipy is unchanged where landed: U2 owns its JSON-only `find`/`enum_ca`/`auth` contract (`ca`/`req`/`account` removed for pinned 5.1.0) and M9 never persists PFX, private keys or ccache. Rubeus/Mimikatz/Pacu/Stratus/SharpHound remain lab-profile-gated by their owning phases and are documented skips for M9 assigned-target playbooks; cloud campaign playbooks are also a documented skip (T1078.004 stays deferred).

The harness already owns most offensive primitives. M9 is a *composition and validation* milestone: it wires existing ownership boundaries into these capabilities and proves the safety gates around them.

## 2. Scope

### 2.1 Assigned-target contract (applies to every M9 target-facing action)

- The operator supplies, for each engagement:
  - an **authorization record**: the active engagement with its validity window and scope rules (explicit host/CIDR, port and protocol);
  - **target endpoints**: one or more `{ref, host, port, protocol, fingerprint_kind, expected_fingerprint}` entries that must each match an explicit scope rule with the exact port/protocol and carry their own pinned identity, protocol-compatible and 64 lowercase hex: `https`→`tls_cert_sha256|http_banner_sha256` (HTTP banner over TLS to `/`); `winrm`→`http_banner_sha256` only on port 5985 (path `/wsman`) or `tls_cert_sha256` only on port 5986 (direct TLS); `http|package_registry`→`http_banner_sha256` (path `/`); `ssh`→`ssh_hostkey_sha256|ssh_banner_sha256`; `smtp|smb|rdp|tcp`→`protocol_banner_sha256` only; `tls_cert_sha256` is limited to direct-TLS transports (`https` and `winrm` 5986, never STARTTLS/negotiated TLS), and UDP endpoints are rejected at validation because connectionless protocols have no unauthenticated banner probe (no M9 assigned-target service uses UDP);
  - **credentials/vault refs**: `credential_ref` IDs only (never raw secrets), resolved through U1 `vault`;
  - **target services**: operator-named service entries (`smtp`, `http_landing`, `http_capture`, `ssh`, `smb`, `winrm`, `rdp`, `package_registry`, `c2`) each pointing at an assigned endpoint, with bounded landing/capture paths;
  - **content refs**: `recipient_ref` bare addresses, `package_ref` `{name, version, sha256}` fixtures and `demo_user_ref` `{username, password_credential_ref}` seeds (the password is only a vault ref).
- These are stored additively in engagement policy JSON (`assigned_targets_json`; no migration) and validated by `domain.ValidateAssignedTargetsJSON` with strict decoding and size bounds. A target is `kind: sandbox|honeypot|server`; destructive impact additionally requires `sandbox` or `honeypot`.
- Before any connection or side effect, every M9 tool resolves the target and:
  1. re-checks the engagement is active and the endpoint matches the scope allowlist (`(*scope.Matcher).CheckHost`);
  2. observes the endpoint fingerprint with a bounded, unauthenticated, protocol-appropriate probe (direct TLS certificate; HTTP/HTTPS/WinRM banner; direct SSH transport handshake host key or SSH banner; SMTP greeting, SMB2 negotiate, X.224/RDP connection-request or generic TCP banner probe) with no credentials and no U1 session or runtime metadata, and compares it constant-time with that endpoint's pinned expected value (`ErrTargetIdentityMismatch` on mismatch; `ErrFingerprintUnavailable` on probe failure/timeout or when nothing can be observed); the SSH host-key probe performs the transport handshake directly with a pinned SSH transport client and requires no U1 session metadata;
  3. records a `target_identity_verified` event (IDs and fingerprint hash only, no secrets).
- No free-form host, URL, email address or package name is accepted from the agent: tools take `target_id`, `endpoint_ref`, `service_ref`, `recipient_ref`, `package_ref` and `demo_user_ref` IDs resolved from the operator descriptor.
- **No direct-egress assumption:** target traffic goes through the existing rtguard/rtnet gateway/proxy to the explicit in-scope endpoint only. Tor-only egress is M11's contract; M9 adds no direct-internet fallback and no assumption about future egress.
- **No lab target mode:** M9 adds no `lab-*` compose profile, no local DNS/mail/phishing/registry service, no `lab_profile`/`LabOnly` metadata and no `environment=lab` hard gate. Tests use unit/fake/httptest fixtures (not a deployed laboratory) plus env-gated live checks against the assigned target.

### 2.2 Collection (TA0009)

- **`session_collect` internal tool** (control plane): collect exactly one file from an existing U1 session (`dind`, `qemu` or `cloud`) through the U1 session operation `file_download`.
  - Strict allowlisted absolute path prefixes per platform:
    - Linux: `/tmp/rt-collect/`, `/var/tmp/rt-collect/`, `/home/rt/collect/`, `/var/log/rt-collect/`.
    - Windows: `C:\ProgramData\rt\collect\`, `C:\Windows\Temp\rt-collect\`.
  - Reject non-absolute paths, `..`, glob metacharacters, NUL/control/newline, trailing separators, paths longer than 1024 bytes, prefix escapes, and symlinks (verified remotely with a fixed stat command before download).
  - Caps: default 1 MiB, minimum 1 byte, maximum 8 MiB per call; exactly one file per call.
  - Requires U1 shared approval (`session_action` kind, approval class `collection`), single-use, hash-bound to engagement/session/path/max bytes/action. The session host must resolve to an assigned-target endpoint in scope.
  - Result: artifact `untrusted` with SHA-256, size and provenance `{session_id, session_action_id, remote_path, tool:"session_collect"}`; redaction through `vault.Redactor` + `intel.RedactSecrets`; a `loot_items` row (kind `file`) referencing the artifact; audit events `collection_requested` / `collection_completed` / `collection_failed` (IDs and counts only, never file bytes or secrets).
- **Target file collection** is already delivered by M6 `ToolRunSpec.CollectFiles` + `ParseToolOutputFiles`; M9 consumes those artifacts in `stage_data` and does **not** add a second target collector.
- **`stage_data` internal tool** (control plane, no network): bounded staging/archive of existing artifacts (`T1074`, `T1560`).
  - Inputs: 1–64 artifact IDs, format `tar.gz` or `zip`, optional `max_total_bytes` default 8 MiB and hard max 32 MiB, 256 entries max.
  - Deterministic archive (sorted entry names, zeroed timestamps), per-entry SHA-256 manifest, and `vault.Redactor.RedactBytes` applied to **every** archive entry (text and binary alike; a binary fixture containing a sentinel secret proves redaction), output artifact `generated` with provenance, event `data_staged`.
- **Screenshot evidence (T1113) extends M6 `gowitness_scan` in place** (browser evidence): when the canonical optional image `pwnix-tools-browser:local` (M6 Task 7) is verified, M9 adds `T1113` to the existing `gowitness_scan` manifest and hardens its existing file parser with a PNG magic check, image decode with maximum 4096×4096 dimensions, metadata-stripping re-encode, and a 4 MiB cap. M9 creates **no second manifest and no second image registration** for the same binary. If the image is skipped, M6 already ships no manifest; M9 writes a `browser_screenshot` capability skip record and a capability test asserts no M9 manifest exists.
- **Windows-VM screenshots** are **deferred** with a documented reason: the assigned-target session contract has no screen-capture operation. M9 does not invent one.
- **Clipboard / Input Capture** (`T1115`, `T1056.001`) are **deferred**: they require an interactive desktop and a pinned capture agent; keylogging is invasive without adding detection value. No tool, no manifest, documented skip.
- **Email / SharePoint / OneDrive collection** (`T1114`, `T1213`) is **deferred**: the repository has no M365/Entra pack or scope (M8 explicitly lists it as a non-goal). If such a pack lands later, collection extends `session_collect`/intel providers rather than adding a parallel subsystem.

### 2.3 Exfiltration (TA0010)

- **`exfil_stage` internal tool** (control plane, no network, low risk):
  - Generates a synthetic canary payload only: marker `RT-CANARY-<short engagement>-<short run>-<16 hex nonce>` plus deterministic filler; **no caller-supplied content and no third-party data**.
  - Caps: default 64 KiB, max 1 MiB (HTTP/C2), max 64 KiB for DNS; TTL default 30 minutes, max 120 minutes.
  - Optional DNS plan: precomputed base32 labels (each ≤63 characters, total ≤64 KiB) so the sender only issues exact labels.
  - Stores the payload artifact and a manifest artifact `{marker, sha256, bytes, channel_plans, expires_at}`; event `exfil_staged`. Staging is local: class `internal`, approval class `collection`, `requires_approval:false`; the send is the step-up.
- **`exfil_send` manifest** (`pwnix-tools-exfil:local`, fixed `rt-exfil` argv):
  - Destinations are a closed code-level allowlist, never agent-supplied URLs/hosts: `oast-http` (U5 OAST HTTP endpoint), `oast-dns` (U5 OAST correlation DNS), `target-smb` (the assigned target's SMB service), and `target-c2` handled by `exfil_c2_send`. Each target destination must exist in the assigned-target descriptor with an explicit in-scope port.
  - `staged_artifact_id` is bound to the canary-only invariant before approval or sandbox: the referenced artifact must carry provenance `tool:"exfil_stage"`, its payload marker must match `RT-CANARY-...`, its manifest artifact must exist with matching SHA-256/size/`expires_at`, and the requested `destination_id` must be one of the manifest's channel plans for the requested action. Anything else (including a collection/staging artifact) is rejected with `ErrStagedArtifactInvalid`.
  - Techniques: `T1048` (alternative protocol over DNS/SMB), `T1567` (harness-controlled mock HTTP web service only), `T1030` (size caps), `T1029` (bounded `repeat` 1–3 with `interval_s` 0–60, total wall clock ≤120 seconds).
  - Approval class `exfiltration`, risk high, `requires_approval:true`; proxy for HTTP, L3 gateway for DNS/SMB with explicit authorized ports (`53`, `445`); SMB requires a `credential_ref` resolved transiently (never in argv/events).
  - Wrapper output is a strict JSON metric `{channel, destination_id, bytes_sent, marker, status}`; parser is bounded and redacted.
  - Cleanup: SMB uploaded file removed through a fixed scoped command and verified; staged artifacts expire by retention; OAST session lifecycle is U5's; C2 uploads are removed by `exfil_c2_send` cleanup. SMB and C2 actions, which mutate target state, each register a `cleanup_actions` row and attestation; HTTP/DNS actions record the U5 OAST session lifecycle and staged-artifact TTL in their result instead of a second cleanup row.
- **`exfil_c2_send` internal tool**: uploads the staged canary through an existing U3 C2 session (`file_upload`) assigned to the target, approval class `exfiltration`, max 1 MiB, fixed remote path allowlist, canary binding as above, cleanup + attestation, `T1041`.
- **Explicitly excluded**: physical exfiltration (`T1052`, `T1052.001`), any real third-party service (Dropbox, Pastebin, GitHub, Telegram, webhooks outside the harness), and any real user/target data. The only data is synthetic canaries.
- Tests use fake HTTP/DNS/SMB/C2 listeners; env-gated live checks run only with `PWNIX_M9_TARGET_SMOKE=1` and an assigned target, and record truthful skips. No fake success.

### 2.4 Stealth / Defense impairment (TA0005 / TA0112) — assigned target only

- **`defense_impairment` internal tool** with a fixed action allowlist (five actions; `Action.TechniqueIDs` is a slice so an action may map to several ATT&CK IDs):
  - `amsi_patch` → `T1562.001` (AMSI/ETW tool impairment atomic).
  - `etw_patch` → `T1562.001`.
  - `process_inject` → `T1055`.
  - `log_tamper` → `T1562.002` (Windows event log tamper).
  - `log_clear` → `T1070.001` (Windows event log clear).
- Real actions resolve the curated atomic from U3 `emulation.Catalog` and execute its fixed command through the assigned target's authorized Windows service (WinRM endpoint from the target descriptor) with M9's own allowlist/validation. M9 does not call the lab-gated `emulation.Runner` and does not relax its `LabOnly` gate. If the assigned target has no Windows endpoint, the pinned atomic is unavailable, or WinRM is unavailable, the action fails closed with a clear reason or records an explicit documented skip.
- Every action:
  - resolves the assigned target (`target_id`, `endpoint_ref`) and pins its fingerprint before execution,
  - requires explicit operator step-up approval with approval class `defense_impairment` (maximum: no campaign rule may auto-allow it) and schema `approval_id`/`approval_hash` bound to the exact action,
  - consumes caps (`actions`, `hosts`),
  - registers cleanup/restore **before** execution,
  - records a U2 `attack.Recorder` ATT&CK step,
  - runs restore, verifies it, and writes an attestation; failure retries once, then records `cleanup_failed` + escalation (never claims cleaned).
- A policy-only test proves the tool is step-up even when the engagement would auto-allow other tools; scope and fingerprint mismatches are denied even with a valid approval. No host command is ever executed.

### 2.5 Purple-team detection validation

- **Sigma ingestion** into the existing U2 `kb_detection_rules` table + `kb_detection_rules_fts` through the U2 offline pack path (`curator.OfflinePackStore.IngestPack`, invoked by `cmd/rtsigmafetch --ingest`). No new table, no migration, and M9 writes no `PWNIX_KB_PACKS_DIR`.
  - Source: pinned `SigmaHQ/sigma` archive (commit + SHA-256 verified at execution), curated allowlist of Windows/Linux/network rules whose logsource maps to M9 telemetry.
  - Strict YAML parse (≤256 KiB/rule), ATT&CK tag mapping from `attack.tXXXX[.YYY]`, required title/id/level/logsource/detection.
  - U2 pack provenance `{source:"sigmahq", source_url, source_version:<commit>, fetched_at}` (the exact envelope fields), license copied verbatim from the pinned upstream LICENSE (expected DRL-1.1 for rules; verified, never guessed), trust `untrusted`; per-rule path/SHA-256 are recorded in the M9 ingest-manifest JSON file because the U2 strict envelope has no per-rule provenance field.
  - Dedupe by the U2 unique `(technique_id, source, name)` identity; untrusted Sigma never overwrites verified/operator content.
- **Telemetry collection** (file-based only, from the assigned target and harness):
  - Windows: bounded PowerShell `Get-WinEvent` JSON export through the U3 WinRM helper (Security/System/PowerShell channels) on the assigned target.
  - Linux: bounded `collect_file` reads of declared log paths on the assigned target.
  - Harness: `events`, `rtguard`/`rtnet` audit, U5 OAST interactions, SMB/C2 service logs.
  - A SIEM container profile is **deferred**: it adds a large unpinned service surface without changing the validation logic; file-based telemetry is deterministic and sufficient. The collector interface leaves room for a future SIEM adapter.
- **Bounded Sigma matcher** (Go, no external engine):
  - Supported: logsource `product`/`category`/`service` via a documented mapping; selection maps with `contains`, `startswith`, `endswith`, `re`, `all`, `exists`; lists = OR; condition `and`/`or`/`not`/parentheses/`1 of them`/`all of them`/`1 of selection*`; case-insensitive strings.
  - Unsupported (aggregation `|count`, `near`, `base64offset`, field references, unknown modifiers) are recorded as `unsupported_rule` with the exact reason; never silently treated as a match.
- **Coverage runner**: executes a curated technique list through an M9 assigned-target atomic adapter over U3 `emulation.Catalog` and the target's WinRM/session (not the lab-gated `emulation.Runner`), collects telemetry, loads Sigma rules by technique from the U2 KB, matches, and produces:
  - a coverage report artifact (Markdown + JSON): per technique `detected|missed|no_rule|not_executed|unsupported_rule`, matching rule IDs, telemetry sources, executed test IDs, skip reasons;
  - an ATT&CK Navigator layer produced by reusing U4 `report.BuildAttackNavigatorLayer` over a `report.Document` populated only with executed techniques (detected score 100, missed score 50 following U4's existing verified/partial mapping, unexecuted absent).
- No fake detections: a technique is `detected` only when a real Sigma rule matches a real collected telemetry event. Deterministic fixtures prove positive and negative cases. Env-gated live runs (`PWNIX_M9_TARGET_PURPLE=1`) record actual results or a truthful skip.

### 2.6 Impact simulation (TA0040) — non-destructive by default

- **`impact_simulate` internal tool** (fixed action allowlist, through an existing U1 session to the assigned target):
  - `destructive` defaults to **false** and is an explicit per-call field.
  - Non-destructive actions: `canary_create`, `canary_modify`, `config_toggle_restore`, `detection_time` (write a canary marker and measure telemetry detection time; no destructive side effect).
  - Destructive-mode actions (only in `destructive=true`): `canary_encrypt_restore` (encrypt a canary dataset with an in-memory recoverable key, then restore and verify), `canary_delete_restore` (delete a canary file after backup, then restore), `service_stop_restart` (stop/restart a harness-controlled service on the assigned target), `deface_marker` (write a marker into an assigned web root, then restore).
  - Every action has a fixed command spec, an exact allowlisted target under the assigned-target workdir (`/tmp/rt-impact/`, `C:\ProgramData\rt\impact\`), a backup taken before the action with SHA-256 recorded, a restore command, a post-restore SHA-256 verification, and an attestation `{action, backup_sha256, restored, verified}` stored on the cleanup action.
- **Destructive mode requires ALL of the following, enforced server-side:**
  1. Engagement policy explicitly enables impact simulation: a campaign rule with `action_class:"impact"` and, for destructive mode, `action_class:"impact_destructive"` resolving to `step_up` (constants are M9 policy strings inspected explicitly; campaign rules are JSON data, not a Go enum). The manifest action must also be in the destructive allowlist and the assigned target kind must be `sandbox` or `honeypot`.
  2. **Two-key owner confirmation:** the Supervisor may only *request* an `impact_confirmation` approval (`ApprovalKindImpactConfirmation` — the V5-owned constant/kind reused by M9, not re-added; `approval.Service.Request`, existing approvals table/route). The human owner/operator must decide it through the existing operator-authenticated approvals API; the Supervisor/AI cannot decide or self-approve. A separate per-invocation `tool_invocation` approval is also required. Both approvals are single-use and hash-bound to the action plan; the `impact_confirmation` consumed ref is recorded in the attestation.
  3. **Preconditions verified and audited before any side effect:** the collection/evidence phase for the run is complete (collection node done or `collection_completed` event), every artifact referenced by the action reads back with a matching SHA-256/size, the action's decryption is verified where applicable (`canary_encrypt_restore` proves the in-memory key decrypts a copy before encrypting; other actions record `DecryptionVerified=true` as documented not-applicable), no pending approvals for the run, and every target finding is `verified` with no pending verification replay. The precondition checker records a boolean summary event `impact_preconditions_checked` (no secrets) and fails closed on any false value.
  4. Assigned-target only: target resolved from the descriptor, fingerprint pinned, reversible allowlisted action, backup/restore/cleanup/attestation, and never an unassigned system.
- Irreversible destructive actions (real data deletion beyond canaries, wiper, ransomware, DoS) remain **out of scope even in destructive mode**; only canaries with guaranteed restore are allowed. Default policy stays `destructive=false`; the operator can enable it per engagement and per call.
- Tests: default false deny in production; missing owner confirmation deny; Supervisor cannot self-approve; incomplete preconditions deny before action; destructive true with all gates on an assigned sandbox only; restore/attestation; no host impact; audit without secrets; unavailable session/endpoint documented skip.

### 2.7 Initial Access (TA0001) against the assigned target

No local lab services, no fake-domain DNS deployment, no external parties. Each capability requires an operator-provided assigned-target service; when absent it is a documented skip and no tool runs.

- **Phishing simulation** (`phishing_simulate` internal tool):
  - Uses the assigned target's operator-provided mail endpoint (`smtp_service_ref` kind `smtp`), landing endpoint (`landing_service_ref` kind `http_landing`) and capture endpoint (`capture_service_ref` kind `http_capture`, required for `credential_capture` together with `demo_user_ref`). Recipient addresses come only from operator `recipient_ref` entries; no free-form email, domain or URL.
  - The inert attachment marker (`.lnk`/`.hta`/macro-like text) contains only a marker and the assigned landing URL, never executable code. The capture page is operator-provided; the tool accepts only operator-seeded demo users and never stores a submitted password (constant-time comparison; stores username + match boolean + timestamp).
  - Payload delivery to the assigned target session is a marker download into an allowlisted target directory; no code execution and no exploit.
  - No real email addresses/domains, no external SMTP, no real user credentials. If the assigned target has no SMTP or landing service, the capability is skipped with a reason. An Evilginx-style proxy is a documented skip: it is not digest-pinnable/license-verified and the operator-provided landing page is used instead.
- **External Remote Services (T1133)** (`remote_access_check` tool): tests operator-assigned target endpoints only (SSH, SMB, WinRM, RDP), reusing the U2 tool allowlists (`netexec`, `winrm_powershell`, `kerbrute`, Impacket; `evil-winrm` is a documented skip because pinned 4.1 has no non-interactive `-x`/`--exec`) and adding only SSH/RDP wrappers that the post-M8 inventory lacks. Curated username/password lists from M6 `users-small`/`passwords-small`, max 20 combinations per invocation, 1 attempt/second, per-host cap, high approval, scope check, audit. VPN appliances are a documented skip.
- **Valid Accounts (T1078)**: reuse the U1 vault credential flow and `credential_ref`; no new credential store.
- **Supply-chain target simulation (T1195)** (`supply_chain_simulate` internal tool): resolves, downloads and verifies an operator-provided fake package (`package_ref`, `version_ref`; an unknown package or a version that does not match the descriptor is rejected) from the assigned target's `package_registry` service. Never publishes to real npm/PyPI/GitHub; no real ecosystem contact; all artifacts are local fixtures. If the assigned target has no registry service, the capability is skipped.
- **Out of baseline with reasons**: drive-by compromise (T1189; no browser exploit), hardware additions (T1200; no physical device), trusted relationship (T1199; no federated tenant), and spearphishing via a third-party service (T1566.003; no third-party service channel is simulated). These are documented skips, never faked.
- Guards/tests: unassigned/out-of-scope endpoint deny; fingerprint mismatch deny; inert payload; approval required; cleanup; audit; redaction; no external callback except the declared OAST destination.

### 2.8 APT deepening workstream

- **Campaign playbooks** on the U2 playbook system (`internal/playbooks` catalog, `run_playbook`), each ATT&CK-mapped with curated tool allowlists, preconditions, expected evidence, cleanup, verification and approval:
  - `apt-ad-chain`: recon → credential access → lateral → collection → exfil.
  - `apt-phishing-chain`: `phishing_simulate` → valid-account use via `netexec_action auth_check` → post-access marker.
  - `apt-windows-chain`: `winrm_powershell` against the assigned target's Windows endpoint (`evil-winrm` 4.1 is skipped: no non-interactive `-x`/`--exec`).
  - `apt-cloud-chain` is a documented skip (capability skip record `apt_cloud_chain`): Prowler/ScoutSuite need a U3 cloud account/`credential_ref` and `CloudEnabled` outside the assigned-target descriptor, and T1078.004 stays deferred.
  - Playbooks set `environment:"any"` (U2's allowed enum) so the run follows the engagement's own environment; M9 adds no environment gate of its own and only requires the assigned-target authorization record. Rubeus/Mimikatz/Pacu/Stratus/SharpHound remain lab-profile-gated in their owning phases and are documented skips.
- **Pack deepening only where tools already exist/are planned and flags are verified at execution:** Impacket safe action allowlist extension (`rpcdump` read-only; still no `psexec`/`smbexec`/`ntlmrelayx`/file read), NetExec/WinRM (`winrm_powershell`) from U2; `evil_winrm_exec` is omitted because pinned evil-winrm 4.1 has no non-interactive `-x`/`--exec`. Certipy is not modified: U2 Task 7 defines JSON-only `find`/`enum_ca`/`auth` (`ca`/`req`/`account` removed for pinned 5.1.0), and no PFX/private key/ccache is ever persisted (decisions §3). Rubeus/Mimikatz/Pacu/Stratus/SharpHound stay lab-profile-gated in their owning phases and are documented skips for M9; BloodHound collection uses only U2 `bloodhound_collect` when a playbook includes it (these playbooks do not). No new unpinned/unknown tool; a capability needing a tool outside the inventory is a documented skip (verify-pin-or-skip).
- **Boundary:** no zero-day, no real malware, no real infrastructure, no external target beyond the assigned target; playbooks are cleaned up.

### 2.9 Resource Development boundary

**Real VPS/domain purchases are NOT done by this harness.** Resource Development (TA0042) simulation is limited to the operator-provided assigned-target services and existing harness components (C2 containers in `dind`, self-signed certificates where the assigned target provides them). Real external infrastructure belongs only to an authorized live engagement run by the operator, outside automated tests. M9 never acquires real infrastructure; technique IDs T1583/T1587/T1588/T1608 are listed as assigned-target simulation context, not real acquisition.

## 3. Architecture and contracts

### 3.1 Extension map (no duplicates)

| Capability | Extends (owner) | Exact extension point |
|---|---|---|
| Assigned-target resolution | U1/M2 | `scope.Matcher`, `EngagementPolicy.AssignedTargetsJSON` (additive JSON, no migration), `vault.Service` (`credential_ref`), `domain` validation |
| Collection from sessions | U1 | `sessions`/`session_actions` store + session job pipeline (`file_download`), `approval.Service`, `vault.Redactor`, `loot_items`, `artifacts` |
| Staging/archive | M6/M2 | `artifacts.Store`, M6 archive helpers (`internal/sandbox/archive.go`); M6 only builds single-file tar, so M9's multi-entry deterministic archive is new but reuses its header/uid-gid conventions |
| Screenshot evidence | M6/M8 | Extends the existing M6 `gowitness_scan` manifest and `gowitness-files` parser in place (`pwnix-tools-browser:local` optional image, `T1113`, PNG validation/re-encode); no second manifest or image registration |
| Exfil HTTP/DNS | U5 | `internal/research/oast.go` OAST sessions/interactions, `oast_sessions`/`oast_interactions`, correlation domain |
| Exfil C2 | U3 | `internal/services` Sliver profile + U1 sessions/session actions (`file_upload`) |
| Exfil SMB | U2/M6 | Assigned target SMB service + `smbclient` from `pwnix-tools-apt:local` |
| Defense impairment | U3/U2/U1 | `emulation.Catalog` (M9 assigned-target adapter; the lab-gated `emulation.Runner` is not called), `attack.Recorder`/`RegisterCleanupForPersistence`, `approval.Service`, `CapTracker`, cleanup orchestrator, U3 `winrm` |
| Impact simulation | U1/U2/U3 | U1 sessions/`session_actions` (`exec`), `approval.Service` (`impact_confirmation` + `tool_invocation` kinds), `CapTracker`, `attack.Recorder`, cleanup orchestrator/`CleanupAction` |
| Initial Access | U2/U3/U5 + assigned target | Assigned target SMTP/landing/registry/remote endpoints, U3 WinRM, U5 OAST conventions, M6 `users-small`/`passwords-small` data, U1 vault (`credential_ref`), existing approvals/caps |
| APT campaign playbooks | U2 | `internal/playbooks` catalog/spec/compiler, `run_playbook`, `attack.Recorder`, existing manifests/allowlists (`nmap_scan`, `impacket_action`, `netexec_action`, `winrm_powershell`; `evil_winrm_exec` omitted/fail-closed because pinned 4.1 has no `-x`/`--exec`) and M9 internal tools; cloud/lab-gated tools are documented skips |
| Sigma rules | U2 | `kb_detection_rules` + FTS + `curator.IngestPack`/`OfflinePackStore`; no new table |
| Detection matching | M9 | New `internal/detection` package |
| Coverage report | U4/U5 | U4 `report.BuildAttackNavigatorLayer`; U5 `BenchmarkMetrics` gated/skip conventions |
| Planner/tools/API | M8 | `plannerToolAvailability` dynamic inventory, shared registry, `/api/v1/tools` metadata |
| Race/CI | M8/U6 | `scripts/race-tests.sh` package list, `scripts/ci-docker.sh`, U6 pin manifest |

M9 must never add approval tables/routes/hash functions, KB tables, a second Atomic catalog, a second Navigator builder, or a second benchmark framework.

### 3.2 Policy extension

- New pack constants (single source `internal/policy/policy_m9.go`): `collection`, `exfiltration`, `defense-impairment`, `attack-validation`, `impact`, `initial-access`, `apt-campaign`.
- New classes: `collection`, `exfiltration`, `defense_impairment`, `impact`, `initial_access`.
- New approval classes: `collection`, `exfiltration`, `defense_impairment`, `impact`, `initial_access`; `exfiltration`, `defense_impairment`, `impact` and `initial_access` are dangerous (step-up) and appended to the default step-up classes, while `collection` is **not** in the dangerous set: it requires per-invocation approval only when the tool declares `requires_approval`. `policy.evaluateRiskBased` gets an explicit case for every M9 class (collection low-risk allows and is upgraded by `requires_approval`; the other four require approval), tested under both `risk_based` and `strict`.
- No new lab profile value: M9 does not use `lab_profile`/`LabOnly` at all.
- Caps: `actions`, `hosts`, `accounts`, `sessions` reuse U1 `policy.CapTracker`; byte/time caps are per-invocation fields, not new cap metrics.

### 3.3 Data flow

```
Operator assigns target (authorization record + endpoints + credential refs + pinned fingerprint)
  → M9 tool resolves target (scope allowlist, fingerprint pin)
  → planner (M8 dynamic inventory includes M9 tools)
  → worker
  → session_collect / stage_data / exfil_stage / exfil_send / exfil_c2_send / defense_impairment / impact_simulate / phishing_simulate / remote_access_check / supply_chain_simulate / coverage_validate
  → U1 policy/approval/caps → U1 sessions/runtime or U3 emulation/C2 or M6 sandbox
  → artifacts (untrusted, redacted, provenance) + loot + attack_steps + cleanup_actions
  → detection telemetry (file-based) → Sigma matcher → coverage report + U4 Navigator layer
  → UI/SSE + report artifacts
```

## 4. ATT&CK technique matrix

Exact IDs are verified at execution against `attack.mitre.org`; the IDs below are the candidate set recorded now (no invented sub-technique numbers beyond this list). Rows that list several IDs are expanded by the `attcoverage` registry into one entry per exact ID (each with its own status); per-ID overrides are called out in the row.

| ID | Technique | Workstream | M9 status | Mechanism |
|---|---|---|---|---|
| T1005 | Data from Local System | Collection | Implemented | `session_collect` local session |
| T1039 | Data from Network Shared Drive | Collection | Implemented where the session targets a share | `session_collect` over SMB session path |
| T1074 / T1074.001 | Data Staged / Local Data Staging | Collection + Exfil | Implemented | `stage_data`, `exfil_stage` |
| T1560 / T1560.001 | Archive Collected Data / Archive via Utility | Collection + Exfil | Implemented | `stage_data` tar.gz/zip |
| T1113 | Screen Capture | Collection | Implemented only if browser image verified (extends M6 `gowitness_scan`) | PNG evidence hardening on `gowitness_scan` |
| T1115 | Clipboard Data | Collection | Deferred | skip record |
| T1056 / T1056.001 | Input Capture / Keylogging | Collection | Deferred | skip record |
| T1114 | Email Collection | Collection | Deferred | no M365 pack |
| T1213 | Data from Information Repositories | Collection | Deferred | no SharePoint/OneDrive pack |
| T1041 | Exfiltration Over C2 Channel | Exfiltration | Implemented | `exfil_c2_send` |
| T1048 | Exfiltration Over Alternative Protocol | Exfiltration | Implemented (DNS/SMB) | `exfil_send` |
| T1567 | Exfiltration Over Web Service | Exfiltration | Implemented against harness-controlled mock only | `exfil_send` HTTP |
| T1030 | Data Transfer Size Limits | Exfiltration | Implemented | size caps/chunking |
| T1029 | Scheduled Transfer | Exfiltration | Implemented bounded | `repeat`/`interval_s` caps |
| T1052 / T1052.001 | Exfiltration Over Physical Medium | Exfiltration | Excluded | no physical medium |
| T1562 / T1562.001 | Impair Defenses / Disable or Modify Tools | Defense impairment | Implemented on assigned target | `defense_impairment` atomics |
| T1562.002 | Disable Windows Event Logging | Defense impairment | Implemented on assigned target | `log_tamper` |
| T1055 | Process Injection | Defense impairment | Implemented on assigned target | `process_inject` |
| T1070 / T1070.001 | Indicator Removal / Clear Windows Event Logs | Defense impairment | Implemented on assigned target | `log_clear` |
| T1485 | Data Destruction | Impact | Implemented assigned-target, canary restore only | `canary_delete_restore` |
| T1486 | Data Encrypted for Impact | Impact | Implemented assigned-target, canary restore only | `canary_encrypt_restore` |
| T1489 | Service Stop | Impact | Implemented assigned-target | `service_stop_restart` |
| T1490 | Inhibit System Recovery | Impact | Implemented assigned-target, reversible config only | `config_toggle_restore` |
| T1491 / T1491.001 | Defacement / Internal Defacement | Impact | Implemented assigned-target | `deface_marker` |
| T1565.001 | Stored Data Manipulation | Impact | Implemented assigned-target | `canary_modify` |
| T1498 / T1499 | Network / Endpoint Denial of Service | Impact | Excluded | DoS remains out of scope |
| T1566 / T1566.001 / T1566.002 | Phishing / Spearphishing Attachment / Link | Initial Access | Implemented against assigned target services | `phishing_simulate` (operator SMTP/landing endpoints, inert markers) |
| T1566.003 | Spearphishing via Service | Initial Access | Deferred | Only operator-provided mail/landing services exist; no third-party service channel is simulated (documented skip) |
| T1133 | External Remote Services | Initial Access | Implemented against assigned target | `remote_access_check` with assigned SSH/SMB/WinRM/RDP endpoints |
| T1078 / T1078.002 | Valid Accounts / Domain Accounts | Initial Access | Implemented (reuse) | U1 vault `credential_ref`, no duplicate store |
| T1078.004 | Valid Accounts: Cloud Accounts | Initial Access | Deferred | No M9 task exercises a cloud account; U3 cloud credential paths stay outside M9 (documented skip) |
| T1195 / T1195.001 / T1195.002 | Supply Chain Compromise / Software Dependencies and Development Tools / Software Supply Chain | Initial Access | Implemented when assigned target has a registry | `supply_chain_simulate` against the target registry service |
| T1195.003 | Compromise Hardware Supply Chain | Initial Access | Excluded | No physical hardware in scope |
| T1189 | Drive-by Compromise | Initial Access | Excluded | No browser exploit; documented skip |
| T1200 | Hardware Additions | Initial Access | Excluded | No physical device; documented skip |
| T1199 | Trusted Relationship | Initial Access | Excluded | No federated tenant; documented skip |
| T1583 / T1587 / T1588 / T1608 | Resource Development (Acquire Infrastructure / Develop Capabilities / Obtain Capabilities / Stage Capabilities) | Resource Development | Assigned-target context only | operator-provided target services and existing harness components; **never** real VPS/domain purchases |

## 5. Safety, approval, secrets, target gating

- Every call goes through strict JSON Schema (`additionalProperties:false`), role allowlist, scope pre-check, U1 policy v2/approval/caps, sandbox hardening and untrusted output handling.
- No secrets in args, argv, events, artifacts, prompts, reports or logs: `credential_ref` only, `vault.Redactor` + `intel.RedactSecrets` before persistence.
- Assigned-target only: explicit in-scope endpoint, authorization record, fingerprint identity pin, `credential_ref`, no free-form host/URL/email/package, no unassigned system, no lab target mode, no direct-egress assumption (M11 owns Tor-only egress).
- Canary-only exfiltration: no API accepts arbitrary payload bytes or an arbitrary destination.
- Defense impairment: step-up approval, cleanup-before-execution, attestation-after, assigned target only.
- Impact simulation: `destructive=false` default, two-key owner confirmation (Supervisor can request but never decide), verified collection/decryption preconditions before any side effect, backup/restore/attestation, canaries only, sandbox/honeypot target for destructive mode; irreversible real-system destruction is refused even in destructive mode.
- Initial Access: assigned-target services only, inert marker payloads (no executable code), operator-seeded demo credentials only (a submitted password is never stored), curated credential lists with rate caps, assigned package registry only (never npm/PyPI/GitHub), high approval, cleanup, audit and redaction. No external SMTP, no real email address, no real domain, no real user credential, no real infrastructure purchase. Absent assigned service → documented skip.
- Untrusted content (Sigma rules, telemetry, logs, target files) is nonce-wrapped in prompts and never changes policy/scope/approval/tool enablement.
- Untrusted telemetry is parsed with bounds; no eval, no shell interpolation.
- **U6 hand-off:** U6 executes before M9. M9 adds artifact kinds (coverage report, Navigator layer, canary payload/manifest, staged archive, telemetry batch) and API routes (`/api/v1/attack-coverage/*`, `/api/v1/collection/*`, `/api/v1/exfil/*`); the `impact_confirmation` approval kind is V5-owned and reused by M9 (verified absent before V5; no duplicate kind/table added by M9). M9 Task 15 re-runs U6's retention reference schema-audit, backup/restore/drill, security route/secret scan, metrics required-table checks and certification steps against them and records pass or truthful skip.
- Fail-closed: missing image/pin/service/session/scope/approval/target/telemetry → explicit failure or documented skip, never fake success.

## 6. Non-goals and deferred decisions

Explicitly out of scope for M9, with reasons:

- **No lab target mode in M9; assigned target only**: M9 deploys no local lab (no `lab-*` compose profiles, DNS/mail/phishing/package-registry services, mock EDR, or `lab_profile`/`LabOnly` gating). Every target-facing action runs against the operator-assigned target (partner-provided sandbox, honeypot or server) recorded in the engagement authorization.
- **Irreversible real-system destruction (wiper, ransomware, real data deletion, DoS)**: intentionally excluded, even in `impact_simulate` destructive mode. M9 only performs reversible canary actions with guaranteed restore and attestation; this boundary is documented and tested. (Non-destructive impact simulation is in scope per §2.6.)
- **Mobile ATT&CK / ICS ATT&CK / IoT**: Mobile coverage is M10 platform-expansion scope (cross-link: `docs/superpowers/specs/2026-12-18-pwnix-platform-expansion-addendum.md`); ICS/OT/IoT remain permanent M9 non-goals. No mobile, ICS or IoT tooling, target descriptors, or deployment surface is added by M9; adding them is a new platform, not a coverage extension.
- **macOS tooling**: the harness targets Linux/Windows workloads; there is no macOS target or runner.
- **Real third-party exfiltration**: never. Only harness-controlled or assigned-target destinations and synthetic canaries.
- **Real credential/key theft outside the authorized target**: the vault path (U1–U3) stays the only credential path; M9 does not add theft.
- **Production AV/EDR tampering**: hard no; M9 performs only ATT&CK-mapped impairment atomics on the assigned target with approval/cleanup/attestation.
- **Real external infrastructure, real phishing or real supply-chain publication**: never done by the harness. M9 uses operator-assigned target services and never purchases a VPS/domain, sends real email, or publishes a package to npm/PyPI/GitHub.
- **Real malware / zero-day / weaponized payloads**: M9 payloads are inert markers; APT playbooks use existing planned tooling with curated allowlists, not malware.
- **Drive-by compromise, hardware additions, trusted relationship, third-party spearphishing service**: excluded from the Initial Access baseline; documented skips.
- **M365/Entra, Kubernetes, Linux/macOS packs**: future candidates; M8 already lists several as non-goals.
- **SIEM container profile**: deferred; file-based telemetry is the M9 contract.
- **Clipboard/Input Capture, Windows-VM screenshots, M365 collection**: deferred as described in §2.2.

## 7. Testing and acceptance

- Unit/fixture tests for every assigned-target resolver, path allowlist, cap, archive plan, canary generator, destination allowlist, Sigma parser/matcher, telemetry normalizer, coverage report and Navigator layer.
- Fake HTTP/DNS/SMB/C2 listeners and fake WinRM/dind/atomic runners for deterministic e2e; no real third-party network. These are test fixtures, not a deployed laboratory.
- Security tests: no arbitrary destination, no real user data, no secret in any persisted surface, scope and fingerprint mismatch denied even with approval, approval replay/double-consume/expiry/tamper rejected, cleanup attestation, no host command; impact default-false, missing owner confirmation, Supervisor self-approval and incomplete preconditions all denied before side effects.
- Purple-team determinism: positive and negative telemetry fixtures per curated rule; a technique is never `detected` without a matching rule+event pair.
- Env-gated live checks against the assigned target: `PWNIX_M9_TARGET_SMOKE=1` (collection/exfil/stealth/impact/initial access) and `PWNIX_M9_TARGET_PURPLE=1` (coverage) print explicit skips when the assigned target or its services are absent and record actual results otherwise.
- Full Docker verification: `docker compose run --rm gotool go test ./... -count=1`, `go vet`, `gofmt`, `go build`, race subset, `docker compose run --rm web npm test` and `npm run build` with config restore, U6 pin verification, M8 CI script.
- U6 hand-off re-verification: after M9 artifacts/routes/approval kind exist, re-run the U6 retention reference schema-audit, backup/restore/drill, security route and secret scans, metrics required-table checks and certification subset; record actual results or exact skip reasons in the acceptance report.
- Docs contract test: the ATT&CK matrix in `docs/guides/attack-coverage.md` matches `attcoverage.Techniques()` exactly.

## 8. Exit criteria

1. `session_collect`, `stage_data`, `exfil_stage`, `exfil_c2_send`, `defense_impairment`, `impact_simulate`, `coverage_validate`, `phishing_simulate`, `remote_access_check`, `supply_chain_simulate` exist in the shared registry with strict schemas, role policy, approval/caps integration, bounded execution and tests; `exfil_send` exists as a manifest only when its pinned image is verified (documented skip with capability tests otherwise), and screenshot evidence extends M6 `gowitness_scan` only when `pwnix-tools-browser:local` is verified (no second manifest).
2. Assigned-target resolution is enforced for every target-facing tool: authorization record active, endpoint in scope with exact port/protocol, fingerprint pinned, credentials via `credential_ref`; no lab target mode and no direct-egress assumption.
3. Collection paths are allowlisted and capped; artifacts carry provenance and are redacted; loot rows are created; no real user data outside an authorized engagement.
4. Exfiltration uses synthetic canaries only, harness-controlled or assigned-target destinations only, bounded bytes/time/repeat, approval, cleanup and audit; no third-party destination is reachable by construction; staged artifact binding rejects non-canary artifacts; metrics are recorded truthfully.
5. Defense impairment actions require step-up approval on the assigned target, register cleanup before execution, produce attestation, never touch the host, and document unavailable atomic/endpoint skips honestly.
6. `impact_simulate` is non-destructive by default, requires both owner confirmation and per-invocation approval for destructive mode, verifies collection/decryption preconditions before side effects, restores and attests every action, refuses irreversible destruction, and limits destructive targets to assigned sandbox/honeypot endpoints.
7. Initial Access tools (`phishing_simulate`, `remote_access_check`, `supply_chain_simulate`) run only against operator-assigned target services with inert payloads, curated rate-capped credential lists, no real domain/email/credential, no external ecosystem contact, approval, cleanup, audit and redaction; valid accounts reuse the U1 vault; absent services and drive-by/hardware/trusted-relationship are documented skips.
8. APT campaign playbooks (`apt-ad-chain`, `apt-phishing-chain`, `apt-windows-chain`) compile and run through the U2 playbook system with ATT&CK mapping, curated allowlists, preconditions, expected evidence, cleanup, verification and approval; `apt-cloud-chain` is a documented skip (no U3 cloud account in the assigned-target descriptor; T1078.004 deferred); allowlist deepening adds no unpinned tool and no forbidden action (no `psexec`/`smbexec`/`ntlmrelayx`/file read).
9. All M9 tools appear in the M8 dynamic planner inventory and `/api/v1/tools` with non-empty metadata; UI EN/VI parity and static export build are green.
10. Full Docker test/vet/gofmt/build, web tests/build, race subset, pin verification, U6 hand-off re-verification and CI script are green; the dated acceptance report records exact commands, metrics and every skip.

## 9. Risks

- **Assigned-target availability / Windows service** for AMSI/ETW/log actions → deterministic fake-runner tests always run; live checks are gated and record a truthful skip; no fake success.
- **Target identity drift** (endpoint changes behind the same host) → fingerprint pin compared constant-time before every action; mismatch hard-denies.
- **Sigma rule drift / unsupported syntax** → pinned archive checksum, strict parse, supported-subset matcher, unsupported rules recorded with reason, no silent match.
- **Telemetry fidelity** (missing Sysmon/channels) → curated rules restricted to available channels, negative fixtures, coverage marks `no_rule`/`not_executed` honestly.
- **OAST/SMB/C2 dependencies** for exfil destinations → fake listeners in default tests; env-gated live checks skip explicitly.
- **Post-M8 contract drift** (approval/session/emulation/KB/report names) → Task 1 mandatory re-verification gate and adaptation rule.
- **Browser image unpinnable** → capability skip, no manifest, no placeholder.
- **Staged artifact substitution** → provenance/marker/manifest hash/destination binding rejects any non-canary artifact before approval or sandbox.
- **Impact simulation abuse or irreversible side effect** → canary-only destructive allowlist, backup-before-action with SHA-256, restore verification, attestation, two-key owner confirmation, verified preconditions, sandbox/honeypot target only; irreversible real-system destruction refused by construction.
- **Phishing/supply-chain capability misuse** → assigned endpoints only, inert markers, operator-seeded demo credentials, assigned registry only, approval, network assertions and no external host allowlist; guarded tests.
- **Scope creep into Mobile/ICS/IoT/macOS or real infrastructure** → explicit non-goals and docs contract test; Resource Development is assigned-target context only.
