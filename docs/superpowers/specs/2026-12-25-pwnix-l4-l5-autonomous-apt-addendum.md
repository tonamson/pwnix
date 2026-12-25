# Pwnix — L4/L5 Autonomous APT Capability Addendum

- Date: 2026-12-25
- Status: **RECORDED — NOT STARTED** (operator directive; post-M11 addendum, tracked outside the 299-task baseline)
- Base design: `docs/superpowers/specs/2026-12-16-pwnix-design.md`
- Extends/reuses: U1 sessions/approvals/vault/cleanup, U3 C2/services/WinRM/emulation, U5 zero-day research, V3 campaign/agent skills, V5 evidence, H1–H10 tool-call harness, A1–A8 autonomous impact, M8 shared registry/planner inventory, M9 assigned-target/collection/stealth/impact/detection, M10 platform targets, M11 mandatory Tor-only egress (`docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`).
- Implementation plan: `docs/superpowers/plans/2026-12-25-pwnix-l4-l5-autonomous-apt.md`
- Operator directive report: `docs/superpowers/reports/2026-12-25-pwnix-l4-l5-autonomous-apt-operator-directive.md`

## 1. Goal

Provide the strongest practical autonomous offensive tiers to the Pwnix AI agent
and harness:

- **L4 (APT Operator):** persistent backdoor/implant with reconnect-on-demand,
  real encrypted data exfiltration with stealth profiles, defense
  evasion/impairment, and autonomous multi-step campaign execution.
- **L5 (Autonomous Zero-Day / Elite APT):** L4 plus autonomous vulnerability
  discovery and exploit generation/verification, custom payload building, and
  fully goal-driven end-to-end operation with automated reporting.

All activity remains bound to the operator-authorized engagement, scope and
assigned target (`assigned_targets_json` / M10 platform target registry). M12
adds no lab target mode. M11 Tor-only Internet target egress is a hard
prerequisite for every implant/C2/exfil/research Internet path.

## 2. What M12 changes vs M9/M10/M11 safety-by-default constraints

Inside the explicit `autonomous_apt` campaign profile only:

- **Exfiltration:** real target data is collected, staged, encrypted, compressed,
  chunked and transferred (`exfil_real_stage`, `exfil_real_send`) instead of
  canary-only. Canary flows remain for detection validation.
- **Malware/backdoor:** a first-class persistent implant/backdoor and
  cross-platform persistence install/remove/self-heal are allowed.
- **Real services/credentials/content:** operator-assigned real target hosts,
  services, recipients and `credential_ref` credentials may be used (still
  operator-authorized target only; no unassigned targets).
- **Impact:** destructive actions are allowed on any operator-authorized target
  when the campaign profile explicitly enables them; two-key owner confirmation
  may be required by profile; kill switch and audit remain mandatory.
- **Autonomy:** per-action approval is replaced by evaluation against the
  one-time operator-confirmed campaign profile. Actions outside the profile or
  outside scope fail closed.

Outside the M12 profile, existing M9/M10/M11 contracts and tests are unchanged
(no weakening of purple-team/detection/security tests).

## 3. Tier acceptance criteria

### L4 (APT Operator) — required capabilities

1. **Persistent implant/reconnect:** agent installed on authorized target
   (Linux/Windows/macOS); survives process restart/target reboot; automatic
   reconnect with backoff/jitter; multiple fallback transports; session resume;
   secure enrollment/keys; uninstall/self-heal.
2. **C2 relay:** Tor-only listener/relay (Onion Service or operator-assigned
   relay); authenticated encrypted channel; session registry and operator/AI
   command dispatch; upload/download; port-forward/pivot; replay protection.
3. **Persistence:** OS-specific persistent installation (systemd/cron/rc,
   scheduled task/service/WMI/registry, launchd); verify installed state; remove
   on operator request/TTL; durable inventory/audit.
4. **Real data collection/exfil:** collect real files/data from assigned target
   (allowlisted paths or explicit operator-selected paths per campaign profile);
   encrypt (AEAD) at stage and at rest; compress; chunk; resumable; verify
   SHA-256; support HTTP/HTTPS (H2/uTLS profile), DNS, SMB, C2 relay and implant
   channels; operator-only decryption/key custody; encrypted artifact storage.
5. **Stealth/evasion profiles:** jitter, randomized chunk sizes, padding, cover
   traffic, rate shaping, transport/TLS fingerprint profiling, optional
   obfuscation/encoding; defense impairment actions (AMSI/ETW patch, process
   injection, log tamper/clear, hook evasion, in-memory execution) with
   operator-selectable restore/cleanup.
6. **Autonomous campaign:** durable goal-driven loop (recon → access → exploit →
   privesc → lateral → persistence → collection → exfil → report/cleanup),
   auto-approval via campaign profile, replanning, crash-safe resume, budgets,
   kill switch, evidence + ATT&CK mapping + automated report.

### L5 (Autonomous Zero-Day / Elite APT) — additional capabilities

7. **Autonomous vulnerability research loop:** reuse U5 ingest/index/taint/
   SARIF/adapters; harness synthesis; coverage-guided fuzzing (go_fuzz,
   libFuzzer, AFL++, Jazzer, Atheris); crash triage/root cause/exploitability
   classification; variant/differential/patch analysis; bounded budgets,
   artifacts and reproducible evidence.
8. **Exploit/PoC synthesis and verification:** crash input → PoC/exploit
   candidate generation with mitigation probing (ASLR/NX/PIE/CET/CFG); exploit
   verification in sandbox/replica; reliability scoring; live use inside the
   same authorized campaign; fallback to operator review queue on failure.
9. **Custom payload/stager builder:** payload/stager/exploit build profiles with
   encoders/obfuscation/evasion and in-memory execution compatible with the
   implant; pinned build pipeline and hashes.
10. **Full autonomy + reporting:** operator supplies goal + authorization +
    scope + target once; engine self-directs, self-corrects and resumes without
    per-action confirmation; automated technical report/writeup/CVE notes,
    evidence custody, ATT&CK Navigator layer, exfil manifest and persistence
    inventory.

## 4. Domain/policy/model additions

- Domain/policy pack: `PackAutonomousAPT` with classes/approval classes for
  `persistence`, `stealth_evasion`, `real_exfiltration`, `implant_c2`,
  `autonomous_campaign`, `exploit_research`.
- Engagement policy adds an `autonomous_apt` campaign profile (additive JSON;
  no lab profile): `goal`, allowed action classes, scope/target allowlist,
  budgets (time/actions/tokens/bytes/hosts), `destructive`, `two_key_required`,
  exfil destination profiles, retention/TTL, kill switch state, report config.
- New durable state: implants, implant sessions, persistence records, exfil jobs
  and chunk manifests, stealth actions, autonomous campaign runs/steps,
  vulnerability-research runs, exploit candidates/attempts. Reuse existing
  sessions/artifacts/vault/approval/cleanup/attack/persistence_items/events
  where possible; allocate `000NN_m12_apt_l4l5.sql` at execution (latest
  `00030_v2_notifications_chains.sql`, next free `00031` unless advanced;
  always re-check, never edit applied migrations).
- New internal tools/manifests (names final at Task 1):
  `implant_install`, `implant_control`, `implant_uninstall`,
  `persistence_install`, `persistence_remove`,
  `exfil_real_stage`, `exfil_real_send`,
  `stealth_apply`, `stealth_restore`,
  `autocampaign_start|pause|resume|stop|status`,
  `vulnresearch_start`, `exploit_generate`, `exploit_verify`.
- Agent roles/skills: `apt_operator`, `exploit_researcher`,
  `autonomous_supervisor`; update planner/worker inventory and H1–H10 tool
  matrix; update shared registry/M8 planner availability.

## 5. Invariants adapted for M12

- **Authorization/scope:** every action resolves the active engagement and
  authorized target; unassigned/out-of-scope actions fail closed and are
  audited. No free-form target input.
- **Tor-only egress:** mandatory for all C2/implant/exfil/research/telemetry
  Internet paths; direct dial/resolver/IPv6/system DNS forbidden; failure →
  structured `tor_unavailable`, no direct fallback; real IP never persisted.
- **Secrets/keys:** implant keys, exfil keys and credential values are sealed in
  vault/secrets and never appear in plaintext in logs/events/prompts/argv/DB;
  `credential_ref` only for credentials.
- **Real exfil data:** stored encrypted at rest as target evidence with
  operator-only access; reports default to metadata/hashes/excerpts; raw data
  access is explicit, audited and retention-bounded.
- **Kill switch/pause/stop:** must stop autonomous campaigns/implants tasks and
  optionally trigger cleanup/purge as configured; pending approvals never block
  kill switch.
- **Audit/evidence:** durable append-only events for every campaign step,
  implant command, exfil job, stealth action, persistence change and exploit
  attempt; evidence artifacts hash-bound.
- **Testing:** Docker-only per repo protocol; in-process fakes/fixtures plus
  env-gated live checks (`PWNIX_M12_LIVE=1`) against operator-assigned targets;
  truthful skips only, never fake success.
- **Reuse/no duplicates:** extend existing U1/U3/U5/M9/M10/M11/A1–A8/H1–H10/
  campaign/chaingraph/report/attcoverage contracts; do not duplicate registries,
  approval kinds, egress guard, ATT&CK registry, Navigator builder or report
  engine.

## 6. Out of scope (permanent or deferred)

- No self-directed targeting of arbitrary unassigned Internet hosts; target
  selection is always the operator's authorized engagement target.
- No ICS/OT/IoT coverage (permanent M10 non-goal).
- No third-party credential theft outside the assigned target/scope.
- Platform-specific kernel rootkits/firmware implants are not required for L4/L5
  acceptance (userland persistence + implant is sufficient; may be added later).
- Mobile implant support depends on M10 mobile tooling; not required for base
  M12 acceptance (reuses M10 when present).
