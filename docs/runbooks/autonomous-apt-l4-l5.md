# Runbook — M12 L4/L5 Autonomous APT

## Preconditions
1. Engagement is active and non-lab, with signed authorization and explicit target IDs.
2. Shared Tor egress guard is healthy; M11 Tor-only policy applies to every Internet-facing path.
3. Secrets/master key and artifacts store are initialized; operator auth token is available.
4. Operator has prepared a valid `AutonomousAPTProfile` with `kill_switch: true` and budgets.

## 1. Start autonomous campaign
1. Confirm the profile JSON (server validates classes/targets/budgets/retention/report config; lab engagement rejected).
2. `POST /api/v1/engagements/{id}/m12/campaigns` with `{"campaign_id":"...","run_id":"...","profile":{...}}`.
3. Verify `202` and queued job; poll `GET /api/v1/m12/campaigns/{id}` for campaign status/steps.
4. Watch events for `m12_campaign_created`, `m12_campaign_step`, `m12_campaign_denied`, `m12_campaign_budget_exhausted`, `m12_campaign_stalled`, `m12_campaign_completed/stopped/failed`.

## 2. Operator controls
- Pause: `POST /api/v1/m12/campaigns/{id}/pause`; next step boundary stops with paused state. Resume with `/resume`.
- Stop/Kill: `POST /api/v1/m12/campaigns/{id}/kill` (or `/stop`); campaign becomes stopped; resume is refused. Preserve events/artifacts and trigger report.
- Emergency: stop campaign, stop implant sessions, remove persistence modules, apply restore plans, revoke/rotate credentials as needed.

## 3. Inspect L4 assets
- `GET /api/v1/engagements/{id}/m12/implants` and `/implant-sessions`: verify session status/sequence; session key hashes are intentionally absent.
- `GET .../persistence`: verify install/remove status and technique IDs.
- `GET .../stealth-actions`: verify action/status/approval/artifact; restore mandatory when profile requires it.
- `GET .../exfil-jobs`; `GET /api/v1/m12/exfil-jobs/{id}/chunks` for chunk hashes/status; raw data link is gated.

## 4. Exfil decrypt custody
1. Confirm job status `completed` and manifest hash matches.
2. `POST /api/v1/m12/exfil-jobs/{id}/decrypt` with `{"confirm":true}`; body strict.
3. Handle returned decrypted files per engagement custody policy; never paste raw data into reports/messages.
4. Purge expired jobs via retention; verify chunk artifacts cleared on abort/purge.

## 5. L5 vulnerability research and exploitation
1. Enqueue `POST /api/v1/engagements/{id}/m12/vulnresearch` with bounded source snapshot and goal.
2. Follow status: sink analysis → harness → fuzz/triage/classify/hypotheses → candidate; non-reproducing crashes are ignored.
3. Review `GET /api/v1/m12/vuln-runs/{id}/candidates`; candidate confidence/reliability is evidence-backed.
4. Enqueue `POST .../m12/exploit-candidates` for eligible vuln run; bounded attempts/reliability; hardened mitigations (CET/CFG) always require operator review.
5. Failed/partial/hardened verification produces `m12_exploitgen_review_required` and review artifact; inspect before any operator decision.

## 6. Telemetry bridge
1. Register `file`/`local` or Tor-only `siem`/`edr` source via `POST .../m12/telemetry-sources` (strict config path/endpoint).
2. Collect via `POST .../telemetry-sources/{sourceID}/collect`; verify normalized `m9_detection_telemetry_jsonl` events/redaction.
3. If `tor_unavailable`, restore Tor; no direct egress fallback.

## 7. Reports and closure
1. Build report including M12 section (campaign, exfil manifest metadata/chunk hashes, persistence inventory, stealth, vulnerability/exploit results, ATT&CK techniques/Navigator).
2. Verify raw data links remain gated; share only redacted/authorized evidence.
3. Cleanup: remove persistence, apply restore plans, purge expired exfil, stop campaigns/sessions, verify events/audit chain (`VerifyEventChain`).
4. Archive acceptance evidence and note any truthful live skips (`PWNIX_M12_LIVE` unset, unavailable target/relay).

## 8. Troubleshooting quick table
| Symptom | Action |
|---|---|
| `tor_unavailable` | Check Tor guard/control/proxy; retry after healthy; never bypass to direct egress. |
| `ErrApprovalRequired` | Request/approve shared approval; do not self-approve. |
| `ErrProfileDenied` | Fix operator profile or target scope; denial event recorded. |
| `ErrBudgetExhausted` | Review budgets/events; create new confirmed profile/campaign only if authorized. |
| `ErrRestoreFailed` | Inspect attestation artifact/events; manually verify/restore target; mark reviewed. |
| `ErrSandboxUnavailable`/`ErrMinimizeFailed` | Check pinned sandbox/replica wiring/images; no fabricated success. |
| `decrypt_failed` | Verify completed job/manifest hash/sealer/operator route. |
