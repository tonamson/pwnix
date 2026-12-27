# M12 — L4/L5 Autonomous APT Acceptance Report (execution date 2026-12-27)

## Scope and safety boundary
M12 is an explicit, operator-confirmed autonomous APT mode that extends the existing M9 assigned-target, M11 Tor-only egress, V3 campaign, U5 research and V5 evidence/approval foundations. Every L4/L5 action requires an active non-lab engagement and a validated `AutonomousAPTProfile` (`allowed_action_classes`, explicit target IDs, budgets, retention/report config, `kill_switch: true`). Destructive actions require the two-key path and are never auto-approved. Tor-only egress is fail-closed with no direct fallback. All source/artifact/telemetry input is untrusted and bounded/redacted; raw exfil data is gated behind operator-only decryption. The M9/M11 non-goals remain in force for all non-M12 modes; M12 adds no lab target mode.

## Task ledger (15/15 DONE, merged/pushed to `origin/main`)
| Task | Result | Main commit(s) |
|---|---|---|
| 1 | Domain profile/budget/action classes, M12 policy/approval classes, migration `00033_m12_apt_l4l5.sql`, store CRUD, attcoverage names | `487bfce`, IAP tar `63586d8` |
| 2 | Persistent implant agent core/protocol (X25519/AES-GCM, enrollment, replay, chunks, reconnect), pinned multi-platform builder + context | `1d26d25`, `3828041` |
| 3 | Tor-only C2 relay/listener/session registry/dispatch/fallback with Tor fail-closed sentinel tests | `645f248` |
| 4 | Cross-platform persistence modules/self-heal (12 methods), attack cleanup records, store persistence CRUD | `478f6d2` |
| 5 | Real collection/encrypted staging (AES-256-GCM per-job keys sealed in vault, chunk manifests, resumable jobs, operator decrypt) | `4490805` |
| 6 | Stealth exfil HTTP/DNS/SMB/C2 transports, destination profile, pacing/jitter/padding/order/retry/resume, strict metrics parser | `777c4cd` |
| 7 | Fixed-allowlist stealth action pack (`internal/stealth`) + additive M12 `stealth_action` tool metadata/executor | `42ce290` |
| 8 | Autonomous campaign engine (confirmed profile auto-approval, destructive two-key, budgets, concurrency claim, crash resume, kill switch/pause, no-progress stall, reports/events/audit) + queue job | `9985972`, IAP tar `af6baa8` |
| 9 | L4/L5 roles/skills (`apt_operator`, `exploit_researcher`, `autonomous_supervisor`), planner/worker/tool-matrix wiring, `stealth_action` gated registration, policy/toolcatalog M12 validation | `327b2e7`, IAP tar `b82d45f`, fix `c19495c`, test `3978b40` |
| 10 | L5 vulnerability research orchestrator (durable state/resume, sink analysis, 5-engine harness synthesis, fake-sandbox fuzz/minimize, dedup/classification/hypotheses, candidate handoff, budgets/cancel) + engine job | `8a35116`, IAP tar `e1d0193` |
| 11 | L5 exploit/PoC synthesis and verification (mitigation detection/ROP adaptation, fixed templates, bounded reliability attempts, artifacts/attempt rows, review journal, no invented success) + engine job | `660b94d` |
| 12 | Payload/stager builder profiles/encoders/obfuscation/sealed config + fake-C2 stager handshake + pinned `pwnix-payload-builder:local` image/context/hardening pins | `060ac7a` |
| 13 | Authenticated M12 APIs + operator-only/U6 route matrices, telemetry bridge, report M12 section/Navigator, notify M12 events, web `implants`/`autonomous-apt` pages/clients EN/VI + tests | `7d47c52`, IAP tar `e5b424d` |
| 14 | Implant/autocampaign/engine M12 E2E tests, env-gated live-smoke hooks, `scripts/m12-live-smoke.sh`, race default package set extension | `5761710` |
| 15 | Operator guide/runbook/acceptance report, M9/M11 supersession notes, master roadmap §20, COMPLETION-GOAL status | docs/acceptance commit on `main` |

## Gate evidence (exact commands/results)
### Per-task focused Docker Go tests (recorded during execution)
- Task 1: `go test ./internal/domain ./internal/policy ./internal/store ./internal/attcoverage -count=1` RC=0.
- Task 2: `go test ./internal/implant ./internal/sandbox -count=1` RC=0.
- Task 3: `go test ./internal/c2relay -count=1` RC=0.
- Task 4: `go test ./internal/persistence ./internal/implant ./internal/attack -count=1` RC=0.
- Task 5: `go test ./internal/exfil ./internal/collection ./internal/vault -count=1` RC=0.
- Task 6: `go test ./internal/exfil ./internal/exfittools ./internal/toolexec -count=1` RC=0.
- Task 7: `go test ./internal/stealth ./internal/stealthtools ./internal/emulation -count=1` RC=0.
- Task 8: `go test ./internal/autocampaign ./internal/campaign ./internal/chaingraph ./internal/engine -count=1` RC=0.
- Task 9: `go test ./internal/agents ./internal/engine ./internal/toolcatalog ./internal/toolexec -count=1` RC=0.
- Task 10: `go test ./internal/vulnresearch ./internal/research -count=1` RC=0.
- Task 11: `go test ./internal/exploitgen ./internal/vulnresearch ./internal/research -count=1` RC=0.
- Task 12: `go test ./internal/payload ./internal/implant -count=1` RC=0; `go test ./internal/sandbox -run TestPayloadBuilderImageSpecAndSync -count=1` RC=0; `go test ./internal/hardening -count=1` RC=0; host Docker `docker build --pull=false -f docker/payload-builder.Dockerfile -t pwnix-payload-builder:local .` RC=0 (image digest `sha256:0c33198a6750be8fbc60fce9c5dff472f36336eb5f27f12448a3bf608115986c`; per-target SHA256SUMS captured in `/tmp/m12_payload_build.log`).
- Task 13: `go test ./internal/api ./internal/report ./internal/telemetrybridge ./internal/notify -count=1` RC=0; Docker web `docker compose run --rm --no-deps web sh -c 'npm test'` RC=0 (402 pass, 3 skipped, 0 fail); `docker compose run --rm --no-deps web sh -c 'npm run build'` RC=0 (87 static pages generated; web configs restored); `go test ./internal/api -count=1` RC=0 (operator-only/U6 matrices green).
- Task 14: focused E2E `go test ./internal/implant ./internal/autocampaign ./internal/engine -run 'TestM12ImplantE2E|TestM12AutocampaignE2E|TestM12EngineE2E|TestM12LiveSmoke' -count=1 -v` RC=0 with truthful SKIPs for env-gated live tests; `bash -n scripts/m12-live-smoke.sh scripts/race-tests.sh` OK; `./scripts/m12-live-smoke.sh` printed `SKIP: PWNIX_M12_LIVE is not 1...` exit 0.

### Clean-worktree full Docker Go gates
- Task 8 at `af6baa8`: `git worktree add --detach <tmp> HEAD` then `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'` → RC=0 (`/tmp/m12_t8_clean_gate.log`).
- Task 9 at `3978b40`: same gate → RC=0 (`/tmp/m12_t9_clean_gate.log`).
- Task 10 at `e1d0193`: same gate → RC=0 (`/tmp/m12_t10_clean_gate.log`).
- Task 12 at `060ac7a`: same gate → RC=0 (`/tmp/m12_t12_clean_gate.log`).
- Final main gate at `e3af596` (`git worktree add --detach <tmp> HEAD`; `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`) → **RC=0** (`/tmp/m12_final_clean_gate.log`; tail: `ok pwnix/internal/v4contract ... ok pwnix/internal/vault ... ok pwnix/internal/verify ... ok pwnix/internal/vulnresearch ... ok pwnix/internal/winrm`).

### Final CI/race/web gate evidence
- `scripts/ci-docker.sh all` on clean detach worktree at `5761710` (`/tmp/m12_ci_all.log`, `/tmp/m12_ci_all.rc`):
  - images: `gotool`, `gotool-race`, `rtw`, `rtd` built OK.
  - `go` gate: `go build ./...`, `gofmt -l`, `go vet ./...`, `go test ./... -count=1 -timeout 25m` completed with all package results `ok` / `[no test files]` (no FAIL); security inventory PASS (`inventory_failed=false`; optional `vuln_scan` skipped: not_requested).
  - race gate: `scripts/race-tests.sh` default focused set including M12 packages (`./internal/autocampaign ./internal/stealth ./internal/payload ./internal/vulnresearch ./internal/exploitgen ./internal/telemetrybridge ./internal/implant ./internal/persistence ./internal/c2relay`) → `[race] RESULT: PASS (packages=54, tests=1649, exit=0)`; only truthful SKIPs recorded (M10/M8/lab/dind/cryptolab live flags unset, `PWNIX_M12_LIVE` unset).
  - web gate: `npm test` 405 tests / 402 pass / 3 skip / 0 fail; `npm run build` RC=0 (87 static pages).
  - **Truthful nuance:** the script itself exited `128` only at the final post-web `git -c safe.directory=/src checkout -- web/tsconfig.json web/next-env.d.ts` tree-restore step because this run used a detach worktree whose `.git` is a gitfile pointing outside the Docker bind mount. All substantive gates above passed; `CI_NO_TREE_RESTORE=1` is the script's supported flag for ephemeral runners. In the main repo the Next.js-rewritten config files were restored/clean and `git status` confirms no generated config drift.
- `scripts/m12-live-smoke.sh`: syntax OK and explicit `SKIP: PWNIX_M12_LIVE is not 1...` (exit 0) because no operator-provisioned live assigned target/session/profile/Tor relay exists in this environment.

## Truthful skips and limitations
- Live assigned-target M12 smoke (`PWNIX_M12_LIVE=1`) is not executed because no operator-provisioned assigned target/session/confirmed profile artifact/Tor relay is present in this environment; env-gated Go hooks and `scripts/m12-live-smoke.sh` print explicit SKIP. No live target install, real Tor C2 relay, real network exfil, or real dind payload-builder live smoke is claimed.
- Unit/E2E tests use fake targets, fake sandboxes, fake C2 transports/listeners and fake files; no host commands/network are executed in unit tests (source scans assert no host exec/network primitives).
- `shellcheck` was not run if unavailable; `bash -n` succeeded. No claim is made for optional real AV/EDR evasion beyond fixed allowlisted attested actions, nor for exploit success beyond verified sandbox/replica evidence.
- Web Playwright browser smoke was not rerun; Docker `npm test` and `npm run build` passed.
- Workspace main contained unrelated uncommitted `guardbypass` changes; all clean gates used isolated detach worktrees at the committed HEAD and never staged unrelated changes.

## Residual work outside M12
OWASP Lab Phase 2 (12 tasks), Post-M11 UI/UX Clean & Clear Overhaul (13 tasks), V5 `internal/cryptoimpact` (14 tasks), M10 truthful skips, and final full roadmap cleanup remain outside this M12 acceptance.
