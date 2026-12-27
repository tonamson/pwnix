# M11 Partner Anonymized Egress — Acceptance Report (partial, truthful)

Date: 2026-12-27
Scope: M11 Tasks 1–14 implemented in this workspace at the latest main commit.

## Delivered
- Task 1–6: domain/store/migration 00032, `internal/anon` names/capabilities, Tor client (`internal/tor`), sandbox Tor container lifecycle + pinned image assets, `rtguard` Tor-only proxy/admin anonymity profile, partner configuration/targets/API/UI, shared OAST policy startup.
- Task 7: neutral `internal/egresspolicy`, partner operation workflow/plane selection/jump provider/egress policy/notifications, engine worker/session/notify hooks, `partner_operation_start` internal tool, runtime DNS passthrough, API reads.
- Task 8: `internal/anon/exempt.go`, raw flag capture via M9 `collection.Service` sink, `FlagService`/manifest/custody, `EvidenceVault`, retention purge, `PinnedCLISigner`, `SandboxScanner`, U5 whitebox ingestor, Tor-only `cryptoproof` HTTP transport, collection/flags/custody/retention API.
- Task 9: source manifest/enumeration/archive validation/chunk plan/chain, `SourceService` capture/transfer/resume/finalize/summary/manifest/handoff, `partner_source_manifest` tool, `SourceSessionAdapter`/`M9SessionCollector` adapters, source API routes, heuristic/runner scan helpers.
- Task 10: assigned-target policy merge, impact dossier service, anonymity proof service + tool + API, blue-team scorecard service/API.
- Task 11: `partner_redteam` report profile (domain enum, headings EN/VI, PartnerSection rendering with Mermaid), `PartnerSectionSource`, `FlagExemption`, `DevReportService`/`BuildDevReport`/`RenderDevReport`, `partner_dev_report` tool + API, Supervisor profile acceptance.
- Task 12: reverse prompt-injection scanner, 6-rule corpus fixtures, nonce-bound partner digest, supervisor orchestration-only test.
- Task 13: `partnerwiring.BuildServices`, `TorResolver`/`GuardAdminPusher`/`TorHealthTester`/`TorManagerProvider`/`TorEndpointEnsurer`, `partnertools.RegisterAll`, cmd `pwnixd`/`pwnixw` exemption/Tor provider/report PartnerSource wiring and full API partner carrier, Settings → Anonymity UI + nav + messages + node/browser specs, guides `anonymized-egress.md`/`partner-sandbox-operations.md`, docs contract test, race default M11 packages.
- Task 14: verification evidence below.

## Verification Evidence
- Clean-worktree full Docker Go gate (at `27d42a7`): `go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...` → RC=0 (`/tmp/m11_t13_clean_gate2.log`).
- Focused Task 13: `go test ./cmd/pwnixd ./internal/partnerwiring ./internal/partnertools -count=1 && go build ./...` → RC=0.
- Web: `node --test web/tests/anonymity.test.mjs web/tests/i18n.test.mjs` → 9 pass; `npx tsc --noEmit` → RC=0.
- Prior clean-worktree gates: `/tmp/m11_t11_clean_gate.log`, `/tmp/m11_t12_clean_gate.log` → RC=0.

## Truthful Skips / Residuals
- M11 Task 8 V5 asset-transfer API delegation is implemented: `partnerwiring.PartnerFlagSource` maps partner flags to V5 target-evidence captures and `POST /api/v1/partner/operations/{id}/asset-approval` / `GET .../asset-transfers` delegate to `impactproof.CreateFromPartnerFlag`, plan/preview, `RequestApprovals`, `Preview` (dry-run) and V5 `crypto_asset_transfers` listing; V5 cryptoimpact track itself (14 tasks) still has residual work.
- M11 Task 11 minor: `TestDevReportNoRealIP` dedicated test remains; `ExportReport` raw flag exemption is now covered end-to-end (md/zip/json) through the real U4 service.
- M11 Task 10: `blue_team_detections` persisted rows not implemented (scorecard computed server-side from dossier artifact).
- M11 Task 13: `pwnixw` wires concrete `SourceSessionAdapter` (after engine creation), `TorControlProofClient` (control-port circuit status) and `anon.Runner` leak checks; Partner dashboard now shows operations, anonymity proof and scorecard panels. `partnerwiring.BuildServices` is tested but cmd still constructs services directly.
- Live assigned-target/lab smokes, `attack_v20.json` snapshot (network), kube-bench Job YAML, image pin promotion/browser runtime E2E, `scripts/ci-docker.sh`, `scripts/race-tests.sh` full run: truthful skips/unrun in this environment.
- Workspace has unrelated uncommitted `guardbypass`/policy changes from another process; not staged/committed.
- M12 (15), OWASP Phase 2 (12), UI/UX (13), V5 cryptoimpact (14) tracks remain unimplemented.
