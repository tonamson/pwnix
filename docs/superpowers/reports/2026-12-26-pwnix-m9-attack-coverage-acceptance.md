# Pwnix M9 — ATT&CK Coverage Expansion Acceptance Report

- Execution UTC date: 2026-12-26
- HEAD verified: `a021c59` (main)
- Plan: `docs/superpowers/plans/2026-12-18-pwnix-m9-attack-coverage.md`

## Task and commit list

- Task 4 `71117d3` / rebased `beb8d11`: exfil destinations/canary/staging.
- Task 6 `53b1836`: defense impairment + approval/cleanup/attestation.
- Task 7 `f295836`: impact simulation + two-key approval + restore.
- Task 8 `232cc31`: initial access tools + M9 internal-tool registry.
- Task 5 `6b8e28c`: exfil_send manifest/builder/parser/staging/pinned image + exfil_c2_send.
- Task 9 `c8ada67`: APT playbooks + impacket rpcdump.
- Task 11 `433658b`: coverage collector/runner + coverage_validate.
- Task 12 `93a5f61`, `cfb0f22`, `3560dcc`, `b751e2b`: coverage job/API/UI, contract reconciliations, cmd wiring.
- Task 13 `3ac34a9`, `6cb055f`: e2e/security tests + m9-target-smoke.sh.
- Task 14 `a021c59`: attack-coverage guide + docs contract + cross-links.
- Task 15: this acceptance report and roadmap status update.

## Verification commands and actual results

1. Full Docker Go gate at `a021c59`:
   `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
   Result: **RC=0** (all packages `ok`, no FAIL).
2. Full Docker Go gate at Task 13 commit `6cb055f`:
   `bash -n scripts/*.sh && go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test ./... -count=1`
   Result: **RC=0**.
3. Web Docker gates at Task 12 UI commit `cfb0f22`:
   `docker compose run --rm web sh -c 'npm ci && npm test && npm run build'`
   Result: **RC=0**; npm test **392 pass, 0 fail, 3 skipped**; static export build succeeded.
4. U6 hand-off subset:
   `docker compose run --rm gotool go test ./internal/retention ./internal/backup ./internal/store ./internal/api ./internal/metrics ./internal/hardening -count=1`
   Result: **U6_RC=0** (all packages ok).
5. Image pin verification:
   `./scripts/verify-image-pins.sh`
   Result: **PINS_RC=0** — `[verify-image-pins] PASS`.
6. Target smoke:
   `./scripts/m9-target-smoke.sh` with `PWNIX_M9_TARGET_SMOKE` unset:
   Result: `SKIP: PWNIX_M9_TARGET_SMOKE not set; no operator-assigned target configured` (exit 0). No live assigned-target smoke was claimed.
7. Race subset and full `scripts/ci-docker.sh`: **not run** in this session (truthful skip; no pass claimed). The default M9 race scope was added to `scripts/race-tests.sh` and is available for a dedicated run.

## Manifests and images

- `pwnix-tools-exfil:local`: pinned base `alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`; packages curl=8.14.1-r4, bind-tools=9.20.30-r0, samba-client=4.21.9-r1, coreutils=9.7-r1; host Docker build + smoke verified (uid 65532, rt-exfil, curl 8.14.1, dig 9.20.30, smbclient 4.21.9); registered verified in hardening pin manifest.
- `exfil_send` manifest checksum `sha256:67b9fc0ce3a96aec7a12baae3a1acae2d264fb12d2b34f52b76c987f6d71c7eb`.
- Documented capability skips preserved: clipboard_capture, input_capture, m365_collection, windows_vm_screenshot, siem_container_profile, network_dos, evilginx_proxy, browser_screenshot, apt_cloud_chain, rdp_client, vpn_appliance.

## Coverage metrics

- Deterministic fixture run (`TestCoverageRunner`): 3 techniques requested, 1 detected, 1 missed, 1 not_executed; DetectionRate 0.5; navigator artifact generated.
- No fabricated live-assigned-target metrics.

## Limitations / honest skips

- Live assigned-target M9 smoke requires operator-supplied assigned target fixture and was skipped.
- Stealth/InitialAccess live transport adapters remain fail-closed when not configured in `internal/m9wiring`.
- Race subset and full `scripts/ci-docker.sh` not executed in this session.
- Browser live-stack harness not executed (no live stack); static web test/build passed.
