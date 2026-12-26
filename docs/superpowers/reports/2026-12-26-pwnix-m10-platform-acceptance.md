# Pwnix M10 — Platform Expansion Acceptance Report

- Execution UTC date: 2026-12-26
- HEAD: see latest main commit (M10 platform expansion work)

## Commands
- `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...'`
- `docker compose run --rm gotool go test ./internal/attcoverage ./internal/m10docs -count=1`
- `docker compose run --rm web sh -c 'npm test && npm run build'`
- `scripts/m10-assigned-smoke.sh --platform all`
- `bash -n scripts/m10-assigned-smoke.sh scripts/race-tests.sh scripts/ci-docker.sh`

## Results
- Go test/vet/gofmt/build: PASS (RC=0) recorded at the final gate for this commit series.
- Web npm test/build: PASS (RC=0) recorded for Task 13/15 UI changes; static export build succeeded.
- Focused M10 package tests (platformeval, platformtarget, mobile, identitytarget, identitytools, k8starget, k8stools, endpointtarget, endpointtools, coveragetools, platformtools, m10docs): PASS.
- `m10-assigned-smoke.sh --platform all`: prints explicit SKIP lines for all four platforms because no assigned-target env is configured; exit 0.

## Skips
- Assigned live smokes (mobile/identity/kubernetes/endpoint) are truthful skips: `PWNIX_ASSIGNED_*_LIVE` env absent; no operator-assigned target supplied. Present-but-wrong env fails closed.
- `attack_v20.json` snapshot is not generated (network unavailable; `scripts/verify-attack-ids.sh` exits 2 with `SKIP: network unavailable`); coverage endpoints return `attack_snapshot_missing`.
- Browser Playwright specs are env-gated (`PWNIX_E2E_BASE_URL` unset) and were not run; no live stack/browser binaries in this environment. Node web tests and static build passed.
- Image build/smoke for `pwnix-tools-identity:local`, `pwnix-tools-k8s:local`, `pwnix-tools-endpoint:local` not executed; canonical pin status is `skipped`.
- Documented capability skips: mobile iOS dynamic, mobsf_scan, drozer/roadtools/azurehound/aadinternals/graphrunner, peirates, kube_hunter, cdk, kubelet/etcd exposure, macOS dynamic, plus M9 skips preserved.
- Full `scripts/ci-docker.sh` and `scripts/race-tests.sh` were not executed in this session; race default scope was extended with M10 packages.

## Assigned sandbox
M10 has no lab target mode and no deployed lab infrastructure; every execution targets an explicitly assigned target.

## Permanent non-goals
ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping is planned or implemented.

## Limitations
Live assigned-target integration, image build smoke, network ATT&CK snapshot generation and browser E2E remain unrun truthful skips. M11/M12/OWASP Phase 2/UI-UX/V5 cryptoimpact remain separate remaining tracks.
