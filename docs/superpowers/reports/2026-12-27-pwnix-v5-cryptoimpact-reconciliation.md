# V5 `internal/cryptoimpact` reconciliation and verification (2026-12-27)

## Finding

The handoff inventory (`docs/superpowers/plans/2026-12-25-handoff-remaining-attack-egress.md`) listed
`internal/cryptoimpact` as a missing V5 package. That entry was stale/incorrect in two ways:

1. The V5 plan (`docs/superpowers/plans/2026-12-19-pwnix-v5-impact-crypto-sweep.md`) was already
   implemented and accepted **14/14** on `main` under the plan's actual package layout:
   - `internal/impactproof` — chain-agnostic proof state machine, approvals/caps,
     sweep/execute/verify, M11 `PartnerFlagSource` reuse adapter
   - `internal/cryptoproof` (+ `evm`, `solana`, `bitcoin`, `lab`) — key/seed discovery,
     wallet inspection, RPC factory, signing/broadcast/receipt and lazy lab adapters
   - `internal/cryptotools` — V5 internal tool specs/register/executor
   - `internal/evidence` — sealed ATEC target evidence, scoped exemptions, custody and audit
   - migration `internal/store/migrations/00026_v5_crypto_impact.sql`
   - web routes/components/tests: `/crypto`, `/settings/crypto`, `CryptoProofClient`,
     `EvidencePanel`, `CryptoSettingsClient`, `web/tests/browser/crypto-impact.spec.mjs`
   - docs: `docs/guides/crypto-impact-proof.md`, `docs/runbooks/crypto-impact-proof.md`,
     `docs/superpowers/reports/2026-12-22-pwnix-v5-acceptance.md`
2. No file or plan task named `internal/cryptoimpact` existed in V5; the upstream V5 architecture
   and "no duplicates" constraint place the canonical engine in `internal/impactproof` /
   `internal/cryptoproof` / `internal/cryptotools`.

## Action taken

- Added additive compatibility/integration package **`internal/cryptoimpact`** with no duplicate
  engine, table, registry or approval path:
  - aliases canonical `impactproof`/`cryptoproof` types (`Service`, `Executor`, `Chain`,
    `Network`, `AssetKind`, `Capability`, `WalletSnapshot`, `PlanRequest`, `ChainAdapter`,
    `RPCFactory`, `EndpointProvider`, etc.);
  - shared vocabularies/constants and safe helpers: `SupportedChains`, `SupportedNetworks`,
    `DefaultNetwork` (`lab_local`), `MainnetEnabledByDefault` (`false`),
    `ValidateChainNetwork`, `ValidateCapabilities` (rejects unavailable/skipped without reason,
    unknown status), `ValidateSkipReason` (fixed V5 skip vocabulary), `ValidateInspectRequest`,
    `ValidateWalletSnapshot`, `ValidatePlanRequest`.
- Added `internal/cryptoimpact/cryptoimpact_test.go` covering vocabulary aliases, mainnet default
  off, chain/network validation, capability honesty, fixed skip vocabulary, inspect-request
  validation, snapshot validation and plan-request chain/network consistency.
- Updated the stale handoff/completion status notes to stop listing V5 as missing.

## Verification

```text
docker compose run --rm gotool sh -c 'go test ./internal/impactproof ./internal/cryptoproof/... ./internal/cryptotools ./internal/domain ./internal/store ./internal/evidence -count=1'
V5_VERIFY_RC=0
ok pwnix/internal/impactproof
ok pwnix/internal/cryptoproof
ok pwnix/internal/cryptoproof/bitcoin
ok pwnix/internal/cryptoproof/evm
ok pwnix/internal/cryptoproof/lab
ok pwnix/internal/cryptoproof/solana
ok pwnix/internal/cryptotools
ok pwnix/internal/domain
ok pwnix/internal/store
ok pwnix/internal/evidence

docker compose run --rm gotool sh -c 'go test ./internal/cryptoimpact -count=1 && go vet ./internal/cryptoimpact'
CRYPTOIMPACT_RC=0
ok pwnix/internal/cryptoimpact 0.011s
```

## Truthful residuals

- V5's canonical acceptance already records `RACE_SKIP` and gated live crypto-lab skips
  (`dind_unavailable`, `hardhat_image_unavailable`) in
  `docs/superpowers/reports/2026-12-22-pwnix-v5-acceptance.md`; this reconciliation did not run
  live chain containers or claim a `-race` pass.
- Full Go gate **PASS**: after refreshing the committed IAP build context
  (`internal/sandbox/iapbuild/context.tar.gz`, 242 entries) and preserving the pre-existing
  uncommitted `guardbypass` work in `stash@{0}`, `docker compose run --rm gotool sh -c
  'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` returned
  `FULL_GO_FINAL2_RC=0` (`/tmp/full_go_gate_final2.log`); all V5 packages above pass.

## M10 truthful-skip evidence recheck (2026-12-27)

Command: `scripts/m10-assigned-smoke.sh --platform all` → **RC=0**

```text
SKIP: PWNIX_ASSIGNED_MOBILE_LIVE not configured; no operator-assigned target supplied for platform mobile
SKIP: PWNIX_ASSIGNED_SAAS_LIVE not configured; no operator-assigned target supplied for platform identity
SKIP: PWNIX_ASSIGNED_K8S_LIVE not configured; no operator-assigned target supplied for platform kubernetes
SKIP: PWNIX_ASSIGNED_ENDPOINT_LIVE not configured; no operator-assigned target supplied for platform endpoint
```

This confirms the M10 truthful skips remain env-gated and fail-open only to explicit SKIP lines when no operator-assigned target is supplied; no live target run is claimed.

## Full ci-docker / race status (truthful)

- `docker compose --profile race config` → RC=0; local race images exist. Focused race evidence collected:
  ```text
  scripts/race-tests.sh --timeout 10m ./internal/cryptoimpact ./internal/platformtarget ./internal/k8stools
  RACE_FOCUSED_RC=0
  PKG pwnix/internal/cryptoimpact: result=pass pass=4 fail=0 skip=0 1.04s
  PKG pwnix/internal/platformtarget: result=pass pass=12 fail=0 skip=0 5.80s
  PKG pwnix/internal/k8stools: result=pass pass=2 fail=0 skip=1 1.37s
  SKIP pwnix/internal/k8stools TestM10AssignedSmoke: truthful skip: PWNIX_ASSIGNED_K8S_LIVE not set; no operator-assigned cluster configured
  RESULT: PASS (packages=3, tests=19, exit=0)
  ```
- Full Go gate PASS: `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'` → `FULL_GO_FINAL2_RC=0`; committed IAP build context refreshed (242 entries). Pre-existing dirty `guardbypass` worktree changes remain preserved in `stash@{0}`, not committed.
- Full `scripts/race-tests.sh --full` and full `scripts/ci-docker.sh` were still not completed in this session; no full race or full-CI pass is claimed.
