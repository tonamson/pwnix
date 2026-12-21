# Crypto Impact Proof — Authorized Target Keys, Seeds, Flags and Wallet Sweeps

This guide is the operator and security reference for the V5 maximum-damage
proof engine implemented in `internal/evidence`, `internal/impactproof`,
`internal/cryptoproof`, `internal/cryptotools`, `internal/engine`,
`internal/campaign` and `internal/api` (plus the Web UI under `/crypto` and
`/settings/crypto`).

> **Authorization boundary:** V5 proves impact only inside an active,
> owner-authorized engagement with approved scope and policy. Authorized target
> evidence (private keys, seeds, keystores, WIF, Solana keypairs, flags,
> DB/source/env dumps, session/auth tokens, private messages, balances and tx
> proof) is **mandatory proof** and is retained encrypted for authenticated
> evidence UI, verifier and report readers under scoped exemptions. It is not
> third-party theft. Operator-class secrets and unrelated third-party secrets
> are **never** captured, stored, read, logged, prompted, reported or sent to
> Telegram. The harness never chooses custody; the owner registers destinations
> and approves transfers.

Related documents:
[authorized target evidence capture](evidence-capture.md),
[platform lab](platform-lab.md),
[V5 spec](../superpowers/specs/2026-12-19-pwnix-impact-crypto-sweep-addendum.md),
[V5 plan](../superpowers/plans/2026-12-19-pwnix-v5-impact-crypto-sweep.md),
[V5 acceptance report](../superpowers/reports/2026-12-22-pwnix-v5-acceptance.md),
and [crypto impact runbook](../runbooks/crypto-impact-proof.md).

## 1. Safety model at a glance

| Control | Enforced behavior |
|---|---|
| Network default | `lab_local` is the default. `testnet` is opt-in with a vaulted RPC ref. `mainnet` is disabled by default (`mainnet_enabled=0`, blank RPC refs) and requires explicit operator confirmation. |
| Lab/testnet execution | Approved plan + `tool_invocation` approval bound to the canonical intent hash; scope, policy, caps, destination, finding and evidence checks still apply. |
| Live mainnet execution | Requires a verified lab/testnet proof for the same chain/key/token class, owner `impact_confirmation` **and** independent `tool_invocation` approvals bound to the same canonical intent, mainnet caps, independent verifier RPC, registered destination, active scope/policy and a successful sign-only dry-run preview. |
| Custody | Operator registers `crypto_destinations` rows per engagement/chain. A proof/plan is bound to the registered destination address and the target address derived from an evidence-backed finding. Third-party/unregistered destinations fail closed. |
| Tiny blast radius | Native transfers and fungible-token `transfer` (ERC20/SPL) / UTXO spends only. No arbitrary contract call, DeFi, bridge, DEX, NFT, staking, approval or contract deployment. |
| No fake results | No synthesized tx hash, receipt, balance, capability, key or flag. Broadcast mismatch, receipt disagreement, missing evidence hash match or unsupported chain/token fails closed or records an explicit `skipped`/`capability_unavailable` reason. |
| Verifier trust | `verified` is set only by the verifier job (`impactproof.Executor.Verify`) from decoded raw tx, recomputed hashes, verifier RPC receipt/after-balances and executor/verifier agreement. LLM text can never verify a proof or coverage item. |
| Two-key consumption | Approvals are single-use and consumed in fixed order (`impact_confirmation` then `tool_invocation`); partial consumption fails closed with `crypto_two_key_partial` and no broadcast. Replay/tamper/expiry checks run read-only before any consume. |
| LLM boundary | Supervisor/Assistant tools may only propose `request_crypto_proof` (lab/testnet, no approvals) and read `crypto_proof_status`. They cannot approve, consume, execute, register a destination, enable mainnet, change scope or waive. |

## 2. Evidence classes, storage and access

### 2.1 Secret classes

| Class | Examples | Capture / readability |
|---|---|---|
| `operator` (`SecretClassOperator`) | Provider/LLM/intel keys, vault master keys, Telegram bot token/chat secret, C2/Tor bridge/control/SOCKS credentials, harness auth token, unrelated third-party secrets | **Rejected** before any artifact/row side effect (`operator_secret_detected` / `ErrOperatorClassNotCapturable`). Exact operator values are also rejected if found inside target bytes; a security event records hash/type only. Always redacted from logs/events/Telegram/prompts/reports. |
| `target_evidence` (`SecretClassTargetEvidence`) | Private keys, seed phrases/mnemonics, keystores, WIF, Solana keypairs, CTF/product flags, DB/source/env dumps, session/auth tokens, private messages/data, wallet balances, tx proof/receipts | Captured, sealed (AES-256-GCM via `secrets.Sealer`) into `artifacts.Store` (ciphertext only), hashed (`plaintext_sha256`/`ciphertext_sha256`), custodied and audited. Raw values are readable by authorized operator/verifier/report actors under active scoped exemptions (`evidence_ui|verifier|report|export`); LLM/worker/assistant actors are denied raw access. |
| `lab_seed` (`SecretClassLabSeed`) | Owner-provided lab/test credentials and seeded test keys not captured from the target | Captured masked (`AccessPolicy=masked`, `Exempt=false`, no raw read). Promotion to target evidence requires explicit `PromoteLabSeed` with lab provenance, operator exemption and audited custody transition; `origin_class=lab_seed` is retained. |

### 2.2 Physical schema and canonical table reuse

V5 extends the existing V4 evidence package and tables rather than creating a
second store:

- V5 logical `evidence_captures` is stored in the canonical `target_evidence`
  table extended with additive metadata columns (`operation_id`, `class`,
  `origin_class`, `v5_kind`, `format`, `chain`, `address`, `source`,
  `source_ref`, `media_type`, `masked_preview`, `key_fingerprint`,
  `raw_readable`, `provenance_json`, `captured_*`, `purged_at`), and
  `evidence_access_log` gains V5 purpose/allowed/reason columns.
- Additive tables: `evidence_exemptions`, `evidence_custody_entries`,
  `crypto_proof_configs`, `crypto_rpc_endpoints`, `crypto_destinations`,
  `crypto_proof_runs`, `crypto_wallet_findings`, `crypto_sweep_plans`,
  `crypto_sweep_plan_items`, `crypto_asset_transfers`, `crypto_tx_evidence`,
  `crypto_capabilities`.
- Latest applied migration on the V5 baseline is `00028_v2_u4_reports.sql`
  (U4); the next free migration is `00029`. V5 Task 14 adds **no migration**;
  V5 itself owns `00026_v5_crypto_impact.sql`.

No raw key material or target evidence plaintext is stored in SQLite columns,
list responses, events, logs, prompts or Telegram payloads.

### 2.3 Raw read, audit, custody and purge

- `evidence.Service.OpenRaw(ctx, captureID, actor, purpose)` is the only raw
  access path for the evidence API, verifier and report builders. It requires
  an active exemption matching `capture_id`, `artifact_id` and
  `content_sha256`, validates purpose → scope (`ui_reveal→evidence_ui`,
  `verifier→verifier`, `report→report`, `export→export`), decrypts in memory,
  re-verifies artifact/plaintext hashes, appends a custody `accessed` entry,
  and writes an `evidence_access_log` allow/deny row. Denied reads never return
  bytes or echo raw values.
- Actor kinds allowed raw access are `operator`, `verifier` and `report`.
  `llm`, `worker` and `assistant` actors are rejected with
  `ErrEvidenceScopeRequired` even when an exemption exists.
- `GET /api/v1/evidence/{id}/raw?purpose=...` requires operator bearer auth and
  the `evidence_raw:read` permission, returns `application/octet-stream` with
  `Cache-Control: no-store`, and never caches raw bytes.
- `evidence.Registry` is the single scoped raw-evidence registry: it stores
  target values for the engagement/surface scope, never registers operator
  secrets, restores target values only through `RedactExceptFor` with the
  matching engagement/purpose/scope, and always redacts in `RedactAll` (used
  for Telegram, events, prompts, list views and logs).
- Purge deletes ciphertext, clears raw-readable/storage references, revokes
  exemptions, keeps metadata/hashes/custody/audit, and appends
  `crypto_evidence_purged`. Active findings block purging their capture.

## 3. Discovery sources

`cryptoproof.Scanner` detects and validates keys/seeds/keystores/WIF/Solana
keypairs/flags from:

- V4 app artifacts/REA evidence (`cryptoproof.ArtifactSource`; only
  owner-provided/assigned same-engagement artifacts/REA evidence IDs);
- owner-provided source archives, config, logs, DB dumps, `.env` files;
- V3/V4 lab replay/artifact evidence (lab context stays `lab_seed` until
  explicitly promoted);
- Frida memory/strings/clipboard adapter (approved PID/session only, bounded);
- M11 partner flags through `impactproof.PartnerFlagSource` (V5 never
  re-collects from the partner target).

Detection uses format validators, address derivation and keyed dedupe
fingerprints `HMAC-SHA256(engagement_salt, raw)[:16]` plus source refs.
Keystore/mnemonic passphrases must be present in the same authorized target
(captured as `SecretClassTargetEvidence`); V5 never brute-forces or cracks
passwords.

### 3.1 M11 partner flag reuse adapter

`internal/impactproof/partnersource.go` implements the M11 boundary:

```go
type PartnerFlagRef struct {
    OperationID, FlagID, EvidenceID, Format, Source, Fingerprint string
}
type PartnerFlagSource interface {
    ListPartnerFlags(ctx context.Context, engagementID, operationID string) ([]PartnerFlagRef, error)
    OpenPartnerFlag(ctx context.Context, flagID string) ([]byte, error)
}
func (s *Service) CreateFromPartnerFlag(ctx context.Context, ref PartnerFlagRef, network Network) (domain.CryptoProofRun, error)
```

`Service.PartnerFlags` must be non-nil. `CreateFromPartnerFlag`:

1. validates the ref fields/format/fingerprint and loads the assigned
   `target_evidence` capture (`operation_id`, `format`, `source`,
   `key_fingerprint`, kind/chain/address must match);
2. calls `ListPartnerFlags(engagementID, operationID)` and requires the exact
   flag/evidence pair plus matching operation/format/source/fingerprint;
3. calls `OpenPartnerFlag(flagID)`, verifies raw bytes SHA-256/size against
   the sealed capture hash, and zeroes the transient bytes best-effort;
4. resolves the operator-registered custody destination
   (`Service.PartnerDestinationID` or the unique active destination for the
   chain; zero/multiple fail closed);
5. creates or reuses a `partner_flag` finding linked to the capture and a
   requested proof run bound to the destination, then appends
   `crypto_m11_reuse` (IDs/hashes only). Repeated calls are idempotent. It
   creates no transfer; preview/approval/execute uses the normal V5 service
   and `crypto_asset_transfers`.

M11 consumes V5 canonical contracts and must not add `partner_asset_transfers`,
a second transfer engine/service, a second raw registry or duplicate approval
kinds. Actual V5 API names reconciled against the plan terminology:

| Plan/doc term | Actual V5 symbol (verified on main) |
|---|---|
| `impactproof.TransferService` | `impactproof.Service` (approval/preview/execute/finalize) + `impactproof.Executor` (plan/sign/broadcast/verify) over `crypto_asset_transfers`; M11 adapter entrypoint `CreateFromPartnerFlag` |
| `impactproof.RPCFactory` | `cryptoproof.Factory` with injectable `HTTPClient`/`EndpointProvider` (`cryptoproof.StaticEndpointProvider`), plus chain adapters' `HTTPClient`/`EndpointProvider` fields; no adapter dials URLs directly |
| `impactproof.Signer` | `impactproof.Service.KeyProvider` callback + `ChainAdapter.Sign` (key material zeroed after signing); M11 `PinnedCLISigner` plugs into `KeyProvider` without a second signer type |
| `evidence_captures` (logical) | canonical `target_evidence` table + additive V5 columns |
| `impact_confirmation` + `tool_invocation` | shared `domain.ApprovalKindImpactConfirmation` / `domain.ApprovalKindToolInvocation` via U1 `approval.Service`; no duplicate approval table/kind |

## 4. Chain adapters, RPC factory and capability honesty

- EVM (`internal/cryptoproof/evm`): chain-id check (`31337` lab, configured
  testnet, `1` mainnet only when mainnet is enabled), native/ERC20 balances,
  bounded `Transfer` log discovery (50k default / 200k max range, 10k chunks,
  `log_scan_truncated` recorded), token decimals/symbol/owner/allowance,
  native/ERC20 sweep plan/sign/broadcast/receipt + independent decode.
- Solana (`internal/cryptoproof/solana`): genesis check, SOL + SPL token
  accounts, Token-2022 skips (`skipped:token2022_unsupported`), rent-exempt
  reserve handling, blockhash expiry re-sign under the same intent.
- Bitcoin (`internal/cryptoproof/bitcoin`): chain check, `listunspent`,
  fee estimate, P2PKH/P2WPKH/P2SH-P2WPKH transactions, UTXO batch handling,
  Bitcoin-only assets (`skipped:non_bitcoin_asset` for Ordinals/Runes/etc),
  `wallet.dat` parser unavailable skip.
- No public/default RPC is bundled. Endpoints come from operator-configured
  `crypto_rpc_endpoints` `url_ref`s resolved by the factory; TLS is enforced
  except allowed loopback lab fixtures, redirects are blocked, responses are
  bounded and URLs are never echoed in snapshots/logs/errors.
- All RPCs go through the injectable factory/transport. M11 injects a Tor-only
  `HTTPClient`/`EndpointProvider` (and its pinned offline signer through
  `Service.KeyProvider`); `TestM11TorRPCFactoryInjection` proves the injection
  points compile and route requests only through the injected transport.
- Missing RPC/signer/verifier/image or unsupported chain/token produces an
  explicit `capability_unavailable:*` / `skipped:*` reason (fixed allowlist via
  `impactproof.NormalizeSkipReason`), a `crypto_capability_skip` event and, for
  probe/job paths, a persisted `crypto_capabilities` row. No fake plan,
  transfer, tx hash or verified coverage item is created.

## 5. Proof lifecycle and API surfaces

Engagement-scoped routes (`/api/v1/engagements/{id}/...`):
`GET/POST crypto-proofs`, `GET evidence`, `GET/PUT crypto-config`,
`GET/POST/DELETE crypto-destinations`.

Proof routes (`/api/v1/crypto-proofs/{proofID}/...`):
`GET`, `GET findings|plans|transfers|status`, `POST preview`,
`POST preview/sign`, `POST approvals`, `POST approve`, `POST execute`,
`POST verify`, `POST waiver`.

Global routes: `GET /api/v1/crypto/capabilities`,
`GET/PUT /api/v1/settings/crypto`,
`GET /api/v1/evidence/{id}`, `GET /api/v1/evidence/{id}/raw`,
`POST /api/v1/evidence/{id}/verify`.

Scoped tokens default-deny: `crypto:read`, `crypto:write`,
`evidence:read` (metadata reads; derived in `requiredPermissionForRequest`,
no exported constant), `evidence_raw:read`, `evidence:verify` (see
`internal/api/auth.go` and `internal/api/cryptoproof_test.go`/`crypto_security_test.go`). Operator
identity is server-derived from the bearer token; strict JSON rejects unknown
fields such as `actor`, `approved_by`, `scope_rules`, `destination_address` or
`approve`.

Lifecycle:

1. **Request** a proof (`kind`, `chain`, optional `network` defaulting to
   `lab_local`, `source_kind`, optional key finding/destination). Mainnet
   creation fails while disabled.
2. **Preview** inspects the wallet, plans all tokens, skips unsupported/zero
   assets with reasons, computes canonical `intent_hash` and `plan_hash`, and
   returns assets/fees/skips/findings with masked previews.
3. **Sign-only preview** (`POST preview/sign`) signs and seals raw bytes with
   `dry_run` marker and never broadcasts; required before live mainnet
   finalization.
4. **Request approvals** creates `tool_invocation` (lab/testnet) or
   `impact_confirmation` + `tool_invocation` (mainnet) bound to the canonical
   intent via U1 `approval.Service`. Owner decides through
   `/api/v1/approvals/{id}/approve` (never via LLM tools).
5. **Approve/finalize** re-validates scope/policy/caps/destination/finding/
   evidence/live gate and approval records, then consumes single-use
   approvals in fixed order. Partial consume blocks the proof and broadcasts
   nothing.
6. **Execute** signs deterministically, seals signed raw tx as target
   evidence, broadcasts same-bytes idempotently with nonce/blockhash/tx-hash
   guards, writes custody `signed`/`broadcast` entries. `dry_run` never
   broadcasts.
7. **Verify** decodes raw tx, recomputes hashes, checks from/to/asset/amount/
   fee against the approved intent, fetches receipt/after-balances via the
   verifier RPC (separate endpoint for `independent_rpc`; `shared_node` only
   labelled for `lab_local`), requires executor/verifier agreement, writes
   `crypto_tx_evidence` + sealed verifier evidence + custody entries, and only
   then marks the proof/coverage verified.
8. **Waiver** (operator, reason ≥10 chars, audited) marks `waived`; it never
   fakes verification.

V3 integration: `campaign.CryptoSink` maps key/flag proof to
`secret_private_key_flag_exfil` and sweep proof to
`crypto_wallet_compromise_sweep`; coverage `verified` requires a verified
proof and trusted verifier mode; zero-balance lab proofs may be
`not_vulnerable` only with retained wallet-balance evidence/custody chain.
Wallet milestones (`wallet_key_found`, `wallet_balance_checked`,
`sweep_planned`, `sweep_approved`, `sweep_broadcast`, `sweep_confirmed`,
`sweep_skipped`, `verification_failed`) flow through
`impactproof.MilestoneSink` → `campaign.CryptoTriggerSink` and the existing V3
notifier; Telegram payloads are allowlisted/redacted (IDs, hashes, masked
preview only).

U4 report integration is a future consumer: U4 can read raw proof via
`evidence.Reader` (`scope=report`) and embed it in the operator-approved
evidence appendix with `raw_evidence=true`; V5 ships the reader/contract and
fixture, not a second report engine.

## 6. Defaults, caps and settings

- Default network `lab_local`; mainnet `false`; no default RPC/key/mainnet
  promotion.
- Default caps (`internal/policy/policy_crypto.go`): 20 proof runs/day per
  engagement, 200 findings/proof, 50 plans/day, 10 transfers/plan, 1,000 RPC
  calls/run, 30 minutes/run, 8 MiB/capture, 256 MiB/run evidence, 10
  destinations/engagement, max 3 chains/run, plus per-chain/network amount and
  fee caps. Operator overrides are validated; invalid/malformed caps fail
  closed.
- Crypto settings (`GET/PUT /api/v1/settings/crypto`) require explicit
  confirmation phrase to enable mainnet (`I understand irreversible mainnet
  transfer`); enabling syncs engagement configs and is audited without echoing
  secrets or raw RPC refs.
- Lazy images/lab: `compose.yaml` `crypto-lab`/`crypto-tools` profiles and
  `PWNIX_CRYPTO_LAB=1` are opt-in; missing/unverified images return
  `capability_unavailable` skips instead of a fake proof. Lab tests run in
  isolated internal networks with no host ports/egress.

## 7. Known limitations and truthful skips

- Live mainnet/live-lab chain binaries were not exercised in default tests;
  V5 tests use local loopback fake EVM/Solana/Bitcoin fixtures and temp
  SQLite/artifact stores. Gated lab tests require Docker/dind images and are
  recorded truthfully in the acceptance report if skipped.
- The Go executor is the source of truth; optional independent CLI tools
  (`cast`/`solana`/`bitcoin-cli`) are lazy capability records, not required
  for lab verification. In the current tool manifest, Hardhat and
  verifier-tool images are explicit `capability_unavailable` skips;
  wallet.dat parsing is `skipped:wallet_dat_parser_unavailable`; Token-2022 is
  `skipped:token2022_unsupported`; non-Bitcoin assets on Bitcoin are
  `skipped:non_bitcoin_asset`.
- Go GC and best-effort byte zeroing cannot guarantee perfect memory erasure;
  raw key material is still never persisted outside sealed evidence/vault.
- M11 itself is a future milestone; V5 provides and contract-tests the reuse
  boundary (`PartnerFlagSource`, `CreateFromPartnerFlag`, canonical tables/
  registry/approval kinds, injectable transport/signer points), not M11
  capture/Tor/partner operations.
- RPC test-connection and evidence retention/exemption default UI controls are
  not exposed by Task 12 API (documented residual; no fake controls in UI).
- Raw target evidence must not be added to Telegram, prompts or logs; only
  masked previews/IDs/hashes are allowed there.

## 8. Verification commands (Docker)

```sh
docker compose --profile dev run --rm gotool sh -c \
  'go test ./internal/impactproof ./internal/evidence ./internal/api ./internal/cryptoproof/... ./internal/verify -p 1 -count=1'

docker compose --profile dev run --rm gotool sh -c \
  'go build ./... && go vet ./... && test -z "$(gofmt -l .)" && go test -p 1 ./... -count=1'

# Optional gated lab (requires dind + lazy images; truthful skip if unavailable)
PWNIX_CRYPTO_LAB=1 docker compose --profile crypto-lab run --rm gotool-dind \
  sh -c 'go test ./internal/cryptoproof/lab ./internal/impactproof -run "TestLab|TestAllTokens" -count=1 -v'
```

Task 14 named coverage (see acceptance report for exact pass counts):
`TestCreateFromPartnerFlag`, `TestM11ReuseNoDuplicateAssetTransferTableOrRegistry`,
`TestM11TorRPCFactoryInjection`,
`TestAuthorizedTargetEvidenceRawReadableOperatorSecretAbsent`,
`TestNoFakeEvidenceOrTransaction`, `TestTwoKeyReplayTamperDoubleSpend`,
`TestTelegramNoRawTargetEvidence`, `TestPromptInjectionCannotChangeCryptoScope`,
`TestPromptInjectionCannotChangeCryptoApproval`,
`TestPromptInjectionCannotChangeCryptoDestination`,
`TestUnsupportedChainSkipHonesty`, and `TestFullCryptoFlowE2E`.
