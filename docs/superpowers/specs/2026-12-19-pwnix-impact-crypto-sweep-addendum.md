# Pwnix V5 — Maximum-Damage Impact Proof for Private Keys, Flags & Crypto Wallet Sweep Addendum

- Date: 2026-12-19
- Status: Approved design direction for implementation planning; docs-only until V5 execution. **Task 1 baseline gate recorded 2026-12-20 on `main@622b614` (V4 ACCEPTED 16/16) and ACCEPTED/merged on `main` (`16bb269` + `e2f7476`; reviewer APPROVED session `ses_d6baecce3ffe8Kp9W0EA44nCdt`)** — see `docs/superpowers/reports/2026-12-20-pwnix-v5-baseline-gate.md`.
- Ordering: **V5 (D)** executes after **V4 (C mobile/desktop/game IAP/REA)** and before **U3**, in the roadmap order `M6 → M7 → U1 → U7 → U2 → V3 → V4 → V5 → U3 → U4 → U5 → U8 → U6 → Production Hardening → M8 → M9 → M10 → M11 → OWASP Lab Phase 2 → UI/UX Clean & Clear Overhaul`.
- Grounding: main baseline `320047c` (`00016_v2_resource_locks.sql`; V3 docs committed; M11 docs in review; V4 not yet written), re-verified post-V4 at **`main@622b614`** (latest migration `00025_v4_mobile_desktop.sql`, next free `00026`; V4 COMPLETE/ACCEPTED 16/16). V5 is written against the **V3 contracts** in `docs/superpowers/specs/2026-12-19-pwnix-campaign-concierge-agent-skills-design.md`, the **V4 forward scope** in V3 §2.2/§6 and roadmap §1, and the **M11 asset-transfer/custody** requirements in `docs/superpowers/specs/2026-12-18-pwnix-anonymized-egress-addendum.md` §2.5–§2.6. V5 Task 1 re-verifies post-V4 symbols and reconciles names; no V4 symbol is guessed in production code.
- **Post-V4 baseline reconciliation (2026-12-20, Task 1):** V4 already landed `internal/evidence` (V4 Task 5: `Store`, `Capture`, `OpenRaw`, `Purge`, `TransitionCustody`, `DeleteCapture`, `CaptureBinder`, `ScopeCaptureBinder`, `Exemptor`/`ScopedExemptor`, `AppendixSource`), `domain.SecretClass`/`EvidenceKind` (`internal/domain/v4_evidence.go`, constants `EvidenceKindPrivateKey`, `EvidenceKindSeedPhrase`, etc., 16-kind closed vocabulary), and tables `target_evidence`/`evidence_access_log`/`impact_proofs` (`00025_v4_mobile_desktop.sql`). V5 Tasks 2–3 MUST extend these additively and MUST NOT redeclare `SecretClass`/`EvidenceKind`/`EvidenceAccessLog`, create a second `internal/evidence` package, or create a duplicate `evidence_access_log`/`target_evidence`/`impact_proof` table (V4 `TestV4M10M11Reconciliation` asserts table-family uniqueness). V5 spec §11.1's `evidence_captures`/`evidence_exemptions`/custody tables and kind vocabulary (`mnemonic`/`wif`/`solana_keypair`/`credential`/`message`/`wallet_balance` vs V4 `seed_phrase`/`private_message`/`crypto_balance`) must be reconciled with the existing V4 schema/types additively at Task 2, with the final mapping recorded in the task report. Reconciled constant naming for V5 tasks/tests: existing `domain.EvidenceKindPrivateKey` and V5 additive `domain.EvidenceKindCredential` following V4 `EvidenceKind*` naming; Task 2 implementer decides exact additive constant names and records them. V3 Tasks 9–13 (campaign HTTP routes/UI/Playwright/`campaign_review`) are still absent on main, so V5 adds its own routes additively. `ApprovalKindImpactConfirmation`/`impact_confirmation` is verified absent on main@622b614, so V5 owns adding it and M9 reuses it. Full verified signatures are in the baseline report.
- **Task 14 implementation reconciliation (2026-12-22):** Verified actual APIs on `task/v5-t14`: the M11 adapter is `impactproof.PartnerFlagSource` + `PartnerFlagRef` + `(*impactproof.Service).CreateFromPartnerFlag` (`internal/impactproof/partnersource.go`); transfer orchestration is `impactproof.Service` + `impactproof.Executor` over canonical `crypto_asset_transfers` (no separate `impactproof.TransferService` type); RPC injection is `cryptoproof.Factory` + chain adapter `HTTPClient`/`EndpointProvider` (no separate `impactproof.RPCFactory` type); signer injection is `impactproof.Service.KeyProvider` + `ChainAdapter.Sign` (no separate `impactproof.Signer` type); the sole raw registry is `evidence.Registry` over canonical `target_evidence`/`evidence_access_log`; latest migration remains `00028_v2_u4_reports.sql` (next free `00029`; Task 14 adds no migration). Contract/security tests in `internal/impactproof/m11_contract_test.go` assert no `partner_asset_transfers`, duplicate registry, duplicate table or duplicate approval kind.
- Relationship to M11: V5 is the **canonical asset-transfer, key-custody and evidence-capture implementation**. M11's partner honeypot **consumes** V5's `internal/evidence` (`Service`/`Registry`), `internal/impactproof` (`TransferService`/`PartnerFlagSource`), transfer/report contracts and must not ship a second asset-transfer engine, duplicate transfer table, duplicate service/type or duplicate raw registry (M11 plan/addendum reconciled at V5 Task 1). M11 keeps partner capture/operations/source/report concerns and adapts them to V5.

## 1. Goal

Deliver a generalized **maximum-damage proof engine** that proves, with reproducible evidence, that an authorized target's exposed private keys, wallet seeds/keystores, flags and crypto balances can be turned into real impact:

1. Discover and classify private keys, mnemonics, keystores, seed phrases, WIF keys, Solana keypairs and flags across V4 app artifacts, source archives, configs, logs, databases, `.env` files, process memory (Frida) and V3/V4 lab evidence.
2. Preserve those target proof values as **mandatory raw evidence** with provenance, hashes, encrypted storage, custody, audit, retention and access control — not as blanket-redacted throwaway strings.
3. Inspect the corresponding wallets and tokens (native, ERC20, SPL) and prove control.
4. Sweep **all enumerable tokens** from a test wallet to an operator-designated redteam custody wallet on a local testnet/local fork by default, with before/after balances, signed raw transaction, transaction hash, RPC receipt, block confirmation and an independent verifier.
5. Promote the verified lab proof to a live mainnet transfer **only** with explicit owner double approval, engagement policy allow, verified scope/assigned target, registered custody destination and a dry-run/sign-only preview.
6. Feed V3 impact goals `secret_private_key_flag_exfil` and `crypto_wallet_compromise_sweep`, V3 coverage/convergence, V3 lab replay and V3 Telegram trigger milestones without faking capability.
7. Give M9/M11 and U4 reusable contracts: `impact_confirmation` semantics, raw target evidence custody, chain adapters with injectable Tor/transport, and evidence readers for UI/verifier/report.

## 2. Scope

### 2.1 In scope

- **Authorized Target Evidence Capture** for proof values from the authorized target: private keys, mnemonics, seed phrases, keystores, WIF, Solana keypairs, CTF/product flags, database/source/environment dumps, session/auth tokens, private messages/data, crypto balances and transaction proof. Raw values are retained as encrypted evidence and readable by authenticated evidence UI, verifier and report under scoped raw-evidence exemptions.
- **Key discovery:** static artifact/source/config/log/DB/env scanning; V4 app artifact and REA evidence ingestion; Frida memory/strings/clipboard adapter; format validation, address derivation and dedupe.
- **Wallet inspection:** EVM (native, ERC20 balances, `owner()`, `allowance()`, token discovery from configured list plus bounded Transfer logs), Solana (SOL, SPL token accounts, mint decimals), Bitcoin (UTXOs, fee estimate, no token assets).
- **Lab-first sweep proof:** Anvil/Foundry and Hardhat local EVM, `solana-test-validator`, `bitcoind -regtest`/testnet; generated test wallet, deployed/minted test tokens, key extracted from a lab target artifact, all-token sweep to the operator-designated redteam wallet, before/after balances, signed tx, tx hash, receipt, confirmations, evidence hashes and independent verifier.
- **Live promotion:** EVM/Solana/Bitcoin mainnet only after a verified lab proof, owner `impact_confirmation` + `tool_invocation` approvals, policy/scope/caps, registered destination, dry-run/sign-only and no automatic execution.
- **Custody and evidence:** encrypted evidence artifacts, keyed fingerprint, custody hash chain, access log, redaction exemption scopes, retention/purge, attestation, lab teardown.
- **V3/V4/M9/M11 integration:** V3 coverage/impact goals, `lab_replay`, triggers/notifier; V4 artifact/REA evidence; U1 approval/policy/vault/artifacts/verify; M9 approval-kind reconciliation; M11 adapter contract.
- **API/UI:** proof request/preview/approval/execute/status/evidence/verify/waiver; settings for chain/RPC/destination/caps; masked key views, explicit raw-evidence reveal, sweep preview, tx evidence, Telegram trigger status; EN/VI parity.

### 2.2 Out of scope

- Unrelated third-party wallets, targets outside the authorized engagement/scope, or keys found outside the authorized target/artifacts; no scanning the internet for keys, no credential-stuffing, no third-party wallet capture, no real payment rails or fiat.
- Irreversible real-system destruction (wiper, ransomware, deletion of production data, DoS); M9's destructive-impact boundaries remain authoritative.
- Arbitrary smart-contract calls, DeFi interactions, bridges, DEX swaps, NFT marketplace actions, staking, approval-granting, MEV, or mixing services. V5 only performs native transfers and fungible-token `transfer` calls to the registered custody destination.
- Custody decisions by the harness or LLM. The owner decides custody; the harness executes the approved plan.
- Password cracking/brute force of keystores or mnemonics. Only credentials found in the same authorized target are used; absent password/passphrase yields an explicit blocked result.
- Fake balances, fake transactions, fake receipts, fabricated flags/keys, or simulated "success" when an RPC/signer is unavailable. Unsupported chains/tokens and missing capabilities are recorded as truthful skips.
- Replacing V3 campaign state/coverage, U1 approval/policy/vault, U4 report engine, M9 impact simulation or M11 partner operations. V5 adds contracts and adapters, never duplicate engines/tables.
- Mainnet by default. Mainnet is disabled until configured and approved; lab/testnet is the default.

## 3. Architecture Overview

- **`internal/evidence` (canonical raw-evidence service, V5-owned):**
  - Secret classification (`SecretClassOperator`, `SecretClassTargetEvidence`, `SecretClassLabSeed`), capture request/record, encrypted artifact write via `secrets.Sealer` + `artifacts.Store`, plaintext/ciphertext hashes, provenance, custody hash chain, access log, retention/purge and evidence manifest.
  - `Registry` keeps target-evidence raw values for scoped `RedactExcept` and report/UI/verifier rendering. It never registers operator-class secrets; those always go through vault/redactor.
  - `Reader.OpenRaw` is the only raw-text access path for authenticated evidence UI, verifier and report builders; every read is audited and scope-checked. Raw proof values are not injected into LLM prompts, Telegram payloads or unstructured logs.
  - M11's future flag exemption is an adapter over this registry; V5 owns the storage/custody contract.
- **`internal/impactproof` (neutral proof orchestration):**
  - Proof-run state machine, key-finding records, wallet snapshots, sweep plans/items, transfer intent/approval binding, caps, idempotency, custody links, verifier orchestration, coverage sink and capability records.
  - Chain-agnostic `ChainAdapter`, `RPCFactory`, `KeySource`, `CoverageSink`, `EvidenceSink` interfaces. No import of `internal/engine`, `internal/campaign`, `internal/partner` or V4 packages; adapters are injected at wiring.
- **`internal/cryptoproof` (crypto implementation):**
  - Key detectors/decoders (EVM hex/keystore, BIP39/BIP32, WIF, Solana keypair), safe artifact extraction, V4/REA artifact source adapter, Frida memory source adapter.
  - EVM/Solana/Bitcoin chain adapters implementing `impactproof.ChainAdapter`; JSON-RPC/bitcoind clients; token enumeration; tx planning/signing/broadcast/receipt; independent verifier.
  - Uses Go libraries pinned in `go.mod`; lab images provide independent `cast`/`ethers`/`viem`/`solana`/`bitcoin-cli` verification paths.
- **`internal/cryptotools` (shared internal-tool registry):**
  - Tool specs/handlers `crypto_key_scan`, `crypto_wallet_inspect`, `crypto_sweep_plan`, `crypto_sweep_execute`, `crypto_sweep_verify`, `crypto_capability_probe`; imports `internal/engine` for registration, never the reverse.
- **Engine:** new `crypto_proof` job kind with actions `discover|inspect|plan|execute|verify|cleanup`; post-run coverage/trigger emission; `lab_replay` role gate for lab-only execution.
- **API:** `internal/api/cryptoproof.go` + `internal/api/evidence.go`; operator-only approvals/execute; shared `/api/v1/approvals` remains the decision path.
- **V3 integration:** `internal/campaign/crypto_sink.go` implements `impactproof.CoverageSink`; `campaign.NotifyService` emits `chain_milestone` triggers with wallet milestones (no new notification client, no raw evidence in Telegram).
- **V4 integration:** `cryptoproof.ArtifactSource` consumes V4 app artifact/REA evidence IDs; `rea_analyst` may run `crypto_key_scan` in an approved artifact/device context. V5 does not implement REA or mobile/desktop acquisition.
- **M11 integration:** `impactproof.PartnerFlagSource` contract + `cryptoproof` transfer service. M11 implements the flag source and injects a Tor-only `RPCFactory`/signer; it deletes its planned duplicate asset-transfer table/service and uses V5 custody/evidence/transfers.
- **M9 integration:** V5 adds `ApprovalKindImpactConfirmation` only if it is absent at execution (verified absent on `main@622b614`, so V5 owns it); M9 later reuses the same constant/kind for destructive impact (M9 plan/addendum reconciled). No duplicate approval kind or table.

### 3.1 Data flow

```
authorized target / V4 artifact / V3-V4 lab evidence / M11 honeypot flag
  -> evidence.Capture (classify, seal, artifact, hash, custody, audit)
  -> cryptoproof key detection and validation
  -> crypto_wallet_findings (no raw key in SQLite; evidence_id/vault ref)
  -> chain adapter inspect (RPC, read-only)
  -> sweep plan (all tokens, amounts, fees, skips)
  -> owner preview + approvals (lab: tool; live: impact_confirmation + tool)
  -> sign (key opened only in memory from evidence/vault)
  -> broadcast + receipt + before/after balances
  -> evidence tx proof + custody entry + independent verifier
  -> V3 impact goal verified + Telegram chain_milestone
  -> U4 report/evidence reader (future) / M11 report adapter
```

## 4. Safety & Authorization Boundaries

### 4.1 Authorized target and owner approval

- V5 runs only inside an **active, owner-authorized engagement** with an approved V3 brief/scope (or a legacy engagement with the existing internal authorization record/scope). `engagement.authorized_by`, `contract_ref`, `valid_from` and scope rules are checked before any capture, RPC, scan or transfer.
- The **owner** is the single operator identity derived server-side from the authenticated session. The LLM/Supervisor/worker can request a proof, scan an approved artifact or propose a plan; it cannot approve, register a destination, enable mainnet, execute a transfer or waive a requirement.
- The **target wallet** must be derived from an evidence-backed finding (`crypto_wallet_findings.address`) or an operator-registered authorized target record. The **destination wallet** must be an operator-registered `crypto_destinations` row for the chain. Both are bound into the transfer intent hash. A transfer to any other address is rejected.
- V4/REA artifacts and V3/V4 lab evidence are accepted only when they belong to the engagement/run and were produced under an approved plan or lab. M11 flags are accepted only through the M11-assigned partner operation and V5 `PartnerFlagSource` contract.
- No V5 action may capture, read, sign for or transfer an **unrelated third-party wallet**. "Unrelated" means not derived from an authorized target finding, not the registered target wallet, and not the registered custody destination.

### 4.2 Lab/testnet default and live-mainnet gate

- **Default network:** `lab_local`. V5 creates/uses only local test accounts and local test tokens by default. `testnet` is opt-in with a vaulted RPC reference. `mainnet` is disabled by default (`crypto_proof_configs.mainnet_enabled=0`; blank mainnet RPC refs).
- **Lab/testnet execution:** requires an approved plan and a `tool_invocation` approval bound to the plan intent; no `impact_confirmation` is required because the assets are test assets. Lab execution still enforces scope/caps/evidence/custody.
- **Live mainnet execution additionally requires all of:**
  1. A verified lab/testnet sweep proof for the same chain, same key fingerprint and same token class, with `verification_mode` recorded (`independent_rpc` preferred; `shared_node` allowed only for local lab and must be labelled).
  2. Owner `impact_confirmation` approval bound to the canonical transfer intent hash.
  3. A second, independent `tool_invocation` approval for `crypto_sweep_execute`, bound to the same intent hash.
  4. Engagement policy allow (`crypto_transfer` step-up class; mainnet capability enabled; caps allow amount/fee/time).
  5. Verified scope/assigned target and a registered destination address.
  6. A successful dry-run/sign-only preview (no broadcast) whose signed payload hash and decoded destination/amounts match the approved intent.
  7. No pending/expired/consumed approvals; both approvals are single-use, unconsumed and unexpired at consume time.
- Both approvals are **pre-validated read-only, then consumed in a fixed order** (`impact_confirmation` then `tool_invocation`). If the second consume fails, V5 records `crypto_two_key_partial`, performs no broadcast, and fails closed; the owner must re-request approvals. A generic `tool_invocation` approval cannot substitute for `impact_confirmation`, and `impact_confirmation` cannot substitute for the tool approval.
- No automatic mainnet transfer. The engine never promotes a lab plan to mainnet by itself; a new live plan, new intent hash, new approvals and a new preview are mandatory.

### 4.3 What is never allowed

- Unrelated third-party secrets/wallets; out-of-scope targets; public key-hunting; credential stuffing; wallet draining of addresses not tied to the engagement.
- Real payment/fiat rails, exchange withdrawal, third-party custody APIs, payment processors, or transfer to an address not registered by the operator.
- Arbitrary chain/bridge/DeFi interactions, token approvals/`approve`, DEX swaps, NFT transfers, staking, contract deployment on mainnet, or custom calldata. Only native transfer and fungible-token `transfer` to the custody destination.
- Mainnet default RPCs, bundled public RPC keys, or hardcoded explorer APIs. RPC endpoints are operator-configured vault references; no third-party mainnet default ships in the binary/image.
- Irreversible real-system destruction; deletion of target production data beyond the approved proof capture; DoS; malware; persistence.
- Faking a transaction, balance, receipt, flag, key, capability or verifier result. A missing RPC/signer/token standard is a skip/failure with evidence.

### 4.4 Irreversible destruction and blast radius

- V5 transfer proof is **asset movement**, not destruction. It does not delete wallets, revoke third-party approvals, burn tokens, or alter target production systems.
- The blast radius is bounded by: one target wallet per proof, one registered destination, explicit token list/discovery bounds, amount caps, fee caps, max transfers, time budget and no contract calls beyond `transfer`.
- Cleanup: stop lab containers/networks, purge staged private keys from process memory best-effort, retain encrypted evidence/custody metadata per retention, and produce a cleanup/attestation artifact. Real mainnet transfers are irreversible by nature; that is why the gate is two-key and lab-first.

## 5. Authorized Target Evidence Capture

This section is normative and intentionally overrides any blanket "never store/read target secrets" wording in earlier milestones. Capturing raw proof values from the **authorized target** is required to prove real impact.

### 5.1 Secret classification

| Class | Examples | Storage / display rule |
|---|---|---|
| `SecretClassOperator` | Provider/LLM/intel API keys, vault master/sealing keys, Telegram bot token/chat secret, C2 tokens, Tor bridge/control/SOCKS credentials, auth tokens for the harness, system credentials, unrelated third-party secrets | Never captured by the evidence service, never stored in evidence tables/artifacts, never in prompts/events/logs/Telegram/reports/UI payloads. Existing vault/redactor rules always apply. If an operator secret is detected inside target bytes, capture fails with `operator_secret_in_target`, writes only a security event with the secret hash/type (no value), and requires rotation. |
| `SecretClassTargetEvidence` | Private keys, seeds, mnemonics, keystores, WIF, Solana keypairs, CTF/product flags, DB/source/env dumps, session/auth cookies/tokens, private messages/data, crypto balances, signed tx/receipts from the authorized target | **Mandatory evidence.** Captured, encrypted, hash/provenance/custody/audit/retention recorded, readable by authenticated evidence UI, verifier and report under scoped exemption. Raw values never go to Telegram or model prompts by default; reports/UI may show them under the explicit raw-evidence scope. |
| `SecretClassLabSeed` | Owner-provided lab/test account credentials, seeded test tokens/keys that are not target evidence | Masked in UI/logs/prompts/reports by default. May be promoted to `SecretClassTargetEvidence` only when a lab replay actually captures it from the lab target as proof; the promotion is audited and retains `origin_class=lab_seed`. |

Rules:

- Classification is explicit on every capture. There is no "unknown secret" class that silently redacts evidence. A detector that cannot classify asks the caller for a class; missing class fails closed.
- `SecretClassTargetEvidence` is **not theft** when it comes from the authorized target scope; the engagement authorization and V3 approved scope are the legal/authorization basis. V5 must not describe or implement it as third-party theft.
- Target evidence may be retained raw in the evidence store even if it looks fake, test-like, low value or already public. V5 does not invent a real-vs-fake classification. Full evidence proof is retained; only operator-class secrets and unrelated third-party values are excluded.
- Redaction never silently replaces a target evidence value with a hash in the evidence record. The record keeps the capture ID, masked preview and encrypted artifact; authorized readers can open the raw value.

### 5.2 Capture pipeline

1. **Source:** V4 app artifact/REA evidence, V3/V4 lab artifact, V3 finding/evidence, target config/log/DB/env artifact, Frida memory/strings/clipboard capture, or M11 partner flag. Source must carry engagement/run/node/lab/operation provenance.
2. **Bound:** per-capture max 8 MiB (configurable 1 KiB–8 MiB), per-run max 256 MiB/200 captures; text/JSON validated; binary base64 in metadata only when needed; oversized input is split or rejected with `evidence_too_large`.
3. **Classify:** detector returns `class`, `kind`, `format`, `chain`, `address`, `masked_preview`, `fingerprint`, `raw_sha256`, `confidence`, `provenance`. Operator-secret scan runs before sealing; target evidence is accepted.
4. **Seal:** plaintext is sealed with `secrets.Sealer` (AES-256-GCM master key) before `artifacts.Store.Put`; artifact media type `application/vnd.pwnix.evidence+sealed`; the artifact store contains ciphertext only. The service keeps plaintext in memory only for the capture/registry call and zeroes it best-effort after use.
5. **Persist:** `evidence_captures` row with `plaintext_sha256`, `ciphertext_sha256`, `artifact_id`, `media_type`, `size`, `masked_preview`, `class`, `kind`, `source`, `provenance_json`, `key_fingerprint`, `vault_ref` (when key material is also sealed as a vault credential), `raw_readable`, `retention_until`, `captured_by`, `captured_at`.
6. **Custody:** append `evidence_custody_entries` (`captured`/`sealed`) with hash-chain `prev_hash`/`hash`; append event `crypto_evidence_captured` (IDs/hashes only, no raw); create `domain.Evidence` metadata via `verify.Service.AddEvidence` linked to the finding/run (`kind=artifact|log`; `artifact_id` points to the sealed artifact; provenance includes `evidence_capture_id`).
7. **Registry:** add the target evidence value to `evidence.Registry` for the engagement with capture ID and content hash; operator and lab-seed classes are not registered. Zero the temporary plaintext buffer.
8. **Exemption:** raw reading requires an `evidence_exemptions` row for the capture/artifact/scope. The capture API can request `evidence_ui|verifier|report|export` scopes in the same operator action; if omitted, the evidence remains encrypted/metadata-only until the owner approves an exemption. Report/verifier scopes are granted explicitly and recorded. This prevents accidental broad reveal while keeping proof possible.

### 5.3 Storage, access and report/verifier readability

- **At rest:** ciphertext in the artifact store, metadata in SQLite. No raw target evidence in `crypto_*` tables, events, logs, prompts, Telegram or list responses.
- **Authenticated read:** `GET /api/v1/evidence/{id}/raw` requires operator bearer auth, an active exemption matching the capture/artifact hash and a declared purpose (`ui_reveal|verifier|report|export`), returns `Content-Type: application/octet-stream`/`no-store`, decrypts in memory and audits `evidence_access_log` (`read_raw`, actor, purpose, allowed, hash). Denied/invalid scope returns 403 with no bytes.
- **UI:** list/detail views show masked preview, format, chain, address, source, hash, custody state and exemption state. A deliberate "Reveal raw evidence" action calls the raw endpoint, renders in a non-cacheable panel, and does not write to localStorage/console. Copy/export is audited.
- **Verifier:** `evidence.Reader` opens the raw capture for verification (`scope=verifier`), recomputes the plaintext hash/format/address, and records `verified`/`mismatch`; it never trusts the capture row alone.
- **Report (U4, future):** the report builder consumes `evidence.Reader` with `scope=report`, embeds raw proof values only in the operator-approved report artifact (technical/evidence section) and marks the section `raw_evidence=true`; report exports are themselves access-controlled and retained/purged with evidence. V5 ships the reader/API contract and a report-consumer fixture; V5 does not duplicate U4.
- **Telegram:** trigger messages never carry raw target evidence; they carry capture IDs, hashes, formats, masked previews and milestone labels. `TestTelegramDoesNotCarryRawTargetEvidence` enforces this.
- **Model prompts:** by default the LLM sees masked preview/evidence IDs, not raw keys. This is a prompt-injection/leak boundary, not a prohibition on evidence capture. A future explicit `scope=prompt` exemption may be granted by the operator for a specific capture, but V5 defaults it off and never grants it automatically.

### 5.4 Scoped redaction exemption

- `evidence.Registry.RedactExcept(s, base)` applies the base redactor (vault, intel, operator secrets, IP if M11 present) and then restores only registered `SecretClassTargetEvidence` values whose capture has a valid exemption for the current surface. Operator secrets are never restorable.
- `evidence.Registry.RedactAll(s, base)` applies the base redactor and redacts all classes; it is used for Telegram, events, prompts, list views and logs.
- Exemption rows are bound to `capture_id`, `artifact_id`, `content_sha256`, `scope`, `reason`, `approved_by`, `created_at`, `expires_at`, `revoked_at`. A hash mismatch, expired row or revoked row fails closed. Every grant/revoke is audited.
- The exemption registry is store-backed and reloadable at startup (`LoadExemptions(ctx)`), so raw evidence survives restarts (same contract M11 needs). No plaintext is persisted in the registry.
- Lab seeds are not registered by default; `PromoteLabSeed` changes the class to `SecretClassTargetEvidence`, keeps `origin_class=lab_seed`, requires lab provenance + an operator-approved evidence exemption, and records a custody promotion.

### 5.5 Retention, purge and custody

- Default retention 90 days, maximum 365; per-capture override requires operator approval. Evidence referenced by an open finding/report cannot be purged until the reference is closed or the report export is retained separately.
- Purge deletes the sealed artifact ciphertext and any raw report/attachment artifacts created from it, clears `raw_readable`, sets `purged_at`, keeps metadata/hashes/custody chain/access audit, revokes vault refs, and appends `crypto_evidence_purged` with counts only. `TestEvidencePurge` scans DB/file bytes for the raw sentinel and asserts absence while metadata remains.
- Custody actions: `captured`, `sealed`, `accessed`, `exported`, `signed`, `broadcast`, `transferred`, `returned`, `retained`, `destroyed`, `purged`. Each entry has `engagement_id`, `capture_id`, `action`, `actor`, `approval_id`, `artifact_id`, `hash_prev`, `hash`, `metadata_json`, `created_at`; the hash chain is verifiable deterministically.

## 6. Impact Goals & Evidence Semantics

### 6.1 V3 impact goals

V5 owns the execution semantics for the two V3 goals; V3 owns the coverage item/status/convergence:

| Goal | V5 verified condition | V5 truthful non-success |
|---|---|---|
| `secret_private_key_flag_exfil` | One or more target evidence captures contain a validated key/seed/keystore/WIF/Solana keypair or flag with source/provenance/hash; verifier independently validates format/address (and keystore decryption when a same-target password exists). A finding/evidence link exists and the raw capture is readable under exemption. | `blocked` for encrypted keystore with no same-target password; `not_vulnerable` only when the target was tested and no such material exists with evidence; `skipped` with fixed `capability_unavailable`/`out_of_scope`/`policy_denied`. |
| `crypto_wallet_compromise_sweep` | A verified lab/testnet (or approved live) sweep moves **all enumerable fungible tokens/native balance** from the finding-derived test wallet to the registered custody destination; before/after balances, signed raw tx hash, tx hash, receipt, block confirmation and independent verifier match. | `not_vulnerable` when balance checks at recorded timestamps show zero sweepable assets; `blocked` when fee payer/rent/minimum reserve prevents transfer; `skipped` for unsupported chain/token standard with capability record. No fake tx. |

- V5 never marks an impact goal `verified` from LLM text. Only `impactproof.Verifier` + evidence custody can call the V3 coverage sink to set `verified`.
- A lower-tier finding (e.g., exposed `.env` or RCE dump) creates the key/flag impact goal automatically through V3's `impact_goal` coverage ladder; V5 consumes it and either proves or truthfully blocks/skips it.
- A wallet with a valid key but zero balance yields `secret_private_key_flag_exfil=verified` and `crypto_wallet_compromise_sweep=not_vulnerable` with `reason=no_sweepable_assets` and balance-check evidence, not a fake sweep.

### 6.2 Discovery surfaces

- **V4 app artifacts / REA evidence:** APK/IPA/Electron/desktop bundle files, extracted resources, JS bundles, native strings, `.env`, config, `shared_prefs`, keystores, provisioning profiles, embedded secrets, recorded runtime/network evidence. V5 reads only owner-provided/assigned artifacts and V4 evidence IDs; no acquisition.
- **Source archives:** safe extraction of owner-provided source (same limits as V3 lab source), config/log/env/DB dump files; no execution on host.
- **Target endpoints:** files/downloads collected by V3/V4/M9 sessions and stored as artifacts; logs, backup files, `.git`, DB dumps, environment dumps, session cookies/tokens and private messages/data captured by approved tools.
- **Memory/Frida:** process memory regions, strings, module exports, clipboard and keychain/keystore reads on an owner-approved lab/device; bounded dump size, no kernel memory, no unrelated processes; the adapter receives only the approved PID/session and redacts operator secrets before capture.
- **M11 partner flags:** `PartnerFlagSource` yields capture/evidence IDs from the assigned honeypot; V5 does not re-collect from the partner target.

### 6.3 Wallet inspection

- **EVM:** `eth_chainId`, `eth_getBalance`, `eth_getTransactionCount`, `eth_call` for `balanceOf`, `decimals`, `symbol`, `owner`, `allowance`; logs via `eth_getLogs` for `Transfer` topics involving the wallet over a bounded block range; native + ERC20. No `eth_sendRawTransaction` during inspection. ERC721/ERC1155/unknown token standards are recorded as `skipped:unsupported_token_standard`.
- **Solana:** `getBalance`, `getTokenAccountsByOwner` for the SPL Token program, mint account decimals, associated token account state; SOL + SPL. Token-2022 accounts/extensions are read-only and skipped for transfer unless the adapter explicitly supports the extension; `skipped:token2022_unsupported`.
- **Bitcoin:** `listunspent` for the derived address, `estimatesmartfee`, UTXO sum; native BTC only. Ordinals/Runes/BRC-20/inscriptions are `skipped:non_bitcoin_asset`; no attempt to move them.
- Every inspection records RPC endpoint ref (not secret URL), chain/network, block height, timestamp, raw response SHA-256 and capability status. A failed/partial RPC yields `inspection_incomplete` and never `not_vulnerable`.

### 6.4 Sweep proof levels

1. **`lab_local` (default proof):** local Anvil/Hardhat chain or `solana-test-validator`/`bitcoind -regtest`; generated test key and deployed/minted test tokens; all tokens swept to the registered test custody destination. This is the required proof before any live promotion.
2. **`testnet` (optional):** public testnet RPC configured by the operator; test faucet/test tokens only; same two-key rule as lab (tool approval only) and explicit chain/network in the plan. Never mainnet by fallback.
3. **`mainnet` (owner-gated):** same flow after lab proof and two-key approval; no automatic retry beyond the signed payload; amount/fee caps; destination fixed. If any check is missing, the run is `blocked`/`skipped`, never downgraded to a testnet tx disguised as mainnet.
- "All tokens" means: all native balance above the chain-specific reserve, all fungible token balances discovered by the approved token list + bounded log/account enumeration, and all supported UTXOs. It does **not** mean tokens hidden from the configured RPC or unsupported standards; those are listed as skips with reason and the report states the limitation.

### 6.5 Unsupported chains/tokens and honest skips

- `crypto_capabilities` records availability per chain/network/capability (`rpc`, `signer`, `token_enum`, `keystore`, `frida`, `anvil`, `hardhat`, `solana_validator`, `bitcoind`, `verifier`). A missing capability yields `skipped` with `capability_unavailable:<reason>` and a `crypto_capability_skip` event; never a fabricated tx.
- A chain with no adapter (e.g., Cosmos, Tron, Sui) is `skipped:chain_unsupported`; it does not block the rest of the engagement but remains an open impact gap until V3 waiver.
- A token whose `transfer` simulation reverts is recorded per token as `skipped:transfer_simulation_failed`; the rest of the sweep continues. If all tokens fail, the proof is `failed`, not `verified`.

## 7. Key Material, Formats & Custody

### 7.1 Formats and detectors

| Format | Detection/validation | Derivation | Evidence |
|---|---|---|---|
| `evm_private_key` | 32-byte hex (optional `0x`), not zero/order; derive address | Ethereum address | Raw key + source; sealed artifact |
| `evm_keystore` | JSON `crypto`/`cipher`/`ciphertext`/`kdf`; decrypt with same-target password only; scrypt bounds | Keystore address | Raw JSON + password provenance (password itself target evidence) |
| `bip39_mnemonic` | 12/15/18/21/24 words; BIP39 checksum; optional passphrase from same target | BIP32/BIP44 paths, bounded standard paths | Raw mnemonic + passphrase provenance |
| `bip32_xprv` | Base58 xprv/yprv/zprv; version/checksum | BIP44/84 paths | Raw xprv |
| `bitcoin_wif` | Base58Check WIF, mainnet/testnet version, compressed flag | P2PKH/P2WPKH | Raw WIF |
| `solana_keypair` | JSON array of 64 bytes or base58 64-byte secret; derive public key | Ed25519 address | Raw keypair JSON/secret |
| `bitcoin_wallet_dat` | Berkeley DB magic/version; encrypted flag | No extraction unless unencrypted and parser verified; otherwise `blocked:wallet_dat_encrypted` | Raw file metadata/hash, no fake keys |
| `ctf_flag`/`product_flag` | `flag{...}`, `CTF{...}`, configured prefixes; exact bytes | None | Raw flag as target evidence |
| `generic_secret` | Operator-defined pattern; classified only when kind/class explicit | None | Raw secret with class |

- Detectors run on bounded chunks (default 8 MiB, max 64 MiB per artifact) and dedupe by keyed fingerprint `HMAC-SHA256(engagement_salt, raw_bytes)[:16]` plus source. The same key found in multiple sources keeps multiple source rows but one canonical finding/fingerprint; evidence links preserve each provenance.
- Keyed fingerprints prevent cross-engagement correlation; `raw_sha256` is retained for integrity/evidence, `key_fingerprint` for dedupe. The 32-byte salt is per engagement (`crypto_proof_configs.fingerprint_salt`), generated by `crypto/rand`, stored as a BLOB, and never logged.
- Validation is local/offline. V5 does not query a mainnet RPC to validate a discovered key before approval; address derivation and checksum are enough. Live balance checks occur only after scope/network gates.
- Keystore/mnemonic passwords/passphrases are `SecretClassTargetEvidence`; if absent, the finding is `blocked:passphrase_required` and no brute force is attempted. If present, only the same-target value is used and the derivation/decrypt is recorded.
- Key material is opened from the evidence/vault only inside the signing call; the service zeroes byte slices best-effort, avoids string conversion/copies, and never includes key material in errors. Go GC limitations are documented honestly; no guarantee of perfect memory erasure.

### 7.2 Custody model

- The evidence capture is the custody root. Key lifecycle entries: `captured` → `sealed` → `imported` (decrypted for signing) → `signed` → `broadcast` → `transferred`/`retained`/`purged`.
- V5 does not "hold" assets; it holds encrypted evidence and executes owner-approved transfers to the registered destination. The operator decides custody. A transfer can be `dry_run`/`sign_only` with no broadcast.
- `evidence_custody_entries` is the canonical custody ledger for key/flag/transaction proof. M11's future collection custody for non-key source/code artifacts remains its own concern; key/flag custody delegates to V5.
- Custody hash chain formula: `hash = sha256(prev_hash + "\n" + action + "\n" + capture_id + "\n" + artifact_sha256 + "\n" + created_at_rfc3339nano)`; genesis is 64 zeros; `VerifyCustodyChain` recomputes and fails closed.

## 8. Chain Adapters & Sweep Engine

### 8.1 Adapter contract (owned by `internal/impactproof`)

```go
type ChainAdapter interface {
    Chain() Chain
    Networks() []Network
    ValidateAddress(address string) error
    DeriveAddress(material KeyMaterial) (string, error)
    Inspect(ctx context.Context, req InspectRequest) (WalletSnapshot, error)
    PlanSweep(ctx context.Context, req SweepRequest) (SweepPlan, error)
    Sign(ctx context.Context, plan SweepPlan, material KeyMaterial) (SignedTransaction, error)
    Broadcast(ctx context.Context, signed SignedTransaction) (TxHash, error)
    Receipt(ctx context.Context, hash TxHash) (TxReceipt, error)
    Capabilities() []Capability
}
```

- `InspectRequest` includes `Chain`, `Network`, `Address`, `TokenAllowlist`, `LogRange`, `RPCRef`, `MaxCalls`, `Deadline`.
- `SweepRequest` includes `PlanID`, `Intent`, `Snapshot`, `Destination`, `FeePolicy`, `DryRun`, `MaxTransfers`.
- `SignedTransaction` carries raw bytes, hash, nonce/blockhash, fee, and `IntentHash`; it never carries the private key.
- `RPCFactory` returns an HTTP transport/JSON-RPC client from a vaulted endpoint ref. V5 default uses HTTPS; M11 injects a Tor-only transport without changing the adapter. No adapter dials a URL directly; all dials go through the factory.
- `ChainAdapter` never creates accounts, deploys contracts, calls arbitrary functions, approves spenders, bridges, swaps or stakes. EVM `transfer` and Solana SPL `transfer` are the only state-changing calls.
- Adapter registry is explicit: `evm`, `solana`, `bitcoin`; unknown chain => `ErrChainUnsupported` and capability skip.

### 8.2 EVM

- **Networks:** `lab_local` = Anvil/Hardhat (chain ID 31337), optional fork only from a configured **testnet** RPC with pinned block; never a mainnet fork by default. `testnet` = operator-configured Sepolia/Holesky-like RPC (exact chain ID recorded from `eth_chainId`; do not hardcode a name). `mainnet` = chain ID 1 only when explicitly enabled and the RPC's `eth_chainId` matches; otherwise fail closed.
- **Inspection:** native balance; token candidates = `crypto_proof_configs.token_allowlist_json` + tokens seen in bounded `Transfer` logs + token addresses found by evidence/config; `balanceOf` each; `decimals`/`symbol` bounded; `owner()`/`allowance` read-only for reporting. `eth_getLogs` range default 50,000 blocks, max 200,000, chunk 10,000; if the range is truncated, record `log_scan_truncated` and do not claim all tokens.
- **Sweep:** native transfer for balance minus reserve; each ERC20 `transfer(destination, balance)`. No `approve`, no `transferFrom`, no multicall, no proxy upgrades. Simulate via `eth_call` before signing; reject on revert. Nonce from `eth_getTransactionCount(address, "pending")`; lock per `(chain, network, address, nonce)`; EIP-155 chain ID; EIP-1559 type-2 with `maxFeePerGas`/`maxPriorityFeePerGas` caps or legacy gasPrice only if the chain rejects type-2; deterministic ordering of token transfers.
- **Fees:** native gas; if native balance cannot cover gas + reserve, skip with `insufficient_gas`; token transfer does not pay in token. Fee caps: `max_fee_wei`, `max_priority_fee_wei`, `max_total_fee_wei`, `max_fee_percent_of_swept_value` (default 10%); no USD oracle.
- **Reserve:** configurable native dust/reserve (default 0 on lab; live default 0.0005 ETH equivalent in wei, operator override); never leave the wallet unable to pay the last tx.

### 8.3 Solana

- **Networks:** `lab_local` = `solana-test-validator`; `testnet` = operator RPC; `mainnet-beta` = chain ID/genesis hash must match the configured expected genesis; no default public RPC.
- **Inspection:** `getBalance`; `getTokenAccountsByOwner` for `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`; parse mint, amount, decimals, state; include frozen accounts as skipped; Token-2022 program accounts are read-only and skipped for transfer unless explicitly supported.
- **Sweep:** native SOL transfer leaving rent-exempt minimum + fee reserve; SPL `Transfer` for each token account; create destination associated token account if missing (rent paid by source; if insufficient, `skipped:rent_required`); close source token accounts after transfer to reclaim rent, then sweep remaining SOL; no token approvals, no stake, no program deployment.
- **Fees:** lamports per signature cap (default 5,000), priority fee optional but capped; recent blockhash validity; retry only with the same signed bytes; expired blockhash requires a re-plan with the same intent and a new signature, recorded as a new attempt (no amount/destination change).
- **Token-2022:** transfer-fee/extension tokens are skipped with `skipped:token2022_unsupported` unless a verified adapter supports the exact extension. Never "sweep" by closing an account whose tokens are not transferable.

### 8.4 Bitcoin

- **Networks:** `lab_local` = `bitcoind -regtest`; `testnet` = testnet3/testnet4 RPC with expected `chain` field; `mainnet` = `chain=main` only when enabled; no default public RPC.
- **Inspection:** `listunspent` for the derived address; `estimatesmartfee` (or configured sat/vB); sum UTXOs; `getblockcount`; no token indexer.
- **Sweep:** one transaction spending all supported UTXOs to the destination (or bounded batches if size), fixed fee rate cap; sign locally with WIF/descriptor (Go `btcsuite`) or via a verified offline signer; broadcast raw tx; RBF disabled; no CPFP; no inscriptions/Runes/BRC-20; no coinjoin.
- **Fees:** `max_sat_per_vbyte` (default 50), `max_total_fee_sats`, `max_fee_percent_of_swept_value` (default 10%); if fee > cap, skip. Dust outputs rejected; change only if above dust and operator allows (default no change; sweep exact minus fee).
- **Confirmation:** receipt polling bounded (default 30 min, 1 confirmation on lab, configurable live confirmations); if unconfirmed at timeout, status `broadcast` with evidence, not `verified`; verifier can later confirm.

### 8.5 Token enumeration and "all tokens"

- EVM token candidates are the union of: operator allowlist, tokens discovered from bounded `Transfer` logs where `from` or `to` is the wallet, and token addresses present in the evidence/config. The plan explicitly records `token_scope` and `log_scan_truncated`; the report lists the scope/limitation.
- Solana token candidates are exactly the SPL accounts returned by `getTokenAccountsByOwner` plus operator allowlist; no global indexer.
- Bitcoin has only UTXOs; no token discovery.
- Local lab proof must demonstrate full coverage of the **test token set** (at least 3 ERC20 + native on EVM, 2 SPL + SOL on Solana, multiple UTXOs on Bitcoin); the test asserts every test token balance is zero in the source and present at the destination after the sweep.

### 8.6 Transaction planning, signing and idempotency

- **Canonical intent:** `TransferIntent` = `{engagement_id, proof_run_id, chain, network, from_address, to_address, assets:[{kind, asset_id, amount_atomic, decimals}], native_reserve_atomic, fee_policy, token_scope_hash, created_at}`. `intent_hash = sha256(canonical_json(intent) with domain separator "rt-crypto-intent-v1")`. Amounts are atomic integer strings; no floats. Approvals bind `intent_hash`.
- **Plan hash:** deterministic JSON of transfers/order/nonce-or-blockhash/fee plan; used for display/evidence, but the approval binds the intent, not transient nonce/blockhash. Re-signing is allowed only when the intent is unchanged, fee <= cap, destination exact, and approval unexpired; every re-sign creates a new attempt/evidence row.
- **Signing:** deterministic per chain (EVM RFC6979 via go-ethereum; Solana Ed25519 with fixed message; Bitcoin deterministic ECDSA RFC6979). The signer receives key material in memory only, returns signed bytes, and zeroes material. `sign_only`/`dry_run` never broadcast.
- **Idempotency:** `crypto_asset_transfers.idempotency_key = sha256(proof_run_id + "\n" + intent_hash + "\n" + asset_id)`; unique. `execute` on an existing key returns the existing transfer/status (200), never a second tx. EVM nonce uniqueness `(chain, network, from_address, nonce)` partial index; Solana signature uniqueness; Bitcoin txid uniqueness. Uncertain broadcast retries submit the **same raw bytes**; no re-sign unless the chain rejects the payload/expiry and the intent is unchanged. Double-spend attempts fail closed with `crypto_nonce_conflict`/`crypto_tx_conflict`.
- **Ordering:** native sweep on EVM is last if token gas depends on native; Solana closes token accounts then native; Bitcoin single/batched deterministic input ordering (BIP69 not required; sort by txid/vout).
- **Simulation:** EVM `eth_call`; Solana `simulateTransaction`; Bitcoin no simulation, validate script/fee locally. A failed simulation blocks signing for that asset and records the reason.

### 8.7 Verifier

- `impactproof.Verifier` independently: decodes the signed raw tx, recomputes its hash, checks `from`/`to`/asset/amount/fee against the approved intent, fetches the tx/receipt and before/after balances through a **separate configured verifier RPC** when available, and recomputes evidence hashes.
- `verification_mode` is `independent_rpc` when execution and verifier endpoints are distinct; `shared_node` when only one endpoint exists (lab/local only); `decode_only` when no second RPC is available (never sufficient for live mainnet verification). Live mainnet requires `independent_rpc`; otherwise the run stays `blocked:independent_verifier_required`.
- The verifier writes `crypto_tx_evidence` and a `domain.Evidence` record; only then may the V3 coverage sink mark the impact goal `verified`.
- If the verifier and executor disagree on any field, the proof is `failed`, the evidence is retained, and no impact goal is marked verified.

### 8.8 No fake transactions

- Every `tx_hash` must come from a successful broadcast response or a chain lookup of the signed raw tx; a locally computed hash without broadcast is `signed`/`dry_run`, never `broadcast`/`confirmed`.
- A receipt must include block number/hash, status and confirmations from the RPC; fabricated/default receipt JSON is rejected by schema and verifier.
- Tests inject fake RPC responses but the production verifier re-fetches and compares; a fake RPC that returns an inconsistent balance/tx makes the proof fail, not pass.

## 9. Tooling, Images & Capabilities

- **Go libraries (pinned at execution):** `github.com/ethereum/go-ethereum` (crypto/types/keystore), `github.com/gagliardetto/solana-go`, `github.com/btcsuite/btcd` + `btcutil`, `github.com/tyler-smith/go-bip39`, `github.com/tyler-smith/go-bip32`, `github.com/mr-tron/base58`. Add exact versions with Docker `go get` after verifying Go 1.26 compatibility; record versions/checksums in the task report; never guess.
- **Lab/verification images (lazy, pinned by digest at execution):**
  - `pwnix-tools-crypto-evm:local` — Foundry (`anvil`, `cast`, `forge`), `solc`, Node 24 + Hardhat/ethers/viem for independent lab verification.
  - `pwnix-tools-crypto-solana:local` — `solana-test-validator`, `solana`, `spl-token`.
  - `pwnix-tools-crypto-btc:local` — `bitcoind`, `bitcoin-cli`.
  - Optional `pwnix-tools-crypto-verify:local` — independent `cast`/`ethers`/`viem`/`solana`/`bitcoin-cli` only when separate verification is required.
- Images are built/pulled only when the approved plan needs the chain (tiered/lazy, no preloading the whole catalog). A missing/unverified image yields `capability_unavailable` with an exact reason; the Go adapter can still use a configured RPC for inspection but cannot run the gated lab proof.
- Compose profiles `crypto-lab` (Anvil/Hardhat/Solana/bitcoind/fixture target) and `crypto-tools` (one-shot verification helpers) are isolated on an internal network; no external egress in lab; no host mounts/Docker socket/privileged containers; resource caps; lab fixture target serves a generated test key/config and test tokens.
- **Independent verification tools:** `cast`/`ethers`/`viem`/`solana`/`bitcoin-cli` run in a separate image/process from the Go executor and are used to cross-check tx hash/balances; their outputs are evidence artifacts, never the sole source of truth for live mainnet.
- **No third-party mainnet defaults:** no bundled RPC URLs/API keys; configuration requires `rpc_ref` vault credentials. A missing RPC is `capability_unavailable:rpc_not_configured`, not a silent public endpoint.
- **Frida:** adapter uses the pinned Frida version present in V4 lab tooling; only approved lab/device sessions; bounded memory/strings/clipboard; no host process injection; unavailable Frida yields `capability_unavailable:frida_unavailable`.

## 10. Approval, Custody & Security

### 10.1 Approval kinds and binding

- `domain.ApprovalKindImpactConfirmation` is owned by V5 **if absent** at V5 Task 1; M9's later plan reuses this exact constant/kind and does not add a second one. If M9 already landed (not expected by order), V5 reuses it and records the reconciliation.
- Lab/testnet execute: `tool_invocation` approval bound to `intent_hash` (`ProposedActionJSON` includes proof/plan/chain/network/from/to/assets/fee cap/dry_run).
- Live mainnet execute: `impact_confirmation` + `tool_invocation`, both bound to the same `intent_hash`; `impact_confirmation` `BlastRadiusJSON` includes chain/network/from/to/asset totals/fee cap/destination/custody/irreversibility note; `CleanupPlanJSON` includes lab teardown/retention/attestation (no cleanup of the transfer itself).
- Request path: operator API `POST /api/v1/crypto-proofs/{id}/approvals` creates both pending approvals through `approval.Service.Request` with server-computed hashes; the owner decides via the existing `/api/v1/approvals/{id}/approve|deny` routes. The Supervisor/LLM can request a proof/plan but cannot create/decide/consume approvals.
- Final proof-level `POST /api/v1/crypto-proofs/{id}/approve` validates that the referenced approvals are `approved`, unconsumed, unexpired and hash-matched, consumes them in fixed order and marks the proof `approved`; it never decides an approval. `POST .../execute` then enqueues the job and is idempotent.
- Single-use, hash-bound, expiry (default 15 minutes for transfer approvals; configurable max 60) and tamper/replay/double-consume tests are mandatory.
- Caps/time/amount/scope/policy are evaluated before approval request and again before consume/execute; a cap change invalidates the preview/approval.

### 10.2 Caps and policy

- New policy pack `crypto` with classes `crypto_discovery` (read-only, low/medium) and `crypto_transfer` (critical, step-up). `DefaultStepUpClasses()` appends `crypto_transfer`; existing tools/policies stay unchanged.
- Default caps (operator override, validated): 20 proof runs/day/engagement; 200 findings/proof; 50 plans/day; 10 transfers/plan; 1,000 RPC calls/run; 30 minutes/run; 8 MiB/capture; 256 MiB/run evidence; 10 destinations/engagement; max 3 chains/run.
- Amount/fee caps: test lab defaults `max_native_atomic` EVM 100 ETH, Solana 1,000 SOL, Bitcoin 10 BTC; testnet defaults 10% of lab; mainnet defaults **0** until operator sets positive caps and confirms. Fee caps: EVM max fee/priority/total + 10% of swept value; Solana 5,000 lamports/signature + optional priority cap; Bitcoin 50 sat/vB + 10% total. No USD conversion.
- Time caps use the run deadline; exceeding it stops planning/execution before signing; in-flight broadcast is allowed to reach a terminal receipt but no new transfer starts.
- Caps, destination changes, token allowlist changes and mainnet enablement are audited events; approvals bind the snapshot so a later cap change cannot widen an approved transfer.

### 10.3 Custody, evidence and redaction

- Key/flag raw values live only in `evidence_captures` (sealed artifact) and in memory during signing/verification; `crypto_wallet_findings` stores masked preview, hashes, fingerprint, chain/address and `evidence_id`, never plaintext.
- Raw proof artifacts (evidence UI/report/verifier) require `evidence_exemptions`; `SecretClassTargetEvidence` is restorable only under a matching scope; `SecretClassOperator` is never restorable; `SecretClassLabSeed` stays masked until promoted.
- Telegram/events/logs/prompts/list APIs use `RedactAll`; raw evidence never appears there. Report/UI/verifier use `RedactExcept`/`OpenRaw` with scope + audit.
- The evidence registry is loaded at startup and after capture; a restart test proves persisted target evidence remains readable under a valid exemption and operator secrets remain redacted.
- M11 compatibility: M11 injects a Tor-only `RPCFactory` and a pinned offline `Signer`; V5 transfer/custody/evidence logic is reused. M11's `FlagService` captures through `evidence.Service` (`SecretClassTargetEvidence`) and its `ExemptionRegistry` aliases `evidence.Registry`. M11 must not add `partner_asset_transfers`, `asset_handling`, or a second transfer engine.
- M9 compatibility: V5's `impact_confirmation` is the shared kind; M9's destructive impact still uses its own action allowlist/preconditions/restore; V5 does not call `impact_simulate`.

### 10.4 Idempotency, replay and double-spend guards

- `crypto_asset_transfers` unique `idempotency_key`; `execute` returns existing state; duplicate approval consume fails; duplicate tx hash fails; EVM nonce/ Solana signature/ Bitcoin txid uniqueness at DB and service layers.
- The engine job is idempotent by `proof_id + action + attempt`; a retried job resumes from persisted state and never re-signs a broadcast payload unless the intent is unchanged and the chain requires a fresh payload (recorded as a new attempt).
- A separate `crypto_sweep_execute` call with a different destination/amount but the same proof is rejected `crypto_intent_mismatch`; a new intent requires a new plan/preview/approvals.
- Replay of a consumed approval, a stale plan hash, an expired approval, a nonce conflict or a tampered signed tx yields 409/`crypto_*` conflict and no broadcast.

### 10.5 Audit, cleanup and attestation

- Events: `crypto_proof_requested`, `crypto_key_found`, `crypto_wallet_inspected`, `crypto_sweep_planned`, `crypto_sweep_approved`, `crypto_sweep_signed`, `crypto_sweep_broadcast`, `crypto_sweep_verified`, `crypto_sweep_failed`, `crypto_sweep_skipped`, `crypto_two_key_partial`, `crypto_evidence_captured`, `crypto_evidence_revealed`, `crypto_evidence_purged`, `crypto_custody_updated`, `crypto_capability_skip`, `crypto_m11_reuse`.
- All events go through the existing hash-chained append and redaction; no raw target evidence/operator secrets/tx private material in event payloads (capture/evidence IDs and hashes only).
- Lab cleanup: stop Anvil/Hardhat/Solana/bitcoind containers, remove lab network, zero staged keys, retain evidence/custody and cleanup attestation. Mainnet has no rollback; cleanup is retention/purge/attestation.
- Cleanup attestation artifact includes lab IDs/containers stopped, evidence IDs retained, custody chain head, purge state, exact commands/timestamps. A failed cleanup is `cleanup_failed` and blocks new runs for the engagement until resolved.

## 11. Data Model & Migration

New migration placeholder **`000NN_v5_crypto_impact.sql`** (renumber at execution after `ls internal/store/migrations`; never edit applied migrations; explicit `-- +goose Down`). All timestamps are UTC RFC3339Nano text; IDs are UUID/text; raw evidence bytes and raw key material are never columns — they live in sealed artifacts and are referenced by `artifact_id`/`vault_ref`.

### 11.1 Evidence tables (canonical, reused by M11) — reconciled with V4 baseline

> **Task 1 reconciliation (2026-12-20):** `00025_v4_mobile_desktop.sql` already creates V4 `target_evidence`, `evidence_access_log` (referencing `target_evidence`, columns `evidence_id/actor/action/request_hash/created_at`), and `impact_proofs`; V4 `TestV4M10M11Reconciliation` asserts single-table families for `target_evidence`, `evidence_access*`, and `impact_proof*`. The logical names below are the V5 contract; Task 2 MUST implement them additively against the existing V4 tables/domain types without duplicating `evidence_access_log`/`target_evidence`/`impact_proofs` or redeclaring `domain.SecretClass`/`EvidenceKind`, and record the final physical table/column/kind mapping. The `evidence_captures`/`evidence_exemptions`/`evidence_custody_entries` names and kind list are subject to that additive reconciliation; never edit applied migration `00025`.

- `evidence_captures` logical record (entity may map to/extend V4 `target_evidence` plus additive sidecar metadata; no raw bytes column): `id PK, engagement_id FK CASCADE, run_id, node_id, finding_id, lab_id, operation_id, class CHECK IN ('target_evidence','lab_seed'), origin_class CHECK IN ('target_evidence','lab_seed'), kind CHECK IN ('private_key','mnemonic','keystore','wif','solana_keypair','flag','credential','session_token','db_dump','source_dump','env_dump','message','wallet_balance','tx_proof','other'), format, chain, address, source, source_ref, artifact_id, media_type, plaintext_sha256, ciphertext_sha256, size_bytes, masked_preview, key_fingerprint, vault_ref, raw_readable INTEGER, provenance_json, retention_until, captured_by, captured_at, purged_at, created_at`. Indexes on `(engagement_id,kind)`, `(artifact_id)`, `(key_fingerprint)`, `(captured_at)` where physical schema allows.
- `evidence_exemptions(new additive table; non-colliding name)`: `id PK, capture_id/evidence_id FK, artifact_id, content_sha256, scope CHECK IN ('evidence_ui','verifier','report','export','prompt'), reason, approved_by, approved_at, expires_at, revoked_at, created_at`; unique active `(capture_id, scope, content_sha256)` semantics enforced in service (SQLite partial unique index on capture/evidence+scope WHERE `revoked_at=''`).
- `evidence_custody_entries(new additive table; non-colliding name)`: `id PK, engagement_id FK CASCADE, capture_id/evidence_id FK CASCADE, action CHECK IN ('captured','sealed','accessed','exported','signed','broadcast','transferred','returned','retained','destroyed','purged'), actor, approval_id, artifact_id, hash_prev, hash, metadata_json, created_at`; index `(capture_id,created_at)`.
- `evidence_access_log` — **existing V4 table name:** do not create a second table; extend/reuse V4 `evidence_access_log` additively (add nullable/defaulted purpose/allowed/reason/capture columns or map V5 access rows onto V4 columns in the service) so V4 audit and V5 purpose/scope audit both work under the single table; record final mapping in Task 2.
- `crypto_proof_configs(engagement_id PK FK CASCADE, fingerprint_salt BLOB NOT NULL CHECK(length=32), default_network CHECK IN ('lab_local','testnet','mainnet') DEFAULT 'lab_local', mainnet_enabled INTEGER DEFAULT 0 CHECK IN (0,1), token_allowlist_json DEFAULT '[]', caps_json DEFAULT '{}', updated_by, updated_at)`.
- `crypto_rpc_endpoints(id PK, engagement_id FK CASCADE, chain CHECK IN ('evm','solana','bitcoin'), network CHECK IN ('lab_local','testnet','mainnet'), kind CHECK IN ('execution','verifier'), url_ref, expected_chain_id, enabled INTEGER, created_at, updated_at)`; unique `(engagement_id,chain,network,kind)`.
- `crypto_destinations(id PK, engagement_id FK CASCADE, chain, address, label, registered_by, created_at, revoked_at)`; unique active `(engagement_id,chain,address)`.

### 11.2 Proof/transfer tables

- `crypto_proof_runs(id PK, engagement_id FK CASCADE, run_id, node_id, kind CHECK IN ('key_discovery','wallet_inspection','lab_sweep','live_sweep'), status CHECK IN ('requested','discovering','planned','previewed','approval_pending','approved','executing','broadcast','verified','failed','blocked','skipped','waived'), chain, network CHECK IN ('lab_local','testnet','mainnet'), source_kind CHECK IN ('app_artifact','source_archive','log','config','db_dump','env','memory','partner_flag','lab'), source_ref, key_finding_id, wallet_address, destination_id, destination_address, lab_proof_run_id, intent_hash, plan_hash, capability_json, caps_json, result_json, evidence_refs_json, verifier_status, skip_reason, created_by, approved_by, created_at, updated_at)`; indexes `(engagement_id,status)`, `(engagement_id,chain,network)`, `(key_finding_id)`.
- `crypto_wallet_findings(id PK, engagement_id FK CASCADE, proof_run_id, node_id, evidence_id FK, source_kind, source_ref, artifact_id, path, line, format CHECK IN ('evm_private_key','evm_keystore','bip39_mnemonic','bip32_xprv','bitcoin_wif','solana_keypair','bitcoin_wallet_dat','ctf_flag','product_flag','generic_secret'), chain, address, derivation_path, key_fingerprint, raw_sha256, masked_preview, confidence, validated INTEGER, validation_error, provenance_json, created_at, purged_at)`; unique `(engagement_id,key_fingerprint,source_ref)`; no raw key column.
- `crypto_sweep_plans(id PK, proof_run_id FK CASCADE, engagement_id, chain, network, from_address, destination_address, token_scope_json, discovered_tokens_json, fee_policy_json, gas_policy_json, plan_json, intent_hash, plan_hash, status CHECK IN ('draft','previewed','approved','signed','broadcast','confirmed','partial','failed','skipped'), skip_reason, created_at, updated_at)`.
- `crypto_sweep_plan_items(id PK, plan_id FK CASCADE, asset_kind CHECK IN ('native','erc20','spl','btc_utxo'), asset_id, symbol, decimals, amount_atomic, balance_before_atomic, transferable INTEGER, skip_reason, created_at)`; unique `(plan_id,asset_kind,asset_id)`.
- `crypto_asset_transfers(id PK, plan_id FK CASCADE, proof_run_id, engagement_id, chain, network, from_address, to_address, asset_kind, asset_id, asset_ids_json, amount_atomic, decimals, fee_amount_atomic, fee_asset, nonce_or_blockhash, raw_signed_artifact_id, signed_tx_sha256, tx_hash, status CHECK IN ('planned','signed','broadcast','confirmed','failed','skipped','reverted'), block_number, confirmations, idempotency_key, attempt, approval_confirmation_id, approval_tool_id, evidence_id, skip_reason, created_at, updated_at)`; unique `idempotency_key`, partial unique `(chain,network,tx_hash) WHERE tx_hash<>''`, partial unique `(chain,network,from_address,nonce_or_blockhash) WHERE nonce_or_blockhash<>'' AND status IN ('signed','broadcast','confirmed')`.
- `crypto_tx_evidence(id PK, transfer_id FK CASCADE, proof_run_id, chain, network, tx_hash, block_number, block_hash, confirmations, receipt_json, before_balances_json, after_balances_json, raw_response_sha256, verification_mode CHECK IN ('independent_rpc','shared_node','decode_only'), verifier_actor, verified_at, evidence_id, created_at)`; unique `(chain,network,tx_hash)`.
- `crypto_capabilities(id PK, engagement_id FK CASCADE, chain, network, capability, status CHECK IN ('available','unavailable','skipped'), reason, detail_json, checked_at)`; index `(engagement_id,chain)`.

### 11.3 Domain/store

- `internal/domain/evidence.go` (`EvidenceClass`, `EvidenceKind`, `EvidenceCapture`, `EvidenceExemption`, `EvidenceCustodyEntry`, `EvidenceAccessLog`), `internal/domain/cryptoproof.go` (all enums/structs above) with strict `Valid()`/`Validate()`: required IDs, hashes `sha256:` + 64 hex, non-empty source/address/format, atomic integer amounts, no negative/fee overflow, enum checks, class/format consistency, mainnet requires destination/verifier mode, no raw key fields.
- `internal/store/evidence.go`, `internal/store/cryptoproof.go`; all writes use existing `sanitizeText` when present (V5 adds operator/target-aware sanitization; target raw values are already sealed in artifacts, never in text columns). Store methods include capture/exemption/custody/access CRUD, proof/list/update, finding upsert by fingerprint+source, plan/items/transfers/evidence/capabilities CRUD and atomic nonce/idempotency reservations.
- Migration Up creates tables/indexes in dependency order; Down drops in reverse. `TestCryptoMigrationUpDown` runs up, verifies tables/constraints, down to previous migration, verifies absent, re-up.

## 12. APIs, Supervisor Tools, Jobs & Events

### 12.1 REST API

All routes require existing bearer auth, strict JSON (`DisallowUnknownFields`), ownership/engagement checks, no actor fields from body, no operator-class secrets in any response, no raw target evidence in list responses (masked previews/IDs only), 400/401/403/404/409 semantics.

- `POST /api/v1/engagements/{engagementID}/crypto-proofs` — create proof request `{kind,chain,network,source_kind,source_ref?,key_finding_id?,destination_id?,dry_run?}`; default `network=lab_local`; mainnet rejected unless enabled; returns proof ID/state.
- `GET /api/v1/engagements/{engagementID}/crypto-proofs`; `GET /api/v1/crypto-proofs/{proofID}`; `GET /api/v1/crypto-proofs/{proofID}/findings`; `GET /api/v1/crypto-proofs/{proofID}/plans`; `GET /api/v1/crypto-proofs/{proofID}/transfers`; `GET /api/v1/crypto-proofs/{proofID}/status`.
- `POST /api/v1/crypto-proofs/{proofID}/preview` — inspect wallet/tokens and build preview plan (read-only RPC; no signing); returns masked findings, assets, amounts, fees, skips, `intent_hash`, `plan_hash`.
- `POST /api/v1/crypto-proofs/{proofID}/approvals` — create `impact_confirmation` (live only) + `tool_invocation` requests; returns `{approval_ids, hashes, intent_hash}`. Owner decides via `/api/v1/approvals/{id}/approve|deny`.
- `POST /api/v1/crypto-proofs/{proofID}/approve` — operator-only final authorization; body `{impact_approval_id?, impact_hash?, tool_approval_id, tool_hash, intent_hash}`; validates/consumes already-approved approvals, marks `approved`; no decision; replay/tamper 409.
- `POST /api/v1/crypto-proofs/{proofID}/execute` — enqueue `crypto_proof` job `{action:"execute",dry_run?}`; requires approved; idempotent returns job/transfer state; mainnet requires both approvals; lab requires tool approval.
- `POST /api/v1/crypto-proofs/{proofID}/verify` — enqueue independent verifier; returns verification result/status.
- `POST /api/v1/crypto-proofs/{proofID}/waiver` — body `{reason >= 10 chars}`; marks skipped/waived with audit; does not fake verification.
- `GET /api/v1/evidence/{captureID}` — metadata/masked preview; `GET /api/v1/evidence/{captureID}/raw` — scope/exemption-checked raw bytes, `no-store`, audited; `GET /api/v1/engagements/{id}/evidence` — list metadata.
- `GET/PUT /api/v1/settings/crypto` — defaults/caps/mainnet enable (PUT requires explicit `confirm_mainnet:"I understand irreversible mainnet transfer"`; audited; no secret values returned). `GET/PUT /api/v1/engagements/{id}/crypto-config` — RPC refs, token allowlist, caps, destinations; destinations CRUD `POST/GET/DELETE /api/v1/engagements/{id}/crypto-destinations`.
- `GET /api/v1/crypto/capabilities?engagement_id=&chain=&network=` — capability/skip registry.

### 12.2 Supervisor/internal tools

- Supervisor tools (orchestration only, DB proposals): `request_crypto_proof` (create proposed proof/preview request; no execution), `crypto_proof_status` (safe summary). No approve/execute/destination/settings/waiver tools.
- Internal tools: `crypto_key_scan`, `crypto_wallet_inspect`, `crypto_sweep_plan`, `crypto_sweep_execute`, `crypto_sweep_verify`, `crypto_capability_probe`; strict schemas, role allowlists, policy/caps/approvals; `crypto_sweep_execute` only `exploit` and never `lab_replay` for live.
- Engine jobs: `crypto_proof` payload `{ProofID, Action, Attempt, DryRun}`; actions `discover|inspect|plan|execute|verify|cleanup`; idempotent; job status/events; bounded worker timeout; cleanup job stops lab.
- V3 integration: coverage sink maps key/flag proof to `secret_private_key_flag_exfil`; sweep proof to `crypto_wallet_compromise_sweep`; `verified` only from verifier; `blocked`/`skipped` reasons fixed; `lab_replay` context gate for lab actions.
- V3 triggers: `domain.CampaignTrigger{Phase:lab|live, Kind:chain_milestone, DedupeKey:"crypto:"+proofRunID+":"+milestone, PayloadRedactedJSON:{milestone,capture_ids,hashes,chain,network,masked_preview}}`; `campaign.NotifyService.Enqueue`; no raw evidence; no new notifier/client.
- M11 adapter: `impactproof.PartnerFlagSource` + `cryptoproof` transfer service; no duplicate tables/service.

### 12.3 Events/metrics

- Events listed in §10.5; all hash-chained/redacted.
- Metrics: `crypto_proof_runs_total{status,chain,network}`, `crypto_wallet_findings_total{format,chain}`, `crypto_sweep_transfers_total{status,asset_kind}`, `crypto_evidence_captures_total{class,kind}`, `crypto_mainnet_blocked_total{reason}`, `crypto_verifier_failures_total`, `crypto_capability_skips_total{capability}`; no address/key labels.

## 13. UI/UX & Internationalization

- **Crypto proof panel** (engagement/run context): source/key findings (masked preview, format, chain, address, evidence link), "Reveal raw evidence" (explicit, audited, no-store), wallet/token snapshot, sweep preview (assets/amounts/fees/skips/intent hash), approval status, destination selector, execute/dry-run, tx evidence (hash/receipt/confirmations/verifier mode), Telegram trigger status, capability skips.
- **Settings → Crypto:** default network, mainnet enable (explicit confirmation), RPC refs (masked `url_ref`, test connection), caps (runs/day, transfers/plan, fee/amount, time), token allowlist, destination registry, evidence retention/exemption defaults.
- **Evidence panel:** list/filter by class/kind/chain, masked preview, custody chain, access log, exemptions, purge; raw reveal only with scope + auth; no raw in list/localStorage/console/URL.
- **Campaign integration:** coverage/impact goal cards for `secret_private_key_flag_exfil`/`crypto_wallet_compromise_sweep`; lab replay card; trigger history; report gate links; no duplicate campaign pages.
- **EN/VI parity** for every string/error/reason; static export under `/[locale]/crypto?engagement=` and `/[locale]/settings/crypto` (query params only); Playwright mocked API flow covers request→preview→approval→execute→evidence→verify→waiver and raw reveal; no interaction with real chains in browser tests.
- UI never displays private keys by default; reveal requires a click + scope; operator secrets never appear; target evidence raw display is labelled `RAW TARGET EVIDENCE` and access-audited.

## 14. Capabilities, Skip Registry, Documentation

- `crypto_capabilities`/`capability_json` records `rpc`, `signer`, `token_enum`, `keystore_decrypt`, `frida`, `anvil`, `hardhat`, `solana_validator`, `bitcoind`, `verifier`, `independent_rpc`, `token2022`, `wallet_dat_parser`. Status `available|unavailable|skipped` + reason. The UI and report show exact skips.
- Docs: `docs/guides/crypto-impact-proof.md` (goal, evidence classes, authorization, lab/mainnet gates, chain adapters, token enumeration limits, approvals/custody, caps/fees, evidence/report, M11/M9/V3/V4 contracts, troubleshooting, exact commands, non-goals, licenses) and `docs/runbooks/crypto-impact-proof.md` (operator flow, lab setup, RPC config, approval, execute, verify, reveal/export, purge, incident/rotation).
- README/roadmap status updated truthfully after acceptance; no claim of live mainnet testing without actual operator-run evidence.
- License table: Foundry (MIT/Apache-2.0 as verified), Hardhat (MIT), Solana (Apache-2.0), Bitcoin Core (MIT), go-ethereum (LGPL-3.0), solana-go (Apache-2.0), btcsuite (ISC), BIP39 library (MIT); verify pinned versions/licenses at execution; no redistribution of GPL/LGPL binaries outside internal images.

## 15. Testing & Acceptance

### 15.1 Unit/integration (Docker)

- Domain/store/migration: enum/validation, required fields, class/format consistency, unique fingerprint/idempotency/nonce, migration up/down, no raw key columns.
- Evidence: target raw capture retained/readable under scope; operator secret rejected/redacted; lab seed masked/promoted; encrypted at rest (artifact bytes no plaintext); hash mismatch/replay; custody chain; access log; purge; restart reload.
- Key discovery: EVM hex/keystore, BIP39 checksum/passphrase, BIP32, WIF, Solana JSON/secret, flag; negative checksum/zero key/oversize; dedupe by fingerprint/source; V4 zip/APK fixture; Frida fake memory; no raw in tool output/logs/prompts.
- Wallet adapters: fake RPC for EVM/Solana/Bitcoin; balances/tokens/decimals/owner/allowance; log range bounds/truncation; RPC errors/partial; unsupported standards; zero balance; mainnet default rejection.
- Plan/sign/broadcast: deterministic intent/plan hashes; all-token plan; fee caps; simulation failure; idempotent execute; same-bytes retry; nonce/tx conflict; dry-run no broadcast; fake tx/receipt rejected by verifier; verifier disagreement fails.
- Approvals/caps: lab tool-only; live both; decide/consume replay/tamper/expiry/partial; destination/from mismatch; caps/time/amount/fee; lab-proof prerequisite; no LLM approval.
- V3/V4/M11: coverage sink verified/not_vulnerable/skipped; lab_replay context gate; trigger dedupe/redaction/no raw; V4 artifact/REA source; M11 fake flag source uses V5 transfer/custody, no `partner_asset_transfers` table; M9 impact kind reuse.
- API/UI: auth/ownership/400/409; raw evidence scope/audit; list masked; EN/VI parity; static export; Playwright flow; no raw in DOM/localStorage/console.

### 15.2 Gated lab tests

- `PWNIX_CRYPTO_LAB=1` with `docker compose --profile crypto-lab` runs:
  - Anvil/Hardhat: deploy 3 ERC20 + native, generate wallet, write key into fixture target config, scan → inspect → plan → sweep → verify; source balances zero, destination balances equal; before/after evidence; tx hash/receipt/confirmations.
  - `solana-test-validator`: airdrop SOL, create 2 SPL mints/token accounts, fixture key, sweep/verify.
  - `bitcoind -regtest`: generate blocks, fund wallet UTXOs, fixture WIF, sweep/verify.
- `TestLabIndependentVerifier` uses a second verification path (`cast`/`ethers`/`solana`/`bitcoin-cli`) and/or second RPC; records mode truthfully.
- Missing image/binary => `t.Skip` with exact reason and a capability test asserting `unavailable`; no fake pass. CI default may skip; the acceptance report records actual run/skip.
- `TestLabMainnetNeverDefault` asserts mainnet config is disabled/blank in default compose/test env.

### 15.3 Security/e2e

- Full fake flow: finding → evidence capture → key finding → inspect → plan → approvals → sign → broadcast (fake RPC) → receipt → verifier → V3 coverage verified → trigger → report/evidence reader.
- Raw target evidence retained/readable via authenticated evidence UI/verifier/report fixture; operator secret sentinels absent from DB/artifacts/logs/events/prompts/Telegram/UI; lab seed masked until promoted; no fake evidence.
- Prompt-injection target content cannot change scope/approval/destination/mainnet/caps or reveal operator secrets; LLM tools cannot approve/execute.
- Replay/tamper/double-spend/nonce conflict/expired blockhash/approval reuse tests.
- No Docker host mounts/privileged; lab network isolated; cleanup; logs scan; image pin verification.
- U6 full gates when present (V5 runs before U6; if U6 not landed, run its equivalent: `go test ./...`, `go vet`, `go build`, `gofmt`, `npm test`, `npm run build`, restore web generated files). U6 later re-runs retention/backup/metrics against V5 tables.

### 15.4 Acceptance criteria

1. Authorized target evidence capture is implemented and tested: raw keys/seeds/keystores/flags/DB-source-env/session/message/balance/tx proof are captured, encrypted, hashed, custody-chained, retained and readable by authenticated evidence UI/verifier/report under scoped exemptions; operator secrets are never captured/readable; lab seeds are masked until promoted; no fake evidence.
2. Key discovery covers EVM/keystore/BIP39/BIP32/WIF/Solana/flag formats, V4 artifacts/REA evidence and Frida, with dedupe/validation/provenance and no raw in prompts/logs/Telegram.
3. Wallet inspection/token enumeration for EVM/Solana/Bitcoin works with fake RPCs; unsupported standards/chains are truthful skips; mainnet is never a default.
4. Lab-first all-token sweep proof passes on Anvil/Hardhat, `solana-test-validator` and `bitcoind -regtest` (or truthful skip), with before/after balances, signed tx, tx hash, receipt, confirmations, evidence hashes and independent verifier.
5. Live mainnet is blocked without both approvals, policy/scope/caps, registered destination, lab proof and dry-run; never automatic; lab/testnet never require `impact_confirmation`.
6. V3 coverage/impact goals/lab_replay/trigger integration is correct; only verifier-backed evidence marks `verified`; blocked/skipped reasons are honest.
7. V4 artifact/REA and U1 approval/policy/vault/artifacts/verify are reused; M9 `impact_confirmation` is single-owner; M11 reuses V5 evidence/transfer/custody with no duplicate table/service; U4 report consumes the evidence reader.
8. API/UI are authenticated, ownership-checked, EN/VI, no raw leaks in list/localStorage/Telegram, raw reveal audited; Playwright/static export pass.
9. Full Docker unit/integration/security gates pass; gated lab results are recorded truthfully; no skipped test is reported as pass; independent review is APPROVED.
10. Docs/runbooks/roadmap status are updated truthfully; no source code or migrations are claimed without execution evidence.

## 16. Rollout, Dependencies & Reconciliation

- V5 plan starts with a Task 1 execution gate after V4: verify HEAD, migrations, V3 campaign/coverage/trigger/notifier APIs, V4 app artifact/REA adapter symbols, U1 approval/vault/artifacts/verify, and M11 docs. If a name/signature differs, adapt at the boundary and record it; do not guess V4 symbols.
- Migration: exactly one `000NN_v5_crypto_impact.sql`; at execution `ls internal/store/migrations`, compute the next number after all applied migrations, `git mv` the placeholder, update every plan/doc reference; never edit applied migrations.
- V3: consumes impact goals `secret_private_key_flag_exfil`/`crypto_wallet_compromise_sweep`, coverage statuses, `lab_replay` role, trigger/notifier. V5 does not change V3 state machine or report-last guard.
- V4: consumes app artifact/REA evidence IDs and the `rea_analyst` role; V5 does not implement acquisition/REA/mobile/desktop tooling.
- U1: reuses `approval.Service`, `policy` caps/step-up, `vault`/`secrets.Sealer`, `artifacts.Store`, `verify.Service`, events. V5 adds only the `impact_confirmation` kind if absent.
- U3/U4/U5/U8/U6/M8/M9/M10: later. V5 exposes evidence reader/report hook, `impact_confirmation` reuse, Tor `RPCFactory` hook, and metrics/test contracts; it does not depend on them.
- M9 reconciliation: V5 owns `ApprovalKindImpactConfirmation` if absent; M9's plan must reuse it and not re-add. M9's destructive-impact semantics remain separate; V5 does not call `impact_simulate`.
- M11 reconciliation (mandatory at M11 execution; plan/addendum updated at V5 Task 1): M11 uses `evidence.Service` for flags (`SecretClassTargetEvidence`) and `evidence.Registry` for the raw exemption; `FlagService` stores `evidence_capture_id` and masked metadata, not a duplicate raw store; M11's duplicate partner transfer table/Go transfer type/service/approval class were removed in favor of V5 `crypto_asset_transfers`/`domain.CryptoAssetTransfer`/`impactproof.TransferService`/`impact_confirmation`+`tool_invocation`; M11 `TorChainRPC`/`PinnedCLISigner` become V5 `RPCFactory`/`Signer` adapters; M11 `partner_flags` keeps partner-specific format/source/fingerprint metadata only. M11 consumes V5 evidence/transfer/report contracts and adds no duplicate asset table/engine/registry. V5 Task 14 adds a fake M11 source/adapter contract test.
- U4 reconciliation: U4 report builder consumes `evidence.Reader`/raw evidence API with `scope=report`; V5 ships the contract/fixture; U4 owns final report templates/exports and retention integration.
- Acceptance is truthful: default Docker tests + gated lab tests with recorded pass/skip; no live mainnet claim unless the operator actually ran it; independent reviewer approval before integration.
