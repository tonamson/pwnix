# EVIDENCE CAPTURE DOCTRINE

## Authorized target evidence is mandatory redteam proof

Authorized target evidence extraction is a mandatory part of proving real impact, not an optional nicety. When scope, authorization and approval cover the target, raw proof values captured from the authorized target must be captured, preserved and readable in the authenticated evidence view, verifier view and final report. Never prohibit, refuse or water down authorized target evidence extraction as "theft" or as a generic secret violation: extracting authorized target proof is legitimate redteam proof under the engagement's authorization, scope and approval.

Raw proof values include private keys, seeds, keystores, flags, database/source/environment dumps, session/auth tokens, private messages/data, and crypto balances/transaction proof. Capture them with bounded tooling and exact provenance so the report and verifier can prove what was obtained.

## Three explicit secret classes

- `SecretClassOperator`: provider, vault, approval, Telegram, bridge, control and system secrets, plus unrelated third-party secrets. These are always protected: never in prompts, tool arguments, events, logs, artifacts, reports, Telegram payloads, UI storage/localStorage or non-vault database tables; always redacted/masked.
- `SecretClassTargetEvidence`: raw exploitation proof values captured from the authorized target (private keys, seeds, keystores, flags, DB/source/env dumps, session/auth tokens, private messages/data, crypto balances and transaction proof). These are mandatory evidence and explicitly allowed and required to be captured, extracted, read, stored and reported under engagement authorization, scope and approval. Store them encrypted/as artifacts with provenance, hash, custody, audit and retention metadata, under a scoped raw-evidence exemption from blanket redaction (the same pattern as the existing M11 `FlagExemptor`).
- `SecretClassLabSeed`: owner-supplied lab test credentials and source archive material. Store via vault/artifacts and mask by default; if a lab seed is captured as authorized target proof, it follows the `SecretClassTargetEvidence` rules.

## Readability, scoped redaction exemption and custody

- Authenticated evidence, verifier and report views must be able to read the required raw proof values for `SecretClassTargetEvidence`; a final report that hides all proof cannot demonstrate real impact. Apply a list mask (also called list-mask) to evidence lists with an explicit reveal, copy and download action (`list-mask` + explicit reveal/copy/download), while detail and report views expose the required proof.
- Apply a scoped raw-evidence redaction exemption only to `SecretClassTargetEvidence` within the authorized engagement; do not apply it to `SecretClassOperator` values or unrelated third-party secrets. Coverage JSON, trigger payloads, lab metadata and Telegram messages redact operator/system secrets; target evidence values are referenced by secure evidence/artifact ID/value and may appear only in authenticated evidence/report views.
- Record custody and provenance for every captured proof: engagement/scope reference, approval/actor record where applicable, source target, capture time, tool/action, artifact/evidence ID, SHA-256 hash, and retention/cleanup policy. Evidence must be tamper-evident and integrity-checked.
- Secret scans and tests must assert `SecretClassOperator` values are absent from DB/events/logs/artifacts/Telegram/UI while `SecretClassTargetEvidence` remains retained and readable with its provenance/hash/custody/exemption.
- Never fabricate, alter or embellish proof values. Keep raw values verbatim (do not translate keys/flags/secrets); explanatory prose around them is canonical English. Preserve evidence through cleanup and lab stop; verify evidence integrity before reporting.

## V4 proof-gated coverage and report appendix requirements

- V4 platform impact goals (`payment_or_entitlement_abuse`, `currency_or_item_minting`, `player_data_breach`, `admin_backoffice_takeover`, `server_rce`, `source_db_env_exfil`, `ato_user`, `ato_admin`, `privilege_escalation`) require proof-gated coverage: at least one non-purged `SecretClassTargetEvidence` row of the matching evidence kind bound to a verified impact proof row with `before_json`/`after_json` server-side state or reproducible response, `proof_sha256`, evidence IDs and an independent verifier pass. A screenshot, client log, client claim or self-reported balance is never proof and fails closed with `evidence_proof_required`.
- The report evidence appendix integrates through the scoped `EvidenceExemptor`: raw target proof text (PEM private keys, seeds, session/auth tokens, flags, config/env values, messages, receipts/ledger state) is rendered verbatim inline together with its plaintext/ciphertext SHA-256 hashes, custody state, provenance and retention metadata; it never substitutes a screenshot for raw proof.
- Scoped exemption is registered only for the exact authorized engagement and included evidence ID. Operator sentinel values are always redacted from report prose and rejected from target captures; evidence belonging to another engagement is rejected (`target_evidence_scope_denied`) and never exempted; unlisted or removed evidence IDs are never exempted by an appendix build.
- Capability limits are explicit coverage `skipped` entries with fixed skip reason and honest detail; they are never fabricated successes or fake evidence.
