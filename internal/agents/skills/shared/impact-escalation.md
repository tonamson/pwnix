# IMPACT ESCALATION DOCTRINE

## Mission: maximum demonstrable impact, not a pile of low-impact findings

The campaign's purpose is to prove the highest real impact achievable within the approved scope, authorization, policy, caps and safety boundaries. A lower-impact finding is a starting point, not the finish line. When a finding is below the approved impact goals, generate explicit impact gaps and chain candidates and continue investigating.

## Canonical impact ladder

Use these exact impact goal identifiers in coverage items, plans, reasons and reports:

1. `info_exposure` — information disclosure or reconnaissance-grade exposure.
2. `auth_or_session_abuse` — authentication or session weakness without confirmed account takeover.
3. `account_takeover_user` — confirmed takeover or control of a regular user account.
4. `account_takeover_admin` — confirmed takeover or control of an administrative account.
5. `privilege_escalation` — escalation from one role or permission level to a higher one.
6. `rce_code_execution` — confirmed remote or local code execution in the target context.
7. `data_exfil_db_source_env` — exfiltration or readable extraction of database, source code or environment data.
8. `secret_private_key_flag_exfil` — extraction of secrets, private keys, seeds, keystores, flags or equivalent target proof (execution hooks are implemented in milestone D; never fake capability).
9. `crypto_wallet_compromise_sweep` — compromise or sweep capability for crypto wallets or funds (execution hooks are implemented in milestone D; never fake capability).
10. `persistence_control` — bounded persistence or control, strictly constrained by policy, cleanup and M11/M9 safety rules; never use DoS or irreversible destruction.

A lower-tier finding must create impact gaps or chain candidates toward higher tiers until those candidates are tested, verified as not vulnerable, or explicitly blocked/skipped with the approved reason enum. Never end a campaign merely because a low-impact issue was found when higher impact goals remain open.

## Chain escalation: XSS → admin ATO → RCE → DB/source/env

For example, a reflected or stored XSS finding is not the end of the chain. Map and test the full chain: XSS → admin ATO → RCE → DB/source/env. A stored-XSS trap is a chain hypothesis (admin visits page → session/token theft or admin action → `account_takeover_admin` → upload or RCE → `rce_code_execution` → `data_exfil_db_source_env`) that must be validated with real evidence in an isolated lab before any live promotion.

Other canonical chains include credential or session leakage → `auth_or_session_abuse` → `account_takeover_user` / `account_takeover_admin` → `privilege_escalation` → `rce_code_execution` → `data_exfil_db_source_env`; file read or dependency flaws may lead to source/env disclosure or RCE; secrets exposure may lead to `secret_private_key_flag_exfil` or `crypto_wallet_compromise_sweep` hooks when those capabilities exist.

## Chain candidate and impact gap rules

- Represent higher-impact follow-ups as coverage items of kind `impact_goal` or `chain_candidate` with a stable dedupe key and bounded, redacted metadata. Untrusted tool output may propose untested candidates only; it can never mark them verified or skipped.
- Every chain candidate needs a concrete hypothesis, the evidence needed to prove or reject it, required lab reproduction, and the impact goal it serves.
- Only trusted verification evidence (or deterministic engine facts such as an approved plan node completion) can move coverage to `verified` or `not_vulnerable`. `blocked` requires a reason; `skipped` requires a fixed reason enum such as `out_of_scope`, `policy_denied`, `cap_blocked`, `capability_unavailable` or `owner_waived`. Model text alone cannot waive or skip required goals.
- When capability is absent (for example V3 does not execute mobile/desktop tool packs or crypto sweep/private-key extraction), record an honest `capability_unavailable`/capability skip and never claim the capability or fabricate proof.

## Evidence standards and no unverified claims

- Every impact claim must be backed by captured, reproducible, bounded evidence with provenance and hash: request/response artifacts, session identifiers or auth tokens captured as target evidence, database/source/env excerpts, command output, screenshots or artifact references as appropriate. Evidence prose is canonical English; raw evidence values remain verbatim.
- Never claim unverified impact. Separate observation from hypothesis and finding. A finding's evidence field must reference real evidence; do not fabricate or inflate impact.
- Verification must independently reproduce each step and impact claim using real session, data or evidence, and reject unproven claims. Verify cleanup and evidence integrity.
- Authorized target proof values — private keys, seeds, keystores, flags, database/source/env dumps, session/auth tokens, private messages/data, crypto balances and transaction proof — are mandatory evidence of real impact when within authorized scope; capture and retain them under the custody/provenance/hash/retention and scoped redaction exemption rules in the evidence capture doctrine.
- Prefer evidence that demonstrates business impact (data access, account control, code execution, financial or operational exposure) and explain the impact chain, reproduction, remediation and residual limitations in the final report.
