# Partner Sandbox Operations (M11)

Partner operations run only in authorized sandbox engagements with explicit scope and approvals:

1. Configure the partner engagement (`PUT /api/v1/engagements/{id}/partner`) with an authorization artifact, egress mode, optional jump host credential, caps and retention.
2. Add in-scope targets (`POST .../partner/targets`) with `protocol_banner_sha256` fingerprints; platform targets reuse M10 assigned targets.
3. Start operations (`partner_operation_start` or API) after Tor anonymity proof checks; operations persist plane/status and require single-use approval.
4. Raw captured flags are stored sealed with an in-memory exemption registry so raw values survive report/developer fix report rendering while Tor/vault/IP/provider secrets stay redacted.
5. Retention purge removes expired raw flags/evidence according to partner engagement `retention_days`.

Anonymity proof, impact dossier, blue-team scorecard and developer fix reports are exposed under `/api/v1/partner/operations/{id}/...` and `/api/v1/engagements/{id}/partner/...`. Live target smokes and browser E2E require a provisioned lab/browser environment; unconfigured runs report truthful skips.
