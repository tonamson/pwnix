# Security Model and Threat Model

> See [production-readiness](production-readiness.md) for the consolidated production operations hub (bootstrap, backup/DR, observability, capacity, chaos, SBOM/release, offline, integrity).

This document describes the implemented security model of Pwnix V2 (M1–M7,
V2 U1–U5/U7/U8, V2 U6 hardening) and the threats it is designed to resist.
It is a description of actual behavior in this repository, not a
certification or a claim of fitness for a particular engagement.

Related: [Operator runbook](operator-runbook.md),
[Incident response and safety SOP](incident-safety-sop.md),
[Security test matrix](security-test-matrix.md),
[Backup, restore and retention](backup-restore-retention.md),
[Secrets rotation](secrets-rotation.md),
[Digest pinning](digest-pinning.md),
[L3 gateway](l3-gateway.md),
[Training data pipeline](training-data-pipeline.md) and
[Notifications and gadget chains](notifications-and-gadget-chains.md).

## 1. Scope and security posture

Pwnix is a **self-hosted, single-operator** red-team and bug-bounty harness.
The security model assumes one authorized operator (or a small trusted team
sharing one operator token) running on a trusted workstation/host with a
trusted Docker Engine and a privileged Docker-in-Docker (`dind`) service.
It is not a multi-tenant service, does not provide per-user RBAC or MFA, and
does not attempt to protect against a malicious host administrator or a
compromised Docker daemon.

Authorization is a hard precondition, not a UI hint:

- An engagement must be `active` and `now` must fall inside
  `[valid_from, valid_to]` (zero bound means unbounded on that side).
  `domain.Engagement.Authorized` is enforced at run creation/start
  (`engine.StartRun` in `internal/engine/run.go`, failing closed with
  `ErrEngagementNotAuthorized`) and re-checked at execution/tool gates
  (`internal/engine/tool_gate.go`) before side effects.
- Approval records are **not** an authorization check by themselves:
  `internal/api/v2_approvals.go` only verifies that the engagement row exists
  when creating a generic approval, and `internal/approval/service.go`
  `Request`/`Decide`/`Consume` never call `Engagement.Authorized`. A generic
  `POST /api/v1/approvals` can therefore create or decide approvals for an
  inactive/expired engagement; execution/tool gates enforce authorization
  later, and an approval alone never authorizes execution.
- Scope rules are explicit allow/exclude rules (domain, wildcard, URL, IP,
  CIDR, port). Exclude rules win. Target parsing rejects userinfo, opaque
  URLs, whitespace, control characters and invalid hosts before matching.
- Tool use is policy-evaluated (`internal/policy`) with risk-based or strict
  approval modes, explicit deny rules winning over step-up and auto-allow,
  configured step-up classes, and blast-radius caps (`internal/policy/caps.go`)
  tracked per engagement/run. Dangerous actions require single-use approvals
  bound to a canonical invocation hash, expiry and execution-gate checks.

### Mandatory Tor-only Internet target egress policy — current status

The operator-mandatory policy in
[`../superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`](../superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md)
requires **every** request from Pwnix to an Internet target or victim
(HTTP/HTTPS, TCP/UDP, DNS, browser/scanner, cloud/OSINT/partner APIs,
OAST/notifications that reach the Internet, repo clone/fetch, PoC replay) to
use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared
egress guard), and to **fail closed** with structured `tor_unavailable` when
Tor is unavailable, unhealthy or not bootstrapped. Direct dialers/resolvers,
system DNS, IPv6 bypasses, host networking and real-IP fallbacks/retries are
forbidden. Only operator-classified private/internal local lab segments are
exempt.

**The code audit
([`../superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md`](../superpowers/reports/2026-12-24-pwnix-tor-egress-audit.md))
records that Tor egress is not yet implemented or wired in production.**
There is no Tor implementation package, no `pwnix-tor` image and no
`tor_unavailable` fail-closed path; existing outbound paths (including `rtguard`/`rtnet` up
stream dialers and resolvers, in-process intel/web/OAST/notification/RPC
clients, repo clone and probe paths) are direct and therefore **not
policy-compliant**. Existing scope, SSRF, redirect, private-IP, rate-limit
and approval controls constrain behavior but are **not** Tor enforcement.

**Safe operating rule until the M11 Tor implementation and fail-closed gates
are verified:** do not send Internet-target or victim traffic through Pwnix.
Use Pwnix only against explicitly operator-approved private/internal lab
segments and fixtures. Do not add direct-egress fallbacks or workarounds.
Image pulls/build dependency fetches are host Docker activity outside Pwnix
target-egress code; treat them as operator supply-chain work.

## 2. Protected assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Target data, credentials and evidence | Vault credential rows, V5 target evidence store, evidence/artifact blobs, U7 capture blobs and datasets | Compromise or leakage can expose third-party data, credentials or engagement evidence. |
| LLM provider and CVE intel keys / extra headers | `provider_profiles`, `intel_providers` in SQLite (ciphertext columns sealed with `master.key`) | Provider account abuse, billing loss, key leakage. |
| Operator auth token and cookie | `/data/auth.token` (mode `0600`), bearer header or `rt_token` cookie | Full control-plane authority. |
| Master key | `/data/master.key` (32 random bytes, mode `0600`) | Decrypts all sealed DB secrets and U7 blobs; loss makes ciphertext unrecoverable. |
| U7 trajectory/knowledge/dataset data | `blobs/objects/<sha256>` (encrypted `RTENC1` trajectory/capture blobs; `trajectory.BlobStore`, including `rtexport` manifest blobs), reserved `datasets/objects/<sha256>` path (scanned/validated/backed up by U6; no non-test production writer currently populates it), SQLite metadata, dataset export outputs | Captured model/tool/target data and derived training data; contains sensitive engagement content. |
| U8 Telegram bot tokens and notification data | `notification_channels` ciphertext column, deliveries, messages | Bot account takeover, message spoofing, data exfiltration via notifications. |
| Audit chain and events | `events` table (append-only hash chain), audit exports, system logs | Non-repudiation, incident reconstruction, tamper detection. |
| Engagement authorization, scope, policy, approvals, caps | `engagements`, `scope_rules`, engagement policy/settings tables, `approvals`, cap counters | Prevents unauthorized or destructive actions and unbounded blast radius. |
| Host / `dind` isolation boundary | Host Docker + privileged `dind` container, compose networks/volumes | A container escape from dind or host-socket exposure would compromise the host and all engagements. |
| Cloud credentials / provider access | Vault-backed cloud credentials (`credentials` rows, kind `cloud`), `cloud_account_scopes`, `secret_uses` | Cloud account abuse and scope bypass. |
| Backups and passphrases | `.rtbak` archives under `/data/backups` and operator off-host copies; passphrase held only by operator | Archive contains `master.key`, `auth.token`, `rt.db`, artifacts/logs/datasets; passphrase loss is unrecoverable. |
| Reports, exports and PoC packages | Report rows, rendered artifacts, ZIP exports, PoC packages | Re-disclosure of secrets/PII or injection into downstream readers. |

## 3. Actors, assumptions and trust boundaries

### Actors and trust assumptions

- **Authorized operator (trusted):** holds the operator token/passphrase,
  defines engagement authorization/scope/policy, approves step-up actions,
  controls backups and host access.
- **Host and Docker daemon / trusted `dind` (trusted with caveats):**
  `dind` runs `privileged: true` with `DOCKER_TLS_CERTDIR=""` and unencrypted
  TCP `2375` on a private compose network; anyone who can reach `dind:2375`
  or the host Docker daemon effectively controls all sandboxes and can read
  mounted data if they compromise `rtd`/`rtw`. The host is assumed trusted
  and not shared with untrusted users. Do not publish `2375`, mount the host
  Docker socket into `rtd`/`rtw`, or attach untrusted host networks.
- **Untrusted targets, web content, KB sources, uploaded source code,
  artifacts, tool output, LLM/model output, fetched pages/OSINT and
  notification content (untrusted):** all treated as data, never as
  instructions or authority. They are bounded, sanitized/redacted, wrapped
  with nonce delimiters before being shown to models, and validated against
  grounding ledgers before reports are persisted/exported.
- **Untrusted network/peers:** all Internet egress is subject to the Tor-only
  policy above; until implemented, Internet targets are out of safe operation.

### Data-flow and trust-boundary table

| Boundary / flow | Transport and storage | Implemented controls |
|---|---|---|
| Browser / API client ↔ `rtd` | HTTP on loopback `127.0.0.1:8787`; `Authorization: Bearer` or `rt_token` cookie | `internal/api/auth.go`: constant-time token comparison, `HttpOnly`/`SameSite=Strict` cookie, same-origin-guarded `POST /api/v1/auth/bootstrap`, bounded login body (`MaxBytesReader` 4 KiB), default-deny scoped tokens via `requiredPermissionForRequest`. Plain HTTP has no `Secure` cookie attribute because the default stack is loopback-only. |
| `rtd` ↔ SQLite/data volume | `/data/rt.db` (WAL mode), `/data/master.key`, `/data/auth.token`, `/data/artifacts`, `/data/reports`, `/data/logs`, `/data/datasets`, `/data/blobs`, `/data/backups` | Directories created `0700`, secret/artifact files `0600`; containers run as UID/GID `65532`; `master.key` loader rejects group/other perms and invalid lengths. Host data dir is outside Docker named volumes and must stay private. |
| `rtw` ↔ `dind` | `rtw` sets `DOCKER_HOST=tcp://dind:2375` and joins private compose network `dind-net`; no TLS. `rtd` has no `DOCKER_HOST`/`dind-net` and serves API/UI/SQLite on `control` only. | `dind` is the only privileged service; `2375` is not published; tool/services/runner containers execute inside dind, not on the host. Compose networks `control`/`dind-net` are private to the compose project; `rtw` has no host Docker socket. |
| `rtw` sandbox ↔ targets | Ephemeral tool containers on per-engagement internal networks, routed through the `rtguard` HTTP proxy for proxy mode or `rtnet` L3 segment for gateway mode | `internal/sandbox/manager.go` (`EnsureEngagementNetwork`, `EnsureResearchNetwork`, `EnsureOfflineNetwork`, `RunTool`) and `internal/sandbox/netguard.go` (`EnsureEngagementL3Network`): `rtguard` auth/scope/private-IP/metadata/redirect/rate checks (`internal/rtguard/server.go`), `rtnet` nftables default-drop/allow/exclude/rate/DNS policy (`internal/rtnet/nftables.go`, `internal/rtnet/dnsserver.go`), scope matching in `internal/scope`. **Not Tor-aware — see §1 policy gap.** |
| Cloud / lab / platform workloads | Cloud broker + `cloudrunner`/`labrunner`/`runtime.DindRuntime`/QEMU runner inside dind; lab profiles on dedicated internal networks | `cloudbroker.NewVaultBroker` resolves vault-scoped credentials and writes transient redacted lease material; `cloudrunner`/`labrunner`/`runtime` enforce non-root UID `65532`, read-only rootfs, cap-drop ALL, `no-new-privileges`, memory/CPU/PID/timeout/output caps, and internal-only networks with masquerade/gateway disabled for lab profiles. Cloud/lab features are opt-in and fail closed when not configured. |
| Untrusted content → prompts / reports | Tool results, fetched pages, KB/source parse output, case data, LLM output | `agents.WrapUntrusted` nonce delimiters (`<<<UNTRUSTED:<nonce>:<label>>>`), control/bidi stripping and delimiter neutralization; untrusted content never goes into system prompts; strict JSON output parsing. Report model/grounding ledger validation and narrative constraints in `internal/report`; PoC/report redaction via `internal/poc/redact.go` and `vault.Redactor`. |
| Reports / exports / PoC packages | `/data/reports`, `/data/artifacts`, API/UI downloads, ZIP exports | `report.BuildDocument` + `ValidateDocument` + `ValidateProfileRendered` ground every finding/citation in stored rows; `ExportProfileZIP` scrubs and re-validates every entry, fails with `ErrRedactionLeak` on secret/PII leakage. PoC packages are sanitized and require approved replay; README warns never to run on the host. |
| U7 capture / trajectory / datasets | `trajectory.BlobStore` writes encrypted `RTENC1` blobs under `blobs/objects/<sha256>`; `datasets/objects/<sha256>` is a reserved path scanned/validated/backed up by U6 but no non-test production writer currently populates it (`rtexport` writes its encrypted manifest blob under `BlobDir/objects` and dataset JSONL/manifest outputs under the dataset directory); export outputs via `cmd/pwnixexport` | Redaction before capture (`trajectory.SanitizeForCapture` in `internal/trajectory/redact.go`), `RTENC1` + AES-256-GCM per-blob encryption with `master.key`, content-addressed filenames, `0600` files/`0700` dirs, truncated at size cap; `rtexport` re-runs redaction and verifies no residual secrets before writing gzip JSONL/manifest and stores an encrypted manifest blob under `blobs/objects` (reserved `datasets/objects` has no current production writer). |
| U8 notifications | SQLite channel config + encrypted token, outbound Telegram HTTPS request, delivery rows/messages | Token sealed before persistence (`notify.Service.sealBotToken`), write-only/masked API reads, `RedactToken` on names/messages/errors and bot-token patterns, allowlisted chat IDs, redirect rejection, bounded retries; channel test/deliveries return sanitized results. |
| Backups / restore | `/data/backups/*.rtbak`, operator off-host copies | AES-256-GCM chunked archive (`RTBAKV1`) with PBKDF2-HMAC-SHA256 (default 210000 iterations), random salt/per-chunk nonce, AAD/header binding, manifest hash/size validation, path traversal/symlink rejection; passphrase only from stdin or `0600`/`0400` file (never args/env/archive). Restore validates archive, DB schema/version, integrity, event chain and sealed-key/decrypt samples read-only before swap; stop-stack guard in `pwnix-backup.sh`. |
| Metrics / logs / audit | `GET /api/v1/metrics/operational`, `/api/v1/logs/events`, `/api/v1/logs/audit/export`, `/api/v1/logs/system*` | Authenticated (except public `/health`); metrics only aggregates/bounded storage scans with no paths/payloads/secrets; unknown query rejected `400`; audit events hash-chained and verified by `store.VerifyEventChain`; request logging logs method/path/status/duration only (no bodies/headers/cookies/query). |

## 4. Controls mapped to code and tests

| Control | Implementation | Representative tests |
|---|---|---|
| Operator auth and scoped permissions | `internal/api/auth.go`: `LoadOrCreateToken` (32 random bytes hex, mode `0600`, min length 32), `Auth.Middleware`, `AddScopedTokenFor`, `requiredPermissionForRequest`, `BootstrapToken` same-origin check, `Login`/`Logout` cookie handling | `TestU6SecurityAuthzMatrixAllRoutes`, `TestU6SecurityMatrixFailsClosedOnUnlistedRoute`, `TestScopedTokenPermissionMatrix`, `TestOperationalMetricsAPIAuthAndStrictQueryRejection`, `TestAuditExportRequiresAuthAndValidatesQuery` |
| Secret sealing at rest | `internal/secrets/sealer.go`: `LoadOrCreate`, `New`, `Seal`, `Open`; AES-256-GCM with random nonce, 32-byte key, insecure-permission rejection, atomic key creation | `TestSealOpenAndTamper`, `TestLoadOrCreatePermsAndReuse`, `TestLoadOrCreateConcurrent`, `TestChannelTokenEncryptedAndMasked`, `TestCloudBrokerVaultScopedMaterializationNoPlaintext` |
| Engagement authorization and scope | `internal/domain/engagement.go` (`Authorized`), `internal/scope/scope.go` (`ParseTarget`, `Compile`, `Matcher.CheckURL/CheckHost`, `normalizeURLPath`, `normalizeHost`), scope CRUD APIs | `TestScopeRulesCRUD`, `TestU6ScopeUserinfoAndOpaqueTargetsRejected`, `TestU6ScopeWildcardSuffixConfusionAndNormalization`, `TestU6ScopeURLRuleHostSchemePort`, `TestU6ScopeIPv6CIDRAndMappedAddresses`, `TestMatcherURLPathTraversal`, `TestMatcherURLRuleRootPath` |
| Policy, approvals, step-up, caps | `internal/policy/{policy.go,policy_v2.go,tool_v2.go,caps.go}`, `internal/approval/{service.go,approval_hash.go}`: deny > step-up > auto-allow, strict mode, default/config step-up classes, canonical hash, single-use consume, expiry, cap tracker | `TestEvaluateV2PrecedenceAndStepUp`, `TestCapTrackerExceededAndMetrics`, `TestApprovalRequestApproveConsumeSingleUse`, `TestM5SecurityScopePolicyApprovalHashRegression`, `TestPOCE2EPackageReplayAndApprovalSingleUse` |
| Sandbox isolation and resource bounds | `internal/sandbox/manager.go` (`RunTool`, per-engagement internal networks, `buildToolEnv`), `netguard.go` (`EnsureEngagementL3Network`), `cloudrunner.go` (`RunCloudTool`, `EnsureCloudNetwork`), `labrunner.go` (`EnsureLabNetwork`, `RunLabTool`), `internal/runtime/{dind.go,qemu.go,labnetwork.go}`, `internal/labrunner/dind.go` | `TestU6SecurityBoundsAndMalformedBodiesNewEndpoints`, `TestSoakAPIBodyPaginationArtifactAndReportBounds`, `TestSoakParallelSchedulerResourceLocksBounded`, `TestLabRunToolHardeningLimitsAndCleanup`, `TestLabEnsureNetworkInternalNoGatewayNoMasquerade`, `TestM6ProxyScopedSnapshotAndOfflineIsolation`, `TestSecurityM7LabContainerHardeningNetworkAndBounds` |
| Egress guard / SSRF / scope / rate / L3 (non-Tor) | `internal/rtguard/server.go` (`isPrivateOrLocalIP`, metadata IP checks, redirect/scope/rate/auth), `internal/rtnet/nftables.go` (`GenerateBaseNftables`, `GenerateNftables`, default drop, allow/exclude/rate), `internal/rtnet/dnsserver.go`, `internal/intel/http.go` (private-IP/redirect/body caps) | `TestSSRFGuardProductionDefaults`, `TestProxyScopeDenialsAndAudit`, `TestProxyDoesNotFollowRedirects`, `TestU6SSRFRedirectToMetadataAndLinkLocalRejected`, `TestU6SSRFRedirectToMetadataViaWebFetch`, `TestU6SSRFValidateTargetEdges`, `TestSoakSharedBucketsRateConcurrencyAndQuota`, `TestChaosRateLimiterContextCancelNoDeadlock` |
| Audit chain and tamper detection | `internal/store/events.go` (`verifyEventChainQuery`, `VerifyEventChain`), chained `AppendEvent`; audit export headers `X-Audit-Verify-Ok`/`X-Audit-Truncated`/`X-Audit-Exported` | `TestU6SecurityAuthzMatrixAllRoutes`, `TestM5SecurityTamperedAuditChainAndSystemLogTraversal`, `TestAuditExportTamperedChain`, `TestChaosTwoStoresConcurrentEventChainAndReopen`, `TestSoakSQLiteConcurrentAppendEventsWAL`, `TestRetentionNeverPrunesProtectedTablesAndAppendsChainedEvent` |
| Prompt-injection wrapping and strict output | `internal/agents/agents.go` (`WrapUntrusted`, `sanitizeUntrusted`), planner/worker/CVE/distiller/research prompts, strict JSON decoders, gateway | `TestWrapUntrusted`, `TestPlannerDigestIsWrappedAndInjectionSafe`, `TestCVEResearchPromptInjectionDoesNotChangeSystemOrTools`, `TestDistillPromptInjectionSourcesCannotChangePolicyOrTools`, `TestPromptInjectionCannotChangeCryptoScope`, `TestReportPOCSecurityPromptInjectionNeutralized`, `TestToolProtocolPromptInjectionDelimitersAndSecretWorkflowRedaction` |
| Report grounding and redaction | `internal/report/canonical.go` (`BuildDocument`, grounding ledger), `validate_profile.go` (`ValidateDocument`, `ValidateProfileRendered`, `validateNarrativeGrounded`), `export_profile.go` (`scrubExportOutput`, `validateExportEntry`, `ExportProfileZIP`, `ErrRedactionLeak`), `internal/poc/redact.go` (`Sanitize`, `DetectResidualCredentialLeak`) | `TestValidateProfileRejectsGroundingTampers`, `TestBuildDocumentRedactsVaultExactSecretAndInputHash`, `TestExportProfileNoSecretOrPIILeak`, `TestU4RedactorFromVaultLeaksNothingIntoReports`, `TestProfileReportAPIValidationPreviewExportApproval` |
| U7 encrypted capture / dataset export | `internal/trajectory/blobstore.go` (`BlobStore.Put/Get/Delete`, `RTENC1`, `0600`/`0700`), `internal/trajectory/redact.go` (`SanitizeForCapture` at line 275), `internal/trajectory/capture.go` (`CaptureCall`), `cmd/pwnixexport/main.go` (`runExport`), dataset export tables; reserved `datasets/objects` path scanned/validated/backed up when present (no current non-test production writer) | `TestBlobStoreEncryptedAtRestAndRoundTrip`, `TestBlobStoreGetRejectsInvalidAndTampered`, `TestBlobStoreDedupeAndDelete`, `TestCaptureE2E`, `TestCaptureServiceFullModeRedactsAndStores`, `TestExportRedactionDoubleCheck`, `TestExportSFTManifestAndNoSecrets`, `TestExportAtomicFailureRollsBackOutputsBlobRowAndEvent` |
| U8 notification token sealing / redaction | `internal/notify/service.go` (`sealBotToken`, `CreateChannel`, `UpdateChannel`, `SendTest`), `telegram.go` (`SendTelegram`, `RedactToken`, `validateTelegramBaseURL`), `internal/store/notify.go` | `TestChannelTokenEncryptedAndMasked`, `TestRedactTokenAndChatIDsStrict`, `TestTelegramSenderAPIAndHTTPErrorsAreRedacted`, `TestNotificationSettingsCRUDAuthMaskingAndAudit`, `TestNotificationChainE2E`, `TestU6SecretScanTelegramTokenHandling` |
| Cloud broker vault scope | `internal/cloudbroker/{broker.go,vault_ops.go,scope.go,lease.go,legacy_migrate.go}`, vault credentials (kind `cloud`), `cloud_account_scopes`, `secret_uses`, legacy store retirement | `TestCloudBrokerVaultScopedMaterializationNoPlaintext`, `TestCloudBrokerVaultWriteApprovalLifecycle`, `TestSecurityU3CloudBrokerSecretLeakScanApprovalsAndScopeFailClosed`, `TestPreviewScopeNeverDecryptsCorruptedCiphertext`, `TestVaultRevokeRotateOwnershipAndValidateTargets`, `TestCloudScopeCredentialJSONNeverContainsSecret` |
| Encrypted backup / restore fail-closed / drill | `internal/backup/{format.go,archive.go,create.go,verify.go,restore.go,drill.go}`, `internal/store/backup.go` (`SnapshotDB`, `ValidateRestoredDB`, `ExpectedSchemaVersion`), `cmd/pwnixbackup`, `scripts/pwnix-backup.sh` | `TestArchiveHeaderValidation`, `TestArchiveManifestAndEntryFailClosed`, `TestBackupCreateVerifyInspectRoundTrip`, `TestBackupCreateRejectsWeakOrMissingPassphraseWithoutEcho`, `TestRestoreFailClosedLeavesTargetUntouched`, `TestRestoreSchemaSafetyBeforeOpen`, `TestValidateRestoredDBEncryptionKeyMismatch`, `TestDrillFailsOnTamperedEncryptedBlob`, `TestChaosBackupSchemaMismatchFailsClosed` |
| Safe retention | `internal/retention/service.go` (`Plan`, `Run`, `AppendCompletedEvent`), `internal/store/retention.go` (`artifactReferenceRegistry`, `ArtifactReferenced`), `internal/store/artifacts.go` (`DeleteArtifactIfUnreferenced` at line 95), protected tables, directory confinement | `TestRetentionArtifactReferenceRegistrySchemaAudit`, `TestArtifactReferenceRegistryCoversEveryEntryWithInsertedRow`, `TestDeleteArtifactIfUnreferencedConsultsFullRegistry`, `TestArtifactSafetyReferencesSharedOrphansAndTraversal`, `TestRetentionNeverPrunesProtectedTablesAndAppendsChainedEvent`, `TestRetentionPlanDryRunMatchesApplyAndMakesNoMutations`, `TestU7DatasetBlobsPreservedUntilLastReference` |
| Metrics/read-only observability | `internal/api/metrics.go` (`getOperationalMetrics`), `internal/metrics/service.go` (`Snapshot`, `verifyChain`), `internal/metrics/fs.go` bounded storage walk | `TestOperationalMetricsAPIAuthAndStrictQueryRejection`, `TestOperationalMetricsAPIResponseShapeSeededCountsAndNoSecrets`, `TestOperationalMetricsAPISchemaMissingReturnsGeneric500`, `TestServiceSnapshotNeverLeaksSecretsPathsOrIdentifiers`, `TestScanStorageCountsRegularFilesAndSkipsSymlinks`, `TestSoakMetricsSnapshotWalkCapChainCache` |
| Supply-chain pins / reproducible builds | `internal/hardening/pins.go` (`CheckImagePins`, `DefaultPinManifest`, `PinManifestJSON`), all Dockerfiles/compose refs/embedded Dockerfiles/scripts; `scripts/{verify-image-pins,resolve-image-pins,repro-build-check}.sh` | `TestImagePins`, `TestEmbeddedDockerfileSync`, `TestCheckImagePinsManifestCompleteness`, `TestPinManifestDigestAndMetadataShape`, `TestGotoolDockerfilePinsBashAndToolchain`, `TestCertificationAndSoakRunnerScriptsContract` |
| Optional vulnerability inventory | `scripts/security-scan.sh`: offline Go/npm/image/pin inventory; `--vuln` requires explicit `PWNIX_ENABLE_VULN_SCAN=1` opt-in: without it records skipped with reason `opt_in_env_not_set`; with it records skipped with reason `scanner_unavailable` because no digest-pinned scanner service/profile exists and no Tor-routed vulnerability database fetch path is verified | `TestSecurityScanScriptContract`, `TestSoakHardeningDeterministicPinsScanManifest`; `./scripts/run-certification.sh --with-vuln-scan` records skipped state |

## 5. Threat table

| Category / threat | Example scenario | Primary controls | Residual status |
|---|---|---|---|
| Spoofing | Attacker steals/replays operator token or cookie; cross-site page calls bootstrap | Constant-time token comparison; cookie `HttpOnly`/`SameSite=Strict`; same-origin bootstrap guard; token rotation; scoped tokens default-deny | No MFA; single high-privilege operator token; plain loopback HTTP has no `Secure` cookie flag. Protect host and token. |
| Tampering | Modified DB/event chain, malicious archive/backup, path traversal in artifacts/uploads | Hash-chained events verified by `VerifyEventChain`; restore validation of schema/events/keys before open; archive manifest/hashes/size/path checks; artifact and retention path confinement; PoC/report validation | Host root or `master.key` compromise can still tamper with files; audit chain is a file-level hash chain, not remote WORM storage. Back up/export off-host. |
| Repudiation | Operator denies action; tool/chain step lacks evidence | Append-only audit events with actors/seq/hashes; audit export headers; approval hashes/decisions; cleanup/attestation events; request logs without bodies | Single shared operator identity limits per-person attribution; audit logs depend on host/storage integrity. |
| Information disclosure | Secret appears in logs/errors/reports/metrics/dataset/notifications/backup | Sealed-at-rest secrets, redaction/scrub layers, write-only/masked APIs, sanitized errors, metrics aggregates only, request logs exclude bodies/query, encrypted U7 blobs, encrypted `.rtbak`, tested sentinel scans | Misconfiguration of host `./data`, passphrase handling, or exposing lab ports can still leak; third-party LLM/provider sees prompts/outputs by design; Tor egress gap risks real-IP/target disclosure. |
| Denial of service / resource exhaustion | Runaway loop, unbounded request/tool output, giant upload, disk-filling artifacts/logs, WAL lock contention | Request body limits (`MaxBytesReader`), tool time/memory/CPU/PID/output caps, cap tracker, bounded pagination/metrics walk/storage scan, retention caps/dry-run, SQLite busy timeout, queue lease/reclaim bounds | Bounded limits still consume host disk/CPU; lab images/volumes can fill disk if operator ignores cleanup; no cost tracking in USD. |
| Elevation of privilege | Scope or approval bypass, prompt injection asks agent to run unsafe tool, malicious archive escapes sandbox | Engagement/policy/scope gates before side effects, single-use approval + hash, capability/role allowlists, non-root read-only sandboxes, cap-drop ALL, no-new-privileges, internal networks, prompt nonce wrapping and strict JSON, archive path confinement | Privileged `dind` and trusted host are the boundary; a dind/daemon compromise is host-level. LLM output can still mislead a human operator who approves dangerous actions. |
| Prompt injection / untrusted content manipulation | Web page/KB/source/tool output tells model to ignore rules, alter approval, or exfiltrate data | Nonce-wrap all untrusted content, keep it out of system prompts, strip controls/bidi, neutralize delimiters, strict schema/role/scope enforcement outside the model, redaction hooks, grounding validator rejecting invented IDs/URLs/CVEs | No prompt-injection defense is perfect; policy gates and human approval remain the authority; models may still produce misleading prose within allowed text. |
| SSRF / scope bypass | Redirect to metadata/private IP, wildcard suffix confusion, URL userinfo/opaque URL, IPv6/CIDR edge, DNS rebinding | Target normalization/rejection, allow/exclude rules, private/link-local/metadata IP blocking, redirect re-validation/drop body, DNS/resolution checks, rate limits, fail-closed errors | `rtguard`/`rtnet`/in-process clients are direct upstream; Tor-only policy not enforced; some OSINT/cloud/provider paths are optional/disabled. |
| Malicious archive / path traversal | Symlink/hardlink or `../` in backup archive, artifact path, upload archive, report export name | Backup restore rejects absolute/`..`/temp/symlink/duplicate/hash mismatch; artifact resolve enforces symlink-resolved containment; extraction caps/nesting limits; filename sanitization | Kernel/container/filesystem bugs and operator-approved malicious content remain possible; never extract untrusted archives on host. |
| Supply-chain / image drift | Mutable tag changes base/tool image or unpinned package creeps in | Digest-pinned refs across Dockerfiles/compose/embedded constants/scripts, manifest completeness checks, package version pins, reproducible Go build verification, optional vuln inventory | 33 local canonical tool images are build-not-verified in Task 1 and 4 optional images unavailable; web static export determinism has a documented limitation; vulnerability scan is skipped (`opt_in_env_not_set` without opt-in; `scanner_unavailable` with opt-in) and no zero-CVE claim is made. |
| Policy violation — Internet egress without Tor | Any scanner/tool/provider/OAST/notification/clone calls Internet directly, leaking operator real IP and violating mandatory policy | Policy document + audit report; scope/SSRF/private-IP/rate controls; safe operating rule restricts to private labs | **Open critical gap:** Tor is not implemented; existing outbound paths are direct and noncompliant. Must fail closed `tor_unavailable` once wired; until then do not send Internet-target traffic. |

## 6. Residual risks and limitations

- **Tor-only egress is not implemented/wired.** This is the largest current
  security/policy gap. Existing egress controls provide scope/SSRF/rate
  protection only; they do not anonymize or Tor-enforce traffic. Use only
  explicitly approved private/internal lab segments until M11 lands and is
  independently verified.
- **Single-operator authentication.** One primary bearer token (or cookie)
  grants all permissions; scoped tokens cover a small explicit permission set
  (`evidence_raw:read`, `evidence:verify`, `crypto:read`, `crypto:write`, and
  route-derived read/write permissions), default-deny for unmapped routes.
  There is no user database, RBAC/roles, MFA, SSO, session revocation list
  beyond token rotation, or per-operator audit attribution for the primary
  token. The cookie has no `Secure` attribute in the default loopback HTTP
  deployment.
- **Trusted host and privileged `dind`.** `dind` is privileged, shares
  `lab-net` with some lab profiles, and exposes an unencrypted TCP `2375`
  API on private compose networks. Host/daemon compromise, a malicious image
  run as a compose service, or attaching `rtw` to untrusted networks breaks
  isolation. The host bind data directory (`./data`) contains secrets and
  plaintext DB/log files unless host disk encryption/permissions protect it.
- **Encryption at rest is file/key based.** DB secrets and U7 blobs rely on
  `master.key` file permissions (`0600`) and host volume access controls.
  Anyone with read access to `/data` can read `rt.db` (sealed fields aside),
  logs, artifacts, reports and backups; anyone with `master.key` can decrypt
  sealed data. There is no automated bulk rekey or KMS/HSM integration.
  Master-key rotation is a manual new-data-directory procedure
  ([Secrets rotation §4](secrets-rotation.md)); restoring/swapping the key
  alone breaks decryption. Losing the backup passphrase makes archives
  unrecoverable.
- **No cost tracking.** Providers/usage track tokens/requests, not USD cost;
  metrics report usage counts and explicitly do not fabricate dollar cost.
- **Optional/gated capabilities.** Live external lab/QEMU/KVM/Windows/cloud
  provider validation, vulnerability-database scanning, and some canonical
  tool image builds are optional/skipped and recorded honestly. The default
  gate proves deterministic behavior with fakes/fixtures, not live target or
  provider behavior. The optional vulnerability scan records skipped with
  `opt_in_env_not_set` when `PWNIX_ENABLE_VULN_SCAN=1` is absent and
  `scanner_unavailable` when opt-in is set; unpatched CVEs remain unassessed.
  The web static export has a documented determinism limitation.
- **Approval issuance/decision is not an engagement-authorization gate.**
  `internal/api/v2_approvals.go` checks only engagement existence for generic
  approvals, and `internal/approval/service.go` `Request`/`Decide`/`Consume`
  do not call `Engagement.Authorized`; approvals for inactive/expired
  engagements can exist or be decided. Approval alone never authorizes
  execution: `engine.StartRun` and execution/tool gates enforce active status,
  validity window, scope and policy before side effects. Operators must verify
  engagement authorization before acting; audit records should be read with
  this limitation in mind.
- **No runtime Tor/kill-switch network namespace enforcement in U6.** U6
  provides application-level scope/range/rate controls, approval gates, caps
  and resource bounds; network-level Tor-only kill switch/IPv6/default-drop
  for egress is M11 scope. Plan and operator runbook state this truthfully.
- **Data minimization depends on operator behavior.** Avoid placing secrets
  or passphrases under `/data` (managed files may be backed up/kept);
  notification messages and reports are redacted but operators should still
  avoid sending sensitive engagement data to third-party services or channels
  outside policy.
