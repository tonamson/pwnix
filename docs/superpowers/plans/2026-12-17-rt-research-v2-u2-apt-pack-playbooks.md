# RT Research V2 U2 - APT Pack & Playbooks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the V2 APT pack and ATT&CK playbook layer on top of U1: pinned/allowlisted sandbox manifests + argv builders + parsers for nmap, NetExec, Impacket, BloodHound.py, Certipy, Kerbrute, evil-winrm and WinRM/PowerShell; credential reuse from the encrypted vault without secret leakage; policy-v2/step-up approvals and L3-gateway enforcement; executable ATT&CK-tagged playbooks compiled into engine runs; ATT&CK/detection/cleanup hooks; lab validation on Samba AD/GOAD/optional QEMU Windows; APIs/UI touchpoints and docs.

**Architecture:** Extend the existing M1–M5 + U1 pipeline instead of adding a parallel one. New APT manifests live in the embedded `internal/toolcatalog/manifests` catalog (new optional manifest fields: `action_classes`, `platform`, `requires_capabilities`, `secret_extractors`) and are executed only through `internal/toolexec` switches + allowlisted argv builders. A new `internal/credinject` package resolves `creds_ref` from `internal/vault.Service` at execution time and injects transient env/temp files into ephemeral dind tool containers; outputs are parsed, secrets extracted into the vault and redacted before artifacts/events are persisted. Network mode `gateway` drives the U1 `internal/rtnet` L3 gateway (fail-closed scope snapshot per engagement segment). A new `internal/playbooks` package validates an embedded JSON catalog and compiles ATT&CK techniques to engine plan nodes; `internal/attack` records `attack_steps`, persistence and cleanup hooks; APIs/UI expose playbooks, runs and the attack timeline.

**Tech Stack:** Go 1.26 (stdlib + existing deps: chi, goose/modernc SQLite, jsonschema v5, testify), Docker/dind REST via existing `internal/dind`, embedded pinned tool images built lazily inside dind, JSON manifests/playbooks (strict schema, `DisallowUnknownFields`), Next.js/React UI using the existing design system, Docker-only tests.

**Spec:** `docs/superpowers/specs/2026-12-17-rt-research-v2-apt-research-upgrade-design.md` (§3.2–§3.7, §3.9, §3.11, §4.2–§4.4, §5.3–§5.4, §8, §9.1, §10 U2 exit criteria); addenda `2026-12-17-rt-research-telegram-notifications-chaining-addendum.md` (§3 chain-aware playbooks, optional hook) and `2026-12-17-rt-research-training-knowledge-addendum.md` (§2 playbook knowledge ingest, optional hook).

**Depends on U1 outputs (per `docs/superpowers/plans/2026-12-17-rt-research-v2-u1-apt-foundation.md`):** topology/assets/segments (`domain.Topology`, store topology CRUD), `vault.Service` + `vault.Redactor` + `secret_uses`, `policy.EvaluateV2`/`policy.ActionContext`/`policy.CapTracker`, `runtime.RuntimeProvider`/`DindRuntime`/`QEMURuntime`/`SecretBinding`, `rtnet` L3 gateway + `internal/rtnet.AdminClient`, `domain.Approval` v2 columns, `domain.AttackStep`/`PersistenceItem`/`CleanupAction` and their store CRUD, `domain.NodeType` extensions (`session|vm|experiment|verification|cleanup|report_render`), `CleanupOrchestrator`, `Engine.EnqueueSessionOp`/session job pipeline, V2 APIs, and lab-apt compose profile. If U1 implementation differs in names/signatures, adapt integration tasks to the real U1 interfaces — do not fork the pipeline.

## Global Constraints

- 100% Docker: every build/test command runs via `docker compose run --rm gotool ...` or `docker compose run --rm web ...`; never host `go`, `node`, `npm`. Compose file is `compose.yaml`.
- No host Docker socket. Tool containers/services run only inside `dind`; orchestration talks only to `dind` (`tcp://dind:2375`).
- Go 1.26, module `rtresearch`, `CGO_ENABLED=0`; SQLite WAL via `modernc.org/sqlite`; goose migrations (`-- +goose Up/Down`); UTC timestamps layout `2006-01-02T15:04:05.000000000Z`; UUID string IDs; AES-256-GCM secrets never logged/returned raw.
- **Migrations numbering:** latest applied migration in the repo today is `00006_m4_kb.sql`. U1's plan uses `00005`–`00011` labels and M6/M7 may add migrations before V2 executes; **at execution time run `ls internal/store/migrations`, choose the next unused sequential numbers, and renumber U1's + U2's migration files together**. U2 owns exactly one migration block (playbooks/playbook_runs/kb_ttps/kb_detection_rules; labelled `000NN_v2_playbooks.sql` below); never modify migrations `00001`–`00006` (or already-applied U1/M6/M7 migrations). Record the final mapping in the SDD ledger and `docs/superpowers/plans/2026-12-17-rt-research-master-delivery-roadmap.md` progress notes when executing.
- Secrets (provider/intel keys, auth token, credential/loot plaintext, hashes, tickets, keytabs, certificates) never enter args JSON, normalized argv, events, prompts, artifacts, logs, reports, or approvals. Only `creds_ref` (credential ID) + non-secret metadata (principal/domain/kind) may appear; vault material is resolved at execution time, injected transiently, and redacted before persistence. `secret_uses` rows + audit events record use without plaintext.
- Untrusted content (tool output, banners, target data, BloodHound/Certipy output, KB/playbook notes) is wrapped with per-run nonce delimiters when in prompts; never placed in system prompts; truncate/sanitize.
- Fail-closed: missing policy/scope/network snapshot, missing/revoked credential, missing scope rule, missing L3 gateway/segment, unavailable vault, unallowed action/flag, or missing image → deny/fail node with a clear error + audit event; never fall back to host execution or arbitrary flags.
- Bounded/allowlisted tools only: every APT tool has a fixed action allowlist, strict JSON schema (`additionalProperties: false`), fixed timeouts/output caps, explicit target scope checks, and a curated wordlist/script/NSE allowlist where applicable. No shell interpolation.
- Existing M1–M5 + U1 tests stay green; new behavior is opt-in via new manifests/pack `apt` and policy v2 rules. No fake success in tests or docs (real dind/QEMU/Samba-AD checks are gated by explicit `RT_*_LIVE=1` env flags; default test runs use fixtures/fake dind).
- User request: commit completed work per task, do **not** push. Never stage `.commandcode/taste/taste.md` or `.superpowers/`.
- Coordination with M6/M7: M6 may add baseline nmap/NetExec/Impacket/BloodHound.py/Certipy/Kerbrute/evil-winrm manifests/parsers; M7 may add Windows-native/cloud/phase-3 pieces. U2 is the binding V2 implementation: if M6/M7 already landed an overlapping manifest/parser/image before U2 executes, **extend and harden that artifact to the U2 contract** (action allowlists, credential/vault injection, policy v2/step-up, L3 gateway, parsers/fixtures) instead of duplicating manifest names or images; never create two manifests with the same tool name. Windows-native binary execution (Rubeus/Mimikatz/SharpHound) is delivered in U3; U2 delivers WinRM/PowerShell command execution + QEMU Windows lab config/preparation.

## File Structure

| File | Responsibility |
|---|---|
| `internal/toolcatalog/catalog.go`, `validate.go`, `args.go` | Optional manifest fields (`action_classes`, `platform`, `requires_capabilities`, `secret_extractors`), APT validation, allowlisted argv builders |
| `internal/toolcatalog/manifests/{nmap_scan,netexec_action,impacket_action,bloodhound_collect,certipy_action,kerbrute_enum,evil_winrm_exec,winrm_powershell}.json` | Pinned APT tool manifests |
| `internal/credinject/creds.go`, `material.go` | `creds_ref` resolution, credential material mapping, transient env/file injection, secret-use recording |
| `internal/toolexec/executor.go`, `apt_parsers.go`, `apt_secrets.go`, `gateway.go`, `testdata/apt/*` | Policy-v2/step-up + cred injection + L3 gateway + APT parser/secret-extraction pipeline |
| `docker/apt-nmap.Dockerfile`, `docker/apt-tools.Dockerfile`, `docker/requirements-apt.txt`, `internal/sandbox/apttools.go` | Pinned Nmap image + pinned Python/Ruby/Go AD tools image built lazily in dind |
| `internal/domain/playbook.go`, `internal/domain/attack.go` (extend) | Playbook/playbook run/TTP/detection domain types |
| `internal/store/migrations/000NN_v2_playbooks.sql`, `internal/store/playbooks.go` | Playbooks/playbook_runs/kb_ttps/kb_detection_rules schema + CRUD |
| `internal/playbooks/{schema,validate,compile,catalog}.go`, `catalog/*.json` | Embedded ATT&CK playbook catalog, strict validator, params + compiler to engine plan nodes |
| `internal/attack/recorder.go`, `hooks.go` | ATT&CK step recording, detection guidance, persistence/cleanup hook registration |
| `internal/engine/playbook_run.go`, `playbook_node.go`, `scheduler.go`, `worker.go`, `jobs.go`, `engine.go` | Playbook run creation/job, playbook-aware prompts/context, node capability preconditions, ATT&CK/cleanup hooks |
| `internal/api/playbooks.go`, `attack.go`, `server.go`, `engagements.go` | Playbooks/playbook-runs/attack timeline API routes |
| `web/app/[locale]/playbooks/page.tsx`, `web/components/PlaybooksClient.tsx`, `messages/*` | Playbooks UI (list/detail/run/status) EN/VI |
| `scripts/rt-lab-apt.sh`, `scripts/lab-apt-validate.sh`, `scripts/rt-lab-goad.sh`, `docker/lab-samba-ad*`, `docker/lab-apt-member*`, `compose.yaml` | Samba AD/GOAD/QEMU-Windows validation config + gated smoke |
| `docs/guides/v2-apt-pack-playbooks.md`, `docs/runbooks/apt-lab.md` | Operator/developer guide + lab runbook |
| `internal/playbooks/*_test.go`, `internal/toolexec/apt_*_test.go`, `internal/engine/playbook_*_test.go`, `internal/api/v2_playbooks_test.go` | Fixtures, schema/compiler, e2e/security tests |

---

### Task 1: Manifest schema extension + APT policy v2/step-up integration

**Files:**
- Modify: `internal/toolcatalog/catalog.go`, `internal/toolcatalog/validate.go`, `internal/toolcatalog/args.go`, `internal/toolexec/executor.go`
- Create: `internal/toolcatalog/apt_validate.go`, `internal/toolcatalog/apt_args.go`, `internal/policy/tool_v2.go`
- Test: `internal/toolcatalog/apt_catalog_test.go`, `internal/toolexec/policy_v2_test.go`, `internal/policy/tool_v2_test.go`

**Interfaces:**
- `Manifest` gains optional JSON fields: `ActionClasses map[string]string` (`"action_classes"`, action value → action class e.g. `recon|auth_check|credential_access|credential_dump|remote_exec|adcs_abuse|kerberos_abuse|ad_graph|persistence|destructive`), `Platform string` (`"platform"`: `linux|windows`), `RequiresCapabilities []string` (`"requires_capabilities"`: `l3_gateway|winrm|qemu_windows|lab_environment|l2_network`), `SecretExtractors []string` (`"secret_extractors"`: `impacket-secretsdump|kerberos-hashes|...`).
- Validation: `action_classes` required when `pack == "apt"`; every key must appear in the manifest input schema `action` enum (or be `"winrm_powershell"`); action classes validated against a fixed set; `platform` defaults empty→`linux`; allowed capabilities validated; `allowed_roles` gains `exploit`/`analyst`/`recon`/`verifier` only (no new roles in U2).
- `policy.EvaluateToolV2(ctx policy.ToolV2Context) DecisionV2` (thin adapter over `policy.EvaluateV2`): builds `ActionContext{Tool, ActionClass, Risk, Engagement, Policy, TargetHost, SegmentID}`; step-up when action class is in `StepUpClassesJSON` (default `c2_listener,credential_dump,persistence,destructive,cloud_write,l2_poisoning,pivot_tunnel`) or risk high; deny when out-of-scope/deny rule/malformed policy; legacy `policy.Evaluate` remains unchanged for non-`action_classes` manifests so M1–M5 tests stay green.
- `toolexec.ExecuteRequest` gains `SegmentID string`, `TargetHost string` (set by engine from scope/args), `ActionClass string` (derived from manifest + args.action); `toolexec.Executor` gains `Vault *vault.Service`, `Redactor *vault.Redactor`, `L3 *GatewayClient` (Task 9), `CredInjector *credinject.Injector` (Task 2), `PolicyV2Enabled func(domain.Engagement, toolcatalog.Manifest) bool` (default: `len(manifest.ActionClasses) > 0`).
- Approval creation for v2 decisions populates `ApprovalKind=domain.ApprovalKindToolInvocation`, `BlastRadiusJSON` (`{hosts:[target], accounts:[cred principal?], actions:1}`), `CleanupPlanJSON` (`{kind:"ephemeral_container", remove:true, revoke_temp_creds:true}`), `ExpiresAt = now+15m`; invocation hash includes action class + canonical args + scope snapshot + image ref + image ID + sorted `creds_ref` IDs + their non-secret `status/updated_at`.

- [ ] **Step 1: Write failing tests**
```go
func TestAPTManifestActionClassesRequired(t *testing.T) {
    m := toolcatalog.Manifest{Name:"x", Description:"d", Pack:"apt", Class:"active", Image:"i", Binary:"/bin/x", ArgvPrefix:[]string{"/bin/x"}, InputSchema: json.RawMessage(`{"type":"object","properties":{"action":{"enum":["secretsdump","GetNPUsers"]},"additionalProperties":false}`), Risk:"high", NetworkMode:"gateway", OutputParser:"x", AllowedRoles:[]string{"exploit"}, TimeoutMaxS:60, MaxOutputBytes:1024, Version:"1"}
    require.ErrorContains(t, toolcatalog.Validate(m), "action_classes")
    m.ActionClasses = map[string]string{"secretsdump":"credential_dump","GetNPUsers":"recon"}
    require.NoError(t, toolcatalog.Validate(m))
}
func TestPolicyV2StepUpForCredentialDump(t *testing.T) {
    eng := domain.Engagement{Status: domain.EngagementActive, Profile: domain.ProfileAPTInternal, Environment: domain.EnvironmentLab}
    pol := domain.EngagementPolicy{ApprovalMode: domain.ApprovalModeRiskBased, StepUpClassesJSON: `["credential_dump"]`}
    d := policy.EvaluateToolV2(policy.ToolV2Context{Tool:"impacket_action", ActionClass:"credential_dump", Risk:"high", Engagement:eng, Policy:pol, TargetHost:"10.10.0.5"})
    require.Equal(t, policy.DecisionStepUp, tokenDecision(d.Decision))
}
```
Add `internal/toolexec/policy_v2_test.go` proving: a manifest with `action_classes` gets a persisted approval with `approval_kind=tool_invocation`, blast-radius/cleanup JSON, no execute until approved; an action classified `persistence`/`credential_dump` is never auto-allowed in production; an existing non-APT manifest still follows legacy `policy.Evaluate` behavior (regression test).

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/toolcatalog ./internal/policy ./internal/toolexec -run 'TestAPTManifest|TestPolicyV2StepUp|TestLegacyPolicy' -count=1` → FAIL.
- [ ] **Step 3: Implement** manifest fields + validation in `apt_validate.go`; keep unknown-field decoding strict (`DisallowUnknownFields`); add `EvaluateToolV2`; wire `toolexec.Executor` v2 decision path before legacy `Evaluate` when `PolicyV2Enabled`, using U1 store/approval fields and step-up class defaults; ensure denied/step-up reason strings are structured and secret-free.
- [ ] **Step 4: Run focused tests, then `docker compose run --rm gotool go test ./... -count=1`, `go vet ./...`, `gofmt -l .` (empty).**
- [ ] **Step 5: Commit** `git add internal/toolcatalog internal/policy/tool_v2.go internal/policy/tool_v2_test.go internal/toolexec/executor.go internal/toolexec/policy_v2_test.go && git commit -m "feat(v2-u2): add APT manifest action classes and policy v2 step-up integration"`

---

### Task 2: Credential injection (`creds_ref`) from vault + secret-use audit + redaction

**Files:**
- Create: `internal/credinject/creds.go`, `internal/credinject/material.go`, `internal/toolexec/apt_secrets.go`
- Modify: `internal/toolexec/executor.go`, `cmd/rtw/main.go`
- Test: `internal/credinject/creds_test.go`, `internal/toolexec/apt_creds_test.go`

**Interfaces:**
- `credinject.Injector{Store *store.Store; Vault *vault.Service; Redactor *vault.Redactor}`:
  - `Resolve(ctx, engagementID, credRef string) (Material, error)` — validates credential belongs to engagement and status `active`/not expired (`vault.ErrCredentialUnavailable` → fail-closed error), reads metadata (`username`, `domain`, optional `cert_password_ref`, `scope`), returns non-secret `Material{Ref, Kind, Principal, Domain, Username string; Files map[string][]byte; Env map[string]string}` where `Files` uses `/work/.rt/<name>` paths and mode `0600`, `Env` contains only non-secret pointers (`KRB5CCNAME=/work/.rt/ccache`, `RT_CRED_FILE=/work/.rt/cred.json`, `RT_CRED_KIND=...`, `RT_CRED_USER=...`, `RT_CRED_DOMAIN=...`).
  - `Prepare(ctx, ResolveInput) (Prepared, error)` — resolves one or more refs (`creds_ref`, optional `key_creds_ref`/`cert_password_ref`), adds secrets to a per-invocation `vault.Redactor` (copy from request redactor), records `vault.Service.RecordUse(domain.SecretUse{...})` with run/node/invocation/session/action IDs and purpose (`tool:<name>`), returns files/env + `Redactor`.
  - Never returns plaintext in error strings or logs; errors are redacted.
  - `Material` never persists password/hash/ccache/keytab/cert bytes to args/approval JSON.
- `toolexec` changes: after approval/invocation creation, if args contains `creds_ref` (validated as UUID/credential ID within strict schema), call `Injector.Prepare`; merge `Files` into `sandbox.ToolRunSpec.Files` (e.g. `/work/.rt/cred.json`) and `Env` into `ToolRunSpec.Env`; redact stdout/stderr/parsed output/errors with invocation redactor before artifact persistence; on resolve failure mark invocation failed with `credential_unavailable` and never create container; persist `secret_uses` linked to invocation ID. `cmd/rtw` passes `Store`, `Vault`, `Redactor` into `toolexec.Executor`.

- [ ] **Step 1: Write failing tests**
```go
func TestCredentialInjectionNeverLeaksPlaintext(t *testing.T) {
    // real store + secrets.Sealer + vault.Service with password "Sup3rSecret!"
    // fake sandbox captures ToolRunSpec: Files["/work/.rt/cred.json"] contains secret, Env has only pointers
    // executor persists invocation/artifact/event: DB dump + invocation.ArgsJSON + NormalizedArgvJSON +
    // artifact bytes + events contain NO "Sup3rSecret!"; secret_uses has 1 row with credential_id+invocation_id
}
func TestMissingOrRevokedCredentialFailsClosed(t *testing.T) {
    // unknown/revoked/other-engagement creds_ref -> invocation failed, no container created, event credential_denied (no plaintext)
}
```
Also test ccache/keytab mapping (`files["/work/.rt/ccache"]`, `KRB5CCNAME=/work/.rt/ccache`), NTLM hash material, certificate+Pfx password ref pair, redaction of stdout containing secret, and that approval preview contains only cred ref + principal/domain.

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/credinject ./internal/toolexec -run 'TestCredentialInjection|TestMissingOrRevoked|TestCredMaterial' -count=1` → FAIL.
- [ ] **Step 3: Implement** `credinject` package + executor wiring; ensure `sandbox.RunTool` uploads `/work/.rt/*` files under `/work` (root of writable work volume) and container is ephemeral (secret file removed with container); add a small wrapper helper convention in images (`rt-cred-run`) documented for Task 3. Redact both exact secrets and patterns in every persisted field/error path. Do not store decrypted secret in memory beyond request lifetime.
- [ ] **Step 4: Run focused tests + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/credinject internal/toolexec/apt_secrets.go internal/toolexec/apt_creds_test.go internal/toolexec/executor.go cmd/rtw/main.go && git commit -m "feat(v2-u2): add vault credential injection and secret-use audit for tools"`

---

### Task 3: Pinned APT images (nmap + AD tools) with lazy in-dind builds

**Files:**
- Create: `docker/apt-nmap.Dockerfile`, `docker/apt-tools.Dockerfile`, `docker/requirements-apt.txt`, `internal/sandbox/apttools.go`, `internal/sandbox/apttools_test.go`
- Modify: `internal/sandbox/manager.go`, `internal/toolexec/executor.go` (EnsureToolImage already exists), `docker/rtw.Dockerfile` if assets copied

**Interfaces:**
- Images:
  - `rt-apt-nmap:local` — pinned base `debian:bookworm-slim@sha256:...`; Nmap built from pinned release tarball (`nmap-7.95.tar.bz2` + pinned SHA-256 verified at build) or pinned Debian package versions; curated NSE script allowlist copied read-only under `/opt/rt-nse`; `nmap --version` check. License note: Nmap Public Source License; image kept separate from generic tools.
  - `rt-apt-tools:local` — pinned base + pinned `python3` virtualenv installed from `docker/requirements-apt.txt` with exact versions + `--require-hashes` (impacket, netexec, bloodhound.py, certipy, pywinrm, ldap3 etc. as needed); Kerbrute pinned GitHub release URL + SHA-256; evil-winrm pinned gem version + checksum; `rt-cred-run` wrapper script (reads `/work/.rt/cred.json`, execs target with secret args from file without echoing them) and curated wordlists under `/opt/rt-wordlists` (small pinned userlist/subset; no unbounded SecLists). Build runs `nmap --version`, `nxc --version`, `impacket-secretsdump --help` (version checks), `kerbrute version`, `evil-winrm --version` smoke.
  - Both Dockerfiles have matching embedded Go string constants in `internal/sandbox/apttools.go` (verified by a test like M2b `manager_test.go` repo-file vs embedded equality).
- `Manager.EnsureToolImage(ctx, imageRef)` extended to map `rt-apt-nmap:local` → nmap Dockerfile + base digest and `rt-apt-tools:local` → tools Dockerfile + files; build context uploaded in-memory tar via existing helper; base/base image pulled by digest; lock-protected; returns error if image build impossible (no fake success).
- Manifest `image` fields: `rt-apt-nmap:local` for nmap; `rt-apt-tools:local` for the rest. Pinned versions/hashes documented in both Dockerfile header comments and `docs/guides/v2-apt-pack-playbooks.md`.

- [ ] **Step 1: Write failing tests** (`internal/sandbox/apttools_test.go`)
```go
func TestAPTToolImagesEmbeddedMatchRepoFiles(t *testing.T) {
    // read docker/apt-nmap.Dockerfile, docker/apt-tools.Dockerfile, docker/requirements-apt.txt
    // assert equal to embedded constants; assert base image pinned by @sha256; assert versions pinned;
    // assert no unpinned pip installs (every requirement has ==version and --hash lines)
}
func TestEnsureToolImageRoutesAPTImages(t *testing.T) {
    // fake dind: ImageInspect base -> not found -> PullImage; build request body contains Dockerfile + requirements;
    // second call for same image is cached (no second build); unknown image returns error.
}
```
Add a gated live test `TestAPTToolImagesBuildLive` skipped unless `RT_APT_IMAGE_LIVE=1`: builds both images in dind and runs version commands inside `docker compose run --rm gotool go test ./internal/sandbox -run TestAPTToolImagesBuildLive` (or lab script).

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/sandbox -run 'TestAPTToolImages|TestEnsureToolImageRoutesAPT' -count=1` → FAIL.
- [ ] **Step 3: Implement** Dockerfiles/requirements pins + embedded constants + manager routing; keep M2b intel image behavior unchanged; add `rt-cred-run` wrapper to tools image; ensure wrapper file/wordlists are readable by UID 65532 and not writable (rootfs read-only).
- [ ] **Step 4: Run focused tests + full suite/vet/gofmt; if Docker networking permits, run the gated live build and record actual output/versions (do not claim pass otherwise).**
- [ ] **Step 5: Commit** `git add docker/apt-nmap.Dockerfile docker/apt-tools.Dockerfile docker/requirements-apt.txt internal/sandbox/apttools.go internal/sandbox/apttools_test.go internal/sandbox/manager.go && git commit -m "feat(v2-u2): add pinned nmap and AD tool images with lazy dind builds"`

---

### Task 4: nmap manifest, argv allowlist, XML parser + fixtures

**Files:**
- Create: `internal/toolcatalog/manifests/nmap_scan.json`, `internal/toolexec/apt_nmap.go`, `internal/toolexec/testdata/apt/nmap.xml`, `internal/toolexec/apt_nmap_test.go`
- Modify: `internal/toolcatalog/args.go` (register builder), `internal/toolexec/parsers.go` (register parser)

**Interfaces:**
- Tool `nmap_scan` args: `{targets: string[] (required, 1..16 host/IP/CIDR), ports?: string (validated port spec, ≤512 chars), service_detect?: bool, scripts_ids?: string[] (only IDs in `/opt/rt-nse/allowlist.json`, ≤8), top_ports?: int (1..1000), timing?: int (2..4), max_rate?: int (1..300)}`. No `-iL`, `--script-args` freeform, `--datadir`, host discovery probes, or arbitrary flags.
  - Argv: fixed prefix `nmap -oX - -n --noninteractive` + `-Pn|-sn` policy? Always `-Pn` (lab targets may block ping) + ports/`--top-ports`/`-sV`/`--script <curated joined>`/`--max-rate`/`-T<timing>`; `-sS` only allowed when manifest capability `l3_gateway` and gateway segment; otherwise `-sT`. Default `-sT` connect scan via gateway avoids raw-socket capability; builder uses `-sT` always for container safety (document).
  - Parser `nmap-xml`: parse XML `<nmaprun><host><address addr><ports><port protocol port><state><service name product version extrainfo tunneler method><script id output>` and `<os>` if present; output JSON `{parser:"nmap-xml", hosts:[{address, hostname, status, ports:[{port,protocol,state,service,product,version,scripts:[{id,output(redacted/truncated)}]}], os_matches:[]}]}`; cap hosts 256/ports 2048/script output 4KB per script; strip control chars; raw XML stays untrusted artifact.
- Metadata: `pack:"apt"`, `class:"active"`, `image:"rt-apt-nmap:local"`, `risk:"high"`, `network_mode:"gateway"`, `requires_approval:true`, `allowed_roles:["recon","analyst","exploit"]`, `timeout_max_s:300`, `max_output_bytes:1048576`, `action_classes:{"scan":"recon"}`, `requires_capabilities:["l3_gateway"]`, `secret_extractors:[]`.
- Scope pre-check: every target host/CIDR must match engagement scope rules (deny by default); ports allowed only if covered by scope rule or explicit manifest port policy; deny with `ErrScopeDenied` + audit.

- [ ] **Step 1: Write failing tests**
```go
func TestBuildNmapArgsAllowlist(t *testing.T) {
    m, _ := toolcatalog.Get("nmap_scan")
    argv, err := m.BuildArgs(json.RawMessage(`{"targets":["10.10.0.5"],"ports":"88,389,445,3389","service_detect":true,"scripts_ids":["ldap-rootdse"],"timing":3,"max_rate":100}`))
    require.NoError(t, err); require.Contains(t, argv, "-sT"); require.Contains(t, argv, "ldap-rootdse")
    for _, bad := range []string{
        `{"targets":["10.10.0.5"],"scripts_ids":["evil-script"]}`,
        `{"targets":["10.10.0.5"],"ports":"-p-; rm -rf /"}`,
        `{"targets":[],"ports":"445"}`,
    } { _, err := m.BuildArgs(json.RawMessage(bad)); require.Error(t, err) }
}
func TestParseNmapXMLFixture(t *testing.T) {
    data, _ := os.ReadFile("testdata/apt/nmap.xml")
    out, ok := toolexec.ParseToolOutput("nmap-xml", data, 64*1024)
    require.True(t, ok); require.Contains(t, out, `"port":445`); require.Contains(t, out, `"product":"Samba"`)
    // oversized/control-char fixture gets truncated/sanitized; malformed XML returns ok=false
}
```
Plus scope test: out-of-scope target rejected before approval/execution.

- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** manifest, builder in `apt_args.go`/`args.go`, parser in `apt_nmap.go` + registration, fixtures.
- [ ] **Step 4: Run focused + `go test ./...`, vet, gofmt.**
- [ ] **Step 5: Commit** `git add internal/toolcatalog/manifests/nmap_scan.json internal/toolcatalog/args.go internal/toolexec/apt_nmap.go internal/toolexec/apt_nmap_test.go internal/toolexec/parsers.go internal/toolexec/testdata/apt/nmap.xml && git commit -m "feat(v2-u2): add allowlisted nmap manifest and XML parser"`

---

### Task 5: NetExec (`nxc`) manifest, action allowlist, parser + fixtures

**Files:**
- Create: `internal/toolcatalog/manifests/netexec_action.json`, `internal/toolexec/apt_netexec.go`, `internal/toolexec/testdata/apt/netexec_*.txt|json`, `internal/toolexec/apt_netexec_test.go`
- Modify: `internal/toolcatalog/apt_args.go` (register), `internal/toolexec/parsers.go`

**Interfaces:**
- Tool `netexec_action` args: `{protocol: "smb"|"ldap"|"winrm"|"mssql"|"ssh", targets: string[] (1..32 host/IP), action: enum ["smb_enum","smb_auth_check","smb_shares","ldap_enum","ldap_auth_check","winrm_auth_check","winrm_exec","mssql_auth_check","ssh_auth_check"], creds_ref?: string, username?: string (≤128), domain?: string (≤128), command?: string (winrm_exec only, ≤2048), timeout_s?: int (5..240), threads?: int (1..8)}`.
- Fixed argv via `rt-cred-run`: protocol subcommand + `--json`/`-o` format where supported (parse human lines fallback), `--timeout`, `--threads`, targets last; credentials loaded from cred file by wrapper (`-u`/`-p`/`-H` depending kind) never literal argv; username/domain from non-secret credential metadata or args; `winrm_exec` command passed as single argv element, no shell interpolation (reject NUL/newlines).
- Action classes: `smb_enum/ldap_enum/smb_shares`→`recon`; `*_auth_check`→`auth_check`; `winrm_exec`→`remote_exec` (if command matches destructive denylist e.g. shutdown/reboot/format/Remove-Item -Recurse/reg delete/RM -Recurse → `destructive`; classification helper `ClassifyCommand` shared with Task 8).
- Parser `netexec-json|netexec-text`: normalize `{parser, protocol, results:[{target, hostname?, domain?, signing?, smbv1?, users:[], shares:[], auth:{success,username,admin?,pwned?}, command_output?}]}`; cap arrays/output; strip ANSI/control chars; redact secrets; raw output artifact untrusted.
- Risk high, network_mode `gateway`, requires `l3_gateway`, allowed_roles `recon|analyst|exploit`, timeout 240s, output cap 2 MiB.

- [ ] **Step 1: Write failing tests**
```go
func TestNetExecActionAllowlistAndArgv(t *testing.T) {
    m, _ := toolcatalog.Get("netexec_action")
    argv, err := m.BuildArgs(json.RawMessage(`{"protocol":"smb","targets":["10.10.0.5"],"action":"smb_enum"}`))
    require.NoError(t, err); require.Contains(t, argv, "smb"); require.Contains(t, argv, "10.10.0.5")
    _, err = m.BuildArgs(json.RawMessage(`{"protocol":"smb","targets":["10.10.0.5"],"action":"smb_shell"}`)); require.Error(t, err)
    _, err = m.BuildArgs(json.RawMessage(`{"protocol":"smb","targets":["10.10.0.5"],"action":"smb_enum","command":"id"}`)); require.Error(t, err)
}
func TestParseNetExecFixtures(t *testing.T) { /* smb_enum JSON, auth check text, winrm_exec text → normalized fields; no ANSI; cap */ }
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** manifest, args builder, parser, fixtures; ensure creds never appear in normalized argv.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/toolcatalog/manifests/netexec_action.json internal/toolcatalog/apt_args.go internal/toolexec/apt_netexec.go internal/toolexec/apt_netexec_test.go internal/toolexec/parsers.go internal/toolexec/testdata/apt && git commit -m "feat(v2-u2): add allowlisted NetExec manifest and parser"`

---

### Task 6: Impacket manifest, action allowlist, parser + secret extraction to vault

**Files:**
- Create: `internal/toolcatalog/manifests/impacket_action.json`, `internal/toolexec/apt_impacket.go`, `internal/toolexec/testdata/apt/impacket_*.txt|json`, `internal/toolexec/apt_impacket_test.go`
- Modify: `internal/toolcatalog/apt_args.go`, `internal/toolexec/parsers.go`, `internal/toolexec/apt_secrets.go`

**Interfaces:**
- Tool `impacket_action` args: `{action: enum ["secretsdump","GetNPUsers","GetUserSPNs","smbclient","wmiexec","psexec","smbexec","atexec","lookupsid"], target: string (host/IP; for domain ops DC target), domain?: string, username?: string, creds_ref?: string (password/hash/ccache/aes), key_creds_ref?: string (optional cert key), command?: string (wmiexec/psexec/smbexec/atexec only, ≤1024, no NUL/newlines), share?: string, path?: string (smbclient, validated no `..`/NUL), timeout_s?: int}`.
- Actions + argv allowlist (all via `rt-cred-run` wrapper, fixed flags only): `secretsdump -just-dc-user?` — restrict to `-just-dc`? Keep safe: `secretsdump` allowed with `-outputfile -`? No `-exec-methods`; use `-no-pass` only when ccache/kerberos; no arbitrary `-hashes` flags from agent (comes from cred file). `GetNPUsers <domain>/ -usersfile /opt/rt-wordlists/users.txt -no-pass -format json` (curated wordlist only); `GetUserSPNs <domain>/ -request -outputfile /work/spns.txt` (hashcat-format hashes parsed); `smbclient <target> -share <share> -command "ls <path>;get ..."?` — restrict list-only (`ls`) to avoid arbitrary file exfil; `wmiexec/psexec/smbexec/atexec <target> <command>` with command as single arg and destructive classifier; `lookupsid <target>`. All other flags rejected; no `-c`/custom scripts.
- Action classes: `lookupsid/smbclient/GetNPUsers`→`credential_access` (high) or `recon`; `GetUserSPNs`/`secretsdump`→`credential_dump`; `wmiexec/psexec/smbexec/atexec`→`remote_exec` (destructive command → `destructive`).
- Parser + extractor `impacket-secrets`: parse secretsdump text lines (`DOMAIN\user:rid:LM:NT:::` and `[*] ...` cleartext lines), TGS hash lines (`$krb5tgs$...`), AS-REP hash lines (`$krb5asrep$...`), `lookupsid` lines, `smbclient` listing into normalized JSON; `secret_extractors:["impacket-secrets"]` runs **before** artifact persistence: for each extracted credential call `vault.Service.AddCredential` with `kind` (`ntlm_hash` combining LM:NT or `aes_key`/`kerberos_tgt`/`kerberos_tgs` as appropriate), `principal`, `domain`, `target`, `provenance_invocation_id`, `provenance_artifact_id` (raw artifact id), `source_host`, `confidence=0.8`, metadata `{source:"secretsdump", rid}`; then redact plaintext secret strings (hashes included) from stdout/stderr before storing artifact/normalized output/events/snippet. Also supports `kind` ccache/ticket extraction from files produced in `/work`? (impacket writes `*.ccache` on `-k`? For `GetUserSPNs` hashes written to `/work/spns.txt`; parser reads stdout only unless file copy supported; document stdout-only parsing).
- If vault add fails → fail invocation closed (no artifact with plaintext persisted), clear error + event.
- Security tests: raw output fixture with passwords/hashes stored; assert DB except vault secret_encrypted blob and events/artifacts/normalized output contain no plaintext secret; credentials listed via vault masked API; `secret_uses` recorded; parser cannot be tricked by ANSI/control chars.

- [ ] **Step 1: Write failing tests**
```go
func TestParseImpacketSecretsDumpExtractsAndRedacts(t *testing.T) {
    // executor with fake sandbox returning secretsdump fixture stdout containing "LAB\\alice:1104:aad3...:5f...:::"
    // and cleartext line "* Password: P@ssw0rd123"
    // assert vault has credential(s) with provenance_invocation_id, artifact raw is redacted (no hash/password),
    // event payload and invocation output have no secrets, secret_uses count == extracted count
}
func TestImpacketActionAllowlistRejectsUnknown(t *testing.T) { /* action "shell", command with "\n", path "../etc" rejected */ }
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** manifest/builder/parser/extractor + executor secret-extraction hook ordering (extract & redact before `attachRawArtifacts`) with fixtures.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/toolcatalog/manifests/impacket_action.json internal/toolcatalog/apt_args.go internal/toolexec/apt_impacket.go internal/toolexec/apt_impacket_test.go internal/toolexec/apt_secrets.go internal/toolexec/parsers.go internal/toolexec/testdata/apt && git commit -m "feat(v2-u2): add allowlisted Impacket actions with vault secret extraction"`

---

### Task 7: BloodHound.py + Certipy manifests, parsers + fixtures

**Files:**
- Create: `internal/toolcatalog/manifests/{bloodhound_collect,certipy_action}.json`, `internal/toolexec/apt_adcs_graph.go`, `internal/toolexec/testdata/apt/{bloodhound.log,bloodhound.zip.json,certipy_find.json,certipy_ca.json}`, `internal/toolexec/apt_adcs_graph_test.go`
- Modify: `internal/toolcatalog/apt_args.go`, `internal/toolexec/parsers.go`

**Interfaces:**
- `bloodhound_collect` args: `{domain: string (≤253, FQDN regex), dc?: string (host/IP), method?: "bloodhound.py" (only), creds_ref?: string, collection?: enum ["Default","Group","Session","ACL","Trusts","Container","DCOnly"], namespace?: bool, zip?: bool}`. Fixed argv: `bloodhound-python -d <domain> -c <collection> -u <user> -p <from-file?> --zip` — BloodHound.py requires password in argv; wrapper `rt-cred-run` reads cred file and supplies `-p`/`--hashes`/`-k --no-pass` at runtime; non-secret domain/DC/collection flags built by Go; `-ns` not allowed; targets scoped (DC or domain resolved via topology asset/IP in scope). Output parser reads stdout/logs summary (`bloodhound-python-json`): collection completion/counts, errors, output file names (zip artifact not persisted raw? zip may contain AD data; store as untrusted artifact with cap? `zip=false` default to avoid zip output; parser parses collected JSON files if stdout summary only; default disable zip in schema, optional `zip` removed). Keep `zip` not exposed; summary parser only; ZIP/JSON files inside container discarded with container (evidence can be re-run); normalized output lists collected object counts + domains + error lines. If a JSON export artifact is needed, future work (document).
- `certipy_action` args: `{action: enum ["find","enum_ca","ca","req","auth","account"], target: string (host/IP), domain?: string, username?: string, creds_ref?: string, ca?: string (≤128), template?: string (≤128), dns?: string, ip?: string, upn?: string, sid?: string, timeout_s?: int}`. Action allowlist: `find` (`certipy find -u ... -p ... -dc-ip <target> -stdout -json`), `enum_ca`/`ca` (read-only CA enum), `req` (certificate request — step-up high, class `adcs_abuse`? map to `credential_access`/high; template allowlist from policy/curated; no arbitrary `-altname`? allow `dns`/`ip`/`upn` validated), `auth` (PKINIT auth with cert `-pfx` from vault via wrapper; returns TGT/ccache — extract TGT into vault + redact), `account` (read-only). No `-ca-pfx` from agent; no arbitrary `-target` outside scope. Output parser `certipy-json`: parse `find` JSON array (ESC vulnerabilities, CAs, templates, permissions) + `ca`/`auth` results; `auth` extracts `.ccache`? stdout shows TGT saved path; if ccache file created in `/work`, parse/extract requires file read from container before removal — to keep container ephemeral model, avoid capturing ccache binary; record finding/evidence with auth success + principal and instruct operator to re-auth via approved step (document); or add optional small file extraction mechanism? Keep parser stdout-only and document limitation: `auth` returns success + ccache path/not persisted; TGT acquisition via `GetNPUsers/GetUserSPNs`/impacket? Certipy auth's ccache is valuable for lateral movement; implement controlled file capture for `/work/*.ccache` by reading via wrapper? Sandbox `RunTool` only returns logs; could have wrapper base64 stdout? Avoid complexity; design optional `capture_files` in ToolRunSpec? Not existing; skip and note: `certipy auth` parser records `ticket_obtained:true` with redacted output, and a follow-up credential can be added by operator using a controlled artifact; document as limitation until U3 Windows/session service can capture ccache via session exec artifact. Hmm spec expects credential reuse; Impacket `GetUserSPNs`/`GetNPUsers` hashes and secretsdump creds suffice for U2. Note explicit limitation and plan hook.
- Action classes: `find/enum_ca/ca/account`→`adcs_abuse`/recon (high); `req/auth`→`adcs_abuse` (high/step-up). `bloodhound_collect`→`ad_graph` (high). Capabilities: `l3_gateway`; certipy `winrm`? no, just gateway.
- Scope: domain FQDN must match scope rule or DC target in scope; target host/IP must be in scope.

- [ ] **Step 1: Write failing tests**
```go
func TestCertipyFindParserFixtureAndAllowlist(t *testing.T) {
    m, _ := toolcatalog.Get("certipy_action")
    _, err := m.BuildArgs(json.RawMessage(`{"action":"find","target":"10.10.0.5","creds_ref":"cred-1"}`)); require.NoError(t, err)
    _, err = m.BuildArgs(json.RawMessage(`{"action":"forge","target":"10.10.0.5"}`)); require.Error(t, err)
    out, ok := toolexec.ParseToolOutput("certipy-json", mustRead("testdata/apt/certipy_find.json"), 64*1024)
    require.True(t, ok); require.Contains(t, out, "ESC")
}
func TestBloodHoundManifestRequiresDomainAndScopedDC(t *testing.T) { /* invalid domain, collection outside enum, out-of-scope DC rejected */ }
```
- [ ] **Step 2: Run failing** → FAIL.
- **Step 3:** Implement manifests/builders/parsers/fixtures; ensure certipy bloodhound credentials use wrapper and never appear in argv JSON/artifacts.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/toolcatalog/manifests/bloodhound_collect.json internal/toolcatalog/manifests/certipy_action.json internal/toolcatalog/apt_args.go internal/toolexec/apt_adcs_graph.go internal/toolexec/apt_adcs_graph_test.go internal/toolexec/parsers.go internal/toolexec/testdata/apt && git commit -m "feat(v2-u2): add BloodHound.py and Certipy manifests with parsers"`

---

### Task 8: Kerbrute + evil-winrm + WinRM/PowerShell manifests, parsers + fixtures

**Files:**
- Create: `internal/toolcatalog/manifests/{kerbrute_enum,evil_winrm_exec,winrm_powershell}.json`, `internal/toolexec/apt_winrm.go`, `internal/toolexec/command_policy.go`, `internal/toolexec/testdata/apt/{kerbrute_*.txt,evil_winrm.txt,winrm_ps.txt}`, `internal/toolexec/apt_winrm_test.go`
- Modify: `internal/toolcatalog/apt_args.go`, `internal/toolexec/parsers.go`, shared `ClassifyCommand` used by Task 5/6

**Interfaces:**
- `kerbrute_enum` args: `{action: enum ["userenum","passwordspray"], domain: string, dc?: string, wordlist_id?: enum (curated list IDs only, default "users-small"), creds_ref?: string (passwordspray), rate?: int (1..50), threads?: int (1..4), timeout_s?: int}`; fixed argv: `kerbrute userenum -d <domain> --dc <dc> /opt/rt-wordlists/<wordlist_id>` or `kerbrute passwordspray -d <domain> --dc <dc> <user-cred?> ...` passwordspray requires creds_ref and uses curated wordlist? Password spray needs username + password: `username` non-secret + creds_ref password; wordlist of usernames from curated list; rate cap enforced (`--safe`? kerbrute doesn't have; wrapper throttles/flags `--delay`? Kerbrute uses `-t` threads; implement rate limiter wrapper `rt-cred-run` or loop? To keep deterministic: `threads≤2` and tool timeout; document rate cap via wrapper token bucket? We can pass `-t 1`/`--delay`? Kerbrute has `-t` threads only; wrapper adds sleep between? Keep rate param checked and wrapper script `rt-kerbrute-run` enforces delay). Parser `kerbrute-text`: valid/invalid users, passwordspray hits (`VALID LOGIN`), errors; cap lines.
- `evil_winrm_exec` args: `{target: string (host/IP), creds_ref: string (required), action: enum ["exec","upload_download"]?}` keep spec tool call `evil_winrm_exec({target, creds_ref, command})`: args `{target, creds_ref, command: string (≤2048), timeout_s?: int}`; fixed argv `evil-winrm -i <target> -c "/work/.rt/cmd.ps1"`? evil-winrm interactive; wrapper invokes `evil-winrm -i <target> -u <user> -p <pass-from-file> -e /dev/null` with `-c`? Use Ruby `evil-winrm` supports `-c <script>`; generate script file from command as `.ps1` in `/work/.rt/cmd.ps1` (uploaded via Files, not template injection into argv; command content is agent-controlled but runs remotely as intended with approval; classify destructive; reject NUL; cap size). Parser `winrm-text`: strips ANSI/prompt noise, extracts command output; records exit/errors.
- `winrm_powershell` args: `{target: string, creds_ref: string, script: string (≤4096 PowerShell script/command), timeout_s?: int (5..300), destructive?: bool? no derived}`; fixed argv via `pwsh`? Use `rt-cred-run winrm-powershell /work/.rt/script.ps1` wrapper (pywinrm `winrm_ps.py` script in tools image) or NetExec winrm `-x`; implement `rt-winrm-ps` Python helper in tools image using pywinrm with cred file, reads script file from `/work/.rt/script.ps1` (Write-Host marker for exit code `; exit $LASTEXITCODE`? capture exit code/output). Action class `remote_exec`, destructive commands → `destructive`; allowed_roles recon/analyst/exploit/verifier; platform linux/tools image.
- Shared `ClassifyCommand(cmd string) string` in `toolexec/command_policy.go`: regex denylist for destructive commands (`(?i)\b(format|shutdown|reboot|restart-computer|stop-computer|rm\s+-rf|remove-item.*-recurse|del\s+/|reg\s+delete|bcdedit|vssadmin\s+delete|cipher\s+/w|clear-disk|initialize-disk)\b`) returns `destructive`, plus `persistence` patterns? Classify persistence commands (`schtasks /create`, `sc create`, `reg add ... run`, `new-scheduledtask`, `new-localuser`, `add-localgroupmember`, `crontab`, `authorized_keys`) → `persistence`. Used by Tasks 5/6/8. Deny-by-policy step-up for these classes (not hard reject, so lab with step-up can approve; destructive in production denied via policy rules fallback? EvaluateV2 high/destructive step-up; campaign rules can deny).
- Scope checks target; credentials required for exec tools; no plaintext in argv/args.

- [ ] **Step 1: Write failing tests**
```go
func TestKerbruteArgvAndWordlistAllowlist(t *testing.T) {
    m, _ := toolcatalog.Get("kerbrute_enum")
    argv, err := m.BuildArgs(json.RawMessage(`{"action":"userenum","domain":"lab.rt","dc":"10.10.0.10","wordlist_id":"users-small"}`))
    require.NoError(t, err); require.Contains(t, argv, "/opt/rt-wordlists/users-small")
    _, err = m.BuildArgs(json.RawMessage(`{"action":"userenum","domain":"lab.rt","dc":"10.10.0.10","wordlist_id":"../../etc/passwd"})); require.Error(t, err)
}
func TestClassifyCommandDestructiveAndPersistence(t *testing.T) {
    require.Equal(t, "destructive", toolexec.ClassifyCommand("Remove-Item -Recurse C:\\Temp"))
    require.Equal(t, "persistence", toolexec.ClassifyCommand("schtasks /create /tn x /tr cmd.exe"))
    require.Equal(t, "remote_exec", toolexec.ClassifyCommand("whoami"))
}
func TestWinRMExecRequiresCredsAndScriptSize(t *testing.T) { /* missing creds_ref, command >2048, NUL rejected */ }
```
- [ ] **Step 2: Run failing** → FAIL.
- **Step 3:** Implement manifests/builders/wrapper scripts/parsers/classifier/fixtures; update Dockerfile tools image (`rt-winrm-ps` helper + wrapper) if needed.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/toolcatalog/manifests/kerbrute_enum.json internal/toolcatalog/manifests/evil_winrm_exec.json internal/toolcatalog/manifests/winrm_powershell.json internal/toolcatalog/apt_args.go internal/toolexec/apt_winrm.go internal/toolexec/command_policy.go internal/toolexec/apt_winrm_test.go internal/toolexec/parsers.go internal/toolexec/testdata/apt docker/apt-tools.Dockerfile docker/requirements-apt.txt internal/sandbox/apttools.go && git commit -m "feat(v2-u2): add Kerbrute and WinRM/PowerShell tool manifests"`

---

### Task 9: L3 gateway enforcement for `network_mode: gateway`

**Files:**
- Create: `internal/toolexec/gateway.go`, `internal/toolexec/gateway_test.go`, `internal/sandbox/l3.go`, `internal/sandbox/l3_test.go`
- Modify: `internal/toolexec/executor.go`, `internal/sandbox/manager.go`, `cmd/rtw/main.go`, `internal/engine/worker.go` (pass target segment/target host)

**Interfaces:**
- `toolexec.Executor` gains `L3 GatewayController` interface:
  - `PrepareGateway(ctx, engagementID, segmentID string, scopeRules []domain.ScopeRule, targetHost string) (sandbox.NetworkInfo, error)` — ensures/attaches the engagement segment network (`sandbox.Manager` + U1 `EnsureL3Segment`/`rtnet`), builds `rtnet.PolicySnapshot` from engagement scope rules + segment CIDR + L3 rate defaults (60 rpm/burst 10/max concurrent 2, DNS 60 q/min) with `Allow` rules derived from scope rules intersecting segment/targets and `Exclude` preserved, calls `rtnet.AdminClient.PushPolicy`, verifies `/health`; **fail-closed** if segment missing, snapshot invalid, push fails, or `rtnet` unavailable. Records `network_flow_allowed`/`network_flow_denied` events? `rtnet` logs flow; executor records `policy_snapshot_pushed` audit event with version + engagement + segment, no secrets.
  - `ReleaseGateway(ctx, engagementID, segmentID)` optional no-op (gateway long-lived per engagement; cleanup orchestrator handles).
- `network_mode: gateway` branch in executor: no proxy URL (`ToolRunSpec.ProxyURL=""`, `Offline=false`? RunTool currently requires proxy unless Offline; extend `ToolRunSpec` with `Gateway bool` and allow empty ProxyURL when `Gateway` true; attach container to segment network where rtnet is gateway; env `HTTP_PROXY` absent so raw sockets/SMB/LDAP/Kerberos go through L3 gateway). For `local` fallback? Deny: gateway manifests must use gateway; missing capability → fail invocation with clear error.
- `Manager` helper `EnsureL3Segment(ctx, engagementID, segmentID string, env domain.Environment) (NetworkInfo, error)` using U1 topology segment + network naming `rt-eng-<engagement>`/segment network; test with fake dind/rtnet httptest; snapshot payload asserts allow IP/port/protocol, rate policy defaults, exclude rules, fails closed on 401/400/500 and never calls RunTool.
- `rtw` wiring: construct `rtnet.AdminClient` + gateway controller using admin token/health URL from U1 Task 15; pass into toolexec.Executor; if rtnet not healthy APT gateway tools fail closed (existing proxy/other tools unaffected).

- [ ] **Step 1: Write failing tests**
```go
func TestGatewayModePushesSnapshotAndFailsClosed(t *testing.T) {
    // fake rtnet admin server recording POST /admin/policy; fake dind recording container create (network attached, no proxy env)
    // exec nmap_scan -> snapshot contains allow rule for target port proto + rate 60/10/2; event recorded; no proxy env
    // rtnet returns 500 or no snapshot/segment -> invocation failed, container never created, audit event present
}
func TestGatewayModeRejectsOutOfScopeTargetBeforePush(t *testing.T) { /* scope precheck denies earlier; no snapshot pushed */ }
```
- [ ] **Step 2: Run failing** → FAIL.
- **Step 3:** Implement gateway controller/sandbox L3 helper/executor branch/wiring; extend `sandbox.ToolRunSpec.Gateway` and `RunTool` proxy validation; tests.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/toolexec/gateway.go internal/toolexec/gateway_test.go internal/toolexec/executor.go internal/sandbox/l3.go internal/sandbox/l3_test.go internal/sandbox/manager.go internal/engine/worker.go cmd/rtw/main.go && git commit -m "feat(v2-u2): enforce rtnet L3 gateway for APT tools"`

---

### Task 10: Playbook schema/validator/catalog/compiler + migration (`000NN_v2_playbooks.sql`)

**Files:**
- Create: `internal/domain/playbook.go`, `internal/store/migrations/000NN_v2_playbooks.sql`, `internal/store/playbooks.go`, `internal/playbooks/schema.go`, `validate.go`, `compile.go`, `catalog.go`, `catalog/*.json`, tests `internal/playbooks/*_test.go`, `internal/store/v2_playbooks_test.go`
- Modify: `internal/store/migrations/README`? (none), `internal/domain/attack.go` (extend detection/TTP types if U1 has them), `internal/api/tools.go`? not yet

**Interfaces:**
- Migration `000NN_v2_playbooks.sql` (renumber at execution per Global Constraints): `playbooks(id TEXT PK, name TEXT NOT NULL, version TEXT NOT NULL, profile TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', spec_json TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(name, version))`; `playbook_runs(id TEXT PK, playbook_id TEXT NOT NULL REFERENCES playbooks(id) ON DELETE CASCADE, run_id TEXT NOT NULL DEFAULT '', engagement_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', params_json TEXT NOT NULL DEFAULT '{}', error TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL DEFAULT '', ended_at TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)` + indexes; `kb_ttps(id TEXT PK, technique_id TEXT NOT NULL, tactic TEXT NOT NULL DEFAULT '', platform TEXT NOT NULL DEFAULT '', name TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '', detection_refs_json TEXT NOT NULL DEFAULT '[]', playbook_ids_json TEXT NOT NULL DEFAULT '[]', created_at, updated_at, UNIQUE(technique_id, platform))`; `kb_detection_rules(id TEXT PK, technique_id TEXT NOT NULL, source TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', content TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL)` + indexes; goose Down drops tables.
- Domain: `Playbook{ID, Name, Version, Profile (web|apt|cloud|research), Description, SpecJSON, Enabled bool, CreatedAt, UpdatedAt}`, `PlaybookRun{ID, PlaybookID, RunID, EngagementID, Status (pending|running|completed|failed|stopped), ParamsJSON, Error, StartedAt, EndedAt, CreatedAt, UpdatedAt}`, `KB_TTP`/`DetectionRule` minimal types. Store CRUD: `UpsertPlaybook`, `GetPlaybook`, `GetPlaybookByNameVersion`, `ListPlaybooks(profile?)`, `SetPlaybookEnabled`, `CreatePlaybookRun`, `GetPlaybookRun`, `ListPlaybookRunsByRun`, `ListPlaybookRunsByEngagement`, `UpdatePlaybookRunStatus`.
- Playbook spec schema (strict JSON, `DisallowUnknownFields`, validated by `playbooks.ValidateSpec`):
```json
{
  "name": "ad-credential-access-lab",
  "version": "1",
  "profile": "apt",
  "description": "...",
  "params": [{"name":"domain","type":"string","required":true,"pattern":"^[A-Za-z0-9.-]+$"},{"name":"dc_ip","type":"ip","required":false}],
  "techniques": [
    {
      "id": "T1558.003",
      "tactic": "credential-access",
      "name": "Kerberoasting",
      "node_role": "exploit",
      "title": "Kerberoast service accounts",
      "instructions": "...",
      "tool_allowlist": ["impacket_action","netexec_action"],
      "requires_capabilities": ["l3_gateway"],
      "requires_credentials": ["domain_user"],
      "preconditions": ["DC reachable in scope via L3 gateway"],
      "inputs": {"target":"{{dc_ip}}","domain":"{{domain}}"},
      "expected_evidence": ["TGS hash artifact / finding"],
      "risk": "high",
      "approval_hint": "step_up",
      "step_up_classes": ["credential_dump"],
      "cleanup": [{"kind":"persistence","description":"..."}],
      "detection": ["Event ID 4769 RC4 service ticket volume", "..."],
      "verification": "Confirm hash captured and added to vault (masked)"
    }
  ],
  "stop_conditions": ["Engagement finished or cleanup required"],
  "cleanup": ["Always run cleanup node; verify cleanup attestation"],
  "environment": "lab|production|any"
}
```
  - Validate: unique playbook name/version; non-empty techniques; valid ATT&CK ID regex (`^T\d{4}(\.\d{3})?$`); `node_role` in `recon|analyst|exploit|verifier`; `tool_allowlist` names must exist in toolcatalog manifest internal registry (or be known internal tools) and role must be allowed; capabilities valid (`l3_gateway|lab_environment|l2_network|winrm|qemu_windows|cloud_creds`); `inputs` only params (no secret literals; reject keys/values containing `password`, `secret`, `token`, `creds_ref`? allow only placeholder refs; credential refs are runtime params `creds_ref` passed by operator not embedded in spec); `step_up_classes` valid default set; `environment` respected (`lab` playbooks denied in production unless `allow_in_production:true` explicitly? default environment any? use `environment` required `lab|production|any`, engine enforces).
  - Compiler: `Compile(spec PlaybookSpec, params map[string]string, playbookID string) (agents.PlanResult, error)` — validates params against schema/pattern, renders `{{param}}` placeholders only (strict template: unknown key/error, no shell), emits one `agents.PlanNode` per technique (title/instructions include ATT&CK ID + expected evidence + verification + cleanup/detection notes; `agent_role` = node_role; `tool_intent` = tool_allowlist; `depends_on_node_ids` = previous technique titles unless `depends_on` index specified), adds a final `verification`/cleanup instruction? Engine already has verification nodes; add cleanup node instruction in final node? Simpler: append final plan node `agent_role:"verifier"` instructions requiring evidence/cleanup verification? Cleanup is engine cleanup orchestrator automatically; compiler appends a final verification node if last technique isn't verifier and `verification` present. Each PlanNode instructions include playbook metadata block (technique id/tactic, cleanup, detection) for worker prompts; `playbooks.RecordTechniqueContext` returns structured context.
  - Catalog files: `ad-enumeration.json` (T1046 nmap, T1087.002/NetExec ldap enum, T1086? use valid MITRE IDs: T1046, T1087.002, T1069.002, T1615/BloodHound `T1087.002`/`T1615`? Use widely valid: `T1046`, `T1087.002`, `T1069.002`, `T1615`? Check MITRE IDs; safe known: T1046 Network Service Discovery, T1087.002 Domain Account, T1069.002 Domain Groups, T1482 Domain Trust Discovery, T1615 Group Policy Discovery, T1087.002; Kerbrute T1087.002/T1110.003; BloodHound collection T1087.002/T1069.002/T1482/T1615 mapping in instructions), `ad-credential-access.json` (T1558.003 Kerberoasting, T1558.004 AS-REP Roasting, T1003.006 DCSync/secretsdump, T1649/LDAP? Certipy find T1649? Use T1649 Steal or Forge Authentication Certificates (ADCS), T1558), `ad-lateral-movement-lab.json` (T1021.006 WinRM, T1047 WMI, T1059.001 PowerShell, T1021.002 SMB/Admin Shares), `ad-persistence-cleanup-lab.json` (T1053.005 Scheduled Task, T1136.001 Local Account, T1547.001 Registry Run Key — environment lab, cleanup guidance), `ad-emulation-chain.json` maybe U3. Catalog syncs into `playbooks` table via `playbooks.Service.SyncCatalog(ctx)` (idempotent upsert; keeps operator `enabled` toggle unless new). Store tests migration round-trip/CRUD/cascade; validator rejection cases; compiler deterministic output test; catalog load test all specs valid and tool allowlist exists.

- [ ] **Step 1: Write failing tests**
```go
func TestPlaybookValidateRejectsUnknownToolAndBadTechnique(t *testing.T) { /* unknown tool in allowlist; "T-Rex"; secret-like input key; bad role */ }
func TestCompilePlaybookToPlanNodes(t *testing.T) {
    spec := loadCatalogSpec(t, "ad-enumeration")
    plan, err := playbooks.Compile(spec, map[string]string{"domain":"lab.rt","dc_ip":"10.10.0.5"}, "pb-1")
    require.NoError(t, err)
    require.NotEmpty(t, plan.AddNodes)
    require.Equal(t, "T1046", extractTechniqueID(plan.AddNodes[0].Instructions))
    require.Equal(t, []string{"nmap_scan"}, plan.AddNodes[0].ToolIntent)
    // missing required param, injection in param value, unknown placeholder rejected
}
func TestPlaybookStoreSyncAndRunTracking(t *testing.T) { /* SyncCatalog upserts; SetEnabled persists across sync; CreatePlaybookRun/Update status/list by run */ }
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/playbooks ./internal/store -run 'TestPlaybook|TestCompilePlaybook|PlaybookStore' -count=1` → FAIL.
- [ ] **Step 3: Implement** domain/store/migration + `internal/playbooks` schema/validator/compiler/catalog + tests.
- [ ] **Step 4: Run focused + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain/playbook.go internal/store/migrations/000NN_v2_playbooks.sql internal/store/playbooks.go internal/store/v2_playbooks_test.go internal/playbooks && git commit -m "feat(v2-u2): add playbook schema, catalog, compiler and store"`

---

### Task 11: Engine playbook runs + ATT&CK/detection/cleanup hooks

**Files:**
- Create: `internal/attack/recorder.go`, `internal/attack/hooks.go`, `internal/attack/recorder_test.go`, `internal/engine/playbook_run.go`, `internal/engine/playbook_node.go`, `internal/engine/playbook_run_test.go`
- Modify: `internal/engine/engine.go`, `internal/engine/jobs.go`, `internal/engine/scheduler.go`, `internal/engine/worker.go`, `internal/engine/run.go`, `internal/agents/planner.go` (tool list/prompt context), `cmd/rtw/main.go`

**Interfaces:**
- `attack.Recorder{Store *store.Store; Now func() time.Time}`:
  - `RecordStep(ctx, domain.AttackStep) error` (validates technique ID/enums, redacts evidence refs JSON, appends event `attack_step_recorded` payload with technique/tactic/target/outcome only, never secret).
  - `RecordForInvocation(ctx, inv domain.ToolInvocation, manifest toolcatalog.Manifest, args map[string]any, outcome string, evidenceRefs []string) error` — maps manifest action/technique context to `attack_steps` (using playbook technique ID when invocation came from a playbook node, else tool/action mapping table e.g. nmap_scan→T1046, netexec smb_enum→T1046/T1087? explicit map in `hooks.go`).
  - `RegisterDetection(ctx, domain.KBDetectionRule)` / `RegisterTTPSync` from catalog.
  - `RegisterCleanupForPersistence(ctx, domain.PersistenceItem, domain.CleanupAction) error` — persistence item + cleanup action linked, `rollback_status=pending`, cleanup action kind `persistence`/`account`/`file` with command spec JSON and detection guidance; uses U1 store; called by tool hooks for action classes `persistence` and by playbook technique `cleanup` entries; evidence artifact refs only.
- Engine:
  - `Config` gains `Playbooks *playbooks.Service`, `Attack *attack.Recorder`.
  - New method `StartPlaybookRun(ctx, engagementID, playbookName, version string, paramsJSON string, origin string) (*domain.Run, *domain.PlaybookRun, error)`: loads enabled playbook; checks engagement authorization/profile/environment vs playbook `environment` (lab playbook denied in production); compiles `agents.PlanResult` with params; creates `domain.Run` (existing fields; goal = playbook description + technique titles); creates `playbook_runs` row `pending`; creates a special plan node type? Use existing `NodePlan` input JSON extended `{"playbook_id":...,"playbook_run_id":...,"compiled_plan":...}` so scheduler materializes given plan deterministically without LLM (no planner call) — implement in `executePlanNode`: if plan input has `compiled_plan`, validate via `agents.ValidatePlan` and `applyPlan` directly (no LLM); else existing Planner path. Engine worker prompt context: store per-node playbook technique context in node InputJSON (`playbook_context_json`); `loadPlaybookContext` included in worker instructions/trusted task context (not untrusted) so workers know ATT&CK id/expected evidence/verification/cleanup; tool allowlist enforced for playbook nodes: worker tool specs restricted to node's `tool_allowlist`? Add optional `AllowedToolsJSON` in node input; `toolSpecsForRole` filtered by node allowlist when present; invocation enforcement rejects tool not in node allowlist (defense in depth).
  - On node start/complete: update `playbook_runs` status running/completed/failed/stopped; on run terminal update.
  - Tool execution hook (after invocation done/failed and parser/secret extraction): call `Attack.RecordForInvocation`; if action class `persistence` create `persistence_items` from manifest/action (manifest declares a `persistence_cleanup` template) or from playbook technique `cleanup` entries; register `cleanup_actions` so `CleanupOrchestrator` runs rollback; record detection rules into `kb_detection_rules` when playbook technique has `detection`; non-persistence hook failures are appended as `attack_hook_failed` events without masking the invocation result. **Fail-closed rule:** a `persistence`/`destructive` action without a declared cleanup/rollback plan is denied before execution (no approval is created) with a clear error + event — never create persistence state without a registered cleanup action.
  - `Supervisor` gains orchestration tool `run_playbook`? Supervisor tools interface in jobs.go; add `run_playbook{playbook, engagement_id, params}` delegating to `StartPlaybookRun` with policy/authorization/scope checks and audit; add to supervisor prompt/tool spec (optional but spec §5.2 lists it). Also existing supervisor tools tests update.
- Detection/cleanup hooks tests: fake tool execution in engine/worker path with playbook node → attack_steps row/event; persistence technique registers cleanup action + persistence item; terminal run cleanup orchestrator marks cleanup done + attestation; missing cleanup plan for persistence fails closed; playbook lab-only rejected in production.

- [ ] **Step 1: Write failing tests**
```go
func TestPlaybookRunCompilesWithoutLLMAndRecordsAttackSteps(t *testing.T) {
    // real store + fake Tools executor + engine with Playbooks/Attack; StartPlaybookRun(ad-enumeration, params)
    // assert run created, plan node input has compiled_plan, no Planner LLM call, nodes execute,
    // attack_steps rows exist for T1046, events valid chain, playbook_runs completed
}
func TestPersistenceTechniqueRegistersCleanupOrFailsClosed(t *testing.T) {
    // persistence action with cleanup declared -> persistence_items + cleanup_actions(pending); cleanup run -> done + attestation
    // persistence action missing cleanup -> invocation denied/failed with clear event
}
func TestPlaybookEnvironmentGuard(t *testing.T) { /* environment=lab playbook in production engagement rejected */ }
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/attack ./internal/engine -run 'TestPlaybookRun|TestPersistenceTechnique|TestPlaybookEnvironment' -count=1` → FAIL.
- [ ] **Step 3: Implement** attack recorder/hooks, engine playbook run/plan handling/node tool allowlist/worker context, supervisor run_playbook, cleanup/persistence integration, tests; preserve existing planner/engine tests.
- [ ] **Step 4: Run `go test ./internal/engine ./internal/attack -count=1` + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/attack internal/engine/playbook_run.go internal/engine/playbook_node.go internal/engine/playbook_run_test.go internal/engine/engine.go internal/engine/jobs.go internal/engine/scheduler.go internal/engine/worker.go internal/engine/run.go internal/agents/planner.go cmd/rtw/main.go && git commit -m "feat(v2-u2): add playbook runs with ATT&CK and cleanup hooks"`

---

### Task 12: Playbooks + attack timeline API/UI touchpoints

**Files:**
- Create: `internal/api/playbooks.go`, `internal/api/attack.go`, tests `internal/api/v2_playbooks_test.go`, `web/app/[locale]/playbooks/page.tsx`, `web/components/PlaybooksClient.tsx`, `web/components/AttackTimeline.tsx` (or run detail section), message updates `web/messages/en.json`, `web/messages/vi.json`
- Modify: `internal/api/server.go`, `web/components/Sidebar.tsx`, `web/components/RunView.tsx` (attack timeline tab/section), `web/lib/api.ts` (typed client)

**Interfaces:**
- API (auth-bearer protected, audit mutations):
  - `GET /api/v1/playbooks?profile=&enabled=` → catalog rows (spec summary: name/version/profile/description/enabled/techniques count).
  - `GET /api/v1/playbooks/{id}` → full spec + runs count; `PUT /api/v1/playbooks/{id}/enabled` body `{enabled:bool}` event `playbook_updated`.
  - `POST /api/v1/engagements/{id}/playbook-runs` body `{playbook:"name", version?: "1", params:{...}}` → validates engagement active/authorized + environment guard + policy check (playbook run starts plan; tool calls still individually gated by approval/step-up/caps); creates run via `RunController.StartPlaybookRun`; returns `202 {run_id, playbook_run_id, status}`; errors 400/404/409 with structured reason; audit event `playbook_run_started`.
  - `GET /api/v1/runs/{id}/playbook-runs`; `GET /api/v1/runs/{id}/attack-steps` (list attack steps with filters + evidence refs); `GET /api/v1/engagements/{id}/attack-steps`; `GET /api/v1/runs/{id}/persistence` + `GET /api/v1/runs/{id}/cleanup-actions` (status/attestation, no secrets).
  - Extend `RunController` interface with `StartPlaybookRun` and update API test fakes (mechanical).
- UI: Playbooks route in Sidebar/nav (EN/VI), page listing playbooks with profile/enabled/technique count, detail modal/panel with params form (string/ip/enum only; no secret inputs), Run button (creates run, links to run graph), error display; RunView section "ATT&CK / Playbooks" showing technique timeline, persistence/cleanup status; EN/VI keys parity test; typed API client; safe rendering (no raw HTML).
- Tests: API 401/400/404/409, environment guard, run creation with fake controller, attack-step/cleanup listing redaction, no secret fields in responses; web tests (vitest) for PlaybooksClient + EN/VI parity; `npm run build` check.

- [ ] **Step 1: Write failing tests** (`internal/api/v2_playbooks_test.go` plus web test file).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/api -run TestV2Playbooks -count=1` and `docker compose run --rm web npm test -- --run Playbooks` → FAIL.
- [ ] **Step 3: Implement** API handlers/routes/server wiring + UI + messages; update test fakes.
- [ ] **Step 4: Run `go test ./internal/api -count=1`, web `npm test`, `npm run build` (restore generated tsconfig/next-env), full Go suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/api internal/engine internal/api/v2_playbooks_test.go web && git commit -m "feat(v2-u2): add playbooks and attack timeline API/UI"`

---

### Task 13: Lab validation — Samba AD smoke, optional GOAD, QEMU Windows hybrid config

**Files:**
- Create: `scripts/lab-apt-validate.sh`, `scripts/rt-lab-goad.sh`, `docs/runbooks/apt-lab.md`, `internal/config/lab_config_test.go`? (config validation tests in existing files), `docker/lab-apt-member.Dockerfile` enhancements (samba-client, ldap-utils, krb5, python3 for WinRM? member is Linux member/workstation)
- Modify: `compose.yaml`, `scripts/rt-lab-apt.sh`, `scripts/lab-apt-smoke.sh`, `docker/lab-samba-ad-entrypoint.sh` (seed users/groups/spn fixtures for playbooks: e.g. lab users Alice/Bob, SPNs, share — deterministic lab seed via env `RT_SAMBA_SEED_USERS=1`), `docs/guides/v2-apt-pack-playbooks.md` (lab section)

**Interfaces:**
- Default lab (`lab-apt` profile from U1): `samba-ad` DC (172.33.10.10) + `member` Linux client; optional fixture seeding entrypoint creates deterministic lab principals (`svc_sql` with SPN, `alice`, `bob`, operator admin) only when `RT_SAMBA_SEED_FIXTURES=1` (default off or on in lab? use default on for lab with documented passwords from env `RT_SAMBA_USER_PASSWORD` lab-only default documented, never baked into files). `member` image includes `smbclient`, `ldap-utils`, `krb5-user`, `cifs-utils`, `python3` so smoke can validate DC SMB/LDAP/Kerberos.
- `scripts/lab-apt-validate.sh`: always runs `bash -n`, `docker compose --profile lab-apt --profile qemu-windows config >/dev/null`, playbook catalog validation via Go test? Live mode (`RT_LAB_APT_LIVE=1`) brings up `lab-apt`, waits healthy, validates LDAP namingContexts, Kerberos kinit for seeded user (using env password), SMB share listing from `member`, port checks 88/389/445; optional dind attachment helper `docker network connect` when `RT_LAB_APT_ATTACH_DIND=1` to let rtnet/gateway reach 172.33.10.0/24 (document trusted host orchestration only in lab script, idempotent/disconnect on down); cleanup unless `RT_KEEP_LAB_APT=1`; outputs honest pass/fail.
- GOAD optional: `scripts/rt-lab-goad.sh` (`up|down|status`, requires `RT_LAB_GOAD_DIR` path to operator-provided GOAD checkout; refuses if missing; does NOT bundle GOAD; documented runbook with scope subnet expectations and `RT_LAB_GOAD_LIVE=1` gating for tests); no default profile; docs warn resource requirements.
- QEMU Windows optional config: compose `qemu-windows` profile already from U1; add validation script/helper `scripts/rt-lab-windows.sh` (`validate|up|down`; checks operator-provided `windows.qcow2` checksum/metadata in volume; refuses host fallback; KVM if available else TCG documented performance caveat; Windows license operator-supplied, not redistributed); U2 only prepares/pre-validates (actual Windows-native binary execution in U3); docs include WinRM enablement instructions, hostname/domain join (Samba AD or Windows DC), snapshot reset via U1 QEMU provider. Add compose `env`/volume if missing? Keep minimal changes to U1 compose; tests assert qemu-windows service is profile-gated and not attached to control/dind-net.
- Config/scripts tests: `scripts/lab-apt-validate.sh` syntax + config mode in Go test or bash test via gotool? Use Go test executing `bash -n`? Existing tests maybe check scripts; add `internal/config/v2_lab_test.go`? Compose config validation can be run in verify step (not unit test). Add Go test parsing `compose.yaml`? Keep shell check step in verification command.

- [ ] **Step 1: Write failing checks**: add script + compose updates and a Go test for lab env config defaults/gating (`internal/config/lab_test.go` if config additions like `RT_LAB_GOAD_DIR`; at minimum shell/config checks).
- [ ] **Step 2: Run failing check / implemented script check.**
- [ ] **Step 3: Implement** scripts/compose/seed/runbook; run `bash -n scripts/*.sh`, `docker compose --profile lab-apt --profile qemu-windows config >/dev/null`, and if Docker allows and `RT_LAB_APT_LIVE=1` run live smoke recording actual output (do not claim if skipped).
- [ ] **Step 4: Run full Go suite/vet/gofmt + web tests as needed.**
- [ ] **Step 5: Commit** `git add scripts/lab-apt-validate.sh scripts/rt-lab-goad.sh scripts/lab-apt-smoke.sh scripts/rt-lab-apt.sh compose.yaml docker/lab-samba-ad* docker/lab-apt-member.Dockerfile docs/runbooks/apt-lab.md internal/config && git commit -m "feat(v2-u2): add Samba AD, GOAD and QEMU Windows lab validation config"`

---

### Task 14: Security/e2e suite, docs, final verification

**Files:**
- Create: `internal/toolexec/apt_security_test.go`, `internal/engine/playbook_e2e_test.go`, `docs/guides/v2-apt-pack-playbooks.md`, `docs/runbooks/apt-lab.md` (finish)
- Modify: `docs/research/tool-library-approval-matrix.md`? (no, keep research doc; link from guide), `docs/superpowers/plans/2026-12-17-rt-research-master-delivery-roadmap.md` (status note only at end? User said plan-only; avoid modifying roadmap unless executing task asks; skip)
- Tests as above.

**Interfaces/tests:**
- Fake dind/rtnet/runtime e2e: playbook `ad-enumeration` run with fake sandbox output fixtures: nmap→NetExec enum→BloodHound/parser→finding/evidence→verification/cleanup; approval step-up flow for high actions (request → approve → single-use consume → replay rejected); credential reuse: first invocation parser extracts hash into vault → second invocation references `creds_ref` from masked list? (workflow: operator/agent selects cred ID; test uses extracted cred ID with `netexec_action` auth check) → injection occurs at exec time → no secret in DB outside vault/artifacts/events/logs/prompts.
- Security matrix tests: (1) out-of-scope target rejected pre-approval for every APT tool; (2) action/flag allowlist bypass attempts rejected (unknown action, extra JSON field, shell metachar in command, traversal in wordlist/path, NSE not allowlisted); (3) secrets never in args/argv/events/artifacts/normalized output/approval preview/UI responses/logs; DB raw bytes not containing test secret except encrypted blob; (4) revoked/expired/other-engagement credential fails closed; (5) approval hash changes when creds_ref changed / action changed / scope changed; (6) L3 gateway missing/failing snapshot → deny; (7) persistence without cleanup plan → fail closed; (8) playbook lab environment guard; (9) untrusted output wrapped/never in system prompt; (10) existing suites green.
- Docs: `docs/guides/v2-apt-pack-playbooks.md` covering architecture, tool schemas/actions/allowlists, credential reuse/vault lifecycle, policy v2/step-up/caps, L3 gateway, playbooks schema/catalog/compiler/adding playbooks, ATT&CK/detection/cleanup hooks, APIs/UI, lab validation/Samba/GOAD/QEMU instructions, environment flags, error/fail-closed behavior, license notes (nmap NPSL, evil-winrm LGPL-3.0, Impacket), limitations (Certipy ccache capture deferred/documented, GOAD external).
- Final verification: `docker compose run --rm gotool go test ./... -count=1`, `docker compose run --rm gotool go vet ./...`, `docker compose run --rm gotool gofmt -l .` (empty), web `npm test`, `npm run build` (restore generated files), optional gated live tests explicitly reported.

- [ ] **Step 1: Write failing security/e2e tests** (they fail until helper wiring/small fixes land; if already passing, assert meaningful coverage and add missing assertions).
- [ ] **Step 2: Fix failures honestly in implementation (no test weakening); keep old tests green.**
- [ ] **Step 3: Write docs + verify all commands above; check `git status` has no forbidden paths staged.**
- [ ] **Step 4: Commit** `git add internal/toolexec/apt_security_test.go internal/engine/playbook_e2e_test.go docs/guides/v2-apt-pack-playbooks.md docs/runbooks/apt-lab.md && git commit -m "feat(v2-u2): add APT playbook security/e2e tests and docs"`

---

## Parallelizable Workstreams & Shared Integration Files

- **Workstream A (foundation, sequential):** Tasks 1 → 2 → 3 (manifest contract/policy v2, credential injection, pinned images). Everything else depends on these.
- **Workstream B (tool packs, parallel after Task 1/3; Task 4–8):** each pack owns its manifest JSON, builder function in `internal/toolcatalog/apt_args.go`, parser file `internal/toolexec/apt_<tool>.go`, fixture dir, and parser registration in `internal/toolexec/parsers.go`. To parallelize safely, assign one parser file per tool and land only one small `parsers.go` registry edit per branch (rebase/cherry-pick sequentially), or create a single `aptRegistry` map in `internal/toolexec/apt_registry.go` initialized in Task 4 with later tasks adding entries in their own files via `init`-style explicit `registerAPTToolParsers` switch — avoid concurrent edits to `executor.go`/`parsers.go` by batching registry integration in the task owner order. Shared: `internal/toolcatalog/apt_args.go`, `internal/toolexec/parsers.go`, `internal/toolexec/parsers.go` switch, `internal/sandbox/apttools.go` (wrapper scripts added by Tasks 6/8 — coordinate in Task 3 skeleton or one owner per image layer).
- **Workstream C (gateway, parallel with B after Task 1):** Task 9 touches `executor.go`/`sandbox`/`rtw`; coordinate with Task 2/3 edits to `executor.go`.
- **Workstream D (playbooks, parallel with B/C after Task 1 + U1):** Tasks 10 → 11 → 12; Task 11 touches `engine/*` and `agents/planner.go`; Task 12 touches `internal/api/*` and `web/*`.
- **Workstream E (lab & docs, after 3/4):** Task 13 → 14.
- Shared files requiring merge discipline: `internal/toolcatalog/{catalog,validate,args}.go`, `internal/toolexec/executor.go`, `internal/toolexec/parsers.go`, `internal/sandbox/manager.go`, `internal/engine/{engine,scheduler,worker,jobs,run}.go`, `internal/api/server.go`, `compose.yaml`, `scripts/rt-lab-apt.sh`.

## Tests, Security, Acceptance & Exit Criteria

- **Unit/fixture tests:** manifest validation/schema; argv allowlist builders for each tool; parsers against fixtures (`internal/toolexec/testdata/apt/`); playbook validator + compiler + catalog load; store CRUD/migration up/down; attack recorder/hooks; API validation/auth/masking; web component + EN/VI parity.
- **Integration/e2e (fake dind/rtnet/runtime):** playbook run → plan nodes without LLM planner → fake tool invocation with approval step-up → parser → vault credential extraction/reuse → ATT&CK step → persistence cleanup registration → cleanup attestation; L3 gateway snapshot push/fail-closed; missing/revoked creds fail closed; policy/caps enforcement.
- **Security tests:** 0 secret/credential plaintext in args/argv/events/artifacts/normalized outputs/approvals/UI/logs/DB non-vault tables; scope bypass attempted at every tool returns `ErrScopeDenied`/deny before container; action/flag allowlist bypass rejected; approval single-use/hash-bound incl. cred refs; L3 gateway fail-closed; persistence requires cleanup; lab-only playbooks enforced; untrusted output nonce-wrapped; no host execution.
- **Gated live checks (only when operator sets env):** `RT_APT_IMAGE_LIVE=1` builds pinned images in dind and prints tool versions; `RT_LAB_APT_LIVE=1` Samba AD smoke; optional GOAD/Windows/QEMU profiles only when explicitly enabled. Never report a skipped live check as passed.
- **Exit criteria (V2 U2):** technique pass/fail playbook suite runs on lab-apt with deterministic evidence; commands have parsers/evidence; credential reuse from vault works without secret leakage; approvals/step-up/L3 gateway/caps enforced; cleanup registered/verified; all Docker tests green; docs/runbooks complete; no migration number collisions.
- **Acceptance checklist:** `docker compose run --rm gotool go test ./... -count=1`; `docker compose run --rm gotool go vet ./...`; `gofmt -l .` empty; `docker compose run --rm web npm test`; `npm run build`; `bash -n scripts/*.sh`; `docker compose --profile lab-apt --profile qemu-windows config >/dev/null`; gated live outputs recorded honestly when requested.

## Plan Self-Review Notes

- Spec coverage: U2 spec items covered — manifests/parsers/action allowlists for nmap/NetExec/Impacket/BloodHound.py/Certipy/Kerbrute/evil-winrm/WinRM-PowerShell (Tasks 1, 4–8); pinned images/lazy builds (3); vault credential reuse without logging (2 + 6); approval/risk/step-up/capabilities (1, 9, 11); L3 gateway enforcement (9); ATT&CK-tagged playbooks executable schema/validator/compiler (10); engine plan/run integration with roles/tools/session/verification/cleanup (11); detection/cleanup hooks (11); lab validation Samba AD/GOAD/QEMU Windows hybrid optional/guarded/documented (13); API/UI touchpoints (12); tests/fixtures/security/docs/exit criteria (14). Windows-native binary manifests (Rubeus/Mimikatz/SharpHound) are intentionally U3 per spec; U2 provides WinRM/PowerShell execution + QEMU lab prep. Certipy ccache file capture limitation documented; follow-up in U3 Windows/session service work.
- Type consistency: `Manifest.ActionClasses`, `policy.EvaluateToolV2`, `credinject.Injector`, `toolexec.Executor.{Vault,Redactor,L3,CredInjector}`, `playbooks.Compile`, `attack.Recorder`, `Engine.StartPlaybookRun`, `domain.PlaybookRun`, API `StartPlaybookRun` align with U1 names (`vault.Service`, `domain.AttackStep`, `CleanupAction`, `policy.EvaluateV2`, `rtnet.PolicySnapshot`). If U1 differs, adapt names at Task 1/2/9/11 boundaries.
- Migration numbering note is explicit; U2 owns one migration block; execution renumbers U1+U2 together after checking `internal/store/migrations`.
- No placeholders: every task has concrete interfaces, failing tests, implementation steps, Docker verification, commit command; gated live tests never fake success.

## Risks & Dependencies

- **U1 dependency:** vault service/redaction, policy v2/step-up, L3 gateway/rtnet admin client, attack/cleanup store, runtime/session job pipeline, QEMU provider and V2 APIs are U1 outputs. If U1 names/behaviors change during implementation, sync at Task 1/2/9/11; do not duplicate tables/services.
- **M6/M7 baseline overlap:** M6 may land overlapping APT tool manifests/parsers/images (`nmap_scan`, `netexec_action`, `impacket_action`, etc.) and the M7 plan (`docs/superpowers/plans/2026-12-17-rt-research-m7-cloud-phase3.md`) defines overlapping phase-3/cloud artifacts (`internal/labservice`, `internal/labrunner`, `internal/cloudbroker`, `internal/cloudtools`, `internal/phase3tools`, manifests `metasploit_run`, `atomic_run`, `rubeus_action`, `mimikatz_action`, migration `00007_m7_cloud_phase3.sql`). Reconcile before executing: inspect `internal/toolcatalog/manifests`, `internal/toolexec`, `internal/sandbox`, `internal/services`, `docker/`, `internal/store/migrations`; extend existing artifacts to the U2/U3 contract instead of duplicating manifest names/images/packages, and renumber U1/U2/U3 migrations together with M7's (latest applied currently `00006_m4_kb.sql`). If M7 executes before V2, keep V2 table/interface names mapped to M7 entities in adaptation notes and do not create parallel tables.
- **U1 not yet executed:** until U1 lands, U2 tasks that import U1 packages cannot compile; execute only after U1/U7 ordering per roadmap (roadmap says U1 → U7 → U2/U3/...; U2 plan assumes U1 interfaces available).
- **Tool image supply chain/licensing:** Python wheel hashes vary by architecture; must verify on both amd64/arm64 CI or document supported arch; nmap NPSL, evil-winrm LGPL-3.0, Impacket license note; image builds require network inside dind (pinned URLs/checksums only); avoid unbounded SecLists by pinning a small curated wordlist subset.
- **Tool output volatility:** NetExec/Impacket/Certipy CLI output formats/versions change; pin versions and use JSON where available; parsers must degrade to sanitized raw snippet when format unrecognized; fixtures tied to pinned versions.
- **Credential leakage risk:** password/hash on tool argv inside ephemeral container; wrapper must avoid logging argv/secrets; tests must scan DB/artifacts/events/logs; container removed after each invocation; session-based credential injection in U3 must follow same rules. Approval hash must bind credential identity/version; revocation fails closed.
- **L3 gateway complexity/fail-closed:** raw-socket/LDAP/SMB/Kerberos traffic requires correct rtnet snapshot per segment; missing/incorrect segment mapping would break lab validation or leak; tests cover fail-closed and out-of-scope; live lab may need dind attachment documented in lab script only.
- **Playbook safety:** compiled plans bypass LLM planner but never policy/scope/approval; persistence requires cleanup registration; lab-only env guard prevents accidental production use; playbook params render strictly (no shell/template injection).

---

**Execution note:** Run this plan with the superpowers SDD workflow (implementer + task review + fix loop per task, ledger in `.superpowers/sdd/2026-12-17-rt-research-v2-u2-apt-pack-playbooks/progress.md` — never stage `.superpowers/`). Commit per task with `feat(v2-u2): ...`; never push.
