# Pwnix V2 U2 - APT Pack & Playbooks Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the V2 APT pack and ATT&CK playbook layer on top of M6 baseline + U1: pinned/allowlisted sandbox manifests + argv builders + parsers for nmap, NetExec, Impacket, BloodHound.py, Certipy, Kerbrute, evil-winrm and WinRM/PowerShell; credential reuse from the encrypted vault without secret leakage; policy-v2/step-up approvals, caps, and L3-gateway enforcement on the M6 `rtnet` baseline; executable ATT&CK-tagged playbooks compiled into engine runs; ATT&CK/detection/cleanup hooks; KB TTP/detection/playbook curator ingest; lab validation on Samba AD/GOAD/optional QEMU Windows; APIs/UI touchpoints and docs.

**Architecture:** Extend the M1-M6 + U1 pipeline instead of adding a parallel one. M6 executes first per roadmap and owns the baseline: unified manifest fields (`approval_class`, `action_classes`, `lab_profile`, `lab_only`, `risk` including `critical`, `license`, `license_note`, `uses_credentials`, `credential_ref`, `data_inputs`, `gateway_protocols`, `sandbox_limits`), `toolcatalog.ActionPolicyForManifest` in `internal/toolcatalog/actionpolicy.go`, builder registry `internal/toolcatalog/registry.go` (`RegisterArgBuilder`/`BuildArgs` + `args_apt.go`), parser registry `internal/toolexec/registry.go` (`RegisterParser`/`ParseToolOutput`/`ParseToolOutputFiles` + `parsers_apt.go`), canonical images `pwnix-tools-apt:local`, `pwnix-tools-web2:local`, `pwnix-tools-browser:local`, `pwnix-oast:local`, `pwnix-data:local`, M6 APT manifests, `CredentialResolver`/`CredentialMaterial` allowlisted placeholders, `DataStager`, `rtnet` packet/connection/DNS policy snapshot + persistent audit cursor, and M6 Task 4 shared internal-tool registry + extensible approval hash. U2 edits those M6 artifacts in place (same manifest names, same images, same registries) and adds the V2 APT/playbook contract on top: `internal/credinject` implements the M6 `CredentialResolver` against U1 `vault.Service`; `internal/playbooks` compiles validated ATT&CK catalog specs into deterministic engine plan nodes; `internal/attack` records ATT&CK/detection/persistence/cleanup hooks; `internal/engine` runs playbooks without the LLM planner while preserving per-node approvals, caps, and tool allowlists; U1 shared approvals (`POST /api/v1/approvals`, atomic single-use `ConsumeApproval`) and shared `internal/approval` canonical hash are reused, never duplicated.

**Tech Stack:** Go 1.26 (stdlib + existing deps: chi, goose/modernc SQLite, jsonschema v5, testify), Docker/dind REST via existing `internal/dind`, embedded pinned tool images built lazily inside dind via M6 `EnsureToolImage`/`RegisterToolImage`, JSON manifests/playbooks (strict schema, `DisallowUnknownFields`), Next.js/React static-export UI using the existing design system, Docker-only tests.

**Spec:** `docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md` (§3.2-§3.7, §3.9, §3.11, §4.2-§4.4, §5.2-§5.4, §6.1, §8, §9.1, §10 U2 exit criteria); addenda `2026-12-17-pwnix-telegram-notifications-chaining-addendum.md` (§3 chain-aware playbooks, optional hook) and `2026-12-17-pwnix-training-knowledge-addendum.md` (§2 playbook knowledge ingest, optional hook).

**Depends on M6 baseline and U1 outputs:** roadmap order is M6 -> M7 -> U1 -> U7 -> U2 -> U3 -> U4 -> U5 -> U8 -> U6. M6 baseline artifacts (reviewed decisions §2/§3): manifest schema/policy fields, builder/parser registries, canonical images, `CredentialResolver`/`CredentialMaterial`, `DataStager`, `internal/rtnet` + `cmd/pwnixnet` + `internal/l3policy`, `internal/engine/internal_tools.go` registry. U1 outputs: topology/assets/segments (`domain.Topology`, `domain.Segment`, `store.GetTopology`, `store.GetSegment`), `vault.Service` (`AddCredential`, `Resolve`, `ListMasked`, `Revoke`, `RecordUse`) + `vault.Redactor` + `secret_uses`, `approval.Service` (`Request`/`Decide`/`Consume` atomic single-use, `consumed_at`/`consumed_ref`, approval kinds `tool_invocation|session_action|batch|phase|cloud_action|service_action|poc_replay|research_action`) + canonical `internal/approval/approval_hash.go`, `policy.EvaluateV2`/`policy.ActionContext`/`policy.CapTracker` (`Check`/`Increment`, metrics `actions|hosts|accounts|sessions|vms|cloud_resources` + time-box/token budget), `runtime.RuntimeProvider`/`DindRuntime`/`QEMURuntime`, `rtnet.AdminClient` in `internal/rtnet/client.go`, `domain.AttackStep`/`PersistenceItem`/`CleanupAction` + store CRUD, node types `session|vm|experiment|verification|cleanup|report_render`, `CleanupOrchestrator`, session job pipeline, V2 APIs, and `lab-apt` compose profile. Fix U2 integration tasks to real interfaces where U1 names differ; never fork the pipeline.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- 100% Docker: every build/test command runs via `docker compose run --rm gotool ...` or `docker compose run --rm web ...`; never host `go`, `node`, `npm`. Compose file is `compose.yaml`.
- No host Docker socket. Tool containers/services run only inside `dind`; orchestration talks only to `dind` (`tcp://dind:2375`).
- Go 1.26, module `pwnix`, `CGO_ENABLED=0`; SQLite WAL via `modernc.org/sqlite`; goose migrations (`-- +goose Up/Down`); UTC timestamps layout `2006-01-02T15:04:05.000000000Z`; UUID string IDs; AES-256-GCM secrets never logged/returned raw.
- **Migration numbering (authoritative):** applied migrations in the repo today are `00001`-`00006_m4_kb.sql` (`00001_init.sql`, `00002_m2.sql`, `00003_m3.sql`, `00004_m3_run_lease.sql`, `00005_m2b_intel.sql`, `00006_m4_kb.sql`). Never modify applied migrations. All unexecuted plans use `000NN_<name>.sql` placeholders; at execution time run `ls internal/store/migrations`, select the next free sequential numbers after ALL applied migrations, and renumber M6, M7, U1, U7, U8, and U2/U3/U4/U5/U6 migrations together in roadmap order (M6 -> M7 -> U1 -> U7 -> U2 -> U3 -> U4 -> U5 -> U8 -> U6) when needed. U2 owns exactly one migration block labelled `000NN_v2_playbooks.sql` (playbooks, playbook_runs, kb_ttps, kb_detection_rules, their FTS5 tables/triggers, and the `kb_playbooks` view) with exact Up/Down SQL and Up/Down tests in Task 10. Record the final mapping in the SDD ledger and `docs/superpowers/plans/2026-12-17-pwnix-master-delivery-roadmap.md` progress notes when executing.
- **Credential contract:** the only credential ID arg field is `credential_ref` (string, ID only, never a raw secret); optional secondary refs are `key_credential_ref` and `cert_password_credential_ref`. Never introduce any other legacy credential field name or raw secret fields. Builders emit only allowlisted placeholders `{{PWNIX_CRED_USER}}`, `{{PWNIX_CRED_DOMAIN}}`, `{{PWNIX_CRED_PASSWORD}}`, `{{PWNIX_CRED_NTHASH}}`, `{{PWNIX_PROXY_URL}}`; resolution uses M6 `CredentialResolver`/`CredentialMaterial` backed by U1 vault at execution time. Hash-only NTHash material fails closed for builders that require password material; mismatched material kind fails closed; missing/revoked/other-engagement/expired credentials fail closed with `credential_unavailable` and never create a container. Secrets never enter args JSON, stored/normalized argv, events, prompts, artifacts, logs, reports, approvals, or UI responses; vault material is injected transiently (credential files under `/work/.rt/` uid/gid `65532`, mode `0400`, `CredentialFiles` in `ToolRunSpec`; container ephemeral), and redacted before persistence. `secret_uses` rows + audit events record use without plaintext using U1 columns only (`credential_id, engagement_id, run_id, node_id, session_id, invocation_id, purpose, used_at`; U1 has no `action_id`, and U2 does not add one).
- Untrusted content (tool output, banners, target data, BloodHound/Certipy output, KB/playbook notes, curator packs, playbook params from operator) is wrapped with per-run nonce delimiters when in prompts; never placed in system prompts; truncate/sanitize.
- Fail-closed: missing policy/scope/network snapshot, missing/revoked credential, missing scope rule or explicit port, missing L3 gateway/segment, unavailable vault, unallowed action/flag, missing image, invalid manifest/policy/playbook, or cap counter error -> deny/fail node with a clear error + audit event; never fall back to host execution or arbitrary flags.
- Bounded/allowlisted tools only: every APT tool has a fixed action allowlist, strict JSON schema (`additionalProperties: false`), fixed timeouts/output caps, explicit target scope checks, and curated wordlist/script/NSE IDs staged from M6 `pwnix-data:local` (`/work/data/<id>`) or image NSE allowlist. No shell interpolation.
- **Cap enforcement:** use U1 `policy.CapTracker` (`Check`/`Increment`) and U1 cap helpers at every U2 dispatch point before side effects; increment after successful validation and fail closed on counter error; emit `cap_reached` event with metric/cap and deny or pause. U2 enforces `actions` (1 per tool invocation), `hosts` (unique target hosts per invocation/run touch accounting), `accounts` (unique credential principals referenced), checks `time_box_minutes` and `max_tokens`/token wallet budget where available, and checks all caps on playbook run start/node dispatch. Sessions/vms/cloud_resources increments are U3/U4/U5-owned at their dispatch points; U2 tests include `cap_reached` for actions/hosts/accounts and time-box.
- Existing M1-M6 + U1 tests stay green; new behavior is opt-in via apt pack manifests/playbooks and policy v2 rules. No fake success in tests or docs (real dind/QEMU/Samba-AD checks are gated by explicit `RT_*_LIVE=1` env flags; default test runs use fixtures/fake dind; skipped live checks are logged honestly with exact reason).
- User request: commit completed work per task, do **not** push. Never stage `.commandcode/taste/taste.md` or `.superpowers/`. Never commit secrets or placeholder hashes/checksums/versions.

## M6/M7 Baseline Reconciliation (explicit adaptation contract)

M6 and M7 execute before U2. This section is the binding adaptation contract; every task below applies it in place and adds tests proving compatibility. U2 must not create duplicate manifest names, schemas, images, registries, tables, or credential mechanisms.

| M6/M7 baseline artifact (executed before U2) | U2 adaptation (exact files/tasks) | Compatibility tests |
|---|---|---|
| Unified manifest fields: `approval_class`, `action_classes` (action key -> action class, `_default` allowed for action-less tools), `lab_profile`, `lab_only`, `risk` incl `critical`, `network_mode`, `license`, `license_note`, `uses_credentials`, `credential_ref`, `data_inputs`, `gateway_protocols`, `sandbox_limits` (`pids_limit` 32..2048, executor default 256, hard cap 1024), class/pack constants (`PackAPTInternal`, `ClassAPT`) | Keep schema single/authoritative; U2 adds only APT fields `platform`, `requires_capabilities`, `secret_extractors`, `command_fields` in `internal/toolcatalog/catalog.go`/`apt_validate.go`; all new/edited APT manifests set mandatory `license`/`license_note`, `approval_class`, `action_classes`, `sandbox_limits`, `gateway_protocols`; validation uses `ActionPolicyForManifest` from `internal/toolcatalog/actionpolicy.go` (create if M6 Task 4 left it, otherwise extend same file); never create a second schema or duplicate field names (Task 1, Tasks 4-8) | `TestAPTManifestsExtendM6Baseline`, `TestActionPolicyForManifest*`, manifest catalog validates all manifests with exact canonical image refs |
| Builder registry `internal/toolcatalog/registry.go` (`RegisterArgBuilder`, `BuildArgs`) + `internal/toolcatalog/args_apt.go` | U2 edits `args_apt.go` in place and registers builders via existing `RegisterArgBuilder`; no separate `apt_args.go` or `args.go` fork (Tasks 4-8) | Duplicate registration rejected; `BuildArgs` resolves each APT manifest via registry; exact argv tests |
| Parser registry `internal/toolexec/registry.go` (`RegisterParser`, `ParseToolOutput`, `ParseToolOutputFiles(tool string, files []CollectedFile) (any, error)`) + `internal/toolexec/parsers_apt.go` | U2 edits `parsers_apt.go` in place, registers stdout and collected-file parsers via existing registry; new helper files hold shared logic only; no separate parser registry (Tasks 4-8) | Registry dispatch tests for stdout and files (`bloodhound`, `certipy`, `impacket` spns file); malformed/oversize/secret redaction fixtures |
| Canonical APT image `pwnix-tools-apt:local` (`docker/apt-tools.Dockerfile`, `internal/sandbox/apttools.go`, generic `RegisterToolImage` in `internal/sandbox/toolimages.go`); other canonical images `pwnix-tools-web2:local`, `pwnix-tools-browser:local`, `pwnix-oast:local`, `pwnix-data:local` | U2 extends the same Dockerfile/embedded constant/`apttools.go` and registers updated spec via M6 `RegisterToolImage`; adds U2 helper scripts as repo files embedded in `internal/sandbox/apthelpers.go`; uses `pwnix-data:local` DataInputs (`users-small`, `passwords-small`) for wordlists; removes planned conflicting APT image names, duplicate Dockerfiles, and separate requirements file (Task 3, Tasks 4-8) | Embedded Dockerfile/helpers equal repo files; base digest pinned; test asserts only canonical images referenced and no conflicting image names |
| M6 APT manifests `internal/toolcatalog/manifests/{nmap_scan,netexec_action,impacket_action,bloodhound_collect,certipy_action,kerbrute_enum}.json` (evil_winrm_exec omitted/fail-closed per Task 8 amendment) | U2 edits these same files in place (no duplicate names) with reconciled superset schemas/action enums recorded in Tasks 4-8; adds only new `winrm_powershell.json`; validates `action_classes` keys against schema `action` enum or `_default` (Task 1) | `TestAPTManifestActionClasses*` incl `_default` for action-less tools; each task's schema/argv/parser tests run against edited M6 manifest same-name |
| M6 credential placeholders: `CredentialResolver` (`ResolveCredential(ctx, engagementID, credentialRef) (CredentialMaterial, error)`), `CredentialMaterial{User, Domain, Password, NTHash string; Files map[string][]byte}`, allowlisted placeholders, `ErrCredentialUnavailable`, executor runtime-only substitution + redaction, transient staged credential files mode 0400 uid/gid 65532 | U2 implements vault-backed resolver in `internal/credinject` and wires via `toolexec.Executor`/`cmd/pwnixw`; extends `ToolRunSpec` with `CredentialFiles map[string][]byte` staged 0400 uid/gid 65532 via M6 archive helper; drops legacy credential field naming everywhere; hash-only fail-closed; optional secondary refs `key_credential_ref`, `cert_password_credential_ref`; `secret_uses` uses U1 columns only; adds `vault.Redactor.Clone()` in `internal/vault/redactor.go` (Task 2) | `TestCredentialInjectionNeverLeaksPlaintext`, `TestHashOnlyCredentialFailsClosedForPasswordBuilder`, `TestSecretUseUsesU1Columns`, mode/uid fake-dind tar tests |
| M6 `internal/engine/internal_tools.go` shared internal-tool registry + extensible `InternalToolSpec{Name, Roles, Schema, Validate, Sanitize, PolicyMeta, ApprovalHash, Execute}` and canonical approval hash; U1 shared approvals (`approval.Service.Request/Decide/Consume`, `POST /api/v1/approvals`, atomic single-use `consumed_at`/`consumed_ref`) | U2 uses U1 `approval.Service`/API/hash (no duplicate tables/routes/kinds); Task 11 registers `run_playbook` via M6 `RegisterInternalTool` with `Roles: ["supervisor"]` and delegates to `StartPlaybookRun`; canonical hash extended from U1 `internal/approval/approval_hash.go` (`ComputeInvocationHash` additive export) binding resolved action policy + args + image digest + network mode + L3 policy summary + credential/account scope + service/action refs (Task 1, Task 11) | Approval request->approve->consume->replay rejected; hash invalidates on args/action/credential/L3/image change; internal registry test both `payload_lookup` and `run_playbook` |
| M6 `internal/rtnet` baseline (`RatePolicy{PacketsPerSecond, PacketBurst, ConnectionsPerMinute, ConnectionBurst, MaxConcurrent, DNSQueriesPerMinute, DNSBurst}`, `PolicySnapshot`/`EngagementNetPolicy`/`AllowRule`, `ValidateSnapshot`, `GenerateNftables`, `AdminHandler` `/admin/health`+`/admin/policy`+`/admin/audit` bearer auth, `NewAdminHandler(token,current,apply,AdminOptions)`, `NewDNSServer(current,resolver,now)`, `Applier`, `rtnet_audit_cursors` persistent cursor, `sandbox.EnsureNet` returning `sandbox.GuardEndpoint`, `internal/rtnet/client.go` single `AdminClient`) | U2 uses M6 types/defaults via neutral `internal/l3policy.EffectiveL3Rate` (no `domain -> rtnet` import); adds per-(engagement,segment) segment policy map/merge to `rtnet` snapshot/admin/client (`PushSegmentPolicy`) and `sandbox.Manager.EnsureL3Network(ctx, st, engagementID, segmentID)` returning `L3NetworkInfo{Name,GatewayIP,DNSIP,SegmentID,SegmentCIDR}`; reuses U1 `rtnet.AdminClient` (`NewAdminClient(baseURL, token, *http.Client)`, `Health`, `PushPolicy`, `AuditSince`, plus U2 `PushSegmentPolicy` in same file); reuses persistent audit cursor/table and `l3_audit_read_failed` fail behavior; never creates `internal/rtnet/adminclient.go` (Task 9) | Snapshot/push tests use M6 rate field names and defaults (`ConnectionsPerMinute=60`, `ConnectionBurst=10`, `MaxConcurrent=2`, packet defaults `100/200`, DNS `60/10`); concurrent independent segments preserve other engagements/segments; audit cursor restart/concurrent/failure tests |
| M7 phase-3/cloud baseline (`internal/labrunner`, `internal/labservice`, `internal/cloudbroker`, `internal/cloudtools`, `internal/phase3tools`, manifests `metasploit_run`, `atomic_run`, `rubeus_action`, `mimikatz_action`, canonical images `pwnix-cloud-tools:local`, `pwnix-cloud-scoutsuite:local`, `pwnix-lab-tools:local`, `pwnix-lab-wine:local`, service images) | U2 does NOT create, rename, or duplicate M7/M7-U3 artifacts; Windows-native (Rubeus/Mimikatz/SharpHound) and cloud broker reconciliation are U3-owned. U2 only prepares QEMU Windows host preflight (`scripts/pwnix-lab-windows.sh`) and WinRM/PowerShell transport (`winrm_powershell`; evil-winrm 4.1 has no non-interactive `-x`/`--exec` so evil_winrm_exec is omitted/fail-closed per Task 8 amendment) using the canonical `pwnix-tools-apt:local` image; U2/Risks notes point to U3 binding contract | `TestNoM7ArtifactsDuplicatedByU2` (manifest names/catalog list), `scripts/pwnix-lab-windows.sh validate` syntax/gating test; docs boundary section |
| M6 `nmap_scan`/`netexec_action`/`impacket_action`/`bloodhound_collect`/`certipy_action`/`kerbrute_enum`/`evil_winrm_exec` authoritative schemas/actions | Reconciled explicit supersets per tool recorded in Tasks 4-8: `nmap_scan` (`_default` recon, ports <=512, scripts <=8 curated, timing/top_ports/max_rate); `netexec_action` actions `enum_shares|enum_users|enum_groups|enum_sessions|enum_pass_pol|enum_computers|enum_instances|auth_check|winrm_exec` protocol compatibility table + credential_ref/auth_kind/command/timeout/threads; `impacket_action` actions `secretsdump|GetNPUsers|GetUserSPNs|smbclient_ls|wmiexec|lookupsid` (psexec/smbexec/atexec/dcomexec excluded, documented) + credential_ref/key_credential_ref/wordlist_id/share/path/command/just_dc/auth_kind/timeout; `bloodhound_collect` (`_default` ad_graph) domain/dc/credential_ref/collection/zip default false; `certipy_action` actions `find|enum_ca|ca|req|auth|account` + fields; `kerbrute_enum` actions `userenum|passwordspray` with users/passwords wordlist fields + rate; `evil_winrm_exec` omitted/fail-closed per Task 8 amendment (no `-x`/`--exec` in pinned 4.1); new `winrm_powershell` (`_default` remote_exec) target/credential_ref/script/timeout | Per-tool schema/argv/allowlist/parser tests; duplicate manifest name test; `_default` vs action enum validation tests; explicit rejection tests for excluded Impacket actions and unsupported NetExec combos |

---

## File Structure

| File | Responsibility |
|---|---|
| `internal/toolcatalog/{catalog.go,validate.go,registry.go,actionpolicy.go,command_policy.go,apt_validate.go,args_apt.go,args.go}` | Unified manifest fields (M6 baseline + U2 `platform`, `requires_capabilities`, `secret_extractors`, `command_fields`), APT validation, `ActionPolicyForManifest`, shared command classifier, builder registration, allowlisted argv builders |
| `internal/toolcatalog/manifests/{nmap_scan,netexec_action,impacket_action,bloodhound_collect,certipy_action,kerbrute_enum,winrm_powershell}.json` (evil_winrm_exec omitted per Task 8 amendment) | Pinned APT manifests: 7 M6 files edited in place + new `winrm_powershell.json` |
| `internal/approval/approval_hash.go` (+ test) | U1-owned canonical approval hash; U2 adds additive `ComputeInvocationHash(kind, payload)` export and binds effective action policy/credential/L3 fields |
| `internal/credinject/{creds.go,material.go}` | Vault-backed M6 `CredentialResolver` adapter, credential material mapping, allowlisted placeholder validation, transient credential files/env, secret-use recording, per-invocation redactor clone |
| `internal/toolexec/{executor.go,credentials.go,parsers_apt.go,apt_secrets.go,gateway.go,command_policy.go,registry.go,parsers.go}` | M6 parser registry + editors, U2 secret extraction/redaction, L3 gateway controller, command classifier alias, executor policy-v2/approval/caps/credential/gateway branches |
| `internal/toolexec/testdata/{nmap.xml,netexec.json,impacket_*.txt,bloodhound.txt,certipy.json,kerbrute.txt,evil_winrm.txt}` + `internal/toolexec/testdata/apt/*` | M6 fixtures edited in place + U2 additions (`winrm_ps.txt`, malicious/injection fixtures) |
| `internal/sandbox/{apttools.go,apthelpers.go,apttools_test.go,toolimages.go,manager.go,l3.go,l3_test.go}` | Extended canonical `pwnix-tools-apt:local` Dockerfile/embedded helpers, `CredentialFiles` tar modes (0400 uid/gid 65532), per-(engagement,segment) L3 network provisioning using `GuardEndpoint` |
| `docker/{apt-tools.Dockerfile,pwnix-winrm-ps.py,pwnix-impacket-smbclient-ls.py,pwnix-kerbrute-run.sh,pwnix-certipy-auth.py}` | Canonical `pwnix-tools-apt:local` image extended in place with pinned helpers (`rt-cred-run`-style wrappers, pywinrm, NSE allowlist) |
| `internal/rtnet/{snapshot.go,nftables.go,admin.go,client.go}` + tests | Additive per-(engagement,segment) `Segments` policy map/merge, `PushSegmentPolicy`, deterministic nftables; M6 types/interfaces preserved |
| `internal/domain/playbook.go`, `internal/domain/attack.go` (extend) | Playbook/playbook run/KB TTP/detection rule/playbook KB domain types |
| `internal/store/migrations/000NN_v2_playbooks.sql`, `internal/store/playbooks.go`, `internal/store/kb_ttp.go`, `internal/store/vault.go` (additive metadata getter) | Playbooks/playbook_runs/kb_ttps/kb_detection_rules + FTS5/triggers/`kb_playbooks` view, CRUD/search/rebuild, metadata-only credential getter if U1 lacks it |
| `internal/playbooks/{schema.go,validate.go,compile.go,catalog.go,service.go,attack_ids.go}`, `catalog/*.json` | Embedded ATT&CK catalog, strict validator (credential-ref params allowed, literal secrets rejected), deterministic compiler (technique nodes + final verification/cleanup node), `Service{Store, Now}` sync/list/get-enabled/run helpers |
| `internal/attack/{recorder.go,hooks.go}` | ATT&CK step recording, detection guidance, single persistence/cleanup recorder API (`RegisterCleanupForPersistence`), invocation mapping table |
| `internal/engine/{playbook_run.go,playbook_node.go,caps.go,experiment_dispatch.go,worker.go,scheduler.go,jobs.go,engine.go,run.go,internal_tools.go}`, `internal/agents/{supervisor.go,planner.go}` | Playbook run creation/job, compiled plan without LLM, node tool allowlist, caps enforcement, shared experiment-kind dispatcher, `agents.SupervisorTools` extensions (`run_playbook`, `get_topology`, `list_findings`, `propose_cleanup`) implemented in `internal/engine/jobs.go`, `run_playbook` registered in M6 internal-tool registry |
| `internal/kb/ttp.go`, `internal/curator/kbpack.go` | KB TTP/detection/playbook search, offline pack ingest/refresh with provenance/license/trust |
| `internal/api/{playbooks.go,attack.go,kb_packs.go,server.go,engagements.go}` | Playbooks/playbook-runs/attack timeline API routes; KB pack ingest/refresh/search routes; authz negative tests |
| `web/app/[locale]/playbooks/page.tsx`, `web/components/{PlaybooksClient.tsx,AttackTimeline.tsx}`, `web/lib/api.ts`, `web/messages/{en,vi}.json`, `web/tests/playbooks.test.mjs`, `web/e2e/playbooks.spec.ts` | Playbooks UI (list/detail/run/status) + attack timeline, EN/VI parity, static export Node tests + Playwright spec |
| `scripts/{pwnix-lab-apt.sh,lab-apt-validate.sh,pwnix-lab-goad.sh,pwnix-lab-windows.sh,lab-apt-smoke.sh}`, `docker/{lab-samba-ad*,lab-apt-member.Dockerfile}`, `compose.yaml` | Samba AD/GOAD/QEMU-Windows validation config + gated smoke + gated lab playbook pass/fail/cleanup suite; `pwnix-lab-windows.sh` shared with U3 |
| `docs/guides/v2-apt-pack-playbooks.md`, `docs/runbooks/apt-lab.md` | Operator/developer guide + lab runbook |
| `internal/playbooks/*_test.go`, `internal/toolexec/apt_*_test.go`, `internal/engine/playbook_*_test.go`, `internal/api/v2_playbooks_test.go`, `internal/api/v2_kb_packs_test.go`, `internal/store/kb_ttp_test.go`, `internal/curator/kbpack_test.go` | Fixtures, schema/compiler/service, curator/FTS, e2e/security/live-gated tests |

---

### Task 1: M6 baseline adaptation + manifest schema extension + APT policy v2/step-up integration

**Files:**
- Modify: `internal/toolcatalog/catalog.go`, `internal/toolcatalog/validate.go`, `internal/toolcatalog/registry.go`, `internal/toolcatalog/args_apt.go`, `internal/toolcatalog/manifests/{nmap_scan,netexec_action,impacket_action,bloodhound_collect,certipy_action,kerbrute_enum}.json` (evil_winrm_exec omitted/fail-closed per Task 8 amendment) (manifest field additions only where needed; schemas finalized in Tasks 4-8), `internal/toolexec/executor.go`, `internal/toolexec/credentials.go`, `internal/engine/internal_tools.go`, `internal/approval/approval_hash.go`
- Create: `internal/toolcatalog/apt_validate.go`, `internal/toolcatalog/actionpolicy.go`, `internal/toolcatalog/command_policy.go`, `internal/policy/tool_v2.go`
- Test: `internal/toolcatalog/apt_catalog_test.go`, `internal/toolcatalog/actionpolicy_test.go`, `internal/toolexec/policy_v2_test.go`, `internal/policy/tool_v2_test.go`, `internal/approval/approval_hash_test.go`

**Interfaces:**
- **Baseline reconciliation checklist (execute first, assert in tests):** read `git log`/current M6 state for exact names; keep M6 manifest field names; edit the 7 M6 manifest files in place and never add duplicate manifest names; register builders via `internal/toolcatalog/registry.go` `RegisterArgBuilder` called from `args_apt.go`; register parsers via `internal/toolexec/registry.go` `RegisterParser`/`ParseToolOutputFiles` called from `parsers_apt.go`; keep canonical images only (`pwnix-tools-apt:local`, `pwnix-tools-web2:local`, `pwnix-tools-browser:local`, `pwnix-oast:local`, `pwnix-data:local`); use M6 `CredentialResolver`/`CredentialMaterial`/allowlisted placeholders; use M6 shared internal-tool registry (`internal/engine/internal_tools.go`) and U1 `approval.Service`/`internal/approval` hash; do not create `internal/rtnet/adminclient.go` or duplicate `rtnet` types; do not create M7 phase3/cloud artifacts.
- `Manifest` U2 additive JSON fields (on top of unified M6 baseline fields): `Platform string` (`"platform"`: `linux|windows`, default `linux`), `RequiresCapabilities []string` (`"requires_capabilities"`: `l3_gateway|winrm|qemu_windows|lab_environment|l2_network`), `SecretExtractors []string` (`"secret_extractors"`: `impacket-secrets|kerberos-hashes`), `CommandFields []string` (`"command_fields"`: schema fields containing remote commands/scripts, used by command classifier override). Unified baseline fields revalidated: `approval_class` non-empty in fixed class set (`recon|auth_check|adcs_abuse|kerberos_abuse|ad_graph|remote_exec|credential_access|credential_dump|persistence|destructive|c2_listener|cloud_read|cloud_write|l2_poisoning|pivot_tunnel`), `action_classes` map[string]string, `lab_profile` empty|`lab-cloud|lab-isolated|lab-windows`, `lab_only` bool, `risk` `low|medium|high|critical` (`critical` requires `requires_approval:true` and step-up approval class), `license`+`license_note` non-empty on every APT manifest and any new manifest, `uses_credentials` requires schema property `credential_ref`, `data_inputs` subset of M6 curated data IDs (`users-small`, `passwords-small`, ...), `gateway_protocols` subset `tcp|udp` non-empty when `network_mode:"gateway"`, `sandbox_limits` bounds (`memory_bytes` 64MiB..4GiB, `nano_cpus` 50_000_000..2_000_000_000, `pids_limit` 32..2048; executor default 256, hard cap 1024 enforced in executor).
- `Validate` APT rules (`apt_validate.go`): `action_classes` required when `pack == "apt"`; action class values in fixed set; when input schema has `action` enum: every `action_classes` key must be in that enum or be `_default`; when schema has no `action` property: only `_default` key is allowed; `_default` required for action-less tools (`nmap_scan`, `bloodhound_collect`, `winrm_powershell`; evil_winrm_exec omitted per Task 8 amendment); when schema has `action` enum, all enum values must have a mapping (or `_default` covers all) and no unknown keys; `platform` default empty->`linux`; capabilities validated; `allowed_roles` restricted to existing `recon|analyst|exploit|verifier` (no new worker roles in U2; `agents.ValidWorkerRole` unchanged); secret extractors validated against registered extractor names.
- `ActionPolicyForManifest` in `internal/toolcatalog/actionpolicy.go`:
  ```go
  type ResolvedActionPolicy struct {
      ActionClass   string
      ApprovalClass string
      Risk          string
      LabProfile    string
      LabOnly       bool
      NetworkMode   string
  }
  func ActionPolicyForManifest(m Manifest, validatedArgs map[string]any) (ResolvedActionPolicy, error)
  ```
  Resolution: validate manifest; determine action key (`validatedArgs["action"]` when schema defines `action`, else `_default`); fail closed if key missing in `action_classes`; `ActionClass = action_classes[key]`; `ApprovalClass`: if `ActionClass` is in default step-up classes (`c2_listener,credential_dump,persistence,destructive,cloud_write,l2_poisoning,pivot_tunnel`) then `ApprovalClass = ActionClass`, else `ApprovalClass = m.ApprovalClass`; if `m.CommandFields` non-empty and `ClassifyCommand` over effective command/script value returns `destructive` or `persistence`, override `ActionClass` and `ApprovalClass` to that class (fail-closed policy escalation); effective `Risk = m.Risk`, `LabProfile = m.LabProfile`, `LabOnly = m.LabOnly`, `NetworkMode = m.NetworkMode`; validate all fields; unknown/malformed values error. Every consumer (`toolexec` policy/approval hash/preview/UI, engine worker) calls this function; no duplicate resolution logic.
- `ClassifyCommand` in `internal/toolcatalog/command_policy.go`: `func ClassifyCommand(s string) string` returns `destructive` for case-insensitive patterns (`format` command, `shutdown`, `reboot`, `restart-computer`, `stop-computer`, `rm -rf`, `remove-item ... -recurse`, `del /`, `reg delete`, `bcdedit`, `vssadmin delete`, `cipher /w`, `clear-disk`, `initialize-disk`), `persistence` for (`schtasks /create`, `sc create`, `reg add ... run`, `new-scheduledtask`, `new-localuser`, `add-localgroupmember`, `crontab`, `authorized_keys`), else `remote_exec`. `internal/toolexec/command_policy.go` exports `func ClassifyCommand(s string) string { return toolcatalog.ClassifyCommand(s) }` for compatibility; tests cover case/whitespace/unicode/control chars.
- `policy.EvaluateToolV2(ctx policy.ToolV2Context) DecisionV2` adapter over U1 `policy.EvaluateV2`: `ToolV2Context` carries `Tool`, `ActionClass`, `ApprovalClass`, `Risk`, `LabProfile`, `LabOnly`, `NetworkMode`, `Engagement`, `Policy`, `TargetHost`, `SegmentID`, `Caps`; builds U1 `ActionContext`; step-up when action class/approval class in `StepUpClassesJSON` (default `c2_listener,credential_dump,persistence,destructive,cloud_write,l2_poisoning,pivot_tunnel`) or risk high/critical; deny out-of-scope/deny rule/malformed policy/`lab_only` outside lab profile; legacy `policy.Evaluate` unchanged for non-`action_classes` manifests (regression test).
- `toolexec.ExecuteRequest` gains `SegmentID string`, `TargetHost string`, `Args map[string]any` (validated) and `Resolved toolcatalog.ResolvedActionPolicy` (computed by executor via `ActionPolicyForManifest`; engine passes `TargetHost`/`SegmentID` from scope/topology). `toolexec.Executor` gains `Vault *vault.Service`, `Redactor *vault.Redactor`, `L3 GatewayController` (Task 9), `CredInjector *credinject.Injector` (Task 2), `Approvals *approval.Service` (U1), `Caps CapChecker` (Task 11 wiring; nil fails closed when v2 path requires), `PolicyV2Enabled func(domain.Engagement, toolcatalog.Manifest) bool` (default `len(manifest.ActionClasses) > 0`).
- **Approval flow (U1 shared, no duplicates):** on step-up, `toolexec` calls U1 `approval.Service.Request` with `ApprovalKind=domain.ApprovalKindToolInvocation` (and `batch`/`phase` only via U1 API), `BlastRadiusJSON` (`{hosts:[target], accounts:[credential principal refs only], actions:1}`), `CleanupPlanJSON` (`{kind:"ephemeral_container",remove:true,revoke_temp_creds:true}`), `ExpiresAt=now+15m`; hash computed by `internal/approval.ComputeInvocationHash(kind, payload)` canonical JSON domain-separated (`"rt-approval-v2\x00"` + deterministic JSON sorted keys, no HTML escaping, SHA-256 hex) binding `ResolvedActionPolicy`, validated args, image ref + image digest, network mode, L3 policy summary when gateway, credential_ref IDs + non-secret status/updated_at, service/action refs; step-up response returns `approval_id`, `approval_hash`, `required_classes` (HTTP 409 from U1 API pattern); retry submits both and executor calls `approval.Service.Consume` atomically (`consumed_at`/`consumed_ref` set once) before container creation; replay/double-consume/expired/tampered hash rejected with U1 sentinels; UI/events/approval preview contain no secret. `internal/approval/approval_hash.go` gains additive `ComputeInvocationHash` export (wrapping existing canonical JSON implementation; no second canonicalization implementation).
- `internal/engine/internal_tools.go` (M6 Task 4) `InternalToolSpec.ApprovalHash` extended to accept canonical payload fields so internal tools and sandbox tools share the same hash helper; existing `payload_lookup`/`interactsh_poll` behavior preserved.

- [ ] **Step 1: Write failing tests**
```go
func tokenDecision(d policy.DecisionV2) string {
    if d.Decision == policy.DecisionStepUp {
        return "step_up"
    }
    return string(d.Decision)
}

func TestAPTManifestActionClassesRequiredAndDefaultKey(t *testing.T) {
    m := toolcatalog.Manifest{Name: "x", Description: "d", Pack: "apt", Class: "active", Image: "pwnix-tools-apt:local", Binary: "/bin/x", ArgvPrefix: []string{"/bin/x"}, InputSchema: json.RawMessage(`{"type":"object","properties":{"action":{"enum":["secretsdump","GetNPUsers"]},"additionalProperties":false}`), Risk: "high", ApprovalClass: "recon", NetworkMode: "gateway", GatewayProtocols: []string{"tcp"}, License: "MIT", LicenseNote: "test", OutputParser: "x", AllowedRoles: []string{"exploit"}, TimeoutMaxS: 60, MaxOutputBytes: 1024, Version: "1", SandboxLimits: &toolcatalog.SandboxLimits{PidsLimit: 256}}
    require.ErrorContains(t, toolcatalog.Validate(m), "action_classes")
    m.ActionClasses = map[string]string{"secretsdump": "credential_dump", "GetNPUsers": "kerberos_abuse"}
    require.NoError(t, toolcatalog.Validate(m))
    m.ActionClasses = map[string]string{"secretsdump": "credential_dump", "bogus": "recon"}
    require.Error(t, toolcatalog.Validate(m))

    actionless := m
    actionless.Name = "y"
    actionless.InputSchema = json.RawMessage(`{"type":"object","properties":{"targets":{"type":"array","minItems":1}},"additionalProperties":false}`)
    actionless.ActionClasses = map[string]string{"_default": "recon"}
    require.NoError(t, toolcatalog.Validate(actionless))
    actionless.ActionClasses = map[string]string{"scan": "recon"}
    require.ErrorContains(t, toolcatalog.Validate(actionless), "action_classes")
}

func TestPolicyV2StepUpForCredentialDump(t *testing.T) {
    eng := domain.Engagement{Status: domain.EngagementActive, Profile: domain.ProfileAPTInternal, Environment: domain.EnvironmentLab}
    pol := domain.EngagementPolicy{ApprovalMode: domain.ApprovalModeRiskBased, StepUpClassesJSON: `["credential_dump"]`}
    d := policy.EvaluateToolV2(policy.ToolV2Context{Tool: "impacket_action", ActionClass: "credential_dump", ApprovalClass: "credential_dump", Risk: "high", Engagement: eng, Policy: pol, TargetHost: "10.10.0.5"})
    require.Equal(t, "step_up", tokenDecision(d))
}
```
Add `internal/toolcatalog/actionpolicy_test.go`: command override `ClassifyCommand("Remove-Item -Recurse C:\\Temp")` escalates action class to `destructive`; `ActionPolicyForManifest` rejects unknown action key/missing `_default`; manifest validation rejects missing license/license_note on new manifest, invalid `pids_limit` (<32 or >2048), `uses_credentials:true` without `credential_ref` schema property, missing `gateway_protocols` for gateway mode, `critical` without approval. Add `internal/toolexec/policy_v2_test.go`: manifest with `action_classes` receives server-created pending approval via U1 shared `approval.Service` (`approval_kind=tool_invocation`, blast/cleanup JSON), no execute until approved, retry consumes once, replay rejected; `persistence`/`credential_dump` never auto-allowed in production; approval hash changes when action/args/credential/L3/image changes; existing non-APT manifest follows legacy `policy.Evaluate` (regression). Add `internal/engine/internal_tools_test.go` (modify existing) canonical hash parity with sandbox tool. Add `internal/toolcatalog/apt_catalog_test.go` `TestAPTManifestsExtendM6Baseline`: exact 7 M6 manifest names exist and validate, canonical images only, no duplicate manifest names across catalog, no conflicting APT image name in any manifest.

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/toolcatalog ./internal/policy ./internal/toolexec ./internal/approval -run 'TestAPTManifest|TestPolicyV2StepUp|TestActionPolicy|TestLegacyPolicy|TestComputeInvocationHash|TestAPTManifestsExtend' -count=1` -> FAIL.
- [ ] **Step 3: Implement** manifest additive fields/unified validation in `apt_validate.go`, `ActionPolicyForManifest` in `actionpolicy.go`, `ClassifyCommand` in `command_policy.go` + toolexec alias, `EvaluateToolV2`, `toolexec` v2 decision/approval/hash path using U1 `approval.Service` and `internal/approval.ComputeInvocationHash`, shared internal-tool approval hash extension; keep strict decoding (`DisallowUnknownFields`) and legacy path unchanged; add tests from Step 1.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/toolcatalog ./internal/policy ./internal/toolexec ./internal/approval ./internal/engine -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/toolcatalog internal/policy/tool_v2.go internal/policy/tool_v2_test.go internal/toolexec/executor.go internal/toolexec/credentials.go internal/toolexec/policy_v2_test.go internal/engine/internal_tools.go internal/engine/internal_tools_test.go internal/approval/approval_hash.go internal/approval/approval_hash_test.go && git commit -m "feat(v2-u2): reconcile M6 manifest baseline and add APT policy v2 step-up approvals"`

---

### Task 2: Credential injection (`credential_ref`) from vault via M6 CredentialResolver + secret-use audit + redaction

**Files:**
- Create: `internal/credinject/creds.go`, `internal/credinject/material.go`, `internal/toolexec/apt_secrets.go`
- Modify: `internal/vault/redactor.go`, `internal/vault/redactor_test.go`, `internal/store/vault.go` (additive metadata-only `GetCredential(ctx, id)` if U1 lacks it), `internal/store/v2_vault_test.go`, `internal/toolexec/credentials.go`, `internal/toolexec/executor.go`, `internal/sandbox/manager.go`, `cmd/pwnixw/main.go`
- Test: `internal/credinject/creds_test.go`, `internal/toolexec/apt_creds_test.go`, `internal/sandbox/manager_pack_test.go` (extend credential tar mode test)

**Interfaces:**
- `vault.Redactor` gains `func (r *Redactor) Clone() *Redactor` in `internal/vault/redactor.go`: deep copy under mutex of exact secret set and regexes; nil receiver returns new empty redactor; test in `internal/vault/redactor_test.go` proves clone redacts base secrets, adding secret to clone does not mutate base, thread-safe concurrent use. No per-invocation redactor fork elsewhere.
- `store.GetCredential(ctx context.Context, id string) (domain.Credential, error)` metadata-only getter (no decryption) in `internal/store/vault.go`; U2 adds it additively if U1 only has list/scan helpers, with test `TestGetCredentialMetadataDoesNotDecrypt`. `credinject` uses this for metadata and `vault.Service.Resolve(ctx, credentialID, engagementID)` for secret bytes; never calls a nonexistent vault metadata getter.
- `credinject` implements the M6 `toolexec.CredentialResolver` interface exactly:
  ```go
  type Injector struct {
      Store  *store.Store
      Vault  *vault.Service
      Now    func() time.Time
  }
  // Implements M6 toolexec.CredentialResolver:
  func (i *Injector) ResolveCredential(ctx context.Context, engagementID, credentialRef string) (toolexec.CredentialMaterial, error)
  ```
  Behavior: validate `credentialRef` non-empty ID (no whitespace/control/NUL); load metadata via `Store.GetCredential`; ensure `EngagementID == engagementID`, `Status == active`, not expired (`ValidUntil` zero or in future) else `toolexec.ErrCredentialUnavailable`; decrypt via `Vault.Resolve`; map U1 credential kinds to M6 `CredentialMaterial{User, Domain, Password, NTHash string; Files map[string][]byte}`: `password` -> `Password`; `ntlm_hash` -> `NTHash` (Password empty; hash-only marker); `ccache`/`kerberos_tgt`/`kerberos_tgs` -> `Files["ccache"]`; `keytab` -> `Files["keytab"]`; `certificate` -> `Files["cert.pfx"]`; `aes_key`/`ssh_key`/`api_token`/cloud kinds -> fail closed `ErrCredentialKindUnsupported` for U2 tools unless a builder explicitly supports them (none in U2); never log secret bytes/error bodies containing secrets; errors redacted through `vault.NewRedactor`/existing redactor.
- `credinject.Prepare(ctx context.Context, PrepareInput) (Prepared, error)`:
  ```go
  type PrepareInput struct {
      EngagementID, RunID, NodeID, SessionID, InvocationID, Purpose string
      CredentialRef string
      KeyCredentialRef string
      CertPasswordCredentialRef string
      BaseRedactor *vault.Redactor
  }
  type Prepared struct {
      Material toolexec.CredentialMaterial
      Files map[string][]byte // absolute allowlisted paths under /work/.rt/: cred.json, ccache, keytab, cert.pfx, script/input handled by args not here
      Env map[string]string // KRB5CCNAME=/work/.rt/ccache, PWNIX_CRED_KIND, PWNIX_CRED_USER, PWNIX_CRED_DOMAIN only; no secret values
      Redactor *vault.Redactor
  }
  ```
  - `Files["/work/.rt/cred.json"]` contains only fields needed by wrappers: `kind, user, domain, password, nthash, cert_password` (cert_password resolved from `CertPasswordCredentialRef` when set, must be password kind and belong to same engagement); `Files["/work/.rt/ccache"]` for ccache material; `Files["/work/.rt/keytab"]`; `Files["/work/.rt/cert.pfx"]` for certificate; all staged via `ToolRunSpec.CredentialFiles` (new field in `internal/sandbox/manager.go`) with tar header `Uid=65532`, `Gid=65532`, mode `0400` for all credential files; work volume owned by 65532 -> readable by tool user; container ephemeral -> removed with container. Do not use pre-start tmpfs upload.
  - `Redactor = BaseRedactor.Clone()` then `AddSecret`/`AddSecretBytes` for every resolved secret (password, nthash, ccache/keytab/pfx bytes, cert password, JSON encoding of cred.json); return redactor to executor for stdout/stderr/parsed output/errors/events/artifacts.
  - `RecordUse` call via `vault.Service.RecordUse(domain.SecretUse{CredentialID, EngagementID, RunID, NodeID, SessionID, InvocationID, Purpose: "tool:<name>", UsedAt: i.Now()})`; record one row per resolved credential (primary + any secondary ref) using ONLY U1 `secret_uses` columns; no action ID column and no U2 migration for `secret_uses`.
  - Placeholder contract: builders emit only `{{PWNIX_CRED_USER}}`, `{{PWNIX_CRED_DOMAIN}}`, `{{PWNIX_CRED_PASSWORD}}`, `{{PWNIX_CRED_NTHASH}}`, `{{PWNIX_PROXY_URL}}`; M6 runtime substitution remains in `toolexec/credentials.go`, storing redacted canonical argv only. Executor checks placeholder requirements against material: `{{PWNIX_CRED_PASSWORD}}` with hash-only material fails closed (`credential_unavailable`, reason `password_required_for_hash_only`); `{{PWNIX_CRED_NTHASH}}` with password-only fails closed (`nthash_required_for_password_only`); missing material kind fails closed. Builders never embed credential IDs/secrets as literals; `credential_ref` schema field validated as ID; args/approval/preview contain only `credential_ref` + non-secret principal/domain/kind metadata (no secret).
- `toolexec` changes: after approval consumption and before `RunTool`, if resolved args contain `credential_ref`/`key_credential_ref`/`cert_password_credential_ref` call `Injector.Prepare`; merge `Prepared.Files` into `ToolRunSpec.CredentialFiles`, `Prepared.Env` non-secret env pointers into `ToolRunSpec.Env`, use `Prepared.Material` for M6 placeholder runtime substitution; redact stdout/stderr/parsed output/secret-extraction output/errors with invocation redactor before any persistence (`artifact`, `invocation`, `event`, `approval`, `log`); on resolve/prepare failure mark invocation failed with `credential_unavailable`, append `credential_denied` event (no plaintext), never create container; persist `secret_uses` linked to invocation ID via `vault.Service.RecordUse`; `cmd/pwnixw/main.go` constructs `Injector{Store, Vault, Now}` and passes into `toolexec.Executor`.
- `internal/sandbox/manager.go`: add `ToolRunSpec.CredentialFiles map[string][]byte`; upload each via M6 archive helper with `Uid/Gid=65532` and mode `0400` (path must be under `/work/.rt/` with allowlisted basename, reject `..`/absolute escapes/symlinks); test fake dind tar header bytes/mode/uid/gid and read-only rootfs compatibility.

- [ ] **Step 1: Write failing tests**
```go
func TestCredentialInjectionNeverLeaksPlaintext(t *testing.T) {
    // real store + secrets.Sealer + vault.Service with password "Sup3rSecret!"
    // credinject.Injector + executor + fake sandbox capturing ToolRunSpec:
    // CredentialFiles["/work/.rt/cred.json"] contains secret bytes; Env has only non-secret pointers;
    // stored invocation ArgsJSON/NormalizedArgvJSON/approval preview/events/artifact bytes/DB dump (except encrypted blob)
    // contain NO "Sup3rSecret!"; secret_uses has 1 row with credential_id+invocation_id and all U1 columns populated,
    // no action_id column referenced; invocation redactor redacts stdout containing secret.
}
func TestMissingOrRevokedCredentialFailsClosed(t *testing.T) {
    // unknown/revoked/expired/other-engagement credential_ref/key_credential_ref -> invocation failed,
    // no container created, event credential_denied, no plaintext in errors.
}
func TestHashOnlyCredentialFailsClosedForPasswordBuilder(t *testing.T) {
    // ntlm_hash credential with builder needing {{PWNIX_CRED_PASSWORD}} -> ErrCredentialUnavailable,
    // no container; same credential with auth_kind nthash succeeds through {{PWNIX_CRED_NTHASH}}.
}
```
Also test ccache/keytab/certificate mapping (`Files["/work/.rt/ccache"]`, `Env["KRB5CCNAME"]`, certificate + `cert_password_credential_ref` pair), `vault.Redactor.Clone` isolation, `store.GetCredential` metadata no decrypt, fake-dind tar mode `0400` uid/gid `65532`, approval preview only credential ref + non-secret metadata, `secret_uses` count matches resolved credentials.

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/vault ./internal/credinject ./internal/toolexec ./internal/sandbox -run 'TestCredentialInjection|TestMissingOrRevoked|TestHashOnly|TestCredMaterial|TestRedactorClone|TestGetCredentialMetadata|TestCredentialFilesTar' -count=1` -> FAIL.
- [ ] **Step 3: Implement** `vault.Redactor.Clone`, metadata getter if missing, `credinject` resolver/prepare/material, `CredentialFiles` staging, executor wiring/redaction/secret-use rows/placeholder fail-closed, rtw wiring; keep M6 fake resolver/tests compatible; add tests from Step 1.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/vault ./internal/store ./internal/credinject ./internal/toolexec ./internal/sandbox -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/credinject internal/toolexec/apt_secrets.go internal/toolexec/apt_creds_test.go internal/toolexec/executor.go internal/toolexec/credentials.go internal/vault/redactor.go internal/vault/redactor_test.go internal/store/vault.go internal/store/v2_vault_test.go internal/sandbox/manager.go internal/sandbox/manager_pack_test.go cmd/pwnixw/main.go && git commit -m "feat(v2-u2): inject vault credentials via M6 resolver with secret-use audit"`

---

### Task 3: Extend canonical APT image (`pwnix-tools-apt:local`) for U2 helpers and NSE allowlist

**Files:**
- Modify: `docker/apt-tools.Dockerfile`, `internal/sandbox/apttools.go`, `internal/sandbox/apttools_test.go`, `internal/sandbox/toolimages.go`
- Create: `docker/pwnix-winrm-ps.py`, `docker/pwnix-impacket-smbclient-ls.py`, `docker/pwnix-kerbrute-run.sh`, `docker/pwnix-certipy-auth.py`, `internal/sandbox/apthelpers.go`, `internal/sandbox/apthelpers_test.go`

**Interfaces:**
- Extend M6 `pwnix-tools-apt:local` in place (no alternate APT image names, no separate nmap image Dockerfile, no separate requirements file): keep M6 pinned base digest and M6 pinned tool versions/checksums for nmap, impacket, netexec, bloodhound.py, certipy, kerbrute, evil-winrm; add pinned `pywinrm==<verified-version>` (and required transitive wheels) to M6 pip requirements block with `--require-hashes`; add `docker/pwnix-winrm-ps.py` (pywinrm helper), `docker/pwnix-impacket-smbclient-ls.py` (impacket SMB list-only helper), `docker/pwnix-kerbrute-run.sh` (rate-limited wrapper), `docker/pwnix-certipy-auth.py` (certipy auth wrapper using staged cert.pfx + optional cred.json cert_password; fixed supported `-pfx`/optional `-password`/`-dc-ip`/`-no-save`/`-no-hash`; no ccache/NT-hash collection; sanitized JSON only), copied to `/opt/rt/bin/` mode 0755 root-owned readable/executable by 65532; add `/opt/rt-nse/allowlist.json` with exact IDs `["http-title","http-headers","smb-os-discovery","smb-security-mode","smb2-security-mode","ldap-rootdse","ssl-cert","krb5-enum-users"]` and curated NSE scripts from pinned nmap distribution; curated wordlists come from M6 `pwnix-data:local` data staging (`/work/data/<id>`), not baked into this image; add `/opt/rt/licenses/{impacket,evil-winrm,netexec,certipy,bloodhound,kerbrute,nmap}` copied from pinned upstream licenses during build (build fails if missing).
- Dockerfile build-time smoke checks: `nmap --version`, `python3 -c "import impacket, nxc, certipy, bloodhound, winrm"`, `nxc --version`, `certipy --version`, `certipy auth -h` contains fixed supported `-pfx`, `-password`, `-dc-ip`, `-no-save`, `-no-hash` (build fails otherwise; no `-stdout`/`-json` requirement for auth), `kerbrute version`, `evil-winrm --version`, `test -f /opt/rt-nse/allowlist.json`, `test -x /opt/rt/bin/pwnix-winrm-ps.py`; non-root `USER 65532:65532`; fail build on any error (no `|| true`).
- `internal/sandbox/apthelpers.go`: embedded string constants equal to each `docker/rt-*.py`/`rt-*.sh` file (verified by `apthelpers_test.go` repo-file equality test like M6 `apttools_test.go`); `apttools.go` keeps embedded Dockerfile equal to `docker/apt-tools.Dockerfile`, base digest pinned by `@sha256:<64 hex>`, versions/checksums pinned, canonical `ImageRef: "pwnix-tools-apt:local"` registered via M6 `RegisterToolImage` (if M6 registers in `apttools.go` init, update same spec; no duplicate registration); `toolimages.go` untouched unless registry lookup needed; test asserts no conflicting image names in image registry or manifests.
- Helper script contracts (fixed, no shell interpolation of secrets):
  - `pwnix-winrm-ps.py`: args `--host <ip> --user <user> --password <password> --port 5985 --script-b64 <base64(script)>`; decode/validate script <=4096 bytes/no NUL; connect via `winrm.Session("http://<host>:5985/wsman", auth=(user,password), transport="ntlm")` (or kerberos only if credential kind ccache and env KRB5CCNAME set; U2 builder uses password material -> ntlm; ccache unsupported fail closed), run `run_ps(script, timeout)`, print JSON `{status_code,stdout,stderr,error}`; never prints argv/password; strips CLIXML/ANSI noise; temp files in `/tmp` removed.
  - `pwnix-impacket-smbclient-ls.py`: args `--target <ip> --share <name> --path <safe path> --user <user> --domain <domain> --cred-file /work/.rt/cred.json`; reads password or nthash from cred file; connects with impacket SMBConnection; lists only (`listPath`), rejects `get`/`put`/`delete`; prints JSON `{entries:[{name,is_dir,size}], error}`; never echoes secrets.
  - `pwnix-kerbrute-run.sh`: args `subcommand userenum|passwordspray`, `--domain`, `--dc`, `--rate <1..50>`, `--users <path>`, optional `--passwords <path>`; fixed internally invokes `kerbrute <subcommand> --domain <domain> --dc <dc> --threads 1 --delay <ms>` where `delay_ms = max(20, 1000/rate)`; for passwordspray loops passwords file lines invoking kerbrute passwordspray per password with delay + overall timeout; never accepts arbitrary flags/wordlist paths outside `/work/data/`; stderr/stdout forwarded sanitized.
  - `pwnix-certipy-auth.py`: args `--target <ip> --pfx /work/.rt/cert.pfx --cred-file /work/.rt/cred.json --json`; reads optional cert password from cred file; invokes fixed supported `certipy auth -pfx <pfx> [-password <runtime>] -dc-ip <target> -no-save -no-hash` (verify exact CLI flags during pinned image build smoke; no runtime probing/fallback and no `-stdout`/`-json` requirement for auth because pinned Certipy 5.1.0/4.8.2 auth parsers do not implement them); captures no raw stdout/stderr; never collects `.ccache`/`.pfx`/private keys/NT hashes; prints sanitized JSON `{status, account, error}` only.
- Gated live build test `TestAPTToolImagesBuildLive` skipped unless `PWNIX_APT_IMAGE_LIVE=1`; builds the current embedded Dockerfile under a unique temporary dind tag (canonical `pwnix-tools-apt:local` untouched), runs all smoke/helper `--help` + stub helper behavior checks, records actual versions; honest skip otherwise.

> **Plan Amendment (2026-12-19):** Pinned Certipy 5.1.0 (and 4.8.2) `auth` has no `-stdout`/`-json` parser flags; the existing `-stdout -json` requirements for find/ca/req/account remain unchanged. `pwnix-certipy-auth.py` therefore uses deterministic supported flags `-pfx`, optional `-password`, `-dc-ip`, `-no-save`, `-no-hash`, with build-smoke assertions on those flags and sanitized `{status,account,error}` JSON only (no raw stdout/stderr, NT hash, ccache, PFX or private-key collection; no runtime probing/fallback).

- [ ] **Step 1: Write failing tests** (`internal/sandbox/apthelpers_test.go`, extend `apttools_test.go`)
```go
func TestAPTHelperFilesMatchEmbeddedAndPinnedImage(t *testing.T) {
    // read docker/apt-tools.Dockerfile + 4 helper scripts; assert equal to embedded constants;
    // assert FROM pinned @sha256; assert every sha256 is 64 lowercase hex and no unpinned download;
    // assert ImageRef pwnix-tools-apt:local; assert /opt/rt-nse/allowlist.json IDs exact;
    // assert no conflicting APT image name anywhere in sandbox package or manifest JSON.
}
func TestEnsureToolImageRoutesAPTImage(t *testing.T) {
    // M6 registry lookup returns spec for pwnix-tools-apt:local (Dockerfile contains pwnix-winrm-ps.py);
    // fake dind build once cached; unknown image error.
}
```
Add gated `TestAPTToolImagesBuildLive` (`t.Skip` unless `PWNIX_APT_IMAGE_LIVE=1`) checking helpers executable/import smoke and printing versions.

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/sandbox -run 'TestAPTHelperFiles|TestEnsureToolImageRoutesAPTImage' -count=1` -> FAIL.
- [ ] **Step 3: Implement** Dockerfile extended in place with verified real digests/versions/checksums obtained during build; helper files + embedded constants; update registry spec/checksum; tests from Step 1. If a dependency cannot be pinned/verified on supported arch, fail closed: remove the affected tool/manifest per M6 skip policy and document exact reason in Task 15 docs (never fake hash/version).
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/sandbox -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`; if Docker/dind permits run `PWNIX_APT_IMAGE_LIVE=1 docker compose run --rm gotool go test ./internal/sandbox -run TestAPTToolImagesBuildLive -count=1` and record actual output; otherwise record `SKIP: PWNIX_APT_IMAGE_LIVE not set` in ledger.
- [ ] **Step 5: Commit** `git add docker/apt-tools.Dockerfile docker/pwnix-winrm-ps.py docker/pwnix-impacket-smbclient-ls.py docker/pwnix-kerbrute-run.sh docker/pwnix-certipy-auth.py internal/sandbox/apttools.go internal/sandbox/apttools_test.go internal/sandbox/apthelpers.go internal/sandbox/apthelpers_test.go internal/sandbox/toolimages.go && git commit -m "feat(v2-u2): extend canonical APT image with WinRM and Kerberos helpers"`

---

### Task 4: nmap manifest (M6 file edited in place), argv allowlist, XML parser + fixtures + caps precheck

**Files:**
- Modify (M6 baseline files): `internal/toolcatalog/manifests/nmap_scan.json`, `internal/toolcatalog/args_apt.go`, `internal/toolcatalog/args_apt_test.go`, `internal/toolexec/parsers_apt.go`, `internal/toolexec/parsers_apt_test.go`, `internal/toolexec/testdata/nmap.xml`
- Create: `internal/toolexec/apt_nmap_test.go`, `internal/toolexec/testdata/apt/nmap_edge.xml` (shared parser logic lives in M6 `parsers_apt.go`)

**Interfaces:**
- Authoritative `nmap_scan` schema (superset of M6 baseline, same manifest name): `{targets: string[1..16] each host/IP/CIDR/FQDN validated, ports: optional string validated port list/ranges <=512 chars, service_detect: optional bool, scripts_ids: optional string[] <=8 enum exact allowlist ["http-title","http-headers","smb-os-discovery","smb-security-mode","smb2-security-mode","ldap-rootdse","ssl-cert","krb5-enum-users"], top_ports: optional int 1..1000, timing: optional int 2..4 default 3, max_rate: optional int 1..300}`; strict `additionalProperties:false`; reject leading-dash targets, NUL/control/newlines, shell metacharacters, out-of-range values.
- Metadata: `pack:"apt-internal"`, `class:"apt"`, `image:"pwnix-tools-apt:local"`, `risk:"high"`, `approval_class:"recon"`, `action_classes:{"_default":"recon"}` (schema has no `action` property), `network_mode:"gateway"`, `gateway_protocols:["tcp"]`, `requires_approval:true`, `allowed_roles:["recon","analyst","exploit","verifier"]`, `timeout_max_s:300`, `max_output_bytes:1048576`, `uses_credentials:false`, `requires_capabilities:["l3_gateway"]`, `secret_extractors:[]`, `sandbox_limits:{pids_limit:256,memory_bytes:...,nano_cpus:...}` within bounds, `license:"Nmap Public Source License"`, `license_note:"Internal-only; NPSL; image not redistributed by default; license at /opt/rt/licenses/nmap"`.
- Fixed argv builder (`RegisterArgBuilder("nmap_scan", ...)` in `args_apt.go`): `nmap -n -Pn -sT --reason -T<timing> --max-retries 2 --host-timeout 30s -oX -` + optional `-sV --version-light` (service_detect) + optional `--script <comma-joined scripts_ids>` + optional `-p <ports>` + `--` + targets; `-sS`/raw/SYN/OS/arbitrary NSE/`--script-args`/`-iL`/input/output file always rejected; `-sT` only (connect-mode via gateway; documented container safety). For gateway mode require `ports` non-empty and every port/range covered by explicit authorized scope rule ports; `top_ports` rejected in gateway mode with `ErrGatewayPortsRequired`; FQDN targets resolved only through scope/topology to in-scope IP(s) and need explicit authorized port rule; fail closed if unresolved/out-of-scope.
- Parser `nmap-xml` registered via `RegisterParser`: strict `encoding/xml` (no external entities, bounded 256 hosts/2048 ports, script output <=4KB/script), normalized JSON `{parser:"nmap-xml",hosts:[{address,hostnames,status,ports:[{port,protocol,state,service,product,version,extrainfo,method,scripts:[{id,output}]}],os_matches:[]}],truncated}`; strip control chars/ANSI, redact secrets with executor redactor, raw XML stays untrusted artifact; malformed XML returns `ok=false`.
- Scope/caps: scope precheck rejects out-of-scope target/CIDR before approval/execution (`ErrScopeDenied`); `toolexec.ExecuteRequest`/executor calls U2 `CapChecker` precheck hook (Task 11 wires `policy.CapTracker`: `actions` +1, `hosts` +count unique targets, `accounts` +0) before approval/container; cap error emits `cap_reached` and fails closed.

- [ ] **Step 1: Write failing tests** (`internal/toolexec/apt_nmap_test.go`, extend `args_apt_test.go`/`parsers_apt_test.go`)
```go
func TestBuildNmapArgsAllowlist(t *testing.T) {
    m, ok := toolcatalog.Get("nmap_scan"); require.True(t, ok)
    argv, err := toolcatalog.BuildArgs(m, map[string]any{"targets": []any{"10.10.0.5"}, "ports": "88,389,445,3389", "service_detect": true, "scripts_ids": []any{"ldap-rootdse"}, "timing": 3, "max_rate": 100})
    require.NoError(t, err); require.Contains(t, argv, "-sT"); require.Contains(t, argv, "ldap-rootdse")
    for _, bad := range []map[string]any{
        {"targets": []any{"10.10.0.5"}, "scripts_ids": []any{"evil-script"}},
        {"targets": []any{"10.10.0.5"}, "ports": "-p-; rm -rf /"},
        {"targets": []any{}},
        {"targets": []any{"10.10.0.5"}, "top_ports": 100},
    } { _, err := toolcatalog.BuildArgs(m, bad); require.Error(t, err) }
}
func TestParseNmapXMLFixture(t *testing.T) {
    data, _ := os.ReadFile("testdata/nmap.xml")
    out, ok := toolexec.ParseToolOutput("nmap-xml", data, 64*1024)
    require.True(t, ok); require.Contains(t, out, `"port":445`); require.Contains(t, out, `"product":"Samba"`)
}
```
Also test action-less `_default` validation, out-of-scope target rejected pre-approval, gateway `ports` requirement/domain resolution fail-closed, oversized/control-char fixture sanitized, malformed XML `ok=false`, cap precheck emits `cap_reached` and does not call sandbox, M6 manifest extended in place (no duplicate name/image).

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/toolcatalog ./internal/toolexec -run 'TestBuildNmap|TestParseNmap|TestAPTManifestActionClasses|TestNmap' -count=1` -> FAIL.
- [ ] **Step 3: Implement** edit `nmap_scan.json` in place, builder registered in `args_apt.go`, parser registered in `parsers_apt.go`, fixtures; scope/domain/port precheck + cap precheck hook; no `-sS`; no arbitrary flags. Update M6 `args_apt_test.go`/`parsers_apt_test.go` expectations for the superset schema.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/toolcatalog ./internal/toolexec -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/toolcatalog/manifests/nmap_scan.json internal/toolcatalog/args_apt.go internal/toolcatalog/args_apt_test.go internal/toolexec/parsers_apt.go internal/toolexec/parsers_apt_test.go internal/toolexec/apt_nmap_test.go internal/toolexec/testdata/nmap.xml internal/toolexec/testdata/apt/nmap_edge.xml && git commit -m "feat(v2-u2): extend nmap manifest with allowlisted scan modes and XML parser"`

---

### Task 5: NetExec (`nxc`) manifest (M6 file edited in place), action allowlist, parser + fixtures

> **Plan Amendment (2026-12-19, Task 5 review — pinned NetExec 1.5.1):**
> - Remove `enum_sessions` (SMB `--smb-sessions` is a removed no-op stub in 1.5.1) alongside `enum_instances`; unsupported actions fail closed at schema/BuildArgs, no advertised data-lossy/no-op actions.
> - `targets` schema/builder restricted to exactly 1 target until the live controller supports multi-target; single-target fail-closed enforced on BOTH controller and legacy (`e.L3=nil`) gateway paths. Manifest-scoped `gateway_target_args` (netexec `["targets"]`) replaces global `domain` target extraction so auth domain is not treated as a network target/overgrant.
> - MSSQL `auth_check` supports `auth_kind` password/nthash (`-H` exists); SSH `auth_check` is password-only (nthash rejected).
> - LDAP `enum_groups`/`enum_computers`/`enum_pass_pol` parser must capture pinned 1.5.1 formats (`-Group-` header, `Total records returned`, password policy) into normalized fields (`groups`/`computers`/`password_policy`) with fixtures/tests; `command_output` truncation sets `truncated`.
> - Single-label NetBIOS domain/host names (e.g. `CORP`, `DC01`) accepted consistently by schema/validator; domain maxLength aligned (128). Pwn3d detection parses trailing suffix correctly (SSH `admin/pwned` covered).

**Files:**
- Modify (M6 baseline): `internal/toolcatalog/manifests/netexec_action.json`, `internal/toolcatalog/args_apt.go`, `internal/toolcatalog/args_apt_test.go`, `internal/toolexec/parsers_apt.go`, `internal/toolexec/parsers_apt_test.go`, `internal/toolexec/testdata/netexec.json`
- Create: `internal/toolexec/apt_netexec_test.go`, fixtures `internal/toolexec/testdata/apt/netexec_auth.txt`, `internal/toolexec/testdata/apt/netexec_winrm_exec.txt`

**Interfaces:**
- Authoritative `netexec_action` schema (superset reconciled with M6, same manifest name): `{protocol: enum ["smb","winrm","ldap","mssql","ssh"], targets: string[1..16] host/IP/FQDN validated, action: enum ["enum_shares","enum_users","enum_groups","enum_sessions","enum_pass_pol","enum_computers","enum_instances","auth_check","winrm_exec"], credential_ref: optional string (required for `auth_check`/`winrm_exec`), auth_kind: optional enum ["password","nthash"] default "password", username: optional string <=128, domain: optional string <=128, command: optional string <=2048 (only `winrm_exec`, no NUL/newlines/control), timeout_s: optional int 5..240 default 120, threads: optional int 1..8 default 4}`; strict `additionalProperties:false`.
- Protocol/action compatibility table enforced in builder/validator: `smb` -> enum_shares/enum_users/enum_groups/enum_sessions/enum_pass_pol/enum_computers/enum_instances/auth_check; `ldap` -> enum_users/enum_groups/enum_computers/enum_sessions/auth_check; `winrm` -> auth_check/winrm_exec; `mssql` -> auth_check; `ssh` -> auth_check; unsupported combos rejected; `command` rejected unless action `winrm_exec`; `credential_ref` required for auth_check/winrm_exec; enum actions may omit credential_ref (anonymous/null session) or include it.
- Metadata: `pack:"apt-internal"`, `class:"apt"`, `image:"pwnix-tools-apt:local"`, `risk:"high"`, `approval_class:"recon"`, `action_classes` map every enum action key (`enum_*`: `recon`; `auth_check`: `auth_check`; `winrm_exec`: `remote_exec`), `command_fields:["command"]` (destructive/persistence override via `ActionPolicyForManifest`), `network_mode:"gateway"`, `gateway_protocols:["tcp","udp"]`, `requires_approval:true`, `allowed_roles:["recon","analyst","exploit"]`, `timeout_max_s:240`, `max_output_bytes:2097152`, `uses_credentials:true`, `requires_capabilities:["l3_gateway"]`, `secret_extractors:[]`, `license:"BSD-2-Clause"`, `license_note:"NetExec BSD-2-Clause; internal-only; license at /opt/rt/licenses/netexec"`, `sandbox_limits` within bounds.
- Fixed argv builder via `RegisterArgBuilder`: base `nxc <protocol> <targets...>` with fixed per-action enum flags (`--shares`, `--users`, `--groups`, `--sessions`, `--pass-pol`, `--computers`, `--instances`, or auth check default) + fixed `--timeout` / `--threads` + fixed `--json` output flag; Task 3 pinned image smoky build/lock verifies pinned NetExec supports `--json` for every allowlisted protocol/action (pin a version that supports it; fail build otherwise, no runtime flag fallback); parser `netexec-json` handles JSON and registers `netexec-text` sanitized fallback for malformed/missing JSON records; builder always emits credential placeholders `-u {{PWNIX_CRED_USER}} -d {{PWNIX_CRED_DOMAIN}} -p {{PWNIX_CRED_PASSWORD}}` for `auth_kind=password` or `-H {{PWNIX_CRED_NTHASH}}` for `auth_kind=nthash` (username/domain from args override placeholders only if non-secret or placeholder; never literal password); `winrm_exec` emits `-x <command>` single argv element, no shell interpolation, destructive classifier; rejected flags: `--exec-method`, `-X`, `--put-file`, `--get-file`, `-e`, arbitrary extra flags. Stored/normalized argv redacts placeholders (M6 remains canonical).
- Gateway scope: map protocol to required explicit destination ports (smb 445, ldap 389, winrm 5985, mssql 1433, ssh 22; kerberos not directly required by nxc subcommands); scope rule must explicitly authorize that port for target IP/FQDN-resolved IP or fail closed before approval; domain targets resolve via topology/scope only.
- Parser `netexec-json`/`netexec-text` registered in `parsers_apt.go`: normalize `{parser,protocol,targets,results:[{target,hostname,domain,signing,smbv1,users,shares,auth:{success,username,admin,pwned},command_output}],truncated}`; cap arrays/output (users/shares <=500, command_output <=64KiB), strip ANSI/control chars, redact secrets, raw output artifact untrusted; malformed/unknown output degrades to sanitized bounded snippet.

- [ ] **Step 1: Write failing tests** (`apt_netexec_test.go`, extend `args_apt_test.go`/`parsers_apt_test.go`)
```go
func TestNetExecActionAllowlistAndArgv(t *testing.T) {
    m, ok := toolcatalog.Get("netexec_action"); require.True(t, ok)
    argv, err := toolcatalog.BuildArgs(m, map[string]any{"protocol": "smb", "targets": []any{"10.10.0.5"}, "action": "enum_shares"})
    require.NoError(t, err); require.Contains(t, argv, "smb"); require.Contains(t, argv, "10.10.0.5")
    _, err = toolcatalog.BuildArgs(m, map[string]any{"protocol": "smb", "targets": []any{"10.10.0.5"}, "action": "smb_shell"}); require.Error(t, err)
    _, err = toolcatalog.BuildArgs(m, map[string]any{"protocol": "smb", "targets": []any{"10.10.0.5"}, "action": "enum_shares", "command": "id"}); require.Error(t, err)
    _, err = toolcatalog.BuildArgs(m, map[string]any{"protocol": "smb", "targets": []any{"10.10.0.5"}, "action": "winrm_exec", "credential_ref": "cred-1", "command": "whoami"}); require.Error(t, err)
}
func TestParseNetExecFixtures(t *testing.T) {
    // netexec.json enum shares, netexec_auth.txt auth check, netexec_winrm_exec.txt -> normalized fields; no ANSI; capped; secrets redacted
}
```
Test protocol/action compatibility matrix, auth_kind placeholder selection + hash-only fail-closed, destructive command override via `ActionPolicyForManifest`, gateway ports explicit check, no secrets in stored argv, M6 fixture extension compatibility.

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/toolcatalog ./internal/toolexec -run 'TestNetExec|TestParseNetExec' -count=1` -> FAIL.
- [ ] **Step 3: Implement** edit `netexec_action.json` in place, builder registration, protocol/action table, parser registration, fixtures, tests from Step 1; update M6 tests for authoritative action enum.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/toolcatalog ./internal/toolexec -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/toolcatalog/manifests/netexec_action.json internal/toolcatalog/args_apt.go internal/toolcatalog/args_apt_test.go internal/toolexec/parsers_apt.go internal/toolexec/parsers_apt_test.go internal/toolexec/apt_netexec_test.go internal/toolexec/testdata/netexec.json internal/toolexec/testdata/apt/netexec_auth.txt internal/toolexec/testdata/apt/netexec_winrm_exec.txt && git commit -m "feat(v2-u2): reconcile NetExec manifest with protocol-compatible actions and parser"`

---

### Task 6: Impacket manifest (M6 file edited in place), exact action argv, parser + vault secret extraction

**Files:**
- Modify (M6 baseline): `internal/toolcatalog/manifests/impacket_action.json`, `internal/toolcatalog/args_apt.go`, `internal/toolcatalog/args_apt_test.go`, `internal/toolexec/parsers_apt.go`, `internal/toolexec/parsers_apt_test.go`, `internal/toolexec/testdata/impacket_secretsdump.txt`, `internal/toolexec/testdata/impacket_asrep.txt`, `internal/toolexec/testdata/impacket_kerberoast.txt`
- Create: `internal/toolexec/apt_secrets.go`, `internal/toolexec/apt_impacket_test.go`, fixtures `internal/toolexec/testdata/apt/impacket_smbclient_ls.json`, `internal/toolexec/testdata/apt/impacket_spns.txt`

**Interfaces:**
- Authoritative `impacket_action` schema (superset reconciled with M6, same manifest name; excluded actions `psexec`, `smbexec`, `atexec`, `dcomexec`, `ntlmrelayx` are not in schema and rejected): `{action: enum ["secretsdump","GetNPUsers","GetUserSPNs","smbclient_ls","wmiexec","lookupsid"], target: string host/IP/FQDN validated, domain: optional FQDN <=253, username: optional <=128, credential_ref: optional string (required for secretsdump/GetUserSPNs/smbclient_ls/wmiexec/lookupsid; for GetNPUsers credential_ref or wordlist_id), key_credential_ref: optional string, auth_kind: optional enum ["password","nthash","ccache"] default "password", wordlist_id: optional enum ["users-small"] (GetNPUsers; default users-small), share: optional safe name <=128 default "IPC$" (smbclient_ls), path: optional safe relative path <=512 no `..`/NUL/leading `/` default "" (smbclient_ls), command: optional string 1..2048 no NUL/newlines/control (wmiexec only), just_dc: optional bool default false (secretsdump), timeout_s: optional int 5..300 default 180}`; strict `additionalProperties:false`.
- Metadata: `pack:"apt-internal"`, `class:"apt"`, `image:"pwnix-tools-apt:local"`, `risk:"high"`, `approval_class:"recon"`, `action_classes:{"lookupsid":"recon","GetNPUsers":"kerberos_abuse","GetUserSPNs":"credential_dump","secretsdump":"credential_dump","smbclient_ls":"recon","wmiexec":"remote_exec"}`, `command_fields:["command"]`, `network_mode:"gateway"`, `gateway_protocols:["tcp","udp"]`, `requires_approval:true`, `allowed_roles:["analyst","exploit","verifier"]`, `timeout_max_s:300`, `max_output_bytes:4194304`, `uses_credentials:true`, `requires_capabilities:["l3_gateway"]`, `secret_extractors:["impacket-secrets"]`, `data_inputs:["users-small"]` (GetNPUsers wordlist; schema `wordlist_id` enum `users-small` staged to `/work/data/users-small`), `license:"Other"`, `license_note:"Fortra Impacket upstream license (non-redistributed internal-only; exact LICENSE at /opt/rt/licenses/impacket)"`, `sandbox_limits` within bounds.
- Exact action argv (builder registered in `args_apt.go`; fixed flags only; runtime placeholders only; no shell):
  - `secretsdump`: `impacket-secretsdump` + optional `-just-dc` (when `just_dc:true`) + `-dc-ip <target>` + auth args + target spec. Auth: `auth_kind=password`: target spec `{{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}@<target>`; `auth_kind=nthash`: `-hashes :{{PWNIX_CRED_NTHASH}}` + target spec `{{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}@<target>`; `auth_kind=ccache`: `-k -no-pass` + target spec `{{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}@<target>` (requires ccache file + `KRB5CCNAME`). No `-outputfile` (stdout parsed); no `-exec-methods`, `-sam`, `-ntds` arbitrary paths. Parser reads stdout; extracts hashes/cleartext into vault before artifact redaction.
  - `GetNPUsers`: `impacket-GetNPUsers -dc-ip <target> -no-pass -format json <domain>/ -usersfile /work/data/users-small` (requires `domain`; credential_ref optional only with `auth_kind:"ccache"` using `-k -no-pass`; password/nthash credential_ref rejected for GetNPUsers; credential omitted default no-pass); action extracts AS-REP hashes (`$krb5asrep$...`) to vault.
  - `GetUserSPNs`: `impacket-GetUserSPNs -dc-ip <target> -request -outputfile /work/out/spns.txt <domain>/` + auth args (`-hashes :{{PWNIX_CRED_NTHASH}}` / `-k -no-pass` or positional `{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}` after `<domain>/`); requires `credential_ref` + `domain`; collected col `/work/out/spns.txt` parsed by `ParseToolOutputFiles` and stdout; extracts TGS hashes (`$krb5tgs$...`) to vault.
  - `smbclient_ls`: fixed wrapper `pwnix-impacket-smbclient-ls.py --target <target> --share <share> --path <path> --user {{PWNIX_CRED_USER}} --domain {{PWNIX_CRED_DOMAIN}} --cred-file /work/.rt/cred.json` (list-only; no get/put/delete; share/path validated); wrapper reads password/nthash from cred.json; parser `impacket-smbclient-ls` stdout JSON.
  - `wmiexec`: `impacket-wmiexec` + `-dc-ip <target>` + auth args + target spec + `<command>` as final single argv element (destructive classifier override; no shell); parser `impacket-wmiexec` sanitized bounded output; command required/non-empty.
  - `lookupsid`: `impacket-lookupsid -dc-ip <target>` + auth args + target spec; requires `credential_ref`; read-only RID enumeration parser.
  - Unsupported flags/actions rejected: file read/write (`-sam`, `-ntds`, `-outputfile` user-controlled), `-hashes` literal, `-codec`, `-custom`, arbitrary flags, `psexec`/`smbexec`/`atexec`/`dcomexec`.
- Parser `impacket-secrets` + extractor `impacket-secrets` (in `apt_secrets.go`): parse stdout (and collected file for GetUserSPNs) bounded/sanitized; for each extracted credential call `vault.Service.AddCredential(ctx, vault.AddCredentialInput{EngagementID, Kind: `ntlm_hash` for LM:NT, `kerberos_tgs` for `$krb5tgs$`, and `kerberos_tgt` for `$krb5asrep$` with metadata `{source:"GetNPUsers", hash_type:"asrep"}` (U1 kind enum has no kerberos_asrep; documented mapping asserted by tests), Principal, Domain, Target, ProvenanceInvocationID, ProvenanceArtifactID (raw artifact id), SourceHost, Confidence 0.8, MetadataJSON `{source,action,rid}`, ValidUntil empty, Status active}`; if vault add fails -> fail invocation closed before persisting raw artifact (no plaintext persisted), emit `secret_extraction_failed` (no secret), raw artifact not attached; on success redact all plaintext passwords/hashes from stdout/stderr/parsed output/events before storing artifact/normalized output; `secret_uses` already recorded for input credential; extracted credentials listed masked via vault API.
- Scope/gateway: explicit ports per action: secretsdump/lookupsid/GetNPUsers/GetUserSPNs/smbclient_ls 445 + 88/389/135 as required by action (require scope explicit ports for required ports: secretsdump 445+135; GetUserSPNs 88+389+445; GetNPUsers 88; smbclient_ls 445; lookupsid 445+135; wmiexec 135+445); fail closed if any missing; target/domain scope checked before approval.

- [ ] **Step 1: Write failing tests**
```go
func TestParseImpacketSecretsDumpExtractsAndRedacts(t *testing.T) {
    // executor with fake sandbox returning secretsdump fixture stdout containing "LAB\\alice:1104:aad3...:5f...:::"
    // and cleartext line "* Password: P@ssw0rd123"
    // assert vault has credential(s) with provenance_invocation_id; artifact raw is redacted (no hash/password);
    // event payload and invocation output have no secrets; secret_uses has rows for resolved input credentials
    // and extracted vault credentials carry provenance_invocation_id/artifact_id; vault add failure -> invocation failed, no artifact persisted.
}
func TestImpacketActionAllowlistRejectsUnknown(t *testing.T) {
    // action "psexec"/"shell"/"atexec"; command with "\n"; path "../etc"; literal "-hashes" flag rejected;
    // exact argv for secretsdump password/nthash/ccache, GetNPUsers usersfile, GetUserSPNs spns.txt, smbclient_ls wrapper, wmiexec single command, lookupsid.
}
```
Add parser/extractor fixture tests for all actions incl `ParseToolOutputFiles` spns.txt, redaction/control chars, sensitive data never in DB outside vault encrypted blob, M6 manifest extended in place.

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/toolexec ./internal/toolcatalog -run 'TestParseImpacket|TestImpacket|TestBuildImpacket' -count=1` -> FAIL.
- [ ] **Step 3: Implement** manifest edited in place, exact builders, parsers/extractor registration, vault extraction before artifact persistence, fixtures, tests; update M6 test expectations.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/toolcatalog ./internal/toolexec ./internal/vault -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/toolcatalog/manifests/impacket_action.json internal/toolcatalog/args_apt.go internal/toolcatalog/args_apt_test.go internal/toolexec/parsers_apt.go internal/toolexec/parsers_apt_test.go internal/toolexec/apt_secrets.go internal/toolexec/apt_impacket_test.go internal/toolexec/testdata/impacket_secretsdump.txt internal/toolexec/testdata/impacket_asrep.txt internal/toolexec/testdata/impacket_kerberoast.txt internal/toolexec/testdata/apt/impacket_smbclient_ls.json internal/toolexec/testdata/apt/impacket_spns.txt && git commit -m "feat(v2-u2): reconcile Impacket actions with exact argv and vault secret extraction"`

---

### Task 7: BloodHound.py + Certipy manifests (M6 files edited in place), JSON-only parsers + fixtures

**Files:**
- Modify (M6 baseline): `internal/toolcatalog/manifests/bloodhound_collect.json`, `internal/toolcatalog/manifests/certipy_action.json`, `internal/toolcatalog/args_apt.go`, `internal/toolcatalog/args_apt_test.go`, `internal/toolexec/parsers_apt.go`, `internal/toolexec/parsers_apt_test.go`, `internal/toolexec/testdata/bloodhound.txt`, `internal/toolexec/testdata/certipy.json`
- Create: `internal/toolexec/apt_adcs_graph_test.go`, fixtures `internal/toolexec/testdata/apt/bloodhound.zip.json` (parsed normalized fixture), `internal/toolexec/testdata/apt/certipy_ca.json`, `internal/toolexec/testdata/apt/certipy_auth.json`

**Interfaces:**
- Authoritative `bloodhound_collect` schema (superset reconciled with M6, same manifest name): `{domain: string FQDN <=253 regex, dc: optional string host/IP/FQDN, credential_ref: string required, collection: optional enum ["Default","All","Group","Session","ACL","Trusts","Container","DCOnly"] default "Default", zip: bool default false}`; strict `additionalProperties:false`; no other fields.
- `bloodhound_collect` metadata: `pack:"apt-internal"`, `class:"apt"`, `image:"pwnix-tools-apt:local"`, `risk:"high"`, `approval_class:"ad_graph"`, `action_classes:{"_default":"ad_graph"}` (schema has no `action`), `network_mode:"gateway"`, `gateway_protocols:["tcp","udp"]`, `requires_approval:true`, `allowed_roles:["recon","analyst","exploit"]`, `timeout_max_s:300`, `max_output_bytes:2097152`, `uses_credentials:true`, `requires_capabilities:["l3_gateway"]`, `secret_extractors:[]`, `license:"MIT"`, `license_note:"BloodHound.py MIT; internal-only; license at /opt/rt/licenses/bloodhound"`, `sandbox_limits` within bounds.
- `bloodhound_collect` fixed builder: `bloodhound-python -d <domain> -c <collection> -u {{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}} -p {{PWNIX_CRED_PASSWORD}} --op /work/out/bh` + optional `-dc <dc>` + optional `--zip` only when `zip:true`; password material required (hash-only fails closed); no `-ns`/arbitrary flags. `CollectFiles` includes `/work/out/bh.zip` only when `zip:true` (bounded 4MiB per M6 collected-file cap; zip safely inspected in memory bounded entries/files, no extraction traversal/symlinks/bombs; JSON collector files only, ignore/remove non-JSON; raw zip artifact untrusted bounded and redacted; if zip exceeds cap invocation fails closed with `output_too_large` documented; parser `bloodhound-summary` handles stdout summary and `ParseToolOutputFiles` handles collected JSON/zip summary); defaults `zip:false` avoids zip output. Scope: domain must match scope rule or `dc` in scope; gateway requires explicit scope ports 88,389,445 for resolved DC (fail closed if missing).
- Authoritative `certipy_action` schema (superset reconciled with M6, same manifest name): `{action: enum ["find","enum_ca","ca","req","auth","account"], target: string host/IP/FQDN, domain: optional FQDN <=253, username: optional <=128, credential_ref: string required, auth_kind: optional enum ["password","certificate"] default "password" (password for find/enum_ca/ca/req/account; certificate for auth), ca: optional safe name <=128 (req required), template: optional safe name <=128 (req required), vulnerable_only: optional bool default false (find only), dns: optional DNS name <=253 (req), ip: optional IP (req), upn: optional safe UPN <=253 (req), sid: optional safe SID regex (req/account), timeout_s: optional int 5..300 default 120}`; strict `additionalProperties:false`; `req` requires `template`+`ca`; `auth` requires `auth_kind:"certificate"` and `cert_password_credential_ref` optional (declared in schema, required only when cert metadata requires password; resolver handles).
- `certipy_action` metadata: `pack:"apt-internal"`, `class:"apt"`, `image:"pwnix-tools-apt:local"`, `risk:"high"`, `approval_class:"adcs_abuse"`, `action_classes:{"find":"adcs_abuse","enum_ca":"adcs_abuse","ca":"adcs_abuse","req":"adcs_abuse","auth":"adcs_abuse","account":"adcs_abuse"}`, `network_mode:"gateway"`, `gateway_protocols:["tcp"]`, `requires_approval:true`, `allowed_roles:["recon","analyst","exploit"]`, `timeout_max_s:180`, `max_output_bytes:1048576`, `uses_credentials:true`, `requires_capabilities:["l3_gateway"]`, `secret_extractors:[]`, `license:"MIT"`, `license_note:"Certipy MIT; internal-only; license at /opt/rt/licenses/certipy"`, `sandbox_limits` within bounds.
- `certipy_action` exact argv/JSON-only:
  - `find`: `certipy find -u {{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}} -p {{PWNIX_CRED_PASSWORD}} -target <target> -dc-ip <target> -stdout -json` + optional `-vulnerable` when `vulnerable_only:true`; `enum_ca`: `certipy find -u ... -p ... -target <target> -dc-ip <target> -stdout -json` (same verified `find` flags; parser extracts CA/enrollment-service records; no extra flag); `ca`: `certipy ca -u ... -p ... -target <target> -ca <ca> -stdout -json`; `account`: `certipy account -u ... -p ... -target <target> -stdout -json` (+ `-sid <sid>` if provided); `req`: `certipy req -u ... -p ... -target <target> -ca <ca> -template <template> -stdout -json` + optional `-dns <dns>`/`-ip <ip>`/`-upn <upn>`; `auth`: wrapper `pwnix-certipy-auth.py --target <target> --pfx /work/.rt/cert.pfx --cred-file /work/.rt/cred.json --json` (fixed wrapper contract above) invokes `certipy auth -pfx <pfx> [-password <runtime>] -dc-ip <target> -no-save -no-hash`; it emits sanitized wrapper JSON only (status/account/error; no raw stdout/stderr, NT hash, ccache, PFX or private-key collection). Pinned image build smoke asserts those fixed auth flags; `find`/`ca`/`req`/`account` continue requiring `-stdout -json`, and if the pinned version lacks a required flag the build fails and the image task must pin a verified compatible version (no runtime flag fallback). All password actions require `auth_kind:"password"` material (hash-only fails closed); `auth` requires certificate material `Files["/work/.rt/cert.pfx"]` (fail closed if missing); optional `cert_password_credential_ref` makes `-password` optional.

> **Plan Amendment (2026-12-19):** Pinned Certipy 5.1.0 (and 4.8.2) `auth` has no `-stdout`/`-json` parser flags. `pwnix-certipy-auth.py` uses deterministic supported flags `-pfx`, optional `-password`, `-dc-ip`, `-no-save`, `-no-hash`, asserted by image build smoke; it returns sanitized `{status,account,error}` JSON only and never raw stdout/stderr/NT hash/ccache/PFX/private keys. No runtime probing/fallback. The existing `-stdout -json` requirements for find/ca/req/account are unchanged.
  - **Certipy never stores private keys or ccache:** no `.pfx` generation is persisted; `req` runs with `-stdout -json` and parser keeps only JSON fields (no cert/key PEM/bytes; validator strips/rejects fields named `pfx`, `certificate`, `private_key`, `key`, `password`, `ccache`, base64 blob >4KB via redaction). `auth` invokes the fixed wrapper (`-pfx`, optional `-password`, `-dc-ip`, `-no-save`, `-no-hash`) and collects only sanitized wrapper JSON `{status,account,error}` (no raw stdout/stderr, NT hash, ccache, PFX/private-key paths; no ccache is generated/collected; container is destroyed); documented limitation: follow-up TGT/ccache acquisition uses Impacket/vault hash workflow or U3 Windows/session services. Parser `certipy-json` registered in `parsers_apt.go` for `ParseToolOutput` stdout JSON and `ParseToolOutputFiles` collected JSON (if present; bounded/sanitized JSON only, no pfx/ccache files in `CollectFiles`).
- Scope/gateway: explicit ports: bloodhound 88,389,445 tcp + 88 udp (dc resolved); certipy find/enum_ca/ca/req/account/auth 389+636 tcp (+88 for PKINIT auth 88 tcp/udp); require explicit authorized scope ports; domain must match scope/DC in scope; target in scope.
- Tests: invalid domain/collection/zip wrong type rejected; out-of-scope DC rejected; exact argv for each action; `zip` default false; collected file parser bounded & rejects pfx/ccache paths; secret-free output; M6 manifests edited in place.

> **Plan Amendment (2026-12-19, Task 7 review — pinned CLI reality):** The following supersedes conflicting requirements above after independent review verified the pinned binaries/wrappers:
> - **BloodHound:** `bloodhound_collect` schema `collection` enum is restricted to `["Default","All"]` (default `Default`) because the Task 3 wrapper only supports those; `dc` accepts hostname/FQDN only (pinned BloodHound.py 1.9.0 rejects IPv4 `-dc`); fixed argv MUST use `-op /work/out/bh` (not `--op`) matching `docker/bloodhound-collect.py`. Six unsupported collection values are removed rather than advertised; no fake flag fallback.
> - **Certipy actions:** `certipy_action` schema/action_classes/builder are restricted to supported pinned-5.1.0 actions `find|enum_ca|auth`; `ca`, `req`, `account` are removed (unsupported JSON flags/positional requirements/PFX persistence) and must fail at schema/`BuildArgs` before container creation. `target` is IPv4-only (pinned `-dc-ip` and `pwnix-certipy-auth.py` require IP; hostnames/IPv6 fail closed before container). `find`/`enum_ca` argv MUST use `-json -output /work/out/certipy` (not `-stdout -json`; Certipy 5.1.0 only writes JSON to `<prefix>_Certipy.json`; wrapper rewrites prefix/cwd) and `CollectFiles` returns `/work/out/certipy_Certipy.json` for `find`/`enum_ca`, parsed/sanitized via `ParseToolOutputFiles`; raw unsanitized Certipy JSON must never be persisted as an artifact. `auth` wrapper argv is unchanged. Optional dead `domain`/`username` fields are removed from schema/builder (vault credential placeholders supply identity). `timeout_s` max is 180 matching `timeout_max_s`.
> - **Build smoke:** extend `docker/apt-tools.Dockerfile` build smoke to assert pinned `certipy find -h` exposes `-json` and `-output` (auth fixed flags already checked); fail build if a future pinned version drops required flags, no runtime probing/fallback.
> - **Gateway per-port protocols:** manifests express exact port→protocol mappings (`gateway_port_protocols` + fixed/action-keyed ports) so BloodHound authorizes `88 tcp+udp`, `389 tcp`, `445 tcp` only (no UDP on 389/445) and Certipy `find`/`enum_ca` authorize `389/636 tcp`, `auth` adds `88 tcp+udp` (PKINIT expressible); explicit scope ports still required, fail closed.
> - **Fail-closed collected parsing:** `ErrOutputTooLarge` from collected-file/zip parsing must fail the invocation/record `output_too_large` rather than silently falling back to stdout summary.
> - **Tests:** add contract/integration coverage that would catch wrapper argv mismatches (execute pinned wrapper where the environment supports it, or deterministic contract tests + truthful guarded live test), collected Certipy JSON parsing/sanitization, zip duplicate-entry rejection, and output_too_large fail-closed behavior.

- [ ] **Step 1: Write failing tests**
```go
func TestCertipyFindParserFixtureAndAllowlist(t *testing.T) {
    m, ok := toolcatalog.Get("certipy_action"); require.True(t, ok)
    _, err := toolcatalog.BuildArgs(m, map[string]any{"action": "find", "target": "10.10.0.5", "credential_ref": "cred-1"})
    require.NoError(t, err)
    _, err = toolcatalog.BuildArgs(m, map[string]any{"action": "forge", "target": "10.10.0.5", "credential_ref": "cred-1"}); require.Error(t, err)
    out, ok := toolexec.ParseToolOutput("certipy-json", mustRead("testdata/certipy.json"), 64*1024)
    require.True(t, ok); require.Contains(t, out, "ESC")
}
func TestBloodHoundManifestRequiresDomainAndScopedDC(t *testing.T) {
    // invalid domain, collection outside enum, zip default false -> argv omits --zip, zip true -> argv contains --zip,
    // out-of-scope DC rejected; password-only material enforced.
}
```
Add tests for Certipy `req`/`auth` keep-only-JSON no pfx/ccache in outputs/artifacts, `auth` wrapper fixed argv, `ParseToolOutputFiles` fixture, control chars/redaction, gateway port fail-closed, exact bloodhound argv.

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/toolcatalog ./internal/toolexec -run 'TestCertipy|TestBloodHound|TestParseCertipy|TestParseBloodHound' -count=1` -> FAIL.
- [ ] **Step 3: Implement** edit both manifests in place, builders, parsers via registries, fixtures, tests; update M6 tests for authoritative schemas/actions.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/toolcatalog ./internal/toolexec -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/toolcatalog/manifests/bloodhound_collect.json internal/toolcatalog/manifests/certipy_action.json internal/toolcatalog/args_apt.go internal/toolcatalog/args_apt_test.go internal/toolexec/parsers_apt.go internal/toolexec/parsers_apt_test.go internal/toolexec/apt_adcs_graph_test.go internal/toolexec/testdata/bloodhound.txt internal/toolexec/testdata/certipy.json internal/toolexec/testdata/apt/bloodhound.zip.json internal/toolexec/testdata/apt/certipy_ca.json internal/toolexec/testdata/apt/certipy_auth.json && git commit -m "feat(v2-u2): reconcile BloodHound.py and Certipy manifests with JSON-only parsers"`

---

### Task 8: Kerbrute + evil-winrm + WinRM/PowerShell manifests, parsers + fixtures + classifier

**Files:**
- Modify (M6 baseline): `internal/toolcatalog/manifests/kerbrute_enum.json`, `internal/toolcatalog/manifests/evil_winrm_exec.json`, `internal/toolcatalog/args_apt.go`, `internal/toolcatalog/args_apt_test.go`, `internal/toolexec/parsers_apt.go`, `internal/toolexec/parsers_apt_test.go`, `internal/toolexec/testdata/kerbrute.txt`, `internal/toolexec/testdata/evil_winrm.txt`
- Create: `internal/toolcatalog/manifests/winrm_powershell.json`, `internal/toolexec/command_policy.go`, `internal/toolexec/apt_winrm_test.go`, fixtures `internal/toolexec/testdata/apt/kerbrute_spray.txt`, `internal/toolexec/testdata/apt/winrm_ps.txt`

**Interfaces:**
- Authoritative `kerbrute_enum` schema (superset reconciled with M6, same manifest name): `{action: enum ["userenum","passwordspray"], domain: FQDN <=253 regex, dc: optional host/IP/FQDN, wordlist_id: optional enum ["users-small","passwords-small"] (legacy M6 field: userenum accepts users-small only; passwordspray accepts passwords-small only as legacy alias for passwords_wordlist_id), users_wordlist_id: optional enum ["users-small"], passwords_wordlist_id: optional enum ["passwords-small"], rate: optional int 1..50 default 2, timeout_s: optional int 10..600 default 300}`; strict `additionalProperties:false`; builder invariant: `userenum` requires effective users wordlist (`users_wordlist_id` or `wordlist_id:"users-small"`, default `users-small`), rejects `passwords_wordlist_id`/`passwords-small`; `passwordspray` requires BOTH `users_wordlist_id:"users-small"` (or `wordlist_id:"users-small"`) AND `passwords_wordlist_id:"passwords-small"` (or `wordlist_id:"passwords-small"`), no `credential_ref` (no secrets in Kerbrute; spray loops curated passwords list via `pwnix-kerbrute-run.sh`).
- `kerbrute_enum` metadata: `pack:"apt-internal"`, `class:"apt"`, `image:"pwnix-tools-apt:local"`, `risk:"high"`, `approval_class:"kerberos_abuse"`, `action_classes:{"userenum":"kerberos_abuse","passwordspray":"credential_access"}`, `network_mode:"gateway"`, `gateway_protocols:["tcp","udp"]`, `requires_approval:true`, `allowed_roles:["recon","analyst","exploit"]`, `timeout_max_s:600`, `max_output_bytes:1048576`, `uses_credentials:false`, `requires_capabilities:["l3_gateway"]`, `secret_extractors:[]`, `data_inputs:["users-small","passwords-small"]`, `license:"Apache-2.0"`, `license_note:"Kerbrute Apache-2.0; internal-only; license at /opt/rt/licenses/kerbrute"`, `sandbox_limits` within bounds. Fixed argv via wrapper: `pwnix-kerbrute-run.sh userenum --domain <domain> --dc <dc> --rate <rate> --users /work/data/users-small` or `pwnix-kerbrute-run.sh passwordspray --domain <domain> --dc <dc> --rate <rate> --users /work/data/users-small --passwords /work/data/passwords-small`; wordlist paths fixed from staged M6 DataInputs (never path from args); wrapper enforces `--threads 1 --delay` from rate. Scope gateway requires explicit port 88 tcp+udp for resolved DC; domain/DC scope validated.
- Parser `kerbrute-text`: extract valid/invalid users, passwordspray hits (`VALID LOGIN`), errors; cap lines 2000, strip ANSI/control, redact secrets (password hits never echo password), malformed degrades to sanitized snippet.
- Authoritative `evil_winrm_exec` schema (superset reconciled with M6, same manifest name): `{target: string host/IP/FQDN, credential_ref: string required, command: string 1..2048 no NUL/newlines/control, timeout_s: optional int 5..300 default 120}`; strict `additionalProperties:false`; no `action` property (uses `_default`).
- `evil_winrm_exec` metadata: `pack:"apt-internal"`, `class:"apt"`, `image:"pwnix-tools-apt:local"`, `risk:"high"`, `approval_class:"remote_exec"`, `action_classes:{"_default":"remote_exec"}`, `command_fields:["command"]`, `network_mode:"gateway"`, `gateway_protocols:["tcp"]`, `requires_approval:true`, `allowed_roles:["exploit","verifier"]`, `timeout_max_s:300`, `max_output_bytes:1048576`, `uses_credentials:true`, `requires_capabilities:["l3_gateway"]`, `secret_extractors:[]`, `license:"LGPL-3.0"`, `license_note:"evil-winrm LGPL-3.0; internal-only, not redistributed; license at /opt/rt/licenses/evil-winrm"`, `sandbox_limits` within bounds. Exact argv: `evil-winrm -i <target> -u {{PWNIX_CRED_USER}} -p {{PWNIX_CRED_PASSWORD}} -x <command>`; `-u` is fixed username flag (allowed), forbidden flags/tokens: `-c`, `-s`, `-e`, `-r`, `-k`, interactive mode, commands containing `upload` or `download` word tokens rejected case-insensitively by the command validator (exec tools); command single argv element; password material only (hash-only fails closed); parser `evil-winrm-text` strips ANSI/prompt noise, extracts command output/exit/errors, bounded/redacted. Gateway explicit port 5985 tcp (WinRM HTTP; no 5986 unless HTTPS explicitly enabled—not supported in U2).
- New `winrm_powershell` (U2-only manifest, action-less): schema `{target: string host/IP/FQDN, credential_ref: string required, script: string 1..4096 no NUL, timeout_s: optional int 5..300 default 120}`; strict `additionalProperties:false`; metadata `pack:"apt-internal"`, `class:"apt"`, `image:"pwnix-tools-apt:local"`, `risk:"high"`, `approval_class:"remote_exec"`, `action_classes:{"_default":"remote_exec"}`, `command_fields:["script"]`, `network_mode:"gateway"`, `gateway_protocols:["tcp"]`, `requires_approval:true`, `allowed_roles:["recon","analyst","exploit","verifier"]`, `timeout_max_s:300`, `max_output_bytes:1048576`, `uses_credentials:true`, `requires_capabilities:["l3_gateway"]`, `secret_extractors:[]`, `license:"MIT"`, `license_note:"pywinrm MIT + RT wrapper; internal-only; license at /opt/rt/licenses"`, `sandbox_limits` within bounds. Exact argv builder: `pwnix-winrm-ps.py --host <target> --user {{PWNIX_CRED_USER}} --password {{PWNIX_CRED_PASSWORD}} --port 5985 --script-b64 <base64(script)>`; only fixed flags, base64 computed by builder from validated script, no shell; wrapper contract fixed in Task 3; password material only (hash-only fails closed); parser `winrm-ps` parses JSON `{status_code,stdout,stderr,error}` from wrapper stdout, strips ANSI/CLIXML, bounded/redacted. Gateway explicit port 5985 tcp.
- `ClassifyCommand`: `internal/toolexec/command_policy.go` exports alias to `toolcatalog.ClassifyCommand`; destructive/persistence classes drive `ActionPolicyForManifest` step-up override (approval required; production denial via policy fallback); tests for `Remove-Item -Recurse`, `schtasks /create`, `whoami`, case/whitespace.
- Scope/auth: targets resolved/in-scope; credentials required; no secret in stored argv/artifact/events.

- [ ] **Step 1: Write failing tests**
```go
func TestKerbruteArgvAndWordlistAllowlist(t *testing.T) {
    m, ok := toolcatalog.Get("kerbrute_enum"); require.True(t, ok)
    argv, err := toolcatalog.BuildArgs(m, map[string]any{"action": "userenum", "domain": "lab.rt", "dc": "10.10.0.10", "wordlist_id": "users-small"})
    require.NoError(t, err); require.Contains(t, argv, "/work/data/users-small")
    _, err = toolcatalog.BuildArgs(m, map[string]any{"action": "userenum", "domain": "lab.rt", "dc": "10.10.0.10", "wordlist_id": "../../etc/passwd"}); require.Error(t, err)
    _, err = toolcatalog.BuildArgs(m, map[string]any{"action": "passwordspray", "domain": "lab.rt", "dc": "10.10.0.10", "users_wordlist_id": "users-small"}); require.Error(t, err)
}
func TestClassifyCommandDestructiveAndPersistence(t *testing.T) {
    require.Equal(t, "destructive", toolexec.ClassifyCommand("Remove-Item -Recurse C:\\Temp"))
    require.Equal(t, "persistence", toolexec.ClassifyCommand("schtasks /create /tn x /tr cmd.exe"))
    require.Equal(t, "remote_exec", toolexec.ClassifyCommand("whoami"))
}
func TestWinRMExecRequiresCredsAndScriptSize(t *testing.T) {
    // missing credential_ref, command >2048, NUL rejected; winrm_powershell script >4096/NUL rejected;
    // evil-winrm exact argv; winrm_powershell exact wrapper argv; hash-only credential fails closed;
    // upload/download command rejected; gateway port 5985 explicit check.
}
```
Add parser fixture tests for kerbrute, evil_winrm, winrm_ps with ANSI/control/oversize/redaction; action-less `_default` validation for evil/winrm manifests; destructive override test through `ActionPolicyForManifest`; exact passwordspray argv.

> **Plan Amendment (2026-12-19, Task 8 review + pinned evil-winrm reality):**
> - **evil-winrm 4.1 has no `-x`/`--exec`:** upstream v4.1 OptionParser has no non-interactive command flag; the Task 8 implementation correctly **omits** `evil_winrm_exec.json` (fail-closed), keeps `APTSkippedManifests` reason pointing to `winrm_powershell`, and retains `evil-winrm-text` as contract-only parser. This supersedes all above/Baseline references that edit `evil_winrm_exec.json` or require its `-x` argv. `winrm_powershell` is the only supported non-interactive WinRM transport; update docs/guides tool-packs/l3-gateway and attack-coverage addendum references accordingly (no fabricated `-x` support).
> - **Kerbrute `dc`:** schema/builder make `dc` **required** (Task 3 wrapper requires `--dc` and fails closed without it); update tests/docs.
> - **Kerbrute staging:** manifest `data_inputs:["users-small","passwords-small"]` using Task 6 direct curated dataset-ID staging; default `userenum` (no `wordlist_id`) and `passwordspray` (both lists) must stage/execute; add staging tests. Merge order: Task 6 MUST merge before Task 8 (or add equivalent staging support); never merge Task 8 with broken passwordspray staging.
> - **Required gateway ports:** add required-port resolvers analogous to Task 6 `ImpacketRequiredPorts`: `kerbrute_enum` requires explicit `88` tcp+udp; `winrm_powershell` requires explicit `5985` tcp; missing/wrong-only/extra-port scopes fail closed and effective ports are restricted to the required port set (not every scope port).
> - **WinRM timeout + target:** helper is fixed at 120s, so schema/builder `timeout_s` range is `5..120` default 120 (not 300; no misleading values). Reject IPv6 targets in builder/schema (Task 3 `pwnix-winrm-ps.py HOST_RE` rejects IPv6) with clear fail-closed error.
> - **Metadata/tests/docs:** kerbrute manifest includes explicit `uses_credentials:false` and `secret_extractors:[]`; add 2000-line kerbrute cap test, kerbrute gateway tests, wrapper-source invariant tests for `pwnix-kerbrute-run.sh`/`pwnix-winrm-ps.py`, remove `Info: Loading PS1 scripts` noise from contract-only evil parser; fix stale `docs/guides/tool-packs.md`/`l3-gateway.md` entries listed in review.
> - **Catalog cross-task:** `ad-lateral-movement-lab.json` T1021.006 must use `winrm_powershell` (script) rather than omitted `evil_winrm_exec`.

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/toolcatalog ./internal/toolexec -run 'TestKerbrute|TestClassifyCommand|TestWinRM|TestEvilWinRM|TestWinRMPs' -count=1` -> FAIL.
- [ ] **Step 3: Implement** edit M6 manifests in place, add `winrm_powershell.json`, builders, parsers, classifier alias, fixtures, tests; update M6 test expectations. Ensure Task 3 image helpers match wrapper contracts.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/toolcatalog ./internal/toolexec -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/toolcatalog/manifests/kerbrute_enum.json internal/toolcatalog/manifests/evil_winrm_exec.json internal/toolcatalog/manifests/winrm_powershell.json internal/toolcatalog/args_apt.go internal/toolcatalog/args_apt_test.go internal/toolexec/parsers_apt.go internal/toolexec/parsers_apt_test.go internal/toolexec/command_policy.go internal/toolexec/apt_winrm_test.go internal/toolexec/testdata/kerbrute.txt internal/toolexec/testdata/evil_winrm.txt internal/toolexec/testdata/apt/kerbrute_spray.txt internal/toolexec/testdata/apt/winrm_ps.txt && git commit -m "feat(v2-u2): reconcile Kerbrute and WinRM manifests with bounded parsers"`

---

### Task 9: L3 gateway enforcement on M6 `rtnet` baseline (per-engagement+segment policies, explicit ports, persistent audit cursor)

**Files:**
- Create: `internal/toolexec/gateway.go`, `internal/toolexec/gateway_test.go`, `internal/sandbox/l3.go`, `internal/sandbox/l3_test.go`
- Modify: `internal/rtnet/snapshot.go`, `internal/rtnet/nftables.go`, `internal/rtnet/admin.go`, `internal/rtnet/client.go`, tests `internal/rtnet/*_test.go`, `internal/sandbox/manager.go`, `internal/toolexec/executor.go`, `internal/engine/worker.go` (pass target segment/target host), `cmd/pwnixw/main.go`

**Interfaces:**
- **M6 baseline adaptation (do not redefine M6/U1 contracts):**
  - Use M6 `rtnet.RatePolicy{PacketsPerSecond, PacketBurst, ConnectionsPerMinute, ConnectionBurst, MaxConcurrent, DNSQueriesPerMinute, DNSBurst}` and M6 Task 2 neutral `internal/l3policy.EffectiveL3Rate(settings, policy)` for effective caps; defaults from M6: packet `100 pps / burst 200`, `ConnectionsPerMinute=60`, `ConnectionBurst=10`, `MaxConcurrent=2`, DNS `60 q/min / burst 10`; engagement override 0 inherits global; lowering global clamps engagement (clamp never widen); U2 never computes rates in `domain` and never adds new rate columns.
  - `rtnet.PolicySnapshot` additive extension (M6 baseline fields preserved for compatibility):
    ```go
    type SegmentPolicy struct {
        SegmentID   string
        SegmentName string
        SegmentCIDR string
        Allow       []AllowRule
        Exclude     []string
        DNSAllow    []string
        Rate        RatePolicy
    }
    type EngagementNetPolicy struct {
        // M6 baseline single-segment fields retained (mirror first/default segment for compatibility)
        SegmentName string; SegmentID string; SegmentCIDR string
        Allow []AllowRule; Exclude []string; DNSAllow []string; Rate RatePolicy
        // U2 additive multi-segment map keyed by segmentID
        Segments map[string]SegmentPolicy
    }
    ```
    `ValidateSnapshot` validates both legacy top-level fields and `Segments` (unique segment IDs/CIDRs per engagement, no duplicate/overlapping CIDRs across engagements/segments, rejects multicast/loopback/unspecified prefixes, valid allow/exclude/DNS rules, every U2-generated allow rule has explicit single port/range and protocol `tcp|udp`; `Port: "any"` still valid for M6 tests but U2 gateway builder never emits it and `ValidateSnapshot` rejects `any` on rules originating from U2 segment push via `PushSegmentPolicy` policy validation). `GenerateNftables` deterministic sorted over all engagements/segments and uses source address prefix matching (`ip saddr <SegmentCIDR>`; never `iifname "<segment>"` per decisions §2); existing M6 snapshot tests updated to source-prefix expectations; `Applier` fail-closed last-good retained.
  - `rtnet.AdminHandler`/HTTP API: `NewAdminHandler(token, current, apply, opts)` signature preserved; add `POST /admin/policy/segment` (bearer auth) accepting `{engagement_id, segment: SegmentPolicy}`: under server mutex, loads current snapshot, validates, replaces ONLY `Engagements[engagementID].Segments[segment.SegmentID]` (preserves all other engagements/segments; mirrors legacy top-level fields if engagement has no legacy segment or this segment matches), bumps version, applies via `apply` (fail-closed: on apply failure retains previous snapshot and returns error), returns `{version}`. `GET /admin/policy` (bearer) returns current snapshot for tests/ops; `/admin/health` unchanged.
  - `rtnet.AdminClient` (U1-owned `internal/rtnet/client.go`, single client, constructor `NewAdminClient(baseURL, token string, httpClient *http.Client) *AdminClient`): reuse `Health(ctx)` GET `/admin/health`, `PushPolicy(ctx, snapshot) (int64, error)`, `AuditSince(ctx, since int64) ([]AuditEntry, int64, error)`; add `PushSegmentPolicy(ctx context.Context, engagementID string, seg SegmentPolicy) (int64, error)` POST `/admin/policy/segment` with bearer; no `adminclient.go` duplicate; `sandbox.EnsureNet` returns `sandbox.GuardEndpoint` (not a new endpoint type) and U2 reuses `GuardEndpoint.AdminURL`/health.
  - `sandbox.Manager.EnsureL3Network(ctx context.Context, st *store.Store, engagementID, segmentID string) (L3NetworkInfo, error)` (U2 extends M6 per-engagement helper): loads `domain.Segment` via `st.GetSegment(ctx, segmentID)`, validates segment belongs to engagement, CIDR nonempty/valid, not overlapping any dind network pool (checks egress/lab/default/L3 networks); creates/reuses per-(engagement,segment) internal network named deterministically `rt-l3-<eng8>-<seg8>` with labels `rt.engagement=<id>`, `rt.segment=<segmentID>`, `rt.profile=l3`, `com.docker.network.bridge.enable_ip_masquerade=false`; attaches existing M6 `rtnet` container (`EnsureNet(ctx, token) (GuardEndpoint, error)`); returns `L3NetworkInfo{Name, GatewayIP, DNSIP, SegmentID, SegmentCIDR}`; fail closed if segment missing/rtnet unavailable; never publishes host ports; startup path untouched (lazy).
- `toolexec.GatewayController` interface in `gateway.go`:
  ```go
  type GatewayController interface {
      PrepareGateway(ctx context.Context, engagementID, segmentID, targetHost string, argPorts []int, protocols []string) (sandbox.L3NetworkInfo, domain.Segment, error)
      ReleaseGateway(ctx context.Context, engagementID, segmentID string) error
  }
  ```
  Implementation `L3Gateway{Store *store.Store; Sandbox *sandbox.Manager; Client *rtnet.AdminClient; Rates RateResolver; Now func() time.Time; Events EventAppender}`:
  - `PrepareGateway`: load engagement scope rules + segment; build allow rules: scope rules must resolve to IP/CIDR (domain scope rules resolve via topology asset IPs or DNS resolver to in-scope IPs only; unresolvable/domain-only without in-scope IP -> fail closed); every allow rule must have explicit port/range from an authorized scope rule matching `argPorts`/`protocols`; `protocols` from manifest `gateway_protocols` (default tcp only if manifest nonempty; invalid -> fail closed); target host must be in scope; if `argPorts` non-empty every port must be covered by explicit scope allow rule; if `argPorts` empty allow only scope rules with explicit ports; `Exclude` preserved; `DNSAllow` derived from domain/wildcard scope rules; effective rate via `l3policy.EffectiveL3Rate`; `EnsureL3Network`; ensure `rtnet` healthy via shared client `Health`; call `PushSegmentPolicy(ctx, engagementID, SegmentPolicy{...})`; verify returned version >0; append audit event `policy_snapshot_pushed` with `engagement_id, segment_id, version, target_host, ports, protocols, rate` summary (no secrets, no raw policy templates); no `ReleaseGateway` op (gateway long-lived; cleanup orchestrator handles).
  - Executor gateway branch: only for `network_mode:"gateway"` manifests; if capability `l3_gateway` missing or scope/segment missing/rtnet unhealthy/push fails -> fail invocation before container creation with structured error + `gateway_denied` event; call `PrepareGateway`; `RunTool` with `Gateway:true`, `ProxyURL:""` (no proxy env), container attached to returned segment network, `NetworkName=info.Name`; after tool completion drain audit events via `NetAudit.AuditSince(ctx, since)` using M6 persistent `rtnet_audit_cursors` table (cursor loaded/serialized per engagement by M6 implementation; no in-memory cursor added; initial 0; cursor advances transactionally after events appended; restart resumes). Audit read failure fails the invocation with event `l3_audit_read_failed` (artifact kept, approval already consumed); audit entries appended as `network_flow_allowed`/`network_flow_denied` events with bounded summary (no payloads/secrets). Missing audit interface fails closed before container.
  - `cmd/pwnixw/main.go`: construct single `rtnet.AdminClient` with admin token/URL from M6 `GuardEndpoint`; construct `L3Gateway` with store/sandbox/l3policy/store rates; pass into `toolexec.Executor`; if rtnet not healthy only gateway manifests fail closed (non-gateway tools unaffected); worker passes `SegmentID` (from topology/scope resolution) and `TargetHost` in `ExecuteRequest`.

- [ ] **Step 1: Write failing tests** (`internal/rtnet/*_test.go`, `internal/sandbox/l3_test.go`, `internal/toolexec/gateway_test.go`)
```go
func TestGatewaySegmentPushIsolationAndConcurrency(t *testing.T) {
    // httptest admin handler with two engagements x two segments:
    // concurrent PushSegmentPolicy for eng1/segA, eng1/segB, eng2/segA preserves all entries and bumps version;
    // nft output uses ip saddr <SegmentCIDR> (no iifname segment); deterministic.
}
func TestGatewayModePushesSnapshotAndFailsClosed(t *testing.T) {
    // fake rtnet admin recording POST /admin/policy/segment; fake dind recording container create (network attached, no proxy env);
    // nmap_scan -> snapshot contains allow rule target explicit port/proto + effective rate ConnectionsPerMinute=60 ConnectionBurst=10 MaxConcurrent=2;
    // event policy_snapshot_pushed; persistent cursor resume from last_seq; concurrent gateway calls serialized;
    // audit read failure -> invocation failed, event l3_audit_read_failed, artifact retained;
    // rtnet 500 / missing segment / missing explicit port / out-of-scope target / domain unresolved -> denied, no container.
}
```
Also tests: `EnsureL3Network` loads segment via store and rejects cross-engagement segment, overlap, missing rtnet; M6 legacy single-segment snapshot compatibility; `RatePolicy` defaults/clamp; no `domain -> rtnet` import check (go list/test import graph); `PushPolicy` unchanged M6 behavior; approval hash includes L3 policy summary (changes when caps/segment/ports change).

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/rtnet ./internal/sandbox ./internal/toolexec -run 'TestGateway|TestEnsureL3|TestSegmentPush|TestNftables|TestAdminPolicy' -count=1` -> FAIL.
- [ ] **Step 3: Implement** additive rtnet segment snapshot/merge/client/handler, sandbox `EnsureL3Network`/`L3NetworkInfo`, `GatewayController`/`L3Gateway`, executor branch, rtw/worker wiring, tests from Step 1; update M6 nft tests to source-prefix matching.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/rtnet ./internal/sandbox ./internal/toolexec ./internal/engine -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/rtnet internal/sandbox/l3.go internal/sandbox/l3_test.go internal/sandbox/manager.go internal/toolexec/gateway.go internal/toolexec/gateway_test.go internal/toolexec/executor.go internal/engine/worker.go cmd/pwnixw/main.go && git commit -m "feat(v2-u2): enforce per-segment L3 gateway on M6 rtnet baseline"`

---

### Task 10: Playbook domain/store/migration (`000NN_v2_playbooks.sql`), schema/validator/catalog/compiler, `playbooks.Service`

**Files:**
- Create: `internal/domain/playbook.go`, `internal/store/migrations/000NN_v2_playbooks.sql`, `internal/store/playbooks.go`, `internal/store/v2_playbooks_test.go`, `internal/playbooks/schema.go`, `internal/playbooks/validate.go`, `internal/playbooks/compile.go`, `internal/playbooks/catalog.go`, `internal/playbooks/service.go`, `internal/playbooks/attack_ids.go`, `internal/playbooks/service_test.go`, `internal/playbooks/playbook_test.go`, `internal/playbooks/catalog/*.json`
- Modify: `internal/domain/attack.go` (extend detection/TTP types if U1 has them)

**Migration requirements (exact SQL, placeholder renumber per Global Constraints; never edit `00001`-`00006`):**
- File `000NN_v2_playbooks.sql` with `-- +goose Up` exact DDL:
```sql
CREATE TABLE playbooks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  profile TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  spec_json TEXT NOT NULL,
  license TEXT NOT NULL DEFAULT '',
  license_note TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'derived',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  content_hash TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(name, version)
);
CREATE TABLE playbook_runs (
  id TEXT PRIMARY KEY,
  playbook_id TEXT NOT NULL REFERENCES playbooks(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL DEFAULT '',
  engagement_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  params_json TEXT NOT NULL DEFAULT '{}',
  error TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL DEFAULT '',
  ended_at TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_playbook_runs_run ON playbook_runs(run_id);
CREATE INDEX idx_playbook_runs_engagement ON playbook_runs(engagement_id);
CREATE INDEX idx_playbook_runs_playbook ON playbook_runs(playbook_id);
CREATE INDEX idx_playbook_runs_status ON playbook_runs(status);
CREATE TABLE kb_ttps (
  id TEXT PRIMARY KEY,
  technique_id TEXT NOT NULL,
  tactic TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  detection_refs_json TEXT NOT NULL DEFAULT '[]',
  playbook_ids_json TEXT NOT NULL DEFAULT '[]',
  source TEXT NOT NULL DEFAULT '',
  source_url TEXT NOT NULL DEFAULT '',
  source_version TEXT NOT NULL DEFAULT '',
  license TEXT NOT NULL DEFAULT '',
  license_note TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'untrusted',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  content_hash TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(technique_id, platform)
);
CREATE INDEX idx_kb_ttps_technique ON kb_ttps(technique_id);
CREATE INDEX idx_kb_ttps_trust ON kb_ttps(trust);
CREATE INDEX idx_kb_ttps_content_hash ON kb_ttps(content_hash);
CREATE TABLE kb_detection_rules (
  id TEXT PRIMARY KEY,
  technique_id TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT '',
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  content TEXT NOT NULL DEFAULT '',
  source_url TEXT NOT NULL DEFAULT '',
  source_version TEXT NOT NULL DEFAULT '',
  license TEXT NOT NULL DEFAULT '',
  license_note TEXT NOT NULL DEFAULT '',
  trust TEXT NOT NULL DEFAULT 'untrusted',
  provenance_json TEXT NOT NULL DEFAULT '{}',
  content_hash TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_kb_detection_rules_technique ON kb_detection_rules(technique_id);
CREATE INDEX idx_kb_detection_rules_trust ON kb_detection_rules(trust);
CREATE UNIQUE INDEX uq_kb_detection_rules_identity ON kb_detection_rules(technique_id, source, name);
CREATE VIRTUAL TABLE kb_ttps_fts USING fts5(technique_id, name, description, tactic, content='kb_ttps', content_rowid='rowid');
CREATE TRIGGER kb_ttps_ai AFTER INSERT ON kb_ttps BEGIN
  INSERT INTO kb_ttps_fts(rowid, technique_id, name, description, tactic) VALUES (new.rowid, new.technique_id, new.name, new.description, new.tactic);
END;
CREATE TRIGGER kb_ttps_ad AFTER DELETE ON kb_ttps BEGIN
  INSERT INTO kb_ttps_fts(kb_ttps_fts, rowid, technique_id, name, description, tactic) VALUES('delete', old.rowid, old.technique_id, old.name, old.description, old.tactic);
END;
CREATE TRIGGER kb_ttps_au AFTER UPDATE ON kb_ttps BEGIN
  INSERT INTO kb_ttps_fts(kb_ttps_fts, rowid, technique_id, name, description, tactic) VALUES('delete', old.rowid, old.technique_id, old.name, old.description, old.tactic);
  INSERT INTO kb_ttps_fts(rowid, technique_id, name, description, tactic) VALUES (new.rowid, new.technique_id, new.name, new.description, new.tactic);
END;
CREATE VIRTUAL TABLE kb_detection_rules_fts USING fts5(technique_id, name, description, content, content='kb_detection_rules', content_rowid='rowid');
CREATE TRIGGER kb_detection_rules_ai AFTER INSERT ON kb_detection_rules BEGIN
  INSERT INTO kb_detection_rules_fts(rowid, technique_id, name, description, content) VALUES (new.rowid, new.technique_id, new.name, new.description, new.content);
END;
CREATE TRIGGER kb_detection_rules_ad AFTER DELETE ON kb_detection_rules BEGIN
  INSERT INTO kb_detection_rules_fts(kb_detection_rules_fts, rowid, technique_id, name, description, content) VALUES('delete', old.rowid, old.technique_id, old.name, old.description, old.content);
END;
CREATE TRIGGER kb_detection_rules_au AFTER UPDATE ON kb_detection_rules BEGIN
  INSERT INTO kb_detection_rules_fts(kb_detection_rules_fts, rowid, technique_id, name, description, content) VALUES('delete', old.rowid, old.technique_id, old.name, old.description, old.content);
  INSERT INTO kb_detection_rules_fts(rowid, technique_id, name, description, content) VALUES (new.rowid, new.technique_id, new.name, new.description, new.content);
END;
CREATE VIRTUAL TABLE kb_playbooks_fts USING fts5(name, version, profile, description, content='playbooks', content_rowid='rowid');
CREATE TRIGGER playbooks_ai AFTER INSERT ON playbooks BEGIN
  INSERT INTO kb_playbooks_fts(rowid, name, version, profile, description) VALUES (new.rowid, new.name, new.version, new.profile, new.description);
END;
CREATE TRIGGER playbooks_ad AFTER DELETE ON playbooks BEGIN
  INSERT INTO kb_playbooks_fts(kb_playbooks_fts, rowid, name, version, profile, description) VALUES('delete', old.rowid, old.name, old.version, old.profile, old.description);
END;
CREATE TRIGGER playbooks_au AFTER UPDATE ON playbooks BEGIN
  INSERT INTO kb_playbooks_fts(kb_playbooks_fts, rowid, name, version, profile, description) VALUES('delete', old.rowid, old.name, old.version, old.profile, old.description);
  INSERT INTO kb_playbooks_fts(rowid, name, version, profile, description) VALUES (new.rowid, new.name, new.version, new.profile, new.description);
END;
CREATE VIEW kb_playbooks AS
  SELECT id, name, version, profile, description, spec_json, license, license_note, trust, provenance_json, content_hash, enabled, created_at, updated_at
  FROM playbooks;
```
- `-- +goose Down` exact SQL (reverse order):
```sql
DROP VIEW IF EXISTS kb_playbooks;
DROP TRIGGER IF EXISTS playbooks_au;
DROP TRIGGER IF EXISTS playbooks_ad;
DROP TRIGGER IF EXISTS playbooks_ai;
DROP TRIGGER IF EXISTS kb_detection_rules_au;
DROP TRIGGER IF EXISTS kb_detection_rules_ad;
DROP TRIGGER IF EXISTS kb_detection_rules_ai;
DROP TRIGGER IF EXISTS kb_ttps_au;
DROP TRIGGER IF EXISTS kb_ttps_ad;
DROP TRIGGER IF EXISTS kb_ttps_ai;
DROP TABLE IF EXISTS kb_playbooks_fts;
DROP TABLE IF EXISTS kb_detection_rules_fts;
DROP TABLE IF EXISTS kb_ttps_fts;
DROP TABLE IF EXISTS kb_detection_rules;
DROP TABLE IF EXISTS kb_ttps;
DROP TABLE IF EXISTS playbook_runs;
DROP TABLE IF EXISTS playbooks;
```
- Tests `internal/store/v2_playbooks_test.go`: goose Up creates all tables/indexes/triggers/view; FTS insert/update/delete/match/rebuild for all three FTS tables; `kb_playbooks` view mirrors playbooks; goose Down removes all objects; goose Up again succeeds; CRUD round-trips/cascade; no hardcoded migration filename other than reading `000NN_v2_playbooks.sql` from migration dir (test locates file by suffix `_v2_playbooks.sql` to survive renumbering).

- Domain/store: `Playbook{ID, Name, Version, Profile (web|apt|cloud|research), Description, SpecJSON, License, LicenseNote, Trust, ProvenanceJSON, ContentHash, Enabled bool, CreatedAt, UpdatedAt}`, `PlaybookRun{ID, PlaybookID, RunID, EngagementID, Status (pending|running|completed|failed|stopped), ParamsJSON, Error, StartedAt, EndedAt, CreatedAt, UpdatedAt}`, `KB_TTP{ID, TechniqueID, Tactic, Platform, Name, Description, DetectionRefsJSON, PlaybookIDsJSON, Source, SourceURL, SourceVersion, License, LicenseNote, Trust, ProvenanceJSON, ContentHash, CreatedAt, UpdatedAt}`, `DetectionRule{...same provenance/license/trust/content_hash fields}`. Store CRUD: `UpsertPlaybook`, `GetPlaybook`, `GetPlaybookByNameVersion`, `ListPlaybooks(profile string, enabled *bool)`, `SetPlaybookEnabled`, `CreatePlaybookRun`, `GetPlaybookRun`, `ListPlaybookRunsByRun`, `ListPlaybookRunsByEngagement`, `UpdatePlaybookRunStatus`; KB TTP methods in `internal/store/kb_ttp.go` Task 14.
- Playbook spec schema (strict JSON, `DisallowUnknownFields`, validated by `playbooks.ValidateSpec`):
```json
{
  "name": "ad-credential-access-lab",
  "version": "1",
  "profile": "apt",
  "description": "Kerberoasting/AS-REP/DCSync/ADCS lab playbook",
  "params": [
    {"name": "domain", "type": "string", "required": true, "pattern": "^[A-Za-z0-9.-]+$"},
    {"name": "dc_ip", "type": "ip", "required": true},
    {"name": "credential_ref", "type": "credential_ref", "required": true}
  ],
  "techniques": [
    {
      "id": "T1558.003",
      "tactic": "credential-access",
      "name": "Kerberoasting",
      "node_role": "exploit",
      "title": "Kerberoast service accounts",
      "instructions": "Use impacket_action GetUserSPNs against the DC with credential_ref and store returned hashes in the vault.",
      "tool_allowlist": ["impacket_action", "netexec_action"],
      "requires_capabilities": ["l3_gateway"],
      "requires_credentials": ["credential_ref"],
      "preconditions": ["DC reachable in scope via L3 gateway on explicit ports 88,389,445"],
      "inputs": {"target": "{{dc_ip}}", "domain": "{{domain}}", "credential_ref": "{{credential_ref}}"},
      "expected_evidence": ["TGS hash artifact or normalized parser evidence / finding"],
      "risk": "high",
      "approval_hint": "step_up",
      "step_up_classes": ["credential_dump"],
      "cleanup": [{"kind": "persistence", "description": "Remove any created SPN/account fixture and verify cleanup attestation"}],
      "detection": ["Event ID 4769 RC4 service ticket volume"],
      "verification": "Confirm hash captured and added to vault (masked) and artifact redacted"
    }
  ],
  "stop_conditions": ["Engagement finished or cleanup required or cap reached"],
  "cleanup": ["Always run final verification/cleanup node; verify cleanup attestation"],
  "environment": "lab"
}
```
- Validator `playbooks.ValidateSpec(spec)`:
  - unique playbook name/version; non-empty techniques; `profile` in `web|apt|cloud|research`; `environment` required in `lab|production|any`; technique `id` matches `^T\d{4}(\.\d{3}){0,1}$` AND exists in `attack_ids.go` embedded verified map `Technique{ID, Tactic, Name}` (real MITRE ATT&CK Enterprise IDs; no guessed IDs; known real IDs used in catalog: `T1046` Network Service Discovery, `T1087.002` Domain Account, `T1069.002` Domain Groups, `T1482` Domain Trust Discovery, `T1615` Group Policy Discovery, `T1558.003` Kerberoasting, `T1558.004` AS-REP Roasting, `T1003.006` DCSync, `T1649` Steal or Forge Authentication Certificates, `T1021.006` Windows Remote Management, `T1047` Windows Management Instrumentation, `T1059.001` PowerShell, `T1021.002` SMB/Windows Admin Shares, `T1053.005` Scheduled Task, `T1136.001` Local Account, `T1547.001` Registry Run Keys / Startup Folder, `T1110.003` Password Spraying, `T1078` Valid Accounts, `T1018` Remote System Discovery); tactic must equal/contain mapped tactic string; `node_role` in `recon|analyst|exploit|verifier`; `tool_allowlist` non-empty names exist in toolcatalog manifests OR M6 internal-tool registry and `AllowedRoles`/effective role includes `node_role`; capabilities valid (`l3_gateway|lab_environment|l2_network|winrm|qemu_windows|cloud_creds`); `inputs` keys/values: values may be `{{param}}` placeholders referencing declared params, or literal non-secret scalars; reject literal secret values via secret detectors (PEM headers, `sk-`, `AKIA`, case-insensitive `password/passwd/pwd/secret/token` `key=value` patterns, long high-entropy base64/hex >=32 chars) and reject keys matching case-insensitive `password|passwd|secret|token|api_key|api-key|private_key|private-key`; **allow** declared params typed `credential_ref` (`credential_ref`, `key_credential_ref`, `cert_password_credential_ref`, `cloud_account_id`, `cloud_credential_ref`) and inputs referencing them via `{{...}}` placeholders with no literal secret; reject literal values for those keys (must be placeholder); reject undeclared params/unknown placeholders; no `password`-type params; params rendered only in compile; `step_up_classes` valid default set; `risk` in `low|medium|high|critical`; `cleanup` kinds in `persistence|account|file|session|cloud_resource` with description; `detection` non-empty strings ≤512; `verification` non-empty; technique `title`/`instructions` bounded lengths (≤2000); technique count ≤50; `params` count ≤50.
  - Compiler `Compile(spec PlaybookSpec, params map[string]string, playbookID string) (agents.PlanResult, error)`:
    - Validate spec; validate params required/type/pattern/enum; for `credential_ref`/`cloud_*` param types validate ID/account syntax `^[A-Za-z0-9._:-]{1,128}$` (no secret-like values); render `{{param}}` placeholders strictly (unknown key error, no shell, no nested templates, no unescaped `{{`/`}}`); values bounded.
    - Emit one `agents.PlanNode` per technique in array order with deterministic IDs `pb-<playbookID>-t<index>`; fields: `Title: "<technique.ID> <technique.Name>"`; `AgentRole = node_role`; `Instructions`: deterministic trusted metadata block containing ATT&CK ID/tactic/name, playbook name/version/environment, rendered technique instructions, preconditions, expected evidence, verification, detection guidance, cleanup entries, tool allowlist, approval/step-up hint, and the rendered inputs JSON (non-secret except credential_ref IDs); `ToolIntent = copy(tool_allowlist)`; `ExpectedOutput = strings.Join(expected_evidence, "; ")`; `SuccessCriteria = verification`; `DependsOnNodeIDs`: linear dependency on prior technique node ID unless technique has explicit `depends_on` indices validated (`0 <= idx < current index`, no cycles); `Edges` connect dependencies.
    - Always append final verification/cleanup node deterministic ID `pb-<playbookID>-verify-cleanup`: `Title: "Verify evidence and cleanup (<spec.Name>)"`, `AgentRole: "verifier"`, `ToolIntent: []string{}`, `DependsOnNodeIDs: [last technique node ID]` (or all cleanups if no technique), `ExpectedOutput: "verification summary and cleanup attestation reference"`, `SuccessCriteria: "All technique evidence/verification recorded; all registered cleanup actions done with attestation; no secret leakage"`, `Instructions`: deterministic checklist over all techniques' verification + cleanup entries + playbook-level cleanup entries + `tools_used` closure; cleanup hooks: each technique cleanup entry and playbook cleanup entry included with kind/description; compiler returns `CompiledPlaybook{Plan, TechniqueContext []map[string]string}` where engine stores per-node `playbook_context_json` (technique id/tactic/cleanup/detection/verification) alongside node input.
    - `playbooks.RecordTechniqueContext(spec, idx)` returns structured context.
  - Catalog files (embedded in `catalog/*.json`, each `spec` validates): `ad-enumeration.json` (T1046 nmap, T1087.002 + T1069.002 NetExec enum, T1482 + T1615 BloodHound), `ad-credential-access.json` (T1558.003 GetUserSPNs, T1558.004 GetNPUsers, T1003.006 secretsdump, T1649 Certipy), `ad-lateral-movement-lab.json` (T1021.006 winrm_powershell; evil_winrm_exec omitted per Task 8 amendment, T1047 wmiexec, T1059.001 winrm_powershell, T1021.002 netexec_action `enum_shares` and impacket_action `smbclient_ls` read-only share access, documented), `ad-persistence-cleanup-lab.json` (`environment:"lab"`, T1053.005 scheduled task via winrm_powershell, T1136.001 local account via winrm_powershell, T1547.001 registry run key via winrm_powershell, each with declared cleanup entries and cleanup verification instructions); no `ad-emulation-chain.json` in U2 (U3 owns chain extension).
  - `playbooks.Service` in `internal/playbooks/service.go`:
    ```go
    type Service struct {
        Store *store.Store
        Now   func() time.Time
    }
    func NewService(st *store.Store, now func() time.Time) *Service
    type SyncResult struct { Created, Updated, Unchanged int }
    func (s *Service) SyncCatalog(ctx context.Context) (SyncResult, error) // idempotent upsert embedded catalog; preserves operator enabled toggle for existing (name,version); new rows enabled true; computes content_hash sha256(spec_json); provenance embedded catalog {source:"pwnix-embedded",source_version:spec.Version}, license/license_note from spec, trust "derived"
    func (s *Service) GetEnabled(ctx context.Context, name, version string) (domain.Playbook, error) // ErrPlaybookNotFound/ErrPlaybookDisabled
    func (s *Service) List(ctx context.Context, profile string, enabled *bool) ([]domain.Playbook, error)
    func (s *Service) Get(ctx context.Context, id string) (domain.Playbook, error)
    func (s *Service) SetEnabled(ctx context.Context, id string, enabled bool) error
    type PreparedRun struct { Playbook domain.Playbook; Plan agents.PlanResult; TechniqueContext []map[string]string }
    func (s *Service) PrepareRun(ctx context.Context, name, version, paramsJSON string) (PreparedRun, error) // when version empty select highest version among enabled rows for name (deterministic sort); error if none enabled; parse params strict map[string]string; Compile; return
    func (s *Service) MarkRunStatus(ctx context.Context, playbookRunID, runID, status, errMsg string) error // updates playbook_runs; sets started_at on running, ended_at on terminal
    func (s *Service) OnRunTerminal(ctx context.Context, runID string) error // marks all non-terminal playbook_runs for run as failed/completed based on run status; idempotent
    ```
    Tests `service_test.go`: SyncCatalog idempotent/preserves enabled/new default enabled; GetEnabled errors; List filters; PrepareRun params/env/version selection; MarkRunStatus timestamps/terminal states; catalog load all specs valid; compiler determinism/ATT&CK/cleanup/final node; validator rejection cases (unknown tool, bad ATT&CK ID, secret literals, literal credential_ref in inputs, missing cleanup for persistence technique, invalid role, unknown placeholder, undeclared param); **cloud credential-ref params test**: spec with params `credential_ref` (type credential_ref) + `cloud_account_id` and inputs `{"cloud_account_id":"{{cloud_account_id}}","credential_ref":"{{credential_ref}}"}` validates and compiles; literal secret in inputs rejected; literal `credential_ref` value rejected.

- [ ] **Step 1: Write failing tests** (`internal/store/v2_playbooks_test.go`, `internal/playbooks/playbook_test.go`, `internal/playbooks/service_test.go`)
```go
func TestPlaybookMigrationUpDownAndFTS(t *testing.T) {
    // goose Up -> inspect sqlite_master for tables/indexes/triggers/view kb_playbooks;
    // insert/update/delete TTP/rule/playbook -> FTS match; Down removes everything; Up again works.
}
func TestPlaybookValidateRejectsUnknownToolAndBadTechnique(t *testing.T) {
    // unknown tool in allowlist; "T-Rex"; secret-like input key "password"; secret literal "sk-..." in inputs;
    // literal credential_ref value rejected; bad role rejected; valid credential_ref param + {{credential_ref}} input accepted.
}
func TestCompilePlaybookToPlanNodes(t *testing.T) {
    spec := loadCatalogSpec(t, "ad-enumeration")
    plan, err := playbooks.Compile(spec, map[string]string{"domain": "lab.rt", "dc_ip": "10.10.0.5", "credential_ref": "cred-1"}, "pb-1")
    require.NoError(t, err)
    require.NotEmpty(t, plan.AddNodes)
    require.Contains(t, plan.AddNodes[0].Instructions, "T1046")
    require.Equal(t, []string{"nmap_scan"}, plan.AddNodes[0].ToolIntent)
    last := plan.AddNodes[len(plan.AddNodes)-1]
    require.Equal(t, "verifier", last.AgentRole)
    require.Contains(t, last.Title, "Verify evidence and cleanup")
    // missing required param, injection in param value, unknown placeholder rejected
}
func TestPlaybookServiceSyncAndRunTracking(t *testing.T) {
    // SyncCatalog upserts; SetEnabled persists across sync; GetEnabled errors; List filter;
    // PrepareRun compiles; MarkRunStatus/OnRunTerminal transitions; catalog load all valid.
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/playbooks ./internal/store -run 'TestPlaybook|TestCompilePlaybook|PlaybookStore|PlaybookMigration' -count=1` -> FAIL.
- [ ] **Step 3: Implement** domain/store/migration with exact SQL + Up/Down tests, schema/validator/attack_ids/compiler/catalog/service + tests; locate migration test by suffix to survive renumbering; ensure catalog specs validate and use only verified ATT&CK IDs.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/playbooks ./internal/store -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/domain/playbook.go internal/domain/attack.go internal/store/migrations/000NN_v2_playbooks.sql internal/store/playbooks.go internal/store/v2_playbooks_test.go internal/playbooks && git commit -m "feat(v2-u2): add playbook schema, compiler, service and FTS-backed KB migration"`

---

### Task 11: Engine playbook runs + ATT&CK/detection/cleanup hooks + Supervisor tools + caps + shared extension registries

**Files:**
- Create: `internal/attack/recorder.go`, `internal/attack/hooks.go`, `internal/attack/recorder_test.go`, `internal/engine/playbook_run.go`, `internal/engine/playbook_node.go`, `internal/engine/caps.go`, `internal/engine/experiment_dispatch.go`, `internal/engine/playbook_run_test.go`, `internal/engine/caps_test.go`, `internal/engine/experiment_dispatch_test.go`
- Modify: `internal/agents/supervisor.go`, `internal/agents/agents_test.go`, `internal/agents/planner.go` (tool list/prompt context), `internal/engine/engine.go`, `internal/engine/jobs.go`, `internal/engine/scheduler.go`, `internal/engine/worker.go`, `internal/engine/run.go`, `internal/engine/internal_tools.go` (register `run_playbook` spec in M6 Task 4 shared internal-tool registry), `internal/toolcatalog/validate.go` (only if tool-allowlist registry validation needs exported helper; no new worker roles), `cmd/pwnixw/main.go`

**Interfaces:**
- `attack.Recorder{Store *store.Store; Now func() time.Time}`:
  - `RecordStep(ctx, domain.AttackStep) error` (validates technique ID/enums, redacts evidence refs JSON, appends event `attack_step_recorded` payload technique/tactic/target/outcome only, never secret).
  - `RecordForInvocation(ctx, inv domain.ToolInvocation, manifest toolcatalog.Manifest, args map[string]any, resolved toolcatalog.ResolvedActionPolicy, outcome string, evidenceRefs []string, playbookTechniqueID string) error` — maps playbook technique ID when invocation came from a playbook node, else explicit mapping table in `hooks.go`: `nmap_scan`->`T1046`; `netexec_action` (`enum_shares`->`T1021.002`; `enum_users`/`enum_computers`->`T1087.002`; `enum_groups`->`T1069.002`; `enum_sessions`/`enum_instances`->`T1046`; `enum_pass_pol`/`auth_check`->`T1078`; `winrm_exec`->`T1021.006`); `impacket_action` (`secretsdump`->`T1003.006`; `GetUserSPNs`->`T1558.003`; `GetNPUsers`->`T1558.004`; `lookupsid`->`T1087.002`; `smbclient_ls`->`T1021.002`; `wmiexec`->`T1047`); `bloodhound_collect`->`T1087.002` (+ metadata tags T1069.002/T1482/T1615 in instructions); `certipy_action`->`T1649`; `kerbrute_enum` (`userenum`->`T1087.002`; `passwordspray`->`T1110.003`); `winrm_powershell`->`T1021.006` + `T1059.001` for script (evil_winrm_exec omitted per Task 8 amendment); mapping table only uses IDs present in `playbooks/attack_ids.go` (unit test asserts every mapped ID exists in verified map).
  - `RegisterDetection(ctx, domain.DetectionRule)` / `RegisterTTPSync` from catalog (uses store upsert with provenance/license/trust).
  - **Single persistence recorder API owned by U2:** `func (r *Recorder) RegisterCleanupForPersistence(ctx context.Context, item domain.PersistenceItem, action domain.CleanupAction) error` — validates persistence item/cleanup action, links cleanup action (`rollback_status=pending`), cleanup kind `persistence|account|file|session|cloud_resource`, command spec JSON, detection guidance, evidence artifact refs only, uses U1 store `attack.go`/`cleanup.go`; exported interface:
    ```go
    type PersistenceRecorder interface {
        RegisterCleanupForPersistence(ctx context.Context, item domain.PersistenceItem, action domain.CleanupAction) error
    }
    ```
    U3 extends this interface/implementation (e.g., session/cloud cleanup kinds) but does not introduce a parallel `PersistenceRecorder.RecordPersistence`; extension contract documented in Risks and Task 14 docs.
- **Shared experiment-kind dispatcher owned by U2 for U3/U5 coexistence** (`internal/engine/experiment_dispatch.go`):
  ```go
  type ExperimentKindHandler interface {
      ExecuteExperiment(ctx context.Context, run *domain.Run, node *domain.Node, inputJSON string) error
  }
  type ExperimentNodeDispatcher struct { mu sync.RWMutex; handlers map[string]ExperimentKindHandler }
  func NewExperimentNodeDispatcher() *ExperimentNodeDispatcher
  func (d *ExperimentNodeDispatcher) Register(kind string, h ExperimentKindHandler) error // duplicate/empty kind error
  func (d *ExperimentNodeDispatcher) Dispatch(ctx context.Context, kind string, run *domain.Run, node *domain.Node, inputJSON string) error // unknown kind fail-closed error
  ```
  Engine Config gets `ExperimentKinds *ExperimentNodeDispatcher`; U1 existing node handler for `experiment` delegates to dispatcher by input `kind`; U2 registers no concrete kind; U3 registers `atomic`; U5 registers `differential|oast|replica|generic`; test registers two fake kinds and dispatches both, unknown fails closed; U3/U5 tests after U5 verify both kinds coexist.
- Engine `playbook_run.go`/`playbook_node.go`:
  - `Config` gains `Playbooks *playbooks.Service`, `Attack *attack.Recorder`, `Caps *policy.CapTracker` (U1 already), `ExperimentKinds *ExperimentNodeDispatcher`.
  - `StartPlaybookRun(ctx context.Context, engagementID, playbookName, version, paramsJSON, origin string) (*domain.Run, *domain.PlaybookRun, error)`: validate engagement active/authorized/not expired; check caps before side effect (`Caps.Check` + enforce `actions`/time_box_minutes; fail closed with `cap_reached` event); `Playbooks.PrepareRun` (enabled/version/params/environment); environment guard: `environment:"lab"` playbooks allowed only when engagement environment is `lab`; `environment:"production"` playbooks allowed only when engagement environment is `production`; `environment:"any"` allowed in both; mismatch denied with `playbook_environment_mismatch`; creates `domain.Run` existing fields (goal = playbook description + technique titles, origin passed), `playbook_runs` row `pending` via store, creates plan node with input JSON `{"playbook_id":...,"playbook_run_id":...,"compiled_plan":...,"technique_context":[...]}`; enqueues run job; event `playbook_run_started`; audit; returns run + playbook run.
  - `executePlanNode`: when plan input contains `compiled_plan`, validate with `agents.ValidatePlan`, apply nodes/edges directly without calling LLM Planner (test fake LLM asserts zero calls); else existing planner path unchanged. **Compiled plan ref resolution:** compiled playbook plans emit `DependsOnNodeIDs`/`Edges` refs as deterministic playbook node IDs (`pb-<playbookID>-t<idx>`/`pb-<playbookID>-verify-cleanup`, per `internal/playbooks/compile.go`), while existing `applyPlan` resolves refs by node **title** (`newIDs[title]`). The compiled-plan path must resolve node-ID refs deterministically (e.g., extend `applyPlan` with an ID→node mapping derived from `TechniqueContext`/plan node order or a dedicated ID-aware resolver); tests must assert dependency ordering and that the final verifier/cleanup node runs last. Do not rely on title-based resolution for compiled plans.
  - **Validator internal-tool role hook:** `internal/playbooks` cannot import `internal/engine` (cycle: engine imports playbooks). Engine/Task 11 startup must register internal-tool roles (e.g., `lab_service_status` and other M7 internal tools) through the exported `playbooks.RegisterToolRoles` hook before validating runs so playbook allowlists can reference internal tools without a cycle; tests cover registered internal tools accepted and wrong-role/unknown tools rejected.
  - Worker/node execution: node input stores `playbook_context_json` (trusted context from playbook) + `allowed_tools_json`; `loadPlaybookContext` included in worker instructions/system trusted data (not untrusted); `toolSpecsForRole` filtered by node allowed tools when present (worker cannot see tools outside `tool_allowlist`); `executeToolCall` enforces tool allowlist again (defense in depth) rejecting tool not in node allowlist; each node execution calls caps enforcement before side effect and increments actions/hosts/accounts (using shared `internal/engine/caps.go` helper with U1 `policy.CapTracker.Check`/`Increment`); cap failure emits `cap_reached` event, marks node/run failed or paused per U1 semantics (fail closed); time-box check (`time_box_minutes>0` elapsed) and token budget check via U1 wallet/usage helper emit `cap_reached{metric:"time_box_minutes"|"max_tokens"}` and pause/fail; tests cover cap exceeded prevents sandbox call.
  - On node start/complete update `playbook_runs` status running/completed/failed/stopped via `Playbooks.MarkRunStatus`; on run terminal call `Playbooks.OnRunTerminal`; cleanup orchestrator `RunForRun` runs cleanup actions and attestation; final verification/cleanup node runs as verifier node (no tools) and checks evidence/cleanup; tool hook after invocation done/failed + parser/secret extraction calls `Attack.RecordForInvocation`; persistence action classes register persistence item + cleanup via `RegisterCleanupForPersistence`; detection strings registered into `kb_detection_rules` with provenance from playbook; non-persistence hook failures append `attack_hook_failed` event without masking invocation result (fail-closed rule: persistence/destructive action without declared cleanup plan denied before execution with `cleanup_plan_missing` event, no approval created, never create persistence state without registered cleanup).
- **Supervisor / orchestration tools (accurate interface):** `agents.SupervisorTools` lives in `internal/agents/supervisor.go`; implementation is `supervisorTools` in `internal/engine/jobs.go`. Extend `supervisorToolSpecs` and `SupervisorTools` interface:
  ```go
  // internal/agents/supervisor.go additions
  const (
      ToolRunPlaybook   = "run_playbook"
      ToolGetTopology   = "get_topology"
      ToolListFindings  = "list_findings"
      ToolProposeCleanup = "propose_cleanup"
  )
  type SupervisorTools interface {
      // existing: StartRunPlan, GetRunStatus, GetGraphSummary, ListCaseItems, RequestReport, ProposeRunControl
      RunPlaybook(ctx context.Context, engagementID, playbook, paramsJSON string) (runID, playbookRunID string, err error)
      GetTopology(ctx context.Context, engagementID string) (domain.Topology, error)
      ListFindings(ctx context.Context, engagementID, runID string) ([]domain.Finding, error)
      ProposeCleanup(ctx context.Context, engagementID, runID, reason string) error
  }
  ```
  Specs (strict schemas, `additionalProperties:false`):
  - `run_playbook`: `{playbook: string minLength 1 maxLength 128, engagement_id: string minLength 1, params: object additionalProperties string maxLength 256 (optional, default {})}`; handler validates engagement active/authorized + `StartPlaybookRun(ctx, engagementID, playbook, "", paramsJSON, "supervisor")`, returns run/playbook_run IDs; audit event `supervisor_run_playbook`; requires no approval itself (start does not execute sandbox); per-node tool approvals/caps still enforced. Also registered in M6 shared internal-tool registry `internal/engine/internal_tools.go` via `RegisterInternalTool(InternalToolSpec{Name:"run_playbook", Roles:["supervisor"], Schema, Validate, Sanitize, PolicyMeta{ApprovalClass:"recon", Risk:"low", NetworkMode:"local"}, ApprovalHash, Execute: ...})` so `/api/v1/tools` lists it and worker role filtering never exposes it to worker roles; test registry lists `run_playbook` with supervisor role only.
  - `get_topology`: `{engagement_id: string minLength 1}`; handler requires engagement exists and is active/within authorization window; returns sanitized topology summary (segments/assets/services, no secrets).
  - `list_findings`: `{engagement_id: string minLength 1, run_id: string optional maxLength 64}`; returns findings summary (id/title/severity/status/technique IDs; no raw evidence/secret; if `run_id` given must belong to engagement); audit read not mutation; role supervisor only.
  - `propose_cleanup`: `{engagement_id: string minLength 1, run_id: string minLength 1, reason: string minLength 1 maxLength 256}`; **scope validation:** engagement must be active/authorized, run must exist and belong to engagement, associated cleanup actions/resources must belong to engagement/run; no target/host parameter accepted; handler only persists event `cleanup_proposed` with engagement/run/reason + optional supervisor card; never executes cleanup; operator confirms via existing cleanup/run control API; tests cross-engagement/out-of-scope run rejected, no cleanup execution.
  - Supervisor system prompt updated to list new tools and constraints (orchestration only, no sandbox/session directly, secrets only credential_ref IDs); `internal/agents/agents_test.go` fake implements new methods, tests tool schema validation/refusal/untrusted wrapper.
- `cmd/pwnixw/main.go`: construct `playbooks.NewService(store, time.Now)`, call `SyncCatalog` at startup (fail startup/log error if catalog invalid; tests), construct `attack.NewRecorder(store, time.Now)`, `ExperimentNodeDispatcher`, pass into engine Config; engine Config Playbooks/Attack/Caps/ExperimentKinds wired; Supervisor implementation gets engine/playbooks/attack/Caps dependencies.

- [ ] **Step 1: Write failing tests** (`internal/attack/recorder_test.go`, `internal/engine/playbook_run_test.go`, `internal/engine/caps_test.go`, `internal/engine/experiment_dispatch_test.go`, `internal/agents/agents_test.go` additions)
```go
func TestPlaybookRunCompilesWithoutLLMAndRecordsAttackSteps(t *testing.T) {
    // real store + fake Tools executor + engine with Playbooks/Attack/Caps; SyncCatalog; StartPlaybookRun(ad-enumeration, params incl credential_ref)
    // assert run created, plan node input has compiled_plan, no Planner LLM call, nodes execute,
    // attack_steps rows exist for T1046, events valid chain, playbook_runs completed, final verification/cleanup node ran.
}
func TestPersistenceTechniqueRegistersCleanupOrFailsClosed(t *testing.T) {
    // persistence action with cleanup declared -> persistence_items + cleanup_actions(pending); cleanup run -> done + attestation;
    // persistence action missing cleanup -> invocation denied/failed with cleanup_plan_missing event and no approval/container.
}
func TestPlaybookEnvironmentGuard(t *testing.T) { /* environment=lab playbook in production engagement rejected; production playbook in lab rejected; any allowed */ }
func TestCapsEnforcedAtPlaybookDispatch(t *testing.T) {
    // caps max_actions=1 -> first tool invocation allowed, second emits cap_reached event and no sandbox call;
    // hosts/accounts caps likewise; time_box_minutes exceeded emits cap_reached; counter store error fails closed.
}
func TestSupervisorOrchestrationTools(t *testing.T) {
    // run_playbook validates engagement/env/params; get_topology/list_findings redact secrets and enforce engagement;
    // propose_cleanup rejects run from other engagement, records event only, never executes cleanup;
    // run_playbook registered in M6 internal registry with supervisor role only.
}
```
Also test `RegisterCleanupForPersistence` single API contract, experiment dispatcher registers two fake kinds and preserves both, unknown kind fails closed, attack mapping table IDs all exist in verified `attack_ids.go`.

- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/attack ./internal/engine ./internal/agents -run 'TestPlaybookRun|TestPersistenceTechnique|TestPlaybookEnvironment|TestCapsEnforced|TestSupervisorOrchestration|TestExperimentDispatch' -count=1` -> FAIL.
- [ ] **Step 3: Implement** attack recorder/hooks, engine playbook run/compiled plan/node tool allowlist/worker context/caps/experiment dispatcher, Supervisor tool specs/interface + jobs implementation (`run_playbook`, `get_topology`, `list_findings`, `propose_cleanup`), M6 internal registry registration, cleanup/persistence integration, rtw wiring, tests from Step 1; preserve existing planner/engine/supervisor tests (update fakes mechanically).
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/attack ./internal/engine ./internal/agents -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/attack internal/engine/playbook_run.go internal/engine/playbook_node.go internal/engine/caps.go internal/engine/experiment_dispatch.go internal/engine/playbook_run_test.go internal/engine/caps_test.go internal/engine/experiment_dispatch_test.go internal/engine/engine.go internal/engine/jobs.go internal/engine/scheduler.go internal/engine/worker.go internal/engine/run.go internal/engine/internal_tools.go internal/agents/supervisor.go internal/agents/agents_test.go internal/agents/planner.go internal/toolcatalog/validate.go cmd/pwnixw/main.go && git commit -m "feat(v2-u2): add playbook runs, ATT&CK hooks, supervisor orchestration tools and caps"`

---

### Task 12: Playbooks + attack timeline API/UI touchpoints (EN/VI parity, authz, static export, Playwright/browser verification)

**Files:**
- Create: `internal/api/playbooks.go`, `internal/api/attack.go`, `internal/api/v2_playbooks_test.go`, `web/app/[locale]/playbooks/page.tsx`, `web/components/PlaybooksClient.tsx`, `web/components/AttackTimeline.tsx`, `web/tests/playbooks.test.mjs`, `web/e2e/playbooks.spec.ts`
- Modify: `internal/api/server.go`, `internal/api/engagements.go` (route wiring if needed), `web/components/Sidebar.tsx`, `web/components/RunView.tsx`, `web/lib/api.ts`, `web/messages/en.json`, `web/messages/vi.json`

**Interfaces:**
- API routes (bearer auth on all; mutations audited; no secrets in responses/logs/events; consistent existing error envelopes `400/401/403/404/409`):
  - `GET /api/v1/playbooks` (query params `profile`, `enabled`) -> catalog rows summary `{id,name,version,profile,description,enabled,license,license_note,trust,technique_count}`; query validation profile enum/enabled bool; auth 401; sanitized.
  - `GET /api/v1/playbooks/{id}` -> full spec JSON + runs_count (no secret values; spec validated; unknown 404).
  - `PUT /api/v1/playbooks/{id}/enabled` body `{enabled: bool}` strict JSON; updates via `Service.SetEnabled`; event `playbook_updated` with id/enabled only; 400 bad body; 404 unknown.
  - `POST /api/v1/engagements/{id}/playbook-runs` body `{playbook: string, version: optional string, params: object string->string}` strict JSON; validates engagement exists/active/authorized (`404` unknown, `409` inactive/unauthorized/environment mismatch/playbook disabled), params map values only strings <=256, no secret-like keys/values (reuse validator helper; credential_ref ID allowed), creates run via `RunController.StartPlaybookRun(ctx, engagementID, playbook, version, paramsJSON, "api")`, returns `202 {run_id, playbook_run_id, status}`; errors structured `400/404/409`; audit event `playbook_run_started` with playbook/run IDs/params summary (no secrets); **approval rules:** playbook run start does not auto-approve tool actions; each tool invocation follows U1/U2 policy/step-up approvals; response includes no approval bypass.
  - `GET /api/v1/runs/{id}/playbook-runs` list playbook runs for run; auth + run existence 404.
  - `GET /api/v1/runs/{id}/attack-steps` (query params `technique`, `limit`) and `GET /api/v1/engagements/{id}/attack-steps` (query param `limit`) list attack steps with filters, evidence refs (IDs only), bounded limit <=200, 401/404, no secret values.
  - Existing U2 Task 12 routes `GET /api/v1/runs/{id}/persistence` and `GET /api/v1/runs/{id}/cleanup-actions` (status/attestation, no secrets) are added here once; U3 Task 12 extends response models/actions without duplicating route files.
  - Extend `RunController` interface in API deps with `StartPlaybookRun(ctx, engagementID, playbookName, version, paramsJSON, origin string) (runID, playbookRunID string, err error)`; update API test fakes mechanically; no server/LLM code in rtd (API just enqueues/reads; engine runs in rtw).
- API authz/negative tests `internal/api/v2_playbooks_test.go`:
  - every route: missing/invalid bearer -> `401`; body invalid JSON/unknown fields/oversize -> `400`; unknown id -> `404`; disabled playbook/environment guard/inactive engagement/other-engagement run (engine returns not found or forbidden per existing convention; assert `404` or `403` specifically matching existing API test conventions) -> rejected; successful run creation with fake controller; enable toggle event/audit; conflict `409` step_up/env; responses/events/logs contain no secret; injection strings in params/filters rejected or passed safely; `attack-steps`/`persistence`/`cleanup-actions` redaction assertions (secret fixtures absent).
- UI:
  - Sidebar/nav entry Playbooks (EN/VI), locale route `web/app/[locale]/playbooks/page.tsx` compatible with static export (`output: 'export'`; client component fetches API at runtime; no dynamic server functions, no `next/headers`, no runtime route handlers; `generateStaticParams` for `en`/`vi` already root pattern; no query-string-dependent dynamic routes; page builds to `out/en/playbooks.html` and `out/vi/playbooks.html`).
  - `PlaybooksClient`: list playbooks with profile/enabled/technique count/license/trust; detail panel with params form (string/ip/enum/credential_ref ID text inputs; **no secret/password inputs**; credential_ref marked non-secret reference ID); Run button creates run and links to `/runs/{id}`; explicit loading/empty/error states; safe rendering (no raw HTML; React text only); EN/VI keys parity.
  - `AttackTimeline` + RunView section "ATT&CK / Playbooks": technique timeline grouped by playbook run, attack steps, persistence/cleanup status attestation (no secrets), link to run graph, loading/empty/error states; safe rendering.
  - `web/lib/api.ts` typed client functions for all new endpoints; `web/messages/en.json` + `vi.json` full key parity (existing `i18n.test.mjs` must pass); no hardcoded strings.
  - Web tests `web/tests/playbooks.test.mjs` (existing Node `node --test tests/*.test.mjs` convention): source/static assertions for PlaybooksClient/AttackTimeline/Sidebar/API client/EN/VI keys presence; no raw HTML (`dangerouslySetInnerHTML` absent); static export compatibility (no `next/server`/`headers`/`cookies` in new files); after build, assert `out/en/playbooks.html`/`out/vi/playbooks.html` exist and include page shell markers.
  - Playwright/browser verification `web/e2e/playbooks.spec.ts` following U1 `web/e2e/v2-pages.spec.ts` convention: build rtd/web, start stack or static export server, navigate `/en/playbooks` and `/vi/playbooks`, assert page renders list/empty/error states, open detail, verify no console errors, verify EN/VI switch, navigate run detail attack timeline section; run via Playwright/browser tool when Docker/browser available and record evidence (screenshots under `.superpowers/` or report; never stage `.superpowers/`); if Playwright/browser unavailable in environment, record exact skip reason in ledger and rely on `npm run build` + static export `web/tests/playbooks.test.mjs`; never report browser verification passed when skipped.

- [ ] **Step 1: Write failing tests** (`internal/api/v2_playbooks_test.go`, `web/tests/playbooks.test.mjs`)
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/api -run 'TestV2Playbooks' -count=1` and `docker compose run --rm web npm test` -> FAIL.
- [ ] **Step 3: Implement** API handlers/routes/server wiring + test fakes + UI components/messages/api client + tests + Playwright spec; keep static export constraints.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/api -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`; `docker compose run --rm web sh -c 'npm test && npm run build'` (restore harness-modified `web/tsconfig.json`/`web/next-env.d.ts` via `git checkout -- web/tsconfig.json web/next-env.d.ts` only if rewritten); browser verification per Interfaces (record actual result or honest skip).
- [ ] **Step 5: Commit** `git add internal/api/playbooks.go internal/api/attack.go internal/api/server.go internal/api/engagements.go internal/api/v2_playbooks_test.go web/app web/components web/lib/api.ts web/messages/en.json web/messages/vi.json web/tests/playbooks.test.mjs web/e2e/playbooks.spec.ts && git commit -m "feat(v2-u2): add playbooks and attack timeline API/UI with authz and browser checks"`

---

### Task 13: Lab validation — Samba AD smoke, optional GOAD, QEMU Windows preflight, gated playbook pass/fail/cleanup suite

**Files:**
- Create: `scripts/lab-apt-validate.sh`, `scripts/pwnix-lab-goad.sh`, `scripts/pwnix-lab-windows.sh`, `docs/runbooks/apt-lab.md`, `internal/config/lab_config_test.go`, `internal/engine/playbook_live_test.go`
- Modify: `compose.yaml`, `scripts/pwnix-lab-apt.sh`, `scripts/lab-apt-smoke.sh`, `docker/lab-samba-ad-entrypoint.sh` (seed users/groups/SPN fixtures), `docker/lab-apt-member.Dockerfile` (smbclient, ldap-utils, krb5-user, cifs-utils, python3), `docs/guides/v2-apt-pack-playbooks.md` (lab section)

**Interfaces:**
- Deterministic lab seed: `docker/lab-samba-ad-entrypoint.sh` seeds principals (`svc_sql` with SPN, `alice`, `bob`, operator admin) only when `PWNIX_SAMBA_SEED_FIXTURES=1`; **explicit default `false`/off** in compose `environment` and entrypoint (`PWNIX_SAMBA_SEED_FIXTURES: "0"`), passwords from env `PWNIX_SAMBA_ADMIN_PASSWORD` and `PWNIX_SAMBA_USER_PASSWORD` (no default baked into files; script fails seed step with clear error if password env missing rather than inventing one). `lab-apt-validate.sh` gated playbook run explicitly exports `PWNIX_SAMBA_SEED_FIXTURES=1` for that validation invocation and documents that it changes lab state.
- `scripts/lab-apt-validate.sh` modes:
  - Always: `bash -n scripts/lab-apt-validate.sh scripts/pwnix-lab-goad.sh scripts/pwnix-lab-windows.sh scripts/pwnix-lab-apt.sh scripts/lab-apt-smoke.sh`; `docker compose --profile lab-apt --profile qemu-windows config >/dev/null`; compose/config assertions (lab-apt and qemu-windows profile-gated, qemu-windows not attached to control/dind-net, `PWNIX_SAMBA_SEED_FIXTURES` default `"0"`).
  - Live mode `PWNIX_LAB_APT_LIVE=1`: bring up `lab-apt`, wait healthy, validate LDAP namingContexts, Kerberos kinit for seeded user when `PWNIX_SAMBA_SEED_FIXTURES=1` and `PWNIX_SAMBA_USER_PASSWORD` set, SMB share listing from `member`, port checks 88/389/445; optional `PWNIX_LAB_APT_ATTACH_DIND=1` idempotent dind network connect/disconnect helper for lab gateway reachability (trusted host orchestration only, documented); cleanup containers/network unless `PWNIX_KEEP_LAB_APT=1`; outputs honest PASS/SKIP/FAIL lines including exact reason; exit nonzero on FAIL, zero on PASS or documented SKIP when env not set (when env set and prerequisite missing, log `SKIP: <reason>` and exit code 2; never claim pass).
  - **Gated playbook pass/fail/cleanup verification** (when `PWNIX_LAB_APT_PLAYBOOKS=1` and `PWNIX_LAB_APT_LIVE=1`): runs Go test `TestLabAPTPlaybookE2ELive` via `docker compose run --rm gotool go test ./internal/engine -run TestLabAPTPlaybookE2ELive -count=1` with env wiring (`PWNIX_LAB_APT_LIVE=1`, `PWNIX_LAB_APT_PLAYBOOKS=1`, `PWNIX_SAMBA_SEED_FIXTURES=1`, `PWNIX_SAMBA_USER_PASSWORD`, `PWNIX_SAMBA_REALM/DOMAIN`); Go test skipped unless all gating env set; when run:
    - **pass run:** sync catalog; create lab engagement profile apt environment lab with scope 172.33.10.0/24 explicit ports 88/389/445; seed vault credential (`credential_ref`) for seeded user; run `ad-enumeration` playbook via engine (tools `nmap_scan`, `netexec_action` against lab DC with fixture/real dind gateway when available; if real dind unavailable in test environment, fail with clear `lab dependency unavailable` not skip when explicitly gated); assert playbook_run completed, attack_steps/evidence artifacts exist, secret not leaked, cleanup orchestrator done + attestation verified.
    - **fail run:** run a negative playbook run (in-scope target with intentionally wrong credential so tool fails closed) asserting node/run failed honestly, no false evidence/verification, cleanup still registered/verified for any persistence technique, error recorded without secrets.
    - **cleanup verification:** persistence-lab playbook registers cleanup actions, run terminal triggers cleanup orchestrator, attestation present and cleanup status done/escalated as expected; assert no orphans.
    - Record run evidence (pass/fail/cleanup summary, artifact refs, no secrets) to stdout/ledger; skipped when env not set with exact `t.Skip("PWNIX_LAB_APT_LIVE and PWNIX_LAB_APT_PLAYBOOKS not set; live lab playbook suite not run")`; script logs `SKIP: live lab playbook suite not run (set PWNIX_LAB_APT_LIVE=1 PWNIX_LAB_APT_PLAYBOOKS=1 PWNIX_SAMBA_SEED_FIXTURES=1 PWNIX_SAMBA_USER_PASSWORD)`.
- `scripts/pwnix-lab-goad.sh`: `up|down|status`; requires operator-provided `PWNIX_LAB_GOAD_DIR` checkout path; refuses if missing/unsafe; does not bundle GOAD; documents scope subnet expectations and `PWNIX_LAB_GOAD_LIVE=1` gating; no default compose profile; docs resource requirements/warnings.
- `scripts/pwnix-lab-windows.sh` (**shared U2/U3 ownership; U2 creates & owns preflight/validate/up/down scaffolding, U3 extends for VM provisioning/WinRM guest provisioning; coordinate edits in SDD ledger**): `validate|up|down`; checks operator-provided `windows.qcow2` checksum/metadata in qemu-windows volume, refuses host fallback, uses KVM if available else TCG with documented performance caveat, Windows license operator-supplied (not redistributed); U2 only validates/preflights and ensures U1 qemu-windows compose service exists/profile-gated/not attached to control/dind-net; U3 extends actual guest boot/WinRM enablement; docs include WinRM enablement/hostname/domain join/snapshot reset via U1 QEMU provider.
- Config/script tests: `internal/config/lab_config_test.go` validates env parsing/defaults (`PWNIX_SAMBA_SEED_FIXTURES` default false, `PWNIX_LAB_GOAD_DIR` optional, lab env flags parsing) and compose service profile assertions if parsed in Go (or assert via script verification step); `internal/engine/playbook_live_test.go` gated test above.

- [ ] **Step 1: Write failing checks** (`internal/config/lab_config_test.go`, `internal/engine/playbook_live_test.go`, script syntax check); run `docker compose run --rm gotool go test ./internal/config ./internal/engine -run 'TestLabConfig|TestLabAPTPlaybook' -count=1` -> FAIL.
- [ ] **Step 2: Run failing check / implement** scripts/compose/seed/runbook/tests; run `docker compose run --rm gotool sh -c 'bash -n scripts/*.sh'`, `docker compose --profile lab-apt --profile qemu-windows config >/dev/null`.
- [ ] **Step 3: Gated live verification:** if Docker/network permits run `PWNIX_LAB_APT_LIVE=1 bash scripts/lab-apt-validate.sh` and `PWNIX_LAB_APT_LIVE=1 PWNIX_LAB_APT_PLAYBOOKS=1 PWNIX_SAMBA_SEED_FIXTURES=1 PWNIX_SAMBA_USER_PASSWORD=<lab-password> docker compose run --rm gotool go test ./internal/engine -run TestLabAPTPlaybookE2ELive -count=1`, record actual output/evidence/cleanup; if skipped record exact SKIP reason in ledger and final report; never claim pass if skipped.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`; `docker compose run --rm gotool sh -c 'bash -n scripts/*.sh'`; `docker compose --profile lab-apt --profile qemu-windows config >/dev/null`.
- [ ] **Step 5: Commit** `git add scripts/lab-apt-validate.sh scripts/pwnix-lab-goad.sh scripts/pwnix-lab-windows.sh scripts/lab-apt-smoke.sh scripts/pwnix-lab-apt.sh compose.yaml docker/lab-samba-ad-entrypoint.sh docker/lab-apt-member.Dockerfile docs/runbooks/apt-lab.md docs/guides/v2-apt-pack-playbooks.md internal/config/lab_config_test.go internal/engine/playbook_live_test.go && git commit -m "feat(v2-u2): add Samba AD, GOAD and QEMU Windows lab validation with gated playbook suite"`

---

### Task 14: KB TTP/detection/playbook curator + offline pack ingest/refresh + FTS query sanitization

**Files:**
- Create: `internal/store/kb_ttp.go`, `internal/store/kb_ttp_test.go`, `internal/kb/ttp.go`, `internal/kb/ttp_test.go`, `internal/curator/kbpack.go`, `internal/curator/kbpack_test.go`, `internal/curator/testdata/packs/apt-ttp-v1.json`, `internal/api/kb_packs.go`, `internal/api/v2_kb_packs_test.go`
- Modify: `internal/store/kb.go` (extract shared sanitized FTS query builder used by new tables; preserve existing `SearchKB` behavior/tests), `internal/engine/curator_job.go` (register offline `kb_pack_refresh` job kind), `internal/api/server.go`, `internal/api/curator.go` (only if shared deps wiring needed), `docs/guides/cve-curator-kb.md` or `docs/guides/v2-apt-pack-playbooks.md` KB pack section

**Interfaces:**
- Store `internal/store/kb_ttp.go`:
  - CRUD/upsert: `UpsertTTP(ctx, domain.KB_TTP) (*domain.KB_TTP, error)` (upsert keyed `(technique_id, platform)`, compute content_hash if empty from technique/tactic/name/description/detection/playbook refs; preserve ID/created_at on update; enforce trust enum `untrusted|derived|verified`; never overwrite `trust=verified` row with lower-trust pack unless `force` false and return skipped/conflict), `GetTTP(ctx, id)`, `UpsertDetectionRule(ctx, domain.DetectionRule)`, `ListDetectionRulesByTechnique(ctx, techniqueID)`, `ListPlaybookKB(ctx, profile, limit)` (reads `kb_playbooks` view), `RebuildKBTTPSFTS(ctx)`/`RebuildKBDetectionRulesFTS(ctx)`/`RebuildKBPlaybooksFTS(ctx)` (transactional delete+insert FTS from base tables matching M4 `RebuildKBFTS` pattern).
  - Search with FTS5 and strict query sanitization: shared `sanitizeFTSQuery(q string) string` / `buildFTSQuery(q string) string` (extract/refactor from M4 `buildKBFTSQuery`, keep M4 tests green): trim, strip control chars/NUL, remove FTS operators `AND|OR|NOT|NEAR` case-insensitive as bare words, escape/quote each token with double-quote wrapping and inner `"` doubled, strip `*`/`^`/`-`/`:` prefix syntax, cap query length 256 chars / 32 tokens, reject/return empty for syntax-only/stopword input -> match-all fallback bounded, never return SQLite FTS syntax error (test nasty query corpus: quotes, unbalanced parens, `NEAR/3`, `*`, `-`, `AND`, `OR`, `NOT`, `"`, `\x00`, long strings, unicode; assert no error and bounded results). `SearchTTPs(ctx, q, limit) ([]domain.KB_TTP, error)` joins `kb_ttps` with `kb_ttps_fts` `MATCH` (safe fallback to LIKE only on empty sanitized query), `SearchDetectionRules(ctx, q, limit)`, `SearchPlaybooks(ctx, q, limit)` (uses `kb_playbooks_fts` + `kb_playbooks` view); limit default 20 max 100; snippets bounded ≤4KB sanitized; searchability includes detection content/description.
- `internal/kb/ttp.go`: `Service` wrappers `SearchTTPs`, `SearchDetectionRules`, `SearchPlaybooks`, `GetTTP` returning compact results with provenance/license/trust/citation metadata (untrusted content remains wrapped by API/engine clients; no raw HTML).
- Curator offline pack (`internal/curator/kbpack.go`):
  - Pack JSON strict schema (`DisallowUnknownFields`, max 2 MiB, max 500 TTPs / 200 detection rules / 50 playbooks): `{format_version: 1, pack_id, name, version, license, license_note, trust: "untrusted"|"derived", provenance: {source, source_url, source_version, fetched_at}, ttps: [{technique_id, tactic, platform, name, description, detection_refs, playbook_ids}], detection_rules: [{technique_id, source, name, description, content}], playbooks: [PlaybookSpec]}`; validates every technique_id exists in `playbooks` verified attack ID map, playbook specs via `playbooks.ValidateSpec` with `environment`/license/provenance; rejects literal secret patterns/oversize/control chars/unknown fields; computes content hashes; upserts via store with trust rule (untrusted pack cannot overwrite verified content/operator-enabled playbook; returns per-entry created/updated/skipped counts); audit event `kb_pack_ingested` with pack_id/version/counts/license (no secrets).
  - `OfflinePackStore{Store *store.Store; Dir string; Now func() time.Time}`: `Refresh(ctx)` scans configured `Dir` (reads `PWNIX_KB_PACKS_DIR` at rtw startup/config; default empty) sorted `*.json`, validates filename regex, reads bounded each file, calls `IngestPack`; returns `PackRefreshResult{Files, BelowMax...}`; missing/empty Dir returns `ErrNoPackDir`/structured error (no network, no host fetch). `IngestPack(ctx, source string, data []byte) (PackIngestResult, error)`.
  - Extend M4 curator job: register `kb_pack_refresh` job kind in `internal/engine/curator_job.go` (payload optional `pack_dir` only from configured env/config; handler calls `OfflinePackStore.Refresh`, appends events, updates job status; fail closed on no dir/invalid pack); no network calls.
  - API `internal/api/kb_packs.go`: `POST /api/v1/kb/packs/ingest` (auth bearer, body JSON ≤2 MiB, strict decode, rejects secrets/unknown fields/oversize 400/413, calls `IngestPack`, audit event, returns counts; 401 unauth, 400 invalid); `POST /api/v1/kb/packs/refresh` (auth, no arbitrary path from request; `KBRefreshEnqueuer` interface injected into API deps with `EnqueueKBPackRefresh(ctx) (jobID string, error)`; rtw handler processes job; 400 if configured dir empty/missing, 202 job ID); `GET /api/v1/kb/ttps` (query params `q`, `limit`), `GET /api/v1/kb/detection-rules` (query params `q`, `limit`), `GET /api/v1/kb/playbooks` (query params `q`, `profile`, `limit`) (auth, q <=256, limit default 20 max 100, sanitized snippets, provenance/license/trust included, untrusted flag; 401/400/404; no secrets).
  - Tests `kb_ttp_test.go`/`kbpack_test.go`/`ttp_test.go`/`v2_kb_packs_test.go`: FTS query sanitization corpus/no syntax errors; upsert/trust protection/rebuild/round-trip; pack ingest fixture valid created/updated/skipped, bad schema/oversize/secret literal/unknown technique/unknown playbook rejected, untrusted cannot overwrite verified/operator enabled; offline refresh sorted/bounded/missing dir error; job handler; API authz/validation/responses no secrets/no raw HTML; search returns citations/trust; migration FTS tables covered in Task 10 tests too.

- [ ] **Step 1: Write failing tests** (`internal/store/kb_ttp_test.go`, `internal/curator/kbpack_test.go`, `internal/kb/ttp_test.go`, `internal/api/v2_kb_packs_test.go`)
```go
func TestSanitizedFTSQueryNeverErrors(t *testing.T) {
    // corpus: `"`, `AND`, `OR`, `NOT`, `NEAR/3`, `*`, `-foo`, `(unbalanced`, control chars, 4KB string;
    // each SearchTTPs/SearchDetectionRules/SearchPlaybooks returns nil error and bounded results;
    // valid query finds seeded TTP/detection/playbook; empty/syntax-only query returns bounded fallback.
}
func TestOfflinePackIngestProvenanceTrustAndProtection(t *testing.T) {
    // fixture pack ingests TTP/detection/playbook with provenance/license/trust/content_hash;
    // re-ingest idempotent update; untrusted pack cannot overwrite verified row or enabled playbook;
    // unknown technique ID, secret literal, oversize, unknown field rejected; audit event counts no secrets.
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/store ./internal/kb ./internal/curator ./internal/api -run 'TestSanitizedFTS|TestOfflinePack|TestKBPacksAPI|TestSearchTTP' -count=1` -> FAIL.
- [ ] **Step 3: Implement** store/kb service/curator pack/offline refresh/job/API + tests; refactor shared FTS sanitizer while keeping M4 `SearchKB` tests green; ensure FTS query uses only sanitized tokens.
- [ ] **Step 4: Docker verification:** `docker compose run --rm gotool sh -c 'go test ./internal/store ./internal/kb ./internal/curator ./internal/api ./internal/engine -count=1 && go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`.
- [ ] **Step 5: Commit** `git add internal/store/kb_ttp.go internal/store/kb_ttp_test.go internal/store/kb.go internal/kb/ttp.go internal/kb/ttp_test.go internal/curator/kbpack.go internal/curator/kbpack_test.go internal/curator/testdata/packs/apt-ttp-v1.json internal/engine/curator_job.go internal/api/kb_packs.go internal/api/v2_kb_packs_test.go internal/api/server.go docs/guides/v2-apt-pack-playbooks.md && git commit -m "feat(v2-u2): add KB TTP/detection/playbook ingest, refresh and sanitized FTS"`

---

### Task 15: Security/e2e suite, docs, final verification

**Files:**
- Create: `internal/toolexec/apt_security_test.go`, `internal/engine/playbook_e2e_test.go`, `docs/guides/v2-apt-pack-playbooks.md` (finish)
- Modify: `docs/runbooks/apt-lab.md` (finish), `docs/guides/cve-curator-kb.md` (link/part if needed)
- Tests as above plus `internal/playbooks/playbook_test.go` security cases; no modification to `docs/research/tool-library-approval-matrix.md` (link only; research doc stays unchanged), no roadmap modification at plan time.

**Interfaces/tests:**
- Fake dind/rtnet/runtime e2e (`internal/engine/playbook_e2e_test.go`): playbook `ad-enumeration` run with fake sandbox output fixtures (nmap -> NetExec enum -> BloodHound/parser -> finding/evidence -> verification/cleanup final node); approval step-up flow through U1 shared approvals (`POST /api/v1/approvals` request -> decide approve -> atomic single-use consume -> replay rejected -> double-consume race rejected); credential reuse: first invocation parser extracts hash into vault -> second invocation references extracted credential ID via `credential_ref` (operator/agent selects ID from masked vault list) -> injection at execution time -> no secret in DB outside vault encrypted blob/artifacts/events/logs/prompts; caps enforcement with `cap_reached` event and no sandbox call after cap; L3 gateway per-segment push + audit cursor resume; KB pack ingest + sanitized search; cleanup orchestrator terminal run attestation; persistence missing cleanup fails closed.
- Security matrix tests (`apt_security_test.go`):
  (1) out-of-scope target rejected pre-approval for every APT tool incl FQDN/domain gateway resolution fail-closed and missing explicit port rejection;
  (2) action/flag allowlist bypass attempts rejected (unknown action, extra JSON field, shell metachar in command, traversal in wordlist/path/share, NSE not allowlisted, excluded Impacket actions, unsupported NetExec combos, literal flags);
  (3) secrets never in args/stored argv/events/artifacts/normalized output/approval preview/UI responses/logs; DB raw bytes dump contains no test secret outside vault `secret_encrypted` blob; `secret_uses` has U1 columns only; hash-only credential fails closed for password builders; certificate password ref resolved/staged only, never persisted;
  (4) revoked/expired/other-engagement credential fails closed; unsupported credential kind fails closed;
  (5) approval hash changes when `credential_ref`/args/action class/resolved policy/scope/image/L3 caps/segment change; replay/expired/tampered rejected; canonical JSON hash not ambiguous concatenation;
  (6) L3 gateway missing/failing segment push/rtnet unhealthy/audit read failure -> deny/fail invocation with correct events (no container on pre-push failure; artifact kept + approval consumed on post-tool audit failure);
  (7) persistence/destructive without declared cleanup plan -> denied, no approval row/container;
  (8) playbook lab environment guard; validator rejects literal secrets in technique inputs; cloud playbook params `credential_ref`/`cloud_account_id` allowed only as placeholders; validator/compiler reject unknown ATT&CK IDs;
  (9) untrusted tool output/KB pack/playbook notes wrapped nonce/never in system prompt; params strict render no shell/template injection;
  (10) `run_playbook`/`get_topology`/`list_findings`/`propose_cleanup` Supervisor tools: only supervisor role, no sandbox/session direct tools, cross-engagement run cleanup proposal rejected, findings/topology redacted;
  (11) caps enforced at tool/playbook dispatch with `cap_reached` events for actions/hosts/accounts/time_box/tokens; counter error fail-closed;
  (12) KB FTS query sanitization corpus no syntax errors; offline pack untrusted cannot overwrite verified/operator-enabled playbook; no secrets in pack/events/API;
  (13) M6 baseline compatibility tests (manifest names/images/registries/rate fields/source-prefix nft/segment push isolation) pass;
  (14) existing M1-M6 + U1 suites green.
- Docs `docs/guides/v2-apt-pack-playbooks.md`: M6 baseline adaptation map (files extended, canonical images, registries, schema reconciliation tables per tool, no conflicting legacy image or credential field names), architecture, tool schemas/actions/allowlists/exact argv incl excluded Impacket actions and Certipy ccache limitation and kerbrute spray wrapper, credential reuse/vault lifecycle/placeholder fail-closed, policy v2/step-up/U1 shared approvals/caps, L3 gateway per-segment policies/explicit ports/persistent cursor/rtnet fail-closed, playbooks schema/catalog/compiler/service/adding playbooks/ATT&CK verified ID map/final verification-cleanup node, ATT&CK/detection/persistence/cleanup hooks and single `RegisterCleanupForPersistence` + experiment dispatcher extension contracts for U3/U5, Supervisor orchestration tools/approval rules, KB TTP/detection/playbook curator packs/offline refresh/FTS sanitization, APIs/UI static-export/EN-VI/browser verification notes, lab validation/Samba/GOAD/QEMU-Windows/`pwnix-lab-windows.sh` ownership, env flags (`PWNIX_APT_IMAGE_LIVE`, `PWNIX_LAB_APT_LIVE`, `PWNIX_LAB_APT_PLAYBOOKS`, `PWNIX_SAMBA_SEED_FIXTURES` default off, `PWNIX_SAMBA_USER_PASSWORD`, `PWNIX_LAB_GOAD_DIR`, `PWNIX_KB_PACKS_DIR`), error/fail-closed behavior, license notes finalized (nmap NPSL, NetExec BSD-2-Clause, Impacket Other/Fortra non-redistributed internal-only with license in image, BloodHound.py MIT, Certipy MIT, Kerbrute Apache-2.0, evil-winrm LGPL-3.0, pywinrm MIT), limitations (Certipy ccache/private key never stored, GOAD external, Windows-native binaries in U3, cloud/lab phase 3 in U3).
- Docs `docs/runbooks/apt-lab.md`: exact commands for unit/fixture suite, gated image build, Samba AD smoke, gated playbook pass/fail/cleanup suite with env flags and skip log interpretation, GOAD operator setup, QEMU Windows preflight + U3 extension note, cleanup/teardown, evidence capture.
- Final verification: `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`; `docker compose run --rm web sh -c 'npm test && npm run build'` (restore generated files if changed); `docker compose run --rm gotool sh -c 'bash -n scripts/*.sh'` (Docker-only); `docker compose --profile lab-apt --profile qemu-windows config >/dev/null`; optional gated live tests explicitly reported with actual output or documented SKIP (never claim pass); check `git status` no forbidden files staged.

- [ ] **Step 1: Write failing security/e2e tests** (they fail until helper wiring/small fixes land; if already passing, assert meaningful coverage and add missing assertions); run `docker compose run --rm gotool go test ./internal/toolexec ./internal/engine ./internal/playbooks -run 'TestAPTSecurity|TestPlaybookE2E' -count=1` -> FAIL.
- [ ] **Step 2: Fix failures honestly in implementation (no test weakening); keep old tests green.**
- [ ] **Step 3: Write docs + run all verification commands above; record exact skipped live checks with reasons.**
- [ ] **Step 4: Commit** `git add internal/toolexec/apt_security_test.go internal/engine/playbook_e2e_test.go docs/guides/v2-apt-pack-playbooks.md docs/runbooks/apt-lab.md docs/guides/cve-curator-kb.md && git commit -m "feat(v2-u2): add APT playbook security/e2e tests and docs"`

---

## Parallelizable Workstreams & Shared Integration Files

- **Workstream A (foundation, sequential):** Tasks 1 -> 2 -> 3 (baseline reconciliation/manifest contract/policy v2/approvals, credential injection via M6 resolver, canonical image extension). Everything else depends on these.
- **Workstream B (tool packs, parallel after Task 1/3; Tasks 4-8):** each pack edits its M6 manifest file in place, adds builders in M6 `internal/toolcatalog/args_apt.go` (register via `RegisterArgBuilder`), parsers in M6 `internal/toolexec/parsers_apt.go` (register via `RegisterParser`/`ParseToolOutputFiles`), fixtures in M6 testdata + `testdata/apt/`, and tests. To parallelize safely, coordinate one shared-file edit per task (`args_apt.go`, `parsers_apt.go`, `args_apt_test.go`, `parsers_apt_test.go`) via task owner order or rebase; parse logic helpers in separate U2 files (`apt_nmap` logic is in `parsers_apt.go`; shared secret extraction in `apt_secrets.go`; command classifier in `internal/toolcatalog/command_policy.go` + `internal/toolexec/command_policy.go`). Shared: `args_apt.go`, `parsers_apt.go`, `apt_secrets.go`, `tests` fixtures.
- **Workstream C (gateway, parallel with B after Task 1):** Task 9 touches `internal/rtnet/*`, `sandbox/l3.go`/`manager.go`, `executor.go`, `worker.go`, `cmd/pwnixw/main.go`; coordinate with Task 2/3 edits to `executor.go`/`manager.go`.
- **Workstream D (playbooks/KB, parallel with B/C after Task 1 + U1):** Tasks 10 -> 11 -> 12; Task 11 touches `engine/*`, `agents/supervisor.go`, `internal/engine/internal_tools.go`; Task 12 touches `internal/api/*` and `web/*`; Task 14 touches curator/KB/API.
- **Workstream E (lab & docs, after 3/4):** Task 13 -> 15; `scripts/pwnix-lab-windows.sh` shared with U3 (coordinate edits in ledger).
- Shared files requiring merge discipline: `internal/toolcatalog/{catalog,validate,registry,actionpolicy,command_policy,args_apt}.go`, `internal/toolcatalog/manifests/*.json`, `internal/toolexec/{executor,credentials,parsers_apt,registry,parsers}.go`, `internal/sandbox/{apttools,apthelpers,manager,l3}.go`, `internal/rtnet/{snapshot,nftables,admin,client}.go`, `internal/approval/approval_hash.go`, `internal/engine/{engine,scheduler,worker,jobs,run,internal_tools,playbook_run,playbook_node,caps,experiment_dispatch}.go`, `internal/agents/{supervisor,planner}.go`, `internal/store/{kb.go,vault.go}`, `internal/api/server.go`, `web/{messages/*,components/Sidebar.tsx,components/RunView.tsx,lib/api.ts}`, `compose.yaml`, `scripts/pwnix-lab-apt.sh`, `scripts/pwnix-lab-windows.sh`.
- **Extension contracts for U3/U5:** U2 owns `attack.Recorder.RegisterCleanupForPersistence(ctx, domain.PersistenceItem, domain.CleanupAction) error` and `attack.PersistenceRecorder` interface; U3 extends persistence/cleanup kinds using this same API (no duplicate `RecordPersistence`); U2 owns shared `engine.ExperimentNodeDispatcher` registry (`Register(kind, handler)`); U3 registers `atomic`, U5 registers `differential|oast|replica|generic`; both coexist and are tested in U3/U5 after U5; U2 owns shared approval flow consumption via U1 `approval.Service`/API; U3/U4/U5 use U1 approval kinds/API and never duplicate tables/routes; U2 owns shared internal-tool registry registrations from M6 Task 4; U5 registers research tools there.

## Tests, Security, Acceptance & Exit Criteria

- **Unit/fixture tests:** M6 baseline compatibility (manifest fields/names/images/registries/rate fields/source-prefix nft/segment merge), manifest validation incl `_default` action classes/command override, argv allowlist builders for each tool, parsers against fixtures incl `ParseToolOutputFiles` and redaction, playbook validator + compiler + catalog + `playbooks.Service`, migration Up/Down/FTS tests, attack recorder/hooks, experiments dispatcher, caps, Supervisor tools, KB TTP/detection/playbook pack ingest/refresh + sanitized FTS, API validation/authz/masking, web source/static export tests + EN/VI parity.
- **Integration/e2e (fake dind/rtnet/runtime):** playbook run -> compiled plan nodes without LLM planner -> final verification/cleanup node -> fake tool invocation with U1 shared approval step-up/request/approve/consume/replay rejected -> parser -> vault credential extraction/reuse via `credential_ref` -> ATT&CK step -> persistence cleanup registration -> cleanup attestation; per-segment L3 gateway snapshot push/fail-closed + persistent audit cursor; missing/revoked/unsupported creds/hash-only fail closed; caps `cap_reached` for actions/hosts/accounts/time_box; KB pack ingest/untrusted protection/search.
- **Security tests:** 0 secret/credential plaintext in args/stored argv/events/artifacts/normalized outputs/approvals/UI/logs/DB non-vault tables; scope bypass attempted at every tool returns `ErrScopeDenied`/deny before container; action/flag allowlist bypass rejected; approval single-use/hash-bound incl credential refs/L3 image args; L3 gateway fail-closed; persistence requires cleanup; lab-only playbooks enforced; Certipy never stores private keys/ccache; cloud credential-ref params placeholder-only; untrusted output/KB pack nonce-wrapped; no host execution; Supervisor tools scope-checked and no direct sandbox access.
- **Gated live checks (only when operator sets env; never report skipped as passed):** `PWNIX_APT_IMAGE_LIVE=1 docker compose run --rm gotool go test ./internal/sandbox -run TestAPTToolImagesBuildLive -count=1` builds canonical image and prints tool versions; `PWNIX_LAB_APT_LIVE=1 bash scripts/lab-apt-validate.sh` Samba AD smoke; `PWNIX_LAB_APT_LIVE=1 PWNIX_LAB_APT_PLAYBOOKS=1 PWNIX_SAMBA_SEED_FIXTURES=1 PWNIX_SAMBA_USER_PASSWORD=<lab-password> docker compose run --rm gotool go test ./internal/engine -run TestLabAPTPlaybookE2ELive -count=1` gated lab playbook pass/fail/cleanup suite (evidence/cleanup verified); optional GOAD/Windows/QEMU profiles only when explicitly enabled; skipped live checks logged honestly with exact reason in ledger/report.
- **Exit criteria (V2 U2):** M6 baseline reconciliation complete with compatibility tests; technique pass/fail playbook suite runs on lab-apt with deterministic evidence when live gate set, or recorded as skipped with exact reason in ledger (live coverage pending) while fake-dind/fixture pass/fail/cleanup suite always passes; commands have parsers/evidence via M6 registries; credential reuse from vault works without secret leakage incl hash-only fail-closed; U1 shared approvals/step-up/L3 gateway per-segment/caps enforced; persistence cleanup registered/verified; KB TTP/detection/playbook pack ingest/refresh + sanitized FTS complete; Supervisor orchestration tools complete; all Docker tests green; docs/runbooks complete; no migration number collisions (placeholder `000NN_v2_playbooks.sql` renumber documented in ledger); no conflicting legacy image or credential field remnants; no unresolved placeholders.
- **Acceptance checklist:** `docker compose run --rm gotool sh -c 'go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)"'`; `docker compose run --rm web sh -c 'npm test && npm run build'`; `docker compose run --rm gotool sh -c 'bash -n scripts/*.sh'`; `docker compose --profile lab-apt --profile qemu-windows config >/dev/null`; gated live outputs recorded honestly when requested (exact commands above).

## Plan Self-Review Notes

- Spec coverage: U2 spec items covered — M6 baseline reconciliation explicit (adaptation table + Task 1/4-9), manifests/parsers/action allowlists for nmap/NetExec/Impacket/BloodHound.py/Certipy/Kerbrute/evil-winrm/WinRM-PowerShell (Tasks 1, 4-8), canonical image extension (3), vault credential reuse via M6 resolver without logging (2 + 6), shared approvals/risk/step-up/capabilities/caps (1, 9, 11), per-segment L3 gateway on M6 `rtnet` baseline (9), ATT&CK playbooks schema/validator/compiler/service (10), engine plan/run integration with final verification/cleanup node/roles/tools/verification/cleanup (11), detection/cleanup/persistence hooks + experiment dispatcher for U3/U5 (11), Supervisor tools `run_playbook`/`get_topology`/`list_findings`/`propose_cleanup` (11), KB TTP/detection/playbook curator/offline packs + FTS sanitization (10 migration + 14), lab validation Samba AD/GOAD/QEMU Windows preflight/gated playbook suite (13), API/UI touchpoints with EN/VI/authz/static export/Playwright (12), tests/fixtures/security/docs/exit criteria (15).
- Type consistency: `Manifest.ActionClasses`/`ActionPolicyForManifest`/`ResolvedActionPolicy`, `policy.EvaluateToolV2`, `credinject.Injector` (implements M6 `toolexec.CredentialResolver`), `toolexec.Executor.{Vault,Redactor,L3,CredInjector,Approvals,Caps}`, `playbooks.Compile`/`playbooks.Service`, `attack.Recorder`/`PersistenceRecorder`, `Engine.StartPlaybookRun`, `agents.SupervisorTools` (in `internal/agents/supervisor.go`, impl `internal/engine/jobs.go`), `domain.Playbook`/`PlaybookRun`, `rtnet.SegmentPolicy`/`PushSegmentPolicy`, `sandbox.L3NetworkInfo`/`GuardEndpoint` align with M6/U1 names; adapt at Task 1/2/9/11 boundaries if real names differ without duplicating packages.
- Migration numbering note is explicit (placeholder `000NN_v2_playbooks.sql`, global renumber rule applied migrations `00001`-`00006`, M6/M7 first, renumber U1+U7+U8+U2/U3/U4/U5 together after `ls internal/store/migrations`, never edit applied); U2 owns one migration block with exact Up/Down SQL and tests.
- No unresolved placeholders: every task has concrete interfaces, failing tests, implementation steps, Docker verification command, commit command; gated live tests never fake success; all design choices (Impacket actions/flags, Certipy JSON-only/ccache limitation, Kerbrute wrapper, WinRM argv/wrapper, BloodHound `zip` default false, ATT&CK IDs, `PWNIX_SAMBA_SEED_FIXTURES` default off, `Modify` lists, Supervisor tools, caps, KB packs, UI/browser verification) are finalized.

## Risks & Dependencies

- **M6 baseline dependency:** M6 executes before U2; if M6 implementation differs in manifest struct field names, registry function signatures, `CredentialResolver`/`CredentialMaterial`, `internal/rtnet` snapshot/admin/client, `internal/sandbox` archive modes, or internal-tool registry naming, adapt Task 1/2/9/11 integration points to the real M6 interfaces and keep the same canonical artifacts/tests; never duplicate manifest names/images/registries/tables.
- **M7 baseline boundary:** M7 defines phase-3/cloud artifacts; U2 does not duplicate them. U3 owns reconciling M7/U3 (`internal/cloudbroker`, `internal/labservice`, `internal/labrunner`, cloud images, credential store mapping); `scripts/pwnix-lab-windows.sh` is U2-created/U3-extended (coordinate edits); Windows-native binaries (Rubeus/Mimikatz/SharpHound) are U3 per spec/M7-U3 decisions.
- **U1 dependency:** vault service/redaction, shared approvals (`approval.Service`, `POST /api/v1/approvals`, atomic `ConsumeApproval`, kinds), canonical approval hash, policy v2/caps, L3 gateway/rtnet client, attack/cleanup store, runtime/session job pipeline, QEMU provider, and V2 APIs are U1 outputs. If U1 names/behaviors differ during implementation, sync at Task 1/2/9/11; do not duplicate tables/services. `store.GetCredential`/`vault.Redactor.Clone` additive changes are owned by Task 2 with tests.
- **Tool image supply chain/licensing:** Python wheel hashes vary by architecture; verify on both amd64/arm64 CI or document supported arch; M6 pinned image extension must use real verified digests/versions/checksums; if any tool/helper cannot be pinned/verified, fail closed and remove affected manifest/doc skip; licenses finalized (nmap NPSL, NetExec BSD-2-Clause, Impacket Other/Fortra non-redistributed internal-only license copied in image, BloodHound.py MIT, Certipy MIT, Kerbrute Apache-2.0, evil-winrm LGPL-3.0, pywinrm MIT); curated wordlists come from M6 bounded `pwnix-data:local` (no unbounded SecLists). Certipy auth uses fixed `-pfx`/optional `-password`/`-dc-ip`/`-no-save`/`-no-hash` (build-smoke asserted) and sanitized JSON; `find`/`enum_ca` use `-json -output /work/out/certipy` with collected/sanitized `certipy_Certipy.json` (Task 7 amendment); `ca`/`req`/`account` removed for pinned 5.1.0; no auth runtime probe/fallback.

> **Plan Amendment (2026-12-19):** Certipy auth's unsupported `-stdout`/`-json` plan requirement is superseded for the pinned 5.1.0/4.8.2 parsers: `auth` uses fixed supported flags with `-no-save -no-hash` and emits sanitized JSON only (no raw output/hash/ccache), while `find`/`ca`/`req`/`account` keep the existing `-stdout -json` requirements and build-fail/pin policy. No silent runtime fallback.
- **Tool output volatility:** NetExec/Impacket/Certipy CLI output formats/versions change; pin versions and use JSON where supported; pinned image build smoke verifies exact flags (`certipy -stdout -json`, kerbrute flags, nxc flags); if pinned version flags differ, task fails and pins a verified version rather than silently changing allowlisted argv; fixtures tied to pinned versions; parsers degrade to sanitized raw snippet when unrecognized.
- **Credential leakage risk:** secrets may appear in runtime argv inside ephemeral container for direct tools (`bloodhound-python`/`certipy`/`evil-winrm` password flags) and in staged `/work/.rt/cred.json` (mode 0400, uid/gid 65532, ephemeral container); helper wrappers (`rt-impacket-smbclient-ls`, `rt-winrm-ps`, `pwnix-certipy-auth`, `rt-kerbrute-run`) read cred file and never echo argv/secrets; tests scan DB/artifacts/events/logs; credential files removed with container; Certipy never persists private keys/ccache; session-based credential injection in U3 must follow same rules. Approval hash binds credential identity/version; revocation/expiry/kind mismatch fails closed.
- **L3 gateway complexity/fail-closed:** raw-socket/LDAP/SMB/Kerberos/WinRM traffic requires correct per-(engagement,segment) rtnet snapshot with explicit ports; missing/incorrect segment mapping or missing explicit port fails closed; segment push merges server-side preserving other engagements/segments; nftables matches source prefixes; persistent audit cursor serialized per engagement with fail-closed read behavior; live lab may need dind attachment documented in lab script only.
- **Playbook safety:** compiled plans bypass LLM planner but never policy/scope/approval/caps; persistence/destructive requires declared cleanup registration; lab-only environment guard prevents production use; params render strictly (no shell/template injection); literal secrets in technique inputs/params rejected while credential_ref/cloud ref params allowed as placeholders; final verification/cleanup node always appended; unknown ATT&CK IDs rejected.
- **KB/curator safety:** offline packs untrusted; strict schema/size limits; provenance/license/trust required; untrusted cannot overwrite verified/operator-enabled playbook; FTS queries sanitized (no syntax errors/injection); curator never executes code and never fetches network for offline refresh; pack dir configured only via env storage, no arbitrary API path.
- **UI/static export:** Playbooks/attack timeline UI must build with `output: 'export'`, no server-only APIs/route handlers, EN/VI parity; browser/Playwright verification recorded honestly with skip reason if unavailable.

---

**Execution note:** Run this plan with the superpowers SDD workflow (implementer + task review + fix loop per task, ledger in `.superpowers/sdd/2026-12-17-pwnix-v2-u2-apt-pack-playbooks/progress.md` — never stage `.superpowers/`). Commit per task with `feat(v2-u2): ...`; never push.
