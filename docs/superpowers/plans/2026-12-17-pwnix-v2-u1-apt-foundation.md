# Pwnix V2 U1 - APT Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the V2 foundation: topology/assets, encrypted credential vault + redaction, session runtime (dind sessions, QEMU VM provider, cloud workload), L3 scope gateway, policy v2 (campaign rules + caps + step-up), ATT&CK/cleanup model, canonical findings/evidence/PoC with verification gate, parallel scheduler + cleanup orchestrator, V2 APIs, and hybrid Samba-AD lab.

**Architecture:** Extend the existing M1–M5 control plane incrementally with placeholder-numbered migrations `000NN_*.sql` (applied today `00001`–`00006_m4_kb.sql`; M6/M7 execute before U1 and U1 renumbers together with all unexecuted phase migrations after `ls internal/store/migrations`), new packages `internal/vault`, `internal/runtime`, `internal/verify`, `internal/approval`, neutral `internal/l3policy` (M6 baseline), policy v2 in `internal/policy`, engine changes (`internal/engine`), API extensions, V2 UI pages, and a `lab-apt` compose profile. `internal/rtnet`, `cmd/pwnixnet`, `docker/pwnixnet.Dockerfile`, and `internal/l3policy` are M6 Task 1/2 baseline artifacts: U1 validates/extends them and never recreates or duplicates them; U1 Task 15 owns the single `internal/rtnet/client.go` `AdminClient`. Shared approval workflow (`internal/approval`, approval store columns/methods, canonical hash) is owned by U1 and reused by U2–U5/U8. Internal tool registry/extensible approval hash is owned by M6 Task 4 and referenced (not duplicated) by U1 Task 14/15. Session mutations run as queue jobs in `rtw` (the only process with dind access); `rtd` only persists/enqueues. Existing behavior/tests stay green; new behavior is opt-in via engagement fields/config.

**Tech Stack:** Go 1.26 (stdlib + existing deps), SQLite WAL via goose/modernc, Docker/dind REST client, nftables + minimal DNS codec in `rtnet`, QEMU runner container, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md`

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- 100% Docker: every build/test command runs via `docker compose run --rm gotool ...` or `docker compose run --rm web ...`; never host `go`, `node`, `npm`. Compose file is `compose.yaml`.
- No host Docker socket. Runtime/sandbox orchestration talks only to `dind` (`tcp://dind:2375`).
- Go 1.26, module `pwnix`, `CGO_ENABLED=0`; SQLite WAL via `modernc.org/sqlite`; goose migrations (`-- +goose Up/Down`); UTC timestamps layout `2006-01-02T15:04:05.000000000Z`; UUID string IDs; AES-256-GCM secrets never logged/returned raw.
- Durable state in SQLite; crash recovery via queue lease/heartbeat, checkpoints, resource-lock leases; no in-memory-only run/session state.
- Untrusted content (tool output, source/web/KB, target data) is wrapped with per-run nonce delimiters when in prompts; never placed in system prompts; truncate and sanitize.
- Secrets (provider/intel keys, auth token, credential/loot plaintext) never enter args JSON, events, prompts, artifacts, logs, or reports; only `credential_ref` and runtime `SecretBindings` (`[]runtime.SecretBinding`, spec `SecretRefs` maps 1:1 onto it; no second binding format) with transient injection. Redaction runs before persisting.
- Fail-closed: missing policy/scope/network snapshot, guard unavailable, vault unavailable, or a failed cleanup check denies/blocks with a clear error + audit event.
- **Migrations:** use placeholder filenames `000NN_<name>.sql` only; never hardcode numbers. Applied migrations today are `00001`–`00006_m4_kb.sql`; never modify applied migrations. At execution time run `ls internal/store/migrations`, choose the next free sequential numbers after ALL applied migrations, and renumber all unexecuted phase migrations together in roadmap order M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6; record the final mapping in the SDD ledger and master roadmap progress notes.
- Roadmap order: M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6. M6 Task 1/2/4 baseline (`internal/rtnet`, `internal/l3policy`, internal-tool registry, shared builder/parser registries, archive helpers) and M7 baseline (cloud/phase3 artifacts) both execute before U1; U1 extends/validates those baselines and never duplicates their files/routes/tables. No `domain → rtnet` import: use neutral `internal/l3policy.RatePolicy` and convert to/from `rtnet.RatePolicy` only at the M6 boundary.
- Binding defaults (spec §3.11): session TTL 60m (max 10/engagement), caps `max_hosts=50, max_accounts=20, max_sessions=10, max_vms=4, max_cloud_resources=50, max_actions=500, time_box_minutes=0, max_tokens=0`, step-up classes `c2_listener,credential_dump,persistence,destructive,cloud_write,l2_poisoning,pivot_tunnel`, approval expiry 15m tool/session action & 60m batch/phase, L3 rate spec 60 req/min burst 10 concurrent 2 per host/port/proto mapped to `rtnet.RatePolicy{ConnectionsPerMinute:60, ConnectionBurst:10, MaxConcurrent:2}` (packet defaults `PacketsPerSecond:100, PacketBurst:200`; DNS defaults 60 q/min burst 10), VM 2 vCPU/4GiB/TTL 60m, cleanup retry 1 then failed+escalate, reconcile orphans at startup + every 60s.
- Verification gate: `verify.Service.MinLabReplays` defaults to 1 (existing behavior); research-origin findings with `verification_policy='research_repro'` require ≥2 matching `lab_replica` passes (U5 Task 11 adds `MarkVerifiedFromResearch` + extended tests).
- Approval workflow: all tool/session/cloud/service/poc/research step-up actions return 409 `step_up_required` with a server-created pending approval (`approval_id`, `approval_hash`, required classes); approve via existing decide routes; retry consumes atomically and single-use (`consumed_at`/`consumed_ref`); U2–U5/U8 reuse this shared service/API, never duplicate tables/routes.
- User request: commit completed work as you go, do NOT push. Never stage `.commandcode/taste/taste.md` or `.superpowers/`.

## File Structure

| File | Responsibility |
|---|---|
| `internal/domain/topology.go`, `vault.go`, `session.go`, `findings.go`, `attack.go`, `research.go`, `engagement.go`, `security.go` | V2 domain types + validation |
| `internal/store/migrations/000NN_*.sql` (`000NN_v2_topology.sql`, `000NN_v2_vault.sql`, `000NN_v2_sessions.sql`, `000NN_v2_policy_approvals.sql`, `000NN_v2_findings.sql`, `000NN_v2_attack_cleanup.sql`, `000NN_v2_resource_locks.sql`) | V2 schema (placeholder numbers renumbered at execution; never hardcode) |
| `internal/store/topology.go`, `vault.go`, `sessions.go`, `approvals.go`, `findings.go`, `attack.go`, `cleanup.go`, `experiments.go`, `locks.go`, `cap_counters.go` | V2 store CRUD + shared approval single-use consume |
| `internal/vault/service.go`, `redactor.go` | Encrypted credential/loot service + redaction |
| `internal/dind/client.go` | + inspect/list/exec/post-start archive upload/CapAdd/Mount.Source |
| `internal/runtime/runtime.go`, `dind.go`, `qemu.go` | RuntimeProvider interfaces + capabilities + SecretBindings + dind + QEMU |
| `internal/policy/policy_v2.go`, `caps.go`, `approval_hash.go` | Campaign rules/step-up + cap tracker + canonical shared approval hash |
| `internal/approval/service.go` | Shared approval request/decide/consume service (U2–U5/U8 reuse) |
| `internal/l3policy/` (M6 baseline), `internal/rtnet/client.go` | Neutral effective L3 rate policy; single AdminClient (Health/PushPolicy/AuditSince) created in Task 15 |
| `internal/rtnet/`, `cmd/pwnixnet/`, `docker/pwnixnet.Dockerfile` | **M6 Task 1/2/3 baseline** — U1 Task 8 only validates/extends; never recreate or duplicate |
| `internal/rtnet/contract_test.go` | U1 contract/integration tests against M6 rtnet baseline |
| `internal/verify/service.go` | Finding/evidence/PoC verification state machine (`MinLabReplays`, research repro policy) |
| `internal/engine/parallel.go`, `cleanup.go`, `session_job.go`, `scheduler.go`, `run.go`, `worker.go`, `engine.go`, `jobs.go`, `reconcile.go` | Parallel scheduler, locks, per-node approval, caps, cleanup, session jobs, new node handlers |
| `internal/api/v2_*.go`, `internal/api/approvals.go`, `internal/api/v2_loot.go` | V2 U1 API routes + shared approvals + loot |
| `internal/sandbox/netguard.go`, `internal/sandbox/l2.go` | Ensure rtnet container (returns existing `sandbox.GuardEndpoint`), L3 segment provisioning, L2 segments |
| `cmd/pwnixw/main.go`, `cmd/pwnixd/main.go`, `internal/config/config.go` | Wiring, reconcile loop, config |
| `web/app/[locale]/{topology,vault,findings,policy}/page.tsx`, `web/components/{TopologyClient,VaultClient,FindingsClient,PolicyClient,ApprovalsClient}.tsx`, `web/messages/{en,vi}.json` | V2 U1 UI pages (masked vault/loot, topology/assets, findings, policy v2/approvals approve/deny), EN/VI parity |
| `web/tests/v2-pages.test.mjs`, `web/tests/i18n.test.mjs`, `web/e2e/v2-pages.spec.ts` | UI source/i18n tests + Playwright browser verification |
| `docker/qemu-runner.Dockerfile`, `docker/lab-samba-ad.Dockerfile`, `docker/lab-apt-member.Dockerfile`, `compose.yaml`, `scripts/pwnix-lab-apt.sh`, `scripts/lab-apt-smoke.sh` | Hybrid lab-apt + QEMU profile |

---

### Task 1: Engagement profile/environment + topology domain/store (migration `000NN_v2_topology.sql`)

**Files:**
- Modify: `internal/domain/engagement.go`, `internal/store/engagements.go`
- Create: `internal/domain/topology.go`, `internal/store/migrations/000NN_v2_topology.sql`, `internal/store/topology.go`
- Test: `internal/domain/topology_test.go`, `internal/store/v2_topology_test.go`

**Interfaces:**
- Produces: `domain.EngagementProfile` (`web|apt_internal|cloud|research`), `domain.Environment` (`lab|production`), `domain.SegmentZone` (`internet|internal|dmz|lab`), `domain.SegmentProfile` (`internal|proxy|l3|l2`), `domain.AssetKind` (`host|domain|url|ip|cidr|cloud_resource|repo`), `domain.Asset`, `domain.Segment`, `domain.Service`, `domain.AssetEdge`, `domain.Topology{Segments []Segment; Assets []Asset; ServicesByAsset map[string][]Service; Edges []AssetEdge}`.
- `Engagement` gains `Profile EngagementProfile` and `Environment Environment`; zero values normalize to `web` / `production`.
- Store: `CreateAsset/GetAsset/UpdateAsset/DeleteAsset/ListAssetsByEngagement`, `CreateSegment/GetSegment/DeleteSegment/ListSegmentsByEngagement`, `CreateService/ListServicesByAsset`, `CreateAssetEdge/ListAssetEdgesByEngagement`, `GetTopology(ctx, engagementID) (domain.Topology, error)`.
- Test helper (produced in `internal/store/v2_topology_test.go`, reused by Tasks 3/10): `seedV2Engagement(t *testing.T, st *Store) string` inserts an active engagement with valid dates and returns its ID.

- [ ] **Step 1: Write failing tests** (`internal/store/v2_topology_test.go`)
```go
func seedV2Engagement(t *testing.T, st *Store) string {
    t.Helper()
    now := time.Now().UTC()
    id := uuid.NewString()
    require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
        ID: id, Name: "v2-test", Status: domain.EngagementActive,
        ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
    }))
    return id
}
func TestTopologyRoundTripAndCascade(t *testing.T) {
    ctx := context.Background()
    st := newTestStore(t)
    engID := seedV2Engagement(t, st)
    seg := domain.Segment{ID: "seg-1", EngagementID: engID, Name: "internal", Zone: domain.ZoneInternal, CIDR: "10.10.0.0/24", Profile: domain.SegmentProfileL3}
    require.NoError(t, st.CreateSegment(ctx, seg))
    a := domain.Asset{ID: "a-1", EngagementID: engID, Kind: domain.AssetHost, Name: "dc01", IP: "10.10.0.5", SegmentID: seg.ID, AttributesJSON: `{"os":"windows"}`}
    require.NoError(t, st.CreateAsset(ctx, a))
    require.NoError(t, st.CreateService(ctx, domain.Service{ID: "s-1", AssetID: a.ID, Port: 445, Protocol: "tcp", Banner: "SMB"}))
    require.NoError(t, st.CreateAssetEdge(ctx, domain.AssetEdge{ID: "e-1", EngagementID: engID, FromAssetID: a.ID, ToAssetID: a.ID, Kind: "reachable"}))
    topo, err := st.GetTopology(ctx, engID)
    require.NoError(t, err)
    require.Len(t, topo.Assets, 1)
    require.Len(t, topo.ServicesByAsset[a.ID], 1)
    require.NoError(t, st.DeleteEngagement(ctx, engID))
    _, err = st.GetAsset(ctx, a.ID)
    require.ErrorIs(t, err, store.ErrNotFound)
}
func TestEngagementProfileDefaults(t *testing.T) {
    /* empty Profile/Environment round-trips as web/production; invalid enum rejected */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/domain ./internal/store -run 'TestTopology|TestEngagementProfile' -count=1` → FAIL (types/methods missing).
- [ ] **Step 3: Implement**
  - `000NN_v2_topology.sql`: `ALTER TABLE engagements ADD COLUMN profile TEXT NOT NULL DEFAULT 'web'; ALTER TABLE engagements ADD COLUMN environment TEXT NOT NULL DEFAULT 'production';`; create `segments(id TEXT PK, engagement_id FK engagements ON DELETE CASCADE, name, zone, cidr, profile, pivot_via_session_id TEXT DEFAULT '', attributes_json TEXT DEFAULT '{}', created_at, updated_at)`; `assets(id TEXT PK, engagement_id FK CASCADE, kind, name, ip TEXT DEFAULT '', hostname TEXT DEFAULT '', ports_services_json TEXT DEFAULT '[]', tech_json TEXT DEFAULT '[]', os TEXT DEFAULT '', segment_id TEXT DEFAULT '', status TEXT DEFAULT 'observed', source TEXT DEFAULT '', first_seen, last_seen, attributes_json TEXT DEFAULT '{}', created_at, updated_at)` + index `(engagement_id)`; `services(id TEXT PK, asset_id FK assets ON DELETE CASCADE, port INTEGER, protocol, banner TEXT DEFAULT '', tech TEXT DEFAULT '', tls_json TEXT DEFAULT '{}', created_at, updated_at)`; `asset_edges(id TEXT PK, engagement_id FK CASCADE, from_asset_id FK assets CASCADE, to_asset_id FK assets CASCADE, kind, evidence_ref TEXT DEFAULT '', created_at)`; add explicit `-- +goose Down` drops in reverse dependency order.
  - `domain/topology.go`: enums with `Valid()` + types; default helpers; update `store/engagements.go` SELECT/INSERT/UPDATE to include profile/environment and normalize empties.
  - `store/topology.go`: CRUD using `formatTime`/`parseTime`; map missing rows to `ErrNotFound`; `GetTopology` returns ordered segments/assets/services/edges. Asset create increments `hosts` cap via shared `policy.CapTracker` helper where service layer is configured (Task 13/14); store remains pure persistence.
- [ ] **Step 4: Run focused tests, then full suite + vet/gofmt in Docker.**
  - Failing check (Step 2 already): `docker compose run --rm gotool go test ./internal/domain ./internal/store -run 'TestTopology|TestEngagementProfile' -count=1`
  - Verify: `docker compose run --rm gotool go test ./internal/domain ./internal/store -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .` (gofmt output must be empty).
- [ ] **Step 5: Commit**
```bash
git add internal/domain/engagement.go internal/domain/topology.go internal/domain/topology_test.go internal/store/engagements.go internal/store/topology.go internal/store/v2_topology_test.go internal/store/migrations/000NN_v2_topology.sql
git commit -m "feat(v2): add engagement profile/environment and topology store"
```

---

### Task 2: Vault service, credentials/loot store & redaction (migration `000NN_v2_vault.sql`)

**Files:**
- Create: `internal/domain/vault.go`, `internal/store/migrations/000NN_v2_vault.sql`, `internal/store/vault.go`, `internal/vault/service.go`, `internal/vault/redactor.go`
- Test: `internal/store/v2_vault_test.go`, `internal/vault/service_test.go`, `internal/vault/redactor_test.go`

**Interfaces:**
- Consumes: `secrets.Sealer` (`Seal`/`Open`), `store.Store`.
- Produces: `domain.CredentialKind` (`password|ntlm_hash|aes_key|kerberos_tgt|kerberos_tgs|ccache|keytab|certificate|ssh_key|api_token|cloud_access_key|cloud_session_token`), `CredentialStatus` (`active|expired|revoked`), `domain.Credential`, `domain.LootItem` (`ID, EngagementID, Kind, Title, AssetID, ArtifactID, ProvenanceInvocationID, MetadataJSON, SecretKind, HasSecret, SecretMasked, CreatedAt, UpdatedAt`), `domain.SecretUse`; store `CreateCredential/GetCredential/ListCredentialsByEngagement/UpdateCredentialStatus/CreateLootItem/GetLootItem/UpdateLootItem/ListLootItemsByEngagement/RecordSecretUse/ListSecretUses` (never decrypts; `GetCredential` returns metadata + sealed bytes without plaintext helper).
- `vault.Service{Store *store.Store; Sealer *secrets.Sealer; Now func() time.Time}`: `AddCredential(ctx, AddCredentialInput) (*domain.Credential, error)`, `Resolve(ctx, credentialID, engagementID string) ([]byte, error)`, `ListMasked(ctx, engagementID string) ([]MaskedCredential, error)`, `Revoke(ctx, credentialID string) error`, `RecordUse(ctx, domain.SecretUse) error`; loot: `AddLootItem(ctx, AddLootInput) (*domain.LootItem, error)`, `UpdateLootItem(ctx, UpdateLootInput) (*domain.LootItem, error)`, `ListLootMasked(ctx, engagementID string) ([]MaskedLootItem, error)` (masked title/metadata via redactor; secret sealed at rest, never returned raw; `SecretMasked:"****"`, `HasSecret` bool); `var ErrCredentialUnavailable`; `ErrLootNotFound`.
- `vault.Redactor`: `NewRedactor`, `AddSecret(string)`, `AddSecretBytes([]byte)`, `RedactString(string) string`, `RedactBytes([]byte) []byte`, `MaskSecret(string) string` (returns `"****"`). Exposes `Clone() *Redactor` (copy secret set + compiled patterns) for session/run wiring; metadata values/titles redacted before persistence and again in API responses.
- `vault.Service` is the canonical secret resolver for credentials and loot; U2/U3/U5 consume `Resolve`/`ListMasked`/`Redactor` and use `credential_ref` IDs only (never raw secret args).

- [ ] **Step 1: Write failing tests**
```go
func TestCredentialEncryptedAtRestAndMasked(t *testing.T) {
    st, sealer, dbPath := newVaultHarness(t)
    svc := &vault.Service{Store: st, Sealer: sealer}
    cred, err := svc.AddCredential(context.Background(), vault.AddCredentialInput{
        EngagementID: "eng-1", Kind: domain.CredentialPassword, Principal: "Administrator", Domain: "CORP",
        Secret: []byte("Sup3rSecret!"), MetadataJSON: `{"source":"lab"}`,
    })
    require.NoError(t, err)
    raw, _ := os.ReadFile(dbPath)
    require.NotContains(t, string(raw), "Sup3rSecret!")
    got, err := svc.Resolve(context.Background(), cred.ID, "eng-1")
    require.NoError(t, err); require.Equal(t, []byte("Sup3rSecret!"), got)
    _, err = svc.Resolve(context.Background(), cred.ID, "other-eng"); require.ErrorIs(t, err, vault.ErrCredentialUnavailable)
    masked, err := svc.ListMasked(context.Background(), "eng-1")
    require.NoError(t, err); require.Equal(t, "****", masked[0].SecretMasked)
    require.NoError(t, svc.Revoke(context.Background(), cred.ID))
    _, err = svc.Resolve(context.Background(), cred.ID, "eng-1"); require.ErrorIs(t, err, vault.ErrCredentialUnavailable)
}
func TestRedactorExactAndPatterns(t *testing.T) {
    r := vault.NewRedactor(); r.AddSecret("Sup3rSecret!")
    out := r.RedactString("pw=Sup3rSecret! Authorization: Bearer sk-1234567890abcdef")
    require.NotContains(t, out, "Sup3rSecret!"); require.NotContains(t, out, "sk-1234567890abcdef")
    require.Contains(t, out, "[REDACTED]")
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/vault ./internal/store -run 'TestCredential|TestRedactor' -count=1` → FAIL.
- [ ] **Step 3: Implement**
  - `000NN_v2_vault.sql`: `credentials(id TEXT PK, engagement_id FK engagements CASCADE, kind, principal DEFAULT '', domain DEFAULT '', target DEFAULT '', secret_encrypted BLOB NOT NULL, metadata_json DEFAULT '{}', provenance_invocation_id DEFAULT '', provenance_artifact_id DEFAULT '', source_host DEFAULT '', confidence REAL DEFAULT 0, valid_until DEFAULT '', status DEFAULT 'active', created_at, updated_at)`; `loot_items(id PK, engagement_id FK engagements CASCADE, kind, title, asset_id DEFAULT '', artifact_id DEFAULT '', provenance_invocation_id DEFAULT '', metadata_json DEFAULT '{}', secret_kind TEXT DEFAULT '', secret_encrypted BLOB NOT NULL DEFAULT x'', created_at, updated_at)`; `secret_uses(id PK, credential_id FK credentials CASCADE, engagement_id, run_id DEFAULT '', node_id DEFAULT '', session_id DEFAULT '', invocation_id DEFAULT '', purpose DEFAULT '', used_at)` + indexes; explicit `-- +goose Down` drops.
  - `store/vault.go` CRUD validates enums; never decrypts. `vault.Service`: seal credential/loot secret on add/update; `Resolve` checks engagement match + active + not expired and opens; `ListMasked` returns metadata + `SecretMasked:"****"`; `Revoke` sets status; loot title/metadata redacted via redactor + any embedded exact secrets (from `Resolve` or caller-added redactor) before store/response; never log secret; no plaintext secret in list/get/create/update responses (only masked). `redactor.go`: mutex-protected exact secret set + `Clone()` + regexes `(?i)bearer\s+[A-Za-z0-9._~+/=-]+`, `sk-[A-Za-z0-9_-]{8,}`, `AKIA[0-9A-Z]{16}`, `(?i)(password|passwd|pwd|secret|token)\s*[:=]\s*("[^"]{3,}"|[^\s,;]{4,})` → `[REDACTED]`.
- [ ] **Step 4: Run focused tests then full suite/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/vault ./internal/store -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/domain/vault.go internal/store/migrations/000NN_v2_vault.sql internal/store/vault.go internal/store/v2_vault_test.go internal/vault && git commit -m "feat(v2): add encrypted credential vault and redactor"`

---

### Task 3: Session domain & store (migration `000NN_v2_sessions.sql`)

**Files:**
- Create: `internal/domain/session.go`, `internal/store/migrations/000NN_v2_sessions.sql`, `internal/store/sessions.go`
- Test: `internal/store/v2_sessions_test.go`

**Interfaces:**
- Produces: `domain.SessionProvider` (`dind|qemu|cloud`), `SessionKind` (`shell|service|c2|pivot|vm|cloud_runner`), `SessionStatus` (`creating|running|stopped|failed|cleaned`), `Session`, `SessionActionStatus` (`pending|running|done|failed|denied`), `SessionAction`; store `CreateSession/GetSession/ListSessionsByEngagement/ListSessionsByRun/UpdateSession/UpdateSessionStatus/CreateSessionAction/UpdateSessionAction/ListSessionActionsBySession`.
- Spec provider mapping documented in `session.go`: spec `container` maps to provider value `dind` (`ParseSessionProvider` accepts `container` as alias and persists `dind`); `qemu` and `cloud` map 1:1. Session metadata JSON `secret_refs` uses `credential_ref` IDs and adapts 1:1 to runtime `SecretBindings` (Task 5); there is no separate binding format.

- [ ] **Step 1: Write failing test**
```go
func TestSessionLifecycleAndActions(t *testing.T) {
    st := newTestStore(t); engID := seedV2Engagement(t, st)
    s := domain.Session{ID: "sess-1", EngagementID: engID, Provider: domain.SessionProviderDind, Kind: domain.SessionKindShell, Status: domain.SessionStatusCreating, ImageRef: "alpine:3.22", CleanupSpecJSON: `{"remove":true}`}
    require.NoError(t, st.CreateSession(ctx, s))
    require.NoError(t, st.UpdateSessionStatus(ctx, s.ID, domain.SessionStatusRunning, "cid-1", ""))
    got, err := st.GetSession(ctx, s.ID); require.NoError(t, err); require.Equal(t, "cid-1", got.ContainerID)
    act := domain.SessionAction{ID: "act-1", SessionID: s.ID, RunID: "run-1", Action: "exec", InputJSON: `{"cmd":["id"]}`, Status: domain.SessionActionPending}
    require.NoError(t, st.CreateSessionAction(ctx, act))
    require.NoError(t, st.UpdateSessionAction(ctx, act.ID, domain.SessionActionDone, "art-out", ""))
    acts, err := st.ListSessionActionsBySession(ctx, s.ID); require.NoError(t, err); require.Len(t, acts, 1)
    require.ErrorIs(t, st.UpdateSessionStatus(ctx, "missing", domain.SessionStatusStopped, "", ""), store.ErrNotFound)
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/store -run TestSessionLifecycle -count=1` → FAIL.
- [ ] **Step 3: Implement** `000NN_v2_sessions.sql`: `sessions(id TEXT PK, engagement_id FK engagements CASCADE, run_id DEFAULT '', node_id DEFAULT '', provider, kind, status, network_id DEFAULT '', segment_id DEFAULT '', image_ref, container_id DEFAULT '', vm_id DEFAULT '', expires_at DEFAULT '', cleanup_spec_json DEFAULT '{}', metadata_json DEFAULT '{}', logs_artifact_id DEFAULT '', created_at, updated_at, stopped_at DEFAULT '')` + indexes; `session_actions(id TEXT PK, session_id FK sessions CASCADE, run_id DEFAULT '', node_id DEFAULT '', approval_id DEFAULT '', action, input_json DEFAULT '{}', output_artifact_id DEFAULT '', status, error DEFAULT '', started_at DEFAULT '', ended_at DEFAULT '', created_at)` + index; explicit `-- +goose Down` drops. Store CRUD validates enums, maps ErrNotFound; provider parsing maps spec `container`→`dind` alias.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/store -run TestSessionLifecycle -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/domain/session.go internal/store/migrations/000NN_v2_sessions.sql internal/store/sessions.go internal/store/v2_sessions_test.go && git commit -m "feat(v2): add session and session action store"`

---

### Task 4: dind client exec, inspect, list-by-label, CapAdd/Mount.Source

**Files:**
- Modify: `internal/dind/client.go`
- Test: `internal/dind/client_v2_test.go`

**Interfaces:**
- Produces: `ContainerInfo{ID, Name, Image string; Running bool; Labels map[string]string}`; `ExecResult{ExitCode int; Stdout, Stderr []byte; Truncated bool}`; `ContainerInspect(ctx, id) (ContainerInfo, error)`, `ContainerListByLabels(ctx, match map[string]string) ([]ContainerInfo, error)`, `ContainerExec(ctx, id string, cmd, env []string, timeout time.Duration, maxBytes int64) (ExecResult, error)`, `ContainerPutArchive(ctx, id, destDir, filename string, data []byte, mode int64) error` (post-start upload into a running container only; single-file tar header `Uid/Gid=65532`, `Mode=0400` for credential files / `0444` for read-only data; reject absolute/`..`/NUL paths; never pre-start tmpfs upload; reuse M6 Task 5 archive helpers if present).
- `ContainerSpec` gains `CapAdd []string`; `Mount` gains `Source string` (`json:"Source,omitempty"`); update request structs. `CapAdd` is populated only from validated runtime `WorkloadSpec.Capabilities` (Task 5), never from raw API input.

- [ ] **Step 1: Write failing tests** (`internal/dind/client_v2_test.go`)
```go
func TestContainerExecMultiplexedOutput(t *testing.T) {
    c, _ := setupClient(t, func(w http.ResponseWriter, r *http.Request) {
        switch {
        case r.Method == "POST" && r.URL.Path == "/containers/c1/exec":
            jsonResponse(w, 201, `{"Id":"ex-1"}`)
        case r.Method == "POST" && r.URL.Path == "/exec/ex-1/start":
            w.Write(logFrame(1, "out\n")); w.Write(logFrame(2, "err\n"))
        case r.Method == "GET" && r.URL.Path == "/exec/ex-1/json":
            jsonResponse(w, 200, `{"ExitCode":7,"Running":false}`)
        default:
            http.NotFound(w, r)
        }
    })
    res, err := c.ContainerExec(context.Background(), "c1", []string{"id"}, []string{"A=B"}, 5*time.Second, 1024)
    require.NoError(t, err); require.Equal(t, 7, res.ExitCode)
    require.Equal(t, "out\n", string(res.Stdout)); require.Equal(t, "err\n", string(res.Stderr))
}
func TestContainerListByLabelsAndInspect(t *testing.T) { /* assert filters label=rt.engagement=eng-1; parse running/labels/image */ }
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/dind -run 'TestContainerExec|TestContainerListByLabels' -count=1` → FAIL.
- [ ] **Step 3: Implement** in `client.go`: exec create body `{"AttachStdout":true,"AttachStderr":true,"Cmd":cmd,"Env":env,"Tty":false}`; start body `{"Detach":false,"Tty":false}` bounded read with timeout; reuse `demuxLogs`/`readBoundedRaw`; then GET `/exec/{id}/json` for exit code. Inspect/list as specified; deterministic sorted label filters; add CapAdd/Source serialization. `ContainerPutArchive` PUTs `/containers/{id}/archive?path=<destDir>` with tar header uid/gid 65532 and requested mode; tests assert tar headers/mode 0400/0444, path traversal rejection, container-not-running error. Tests: API error, timeout, non-multiplexed fallback, archive upload.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/dind -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/dind/client.go internal/dind/client_v2_test.go && git commit -m "feat(v2): add dind container exec, inspect, list, archive upload and cap/source fields"`

---

### Task 5: RuntimeProvider interface + DindRuntime

**Files:**
- Create: `internal/runtime/runtime.go`, `internal/runtime/dind.go`
- Test: `internal/runtime/dind_test.go`

**Interfaces:**
- Types: `WorkloadKind` (`tool|session|vm|cloud`), `NetworkAttachment{SegmentID, Alias, IP string}`, `SecretBinding{CredentialID, EnvVar, FilePath string; FileMode int64}` (canonical runtime binding; spec `SecretRefs` maps 1:1 by adapter: each ref becomes `SecretBinding{CredentialID: ref.CredentialRef, ...}`; no duplicate format; EnvVar bound at `Exec`, FilePath uploaded post-start into running container via `ContainerPutArchive` uid/gid 65532 mode 0400 credential / 0444 data; never pre-start tmpfs), `ResourceLimits{MemoryBytes, NanoCPUs int64; PidsLimit int; TTL, Timeout time.Duration}`, `CleanupSpec{TTL time.Duration; Remove bool; ActionsJSON string}`, `WorkloadSpec{EngagementID, RunID, NodeID, SessionID string; Kind WorkloadKind; ImageRef string; Cmd []string; Networks []NetworkAttachment; Envs map[string]string; SecretBindings []SecretBinding; Limits ResourceLimits; Cleanup CleanupSpec; Labels map[string]string; Environment domain.Environment; AllowedCapabilities []string; Capabilities []string}` — `Capabilities` allowlist is exactly `NET_RAW`, `NET_ADMIN`; validation fail-closed: unknown capability → error `ErrCapabilityNotAllowed`; any capability with `Environment != lab` → error `ErrCapabilityRequiresLab`; requested not subset of `AllowedCapabilities` (from engagement policy allowlist `allowed_capabilities_json`, default empty = deny) → error `ErrCapabilityNotAllowed`; validation happens before any container create; `DindRuntime` maps allowed capabilities to dind `ContainerSpec.CapAdd`; QEMU rejects non-empty `Capabilities` with `ErrCapabilityNotAllowed` (`ErrUnsupported` for VM-only paths as applicable) and ignores none.
- `RuntimeProvider` interface: `Create`, `Start`, `Exec`, `Logs`, `Snapshot`, `Reset`, `Stop`, `Cleanup`, `Stats`, `Reconcile`. Sentinels: `ErrUnsupported`, `ErrImageMissing`, `ErrSecretUnavailable`, `ErrCapabilityNotAllowed`, `ErrCapabilityRequiresLab`.
- `DindRuntime{Engine *dind.Client; Vault *vault.Service; Redactor *vault.Redactor; Now func() time.Time}` implements `RuntimeProvider` for `tool|session|cloud`; labels `rt.engagement`, `rt.run`, `rt.node`, `rt.session`, `rt.kind`; default session cmd `["/bin/sh","-c","trap 'exit 0' TERM INT; sleep infinity & wait"]`; Snapshot/Reset return `ErrUnsupported`; `Exec` resolves `SecretBindings` from vault at execution time, never logs env; `FilePath` bindings upload post-start via `ContainerPutArchive` and fail closed if container not running; capabilities validated lab-only + policy allowlist then mapped to `CapAdd` (CapDrop ALL still applied for all other caps).

- [ ] **Step 1: Write failing tests** (`internal/runtime/dind_test.go`)
```go
func TestDindRuntimeSessionLifecycleAndSecretInjection(t *testing.T) {
    ctx := context.Background()
    st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db")); require.NoError(t, err)
    sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32)); require.NoError(t, err)
    fake, reqs := newRuntimeTestDind(t) // helper in this test file: httptest handler for create/start/exec/logs/remove/inspect + /containers/json returning recorded requests
    engine, err := dind.New(fake.URL, fake.Client()); require.NoError(t, err)
    svc := &vault.Service{Store: st, Sealer: sealer}
    cred, _ := svc.AddCredential(ctx, vault.AddCredentialInput{EngagementID: "eng-1", Kind: domain.CredentialPassword, Secret: []byte("pw")})
    rt := &runtime.DindRuntime{Engine: engine, Vault: svc, Redactor: vault.NewRedactor()}
    ref, err := rt.Create(ctx, runtime.WorkloadSpec{EngagementID: "eng-1", RunID: "r1", NodeID: "n1", Kind: runtime.KindSession, ImageRef: "alpine:3.22", Environment: domain.EnvironmentLab, AllowedCapabilities: []string{"NET_RAW"}, Capabilities: []string{"NET_RAW"}, SecretBindings: []runtime.SecretBinding{{CredentialID: cred.ID, EnvVar: "PWNIX_PW"}}})
    require.NoError(t, err)
    require.NoError(t, rt.Start(ctx, ref))
    _, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{}); require.NoError(t, err)
    // assert create labels rt.engagement=eng-1, CapDrop ALL, CapAdd [NET_RAW], no-new-privileges, no secret in create body
    // assert exec request Env contains "PWNIX_PW=pw"
    require.NoError(t, rt.Cleanup(ctx, ref))
    _ = reqs
}
func TestDindRuntimeMissingSecretFailsClosed(t *testing.T) { /* unknown/revoked credential -> ErrSecretUnavailable; no container created */ }
func TestRuntimeCapabilitiesAllowlistAndLabOnly(t *testing.T) { /* NET_RAW allowed in lab+allowlist -> CapAdd; unknown cap error; non-lab NET_ADMIN -> ErrCapabilityRequiresLab; lab but empty allowlist -> ErrCapabilityNotAllowed; FilePath binding uploads post-start tar uid/gid 65532 mode 0400; pre-start upload never occurs */ }
```
`newRuntimeTestDind(t)` is defined in `internal/runtime/dind_test.go`: it returns `(*httptest.Server, *[][]byte)`; the handler records request method/path/body and responds to: `POST /containers/create` (`{"Id":"c-created"}`), `POST /containers/{id}/start` (204), `POST /containers/{id}/exec` (`{"Id":"ex-1"}`), `POST /exec/ex-1/start` (empty multiplexed body), `GET /exec/ex-1/json` (`{"ExitCode":0,"Running":false}`), `GET /containers/c-created/json`, `PUT /containers/c-created/archive` (200), `DELETE /containers/{id}?force=1` (204), `GET /containers/json` (`[]`).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/runtime -run 'TestDindRuntime|TestRuntimeCapabilities' -count=1` → FAIL.
- [ ] **Step 3: Implement** `runtime.go` types/interface/sentinels/capability validator; `dind.go`: validate spec incl capabilities + secret bindings before create; defaults memory 256MiB/pids 128/TTL 60m; hardened container (`ReadOnlyRootfs`, tmpfs `/tmp` noexec, anonymous `/work`, CapDrop ALL, CapAdd only validated allowlisted capabilities, no-new-privileges, user 65532:65532, labels merged, first network + NetworkConnect others); `Exec` resolves bindings (`ErrSecretUnavailable`), post-start uploads file bindings, adds redactor secrets, calls dind exec; `Logs` uses ContainerLogsLimited; `Stop`/`Cleanup` force remove; `Reconcile` lists containers by `rt.engagement` label filtered by kind; `Stats` via ContainerInspect. U3 Responder/ligolo tests use `NET_RAW`/`NET_ADMIN` through this contract.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/runtime -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/runtime && git commit -m "feat(v2): add runtime provider interface, capabilities and dind session runtime"`

---

### Task 6: QEMU VM provider + runner image

**Files:**
- Create: `internal/runtime/qemu.go`, `internal/runtime/qemu_test.go`, `docker/qemu-runner.Dockerfile`

**Interfaces:**
- `QEMURuntime{Engine *dind.Client; ImageDir, RunnerImage, DataVolume string; Now func() time.Time}` implements `RuntimeProvider` for `KindVM`; exported `BuildQEMUArgs(overlay string, limits ResourceLimits) []string`; `Exec` returns `ErrUnsupported`.
- `Create` validates image ref inside `ImageDir` (reject absolute/`..`/NUL; missing → `ErrImageMissing`), creates overlay via helper container `qemu-img create -f qcow2 -b /data/<base> -F qcow2 /data/<overlay>`; `Start` runs long-lived runner container; `Snapshot`/`Reset` run `qemu-img snapshot -c/-a`; `Stop`/`Cleanup` remove container + overlay when `Cleanup.Remove`; `Reconcile` by labels `rt.kind=vm`+`rt.engagement`.
- `docker/qemu-runner.Dockerfile`: `FROM alpine:3.22`, `apk add --no-cache qemu-system-x86_64 qemu-img`, `ENTRYPOINT ["/bin/sh","-c"]`.
- Note (Reset): `Reset` runs `qemu-img snapshot -a <name>` without checking snapshot existence or quiescing/locking a live runner; callers (including U3 verification) must `Snapshot` before `Reset` and stop/quiesce the runner first.
- Note (base image provisioning): `Create` validates host `ImageDir/<ref>` with `os.Lstat`, while helper/runner containers read `/data/<ref>` from the named `DataVolume`; Task 15 wiring/config must provision matching base images into that `DataVolume` or real `qemu-img create -b /data/<ref>` helpers fail.

- [ ] **Step 1: Write failing tests** (`internal/runtime/qemu_test.go`)
```go
func TestQEMURejectsTraversalAndBuildsArgs(t *testing.T) {
    ctx := context.Background()
    fake, _ := newRuntimeTestDind(t) // helper defined in internal/runtime/dind_test.go
    engine, err := dind.New(fake.URL, fake.Client()); require.NoError(t, err)
    rt := &runtime.QEMURuntime{Engine: engine, ImageDir: t.TempDir(), RunnerImage: "pwnix-qemu-runner:local", DataVolume: "rt-vm-data"}
    _, err = rt.Create(ctx, runtime.WorkloadSpec{EngagementID: "eng-1", Kind: runtime.KindVM, ImageRef: "../etc/passwd"})
    require.ErrorIs(t, err, runtime.ErrImageMissing)
    args := rt.BuildQEMUArgs("overlay.qcow2", runtime.ResourceLimits{MemoryBytes: 4 << 30, NanoCPUs: 2})
    require.Contains(t, args, "-drive"); require.Contains(t, args, "file=/data/overlay.qcow2,format=qcow2")
    require.Contains(t, args, "-m"); require.Contains(t, args, "4096")
}
func TestQEMUResetUsesSnapshotAndExecUnsupported(t *testing.T) {
    /* Reset issues qemu-img snapshot -a base via helper container; Exec returns runtime.ErrUnsupported */
}
func TestQEMURejectsCapabilities(t *testing.T) {
    /* Create with Capabilities ["NET_RAW"] returns runtime.ErrCapabilityNotAllowed; empty capabilities accepted */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/runtime -run 'TestQEMU' -count=1` → FAIL.
- [ ] **Step 3: Implement** `qemu.go` helper runner via `Engine.ContainerCreate` (`Entrypoint:["/bin/sh","-c"]`, `Cmd:[]string{command}`, Mount `{Type:"volume", Source: DataVolume, Target:"/data"}`, start/wait/logs/remove) + lifecycle methods; reject non-empty `Capabilities` with `ErrCapabilityNotAllowed` / unsupported secret file bindings with `ErrUnsupported`; `BuildQEMUArgs` deterministic; implement Dockerfile.
- [ ] **Step 4: Run Docker-only tests/vet/gofmt + Dockerfile check.**
  - Verify: `docker compose run --rm gotool go test ./internal/runtime -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`; Dockerfile syntax check via `docker compose --profile qemu-windows config` after Task 15 compose wiring (or `docker build` context not used as host-command requirement; compose profile config is the gate).
- [ ] **Step 5: Commit** `git add internal/runtime/qemu.go internal/runtime/qemu_test.go docker/qemu-runner.Dockerfile && git commit -m "feat(v2): add QEMU VM runtime provider and runner image"`

---

### Task 7: Policy v2 — campaign rules, step-up, caps, shared approval workflow & schema (migration `000NN_v2_policy_approvals.sql`)

**Files:**
- Modify: `internal/domain/engagement.go`, `internal/domain/security.go`, `internal/store/engagements.go`, `internal/store/approvals.go`
- Create: `internal/policy/policy_v2.go`, `internal/policy/caps.go`, `internal/policy/approval_hash.go`, `internal/approval/service.go`, `internal/store/migrations/000NN_v2_policy_approvals.sql`, `internal/store/cap_counters.go`
- Test: `internal/policy/policy_v2_test.go`, `internal/policy/caps_test.go`, `internal/policy/approval_hash_test.go`, `internal/approval/service_test.go`, `internal/store/v2_policy_test.go`

**Interfaces:**
- `domain.ApprovalKind` includes all shared kinds: `tool_invocation|session_action|batch|phase|cloud_action|service_action|poc_replay|research_action|report_export` (U1 implements request/decide/consume for the enum; U4 uses `report_export`, U4/U5/U8 use `poc_replay`/`research_action`, U3 uses `cloud_action`/`service_action`, U2 uses `tool_invocation`/`phase`/`batch`). `Approval` gains `ApprovalKind, SessionID, SessionActionID, PlanNodeIDsJSON, BlastRadiusJSON, CleanupPlanJSON, ConsumedAt time.Time, ConsumedRef string`; `domain.ApprovalStatus` keeps `pending|approved|denied|expired`; `EngagementPolicy` gains `CampaignRulesJSON, CapsJSON, StepUpClassesJSON, AllowedCapabilitiesJSON`; `domain.Caps` + `DefaultCaps()` + `DefaultStepUpClasses()`.
- `policy.ActionContext{Tool, ActionClass, Risk string; Engagement domain.Engagement; Policy domain.EngagementPolicy; TargetHost, SegmentID string}`; `policy.DecisionV2{Decision, RuleID, Reason, Class string}`; constants `DecisionAutoAllow`, `DecisionStepUp`, `DecisionDeny`; `policy.EvaluateV2(ActionContext) DecisionV2`.
- `policy.CapTracker{Store *store.Store; Now func() time.Time}`: `IncrementAndCheck(ctx, engagementID, runID, metric string, delta int) error` (transactional upsert then compare against effective caps loaded from engagement policy/default caps; metrics exactly `actions|hosts|accounts|sessions|vms|cloud_resources|time_box_minutes|max_tokens`; cap `0` means unlimited for `time_box_minutes`/`max_tokens` only, finite defaults for the rest; negative delta rejected; read/update errors return wrapped error and callers fail closed; returns `*policy.CapExceededError{Metric, Limit, Value}` satisfying `errors.Is(err, policy.ErrCapExceeded)`), `Check(ctx, engagementID, runID string) error`, `Increment(ctx, engagementID, runID, metric string, delta int) error`; `GetCapCounter`/`IncrementCapCounter` store helpers (single SQLite transaction). U2/U3/U5 call `IncrementAndCheck` at their service points and append `cap_reached`.
- **Shared canonical approval hash** in `internal/policy/approval_hash.go`: `type ApprovalHashFields struct { Kind, EngagementID string; ActionClass, Risk, EffectivePolicyJSON, ValidatedArgsJSON, ImageDigest, NetworkMode, L3PolicyJSON, CredentialScopeJSON, ServiceActionRefsJSON string; Extra map[string]any }`; `CanonicalApprovalHash(kind string, payload any) (string, error)` = `sha256` hex of domain separator `"rt-approval-v1\x00" + kind + "\x00" + canonicalJSON(payload)` (Go JSON marshal sorted keys / deterministic struct order; no ambiguous concatenation). M6/M7/U2–U5 reuse `CanonicalApprovalHash` and include effective action classes/policy (from `toolcatalog.ActionPolicyForManifest`), validated args, image digest, network mode, L3 policy (if gateway), credential/account scope, service/action refs.
- **Shared approval store/service** (single-use): store methods `RequestApproval(ctx, domain.Approval) error`, `DecideApproval(ctx, id, status, reason, decidedAt) error` (existing extended), `ConsumeApproval(ctx, id, approvalHash, actorKind, ref string, now time.Time) (*domain.Approval, error)`; `ConsumeApproval` runs in one DB transaction (`BEGIN IMMEDIATE`): row must exist, `status='approved'`, not expired (`expires_at` empty/zero or `> now`), `consumed_at` empty, `subtle.ConstantTimeCompare(approval_hash, approvalHash)==1`; then atomically sets `consumed_at=now`, `consumed_ref=ref`; sentinels `ErrApprovalConsumed`, `ErrApprovalExpired`, `ErrApprovalInvalid`, `ErrApprovalHashMismatch` (missing/not-approved maps `ErrApprovalInvalid`); replay/double consume returns `ErrApprovalConsumed`; `approval.Service{Store *store.Store; Now func() time.Time}` exposes `Request(ctx, RequestInput) (*domain.Approval, error)` (generates UUID/timestamps/expiry default 15m tool/session action, 60m batch/phase unless provided; defaults `ApprovalKind=tool_invocation`), `Decide(ctx, id string, target domain.ApprovalStatus, reason string) (*domain.Approval, error)`, `Consume(ctx, id, approvalHash, actorKind, ref string) (*domain.Approval, error)`, `List(ctx, status domain.ApprovalStatus, engagementID string) ([]domain.Approval, error)`; store list helper `ListApprovals(ctx, status, engagementID)`; U2–U5/U8 reuse this service/API and never add approval tables/routes.
- API plumbing is completed in Task 14 (`POST /api/v1/approvals`, existing `POST /api/v1/approvals/{id}/approve` / `/deny` decide routes, `GET /api/v1/approvals`; step-up handlers return 409 with server-created pending approval `approval_id`, `approval_hash`, required classes; retry consumes atomically).

- [ ] **Step 1: Write failing tests**
```go
func TestEvaluateV2PrecedenceAndStepUp(t *testing.T) {
    eng := domain.Engagement{Status: domain.EngagementActive, Profile: domain.ProfileAPTInternal, Environment: domain.EnvironmentProduction}
    pol := domain.EngagementPolicy{ApprovalMode: domain.ApprovalModeRiskBased, CampaignRulesJSON: `[{"id":"r1","action_class":"recon","tool":"nmap_scan","risk_min":"low","risk_max":"high","environment":"production","decision":"auto_allow"}]`}
    d := policy.EvaluateV2(policy.ActionContext{Tool: "nmap_scan", ActionClass: "recon", Risk: "high", Engagement: eng, Policy: pol})
    require.Equal(t, policy.DecisionAutoAllow, d.Decision)
    d = policy.EvaluateV2(policy.ActionContext{Tool: "secretsdump", ActionClass: "credential_dump", Risk: "high", Engagement: eng, Policy: pol})
    require.Equal(t, policy.DecisionStepUp, d.Decision)
    /* explicit deny rule wins; medium risk auto_allow in lab, step_up in production; strict -> step_up; malformed rules JSON -> deny */
}
func TestCapTrackerExceededAndMetrics(t *testing.T) {
    /* IncrementAndCheck "actions" with max_actions=2 passes twice; third returns ErrCapExceeded (CapExceededError has Metric/Limit);
       test hosts/accounts/sessions/vms/cloud_resources/time_box_minutes/max_tokens counters; 0 time_box/tokens unlimited;
       injected store error fails closed; different runIDs isolated */
}
func TestApprovalRequestApproveConsumeSingleUse(t *testing.T) {
    /* seed engagement + caps policy; Request -> pending; Decide approve; Consume with matching hash -> consumed_at/consumed_ref set;
       second Consume same id -> ErrApprovalConsumed; wrong hash -> ErrApprovalHashMismatch; expired -> ErrApprovalExpired;
       denied/pending -> ErrApprovalInvalid; concurrent Consume goroutines -> exactly one succeeds */
}
func TestCanonicalApprovalHashDeterministicAndDomainSeparated(t *testing.T) {
    /* same fields -> same hash; field/map order independent; different kind/domain -> different hash; tampered args/policy -> mismatch */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/policy ./internal/approval ./internal/store -run 'TestEvaluateV2|TestCapTracker|TestApproval|TestCanonicalApprovalHash' -count=1` → FAIL.
- [ ] **Step 3: Implement** migration `000NN_v2_policy_approvals.sql` with explicit `-- +goose Down`: ALTER engagement_policies add four TEXT columns with defaults (`campaign_rules_json '[]'`, `caps_json '{}'`, `step_up_classes_json` default list, `allowed_capabilities_json '[]'`); ALTER approvals add TEXT columns `approval_kind 'tool_invocation'`, `session_id ''`, `session_action_id ''`, `plan_node_ids_json '[]'`, `blast_radius_json '{}'`, `cleanup_plan_json '{}'`, `consumed_at ''`, `consumed_ref ''`; CREATE `cap_counters(engagement_id, run_id, metric, value, updated_at, PRIMARY KEY(...))`. Update policy/approval store scans/writes with defaults; existing tests stay green. `EvaluateV2` precedence deny > step_up > auto_allow; step-up classes checked; fallback: low auto_allow, medium lab auto_allow/production step_up, high/critical/unknown step_up, strict step_up; malformed JSON fail-closed deny. Implement `approval_hash.go`, `approval.Service`, store `ConsumeApproval` transaction + sentinels, `CapTracker` metrics + fail-closed errors. Existing `internal/api/approvals.go` response fields updated in Task 14; no duplicate approval tables.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/policy ./internal/approval ./internal/store -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/domain/engagement.go internal/domain/security.go internal/policy/policy_v2.go internal/policy/caps.go internal/policy/approval_hash.go internal/policy/policy_v2_test.go internal/policy/caps_test.go internal/policy/approval_hash_test.go internal/approval/service.go internal/approval/service_test.go internal/store/migrations/000NN_v2_policy_approvals.sql internal/store/cap_counters.go internal/store/v2_policy_test.go internal/store/engagements.go internal/store/approvals.go && git commit -m "feat(v2): add campaign policy, step-up decisions, cap tracker and shared approvals"`

---

### Task 8: L3 scope gateway — validate/extend M6 `internal/rtnet` baseline + sandbox L3/L2 provisioning

**M6 baseline prerequisite (authoritative, decisions §2):** M6 Task 1/2/3 code has already landed before U1: `internal/rtnet/{snapshot,nftables,dnsserver,admin}.go`, `internal/l3policy/`, `cmd/pwnixnet/main.go`, `docker/pwnixnet.Dockerfile` (pinned base + nftables), `rtnet_audit_cursors` migration, and `sandbox` archive helpers. **Do not recreate or duplicate any of these files; this task validates the M6 contract with integration/contract tests and adds only U1-specific sandbox provisioning.** If a contract test exposes a gap in an M6 file, make the minimal fix in place, add a test, and record the change in the SDD ledger.

**Files:**
- Create: `internal/sandbox/netguard.go`, `internal/sandbox/netguard_test.go`, `internal/sandbox/l2.go`, `internal/sandbox/l2_test.go`, `internal/rtnet/contract_test.go`
- Modify: `internal/dind/client.go` (add `NetworkCreateWithOptions` only if M6 did not), `internal/sandbox/manager.go` (only U1 additions: `RtNetContainerID` field + EnsureNet/EnsureL3Segment wrappers if M6 lacks them), `docker/pwnixw.Dockerfile` (verify M6 already copies `/opt/pwnix-assets/pwnixnet`; modify only if missing)
- Explicitly do NOT create/duplicate: `internal/rtnet/snapshot.go`, `nftables.go`, `dnsserver.go`, `admin.go`, `internal/rtnet/adminclient.go`, `internal/rtnet/client.go` (Task 15 owns single client), `cmd/pwnixnet/main.go`, `docker/pwnixnet.Dockerfile`, `internal/l3policy/`.

**Interfaces (M6 baseline contract asserted by U1 tests):**
- `rtnet.RatePolicy{PacketsPerSecond, PacketBurst, ConnectionsPerMinute, ConnectionBurst, MaxConcurrent, DNSQueriesPerMinute, DNSBurst int}` with json snake_case (packet/connection/DNS fields only; no request-per-minute field name); spec 60 req/min burst 10 concurrent 2 maps to `ConnectionsPerMinute:60, ConnectionBurst:10, MaxConcurrent:2`; packet defaults `100/200`; DNS defaults `60/10`; DNS fields both 0 => conservative 60 q/min burst 10; neutral `l3policy.RatePolicy` + `l3policy.EffectiveL3Rate` converts to `rtnet.RatePolicy` only at M6 boundary; `domain` never imports `rtnet` (contract test checks imports).
- `PolicySnapshot{Version int64; Engagements map[string]EngagementNetPolicy}`; `EngagementNetPolicy{SegmentName, SegmentID, SegmentCIDR string; Allow []AllowRule; Exclude []string; DNSAllow []string; Rate RatePolicy}`; `AllowRule{CIDR, IP, Port, Protocol string}`; `ValidateSnapshot` rejects duplicate/overlapping segment CIDRs across all engagements, multicast/loopback/unspecified segment prefixes, invalid CIDR/port/protocol/segment-name; `GenerateNftables` matches source prefix `ip saddr <SegmentCIDR>` (or `ip6 saddr` for validated IPv6) — NOT `iifname`; input chain allows established/related, DNS 53 only from validated segment prefixes, parameterized admin TCP port (default 18081) on loopback/egress/trusted admin path, never from L3 segment prefixes; `Port:"any"` renders `meta l4proto <proto>`; `Applier` exported `Apply(ctx, script) error` fail-closed restoring last-good/base drop table; `NewAdminHandler(token string, current func() PolicySnapshot, apply func(PolicySnapshot) error, opts AdminOptions) http.Handler`; admin endpoints `/admin/health`, `/admin/policy`, `/admin/audit` all require bearer auth (`/health` alias if retained also requires bearer); `type Resolver interface{ LookupIPAddr(ctx, host) ([]net.IPAddr, error) }`; `NewDNSServer(current func() PolicySnapshot, resolver Resolver, now func() time.Time) *DNSServer` with `ListenAndServe(ctx, addr string) error`; DNS UDP 512-byte response cap/TC, per-engagement/pre-policy rate cap applied early, bounded TCP semaphore; persistent audit cursor table `rtnet_audit_cursors(engagement_id PK, last_seq, updated_at)` owned by M6 migration (U1 shares, never duplicates).
- `sandbox.Manager.EnsureNet(ctx context.Context, adminToken string) (sandbox.GuardEndpoint, error)` returns the existing `sandbox.GuardEndpoint` (do NOT invent a competing endpoint type); requires non-empty token; verifies/builds `rtnet:local` from embedded `/opt/pwnix-assets/pwnixnet` using existing guard image build pattern, runs with `CapAdd:["NET_ADMIN"]`, admin port on dind-net only, waits for bearer-authenticated `GET /admin/health` 200, stores `RtNetContainerID`; fails closed on non-200/401; never exposes admin to L3 segment.
- L3 segment provisioning exact signature: `type L3Segment struct { EngagementID, SegmentID, SegmentName, SegmentCIDR, NetworkID, AdminURL string }`; `sandbox.Manager.EnsureL3Segment(ctx context.Context, st *store.Store, engagementID, segmentID, segmentName, segmentCIDR string) (L3Segment, error)` — validates engagement/segment row in store, validates CIDR (no overlap with existing segment CIDRs or any dind network pools, rejects multicast/loopback/unspecified), ensures `EnsureNet`, creates/idempotently reuses dind internal L3 network labeled `rt.engagement`, `rt.segment`, `rt.profile=l3`, returns `NetworkID` + `AdminURL` from `GuardEndpoint.AdminURL`; concurrency-safe per engagement/segment; U2 Task 9/U3 Task 6 call this exact signature and use single `rtnet.AdminClient` from Task 15.
- L2 profile: `dind.NetworkCreateOptions{Name, Driver, Internal bool, Subnet string, Options map[string]string, Labels map[string]string} string, error` via `(*Client).NetworkCreateWithOptions`; `sandbox.Manager.EnsureL2Segment(ctx, engagementID, segmentID string, env domain.Environment) (string, error)` creates isolated macvlan/bridge (`com.docker.network.bridge.enable_ip_masquerade=false`, no default gateway) only when `env == domain.EnvironmentLab` (production returns `ErrL2RequiresLabApproval`), labels `rt.engagement`, `rt.segment`, `rt.profile=l2`; validates segment ID safe regex.

- [ ] **Step 1: Write failing tests**
```go
func TestRtnetBaselineContract(t *testing.T) {
    snap := rtnet.PolicySnapshot{Version: 1, Engagements: map[string]rtnet.EngagementNetPolicy{
        "eng-1": {SegmentName: "rt-eng-eng-1", SegmentID: "seg-1", SegmentCIDR: "10.10.0.0/24", Allow: []rtnet.AllowRule{{IP: "10.10.0.5", Port: "445", Protocol: "tcp"}}, Rate: rtnet.RatePolicy{PacketsPerSecond: 100, PacketBurst: 200, ConnectionsPerMinute: 60, ConnectionBurst: 10, MaxConcurrent: 2, DNSQueriesPerMinute: 60, DNSBurst: 10}},
    }}
    require.NoError(t, rtnet.ValidateSnapshot(snap))
    s1, err := rtnet.GenerateNftables(snap); require.NoError(t, err)
    s2, _ := rtnet.GenerateNftables(snap); require.Equal(t, s1, s2)
    require.Contains(t, s1, "policy drop"); require.Contains(t, s1, "10.10.0.5"); require.Contains(t, s1, "dport 445")
    require.Contains(t, s1, "ip saddr 10.10.0.0/24"); require.NotContains(t, s1, "iifname")
    /* bad CIDR; overlapping 10.10.0.0/24 + 10.10.0.0/25 rejected; multicast 224.0.0.0/4, loopback 127.0.0.0/8, unspecified 0.0.0.0/0 rejected */
    /* admin: /admin/health 401 no bearer / 200 bearer; /admin/policy 401 wrong bearer, 400 unknown field, 409 stale version; /admin/audit bearer */
    /* DNS caps effective rate: denied/malformed flood rate-limited early; resolved 169.254.169.254 or out-of-scope -> REFUSED; allowed in-scope -> NOERROR */
    /* audit cursor table exists (M6 migration); RatePolicy json snake_case round-trip */
}
func TestEnsureNetRequiresTokenAndReturnsGuardEndpoint(t *testing.T) { /* empty token error; fake dind provisioning returns existing sandbox.GuardEndpoint; health requires bearer */ }
func TestEnsureL3SegmentValidatesCIDRAndReusesGuardEndpoint(t *testing.T) { /* store seed engagement+segment; overlap/multicast/loopback rejected; valid returns L3Segment with AdminURL; idempotent second call; endpoint type is existing sandbox.GuardEndpoint */ }
func TestEnsureL2SegmentLabOnly(t *testing.T) { /* production -> ErrL2RequiresLabApproval; invalid segment ID rejected; lab creates network with labels + no masquerade */ }
func TestNetworkCreateWithOptionsSerialization(t *testing.T) { /* fake dind asserts POST /networks/create body options/subnet/labels */ }
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/rtnet ./internal/sandbox -run 'TestRtnetBaselineContract|TestEnsureNet|TestEnsureL3Segment|TestEnsureL2Segment|TestNetworkCreateWithOptions' -count=1` → FAIL.
- [ ] **Step 3: Implement**
  - First run M6 contract tests and verify baseline files exist; do not copy/recreate M6 `internal/rtnet` sources or `cmd/pwnixnet`/Dockerfile. If any M6 contract assertion fails, apply the minimal patch in the existing M6 file (not a duplicate file) + test, and record in SDD ledger.
  - `internal/rtnet/contract_test.go`: assert RatePolicy field/json/spec mapping + defaults, source-CIDR nftables (`ip saddr`, no `iifname`), ValidateSnapshot overlap/multicast/loopback/unspecified rejection, admin bearer `/admin/health`/`/admin/policy`/`/admin/audit`, `Applier` fail-closed last-good behavior, DNS 512 cap/early rate limit/semaphore, `rtnet_audit_cursors` migration presence, no `domain→rtnet` import, `l3policy` effective clamp (lowering global clamps engagement, never widens).
  - `sandbox/netguard.go`: implement U1 provisioning wrapper reusing M6 guard image pattern; require admin token; `EnsureNet` returns existing `GuardEndpoint`; wait bearer `/admin/health`; store `RtNetContainerID`; fail closed.
  - `sandbox/l2.go` + `dind.NetworkCreateWithOptions` (only if absent): implement L2 network creation and tests.
  - `sandbox/manager.go`: add `EnsureL3Segment` exact signature (store validation + CIDR overlap against all segments and dind network pools + labels + `GuardEndpoint.AdminURL`); concurrency-safe; no duplicate snapshot/table; persistent audit cursor is M6 table.
- [ ] **Step 4: Run focused tests + full suite/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/rtnet ./internal/sandbox -count=1 && docker compose run --rm gotool go test ./internal/l3policy -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/sandbox/netguard.go internal/sandbox/netguard_test.go internal/sandbox/l2.go internal/sandbox/l2_test.go internal/sandbox/manager.go internal/dind/client.go internal/rtnet/contract_test.go docker/pwnixw.Dockerfile && git commit -m "feat(v2): validate M6 rtnet baseline and add L3/L2 sandbox provisioning"` (only include files actually modified/created).

---

### Task 9: Canonical findings/evidence/PoC + verification gate (migration `000NN_v2_findings.sql`)

**Files:**
- Create: `internal/domain/findings.go`, `internal/store/migrations/000NN_v2_findings.sql`, `internal/store/findings.go`, `internal/verify/service.go`
- Test: `internal/store/v2_findings_test.go`, `internal/verify/service_test.go`

**Interfaces:**
- `domain.FindingStatus` (`candidate|unverified|verified|rejected`), `Severity` (`info|low|medium|high|critical`), `Finding` (+ `VerificationPolicy string` values `standard|research_repro`, default `standard`), `EvidenceKind`, `Evidence`, `POCLanguage`, `POCStatus` (`draft|verified|failed`), `POC`, `POCRunMode` (`lab_replica|in_scope_target`), `POCRunResult` (`pass|fail|error`), `POCRun`.
- Store: `CreateFinding/GetFinding/ListFindingsByRun/ListFindingsByEngagement/UpdateFindingStatus/CreateEvidence/ListEvidenceByFinding/ListEvidenceByRun/CreatePOC/GetPOC/ListPOCsByFinding/UpdatePOC/CreatePOCRun/ListPOCRunByFinding`; `CountMatchingLabReplicaPasses` helper (matching poc/script hash/expected check).
- `verify.Service{Store *store.Store; Now func() time.Time; MinLabReplays int}`: `MinLabReplays` configurable, `<=0` defaults to 1 (existing behavior: first passing `lab_replica` run verifies standard findings); research-origin findings with `VerificationPolicy == "research_repro"` require ≥2 matching `lab_replica` passes regardless of `MinLabReplays` (so one research pass never auto-verifies); U5 Task 11 extends `internal/verify/service.go` with `MarkVerifiedFromResearch` hook path + tests; U1 exports the matching-pass helper and policy check so U4/U5/U8 reuse it. Methods: `CreateFinding`, `AddEvidence`, `SubmitPOC`, `RecordPOCRun(ctx, domain.POCRun) (domain.POCRun, error)`, `OverrideFinding(ctx, findingID string, status domain.FindingStatus, reason string) error`, `RequiredLabReplays(f domain.Finding) int`, `MarkVerifiedFromResearch(ctx, findingID string, runIDs []string, reason string) error` hook stub returning `ErrResearchHookNotConfigured` until U5 Task 11 implements it.
  - `RecordPOCRun`: insert poc_run with canonical replay identity (poc id + script artifact id + expected check JSON hash); count matching `lab_replica` pass runs (must match same poc/script/expected check and be within engagement scope); if result==pass && mode==lab_replica && count >= RequiredLabReplays(f) → mark poc verified + `verification_hash` (sha256 of poc id + script artifact id + expected check JSON) and finding verified (unless rejected); if insufficient passes (including 1 pass under research_repro) leave poc draft/candidate and finding candidate/unverified; `in_scope_target` pass never verifies; fail/error leaves candidate/unverified; append events `poc_replayed` + (`finding_verified` when verified); no secret in payload.
  - `OverrideFinding` requires non-empty reason; appends `finding_override` event; rejects invalid transitions from rejected.

- [ ] **Step 1: Write failing tests**
```go
func TestVerificationPoliciesZeroOneTwoPasses(t *testing.T) {
    svc := &verify.Service{Store: st, MinLabReplays: 1} // default when <=0
    /* standard finding: 0 passes -> candidate; 1 pass in_scope_target -> candidate; 1 pass lab_replica -> verified */
    /* research_repro finding: 0 passes -> candidate; 1 lab_replica pass -> still candidate/unverified; 2 matching lab_replica passes -> verified */
    /* custom MinLabReplays=2 standard finding also requires 2 passes; fail/error run does not verify */
    /* events poc_replayed/finding_verified; VerifyEventChain ok */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/store ./internal/verify -run 'TestVerificationPolicies|TestFinding' -count=1` → FAIL.
- [ ] **Step 3: Implement** migration `000NN_v2_findings.sql` with explicit `-- +goose Down`: tables `findings(..., engagement_id TEXT NOT NULL, run_id TEXT NOT NULL DEFAULT '', verification_policy TEXT NOT NULL DEFAULT 'standard', ...)`, `evidence(id PK, finding_id FK findings ON DELETE SET NULL, ...)`, `pocs(id PK, finding_id FK findings ON DELETE CASCADE, ...)`, `poc_runs(id PK, poc_id FK pocs CASCADE, finding_id FK findings CASCADE, ...)`; store CRUD with enum validation and `ErrNotFound`; verify service state machine + configurable `MinLabReplays` + research repro 2-pass policy + events through `Store.AppendEvent`; include `sha256` helper with `crypto/sha256`. U5 Task 11 extends this file with `MarkVerifiedFromResearch` and 0/1/2/out-of-scope tests; U4 uses `RequiredLabReplays`.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/store ./internal/verify -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/domain/findings.go internal/store/migrations/000NN_v2_findings.sql internal/store/findings.go internal/store/v2_findings_test.go internal/verify && git commit -m "feat(v2): add canonical findings/evidence/PoC and verification gate"`

---

### Task 10: ATT&CK, persistence, cleanup, case links & experiments store (migration `000NN_v2_attack_cleanup.sql`)

**Files:**
- Create: `internal/domain/attack.go`, `internal/domain/research.go`, `internal/store/migrations/000NN_v2_attack_cleanup.sql`, `internal/store/attack.go`, `internal/store/cleanup.go`, `internal/store/experiments.go`
- Test: `internal/store/v2_attack_test.go`

**Interfaces:**
- `AttackStep`, `PersistenceItem` (`RollbackStatus`: `pending|done|failed|not_required`), `CleanupAction` (`CleanupKind`: `session|persistence|account|cloud_resource|file|dns|other`; `CleanupStatus`: `pending|running|done|failed|skipped`), `CaseLink` (`hypothesis_parent|hypothesis_experiment|evidence_for`), `Experiment`.
- Store: `CreateAttackStep/ListAttackStepsByRun/ListAttackStepsByEngagement`, `CreatePersistenceItem/UpdatePersistenceRollbackStatus/ListPersistenceItemsByRun`, `CreateCleanupAction/GetCleanupAction/UpdateCleanupAction/ListCleanupActionsByRun/ListPendingCleanupActionsByEngagement`, `CreateCaseLink/ListCaseLinks`, `CreateExperiment/UpdateExperiment/ListExperimentsByRun`.

- [ ] **Step 1: Write failing test**
```go
func TestCleanupActionLifecycleAndAttestation(t *testing.T) {
    st := newTestStore(t); engID := seedV2Engagement(t, st)
    ca := domain.CleanupAction{ID: "clean-1", EngagementID: engID, RunID: "run-1", Kind: domain.CleanupKindSession, TargetRef: "session:sess-1", Status: domain.CleanupStatusPending}
    require.NoError(t, st.CreateCleanupAction(ctx, ca))
    require.NoError(t, st.UpdateCleanupAction(ctx, ca.ID, domain.CleanupStatusRunning, "", ""))
    require.NoError(t, st.UpdateCleanupAction(ctx, ca.ID, domain.CleanupStatusDone, "art-result", `{"verified":true}`))
    got, err := st.GetCleanupAction(ctx, ca.ID); require.NoError(t, err); require.Equal(t, domain.CleanupStatusDone, got.Status)
    /* persistence rollback transition + case link + experiment round-trip */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/store -run 'TestCleanupActionLifecycle|TestAttack' -count=1` → FAIL.
- [ ] **Step 3: Implement** migration `000NN_v2_attack_cleanup.sql` (explicit `-- +goose Down`) tables per spec §3.6/§3.8 (`attack_steps`, `persistence_items`, `cleanup_actions`, `case_links` FK to `case_items`, `experiments`); store CRUD/validations/indices.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/store -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/domain/attack.go internal/domain/research.go internal/store/migrations/000NN_v2_attack_cleanup.sql internal/store/attack.go internal/store/cleanup.go internal/store/experiments.go internal/store/v2_attack_test.go && git commit -m "feat(v2): add attack timeline, cleanup actions and experiment store"`

---

### Task 11: Resource locks + parallel scheduler (migration `000NN_v2_resource_locks.sql`)

**Files:**
- Create: `internal/store/migrations/000NN_v2_resource_locks.sql`, `internal/store/locks.go`, `internal/engine/parallel.go`
- Modify: `internal/engine/engine.go`, `internal/engine/scheduler.go`
- Test: `internal/store/v2_locks_test.go`, `internal/engine/parallel_test.go`

**Interfaces:**
- `domain.ParseNodeResources(node domain.Node) ([]string, error)` parses `InputJSON.resources` (`[]string`, max 32, dedupe/sort; malformed JSON error).
- Store: `AcquireResourceLocks(ctx, keys []string, runID, nodeID string, ttl time.Duration, now time.Time) (bool, []string, error)`, `RenewResourceLocks(...) error`, `ReleaseResourceLocks(ctx, keys, nodeID) error`.
- Engine `Config.MaxConcurrentNodes int` (0 or 1 = serial, preserving M3 tests); parallel dispatch executes up to N ready nodes concurrently, acquiring resource locks first; on `errPaused/errStopped` cancels run context; node errors cancel siblings and surface through existing error handling; releases locks on completion/error; preserves plan-before-agents ordering and report creation after all non-report terminal.

- [ ] **Step 1: Write failing tests**
```go
func TestParallelNodesRespectResourceLocks(t *testing.T) {
    /* real store/engine + fakes: nodes A(resource asset:1), B(asset:1), C(asset:2); MaxConcurrentNodes=3.
       Assert A and C overlap, B never overlaps A, B runs after A releases lock. */
}
func TestDefaultEngineRemainsSerial(t *testing.T) { /* unset MaxConcurrentNodes -> one node at a time */ }
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/engine ./internal/store -run 'TestParallelNodes|TestDefaultEngineRemainsSerial|TestResourceLocks' -count=1` → FAIL.
- [ ] **Step 3: Implement** `000NN_v2_resource_locks.sql` (explicit `-- +goose Down`): `node_resource_locks(resource_key TEXT PK, run_id TEXT NOT NULL, node_id TEXT NOT NULL, lease_expires_at TEXT NOT NULL, updated_at TEXT NOT NULL)`; store transactional acquire (BEGIN IMMEDIATE, delete expired, insert free keys, rollback on conflict returning false+conflicts), renew/release; `parallel.go` scheduler refactor with goroutine results channel, semaphore, locks; update `engine.go` fields/`New`; preserve existing `pickReadyNode` behavior where serial.
- [ ] **Step 4: Run engine tests + full suite/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/engine ./internal/store -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/store/migrations/000NN_v2_resource_locks.sql internal/store/locks.go internal/store/v2_locks_test.go internal/engine/engine.go internal/engine/scheduler.go internal/engine/parallel.go internal/engine/parallel_test.go && git commit -m "feat(v2): add resource locks and parallel node scheduling"`

---

### Task 12: Cleanup orchestrator + new node types

**Files:**
- Create: `internal/engine/cleanup.go`, `internal/engine/cleanup_test.go`, `internal/engine/node_types_test.go`
- Modify: `internal/domain/run.go`, `internal/engine/engine.go`, `internal/engine/scheduler.go`, `internal/engine/run.go`

**Interfaces:**
- Node types added: `session`, `vm`, `experiment`, `verification`, `cleanup`, `report_render`; `NodeType.Valid()` updated.
- `CleanupOrchestrator{Store *store.Store; Runtimes map[string]runtime.RuntimeProvider; Executors map[domain.CleanupKind]CleanupExecutor; Now func() time.Time}`; `type CleanupExecutor interface{ Execute(ctx, domain.CleanupAction) (resultArtifactID, attestationJSON string, err error) }`; `RunForRun(ctx, runID string) (CleanupReport, error)`; `CleanupReport{RunID string; Actions []domain.CleanupAction; AttestationJSON string}`.
  - Pending/running actions: mark running; default session executor reads metadata JSON `{"container_id":"..."}` and calls runtime.Cleanup; other kinds use registered executor else error; error retried once then mark failed + event `cleanup_failed`; success marks done + event `cleanup_action`; final `cleanup_attestation` event with `{run_id, all_done, actions:[{id,kind,status}]}`; idempotent.
- Engine Config adds `Cleanup *CleanupOrchestrator`, `VerificationRunner VerificationRunner` (interface `Replay(ctx, runID, nodeID, inputJSON string) (verify.POCRun, error)`), `Runtimes map[string]runtime.RuntimeProvider`, `NodeHandlers map[domain.NodeType]NodeHandler` (interface `Handle(ctx, run, node) error`).
  - `executeNode` handles `cleanup` (runs cleanup for run), `verification` (calls VerificationRunner; node output JSON), and dispatches `session/vm/experiment/report_render` via registered `NodeHandlers` else fails node clearly.
  - `finalizeCompleted`, `markStopped`, `failRun` best-effort call `Cleanup.RunForRun(detachedCtx, runID)` when Cleanup configured; cleanup failure doesn't undo terminal state but records events.
  - Replan: add `Engine.ReplanPending(ctx, runID string, plan agents.PlanResult) error` that applies only `AddNodes`/`CancelNodeIDs`/`Edges` to nodes currently `pending` (reject cancelling done/running/waiting nodes, reject new edges referencing terminal nodes unless depends_on satisfied), appends `plan_replanned` event with counts; test cancelling/running node returns error and pending nodes update transactionally (`internal/engine/replan_test.go`).

- [ ] **Step 1: Write failing tests**
```go
func TestCleanupOrchestratorRetriesOnceThenEscalates(t *testing.T) {
    /* real store + fake executor: action fails once then succeeds -> done; second always fails -> failed after 2 attempts + cleanup_failed event; attestation all_done=false */
}
func TestVerificationNodeUsesRunner(t *testing.T) { /* engine node type verification invokes fake VerificationRunner -> node done, output has result */ }
func TestUnknownNodeHandlerFailsNode(t *testing.T) { /* node type session without handler -> node failed with clear error */ }
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/engine -run 'TestCleanupOrchestrator|TestVerificationNode|TestUnknownNodeHandler' -count=1` → FAIL.
- [ ] **Step 3: Implement** `domain/run.go` node types; `cleanup.go`; `engine.go` fields/New; scheduler `executeNode` dispatch + terminal cleanup calls; session/vm node handlers call shared `CapTracker.IncrementAndCheck` for `sessions`/`vms` before side effects and emit `cap_reached` on `policy.ErrCapExceeded` (fail closed on counter errors); tests.
- [ ] **Step 4: Run full engine tests + full suite/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/engine -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/domain/run.go internal/engine/cleanup.go internal/engine/cleanup_test.go internal/engine/node_types_test.go internal/engine/engine.go internal/engine/scheduler.go internal/engine/run.go && git commit -m "feat(v2): add cleanup orchestrator and new engine node types"`

---

### Task 13: Per-node approval + caps enforcement across metrics

**Files:**
- Modify: `internal/engine/engine.go`, `internal/engine/scheduler.go`, `internal/engine/worker.go`, `internal/engine/run.go`
- Test: `internal/engine/approval_v2_test.go`, `internal/engine/caps_engine_test.go`

**Interfaces:**
- Engine Config adds `Caps *policy.CapTracker`, `Approvals *approval.Service`.
- Caps: before each `Tools.Execute` attempt in `executeToolCall`/`executeApprovedToolCall`, call `Caps.IncrementAndCheck(ctx, run.EngagementID, run.ID, "actions", 1)`; also check `time_box_minutes` at tool boundary against elapsed run time and `max_tokens` from model usage when accounting is available in the engine (increment after response/usage, pause before next model/tool step); on `policy.ErrCapExceeded` append event `cap_reached` `{run_id, node_id, metric, limit, value}` (from `*policy.CapExceededError`), mark run paused, return `errPaused` without executing the side effect; any other `CapTracker`/store error fails closed (no tool execution, node/run failed with clear error) and emits `cap_counter_error`. Metrics `hosts|accounts|sessions|vms|cloud_resources` are checked at their service/API points in Task 14/Task 15 and expose the same helper for U2/U3/U5; all `cap_reached` events are structured and tested.
- Per-node approval: new sentinel `errWaitingApproval`; on approval needed, create (or reuse pending) approval record via shared `approval.Service.Request` with canonical `policy.CanonicalApprovalHash` payload (effective action class/policy + validated args + image digest/network mode etc., kind `tool_invocation`), save awaiting state + checkpoint + `approval_requested` event carrying `approval_id`/`approval_hash`, node stays `waiting_approval`, return `errWaitingApproval` (no run pause yet). On retry/resume, atomically consume the approved record via `approval.Service.Consume` (single-use; replay/second consume returns `ErrApprovalConsumed` and blocks execution); record consumed ref `invocation:<id>`. Scheduler continues other ready nodes; when no node is ready/running and at least one node is waiting_approval → mark run paused (`run_paused` reason `approval_required`) and return nil. `ResumeRun` for a running run with waiting_approval nodes enqueues a resume job (so approval decision triggers progress); paused/queued behavior unchanged. Existing single-node approval tests remain valid (run ends paused awaiting approval).

- [ ] **Step 1: Write failing tests**
```go
func TestApprovalDoesNotBlockIndependentNode(t *testing.T) {
    /* plan with node A (requires approval tool call) + independent node B:
       A pauses waiting_approval with pending approval_id/hash, B runs to done; run paused only after B done;
       DecideApproval + Engine.ResumeRun enqueues resume; A consumes once and completes; replay retry rejected. */
}
func TestCapsPauseRunWithCapReachedEvent(t *testing.T) {
    /* caps max_actions=1: second tool call hits ErrCapExceeded -> run paused, cap_reached event has metric/limit, tool not executed */
    /* time_box_minutes/max_tokens caps pause; forced counter store error fails closed (no tool call) + no cap bypass */
    /* sessions/vms cap checks via runner/handler paths emit cap_reached and fail closed on counter error */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/engine -run 'TestApprovalDoesNotBlock|TestCapsPauseRun' -count=1` → FAIL.
- [ ] **Step 3: Implement** refactor `pauseForApproval`, scheduler handling, `ResumeRun` default branch, caps checks/increments + `cap_reached`/fail-closed events, shared approval request/consume atomic single-use; preserve existing M3 approval tests.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/engine -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/engine && git commit -m "feat(v2): add per-node approval flow and caps enforcement across metrics"`

---

### Task 14: Session job pipeline + V2 API endpoints (sessions/loot/approvals/policy/findings)

**Files:**
- Create: `internal/engine/session_job.go`, `internal/engine/session_job_test.go`, `internal/api/v2_topology.go`, `internal/api/v2_vault.go`, `internal/api/v2_loot.go`, `internal/api/v2_policy.go`, `internal/api/v2_approvals.go`, `internal/api/v2_sessions.go`, `internal/api/v2_findings.go`, `internal/api/v2_test.go`, `internal/api/v2_loot_test.go`, `internal/api/v2_approvals_test.go`
- Modify: `internal/api/server.go`, `internal/api/engagements.go`, `internal/api/approvals.go`, `internal/engine/jobs.go`, `internal/engine/engine.go`, `cmd/pwnixd/main.go`

**Interfaces:**
- Consumes `Engine.Runtimes`/`Config.Runtimes`, `Engine.Artifacts` (`Config.Artifacts *artifacts.Store`), `Redactor *vault.Redactor`, `Vault *vault.Service`, `Verify *verify.Service`, `Approvals *approval.Service`, `Caps *policy.CapTracker`, `Config.SessionTTL time.Duration` (default 60m), `Config.MaxConcurrentNodes`; produces `Engine.EnqueueSessionOp(ctx, op SessionOpPayload) (string, error)` enqueuing job kind `session_op`; `HandleJob` dispatches `session_op` to `ExecuteSessionOp`. Base `SessionOpPayload` ops are exactly `start|health|rotate|stop|exec|file_upload|file_download` (+ `SessionID, ActionID, ApprovalID, ApprovalHash string`, input validation per op); U3 Task 1 extends the recorded op enum with `service_action|listener|route` and registers dispatch handlers without changing U1 base op semantics.
  - `start`: load `creating` session; resolve policy + caps (`sessions`; `vms` when kind `vm`, fail closed on counter error, emit `cap_reached` and return error on exceed); derive `WorkloadSpec` from session (`Provider` mapping `dind|qemu|cloud`, `ImageRef`, `MetadataJSON` networks/env/cmd, `secret_refs` adapted 1:1 to `runtime.SecretBindings` with `credential_ref` IDs via vault resolver, session ID label, `Environment`, `AllowedCapabilities` from engagement policy allowlist); runtime.Create→Start; update session running with container id + expires_at TTL (default 60m); append `session_created` event; fail session status on error.
  - `health`: inspect running workload (container/VM state) via runtime Stats/Reconcile; update session status/emit `session_health` event; fail closed if missing/unhealthy.
  - `rotate`: resolve `secret_refs` from vault and re-inject (env for next exec; post-start file upload mode 0400/0444 for running container); append `session_rotated`; requires step-up approval kind `session_action`; fails closed `ErrSecretUnavailable` leaving session unchanged.
  - `exec`: load session running + action pending; runtime.Exec with action InputJSON command (`{"cmd":[...]}`) resolving vault `SecretBindings` at execution time; redact stdout/stderr via `vault.Redactor` before persistence; require `Artifacts *artifacts.Store`; write artifact trust untrusted media text/plain and set `OutputArtifactID`; update action done/failed; append `session_action` event (redacted snippet ≤500 runes). If Artifacts nil return clear error.
  - `file_upload`: input JSON `{path, artifact_id}` (or `content` ≤1MiB) validates relative path no traversal, loads artifact, redacts/validates, injects via post-start `ContainerPutArchive` (mode 0400 credential/0444 data, uid/gid 65532) and records `session_file_upload`; `file_download`: bounded read from runtime/exec (≤1MiB), redacts, stores untrusted artifact and sets action output; both require approval when policy says step-up and record `session_action` events without plaintext secrets.
  - `stop`: runtime.Stop/Cleanup; update session stopped/cleaned; append `session_stopped`; idempotent; also creates/closes cleanup action.
  - Approval enforcement: API/session handlers evaluate `policy.EvaluateV2`; when not `auto_allow`, call `Approvals.Request` with kind `session_action` (or `cloud_action`/`service_action` where applicable) and canonical hash `policy.CanonicalApprovalHash` binding op + engagement/session/action + validated args + image ref/network; return 409 `{error:"step_up_required", approval_id, approval_hash, required_classes:[...]}` without creating side-effect row/job. Retry must include `approval_id`+`approval_hash`; handler calls `Approvals.Consume(ctx, id, hash, actorKind, ref)` atomically before side effect; consumed/expired/mismatch/replay return 409/400 and no job/side effect.
  - Cap enforcement at service/API points: asset host create → `hosts`; credential/account create → `accounts`; session create → `sessions`; VM session create → `vms`; cloud asset/resource create → `cloud_resources`; `time_box_minutes`/`max_tokens` in engine Task 13; all check/increment via `policy.CapTracker.IncrementAndCheck` after validation before side effect, fail closed on counter error, append `cap_reached` event with `{engagement_id, run_id (empty for non-run), metric, limit, value}` and return 409 `cap_reached` from API (engine path pauses run with `errPaused`). U2/U3/U5 call the same helper at their service points.
- API routes (auth protected; all return 401 without bearer):
  - Engagements request/response add `profile`/`environment` with validation/defaults.
  - `GET /api/v1/engagements/{id}/topology`; `POST/GET /api/v1/engagements/{id}/assets`; `POST/GET /api/v1/engagements/{id}/segments`. Asset creation enforces `hosts` cap.
  - `GET/POST /api/v1/engagements/{id}/credentials` (masked; create seals via `vault.Service`; event `credential_added` without secret; never echo plaintext); `POST /api/v1/credentials/{id}/revoke` (event); credential create enforces `accounts` cap.
  - **Loot:** `GET /api/v1/loot?engagement_id=` masked list (title/metadata redacted, secret omitted, `secret_masked:"****"`/`has_secret`); `POST /api/v1/loot` body `{engagement_id, kind, title, asset_id, artifact_id, metadata_json, secret (optional), secret_kind (required only when secret present)}` creates via vault rules (redacts title/metadata, seals secret, returns masked view only, event `loot_added` without secret); `PUT /api/v1/loot/{id}` updates via vault rules (metadata/title redacted, optional secret replace, never echoes plaintext, cross-engagement returns 404); tests redaction/authz/no plaintext in DB raw bytes/responses/events.
  - `GET/PUT /api/v1/engagements/{id}/policy/campaign` (campaign_rules, caps, step_up_classes, allowed_capabilities JSON validated against policy parser + capability allowlist `NET_RAW|NET_ADMIN`, unknown capability 400; event `policy_rule_changed`).
  - **Approvals:** `POST /api/v1/approvals` request body (approval_kind enum, engagement_id, run_id/node_id/plan/session refs, payload fields; server computes canonical `approval_hash` via `policy.CanonicalApprovalHash`, generates pending row via `approval.Service.Request`, returns 201 `{approval_id, approval_hash, ...}`); `GET /api/v1/approvals?status=&engagement_id=` list all statuses with `approval_kind`, `session_id`, `session_action_id`, `consumed_at`, `consumed_ref`; existing decide routes `POST /api/v1/approvals/{id}/approve` and `POST /api/v1/approvals/{id}/deny` updated to use `approval.Service.Decide` and response fields. Step-up handlers for tool/session/cloud/service/poc/research actions create pending approval on 409 and consume atomically on retry; shared API/service used by U2–U5/U8, no duplicate tables/routes. Tests request→approve→consume→replay rejected, double-consume race, expired/tamper, 409 includes server-created approval_id+approval_hash+required classes.
  - **Sessions:** `POST /api/v1/sessions` body `{engagement_id, kind, image_ref, segment_id, provider, metadata}` (provider optional default `dind`, accepts spec alias `container`), policy/caps check, auto_allow → create `creating` row + enqueue `start` op + 202 `{session, job_id}`; step_up → 409 with pending approval, no row; retry with approval consumes then creates/enqueues. `GET /api/v1/sessions?engagement_id=`; `POST /api/v1/sessions/{id}/stop`; `POST /api/v1/sessions/{id}/actions` body `{action:<base op>, command/path/artifact_id..., approval_id, approval_hash}` validates op allowed base set (U3 extends), creates `session_action` pending, enqueues `session_op` (approval required/consumed atomically); `GET /api/v1/sessions/{id}/actions` list; logs read stored artifact.
  - `GET /api/v1/runs/{id}/findings`; `POST /api/v1/findings`; `GET/POST /api/v1/findings/{id}/evidence` (via `verify.Service`; `api.Deps` add `Verify *verify.Service`, `Vault *vault.Service`, `Approvals *approval.Service`, `Caps *policy.CapTracker` — 503 if nil where required). Findings response includes `verification_policy`.
  - Tool registry hook: `/api/v1/tools` already lists from M6 Task 4 shared registry; U1 does not edit `internal/engine/kbtools.go` dispatch; session tools/executor use existing toolexec interfaces; U1 registers no duplicate internal tools.
- `RunController` interface extended with `EnqueueSessionOp(ctx, SessionOpPayload) (string, error)` implemented on `*Engine` (add method to interface; no type assertion); update API test fakes mechanically.

- [ ] **Step 1: Write failing tests** (`internal/engine/session_job_test.go`, `internal/api/v2_test.go`, `internal/api/v2_loot_test.go`, `internal/api/v2_approvals_test.go`)
```go
func TestSessionOpsStartHealthRotateExecFilesStop(t *testing.T) {
    /* real store + fake runtime recording calls: start -> running/container id/event/caps sessions;
       health -> session_health; rotate re-resolves secret binding + event; exec -> output artifact stored (trust untrusted), action done, secret-free event;
       file_upload/post-start archive mode 0400; file_download redacted artifact; stop -> cleaned idempotent; caps exceeded emits cap_reached + no side effect */
}
func TestV2APIValidationMaskingAuthAndLoot(t *testing.T) {
    /* 401 without token; POST credential returns no plaintext, GET masked "****"; topology CRUD; hosts/accounts cap reached -> 409 + cap_reached event;
       POST/PUT loot stores no plaintext secret in DB/response/event, list masked, cross-engagement 404;
       campaign policy invalid JSON / unknown capability -> 400; findings create/list */
}
func TestApprovalsAPIRequestDecideConsumeReplay(t *testing.T) {
    /* POST /api/v1/approvals -> pending approval_id/hash; approve route; step-up session create returns 409 with approval_id/hash;
       retry consumes atomically -> 202; replay with same id/hash -> 409 ErrApprovalConsumed; expired/tamper rejected; GET list includes consumed fields */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/engine ./internal/api -run 'TestSessionOps|TestV2API|TestApprovalsAPI' -count=1` → FAIL.
- [ ] **Step 3: Implement** engine session job (ops + caps + approval consume), API handlers/routes for topology/credentials/loot/policy/approvals/sessions/findings, engagement/approval response fields, `cmd/pwnixd/main.go` wiring Vault/Verify/Approvals/Caps into `api.Deps` (rtd stays without dind/runtime), tests; update existing API test fakes for new RunController method; no secret in any response/event/log.
- [ ] **Step 4: Run tests/vet/gofmt in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/engine ./internal/api -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l .`
- [ ] **Step 5: Commit** `git add internal/engine/session_job.go internal/engine/session_job_test.go internal/engine/jobs.go internal/engine/engine.go internal/api cmd/pwnixd/main.go && git commit -m "feat(v2): add session job pipeline, shared approvals, loot and V2 API endpoints"`

---

### Task 15: Hybrid lab-apt + QEMU profile + rtw/rtd wiring + config + single rtnet AdminClient

**Files:**
- Create: `docker/lab-samba-ad.Dockerfile`, `docker/lab-samba-ad-entrypoint.sh`, `docker/lab-apt-member.Dockerfile`, `scripts/pwnix-lab-apt.sh`, `scripts/lab-apt-smoke.sh`, `internal/engine/reconcile.go`, `internal/engine/reconcile_test.go`, `internal/rtnet/client.go`, `internal/rtnet/client_test.go`
- Modify: `compose.yaml`, `internal/config/config.go`, `internal/config/config_test.go`, `cmd/pwnixd/main.go`, `cmd/pwnixw/main.go`, `cmd/pwnixw/main_test.go`
- Test: `internal/config/config_v2_test.go`, `cmd/pwnixw/main_test.go` additions, `internal/engine/reconcile_test.go`, `internal/rtnet/client_test.go`

**Interfaces:**
- Config adds `MaxConcurrentNodes int` (`PWNIX_MAX_CONCURRENT_NODES`, default 4), `SessionTTL time.Duration` (`PWNIX_SESSION_TTL`, default 60m), `ReconcileInterval time.Duration` (`PWNIX_RECONCILE_INTERVAL`, default 60s), `MinLabReplays int` (`PWNIX_MIN_LAB_REPLAYS`, default 1); parse + validate >0 (MinLabReplays >=1); tests.
- **Single rtnet admin client** `internal/rtnet/client.go` (if M6 Task 3 already created this file with this exact contract, verify/extend only and never create a second client; M6 must not add `internal/rtnet/adminclient.go`): `type AuditEntry` reused from M6 admin response types (no duplicate type); `type AdminClient struct{ BaseURL, Token string; HTTP *http.Client }`; `NewAdminClient(baseURL, token string, httpClient *http.Client) *AdminClient` (default timeout 5s); `Health(ctx context.Context) error` = GET `/admin/health` with `Authorization: Bearer <token>`, 200 else error; `PushPolicy(ctx context.Context, snapshot PolicySnapshot) (int64, error)` = POST `/admin/policy` bearer JSON snapshot, returns accepted version (409 stale and non-2xx errors surfaced); `AuditSince(ctx context.Context, since int64) ([]AuditEntry, int64, error)` = GET `/admin/audit?since=<since>` bearer returning entries+cursor. Tests with httptest cover 200/401/409/500, bearer header, JSON body, `since` query, `/admin/health` not `/health`. No duplicate client in M6/Task 8.
- `compose.yaml`: network `lab-apt-net` with ipam `${PWNIX_LAB_APT_SUBNET:-172.33.10.0/24}`; profile `lab-apt` services `samba-ad` (build `docker/lab-samba-ad.Dockerfile`, env `PWNIX_SAMBA_REALM=LAB.RT`, `PWNIX_SAMBA_DOMAIN=LAB`, `PWNIX_SAMBA_ADMIN_PASSWORD` default `LabPassw0rd!` documented lab-only, static IP `${PWNIX_LAB_APT_IP:-172.33.10.10}`, healthcheck LDAP/445) and `member` (build `docker/lab-apt-member.Dockerfile`, network `lab-apt-net`); profile `qemu-windows` service `qemu-windows` build `docker/qemu-runner.Dockerfile`, volume `pwnix-lab-vm-images:/data`, command `qemu-system-x86_64 -m 4096 -smp 2 -drive file=/data/windows.qcow2,if=virtio -nographic -no-reboot`. Do not attach lab-apt/qemu to control or dind-net.
- **Base image provisioning note:** `runtime.QEMURuntime.Create` validates host `ImageDir/<ref>` but helper/runner containers read `/data/<ref>` from the named `DataVolume` (compose `pwnix-lab-vm-images:/data`); Task 15 wiring/config must provision matching base qcow2 images into that DataVolume or real helpers fail with a missing backing file. Also QEMU Reset requires a prior Snapshot and a stopped/quiesced runner (see Task 6 notes).
- `docker/lab-samba-ad.Dockerfile`: `FROM debian:bookworm-slim`, `apt-get install -y --no-install-recommends samba samba-dsdb-modules samba-vfs-modules ldap-utils krb5-user`, copy entrypoint; entrypoint (bash) if `/var/lib/samba/private/sam.ldb` missing runs `samba-tool domain provision --use-rfc2307 --realm="$PWNIX_SAMBA_REALM" --domain="$PWNIX_SAMBA_DOMAIN" --adminpass="$PWNIX_SAMBA_ADMIN_PASSWORD" --dns-backend=SAMBA_INTERNAL --server-role=dc --option="dns forwarder=1.1.1.1"` then `exec samba -i -M single`; no secrets baked in file.
- `docker/lab-apt-member.Dockerfile`: `FROM alpine:3.22`, `apk add --no-cache samba-client openldap-clients krb5`, entrypoint sleep.
- `scripts/pwnix-lab-apt.sh` (`up|down|status|help`, `COMPOSE_PROJECT_NAME` pinned, respects `PWNIX_LAB_APT_SUBNET`/`PWNIX_LAB_APT_IP`).
- `scripts/lab-apt-smoke.sh`: syntax/compose config checks always; with `PWNIX_LAB_APT_LIVE=1` runs `docker compose --profile lab-apt up -d --wait`, verifies via `member` container `ldapsearch -x -H ldap://<ip> -s base namingContexts` contains `DC=lab,DC=rt`, `nc -z <ip> 88/389/445`; cleanup unless `PWNIX_KEEP_LAB_APT=1`.
- Wiring:
  - `cmd/pwnixd/main.go`: build `vault.Service`, `verify.Service{MinLabReplays: cfg.MinLabReplays}`, `approval.Service`, `policy.CapTracker`, pass `Vault`, `Verify`, `Approvals`, `Caps` in `api.Deps` (wired in Task 14); rtd stays without dind/runtime; verify `rtw ready` preservation not in rtd.
  - `internal/engine/reconcile.go` + test: `ReconcileOrphans(ctx, st, runtimes, logger, now) error` lists active engagements, runtime.Reconcile per provider, compares container IDs against non-terminal sessions (`creating|running`), force-cleans orphan containers and appends `orphan_cleaned` event (use engine detached ctx; test with fake runtime + real store). rtw runs it at startup and every `ReconcileInterval`.
  - `cmd/pwnixw/main.go`: after guard health, generate second random admin token, call `manager.EnsureNet(ctx, netAdminToken)` which returns existing `sandbox.GuardEndpoint`; build single `rtnet.NewAdminClient(endpoint.AdminURL, netAdminToken, httpClient)` and fail closed unless `client.Health(ctx)` succeeds on bearer `GET /admin/health` (no `/health` path, no `NetAdminClient`, no bootstrap policy push needed; `PushPolicy`/`AuditSince` stay available for M6 gateway/U2). Create `vault.Service{Store: st, Sealer: sealer}`, `approval.Service{Store: st, Now: now}`, `verify.Service{Store: st, Now: now, MinLabReplays: cfg.MinLabReplays}`, `dindRuntime`, `qemuRuntime`, `Runtimes` map, `artifacts.Store`, `policy.CapTracker`, `CleanupOrchestrator` with session executor; `engine.New(Config{..., MaxConcurrentNodes: cfg.MaxConcurrentNodes, SessionTTL: cfg.SessionTTL, Runtimes: runtimes, Artifacts: artStore, Cleanup: cleanup, Caps: capTracker, Approvals: approvals, Redactor: redactor, Verify: verifySvc})`; start worker loop; log `"rtw ready"` preserved; reconcile goroutine with ctx and wait on shutdown; `docker/pwnixw.Dockerfile` already copies rtnet asset from M6 Task 3 (verify only); M6 Task 4 internal tool registry remains sole owner (no edits to `kbtools.go` dispatch).
  - `cmd/pwnixw/main_test.go`: add tests for config defaults/wiring helper (including rtnet client endpoint health failure fail-closed) and keep existing generateAdminToken test.
- [ ] **Step 1: Write failing tests** (`config_v2_test.go` env parsing; `internal/engine/reconcile_test.go` orphan cleanup; `internal/rtnet/client_test.go` AdminClient; `scripts` checks) → FAIL.
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/config ./internal/engine ./internal/rtnet -run 'TestConfigV2|TestReconcileOrphans|TestAdminClient' -count=1` → FAIL.
- [ ] **Step 3: Implement** config, compose services, Dockerfiles/scripts, single rtnet AdminClient (`Health`/`PushPolicy`/`AuditSince`, `/admin/health`), reconcile helper + rtw/rtd wiring; verify `bash -n scripts/pwnix-lab-apt.sh scripts/lab-apt-smoke.sh` and `docker compose --profile lab-apt --profile qemu-windows config >/dev/null` (qemu profile config valid without running). No host commands.
- [ ] **Step 4: Run focused + full tests/vet/gofmt + compose config in Docker.**
  - Verify: `docker compose run --rm gotool go test ./internal/config ./internal/engine ./internal/rtnet -count=1 && docker compose run --rm gotool go test ./... -count=1 && docker compose run --rm gotool go vet ./... && docker compose run --rm gotool gofmt -l . && docker compose run --rm gotool sh -lc 'bash -n scripts/pwnix-lab-apt.sh scripts/lab-apt-smoke.sh' && docker compose --profile lab-apt --profile qemu-windows config >/dev/null` (Dockerfile build validation: `docker compose build rtw rtd` inside Docker-capable environment, record result; do not fake success).
- [ ] **Step 5: Commit** `git add internal/config internal/engine/reconcile.go internal/engine/reconcile_test.go internal/rtnet/client.go internal/rtnet/client_test.go cmd/pwnixd/main.go cmd/pwnixw/main.go cmd/pwnixw/main_test.go compose.yaml docker/lab-samba-ad.Dockerfile docker/lab-samba-ad-entrypoint.sh docker/lab-apt-member.Dockerfile docker/qemu-runner.Dockerfile scripts/pwnix-lab-apt.sh scripts/lab-apt-smoke.sh && git commit -m "feat(v2): add hybrid lab-apt, QEMU profile, rtnet client and runtime wiring"`

---

### Task 16: V2 U1 UI pages — Topology/Assets, Vault (masked credentials/loot), Findings, Policy v2/Approvals + browser verification

**Files:**
- Create: `web/app/[locale]/topology/page.tsx`, `web/app/[locale]/vault/page.tsx`, `web/app/[locale]/findings/page.tsx`, `web/app/[locale]/policy/page.tsx`, `web/components/TopologyClient.tsx`, `web/components/VaultClient.tsx`, `web/components/FindingsClient.tsx`, `web/components/PolicyClient.tsx`, `web/tests/v2-pages.test.mjs`, `web/e2e/v2-pages.spec.ts`, `web/playwright.config.ts`
- Modify: `web/app/[locale]/layout.tsx` (nav links), `web/lib/api.ts`, `web/lib/types.ts`, `web/messages/en.json`, `web/messages/vi.json`, `web/components/ApprovalsClient.tsx` (approval_kind/session/consumed fields + approve/deny actions), `web/tests/i18n.test.mjs` (existing parity test), `web/package.json`, `web/package-lock.json` (add `@playwright/test` devDependency only)
- Test/verify: `web/tests/v2-pages.test.mjs` source/component/API contract tests, `web/tests/i18n.test.mjs` EN/VI independent parity, Playwright `web/e2e/v2-pages.spec.ts` browser assertions.

**Interfaces:**
- **Static export constraints:** only static routes under `web/app/[locale]/...` using existing locale generation; NO dynamic `[id]` route segments — selected engagement/asset/loot/approval/finding IDs live in query params (`?engagement_id=...&id=...`), matching existing `useSearchParams`/client-component patterns. Every page is a client component guarded for static export; no server actions/fetch at build time.
- Topology/Assets page: lists segments/assets/services/edges via `GET /api/v1/engagements/{id}/topology` with engagement selector; create asset/segment forms; masked/paginated; errors localized.
- Vault page: masked credentials list/create/revoke and loot list/create/update (secret inputs write-only, masked `****` in list, never rendered raw after save/update; secret omitted from client state/logs); handles 409 `cap_reached` and 409 `step_up_required` (shows server-created `approval_id`/`approval_hash`/required classes and link to approvals page).
- Findings list page: `GET /api/v1/runs/{id}/findings` / engagement findings list with severity/status/verification_policy filters via query params; evidence links/counts; masked.
- Policy v2/Approvals page: `GET/PUT /api/v1/engagements/{id}/policy/campaign` editing campaign_rules, caps, step_up_classes, allowed_capabilities; Approvals tab (extend `ApprovalsClient.tsx` or new policy view) lists pending/approved/denied approvals with `approval_kind`, required classes, `approval_id`/`approval_hash`, `consumed_at`/`consumed_ref`; approve/deny buttons call existing decide routes and refresh; approve/deny visible feedback + error handling localized.
- **EN/VI:** every new key added independently to `web/messages/en.json` and `web/messages/vi.json` (no fallback copy; both must have identical key sets); existing i18n parity test stays green.
- Playwright/browser verification: `web/e2e/v2-pages.spec.ts` runs against `next build`/`next start` or dev server in Docker: navigates to `/en/topology`, `/en/vault`, `/en/findings`, `/en/policy` and `/vi/...`; asserts headings/empty states render, masked secret `"****"` never shows plaintext, approve/deny buttons update approval status via mocked API routes, and no console errors; run with `docker compose run --rm web sh -lc 'npm install --no-save @playwright/test && npx playwright install chromium && npx playwright test e2e/v2-pages.spec.ts'` (add `web/playwright.config.ts` if needed; network-restricted runs must record truthful skip, never fake pass).
- **Build cleanup rule:** after every `npm run build`, restore `web/tsconfig.json` and `web/next-env.d.ts` to their committed versions (build may mutate them) and delete `web/tsconfig.tsbuildinfo`; never commit generated `.next/` or `out/` changes unless existing repo tracks them (verify `git status`; only commit intended source/message/test files).

- [ ] **Step 1: Write failing tests** (`web/tests/v2-pages.test.mjs` asserting new pages/components/routes/masked rendering/approve-deny hooks; EN/VI parity test extension; Playwright spec) and run `docker compose run --rm web npm test` → FAIL.
- [ ] **Step 2: Implement** pages/components/API client/types/messages/ApprovalsClient updates; wire nav; keep existing tests green.
- [ ] **Step 3: Run Docker-only web verification:**
  - `docker compose run --rm web npm test`
  - `docker compose run --rm web npm run build` then restore `web/tsconfig.json`/`web/next-env.d.ts` and `rm -f web/tsconfig.tsbuildinfo`
  - Playwright browser check command above (record truthful result; skip only if browser binaries/network unavailable with explicit note).
- [ ] **Step 4: Commit** `git add web/app/[locale]/topology/page.tsx web/app/[locale]/vault/page.tsx web/app/[locale]/findings/page.tsx web/app/[locale]/policy/page.tsx web/components/TopologyClient.tsx web/components/VaultClient.tsx web/components/FindingsClient.tsx web/components/PolicyClient.tsx web/components/ApprovalsClient.tsx web/app/[locale]/layout.tsx web/lib/api.ts web/lib/types.ts web/messages/en.json web/messages/vi.json web/tests/v2-pages.test.mjs web/tests/i18n.test.mjs web/e2e/v2-pages.spec.ts web/playwright.config.ts web/package.json web/package-lock.json && git commit -m "feat(web): add V2 topology, vault/loot, findings and policy/approvals pages"`

---

## Plan Self-Review Notes

- Spec coverage: U1 items covered by Tasks 1–16: engagement profile/environment + topology (1), vault/redaction/loot (2), sessions/store (3), runtime dind/QEMU capabilities/secret bindings (4–6), policy v2/caps/step-up + shared approval workflow/hash (7), M6 rtnet baseline validation + L3/L2 sandbox provisioning (8), canonical findings/evidence/PoC/verification gate with MinLabReplays + research repro policy (9), ATT&CK/persistence/cleanup/case links/experiments (10), parallel scheduler/resource locks (11), cleanup orchestrator/new node types (12), per-node approval + caps across metrics (13), V2 APIs/session job ops/loot/approvals (14), lab-apt hybrid + QEMU profile + rtnet client + wiring/config (15), V2 UI pages + Playwright/EN/VI (16). M6 baseline (`internal/rtnet`, `internal/l3policy`, `cmd/pwnixnet`, `docker/pwnixnet.Dockerfile`, internal-tool registry, archive helpers) and M7 baseline are validated/reused, never duplicated. Deferred to U2–U5 plans: playbook catalog, APT tool manifests/parsers, C2/emulation services, cloud pack/broker, universal report renderer/profiles/PoC packaging, source indexer/build/fuzz/crash triage/blackbox research, QEMU Windows guest provisioning details, Playbooks UI (U2 adds API).
- Type consistency: `domain.ParseNodeResources`, `policy.EvaluateV2`, `policy.CapTracker`, `policy.CanonicalApprovalHash`, `approval.Service`, `runtime.RuntimeProvider`, `runtime.SecretBinding`, `runtime.WorkloadSpec.Capabilities`, `vault.Service`, `verify.Service`, `CleanupOrchestrator`, `Engine.EnqueueSessionOp`, `sandbox.GuardEndpoint`, `sandbox.Manager.EnsureNet`, `sandbox.Manager.EnsureL3Segment`, `rtnet.AdminClient` names match across tasks and decisions.md.
- Migrations: all `000NN_*` placeholders; at execution renumber together after `ls internal/store/migrations` in roadmap order M6 → M7 → U1 → U7 → U2 → U3 → U4 → U5 → U8 → U6; record mapping in SDD ledger/roadmap.
- Test commands are Docker-only; every task has a failing test command, Docker-only verification command, and commit message; never stage `.commandcode/`/`.superpowers/`; keep existing tests green; no push.
