# RT Research V2 U1 - APT Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the V2 foundation: topology/assets, encrypted credential vault + redaction, session runtime (dind sessions, QEMU VM provider, cloud workload), L3 scope gateway, policy v2 (campaign rules + caps + step-up), ATT&CK/cleanup model, canonical findings/evidence/PoC with verification gate, parallel scheduler + cleanup orchestrator, V2 APIs, and hybrid Samba-AD lab.

**Architecture:** Extend the existing M1–M3 control plane incrementally with migrations 00005–00011, new packages `internal/vault`, `internal/runtime`, `internal/rtnet`, `internal/verify`, policy v2 in `internal/policy`, engine changes (`internal/engine`), API extensions, and a `lab-apt` compose profile. Session mutations run as queue jobs in `rtw` (the only process with dind access); `rtd` only persists/enqueues. Existing behavior/tests stay green; new behavior is opt-in via engagement fields/config.

**Tech Stack:** Go 1.26 (stdlib + existing deps), SQLite WAL via goose/modernc, Docker/dind REST client, nftables + minimal DNS codec in `rtnet`, QEMU runner container, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-17-rt-research-v2-apt-research-upgrade-design.md`

## Global Constraints

- 100% Docker: every build/test command runs via `docker compose run --rm gotool ...` or `docker compose run --rm web ...`; never host `go`, `node`, `npm`. Compose file is `compose.yaml`.
- No host Docker socket. Runtime/sandbox orchestration talks only to `dind` (`tcp://dind:2375`).
- Go 1.26, module `rtresearch`, `CGO_ENABLED=0`; SQLite WAL via `modernc.org/sqlite`; goose migrations (`-- +goose Up/Down`); UTC timestamps layout `2006-01-02T15:04:05.000000000Z`; UUID string IDs; AES-256-GCM secrets never logged/returned raw.
- Durable state in SQLite; crash recovery via queue lease/heartbeat, checkpoints, resource-lock leases; no in-memory-only run/session state.
- Untrusted content (tool output, source/web/KB, target data) is wrapped with per-run nonce delimiters when in prompts; never placed in system prompts; truncate and sanitize.
- Secrets (provider/intel keys, auth token, credential/loot plaintext) never enter args JSON, events, prompts, artifacts, logs, or reports; only `creds_ref` / `SecretBindings` and transient injection. Redaction runs before persisting.
- Fail-closed: missing policy/scope/network snapshot, guard unavailable, vault unavailable, or a failed cleanup check denies/blocks with a clear error + audit event.
- New migrations start at `00005_`; do not modify migrations 00001–00004; keep all existing M1/M2/M3 tests green.
- Binding defaults (spec §3.11): session TTL 60m (max 10/engagement), caps `max_hosts=50, max_accounts=20, max_sessions=10, max_vms=4, max_cloud_resources=50, max_actions=500, time_box_minutes=0, max_tokens=0`, step-up classes `c2_listener,credential_dump,persistence,destructive,cloud_write,l2_poisoning,pivot_tunnel`, approval expiry 15m tool/session action & 60m batch/phase, L3 rate 60 req/min burst 10 concurrent 2 per host/port/proto, DNS 60 q/min, VM 2 vCPU/4GiB/TTL 60m, cleanup retry 1 then failed+escalate, reconcile orphans at startup + every 60s.
- User request: commit completed work as you go, do NOT push. Never stage `.commandcode/taste/taste.md` or `.superpowers/`.

## File Structure

| File | Responsibility |
|---|---|
| `internal/domain/topology.go`, `vault.go`, `session.go`, `findings.go`, `attack.go`, `research.go` | V2 domain types + validation |
| `internal/store/migrations/00005..00011_*.sql` | V2 schema |
| `internal/store/topology.go`, `vault.go`, `sessions.go`, `findings.go`, `attack.go`, `cleanup.go`, `experiments.go`, `locks.go`, `cap_counters.go` | V2 store CRUD |
| `internal/vault/service.go`, `redactor.go` | Encrypted credential service + redaction |
| `internal/dind/client.go` | + inspect/list/exec/CapAdd/Mount.Source |
| `internal/runtime/runtime.go`, `dind.go`, `qemu.go` | RuntimeProvider interfaces + dind + QEMU |
| `internal/policy/policy_v2.go`, `caps.go` | Campaign rules/step-up + cap tracker |
| `internal/rtnet/`, `cmd/rtnet/`, `docker/rtnet.Dockerfile` | L3 scope gateway |
| `internal/verify/service.go` | Finding/evidence/PoC verification state machine |
| `internal/engine/parallel.go`, `cleanup.go`, `session_job.go`, `scheduler.go`, `run.go`, `worker.go` | Parallel scheduler, locks, per-node approval, caps, cleanup, session jobs, new node handlers |
| `internal/api/v2_*.go` | V2 U1 API routes |
| `internal/sandbox/netguard.go` | Ensure rtnet container |
| `cmd/rtw/main.go`, `internal/config/config.go` | Wiring, reconcile loop, config |
| `docker/qemu-runner.Dockerfile`, `docker/lab-samba-ad.Dockerfile`, `docker/lab-apt-member.Dockerfile`, `compose.yaml`, `scripts/rt-lab-apt.sh`, `scripts/lab-apt-smoke.sh` | Hybrid lab-apt |

---

### Task 1: Engagement profile/environment + topology domain/store (migration 00005)

**Files:**
- Modify: `internal/domain/engagement.go`, `internal/store/engagements.go`
- Create: `internal/domain/topology.go`, `internal/store/migrations/00005_v2_topology.sql`, `internal/store/topology.go`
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
  - `00005_v2_topology.sql`: `ALTER TABLE engagements ADD COLUMN profile TEXT NOT NULL DEFAULT 'web'; ALTER TABLE engagements ADD COLUMN environment TEXT NOT NULL DEFAULT 'production';`; create `segments(id TEXT PK, engagement_id FK engagements ON DELETE CASCADE, name, zone, cidr, profile, pivot_via_session_id TEXT DEFAULT '', attributes_json TEXT DEFAULT '{}', created_at, updated_at)`; `assets(id TEXT PK, engagement_id FK CASCADE, kind, name, ip TEXT DEFAULT '', hostname TEXT DEFAULT '', ports_services_json TEXT DEFAULT '[]', tech_json TEXT DEFAULT '[]', os TEXT DEFAULT '', segment_id TEXT DEFAULT '', status TEXT DEFAULT 'observed', source TEXT DEFAULT '', first_seen, last_seen, attributes_json TEXT DEFAULT '{}', created_at, updated_at)` + index `(engagement_id)`; `services(id TEXT PK, asset_id FK assets ON DELETE CASCADE, port INTEGER, protocol, banner TEXT DEFAULT '', tech TEXT DEFAULT '', tls_json TEXT DEFAULT '{}', created_at, updated_at)`; `asset_edges(id TEXT PK, engagement_id FK CASCADE, from_asset_id FK assets CASCADE, to_asset_id FK assets CASCADE, kind, evidence_ref TEXT DEFAULT '', created_at)`; add `-- +goose Down` drops.
  - `domain/topology.go`: enums with `Valid()` + types; default helpers; update `store/engagements.go` SELECT/INSERT/UPDATE to include profile/environment and normalize empties.
  - `store/topology.go`: CRUD using `formatTime`/`parseTime`; map missing rows to `ErrNotFound`; `GetTopology` returns ordered segments/assets/services/edges.
- [ ] **Step 4: Run focused tests, then full suite + `go vet ./...` + `gofmt -l .` (must be empty).**
- [ ] **Step 5: Commit**
```bash
git add internal/domain/engagement.go internal/domain/topology.go internal/domain/topology_test.go internal/store/engagements.go internal/store/topology.go internal/store/v2_topology_test.go internal/store/migrations/00005_v2_topology.sql
git commit -m "feat(v2): add engagement profile/environment and topology store"
```

---

### Task 2: Vault service, credentials/loot store & redaction (migration 00006)

**Files:**
- Create: `internal/domain/vault.go`, `internal/store/migrations/00006_v2_vault.sql`, `internal/store/vault.go`, `internal/vault/service.go`, `internal/vault/redactor.go`
- Test: `internal/store/v2_vault_test.go`, `internal/vault/service_test.go`, `internal/vault/redactor_test.go`

**Interfaces:**
- Consumes: `secrets.Sealer` (`Seal`/`Open`), `store.Store`.
- Produces: `domain.CredentialKind` (`password|ntlm_hash|aes_key|kerberos_tgt|kerberos_tgs|ccache|keytab|certificate|ssh_key|api_token|cloud_access_key|cloud_session_token`), `CredentialStatus` (`active|expired|revoked`), `domain.Credential`, `domain.LootItem`, `domain.SecretUse`; store `CreateCredential/GetCredential/ListCredentialsByEngagement/UpdateCredentialStatus/CreateLootItem/ListLootItemsByEngagement/RecordSecretUse/ListSecretUses`.
- `vault.Service{Store *store.Store; Sealer *secrets.Sealer; Now func() time.Time}`: `AddCredential(ctx, AddCredentialInput) (*domain.Credential, error)`, `Resolve(ctx, credentialID, engagementID string) ([]byte, error)`, `ListMasked(ctx, engagementID string) ([]MaskedCredential, error)`, `Revoke(ctx, credentialID string) error`, `RecordUse(ctx, domain.SecretUse) error`; `var ErrCredentialUnavailable`.
- `vault.Redactor`: `NewRedactor`, `AddSecret(string)`, `AddSecretBytes([]byte)`, `RedactString(string) string`, `RedactBytes([]byte) []byte`, `MaskSecret(string) string` (returns `"****"`).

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
  - `00006_v2_vault.sql`: `credentials(id TEXT PK, engagement_id FK engagements CASCADE, kind, principal DEFAULT '', domain DEFAULT '', target DEFAULT '', secret_encrypted BLOB NOT NULL, metadata_json DEFAULT '{}', provenance_invocation_id DEFAULT '', provenance_artifact_id DEFAULT '', source_host DEFAULT '', confidence REAL DEFAULT 0, valid_until DEFAULT '', status DEFAULT 'active', created_at, updated_at)`; `loot_items(id PK, engagement_id FK CASCADE, kind, title, asset_id DEFAULT '', artifact_id DEFAULT '', provenance_invocation_id DEFAULT '', metadata_json DEFAULT '{}', created_at)`; `secret_uses(id PK, credential_id FK credentials CASCADE, engagement_id, run_id DEFAULT '', node_id DEFAULT '', session_id DEFAULT '', invocation_id DEFAULT '', purpose DEFAULT '', used_at)` + indexes.
  - `store/vault.go` CRUD validates enums; never decrypts. `vault.Service`: seal on add; `Resolve` checks engagement match + active + not expired and opens; `ListMasked` returns metadata + `SecretMasked:"****"`; `Revoke` sets status; never log secret. `redactor.go`: mutex-protected exact secret set + regexes `(?i)bearer\s+[A-Za-z0-9._~+/=-]+`, `sk-[A-Za-z0-9_-]{8,}`, `AKIA[0-9A-Z]{16}`, `(?i)(password|passwd|pwd|secret|token)\s*[:=]\s*("[^"]{3,}"|[^\s,;]{4,})` → `[REDACTED]`.
- [ ] **Step 4: Run focused tests then full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain/vault.go internal/store/migrations/00006_v2_vault.sql internal/store/vault.go internal/store/v2_vault_test.go internal/vault && git commit -m "feat(v2): add encrypted credential vault and redactor"`

---

### Task 3: Session domain & store (migration 00007)

**Files:**
- Create: `internal/domain/session.go`, `internal/store/migrations/00007_v2_sessions.sql`, `internal/store/sessions.go`
- Test: `internal/store/v2_sessions_test.go`

**Interfaces:**
- Produces: `domain.SessionProvider` (`dind|qemu|cloud`), `SessionKind` (`shell|service|c2|pivot|vm|cloud_runner`), `SessionStatus` (`creating|running|stopped|failed|cleaned`), `Session`, `SessionActionStatus` (`pending|running|done|failed|denied`), `SessionAction`; store `CreateSession/GetSession/ListSessionsByEngagement/ListSessionsByRun/UpdateSession/UpdateSessionStatus/CreateSessionAction/UpdateSessionAction/ListSessionActionsBySession`.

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
- [ ] **Step 3: Implement** `00007_v2_sessions.sql`: `sessions(id TEXT PK, engagement_id FK engagements CASCADE, run_id DEFAULT '', node_id DEFAULT '', provider, kind, status, network_id DEFAULT '', segment_id DEFAULT '', image_ref, container_id DEFAULT '', vm_id DEFAULT '', expires_at DEFAULT '', cleanup_spec_json DEFAULT '{}', metadata_json DEFAULT '{}', logs_artifact_id DEFAULT '', created_at, updated_at, stopped_at DEFAULT '')` + indexes; `session_actions(id TEXT PK, session_id FK sessions CASCADE, run_id DEFAULT '', node_id DEFAULT '', approval_id DEFAULT '', action, input_json DEFAULT '{}', output_artifact_id DEFAULT '', status, error DEFAULT '', started_at DEFAULT '', ended_at DEFAULT '', created_at)` + index. Store CRUD validates enums, maps ErrNotFound.
- [ ] **Step 4: Run tests/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain/session.go internal/store/migrations/00007_v2_sessions.sql internal/store/sessions.go internal/store/v2_sessions_test.go && git commit -m "feat(v2): add session and session action store"`

---

### Task 4: dind client exec, inspect, list-by-label, CapAdd/Mount.Source

**Files:**
- Modify: `internal/dind/client.go`
- Test: `internal/dind/client_v2_test.go`

**Interfaces:**
- Produces: `ContainerInfo{ID, Name, Image string; Running bool; Labels map[string]string}`; `ExecResult{ExitCode int; Stdout, Stderr []byte; Truncated bool}`; `ContainerInspect(ctx, id) (ContainerInfo, error)`, `ContainerListByLabels(ctx, match map[string]string) ([]ContainerInfo, error)`, `ContainerExec(ctx, id string, cmd, env []string, timeout time.Duration, maxBytes int64) (ExecResult, error)`.
- `ContainerSpec` gains `CapAdd []string`; `Mount` gains `Source string` (`json:"Source,omitempty"`); update request structs.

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
- [ ] **Step 3: Implement** in `client.go`: exec create body `{"AttachStdout":true,"AttachStderr":true,"Cmd":cmd,"Env":env,"Tty":false}`; start body `{"Detach":false,"Tty":false}` bounded read with timeout; reuse `demuxLogs`/`readBoundedRaw`; then GET `/exec/{id}/json` for exit code. Inspect/list as specified; deterministic sorted label filters; add CapAdd/Source serialization. Tests: API error, timeout, non-multiplexed fallback.
- [ ] **Step 4: Run tests/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/dind/client.go internal/dind/client_v2_test.go && git commit -m "feat(v2): add dind container exec, inspect, list and cap/source fields"`

---

### Task 5: RuntimeProvider interface + DindRuntime

**Files:**
- Create: `internal/runtime/runtime.go`, `internal/runtime/dind.go`
- Test: `internal/runtime/dind_test.go`

**Interfaces:**
- Types: `WorkloadKind` (`tool|session|vm|cloud`), `NetworkAttachment{SegmentID, Alias, IP string}`, `SecretBinding{CredentialID, EnvVar, FilePath string}`, `ResourceLimits{MemoryBytes, NanoCPUs int64; PidsLimit int; TTL, Timeout time.Duration}`, `CleanupSpec{TTL time.Duration; Remove bool; ActionsJSON string}`, `WorkloadSpec{EngagementID, RunID, NodeID, SessionID string; Kind WorkloadKind; ImageRef string; Cmd []string; Networks []NetworkAttachment; Envs map[string]string; SecretBindings []SecretBinding; Limits ResourceLimits; Cleanup CleanupSpec; Labels map[string]string}`, `WorkloadRef{Provider, SessionID, ContainerID string}`, `ExecOptions{Timeout time.Duration; MaxOutputBytes int64; Env map[string]string}`, `ExecResult{ExitCode int; Stdout, Stderr []byte; Truncated bool}`, `WorkloadStats{MemoryBytes int64; Running bool}`.
- `RuntimeProvider` interface: `Create`, `Start`, `Exec`, `Logs`, `Snapshot`, `Reset`, `Stop`, `Cleanup`, `Stats`, `Reconcile`. Sentinels: `ErrUnsupported`, `ErrImageMissing`, `ErrSecretUnavailable`.
- `DindRuntime{Engine *dind.Client; Vault *vault.Service; Redactor *vault.Redactor; Now func() time.Time}` implements `RuntimeProvider` for `tool|session|cloud`; labels `rt.engagement`, `rt.run`, `rt.node`, `rt.session`, `rt.kind`; default session cmd `["/bin/sh","-c","trap 'exit 0' TERM INT; sleep infinity & wait"]`; Snapshot/Reset return `ErrUnsupported`; `Exec` resolves `SecretBindings` from vault at execution time, never logs env.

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
    ref, err := rt.Create(ctx, runtime.WorkloadSpec{EngagementID: "eng-1", RunID: "r1", NodeID: "n1", Kind: runtime.KindSession, ImageRef: "alpine:3.22", SecretBindings: []runtime.SecretBinding{{CredentialID: cred.ID, EnvVar: "RT_PW"}}})
    require.NoError(t, err)
    require.NoError(t, rt.Start(ctx, ref))
    _, err = rt.Exec(ctx, ref, []string{"id"}, runtime.ExecOptions{}); require.NoError(t, err)
    // assert create labels rt.engagement=eng-1, CapDrop ALL, no-new-privileges, no secret in create body
    // assert exec request Env contains "RT_PW=pw"
    require.NoError(t, rt.Cleanup(ctx, ref))
    _ = reqs
}
func TestDindRuntimeMissingSecretFailsClosed(t *testing.T) { /* unknown/revoked credential -> ErrSecretUnavailable; no container created */ }
```
`newRuntimeTestDind(t)` is defined in `internal/runtime/dind_test.go`: it returns `(*httptest.Server, *[][]byte)`; the handler records request method/path/body and responds to: `POST /containers/create` (`{"Id":"c-created"}`), `POST /containers/{id}/start` (204), `POST /containers/{id}/exec` (`{"Id":"ex-1"}`), `POST /exec/ex-1/start` (empty multiplexed body), `GET /exec/ex-1/json` (`{"ExitCode":0,"Running":false}`), `GET /containers/c-created/json`, `DELETE /containers/{id}?force=1` (204), `GET /containers/json` (`[]`).
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/runtime -count=1` → FAIL.
- [ ] **Step 3: Implement** `runtime.go` types/interface/sentinels; `dind.go`: validate spec; defaults memory 256MiB/pids 128/TTL 60m; hardened container (`ReadOnlyRootfs`, tmpfs `/tmp` noexec, anonymous `/work`, CapDrop ALL, no-new-privileges, user 65532:65532, labels merged, first network + NetworkConnect others); `Exec` resolves bindings (`ErrSecretUnavailable`), adds redactor secrets, calls dind exec; `Logs` uses ContainerLogsLimited; `Stop`/`Cleanup` force remove; `Reconcile` lists containers by `rt.engagement` label filtered by kind; `Stats` via ContainerInspect.
- [ ] **Step 4: Run tests/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/runtime && git commit -m "feat(v2): add runtime provider interface and dind session runtime"`

---

### Task 6: QEMU VM provider + runner image

**Files:**
- Create: `internal/runtime/qemu.go`, `internal/runtime/qemu_test.go`, `docker/qemu-runner.Dockerfile`

**Interfaces:**
- `QEMURuntime{Engine *dind.Client; ImageDir, RunnerImage, DataVolume string; Now func() time.Time}` implements `RuntimeProvider` for `KindVM`; exported `BuildQEMUArgs(overlay string, limits ResourceLimits) []string`; `Exec` returns `ErrUnsupported`.
- `Create` validates image ref inside `ImageDir` (reject absolute/`..`/NUL; missing → `ErrImageMissing`), creates overlay via helper container `qemu-img create -f qcow2 -b /data/<base> -F qcow2 /data/<overlay>`; `Start` runs long-lived runner container; `Snapshot`/`Reset` run `qemu-img snapshot -c/-a`; `Stop`/`Cleanup` remove container + overlay when `Cleanup.Remove`; `Reconcile` by labels `rt.kind=vm`+`rt.engagement`.
- `docker/qemu-runner.Dockerfile`: `FROM alpine:3.22`, `apk add --no-cache qemu-system-x86 qemu-img`, `ENTRYPOINT ["/bin/sh","-c"]`.

- [ ] **Step 1: Write failing tests** (`internal/runtime/qemu_test.go`)
```go
func TestQEMURejectsTraversalAndBuildsArgs(t *testing.T) {
    ctx := context.Background()
    fake, _ := newRuntimeTestDind(t) // helper defined in internal/runtime/dind_test.go
    engine, err := dind.New(fake.URL, fake.Client()); require.NoError(t, err)
    rt := &runtime.QEMURuntime{Engine: engine, ImageDir: t.TempDir(), RunnerImage: "rt-qemu-runner:local", DataVolume: "rt-vm-data"}
    _, err = rt.Create(ctx, runtime.WorkloadSpec{EngagementID: "eng-1", Kind: runtime.KindVM, ImageRef: "../etc/passwd"})
    require.ErrorIs(t, err, runtime.ErrImageMissing)
    args := rt.BuildQEMUArgs("overlay.qcow2", runtime.ResourceLimits{MemoryBytes: 4 << 30, NanoCPUs: 2})
    require.Contains(t, args, "-drive"); require.Contains(t, args, "file=/data/overlay.qcow2")
    require.Contains(t, args, "-m"); require.Contains(t, args, "4096")
}
func TestQEMUResetUsesSnapshotAndExecUnsupported(t *testing.T) {
    /* Reset issues qemu-img snapshot -a base via helper container; Exec returns runtime.ErrUnsupported */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** `qemu.go` helper runner via `Engine.ContainerCreate` (`Entrypoint:["/bin/sh","-c"]`, `Cmd:[]string{command}`, Mount `{Type:"volume", Source: DataVolume, Target:"/data"}`, start/wait/logs/remove) + lifecycle methods; `BuildQEMUArgs` deterministic; implement Dockerfile.
- [ ] **Step 4: Run `docker compose run --rm gotool go test ./internal/runtime -count=1`, vet, gofmt.**
- [ ] **Step 5: Commit** `git add internal/runtime/qemu.go internal/runtime/qemu_test.go docker/qemu-runner.Dockerfile && git commit -m "feat(v2): add QEMU VM runtime provider and runner image"`

---

### Task 7: Policy v2 — campaign rules, step-up, caps, approval schema (migration 00008)

**Files:**
- Modify: `internal/domain/engagement.go`, `internal/domain/security.go`, `internal/store/engagements.go`, `internal/store/approvals.go`
- Create: `internal/policy/policy_v2.go`, `internal/policy/caps.go`, `internal/store/migrations/00008_v2_policy_approvals.sql`, `internal/store/cap_counters.go`
- Test: `internal/policy/policy_v2_test.go`, `internal/policy/caps_test.go`, `internal/store/v2_policy_test.go`

**Interfaces:**
- `domain.ApprovalKind` (`tool_invocation|session_action|batch|phase`); `Approval` gains `ApprovalKind, SessionID, SessionActionID, PlanNodeIDsJSON, BlastRadiusJSON, CleanupPlanJSON`; `EngagementPolicy` gains `CampaignRulesJSON, CapsJSON, StepUpClassesJSON`; `domain.Caps` + `DefaultCaps()` + `DefaultStepUpClasses()`.
- `policy.ActionContext{Tool, ActionClass, Risk string; Engagement domain.Engagement; Policy domain.EngagementPolicy; TargetHost, SegmentID string}`; `policy.DecisionV2{Decision, RuleID, Reason, Class string}`; constants `DecisionAutoAllow`, `DecisionStepUp`, `DecisionDeny`; `policy.EvaluateV2(ActionContext) DecisionV2`.
- `policy.CapTracker{Store *store.Store; Now func() time.Time}`: `Increment(ctx, engagementID, runID, metric string, delta int) error`, `Check(ctx, engagementID, runID string, caps domain.Caps) error`; `ErrCapExceeded`.
- Store: `GetCapCounter`, `IncrementCapCounter`.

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
func TestCapTrackerExceeded(t *testing.T) {
    /* Increment "actions" with max_actions=2 passes twice; third returns ErrCapExceeded; different runIDs isolated */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** migration `00008`: ALTER engagement_policies add three TEXT columns with defaults (`campaign_rules_json '[]'`, `caps_json '{}'`, `step_up_classes_json` default list); ALTER approvals add new TEXT columns with defaults; CREATE `cap_counters(engagement_id, run_id, metric, value, updated_at, PRIMARY KEY(...))`. Update policy/approval store scans/writes with defaults; existing tests stay green. `EvaluateV2` precedence deny > step_up > auto_allow; step-up classes checked; fallback: low auto_allow, medium lab auto_allow/production step_up, high/critical/unknown step_up, strict step_up; malformed JSON fail-closed deny. `CapTracker.Increment` transactional upsert returning value; compare metrics `actions/hosts/accounts/sessions/vms/cloud_resources` to caps; `Check` reads counters.
- [ ] **Step 4: Run tests/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain/engagement.go internal/domain/security.go internal/policy/policy_v2.go internal/policy/caps.go internal/policy/policy_v2_test.go internal/policy/caps_test.go internal/store/migrations/00008_v2_policy_approvals.sql internal/store/cap_counters.go internal/store/v2_policy_test.go internal/store/engagements.go internal/store/approvals.go && git commit -m "feat(v2): add campaign policy, step-up decisions and cap tracker"`

---

### Task 8: L3 scope gateway — `internal/rtnet`, `cmd/rtnet`, Dockerfile, sandbox provisioning

**Files:**
- Create: `internal/rtnet/snapshot.go`, `nftables.go`, `dnsserver.go`, `admin.go`, tests `internal/rtnet/*_test.go`, `cmd/rtnet/main.go`, `cmd/rtnet/main_test.go`, `docker/rtnet.Dockerfile`, `internal/sandbox/netguard.go`, `internal/sandbox/netguard_test.go`, `internal/sandbox/l2.go`, `internal/sandbox/l2_test.go`
- Modify: `internal/dind/client.go` (`NetworkCreateWithOptions`), `internal/sandbox/manager.go`, `docker/rtw.Dockerfile`

**Interfaces:**
- `PolicySnapshot{Version int64; Engagements map[string]EngagementNetPolicy}`; `EngagementNetPolicy{SegmentName, SegmentID, SegmentCIDR string; Allow []AllowRule; Exclude []string; DNSAllow []string; Rate RatePolicy}`; `AllowRule{CIDR, IP, Port, Protocol string}`; `RatePolicy{RequestsPerMinute, Burst, MaxConcurrent int}`.
- `ValidateSnapshot(PolicySnapshot) error`; `GenerateNftables(PolicySnapshot) (string, error)`; `type Applier interface{ Apply(ctx, script string) error }`; `NewAdminHandler(token string, current func() PolicySnapshot, apply func(PolicySnapshot) error) http.Handler`; `type Resolver interface{ LookupIPAddr(ctx, host) ([]net.IPAddr, error) }`; `NewDNSServer(current func() PolicySnapshot, resolver Resolver) *DNSServer` with `ListenAndServe(ctx, addr string) error` (UDP+TCP 53).
- `sandbox.Manager.EnsureNet(ctx, adminToken string) (GuardEndpoint, error)` + `RtNetContainerID` field; provision `rtnet:local` from embedded `/opt/rt-assets/rtnet` and run with `CapAdd:["NET_ADMIN"]`, admin port reachable on dind-net only.
- L2 profile: `dind.NetworkCreateOptions{Name, Driver, Internal bool, Subnet string, Options map[string]string, Labels map[string]string} string, error` via `(*Client).NetworkCreateWithOptions`; `sandbox.Manager.EnsureL2Segment(ctx, engagementID, segmentID string, env domain.Environment) (string, error)` creates isolated macvlan/bridge (`com.docker.network.bridge.enable_ip_masquerade=false`, no default gateway) only when `env == domain.EnvironmentLab` (production returns error `ErrL2RequiresLabApproval`), labels `rt.engagement`, `rt.segment`, `rt.profile=l2`; validates segment ID (safe regex).

- [ ] **Step 1: Write failing tests**
```go
func TestNftablesDeterministicAndFailClosed(t *testing.T) {
    snap := rtnet.PolicySnapshot{Version: 1, Engagements: map[string]rtnet.EngagementNetPolicy{
        "eng-1": {SegmentName: "rt-eng-eng-1", SegmentID: "seg-1", SegmentCIDR: "10.10.0.0/24", Allow: []rtnet.AllowRule{{IP: "10.10.0.5", Port: "445", Protocol: "tcp"}}, Rate: rtnet.RatePolicy{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 2}},
    }}
    require.NoError(t, rtnet.ValidateSnapshot(snap))
    s1, err := rtnet.GenerateNftables(snap); require.NoError(t, err)
    s2, _ := rtnet.GenerateNftables(snap); require.Equal(t, s1, s2)
    require.Contains(t, s1, "policy drop"); require.Contains(t, s1, "10.10.0.5"); require.Contains(t, s1, "dport 445"); require.Contains(t, s1, "rt-eng-eng-1")
    bad := snap; bad.Engagements["eng-1"] = rtnet.EngagementNetPolicy{SegmentCIDR: "bad"}; require.Error(t, rtnet.ValidateSnapshot(bad))
}
func TestDNSProxyValidatesResolvedIPs(t *testing.T) {
    /* allowed host -> in-scope IP returns NOERROR A answer; host resolving 169.254.169.254 or out-of-scope returns REFUSED */
}
func TestAdminPolicyAuthStaleAndDNSFailClosed(t *testing.T) {
    /* 401 wrong bearer; 400 malformed/unknown field; 409 stale version; valid push calls apply func; before first push DNS refuses */
}
```
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/rtnet ./internal/sandbox -run 'TestNftables|TestDNSProxy|TestAdminPolicy|TestEnsureNet' -count=1` → FAIL.
- [ ] **Step 3: Implement**
  - `snapshot.go`: strict validation (version > 0, non-empty map, CIDR/netip parse, port range/protocol tcp/udp/any, safe segment name regex, rate values positive, exclude valid CIDRs).
  - `nftables.go`: deterministic `table inet rtnet` script with forward chain `policy drop`, allow established/related, per-engagement rules matched on `iifname "<segment>"`: allow rule ip/cidr + protocol/port with `limit rate over <rpm>/minute drop` and `ct count over <maxConcurrent> drop`, then `counter log prefix "rtnet-allow:<engagement> " accept`; exclude rules drop with log prefix `rtnet-deny`. Sorted deterministic rules. Script assumes previous table deleted (Admin applier deletes table first, ignoring not-found).
  - `dnsserver.go`: minimal DNS wire codec (stdlib; header/question/answer for A/AAAA/IN; parse QNAME labels; encode A/AAAA or REFUSED/SERVFAIL) over UDP and TCP; before snapshot → REFUSED; validate query name against `DNSAllow` suffix list (empty → deny all) and resolved IPs against allow rules/excludes; timeout resolver context.
  - `admin.go`: `POST /admin/policy` (Bearer constant-time, body ≤ 1MB, `DisallowUnknownFields`, version must be > current else 409, Validate then GenerateNftables then apply callback, 400/401/409/500 JSON errors) + `GET /health`; DNS uses `current()`.
  - `cmd/rtnet/main.go`: env `RT_RTNET_ADMIN_TOKEN` (required), `RT_RTNET_ADMIN_ADDR` default `0.0.0.0:18081`, `RT_RTNET_DNS_ADDR` default `0.0.0.0:53`; `nftApplier` runs `nft delete table inet rtnet` (ignore error) then `nft -f -` with script stdin via `exec.CommandContext` 5s timeout; JSON logs; signal cancellation; starts DNS UDP/TCP + admin HTTP.
  - `docker/rtnet.Dockerfile`: multi-stage go build `cmd/rtnet`, runtime `alpine:3.22` + `apk add --no-cache nftables ca-certificates`, `ENTRYPOINT ["/usr/local/bin/rtnet"]`. Update `docker/rtw.Dockerfile` go-build to build `cmd/rtnet` and copy to `/opt/rt-assets/rtnet`.
  - `sandbox/netguard.go`: mirror `EnsureGuard` in `manager.go`: require token, resolve bind host IP, ensure egress network, remove stale `rtnet` container, build `rtnet:local` inside dind from embedded asset `/opt/rt-assets/rtnet` following the existing guard image build pattern (read `manager.go` `EnsureImages`/`EnsureGuard` and reuse its tar/image helper), create container with `CapAdd:["NET_ADMIN"]`, admin port bound on dind-net, wait `/health`; store `RtNetContainerID`. Add unit test `TestEnsureNetRequiresTokenAndHelper` + optional fake dind provisioning test matching existing manager tests.
  - `sandbox/l2.go` + `dind.NetworkCreateWithOptions`: implement L2 network creation options with tests using fake dind (`TestEnsureL2SegmentLabOnly`, `TestNetworkCreateWithOptionsSerialization`); reject production env and invalid segment IDs.
- [ ] **Step 4: Run focused tests + `go vet ./...` + `gofmt -l .`.**
- [ ] **Step 5: Commit** `git add internal/rtnet cmd/rtnet internal/sandbox/netguard.go internal/sandbox/netguard_test.go internal/sandbox/manager.go docker/rtnet.Dockerfile docker/rtw.Dockerfile && git commit -m "feat(v2): add L3 rtnet scope gateway and provisioning"`

---

### Task 9: Canonical findings/evidence/PoC + verification gate (migration 00009)

**Files:**
- Create: `internal/domain/findings.go`, `internal/store/migrations/00009_v2_findings.sql`, `internal/store/findings.go`, `internal/verify/service.go`
- Test: `internal/store/v2_findings_test.go`, `internal/verify/service_test.go`

**Interfaces:**
- `domain.FindingStatus` (`candidate|unverified|verified|rejected`), `Severity` (`info|low|medium|high|critical`), `Finding`, `EvidenceKind`, `Evidence`, `POCLanguage`, `POCStatus` (`draft|verified|failed`), `POC`, `POCRunMode` (`lab_replica|in_scope_target`), `POCRunResult` (`pass|fail|error`), `POCRun`.
- Store: `CreateFinding/GetFinding/ListFindingsByRun/ListFindingsByEngagement/UpdateFindingStatus/CreateEvidence/ListEvidenceByFinding/ListEvidenceByRun/CreatePOC/GetPOC/ListPOCsByFinding/UpdatePOC/CreatePOCRun/ListPOCRunByFinding`.
- `verify.Service{Store *store.Store; Now func() time.Time}`: `CreateFinding`, `AddEvidence`, `SubmitPOC`, `RecordPOCRun(ctx, domain.POCRun) (domain.POCRun, error)`, `OverrideFinding(ctx, findingID string, status domain.FindingStatus, reason string) error`.
  - `RecordPOCRun`: insert poc_run; if result==pass && mode==lab_replica → mark poc verified + `verification_hash` (sha256 of poc id + script artifact id + expected check JSON) and finding verified (unless rejected); if fail/error → leave finding candidate/unverified; append events `poc_replayed` + (`finding_verified` when verified); no secret in payload.
  - `OverrideFinding` requires non-empty reason; appends `finding_override` event; rejects invalid transitions from rejected.

- [ ] **Step 1: Write failing tests**
```go
func TestVerificationRequiresPassingLabReplicaRun(t *testing.T) {
    ctx := context.Background()
    st, err := store.Open(ctx, filepath.Join(t.TempDir(), "verify.db")); require.NoError(t, err)
    t.Cleanup(func() { _ = st.Close() })
    svc := &verify.Service{Store: st}
    f, err := svc.CreateFinding(ctx, domain.Finding{EngagementID: "eng-1", RunID: "run-1", Title: "SQLi", Severity: domain.SeverityHigh, Status: domain.FindingStatusCandidate})
    require.NoError(t, err)
    p, err := svc.SubmitPOC(ctx, domain.POC{FindingID: f.ID, Title: "sqli poc", Language: domain.POCLanguagePython, ScriptArtifactID: "art-1", Entrypoint: "poc.py", Status: domain.POCStatusDraft})
    require.NoError(t, err)
    _, err = svc.RecordPOCRun(ctx, domain.POCRun{POCID: p.ID, FindingID: f.ID, Mode: domain.POCRunModeInScopeTarget, Result: domain.POCRunResultPass})
    require.NoError(t, err)
    got, _ := st.GetFinding(ctx, f.ID); require.Equal(t, domain.FindingStatusCandidate, got.Status)
    _, err = svc.RecordPOCRun(ctx, domain.POCRun{POCID: p.ID, FindingID: f.ID, Mode: domain.POCRunModeLabReplica, Result: domain.POCRunResultPass})
    require.NoError(t, err)
    got, _ = st.GetFinding(ctx, f.ID); require.Equal(t, domain.FindingStatusVerified, got.Status)
    require.NoError(t, st.VerifyEventChain(ctx))
    _ = err
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** migration `00009_v2_findings.sql`: tables `findings(..., engagement_id TEXT NOT NULL, run_id TEXT NOT NULL DEFAULT '')`, `evidence(id PK, finding_id FK findings ON DELETE SET NULL, ...)`, `pocs(id PK, finding_id FK findings ON DELETE CASCADE, ...)`, `poc_runs(id PK, poc_id FK pocs CASCADE, finding_id FK findings CASCADE, ...)`; store CRUD with enum validation and `ErrNotFound`; verify service state machine + events through `Store.AppendEvent`; include `sha256` helper with `crypto/sha256`.
- [ ] **Step 4: Run tests/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain/findings.go internal/store/migrations/00009_v2_findings.sql internal/store/findings.go internal/store/v2_findings_test.go internal/verify && git commit -m "feat(v2): add canonical findings/evidence/PoC and verification gate"`

---

### Task 10: ATT&CK, persistence, cleanup, case links & experiments store (migration 00010)

**Files:**
- Create: `internal/domain/attack.go`, `internal/domain/research.go`, `internal/store/migrations/00010_v2_attack_cleanup.sql`, `internal/store/attack.go`, `internal/store/cleanup.go`, `internal/store/experiments.go`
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
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** migration `00010_v2_attack_cleanup.sql` tables per spec §3.6/§3.8 (`attack_steps`, `persistence_items`, `cleanup_actions`, `case_links` FK to `case_items`, `experiments`); store CRUD/validations/indices.
- [ ] **Step 4: Run tests/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain/attack.go internal/domain/research.go internal/store/migrations/00010_v2_attack_cleanup.sql internal/store/attack.go internal/store/cleanup.go internal/store/experiments.go internal/store/v2_attack_test.go && git commit -m "feat(v2): add attack timeline, cleanup actions and experiment store"`

---

### Task 11: Resource locks + parallel scheduler (migration 00011)

**Files:**
- Create: `internal/store/migrations/00011_v2_resource_locks.sql`, `internal/store/locks.go`, `internal/engine/parallel.go`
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
- [ ] **Step 3: Implement** `00011`: `node_resource_locks(resource_key TEXT PK, run_id TEXT NOT NULL, node_id TEXT NOT NULL, lease_expires_at TEXT NOT NULL, updated_at TEXT NOT NULL)`; store transactional acquire (BEGIN IMMEDIATE, delete expired, insert free keys, rollback on conflict returning false+conflicts), renew/release; `parallel.go` scheduler refactor with goroutine results channel, semaphore, locks; update `engine.go` fields/`New`; preserve existing `pickReadyNode` behavior where serial.
- [ ] **Step 4: Run engine tests + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/store/migrations/00011_v2_resource_locks.sql internal/store/locks.go internal/store/v2_locks_test.go internal/engine/engine.go internal/engine/scheduler.go internal/engine/parallel.go internal/engine/parallel_test.go && git commit -m "feat(v2): add resource locks and parallel node scheduling"`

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
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** `domain/run.go` node types; `cleanup.go`; `engine.go` fields/New; scheduler `executeNode` dispatch + terminal cleanup calls; tests.
- [ ] **Step 4: Run full engine tests + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/domain/run.go internal/engine/cleanup.go internal/engine/cleanup_test.go internal/engine/node_types_test.go internal/engine/engine.go internal/engine/scheduler.go internal/engine/run.go && git commit -m "feat(v2): add cleanup orchestrator and new engine node types"`

---

### Task 13: Per-node approval + caps enforcement

**Files:**
- Modify: `internal/engine/engine.go`, `internal/engine/scheduler.go`, `internal/engine/worker.go`, `internal/engine/run.go`
- Test: `internal/engine/approval_v2_test.go`, `internal/engine/caps_engine_test.go`

**Interfaces:**
- Engine Config adds `Caps *policy.CapTracker`.
- Caps: before each `Tools.Execute` attempt in `executeToolCall`/`executeApprovedToolCall`, `Caps.Increment(ctx, run.EngagementID, run.ID, "actions", 1)`; on `policy.ErrCapExceeded` append event `cap_reached` `{run_id, node_id, metric, limit?}` (use error string; parse if needed), mark run paused, return `errPaused` without executing tool.
- Per-node approval: new sentinel `errWaitingApproval`; on approval needed save awaiting state + checkpoint + `approval_requested`, node stays `waiting_approval`, return `errWaitingApproval` (no run pause yet). Scheduler continues other ready nodes; when no node is ready/running and at least one node is waiting_approval → mark run paused (`run_paused` reason `approval_required`) and return nil. `ResumeRun` for a running run with waiting_approval nodes enqueues a resume job (so approval decision triggers progress); paused/queued behavior unchanged. Existing single-node approval tests remain valid (run ends paused awaiting approval).

- [ ] **Step 1: Write failing tests**
```go
func TestApprovalDoesNotBlockIndependentNode(t *testing.T) {
    /* plan with node A (requires approval tool call) + independent node B:
       A pauses waiting_approval, B runs to done; run paused only after B done;
       DecideApproval + Engine.ResumeRun enqueues resume; A completes and run completes. */
}
func TestCapsPauseRunWithCapReachedEvent(t *testing.T) {
    /* caps max_actions=1: second tool call hits ErrCapExceeded -> run paused, cap_reached event appended, tool not executed */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** refactor `pauseForApproval`, scheduler handling, `ResumeRun` default branch, cap checks/events; preserve existing M3 approval tests.
- [ ] **Step 4: Run `docker compose run --rm gotool go test ./internal/engine -count=1` then full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/engine && git commit -m "feat(v2): add per-node approval flow and action caps enforcement"`

---

### Task 14: Session job pipeline + V2 API endpoints

**Files:**
- Create: `internal/engine/session_job.go`, `internal/engine/session_job_test.go`, `internal/api/v2_topology.go`, `internal/api/v2_vault.go`, `internal/api/v2_policy.go`, `internal/api/v2_sessions.go`, `internal/api/v2_findings.go`, `internal/api/v2_test.go`
- Modify: `internal/api/server.go`, `internal/api/engagements.go`, `internal/api/approvals.go`, `internal/engine/jobs.go`, `internal/engine/engine.go`

**Interfaces:**
- Consumes `Engine.Runtimes`/`Config.Runtimes`, `Engine.Artifacts` (add `Artifacts *artifacts.Store` to Config), `vault.Redactor` (add to Config as `Redactor *vault.Redactor`), `verify.Service`, `Config.SessionTTL time.Duration` (default 60m, used to set `session.ExpiresAt` on create); produces `Engine.EnqueueSessionOp(ctx, op, sessionID, actionID string) (string, error)` enqueuing job kind `session_op` with payload `SessionOpPayload{Op string ("create"|"exec"|"stop"), SessionID, ActionID string}`; `HandleJob` dispatches `session_op` to `ExecuteSessionOp`:
  - `create`: load session; build WorkloadSpec from session (`Provider`, `ImageRef`, `MetadataJSON` networks/env/cmd, session ID label); runtime.Create→Start; update session running with container id + expires_at TTL (default 60m); append `session_created` event; fail session status on error.
  - `exec`: load session running + action pending; runtime.Exec with action InputJSON command (`{"cmd":[...]}`) (U1 has no secret bindings in API; vault bindings later); redact stdout/stderr via `vault.Redactor` before persistence; require Engine Config `Artifacts *artifacts.Store`; write artifact trust untrusted media text/plain and set `OutputArtifactID`; update action done/failed; append `session_action` event (output omitted or redacted snippet ≤500 runes). If Artifacts nil return clear error.
  - `stop`: runtime.Stop/Cleanup; update session stopped/cleaned, append `session_stopped`; idempotent.
- API routes (auth protected):
  - Engagements request/response add `profile`/`environment` with validation/defaults.
  - `GET /api/v1/engagements/{id}/topology`; `POST/GET /api/v1/engagements/{id}/assets`; `POST/GET /api/v1/engagements/{id}/segments`.
  - `GET/POST /api/v1/engagements/{id}/credentials` (masked; create seals via `vault.Service`; event `credential_added` without secret; never echo plaintext); `POST /api/v1/credentials/{id}/revoke` (event).
  - `GET/PUT /api/v1/engagements/{id}/policy/campaign` (campaign_rules, caps, step_up_classes JSON fields validated via policy parser; event `policy_rule_changed`).
  - `POST /api/v1/sessions` body `{engagement_id, kind, image_ref, segment_id?}` → creates `creating` session row (provider `${RT_SESSION_PROVIDER:-dind}`? body provider optional default dind), checks policy.EvaluateV2 action class `session`; if not auto_allow → 409 `step_up_required` with reason (no session row); enqueues session_op create; returns 202 session + job id. `GET /api/v1/sessions?engagement_id=`; `POST /api/v1/sessions/{id}/stop` (enqueues stop); `POST /api/v1/sessions/{id}/actions` body `{action:"exec", command:[]string}` → session_action pending + enqueue exec (policy check: auto_allow only else 409); `GET /api/v1/sessions/{id}/actions` (list); logs reads stored artifact not needed U1.
  - `GET /api/v1/runs/{id}/findings`; `POST /api/v1/findings`; `GET/POST /api/v1/findings/{id}/evidence` (via verify.Service; Deps add `Verify *verify.Service` optional -> 503 if nil).
  - Approvals response gains `approval_kind`, `session_id`, `session_action_id`.
- `RunController` interface extended with `EnqueueSessionOp` or type assertion? Add method to interface and implement on *Engine; update test fakes in api tests accordingly (mechanical).

- [ ] **Step 1: Write failing tests** (`internal/engine/session_job_test.go`, `internal/api/v2_test.go`)
```go
func TestSessionOpCreateExecStop(t *testing.T) {
    /* real store + fake runtime recording calls: enqueue create -> session running/container id/event;
       exec action -> output artifact stored (trust untrusted), action done, secret-free event; stop -> cleaned */
}
func TestV2APIValidationMaskingAndAuth(t *testing.T) {
    /* 401 without token; POST credential returns no plaintext, GET masked "****"; topology CRUD;
       campaign policy invalid JSON -> 400; session create with auto_allow policy -> 202 + queued job;
       session create under production default (step_up) -> 409 step_up_required; findings create/list */
}
```
- [ ] **Step 2: Run failing** → FAIL.
- [ ] **Step 3: Implement** engine session job (Config.Artifacts *artifacts.Store; modify `cmd/rtd`? rtd api deps gets Vault/Verify; Runtime not needed in rtd since jobs run in rtw), API handlers/routes, engagement/approval response fields, tests; update existing api test fakes for new RunController method.
- [ ] **Step 4: Run `go test ./internal/engine ./internal/api -count=1` + full suite/vet/gofmt.**
- [ ] **Step 5: Commit** `git add internal/engine/session_job.go internal/engine/session_job_test.go internal/engine/jobs.go internal/engine/engine.go internal/api && git commit -m "feat(v2): add session job pipeline and V2 API endpoints"`

---

### Task 15: Hybrid lab-apt + QEMU profile + rtw/rtd wiring + config

**Files:**
- Create: `docker/lab-samba-ad.Dockerfile`, `docker/lab-samba-ad-entrypoint.sh`, `docker/lab-apt-member.Dockerfile`, `scripts/rt-lab-apt.sh`, `scripts/lab-apt-smoke.sh`, `internal/engine/reconcile.go`, `internal/engine/reconcile_test.go`, `internal/rtnet/client.go`, `internal/rtnet/client_test.go`
- Modify: `compose.yaml`, `internal/config/config.go`, `internal/config/config_test.go`, `cmd/rtd/main.go`, `cmd/rtw/main.go`, `cmd/rtw/main_test.go`
- Test: `internal/config/config_v2_test.go`, `cmd/rtw/main_test.go` additions, `internal/engine/reconcile_test.go`

**Interfaces:**
- Config adds `MaxConcurrentNodes int` (`RT_MAX_CONCURRENT_NODES`, default 4), `SessionTTL time.Duration` (`RT_SESSION_TTL`, default 60m), `ReconcileInterval time.Duration` (`RT_RECONCILE_INTERVAL`, default 60s); parse + validate >0; tests.
- `internal/rtnet/client.go`: `type AdminClient struct{ BaseURL, Token string; HTTP *http.Client }`; `NewAdminClient(baseURL, token string, httpClient *http.Client) *AdminClient`; `Health(ctx) error` (GET `/health` with bearer, 200 else error); test with httptest 200/401/500. Adds `internal/sandbox/netguard.go` endpoint URL in `GuardEndpoint.AdminURL` reused for health.
- `compose.yaml`: network `lab-apt-net` with ipam `${RT_LAB_APT_SUBNET:-172.33.10.0/24}`; profile `lab-apt` services `samba-ad` (build `docker/lab-samba-ad.Dockerfile`, env `RT_SAMBA_REALM=LAB.RT`, `RT_SAMBA_DOMAIN=LAB`, `RT_SAMBA_ADMIN_PASSWORD` default `LabPassw0rd!` documented lab-only, static IP `${RT_LAB_APT_IP:-172.33.10.10}`, healthcheck LDAP/445) and `member` (build `docker/lab-apt-member.Dockerfile`, network `lab-apt-net`); profile `qemu-windows` service `qemu-windows` build `docker/qemu-runner.Dockerfile`, volume `rt-lab-vm-images:/data`, command `qemu-system-x86_64 -m 4096 -smp 2 -drive file=/data/windows.qcow2,if=virtio -nographic -no-reboot`. Do not attach lab-apt/qemu to control or dind-net.
- `docker/lab-samba-ad.Dockerfile`: `FROM debian:bookworm-slim`, `apt-get install -y --no-install-recommends samba samba-dsdb-modules samba-vfs-modules ldap-utils krb5-user`, copy entrypoint; entrypoint (bash) if `/var/lib/samba/private/sam.ldb` missing runs `samba-tool domain provision --use-rfc2307 --realm="$RT_SAMBA_REALM" --domain="$RT_SAMBA_DOMAIN" --adminpass="$RT_SAMBA_ADMIN_PASSWORD" --dns-backend=SAMBA_INTERNAL --server-role=dc --option="dns forwarder=1.1.1.1"` then `exec samba -i -M single`; no secrets baked in file.
- `docker/lab-apt-member.Dockerfile`: `FROM alpine:3.22`, `apk add --no-cache samba-client openldap-clients krb5`, entrypoint sleep.
- `scripts/rt-lab-apt.sh` (`up|down|status|help`, `COMPOSE_PROJECT_NAME` pinned, respects `RT_LAB_APT_SUBNET`/`RT_LAB_APT_IP`).
- `scripts/lab-apt-smoke.sh`: syntax/compose config checks always; with `RT_LAB_APT_LIVE=1` runs `docker compose --profile lab-apt up -d --wait`, verifies via `member` container `ldapsearch -x -H ldap://<ip> -s base namingContexts` contains `DC=lab,DC=rt`, `nc -z <ip> 88/389/445`; cleanup unless `RT_KEEP_LAB_APT=1`.
- Wiring:
  - `cmd/rtd/main.go`: build `vault.Service` + `verify.Service`, pass `Vault`, `Verify` in `api.Deps`; rtd stays without dind.
  - `internal/engine/reconcile.go` + test: `ReconcileOrphans(ctx, st, runtimes, logger, now) error` lists active engagements, runtime.Reconcile per provider, compares container IDs against non-terminal sessions (`creating|running`), force-cleans orphan containers and appends `orphan_cleaned` event (use engine detached ctx; test with fake runtime + real store). rtw runs it at startup and every `ReconcileInterval`.
  - `cmd/rtw/main.go`: after guard health, generate second random admin token, `manager.EnsureNet`, verify rtnet `/health` via simple HTTP (or rtguard.AdminClient pattern? add `NetAdminClient` or reuse HTTP GET with bearer; define `rtnet.AdminClient`? Task 8 AdminHandler doesn't expose client; in Task 15 add httptest-tested `internal/rtnet/client.go` with `Health(ctx) error`/`PushPolicy`? Keep U1 minimal: `Health` GET `/health` + `PushPolicy` POST `/admin/policy` client helper in `internal/rtnet/client.go` + test; rtw pushes a bootstrap empty? fail-closed no push needed; health check only). Create `vault.Service{Store: st, Sealer: sealer}`, `dindRuntime`, `qemuRuntime`, `Runtimes` map; `artifacts.Store`; `policy.CapTracker`; `CleanupOrchestrator` with session executor; `engine.New(Config{..., MaxConcurrentNodes: cfg.MaxConcurrentNodes, Runtimes: runtimes, Artifacts: artStore, Cleanup: cleanup, Caps: capTracker, SessionTTL: cfg.SessionTTL? put TTL in engine config field or default})`; start worker loop; log `"rtw ready"` preserved; reconcile goroutine with ctx and wait on shutdown; `docker/rtw.Dockerfile` already copies rtnet from Task 8 (verify).
  - `cmd/rtw/main_test.go`: add test for reconcile wiring helper/config defaults? Unit test `ReconcileOrphans` is in engine; rtw main_test add `TestWorkerRuntimeConfig` maybe. Ensure existing generateAdminToken test stays.
- [ ] **Step 1: Write failing tests** (`config_v2_test.go` env parsing; `internal/engine/reconcile_test.go` orphan cleanup; `scripts` checks) → FAIL.
- [ ] **Step 2: Run failing:** `docker compose run --rm gotool go test ./internal/config ./internal/engine -run 'TestConfigV2|TestReconcileOrphans' -count=1` → FAIL.
- [ ] **Step 3: Implement** config, compose services, Dockerfiles/scripts, rtnet client/health, reconcile helper + rtw/rtd wiring; verify `bash -n scripts/*.sh` and `docker compose --profile lab-apt --profile qemu-windows config >/dev/null` (qemu profile config valid without running). Run full Go tests + vet + gofmt; `docker compose build rtw` / `docker compose build rtd` if feasible.
- [ ] **Step 4: Run focused + full tests/vet/gofmt + compose config.**
- [ ] **Step 5: Commit** `git add internal/config internal/engine/reconcile.go internal/engine/reconcile_test.go internal/rtnet/client.go internal/rtnet/client_test.go cmd/rtd/main.go cmd/rtw/main.go cmd/rtw/main_test.go compose.yaml docker/ scripts/rt-lab-apt.sh scripts/lab-apt-smoke.sh && git commit -m "feat(v2): add hybrid lab-apt, QEMU profile and runtime wiring"`

---

## Plan Self-Review Notes

- Spec coverage: U1 items covered by Tasks 1–15: engagement profile/environment + topology (1), vault/redaction (2), sessions/store (3), runtime dind/QEMU/cloud (4–6), policy v2/caps/step-up + approval schema (7), L3 gateway (8), canonical findings/evidence/PoC/verification gate (9), ATT&CK/persistence/cleanup/case links/experiments (10), parallel scheduler/resource locks (11), cleanup orchestrator/new node types (12), per-node approval/caps (13), V2 APIs/session job pipeline (14), lab-apt hybrid + wiring/config (15). Deferred to U2–U5 plans: playbook catalog, APT tool manifests/parsers, C2/emulation services, cloud pack/broker, universal report renderer/profiles/PoC packaging, source indexer/build/fuzz/crash triage/blackbox research, QEMU Windows guest provisioning details, UI pages.
- Type consistency: `domain.ParseNodeResources`, `policy.EvaluateV2`, `policy.CapTracker`, `runtime.RuntimeProvider`, `vault.Service`, `verify.Service`, `CleanupOrchestrator`, `Engine.EnqueueSessionOp` names match across tasks.
- Test commands are Docker-only; every task keeps existing tests green and commits without pushing.
