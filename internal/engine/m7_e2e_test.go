package engine

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/providers"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/secrets"
	"pwnix/internal/toolexec"
)

const (
	m7E2EAccessKey = "AKIAIOSFODNN7EXAMPLE"
	m7E2ESecretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	m7E2EProxyBase = "m7-e2e-proxy-base-secret"
)

type m7E2ENoDial struct {
	calls atomic.Int32
}

func (n *m7E2ENoDial) RoundTrip(*http.Request) (*http.Response, error) {
	n.calls.Add(1)
	return nil, errors.New("m7 e2e: outbound HTTP is forbidden")
}

type m7E2ECreate struct {
	Body []byte
	Name string
}

type m7E2EArchive struct {
	Path string
	Tar  []byte
}

type m7E2EDind struct {
	t              *testing.T
	srv            *httptest.Server
	mu             sync.Mutex
	ops            []string
	creates        []m7E2ECreate
	archives       []m7E2EArchive
	networkCreated bool
	logsBody       []byte
	collectedTar   []byte
	containerID    string
	removed        bool
	volumesRemoved bool
}

func newM7E2EDind(t *testing.T) *m7E2EDind {
	t.Helper()
	d := &m7E2EDind{
		t:           t,
		containerID: "cid-cloud-e2e",
		logsBody:    []byte("stdout noise\n"),
	}
	d.srv = httptest.NewServer(http.HandlerFunc(d.handle))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *m7E2EDind) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (d *m7E2EDind) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	path := r.URL.Path
	method := r.Method
	switch {
	case path == "/_ping" && method == http.MethodGet:
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	case strings.HasPrefix(path, "/images/") && strings.HasSuffix(path, "/json") && method == http.MethodGet:
		d.writeJSON(w, http.StatusOK, map[string]any{"Id": "sha256:pwnix-cloud-e2e-image"})
	case strings.HasPrefix(path, "/networks/") && strings.HasSuffix(path, "/connect") && method == http.MethodPost:
		d.ops = append(d.ops, "network-connect")
		d.writeJSON(w, http.StatusOK, map[string]any{})
	case path == "/networks/create" && method == http.MethodPost:
		_, _ = io.Copy(io.Discard, r.Body)
		d.networkCreated = true
		d.ops = append(d.ops, "network-create")
		d.writeJSON(w, http.StatusCreated, map[string]any{"Id": "net-cloud-e2e"})
	case strings.HasPrefix(path, "/networks/") && method == http.MethodGet:
		if !d.networkCreated {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		d.writeJSON(w, http.StatusOK, map[string]any{
			"Id": "net-cloud-e2e", "Name": strings.TrimPrefix(path, "/networks/"),
			"Driver": "bridge", "Internal": true,
			"Labels": map[string]string{"rt.m7.cloud": "true", "rt.engagement": testEngagementID},
		})
	case path == "/containers/create" && method == http.MethodPost:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		d.creates = append(d.creates, m7E2ECreate{Body: append([]byte(nil), body...), Name: r.URL.Query().Get("name")})
		d.ops = append(d.ops, "container-create")
		d.writeJSON(w, http.StatusCreated, map[string]any{"Id": d.containerID})
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/start") && method == http.MethodPost:
		d.ops = append(d.ops, "container-start")
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/json") && method == http.MethodGet:
		d.writeJSON(w, http.StatusOK, map[string]any{
			"Id":    d.containerID,
			"State": map[string]any{"Running": !d.removed},
		})
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/archive") && method == http.MethodPut:
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		d.archives = append(d.archives, m7E2EArchive{Path: r.URL.Query().Get("path"), Tar: append([]byte(nil), body...)})
		d.ops = append(d.ops, "container-archive")
		w.WriteHeader(http.StatusOK)
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/archive") && method == http.MethodGet:
		if r.URL.Query().Get("path") == "/work/out" && len(d.collectedTar) > 0 {
			w.Header().Set("Content-Type", "application/x-tar")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(d.collectedTar)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/wait") && method == http.MethodPost:
		d.ops = append(d.ops, "container-wait")
		d.writeJSON(w, http.StatusOK, map[string]any{"StatusCode": 0})
	case strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/logs") && method == http.MethodGet:
		d.ops = append(d.ops, "container-logs")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(d.logsBody)
	case strings.HasPrefix(path, "/containers/") && method == http.MethodDelete:
		d.ops = append(d.ops, "container-remove")
		d.removed = true
		d.volumesRemoved = r.URL.Query().Get("v") == "1"
		w.WriteHeader(http.StatusNoContent)
	default:
		d.t.Errorf("m7 e2e fake dind: unexpected request %s %s", method, path)
		http.Error(w, "unexpected request", http.StatusNotFound)
	}
}

func (d *m7E2EDind) snapshot() ([]string, []m7E2ECreate, []m7E2EArchive) {
	d.mu.Lock()
	defer d.mu.Unlock()
	ops := append([]string(nil), d.ops...)
	creates := make([]m7E2ECreate, len(d.creates))
	for i, c := range d.creates {
		creates[i] = m7E2ECreate{Body: append([]byte(nil), c.Body...), Name: c.Name}
	}
	archives := make([]m7E2EArchive, len(d.archives))
	for i, a := range d.archives {
		archives[i] = m7E2EArchive{Path: a.Path, Tar: append([]byte(nil), a.Tar...)}
	}
	return ops, creates, archives
}

type m7E2ECounterBackend struct {
	cloudbroker.CredentialBackend
	mu       sync.Mutex
	decrypts int
	records  int
}

func (c *m7E2ECounterBackend) DecryptCredential(ctx context.Context, engagementID, credentialID string) ([]byte, error) {
	c.mu.Lock()
	c.decrypts++
	c.mu.Unlock()
	return c.CredentialBackend.DecryptCredential(ctx, engagementID, credentialID)
}

func (c *m7E2ECounterBackend) RecordUse(ctx context.Context, use domain.CloudCredentialUse) error {
	c.mu.Lock()
	c.records++
	c.mu.Unlock()
	return c.CredentialBackend.RecordUse(ctx, use)
}

func (c *m7E2ECounterBackend) counts() (int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.decrypts, c.records
}

type m7E2EGuard struct {
	mu        sync.Mutex
	snapshots []rtguard.PolicySnapshot
}

func (g *m7E2EGuard) PushPolicy(_ context.Context, snapshot rtguard.PolicySnapshot) (int64, error) {
	if err := snapshot.Validate(); err != nil {
		return 0, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	copied := rtguard.PolicySnapshot{
		Version:     snapshot.Version,
		Engagements: map[string]rtguard.EngagementGuard{},
		Research:    map[string]rtguard.EngagementGuard{},
		Cloud:       map[string]rtguard.EngagementGuard{},
		CloudOSINT:  map[string]rtguard.EngagementGuard{},
	}
	for k, v := range snapshot.Engagements {
		copied.Engagements[k] = v
	}
	for k, v := range snapshot.Research {
		copied.Research[k] = v
	}
	for k, v := range snapshot.Cloud {
		copied.Cloud[k] = v
	}
	for k, v := range snapshot.CloudOSINT {
		copied.CloudOSINT[k] = v
	}
	g.snapshots = append(g.snapshots, copied)
	return snapshot.Version, nil
}

func (g *m7E2EGuard) snapshotList() []rtguard.PolicySnapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]rtguard.PolicySnapshot(nil), g.snapshots...)
}

type m7E2ECloudFindings struct {
	mu     sync.Mutex
	inputs []toolexec.CloudFindingsInput
}

func (r *m7E2ECloudFindings) RecordCloudFindings(_ context.Context, in toolexec.CloudFindingsInput) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.inputs = append(r.inputs, in)
	return nil
}

type m7CloudE2E struct {
	h        *harness
	dind     *m7E2EDind
	broker   *cloudbroker.Broker
	counter  *m7E2ECounterBackend
	art      *artifacts.Store
	ex       *toolexec.Executor
	guard    *m7E2EGuard
	account  *domain.CloudAccount
	cred     *domain.CloudCredential
	settings domain.CloudSettings
	run      *domain.Run
	node     *domain.Node
}

func newM7CloudE2E(t *testing.T) *m7CloudE2E {
	t.Helper()
	h := newHarness(t)
	h.seedAll(0)
	require.NoError(t, h.st.UpsertEngagementPolicy(h.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		CloudEnabled: true, UpdatedAt: *h.now,
	}))
	settings := domain.CloudSettings{
		EndpointAllowlistJSON:     json.RawMessage(`{}`),
		LabCloudEnabled:           false,
		AllowInsecureLabEndpoints: false,
		CredentialTTLSeconds:      300,
		RateLimit:                 domain.CloudRatePolicy{RequestsPerMinute: 120, Burst: 20, MaxConcurrent: 4},
		UpdatedAt:                 *h.now,
	}
	require.NoError(t, h.st.UpsertCloudSettings(h.ctx, settings))

	sealer, err := secrets.New(bytes.Repeat([]byte{0x4d}, 32))
	require.NoError(t, err)
	broker := cloudbroker.NewBroker(h.st, sealer)
	broker.Now = func() time.Time { return *h.now }
	counter := &m7E2ECounterBackend{CredentialBackend: broker.Backend}
	broker.Backend = counter
	account, err := broker.AddAccount(h.ctx, domain.CloudAccount{
		EngagementID: testEngagementID, Provider: domain.CloudProviderAWS,
		AccountID: "123456789012", DisplayName: "E2E AWS",
		Regions: []string{"us-east-1", "us-west-2"}, Enabled: true,
	})
	require.NoError(t, err)
	cred, err := broker.AddCredential(h.ctx, cloudbroker.AddCredentialInput{
		EngagementID: testEngagementID, CloudAccountID: account.ID, Label: "e2e-read",
		CredentialType: cloudbroker.CredentialTypeAWSAccessKey,
		SecretJSON:     json.RawMessage(fmt.Sprintf(`{"access_key_id":%q,"secret_access_key":%q}`, m7E2EAccessKey, m7E2ESecretKey)),
	})
	require.NoError(t, err)

	d := newM7E2EDind(t)
	client, err := dind.New(d.srv.URL, d.srv.Client())
	require.NoError(t, err)
	mgr := sandbox.NewManager(client, "")
	mgr.GuardContainerID = "guard-cid-e2e"
	art := &artifacts.Store{Records: h.st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return *h.now }}
	guard := &m7E2EGuard{}
	ex := &toolexec.Executor{
		Store:         h.st,
		Artifacts:     art,
		Sandbox:       mgr,
		CloudRunner:   mgr,
		CloudSettings: h.st,
		CloudBroker:   broker,
		CloudFindings: &m7E2ECloudFindings{},
		Guard:         guard,
		Now:           func() time.Time { return *h.now },
		ProxySecret:   func(engagementID string) string { return m7E2EProxyBase + "-" + engagementID },
	}
	h.eng.Tools = ex
	run := &domain.Run{
		ID: "run-cloud-e2e", EngagementID: testEngagementID, Goal: "cloud e2e",
		Origin: domain.OriginAPI, Status: domain.RunRunning,
		ModelRoutingJSON: "{}", CreatedAt: *h.now,
	}
	require.NoError(t, h.st.CreateRun(h.ctx, *run))
	node := &domain.Node{
		ID: "node-cloud-e2e", RunID: run.ID, Type: domain.NodeAgent,
		AgentRole: "exploit", Status: domain.NodeRunning, CreatedAt: *h.now, UpdatedAt: *h.now,
	}
	return &m7CloudE2E{
		h: h, dind: d, broker: broker, counter: counter, art: art, ex: ex, guard: guard,
		account: account, cred: cred, settings: settings, run: run, node: node,
	}
}

func (e *m7CloudE2E) call(name, args string) providers.ToolCall {
	return providers.ToolCall{ID: "call-" + name, Name: name, Arguments: args}
}

func m7E2ESecrets(e *m7CloudE2E) []string {
	secrets := []string{m7E2EAccessKey, m7E2ESecretKey, m7E2EProxyBase}
	for _, snap := range e.guard.snapshotList() {
		for _, guard := range snap.Cloud {
			secrets = append(secrets, guard.ProxySecret)
		}
		for _, guard := range snap.CloudOSINT {
			secrets = append(secrets, guard.ProxySecret)
		}
		for _, guard := range snap.Engagements {
			secrets = append(secrets, guard.ProxySecret)
		}
		for _, guard := range snap.Research {
			secrets = append(secrets, guard.ProxySecret)
		}
	}
	return secrets
}

func m7AssertNoSecretsInString(t *testing.T, label, value string, secretList []string) {
	t.Helper()
	for _, secret := range secretList {
		if secret == "" {
			continue
		}
		require.NotContains(t, value, secret, "%s leaked a secret value", label)
	}
}

func m7AssertNoSecretsInDB(t *testing.T, e *m7CloudE2E) {
	t.Helper()
	ctx := e.h.ctx
	secretList := m7E2ESecrets(e)
	// Scan raw SQLite DB + WAL/SHM bytes.
	rows, err := e.h.st.DB().QueryContext(ctx, `PRAGMA database_list`)
	require.NoError(t, err)
	var dbPath string
	for rows.Next() {
		var seq int
		var name, file string
		require.NoError(t, rows.Scan(&seq, &name, &file))
		if name == "main" {
			dbPath = file
		}
	}
	require.NoError(t, rows.Err())
	rows.Close()
	require.NotEmpty(t, dbPath)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		raw, err := os.ReadFile(dbPath + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		require.NoError(t, err)
		m7AssertNoSecretsInString(t, "db file "+filepath.Base(dbPath+suffix), string(raw), secretList)
	}
	// Scan table rows explicitly (events, approvals, invocations, uses,
	// case items, artifacts metadata, credentials ciphertext).
	events, err := e.h.st.ListEvents(ctx, nil, 0, 1000)
	require.NoError(t, err)
	for _, ev := range events {
		m7AssertNoSecretsInString(t, "event "+ev.Kind, ev.PayloadJSON, secretList)
	}
	approvals, err := e.h.st.ListApprovalsByRun(ctx, e.run.ID)
	require.NoError(t, err)
	for _, approval := range approvals {
		m7AssertNoSecretsInString(t, "approval proposal", approval.ProposedActionJSON, secretList)
		m7AssertNoSecretsInString(t, "approval description", approval.Description, secretList)
	}
	invs, err := e.h.st.ListToolInvocationsByRun(ctx, e.run.ID)
	require.NoError(t, err)
	for _, inv := range invs {
		m7AssertNoSecretsInString(t, "invocation args", inv.ArgsJSON, secretList)
		m7AssertNoSecretsInString(t, "invocation argv", inv.NormalizedArgvJSON, secretList)
		m7AssertNoSecretsInString(t, "invocation scope", inv.ScopeCheckJSON, secretList)
	}
	uses, err := e.h.st.ListCloudCredentialUses(ctx, e.cred.ID)
	require.NoError(t, err)
	for _, use := range uses {
		raw, _ := json.Marshal(use)
		m7AssertNoSecretsInString(t, "credential use row", string(raw), secretList)
	}
	cred, err := e.h.st.GetCloudCredential(ctx, e.cred.ID)
	require.NoError(t, err)
	m7AssertNoSecretsInString(t, "credential ciphertext", string(cred.SecretEncrypted), secretList)
	caseItems, err := e.h.st.ListCaseItemsByRun(ctx, e.run.ID)
	require.NoError(t, err)
	for _, item := range caseItems {
		m7AssertNoSecretsInString(t, "case item", item.ContentJSON, secretList)
		m7AssertNoSecretsInString(t, "case item title", item.Title, secretList)
	}
	// Scan artifact files on disk.
	entries, err := os.ReadDir(e.art.Dir)
	if err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			raw, readErr := os.ReadFile(filepath.Join(e.art.Dir, entry.Name()))
			require.NoError(t, readErr)
			m7AssertNoSecretsInString(t, "artifact file "+entry.Name(), string(raw), secretList)
		}
	}
}

func m7ReadArchiveEntries(t *testing.T, raw []byte) []*tar.Header {
	t.Helper()
	var headers []*tar.Header
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		require.NoError(t, err)
		cp := *hdr
		headers = append(headers, &cp)
	}
	return headers
}

func TestM7CloudE2EThroughEngineSandboxParserArtifactsAndEvents(t *testing.T) {
	noDial := &m7E2ENoDial{}
	origTransport := http.DefaultTransport
	origClient := http.DefaultClient
	http.DefaultTransport = noDial
	http.DefaultClient = &http.Client{Transport: noDial}
	t.Cleanup(func() {
		http.DefaultTransport = origTransport
		http.DefaultClient = origClient
	})

	e := newM7CloudE2E(t)
	fixture := fmt.Sprintf(
		`{"provider":"aws","account_ref":"123456789012","findings":[{"id":"f1","title":"e2e leak %s %s","severity":"high","status":"FAIL","service":"s3","resource":"arn:aws:s3:::acme"}],"resources":[{"type":"bucket","name":"acme-logs","url":"https://acme-logs.s3.amazonaws.com"}]}`,
		m7E2EAccessKey, m7E2ESecretKey,
	)
	collectedTar, err := dind.BuildTarArchive([]dind.TarFile{{
		Name: "prowler.ocsf.json", Data: []byte(fixture), Mode: 0o400,
		UID: 65532, GID: 65532,
	}})
	require.NoError(t, err)
	e.dind.mu.Lock()
	e.dind.collectedTar = collectedTar
	e.dind.logsBody = []byte("stdout noise " + m7E2EAccessKey + " " + m7E2ESecretKey + "\n")
	e.dind.mu.Unlock()

	// 1. PreviewScope before any approval/consumption: no decrypt/use.
	preview, err := e.broker.PreviewScope(e.h.ctx, cloudbroker.PreviewInput{
		EngagementID: testEngagementID, CloudAccountID: e.account.ID,
		CredentialID: e.cred.ID, Provider: domain.CloudProviderAWS,
		RequestedRegion: "us-east-1", Purpose: "cloud_tool:prowler_scan", Tool: "prowler_scan",
	})
	require.NoError(t, err)
	require.Equal(t, e.account.ID, preview.CloudAccountID)
	require.Equal(t, "123456789012", preview.ProviderAccountID)
	require.Equal(t, "https://sts.amazonaws.com", preview.Endpoint)
	require.Equal(t, e.cred.ID, preview.CredentialID)
	require.True(t, preview.SecretSet)
	decrypts, records := e.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, records)

	// 2. Request approval through engine/toolexec: preview only, no decrypt,
	// no container, no archive.
	args := fmt.Sprintf(`{"cloud_account_id":%q,"credential_ref":%q,"region":"us-east-1","services":["s3"]}`, e.account.ID, e.cred.ID)
	call := e.call("prowler_scan", args)
	out, err := e.h.eng.executeToolCall(e.h.ctx, e.run, e.node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, "needs_approval", string(out.Status))
	require.NotEmpty(t, out.ApprovalID)
	decrypts, records = e.counter.counts()
	require.Zero(t, decrypts, "approval preview must not decrypt")
	require.Zero(t, records, "approval preview must not record use")
	ops, creates, archives := e.dind.snapshot()
	require.Empty(t, creates)
	require.Empty(t, archives)
	require.Empty(t, ops)

	approval, err := e.h.st.GetApproval(e.h.ctx, out.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, domain.ApprovalPending, approval.Status)
	var proposed map[string]any
	require.NoError(t, json.Unmarshal([]byte(approval.ProposedActionJSON), &proposed))
	require.Equal(t, "prowler_scan", proposed["tool"])
	require.Equal(t, "cloud_read", proposed["approval_class"])
	require.Equal(t, "cloud", proposed["network_mode"])
	require.Equal(t, "aws", proposed["cloud_provider"])
	require.Equal(t, "123456789012", proposed["cloud_provider_account_id"])
	require.Equal(t, e.account.ID, proposed["cloud_account_id"])
	require.Equal(t, e.cred.ID, proposed["credential_ref"])
	require.Equal(t, "https://sts.amazonaws.com", proposed["endpoint"])
	require.Equal(t, cloudbroker.SecretMasked, proposed["credential_masked"])
	require.Equal(t, cloudbroker.SecretMasked, proposed["secret_masked"])
	require.Equal(t, []any{"/usr/local/bin/pwnix-prowler", "--provider", "aws", "--account-id", "123456789012", "--account-ref", e.account.ID, "--region", "us-east-1", "--endpoint", "https://sts.amazonaws.com", "--profile", "pwnix-cloud", "--output=json", "--services", "s3"}, proposed["argv"])
	m7AssertNoSecretsInString(t, "approval proposal", approval.ProposedActionJSON, []string{m7E2EAccessKey, m7E2ESecretKey, m7E2EProxyBase})
	m7AssertNoSecretsInString(t, "approval description", approval.Description, []string{m7E2EAccessKey, m7E2ESecretKey, m7E2EProxyBase})

	// 3. Approve and execute: post-start injection -> wrapper -> parser ->
	// untrusted artifacts/case/events.
	require.NoError(t, e.h.st.DecideApproval(e.h.ctx, out.ApprovalID, domain.ApprovalApproved, "approved", *e.h.now))
	out2, err := e.h.eng.executeApprovedToolCall(e.h.ctx, e.run, e.node, call, out.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, "done", string(out2.Status))
	require.NotEmpty(t, out2.Output)
	require.NotEmpty(t, out2.ArtifactIDs)

	decrypts, records = e.counter.counts()
	require.Equal(t, 1, decrypts, "approved execution decrypts exactly once")
	require.Equal(t, 1, records, "approved execution records exactly one credential use")
	uses, err := e.h.st.ListCloudCredentialUses(e.h.ctx, e.cred.ID)
	require.NoError(t, err)
	require.Len(t, uses, 1)
	require.Equal(t, e.run.ID, uses[0].RunID)
	require.Equal(t, "cloud_tool:prowler_scan", uses[0].Purpose)
	require.Equal(t, e.account.ID, uses[0].CloudAccountID)

	// Parser normalized the collected file and redacted secrets.
	var parsed toolexec.CloudNormalizedOutput
	require.NoError(t, json.Unmarshal([]byte(out2.Output), &parsed))
	require.Equal(t, "prowler-json", parsed.Tool)
	require.Equal(t, "123456789012", parsed.AccountRef)
	require.Len(t, parsed.Findings, 1)
	require.Contains(t, parsed.Findings[0].Title, "[REDACTED]")
	m7AssertNoSecretsInString(t, "engine tool output", out2.Output, []string{m7E2EAccessKey, m7E2ESecretKey, m7E2EProxyBase})

	// Untrusted artifacts persisted and secret-free.
	artifactsList, err := e.h.st.ListArtifactsByRun(e.h.ctx, e.run.ID)
	require.NoError(t, err)
	require.NotEmpty(t, artifactsList)
	sawCollected := false
	for _, art := range artifactsList {
		require.Equal(t, domain.ArtifactUntrusted, art.Trust)
		data, rec, readErr := e.art.Read(e.h.ctx, art.ID, 0)
		require.NoError(t, readErr)
		require.Equal(t, art.ID, rec.ID)
		m7AssertNoSecretsInString(t, "artifact "+art.Provenance, string(data), []string{m7E2EAccessKey, m7E2ESecretKey, m7E2EProxyBase})
		if art.Provenance == "tool:prowler_scan:out:prowler.ocsf.json" {
			sawCollected = true
		}
	}
	require.True(t, sawCollected, "collected /work/out file must be persisted as untrusted artifact")

	// Fake dind: hardened create body, wrapper argv, post-start archives with
	// exact uid/gid/mode, and cleanup with volumes.
	ops, creates, archives = e.dind.snapshot()
	require.Len(t, creates, 1)
	var createBody map[string]any
	require.NoError(t, json.Unmarshal(creates[0].Body, &createBody))
	require.Equal(t, "pwnix-cloud-tools:local", createBody["Image"])
	require.Equal(t, []any{"/usr/local/bin/pwnix-cloud-wait"}, createBody["Entrypoint"])
	require.Equal(t, "65532:65532", createBody["User"])
	cmd, ok := createBody["Cmd"].([]any)
	require.True(t, ok)
	require.Equal(t, "/usr/local/bin/pwnix-prowler", cmd[0])
	hc, ok := createBody["HostConfig"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, true, hc["ReadonlyRootfs"])
	require.Equal(t, []any{"ALL"}, hc["CapDrop"])
	require.Equal(t, []any{"no-new-privileges"}, hc["SecurityOpt"])
	require.Equal(t, "pwnix-cloud-"+testEngagementID, hc["NetworkMode"])
	_, hasPorts := hc["PortBindings"]
	require.False(t, hasPorts)
	_, hasBinds := hc["Binds"]
	require.False(t, hasBinds)
	_, hasPrivileged := hc["Privileged"]
	require.False(t, hasPrivileged)
	rawCreate := string(creates[0].Body)
	for _, secret := range []string{m7E2EAccessKey, m7E2ESecretKey, m7E2EProxyBase} {
		require.NotContains(t, rawCreate, secret)
	}

	require.Len(t, archives, 2)
	require.Equal(t, sandbox.CloudRunDir, archives[0].Path)
	require.Equal(t, sandbox.CloudRunDir, archives[1].Path)
	startIdx, firstArchiveIdx := -1, -1
	for i, op := range ops {
		if op == "container-start" && startIdx == -1 {
			startIdx = i
		}
		if op == "container-archive" && firstArchiveIdx == -1 {
			firstArchiveIdx = i
		}
	}
	require.NotEqual(t, -1, startIdx)
	require.NotEqual(t, -1, firstArchiveIdx)
	require.Greater(t, firstArchiveIdx, startIdx, "secrets must be uploaded only after StartContainer")

	secretHeaders := m7ReadArchiveEntries(t, archives[0].Tar)
	require.Len(t, secretHeaders, 3)
	byName := map[string]*tar.Header{}
	for _, hdr := range secretHeaders {
		require.Equal(t, 65532, hdr.Uid)
		require.Equal(t, 65532, hdr.Gid)
		require.Equal(t, byte(tar.TypeReg), hdr.Typeflag)
		byName[hdr.Name] = hdr
	}
	require.Equal(t, int64(0o400), byName["credentials"].Mode)
	require.Equal(t, int64(0o400), byName["config"].Mode)
	require.Equal(t, int64(0o400), byName["proxy-url"].Mode)
	readyHeaders := m7ReadArchiveEntries(t, archives[1].Tar)
	require.Len(t, readyHeaders, 1)
	require.Equal(t, ".ready", readyHeaders[0].Name)
	require.Equal(t, int64(0o400), readyHeaders[0].Mode)
	require.Equal(t, 65532, readyHeaders[0].Uid)
	require.Equal(t, 65532, readyHeaders[0].Gid)

	require.Contains(t, ops, "container-remove")
	e.dind.mu.Lock()
	require.True(t, e.dind.removed)
	require.True(t, e.dind.volumesRemoved)
	e.dind.mu.Unlock()

	// Events include engine tool_result plus cloud events; chain verifies.
	events, err := e.h.st.ListEvents(e.h.ctx, nil, 0, 1000)
	require.NoError(t, err)
	kinds := map[string]bool{}
	for _, ev := range events {
		kinds[ev.Kind] = true
		m7AssertNoSecretsInString(t, "event "+ev.Kind, ev.PayloadJSON, m7E2ESecrets(e))
	}
	for _, want := range []string{"tool_call", "tool_result", "cloud_credential_used", "cloud_scope_denied"} {
		if want == "cloud_scope_denied" {
			continue
		}
		require.True(t, kinds[want], "missing event kind %s", want)
	}
	usedEvents := []domain.Event{}
	for _, ev := range events {
		if ev.Kind == "cloud_credential_used" {
			usedEvents = append(usedEvents, ev)
		}
	}
	require.Len(t, usedEvents, 1)
	require.Contains(t, usedEvents[0].PayloadJSON, e.cred.ID)
	require.Contains(t, usedEvents[0].PayloadJSON, e.account.ID)

	// Guard snapshot is Cloud profile only, scoped to resolved endpoint.
	snapshots := e.guard.snapshotList()
	require.NotEmpty(t, snapshots)
	last := snapshots[len(snapshots)-1]
	require.Empty(t, last.Engagements)
	require.Empty(t, last.Research)
	require.Empty(t, last.CloudOSINT)
	cloudGuard, ok := last.Cloud[testEngagementID]
	require.True(t, ok)
	require.NotEqual(t, m7E2EProxyBase+"-"+testEngagementID, cloudGuard.ProxySecret)
	require.Equal(t, []rtguard.ScopeRule{{Type: "domain", Value: "sts.amazonaws.com", Ports: "443"}}, cloudGuard.ScopeRules)
	require.Equal(t, 120, cloudGuard.RateSettings.DefaultRequestsPerMinute)
	require.Equal(t, 20, cloudGuard.RateSettings.DefaultBurst)
	require.Equal(t, 4, cloudGuard.RateSettings.DefaultMaxConcurrent)

	// No plaintext secret anywhere in DB bytes/rows/artifacts/events/approval.
	m7AssertNoSecretsInDB(t, e)
	require.NoError(t, e.h.st.VerifyEventChain(e.h.ctx))
	require.Zero(t, noDial.calls.Load(), "cloud e2e must not perform outbound HTTP")
}

func TestM7CloudE2ELabCloudDoubleOptIn(t *testing.T) {
	noDial := &m7E2ENoDial{}
	origTransport := http.DefaultTransport
	origClient := http.DefaultClient
	http.DefaultTransport = noDial
	http.DefaultClient = &http.Client{Transport: noDial}
	t.Cleanup(func() {
		http.DefaultTransport = origTransport
		http.DefaultClient = origClient
	})

	e := newM7CloudE2E(t)
	args := fmt.Sprintf(`{"cloud_account_id":%q,"credential_ref":%q,"region":"us-east-1","action":"iam_backdoor_users_keys"}`, e.account.ID, e.cred.ID)
	call := e.call("pacu_action", args)

	// Default: no engagement lab-cloud profile -> denied before approval,
	// zero decrypt/use, no container.
	out, err := e.h.eng.executeToolCall(e.h.ctx, e.run, e.node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, "denied", string(out.Status))
	decrypts, records := e.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, records)
	_, creates, archives := e.dind.snapshot()
	require.Empty(t, creates)
	require.Empty(t, archives)

	// Engagement profile enabled but global lab settings missing -> denied.
	require.NoError(t, e.h.st.UpsertEngagementPolicy(e.h.ctx, domain.EngagementPolicy{
		EngagementID: testEngagementID, ApprovalMode: domain.ApprovalModeRiskBased,
		CloudEnabled: true, LabProfiles: []string{"lab-cloud"}, UpdatedAt: *e.h.now,
	}))
	out, err = e.h.eng.executeToolCall(e.h.ctx, e.run, e.node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, "denied", string(out.Status))
	decrypts, records = e.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, records)

	// Global lab profile enabled but cloud_settings.lab_cloud_enabled false ->
	// denied.
	require.NoError(t, e.h.st.UpsertLabSettings(e.h.ctx, domain.LabSettings{
		AllowedLabProfiles: []string{"lab-cloud"}, EnabledServices: []string{"pacu_action"}, UpdatedAt: *e.h.now,
	}))
	out, err = e.h.eng.executeToolCall(e.h.ctx, e.run, e.node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, "denied", string(out.Status))
	decrypts, records = e.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, records)

	// Only after both opt-ins (engagement+global profile AND lab-cloud enabled)
	// is the approval preview/consumption path reachable.
	settings := e.settings
	settings.LabCloudEnabled = true
	require.NoError(t, e.h.st.UpsertCloudSettings(e.h.ctx, settings))
	out, err = e.h.eng.executeToolCall(e.h.ctx, e.run, e.node, call, "nonce", "")
	require.NoError(t, err)
	require.Equal(t, "needs_approval", string(out.Status))
	require.NotEmpty(t, out.ApprovalID)
	decrypts, records = e.counter.counts()
	require.Zero(t, decrypts)
	require.Zero(t, records)
	require.NoError(t, e.h.st.DecideApproval(e.h.ctx, out.ApprovalID, domain.ApprovalApproved, "approved", *e.h.now))
	out2, err := e.h.eng.executeApprovedToolCall(e.h.ctx, e.run, e.node, call, out.ApprovalID)
	require.NoError(t, err)
	require.Equal(t, "done", string(out2.Status))
	decrypts, records = e.counter.counts()
	require.Equal(t, 1, decrypts)
	require.Equal(t, 1, records)
	_, creates, archives = e.dind.snapshot()
	require.Len(t, creates, 1)
	var createBody map[string]any
	require.NoError(t, json.Unmarshal(creates[0].Body, &createBody))
	cmd, ok := createBody["Cmd"].([]any)
	require.True(t, ok)
	require.Equal(t, "/usr/local/bin/pwnix-pacu", cmd[0])
	require.Len(t, archives, 2)
	for _, archive := range archives {
		for _, hdr := range m7ReadArchiveEntries(t, archive.Tar) {
			for _, secret := range []string{m7E2EAccessKey, m7E2ESecretKey} {
				require.NotContains(t, hdr.Name, secret)
			}
		}
	}
	_ = strings.Contains
	m7AssertNoSecretsInDB(t, e)
	require.NoError(t, e.h.st.VerifyEventChain(e.h.ctx))
	require.Zero(t, noDial.calls.Load())
	_ = time.Second
}
