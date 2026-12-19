package distill

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/agents"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/domain"
	"rtresearch/internal/gateway"
	"rtresearch/internal/kb"
	"rtresearch/internal/knowledge"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/trajectory"
	"rtresearch/internal/vault"
)

const compileTestProviderKey = "sk-live-compile-secret-1234567890"

type fakeDistillGateway struct {
	mu      sync.Mutex
	calls   []gateway.CallRequest
	results []gateway.CallResult
	errs    []error
}

func (g *fakeDistillGateway) Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	g.mu.Lock()
	idx := len(g.calls)
	g.calls = append(g.calls, req)
	g.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return gateway.CallResult{}, err
	}
	if idx < len(g.errs) && g.errs[idx] != nil {
		return gateway.CallResult{}, g.errs[idx]
	}
	if len(g.results) == 0 {
		return gateway.CallResult{}, errors.New("fake gateway: no result configured")
	}
	if idx < len(g.results) {
		return g.results[idx], nil
	}
	return g.results[len(g.results)-1], nil
}

func (g *fakeDistillGateway) callCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.calls)
}

func (g *fakeDistillGateway) setResult(result gateway.CallResult) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.results = []gateway.CallResult{result}
	g.errs = nil
}

func (g *fakeDistillGateway) setError(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.results = nil
	g.errs = []error{err}
}

type compileHarness struct {
	t         *testing.T
	st        *store.Store
	kbSvc     *kb.Service
	artifacts *artifacts.Store
	blobs     *trajectory.BlobStore
	knowledge *knowledge.Service
	lake      *LakeIngestor
	sealer    *secrets.Sealer
	redactor  *vault.Redactor
	gateway   *fakeDistillGateway
	agents    *agents.Set
	svc       *Service
	now       time.Time
}

func newCompileHarness(t *testing.T) *compileHarness {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	st, err := store.Open(ctx, base+"/compile.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	blobs := &trajectory.BlobStore{Dir: base + "/blobs", Sealer: sealer}
	redactor := vault.NewRedactor()
	redactor.AddSecret(compileTestProviderKey)
	arts := &artifacts.Store{Records: st, Dir: base + "/artifacts"}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	knowledgeSvc := &knowledge.Service{Store: st, Blobs: blobs, Redactor: redactor, Now: func() time.Time { return now }}
	gw := &fakeDistillGateway{}
	set := agents.NewSet(gw)
	lake := &LakeIngestor{Knowledge: knowledgeSvc, Now: func() time.Time { return now }}
	svc := &Service{
		Store:     st,
		KB:        &kb.Service{Store: st, Artifacts: arts, Now: func() time.Time { return now }},
		Artifacts: arts,
		Lake:      lake,
		Agents:    set,
		Sealer:    sealer,
		Redactor:  redactor,
		ProbeTools: func() []string {
			return []string{"http_probe", "web_fetch"}
		},
		Techniques: func(context.Context) ([]agents.DistillerTechnique, error) {
			return []agents.DistillerTechnique{
				{ID: "T1190", Name: "Exploit Public-Facing Application"},
				{ID: "T1059", Name: "Command and Scripting Interpreter"},
			}, nil
		},
		Now: func() time.Time { return now },
	}
	return &compileHarness{
		t: t, st: st, kbSvc: svc.KB, artifacts: arts, blobs: blobs,
		knowledge: knowledgeSvc, lake: lake, sealer: sealer, redactor: redactor,
		gateway: gw, agents: set, svc: svc, now: now,
	}
}

func (h *compileHarness) seedProvider(id, status string, protocol domain.Protocol, models []string) {
	h.t.Helper()
	if len(models) == 0 {
		models = []string{"model-a"}
	}
	sealed, err := h.sealer.Seal([]byte(compileTestProviderKey))
	require.NoError(h.t, err)
	profile := domain.ProviderProfile{
		ID:              id,
		Name:            "Provider " + id,
		Protocol:        protocol,
		BaseURL:         "https://provider.example.test/v1",
		APIKeyEncrypted: sealed,
		AuthStyle:       domain.AuthBearer,
		DefaultModel:    models[0],
		Models:          models,
		Status:          status,
		CreatedAt:       h.now,
		UpdatedAt:       h.now,
	}
	require.NoError(h.t, h.st.CreateProviderProfile(context.Background(), profile))
}

func (h *compileHarness) seedSettings(providerID, model string) {
	h.t.Helper()
	settings := domain.DefaultDistillSettings()
	settings.Enabled = true
	settings.ProviderProfileID = providerID
	settings.Model = model
	settings.UpdatedAt = h.now
	settings.UpdatedBy = "operator"
	require.NoError(h.t, h.st.UpsertDistillSettings(context.Background(), settings))
}

func (h *compileHarness) updateSettings(mutate func(*domain.DistillSettings)) {
	h.t.Helper()
	settings, err := h.st.GetDistillSettings(context.Background())
	require.NoError(h.t, err)
	mutate(settings)
	require.NoError(h.t, h.st.UpsertDistillSettings(context.Background(), *settings))
}

func (h *compileHarness) seedCVE(cveID string, references []string) {
	h.t.Helper()
	if references == nil {
		references = []string{"https://example.test/reference/one"}
	}
	refs, err := json.Marshal(references)
	require.NoError(h.t, err)
	cveHash := sha256.Sum256([]byte(cveID))
	cve := domain.KBCVE{
		CVEID:                 cveID,
		Title:                 "Example Server command injection " + cveID,
		Summary:               "Example Server forwards request parameters to a shell command.",
		Description:           "A request parameter reaches a shell command sink without validation.",
		CVSSScore:             9.8,
		CVSSVector:            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Severity:              "critical",
		CISAKEV:               true,
		EPSSScore:             0.42,
		PublishedAt:           h.now.Add(-48 * time.Hour),
		UpdatedAt:             h.now,
		Status:                domain.KBStatusReady,
		Confidence:            0.9,
		ContentHash:           hex.EncodeToString(cveHash[:]),
		LastCheckedAt:         h.now,
		CreatedAt:             h.now.Add(-48 * time.Hour),
		VulnClass:             "command_injection",
		TagsJSON:              `["rce","http"]`,
		PrerequisitesJSON:     `["network access"]`,
		ExploitationStepsJSON: `["send a crafted request"]`,
		POCSummary:            "A PoC request reaches the shell sink.",
		Detection:             "Unexpected shell process creation from the web server.",
		Remediation:           "Upgrade to the fixed release.",
		ReferencesJSON:        string(refs),
		SourcePrimary:         "https://example.test/advisory/primary",
	}
	_, err = h.st.UpsertKBCVE(context.Background(), cve)
	require.NoError(h.t, err)
}

func (h *compileHarness) seedSource(cveID, id, url, title, kind, text string) domain.KBSource {
	h.t.Helper()
	src := domain.KBSource{
		ID: id, CVEID: cveID, Kind: kind, URL: url, Title: title,
		FetchedAt: h.now.Add(-time.Hour), LicenseNote: "CC-BY-4.0",
		Trust: domain.ArtifactUntrusted,
	}
	if text != "" {
		artifact, err := h.artifacts.Put(context.Background(), "", "test:kb", domain.ArtifactUntrusted, "text/plain", []byte(text))
		require.NoError(h.t, err)
		src.ArtifactID = artifact.ID
		src.SHA256 = artifact.SHA256
	}
	saved, err := h.st.UpsertKBSource(context.Background(), src)
	require.NoError(h.t, err)
	return saved
}

func (h *compileHarness) seedWriteup(cveID, id string, source domain.KBSource, text string) domain.KBWriteup {
	h.t.Helper()
	w := domain.KBWriteup{ID: id, CVEID: cveID, SourceID: source.ID, Title: "Writeup " + id, Summary: "A writeup summary.", Language: "en"}
	if text != "" {
		artifact, err := h.artifacts.Put(context.Background(), "", "test:kb", domain.ArtifactUntrusted, "text/plain", []byte(text))
		require.NoError(h.t, err)
		w.ArtifactID = artifact.ID
		w.SHA256 = artifact.SHA256
	}
	saved, err := h.st.UpsertKBWriteup(context.Background(), w)
	require.NoError(h.t, err)
	return saved
}

func (h *compileHarness) seedPOC(cveID, id, url, text string) domain.KBPOC {
	h.t.Helper()
	p := domain.KBPOC{ID: id, CVEID: cveID, FileURL: url, RepoURL: url, Language: "go", LicenseNote: "MIT", Summary: "A PoC payload."}
	if text != "" {
		artifact, err := h.artifacts.Put(context.Background(), "", "test:kb", domain.ArtifactUntrusted, "text/plain", []byte(text))
		require.NoError(h.t, err)
		p.ArtifactID = artifact.ID
		p.SHA256 = artifact.SHA256
	}
	saved, err := h.st.UpsertKBPOC(context.Background(), p)
	require.NoError(h.t, err)
	return saved
}

func (h *compileHarness) seedFullCVE(cveID string) domain.KBSource {
	h.t.Helper()
	h.seedCVE(cveID, []string{"https://example.test/reference/" + cveID})
	return h.seedSource(cveID, "src_"+cveID, "https://example.test/advisory/"+cveID,
		"Advisory for "+cveID, "advisory", "Advisory body. A request parameter reaches the shell command sink.")
}

func (h *compileHarness) doc(cveID string) *domain.DistillDoc {
	h.t.Helper()
	doc, err := h.st.GetDistillDocByCVE(context.Background(), cveID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	require.NoError(h.t, err)
	return doc
}

func (h *compileHarness) knowledgeCount() int {
	h.t.Helper()
	var count int
	require.NoError(h.t, h.st.DB().QueryRow(`SELECT COUNT(*) FROM knowledge_items`).Scan(&count))
	return count
}

func (h *compileHarness) provisionalCount() int {
	h.t.Helper()
	var count int
	require.NoError(h.t, h.st.DB().QueryRow(`SELECT COUNT(*) FROM knowledge_items WHERE visibility='provisional'`).Scan(&count))
	return count
}

func compileOutput(cveID, sourceURL, artifactID, sha string, tools []string) agents.DistillerOutput {
	refs := []agents.DistillerReference{}
	citations := []agents.DistillerCitation{}
	if sourceURL != "" {
		refs = append(refs, agents.DistillerReference{URL: sourceURL, Title: "Example advisory", ArtifactID: artifactID, SHA256: sha})
		citations = append(citations, agents.DistillerCitation{Title: "Example advisory", URL: sourceURL, ArtifactID: artifactID, SHA256: sha})
	}
	probes := []agents.DistillerProbe{}
	if len(tools) > 0 {
		probes = append(probes, agents.DistillerProbe{Tool: tools[0], Intent: "Inspect the endpoint for unsanitized command parameters.", ExpectedSignal: "A response that reflects command execution diagnostics.", Risk: "medium"})
	}
	return agents.DistillerOutput{
		SchemaVersion:           "1",
		CVEID:                   cveID,
		Title:                   "Example Server unauthenticated command injection",
		VulnClass:               "command_injection",
		CWE:                     []string{"CWE-78"},
		CAPEC:                   []string{"CAPEC-88"},
		RootCause:               "Request parameters reach a shell command sink without validation.",
		AffectedComponent:       "Example Server /api/run",
		Preconditions:           []string{"Network access to the HTTP service"},
		AttackPrimitive:         "Unauthenticated command injection",
		DataFlow:                "HTTP parameter -> request handler -> shell command",
		ExploitationMethodology: []string{"Identify the endpoint that forwards request parameters to a shell.", "Craft a request that reaches the command sink without executing a real exploit."},
		Constraints:             []string{"The vulnerable handler must be reachable."},
		FailureModes:            []string{"The parameter is escaped before the shell call."},
		Detection:               "Suspicious shell process creation from the web service.",
		Remediation:             "Upgrade to the fixed release and avoid shell invocation.",
		References:              refs,
		Confidence:              0.82,
		UnresolvedGaps:          []string{"No public exploit was reviewed."},
		AttackIdeas: []agents.DistillerIdea{{
			Title:              "HTTP parameter to shell sink",
			PatternType:        "command_injection",
			AppliesWhen:        []string{"A request parameter reaches a shell command without validation."},
			TargetClues:        []string{"CGI-style endpoints backed by shell commands."},
			SourceCodeSignals:  []string{"system(", "popen("},
			GrepHeuristics:     []string{"system\\(", "popen\\("},
			AttackHypothesis:   "A target with an equivalent request-to-shell flow may be vulnerable to command injection.",
			SuggestedProbes:    probes,
			Tools:              append([]string{}, tools...),
			CWE:                []string{"CWE-78"},
			CAPEC:              []string{"CAPEC-88"},
			AttackTechniqueIDs: []string{"T1190"},
			Confidence:         0.7,
			Citations:          citations,
		}},
		FutureTargetHypotheses: []string{"Other CGI handlers that forward request parameters to a shell."},
	}
}

func gateResult(t *testing.T, out agents.DistillerOutput, usageID int64) gateway.CallResult {
	t.Helper()
	raw, err := json.Marshal(out)
	require.NoError(t, err)
	return gateway.CallResult{Text: string(raw), UsageRecordID: usageID, StopReason: "stop"}
}

func TestCompileCacheAndProviderValidation(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a", "model-b"})
	h.seedSettings("profile-main", "model-a")
	source := h.seedFullCVE("CVE-2025-1001")
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1001", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 101))

	first, err := h.svc.Compile(ctx, "CVE-2025-1001", CompileOptions{Trigger: domain.DistillTriggerManual, RunID: "drun_compile_1"})
	require.NoError(t, err)
	require.False(t, first.Skipped)
	require.Equal(t, domain.DistillStatusReady, first.Status)
	require.Equal(t, 1, first.Version)
	require.Equal(t, []int64{101}, first.UsageRecordIDs)
	require.NotEmpty(t, first.DocID)

	doc := h.doc("CVE-2025-1001")
	require.NotNil(t, doc)
	require.Equal(t, domain.DistillStatusReady, doc.Status)
	require.Equal(t, domain.KnowledgeTrustDerived, doc.Trust)
	require.Equal(t, "model-a", doc.Model)
	require.Equal(t, "profile-main", doc.ProviderProfileID)
	require.Equal(t, "distill_v1", doc.PromptVersion)
	require.Equal(t, "1", doc.SchemaVersion)
	require.Equal(t, 1, doc.Attempts)
	require.Equal(t, "drun_compile_1", doc.LastRunID)
	require.Equal(t, "CVE-2025-1001", doc.CVEID)
	require.NotEmpty(t, doc.ContentHash)
	require.NotEmpty(t, doc.SourceHash)
	require.NotEmpty(t, doc.KnowledgeItemID)
	require.Len(t, doc.Ideas, 1)
	require.NotEmpty(t, doc.Ideas[0].KnowledgeItemID)
	require.NotEmpty(t, doc.Ideas[0].ContentHash)
	require.Contains(t, doc.ProvenanceJSON, `"provider_profile_id":"profile-main"`)
	require.NotContains(t, doc.ProvenanceJSON, compileTestProviderKey)
	require.NotContains(t, doc.ProvenanceJSON, "sk-live")

	items, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, doc.KnowledgeItemID, items[0].ID)
	require.Equal(t, domain.KnowledgeVisibilityPublished, items[0].Visibility)
	require.Equal(t, domain.KnowledgeTrustDerived, items[0].Trust)
	ideaItems, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindTechniqueNote), 10)
	require.NoError(t, err)
	require.Len(t, ideaItems, 1)
	require.Equal(t, doc.Ideas[0].KnowledgeItemID, ideaItems[0].ID)
	hits, err := h.st.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{Query: "shell", Limit: 10})
	require.NoError(t, err)
	require.Len(t, hits, 1)

	callsAfterFirst := h.gateway.callCount()
	second, err := h.svc.Compile(ctx, "CVE-2025-1001", CompileOptions{})
	require.NoError(t, err)
	require.True(t, second.Skipped)
	require.Equal(t, "cache_hit", second.Reason)
	require.Equal(t, 1, second.Version)
	require.Equal(t, first.DocID, second.DocID)
	require.Equal(t, callsAfterFirst, h.gateway.callCount(), "cache hit must not call the model")

	h.updateSettings(func(settings *domain.DistillSettings) { settings.Model = "model-b" })
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1001", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 102))
	third, err := h.svc.Compile(ctx, "CVE-2025-1001", CompileOptions{Force: false})
	require.NoError(t, err)
	require.False(t, third.Skipped)
	require.Equal(t, 2, third.Version)
	require.Equal(t, []int64{102}, third.UsageRecordIDs)
	doc = h.doc("CVE-2025-1001")
	require.Equal(t, "model-b", doc.Model)
	require.Equal(t, 2, doc.Version)
	require.Equal(t, sourceHashFor(t, h, "CVE-2025-1001"), doc.SourceHash, "model change must not change the source hash")

	// An explicit force bypasses the cache even without a source hash change.
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1001", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 103))
	forced, err := h.svc.Compile(ctx, "CVE-2025-1001", CompileOptions{Force: true})
	require.NoError(t, err)
	require.False(t, forced.Skipped)
	require.Equal(t, 3, forced.Version)
	require.Equal(t, []int64{103}, forced.UsageRecordIDs)

	h.updateSettings(func(settings *domain.DistillSettings) { settings.ProviderProfileID = "missing-profile" })
	before := h.doc("CVE-2025-1001")
	_, err = h.svc.Compile(ctx, "CVE-2025-1001", CompileOptions{Force: true})
	require.ErrorIs(t, err, ErrProviderNotFound)
	require.Equal(t, before.Version, h.doc("CVE-2025-1001").Version, "provider validation failure must not write a doc")
	require.Equal(t, before.Status, h.doc("CVE-2025-1001").Status)

	h.seedProvider("profile-off", "inactive", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.updateSettings(func(settings *domain.DistillSettings) { settings.ProviderProfileID = "profile-off" })
	_, err = h.svc.Compile(ctx, "CVE-2025-1001", CompileOptions{Force: true})
	require.ErrorIs(t, err, ErrProviderInvalid)

	h.updateSettings(func(settings *domain.DistillSettings) {
		settings.ProviderProfileID = "profile-main"
		settings.Model = "model-not-in-list"
	})
	_, err = h.svc.Compile(ctx, "CVE-2025-1001", CompileOptions{Force: true})
	require.ErrorIs(t, err, ErrProviderInvalid)

	h.seedProvider("profile-bad-proto", "active", domain.Protocol("bogus"), []string{"model-a"})
	h.updateSettings(func(settings *domain.DistillSettings) {
		settings.ProviderProfileID = "profile-bad-proto"
		settings.Model = "model-a"
	})
	_, err = h.svc.Compile(ctx, "CVE-2025-1001", CompileOptions{Force: true})
	require.ErrorIs(t, err, ErrProviderInvalid)

	// The key must not appear in a provider/transport failure or the stored error.
	h.updateSettings(func(settings *domain.DistillSettings) {
		settings.ProviderProfileID = "profile-main"
		settings.Model = "model-a"
	})
	h.gateway.setError(errors.New("upstream rejected credential " + compileTestProviderKey))
	_, err = h.svc.Compile(ctx, "CVE-2025-1001", CompileOptions{Force: true})
	require.Error(t, err)
	require.NotContains(t, err.Error(), compileTestProviderKey)
	doc = h.doc("CVE-2025-1001")
	require.NotContains(t, doc.LastError, compileTestProviderKey)
	require.NotContains(t, doc.LastError, "sk-live")
}

func sourceHashFor(t *testing.T, h *compileHarness, cveID string) string {
	t.Helper()
	hash, err := h.svc.ComputeSourceHash(context.Background(), cveID)
	require.NoError(t, err)
	return hash
}

func TestCompileNoPartialPublish(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")

	_, err := h.svc.Compile(ctx, "CVE-2025-9000", CompileOptions{})
	require.ErrorIs(t, err, ErrDistillCVENotFound)
	require.Zero(t, h.knowledgeCount())

	// Invalid citations exhaust the strict validator and publish nothing.
	source := h.seedFullCVE("CVE-2025-9001")
	bad := compileOutput("CVE-2025-9001", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"})
	bad.AttackIdeas[0].Citations[0].URL = "https://attacker.invalid/citation"
	h.gateway.setResult(gateResult(t, bad, 201))
	result, err := h.svc.Compile(ctx, "CVE-2025-9001", CompileOptions{})
	require.ErrorIs(t, err, agents.ErrDistillNeedsReview)
	require.Equal(t, domain.DistillStatusNeedsReview, result.Status)
	doc := h.doc("CVE-2025-9001")
	require.Equal(t, domain.DistillStatusNeedsReview, doc.Status)
	require.NotEmpty(t, doc.LastError)
	require.Len(t, doc.Ideas, 0)
	require.Zero(t, h.knowledgeCount())
	require.Equal(t, 3, h.gateway.callCount(), "default max_attempts is three model calls")

	// A hard oversized candidate set fails before any model call or row.
	h.seedCVE("CVE-2025-9002", nil)
	for i := 0; i < distillCandidateLimit+1; i++ {
		h.seedSource("CVE-2025-9002", fmt.Sprintf("src_over_%03d", i), fmt.Sprintf("https://example.test/source/%03d", i), "Source", "advisory", "")
	}
	callsBeforeOversize := h.gateway.callCount()
	_, err = h.svc.Compile(ctx, "CVE-2025-9002", CompileOptions{})
	require.ErrorIs(t, err, ErrDistillInputTooLarge)
	require.Equal(t, callsBeforeOversize, h.gateway.callCount())
	require.Nil(t, h.doc("CVE-2025-9002"))

	// A successful document is the baseline for post-model failures.
	okSource := h.seedFullCVE("CVE-2025-9003")
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-9003", okSource.URL, okSource.ArtifactID, okSource.SHA256, []string{"http_probe"}), 202))
	okResult, err := h.svc.Compile(ctx, "CVE-2025-9003", CompileOptions{})
	require.NoError(t, err)
	require.Equal(t, 1, okResult.Version)
	baseline := h.doc("CVE-2025-9003")
	baselineHash := baseline.ContentHash
	baselineItems := h.knowledgeCount()

	// Lake-ingest failure publishes nothing; the old content/version remains in
	// the row but the doc is failed so it is not served as current.
	h.svc.Lake = &LakeIngestor{Knowledge: &knowledge.Service{}}
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-9003", okSource.URL, okSource.ArtifactID, okSource.SHA256, []string{"http_probe"}), 203))
	_, err = h.svc.Compile(ctx, "CVE-2025-9003", CompileOptions{Force: true})
	require.Error(t, err)
	h.svc.Lake = h.lake
	doc = h.doc("CVE-2025-9003")
	require.Equal(t, domain.DistillStatusFailed, doc.Status)
	require.Equal(t, 1, doc.Version)
	require.Equal(t, baselineHash, doc.ContentHash)
	require.NotEmpty(t, doc.LastError)
	require.Equal(t, baselineItems, h.knowledgeCount())
	require.Zero(t, h.provisionalCount())

	// Publish failure after provisional ingest: rollback keeps the old doc and
	// the new provisional rows are hidden and cleaned up.
	_, err = h.st.DB().Exec(`CREATE TRIGGER fail_idea_insert BEFORE INSERT ON cve_attack_ideas
		BEGIN SELECT RAISE(ABORT, 'forced publish failure'); END`)
	require.NoError(t, err)
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-9003", okSource.URL, okSource.ArtifactID, okSource.SHA256, []string{"http_probe"}), 204))
	_, err = h.svc.Compile(ctx, "CVE-2025-9003", CompileOptions{Force: true})
	require.ErrorIs(t, err, ErrDistillPublishConflict)
	_, err = h.st.DB().Exec(`DROP TRIGGER fail_idea_insert`)
	require.NoError(t, err)
	doc = h.doc("CVE-2025-9003")
	require.Equal(t, domain.DistillStatusFailed, doc.Status)
	require.Equal(t, 1, doc.Version)
	require.Equal(t, baselineHash, doc.ContentHash)
	require.Len(t, doc.Ideas, 1, "previous idea rows must survive rollback")
	require.Equal(t, baselineItems, h.knowledgeCount(), "new provisional rows must be removed")
	require.Zero(t, h.provisionalCount())
	items, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, domain.KnowledgeVisibilityPublished, items[0].Visibility)

	// A cancelled compile never publishes.
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = h.svc.Compile(cancelled, "CVE-2025-9003", CompileOptions{Force: true})
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, 1, h.doc("CVE-2025-9003").Version)
}

func TestCompileVerifiedForcePromoteAndDelete(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	source := h.seedFullCVE("CVE-2025-1100")
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1100", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 301))
	_, err := h.svc.Compile(ctx, "CVE-2025-1100", CompileOptions{})
	require.NoError(t, err)

	_, err = h.svc.PromoteTrust(ctx, "CVE-2025-1100", "short")
	require.Error(t, err)
	doc, err := h.svc.PromoteTrust(ctx, "CVE-2025-1100", "verified by lab replay")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, doc.Trust)
	require.Len(t, doc.Ideas, 1)
	require.Equal(t, domain.KnowledgeTrustVerified, doc.Ideas[0].Trust)
	items, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, items[0].Trust)
	ideaItems, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindTechniqueNote), 10)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, ideaItems[0].Trust)

	calls := h.gateway.callCount()
	skipped, err := h.svc.Compile(ctx, "CVE-2025-1100", CompileOptions{})
	require.NoError(t, err)
	require.True(t, skipped.Skipped)
	require.Equal(t, "verified", skipped.Reason)
	require.Equal(t, calls, h.gateway.callCount())

	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1100", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 302))
	forced, err := h.svc.Compile(ctx, "CVE-2025-1100", CompileOptions{Force: true})
	require.NoError(t, err)
	require.False(t, forced.Skipped)
	require.Equal(t, 2, forced.Version)
	docPtr := h.doc("CVE-2025-1100")
	require.Equal(t, domain.KnowledgeTrustDerived, docPtr.Trust)
	require.Contains(t, docPtr.ProvenanceJSON, `"superseded_trust":"verified"`)
	require.Equal(t, 2, h.knowledgeCount(), "old lake rows must be replaced")

	require.NoError(t, h.svc.DeleteDoc(ctx, "CVE-2025-1100"))
	require.Nil(t, h.doc("CVE-2025-1100"))
	require.Zero(t, h.knowledgeCount())
	require.ErrorIs(t, h.svc.DeleteDoc(ctx, "CVE-2025-1100"), ErrDistillCVENotFound)
}

func TestValidateSettingsRangesAndNoProvider(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	disabled := domain.DefaultDistillSettings()
	require.NoError(t, h.svc.ValidateSettings(ctx, disabled))

	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	settings := domain.DefaultDistillSettings()
	settings.Enabled = true
	settings.ProviderProfileID = "profile-main"
	settings.Model = "model-a"
	require.NoError(t, h.svc.ValidateSettings(ctx, settings))

	settings.MaxOutputTokens = 1
	require.Error(t, h.svc.ValidateSettings(ctx, settings))
	settings = domain.DefaultDistillSettings()
	settings.Enabled = true
	settings.ProviderProfileID = "profile-main"
	settings.Model = "model-a"
	settings.MaxBacklog = 1000
	require.Error(t, h.svc.ValidateSettings(ctx, settings))
	settings = domain.DefaultDistillSettings()
	settings.Enabled = true
	settings.ProviderProfileID = "profile-main"
	settings.Model = "model-a"
	settings.BatchSize = -1
	require.Error(t, h.svc.ValidateSettings(ctx, settings))
	settings = domain.DefaultDistillSettings()
	settings.Enabled = true
	settings.ProviderProfileID = "profile-main"
	settings.Model = "model-a"
	settings.MaxAttempts = 9
	require.Error(t, h.svc.ValidateSettings(ctx, settings))
	settings = domain.DefaultDistillSettings()
	settings.Enabled = true
	settings.ProviderProfileID = "profile-main"
	settings.Model = "model-a"
	settings.PromptVersion = "distill_v2"
	require.Error(t, h.svc.ValidateSettings(ctx, settings))

	settings = domain.DefaultDistillSettings()
	settings.Enabled = true
	require.ErrorIs(t, h.svc.ValidateSettings(ctx, settings), ErrProviderNotFound)
}

func TestSourceHashStableAndCatalogSensitive(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedCVE("CVE-2025-1200", []string{"https://example.test/ref"})
	h.seedSource("CVE-2025-1200", "src_1", "https://example.test/advisory", "Advisory", "advisory", "body text")
	first, err := h.svc.ComputeSourceHash(ctx, "CVE-2025-1200")
	require.NoError(t, err)
	second, err := h.svc.ComputeSourceHash(ctx, "CVE-2025-1200")
	require.NoError(t, err)
	require.Equal(t, first, second)
	require.Len(t, first, 64)

	h.svc.ProbeTools = func() []string { return []string{"http_probe"} }
	third, err := h.svc.ComputeSourceHash(ctx, "CVE-2025-1200")
	require.NoError(t, err)
	require.NotEqual(t, first, third, "probe tool catalog changes must change the source hash")

	h.svc.Techniques = func(context.Context) ([]agents.DistillerTechnique, error) {
		return []agents.DistillerTechnique{{ID: "T1190", Name: "Exploit Public-Facing Application"}}, nil
	}
	fourth, err := h.svc.ComputeSourceHash(ctx, "CVE-2025-1200")
	require.NoError(t, err)
	require.NotEqual(t, third, fourth, "technique catalog changes must change the source hash")

	_, err = h.svc.ComputeSourceHash(ctx, "CVE-2099-0000")
	require.ErrorIs(t, err, ErrDistillCVENotFound)
}

func TestCompileAttemptsTimestampsAndUnresolvedGaps(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	h.seedCVE("CVE-2025-1300", nil)
	out := compileOutput("CVE-2025-1300", "", "", "", nil)
	out.UnresolvedGaps = []string{"No public exploit was reviewed."}
	h.gateway.setResult(gateResult(t, out, 401))
	result, err := h.svc.Compile(ctx, "CVE-2025-1300", CompileOptions{})
	require.NoError(t, err)
	require.Equal(t, domain.DistillStatusReady, result.Status)
	doc := h.doc("CVE-2025-1300")
	require.Contains(t, doc.UnresolvedGapsJSON, "metadata only")
	require.Equal(t, 1, doc.Attempts)
	require.False(t, doc.CompletedAt.IsZero())
	require.True(t, doc.UpdatedAt.Equal(doc.CompletedAt))

	h.updateSettings(func(settings *domain.DistillSettings) { settings.Model = "model-a" })
	h.gateway.setResult(gateResult(t, out, 402))
	forced, err := h.svc.Compile(ctx, "CVE-2025-1300", CompileOptions{Force: true})
	require.NoError(t, err)
	require.Equal(t, 2, forced.Version)
	doc = h.doc("CVE-2025-1300")
	require.Equal(t, 2, doc.Attempts)
}

func TestCompileProviderDecryptFailureAndUnavailable(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	h.seedFullCVE("CVE-2025-1400")
	corrupt := domain.ProviderProfile{
		ID: "profile-corrupt", Name: "Corrupt", Protocol: domain.ProtocolOpenAIChat,
		BaseURL: "https://provider.example.test/v1", APIKeyEncrypted: []byte("not-a-valid-ciphertext"),
		AuthStyle: domain.AuthBearer, DefaultModel: "model-a", Models: []string{"model-a"},
		Status: "active", CreatedAt: h.now, UpdatedAt: h.now,
	}
	require.NoError(t, h.st.CreateProviderProfile(ctx, corrupt))
	h.updateSettings(func(settings *domain.DistillSettings) { settings.ProviderProfileID = "profile-corrupt" })
	_, err := h.svc.Compile(ctx, "CVE-2025-1400", CompileOptions{})
	require.ErrorIs(t, err, ErrProviderInvalid)
	require.NotContains(t, err.Error(), "not-a-valid-ciphertext")

	noAgents := *h.svc
	noAgents.Agents = nil
	_, err = noAgents.Compile(ctx, "CVE-2025-1400", CompileOptions{})
	require.ErrorIs(t, err, ErrDistillerUnavailable)
	noRedactor := *h.svc
	noRedactor.Redactor = nil
	_, err = noRedactor.Compile(ctx, "CVE-2025-1400", CompileOptions{})
	require.ErrorIs(t, err, ErrDistillerUnavailable)
	noLake := *h.svc
	noLake.Lake = nil
	_, err = noLake.Compile(ctx, "CVE-2025-1400", CompileOptions{})
	require.ErrorIs(t, err, ErrDistillerUnavailable)
	noStore := &Service{}
	_, err = noStore.Status(ctx)
	require.ErrorIs(t, err, ErrDistillerUnavailable)
	_, err = noStore.ComputeSourceHash(ctx, "CVE-2025-1400")
	require.ErrorIs(t, err, ErrDistillerUnavailable)
	_, err = noStore.PromoteTrust(ctx, "CVE-2025-1400", "verified by lab replay")
	require.ErrorIs(t, err, ErrDistillerUnavailable)
	require.ErrorIs(t, noStore.DeleteDoc(ctx, "CVE-2025-1400"), ErrDistillerUnavailable)
}

func TestCompileStatusCounts(t *testing.T) {
	h := newCompileHarness(t)
	stats, err := h.svc.Status(context.Background())
	require.NoError(t, err)
	require.Zero(t, stats.Ready)
	require.Nil(t, stats.LastRun)
}
