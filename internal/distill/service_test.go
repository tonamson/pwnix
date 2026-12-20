package distill

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/attackkb"
	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/kb"
	"pwnix/internal/knowledge"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

const compileTestProviderKey = "sk-live-compile-secret-1234567890"

type fakeDistillGateway struct {
	mu        sync.Mutex
	calls     []gateway.CallRequest
	results   []gateway.CallResult
	errs      []error
	delay     time.Duration
	active    int
	maxActive int
}

func (g *fakeDistillGateway) Call(ctx context.Context, req gateway.CallRequest) (gateway.CallResult, error) {
	g.mu.Lock()
	idx := len(g.calls)
	g.calls = append(g.calls, req)
	g.active++
	if g.active > g.maxActive {
		g.maxActive = g.active
	}
	delay := g.delay
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.active--
		g.mu.Unlock()
	}()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return gateway.CallResult{}, ctx.Err()
		}
	}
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

func (g *fakeDistillGateway) setDelay(delay time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.delay = delay
}

func (g *fakeDistillGateway) maxConcurrent() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.maxActive
}

func (g *fakeDistillGateway) callAt(index int) gateway.CallRequest {
	g.mu.Lock()
	defer g.mu.Unlock()
	if index < 0 || index >= len(g.calls) {
		return gateway.CallRequest{}
	}
	return g.calls[index]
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

func (h *compileHarness) eventCount(kind string) int {
	h.t.Helper()
	var count int
	require.NoError(h.t, h.st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind=?`, kind).Scan(&count))
	return count
}

func (h *compileHarness) attackHits(query string) int {
	h.t.Helper()
	hits, err := h.st.SearchAttackIdeas(context.Background(), domain.AttackIdeaQuery{Query: query, Limit: 10})
	require.NoError(h.t, err)
	return len(hits)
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

func TestCompileConcurrentSameCVE(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	source := h.seedFullCVE("CVE-2025-1600")
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1600", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 601))
	h.gateway.setDelay(120 * time.Millisecond)

	var wg sync.WaitGroup
	results := make([]CompileResult, 2)
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = h.svc.Compile(ctx, "CVE-2025-1600", CompileOptions{Force: true})
		}(i)
	}
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	require.Equal(t, 1, h.gateway.maxConcurrent(), "same-CVE compiles must be serialized")
	require.Equal(t, 2, h.gateway.callCount())
	doc := h.doc("CVE-2025-1600")
	require.NotNil(t, doc)
	require.Equal(t, domain.DistillStatusReady, doc.Status)
	require.Equal(t, 2, doc.Version)
	require.Len(t, doc.Ideas, 1)
	require.Equal(t, 2, h.knowledgeCount(), "only the winner's doc+idea lake rows remain")
	require.Zero(t, h.provisionalCount())
	require.Equal(t, 1, h.attackHits("shell"))
	items, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, doc.KnowledgeItemID, items[0].ID)
}

func TestPromoteDeleteAuditAtomic(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	source := h.seedFullCVE("CVE-2025-1700")
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1700", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 701))
	_, err := h.svc.Compile(ctx, "CVE-2025-1700", CompileOptions{})
	require.NoError(t, err)

	_, err = h.st.DB().Exec(`CREATE TRIGGER fail_promote_event BEFORE INSERT ON events
		WHEN NEW.kind='cve_distill_trust_promoted'
		BEGIN SELECT RAISE(ABORT, 'forced trust audit failure'); END`)
	require.NoError(t, err)
	_, err = h.svc.PromoteTrust(ctx, "CVE-2025-1700", "verified by lab replay")
	require.Error(t, err)
	doc := h.doc("CVE-2025-1700")
	require.Len(t, doc.Ideas, 1)
	require.Equal(t, domain.KnowledgeTrustDerived, doc.Trust, "failed audit must roll back doc trust")
	require.Equal(t, domain.KnowledgeTrustDerived, doc.Ideas[0].Trust, "failed audit must roll back idea trust")
	require.Zero(t, h.eventCount(distillTrustPromotedEvt))
	docLakeID := doc.KnowledgeItemID
	ideaLakeID := doc.Ideas[0].KnowledgeItemID
	require.NotEmpty(t, docLakeID)
	require.NotEmpty(t, ideaLakeID)
	// Lake trust is written before the doc/idea/event transaction, so the
	// failed audit leaves the linked rows verified and the retry repairs the
	// document instead of rewriting the lake.
	docLake, _, err := h.knowledge.Get(ctx, docLakeID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, docLake.Trust, "lake doc trust is written before the failed transaction")
	ideaLake, _, err := h.knowledge.Get(ctx, ideaLakeID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, ideaLake.Trust, "lake idea trust is written before the failed transaction")
	_, err = h.st.DB().Exec(`DROP TRIGGER fail_promote_event`)
	require.NoError(t, err)

	promoted, err := h.svc.PromoteTrust(ctx, "CVE-2025-1700", "verified by lab replay")
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, promoted.Trust)
	require.Equal(t, string(domain.VerifiedByOperator), promoted.VerifiedBy)
	require.False(t, promoted.VerifiedAt.IsZero())
	require.Equal(t, domain.KnowledgeTrustVerified, promoted.Ideas[0].Trust)
	require.Equal(t, string(domain.VerifiedByOperator), promoted.Ideas[0].VerifiedBy)
	repaired := h.doc("CVE-2025-1700")
	require.Equal(t, domain.KnowledgeTrustVerified, repaired.Trust)
	require.Equal(t, domain.KnowledgeTrustVerified, repaired.Ideas[0].Trust)
	require.Equal(t, string(domain.VerifiedByOperator), repaired.VerifiedBy)
	require.Equal(t, string(domain.VerifiedByOperator), repaired.Ideas[0].VerifiedBy)
	docLake, _, err = h.knowledge.Get(ctx, docLakeID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, docLake.Trust)
	require.Contains(t, docLake.ProvenanceJSON, `"verified_by":"operator"`)
	require.NotContains(t, docLake.ProvenanceJSON, "verification_id")
	ideaLake, _, err = h.knowledge.Get(ctx, ideaLakeID)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, ideaLake.Trust)
	require.Contains(t, ideaLake.ProvenanceJSON, `"verified_by":"operator"`)
	require.NotContains(t, ideaLake.ProvenanceJSON, "verification_id")
	require.Equal(t, 1, h.eventCount(distillTrustPromotedEvt))

	_, err = h.st.DB().Exec(`CREATE TRIGGER fail_delete_event BEFORE INSERT ON events
		WHEN NEW.kind='cve_distill_deleted'
		BEGIN SELECT RAISE(ABORT, 'forced delete audit failure'); END`)
	require.NoError(t, err)
	require.Error(t, h.svc.DeleteDoc(ctx, "CVE-2025-1700"))
	require.NotNil(t, h.doc("CVE-2025-1700"), "failed audit must roll back doc deletion")
	require.Zero(t, h.eventCount(distillDeletedEvt))
	// Lake rows are removed before the doc/event transaction, so the failed
	// audit leaves them gone while the document remains until a retry.
	_, _, err = h.knowledge.Get(ctx, docLakeID)
	require.ErrorIs(t, err, store.ErrNotFound, "lake doc row is already gone after the failed delete audit")
	_, _, err = h.knowledge.Get(ctx, ideaLakeID)
	require.ErrorIs(t, err, store.ErrNotFound, "lake idea row is already gone after the failed delete audit")
	_, err = h.st.DB().Exec(`DROP TRIGGER fail_delete_event`)
	require.NoError(t, err)
	require.NoError(t, h.svc.DeleteDoc(ctx, "CVE-2025-1700"))
	require.Nil(t, h.doc("CVE-2025-1700"))
	require.Equal(t, 1, h.eventCount(distillDeletedEvt))
	_, _, err = h.knowledge.Get(ctx, docLakeID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, _, err = h.knowledge.Get(ctx, ideaLakeID)
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestSanitizeDistillerOutputRequiresRedactor(t *testing.T) {
	h := newCompileHarness(t)
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	out := compileOutput("CVE-2025-1800", "", "", "", nil)
	h.svc.Redactor = nil
	_, err := h.svc.sanitizeDistillerOutput(out, "", nil)
	require.ErrorIs(t, err, trajectory.ErrRedactorRequired)
}

func TestCompileWrapsStoredSettingsValidationErrors(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	h.seedFullCVE("CVE-2025-1900")

	_, err := h.st.DB().Exec(`UPDATE cve_distill_settings SET prompt_version='distill_v2' WHERE id=1`)
	require.NoError(t, err)
	_, err = h.svc.Compile(ctx, "CVE-2025-1900", CompileOptions{})
	require.ErrorIs(t, err, ErrProviderInvalid)
	require.NotErrorIs(t, err, ErrDistillerUnavailable)

}

func TestSupersededCleanupFailureAudited(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	source := h.seedFullCVE("CVE-2025-1750")
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1750", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 711))
	_, err := h.svc.Compile(ctx, "CVE-2025-1750", CompileOptions{})
	require.NoError(t, err)
	baseline := h.doc("CVE-2025-1750")
	require.NotEmpty(t, baseline.KnowledgeItemID)
	_, err = h.st.DB().Exec(fmt.Sprintf(`CREATE TRIGGER fail_old_lake_delete BEFORE DELETE ON knowledge_items
		WHEN OLD.id='%s' BEGIN SELECT RAISE(ABORT, 'forced cleanup failure'); END`, baseline.KnowledgeItemID))
	require.NoError(t, err)

	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1750", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 712))
	forced, err := h.svc.Compile(ctx, "CVE-2025-1750", CompileOptions{Force: true})
	require.NoError(t, err)
	require.Equal(t, 2, forced.Version)
	require.Equal(t, 1, h.eventCount(distillCleanupFailedEvt))
	_, err = h.st.DB().Exec(`DROP TRIGGER fail_old_lake_delete`)
	require.NoError(t, err)
}

func TestRecordCompileFailureSkipsNewerDoc(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	source := h.seedFullCVE("CVE-2025-1650")
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1650", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 801))
	_, err := h.svc.Compile(ctx, "CVE-2025-1650", CompileOptions{})
	require.NoError(t, err)
	stale := h.doc("CVE-2025-1650")

	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1650", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 802))
	_, err = h.svc.Compile(ctx, "CVE-2025-1650", CompileOptions{Force: true})
	require.NoError(t, err)
	winner := h.doc("CVE-2025-1650")
	require.Equal(t, 2, winner.Version)

	id, version, status, err := h.svc.recordCompileFailure(ctx, stale, "CVE-2025-1650", domain.DistillStatusFailed, "stale failure", "drun_stale")
	require.NoError(t, err)
	require.Equal(t, winner.ID, id)
	require.Equal(t, winner.Version, version)
	require.Equal(t, winner.Status, status)
	after := h.doc("CVE-2025-1650")
	require.Equal(t, winner.Version, after.Version, "stale failure must not overwrite a newer publish")
	require.Equal(t, winner.ContentHash, after.ContentHash)
	require.Equal(t, domain.DistillStatusReady, after.Status)
	require.Empty(t, after.LastError)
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
	firstCall := h.gateway.callAt(0)
	require.Equal(t, agents.RoleDistiller, firstCall.AgentRole)
	require.Equal(t, agents.DistillPromptVersion, firstCall.PromptVersion)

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

	// Lake-ingest failure publishes nothing and preserves the previous ready
	// document status/content/version so it remains searchable.
	h.svc.Lake = &LakeIngestor{Knowledge: &knowledge.Service{}}
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-9003", okSource.URL, okSource.ArtifactID, okSource.SHA256, []string{"http_probe"}), 203))
	_, err = h.svc.Compile(ctx, "CVE-2025-9003", CompileOptions{Force: true})
	require.Error(t, err)
	h.svc.Lake = h.lake
	doc = h.doc("CVE-2025-9003")
	require.Equal(t, domain.DistillStatusReady, doc.Status)
	require.Equal(t, 1, doc.Version)
	require.Equal(t, baselineHash, doc.ContentHash)
	require.Empty(t, doc.LastError)
	require.Equal(t, baselineItems, h.knowledgeCount())
	require.Zero(t, h.provisionalCount())
	require.Equal(t, 1, h.attackHits("shell"))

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
	require.Equal(t, domain.DistillStatusReady, doc.Status)
	require.Equal(t, 1, doc.Version)
	require.Equal(t, baselineHash, doc.ContentHash)
	require.Len(t, doc.Ideas, 1, "previous idea rows must survive rollback")
	require.Equal(t, 1, h.attackHits("shell"))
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
	_, err = h.svc.PromoteTrust(ctx, "CVE-2025-1100", strings.Repeat("é", 501))
	require.ErrorContains(t, err, "between 10 and 500 characters")
	// 500 multibyte runes (1000 bytes) must pass through to the lake trust
	// update, which counts the same Unicode code-point bound.
	doc, err := h.svc.PromoteTrust(ctx, "CVE-2025-1100", strings.Repeat("é", 500))
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, doc.Trust)
	require.Equal(t, string(domain.VerifiedByOperator), doc.VerifiedBy)
	require.False(t, doc.VerifiedAt.IsZero())
	require.Len(t, doc.Ideas, 1)
	require.Equal(t, domain.KnowledgeTrustVerified, doc.Ideas[0].Trust)
	require.Equal(t, string(domain.VerifiedByOperator), doc.Ideas[0].VerifiedBy)
	items, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, items[0].Trust)
	ideaItems, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindTechniqueNote), 10)
	require.NoError(t, err)
	require.Equal(t, domain.KnowledgeTrustVerified, ideaItems[0].Trust)
	require.Equal(t, 1, h.eventCount(distillTrustPromotedEvt))
	require.Equal(t, 1, h.attackHits("shell"))
	item, _, err := h.knowledge.Get(ctx, doc.KnowledgeItemID)
	require.NoError(t, err)
	blobID := item.ContentArtifactID

	calls := h.gateway.callCount()
	skipped, err := h.svc.Compile(ctx, "CVE-2025-1100", CompileOptions{})
	require.NoError(t, err)
	require.True(t, skipped.Skipped)
	require.Equal(t, "verified", skipped.Reason)
	require.Equal(t, calls, h.gateway.callCount())

	beforeVersion := doc.Version
	beforeHash := doc.ContentHash
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-1100", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 302))
	forced, err := h.svc.Compile(ctx, "CVE-2025-1100", CompileOptions{Force: true})
	require.NoError(t, err)
	require.False(t, forced.Skipped)
	require.Equal(t, 2, forced.Version)
	docPtr := h.doc("CVE-2025-1100")
	require.Equal(t, domain.KnowledgeTrustDerived, docPtr.Trust)
	require.Empty(t, docPtr.VerifiedBy, "force recompile clears operator provenance")
	require.True(t, docPtr.VerifiedAt.IsZero())
	require.Empty(t, docPtr.Ideas[0].VerifiedBy)
	require.True(t, docPtr.Ideas[0].VerifiedAt.IsZero())
	require.Equal(t, 2, h.knowledgeCount(), "old lake rows must be replaced")
	var provenance map[string]any
	require.NoError(t, json.Unmarshal([]byte(docPtr.ProvenanceJSON), &provenance))
	require.Equal(t, "verified", provenance["superseded_trust"])
	require.Equal(t, float64(beforeVersion), provenance["superseded_version"])
	require.Equal(t, beforeHash, provenance["superseded_content_hash"])
	require.Equal(t, 1, h.attackHits("shell"))

	require.NoError(t, h.svc.DeleteDoc(ctx, "CVE-2025-1100"))
	require.Nil(t, h.doc("CVE-2025-1100"))
	require.Zero(t, h.knowledgeCount())
	require.Equal(t, 0, h.attackHits("shell"))
	require.Equal(t, 1, h.eventCount(distillDeletedEvt))
	_, _, err = h.knowledge.Get(ctx, doc.KnowledgeItemID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = h.blobs.Get(ctx, blobID)
	require.NoError(t, err, "content-addressed blob must be retained after deletion")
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

const researchTestManifestHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func researchPublishExtraJSON(runID string) string {
	raw, err := json.Marshal(map[string]any{
		"research_run_id":         runID,
		"evidence_manifest_hash":  researchTestManifestHash,
		"research_schema_version": agents.CVEResearchSchemaVersion,
		"prompt_sha256":           agents.CVEResearchPromptHash(),
		"skill_hashes":            []string{},
		"source_hashes": []map[string]string{{
			"source_key":  "nvd",
			"url_hash":    strings.Repeat("b", 64),
			"raw_sha256":  strings.Repeat("c", 64),
			"text_sha256": strings.Repeat("d", 64),
		}},
		"catalog_hashes": map[string]string{
			"technique_catalog_hash": strings.Repeat("e", 64),
			"probe_tools_hash":       strings.Repeat("f", 64),
		},
	})
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func newResearchPublishInput(cveID, runID, title string) ResearchPublishInput {
	out := compileOutput(cveID, "https://example.test/advisory/"+cveID, "art_research_"+cveID, strings.Repeat("9", 64), []string{"http_probe"})
	if title != "" {
		out.Title = title
	}
	return ResearchPublishInput{
		CVEID:               cveID,
		SourceHash:          researchTestManifestHash,
		ProviderProfileID:   "profile-research",
		Model:               "model-research",
		PromptVersion:       agents.CVEResearchPromptVersion,
		RunID:               runID,
		Output:              out,
		ProvenanceExtraJSON: researchPublishExtraJSON(runID),
		Warnings: []domain.AutoWarning{
			{Code: domain.AutoWarningTruncated, SourceKey: "nvd", Detail: "RAW_EVIDENCE_DETAIL_SHOULD_NOT_LEAK"},
			{Code: domain.AutoWarningHTTPStatus, SourceKey: "kev", Detail: "status detail should not leak"},
			{Code: domain.AutoWarningTruncated, SourceKey: "ghsa", Detail: "second truncated detail"},
		},
	}
}

func TestPublishResearchProvenanceWarningsAndIntegrity(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-2101"
	h.seedCVE(cveID, nil)

	in := newResearchPublishInput(cveID, "cres_research_run_1", "Research grounded command injection")
	doc, ideas, err := h.svc.PublishResearch(ctx, in)
	require.NoError(t, err)
	require.Equal(t, cveID, doc.CVEID)
	require.Equal(t, domain.DistillStatusReady, doc.Status)
	require.Equal(t, 1, doc.Version)
	require.Equal(t, domain.KnowledgeTrustDerived, doc.Trust)
	require.Empty(t, doc.VerifiedBy)
	require.True(t, doc.VerifiedAt.IsZero())
	require.Equal(t, domain.VerifiedByNone, doc.EffectiveVerifiedBy())
	require.Equal(t, researchTestManifestHash, doc.SourceHash)
	require.Equal(t, "profile-research", doc.ProviderProfileID)
	require.Equal(t, "model-research", doc.Model)
	require.Equal(t, agents.CVEResearchPromptVersion, doc.PromptVersion)
	require.Equal(t, domain.DistillSchemaVersion, doc.SchemaVersion)
	require.NotEmpty(t, doc.ID)
	require.NotEmpty(t, doc.ContentHash)
	require.NotEmpty(t, doc.KnowledgeItemID)
	require.Len(t, ideas, 1)
	require.NotEmpty(t, ideas[0].KnowledgeItemID)
	require.Equal(t, domain.KnowledgeTrustDerived, ideas[0].Trust)
	require.Empty(t, ideas[0].VerifiedBy)

	var prov map[string]any
	require.NoError(t, json.Unmarshal([]byte(doc.ProvenanceJSON), &prov))
	require.NotContains(t, prov, "warnings", "research provenance must not carry free-form warnings")
	autoVerify, ok := prov["auto_verify"].(map[string]any)
	require.True(t, ok)
	research, ok := autoVerify["research"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "cres_research_run_1", research["research_run_id"])
	require.Equal(t, researchTestManifestHash, research["evidence_manifest_hash"])
	require.Equal(t, agents.CVEResearchSchemaVersion, research["research_schema_version"])
	require.Equal(t, agents.CVEResearchPromptHash(), research["prompt_sha256"])
	require.Equal(t, []any{"http_status", "truncated"}, research["warning_codes"])
	require.Equal(t, float64(3), research["warning_count"])
	require.Len(t, research["source_hashes"], 1)
	require.NotContains(t, doc.ProvenanceJSON, "RAW_EVIDENCE_DETAIL")
	require.NotContains(t, doc.ProvenanceJSON, "status detail should not leak")
	require.NotContains(t, doc.ProvenanceJSON, "second truncated detail")
	require.NotContains(t, ideas[0].ProvenanceJSON, "RAW_EVIDENCE_DETAIL")
	require.Contains(t, ideas[0].ProvenanceJSON, `"auto_verify"`)

	// The persisted doc/idea hashes match attackkb's integrity recomputation.
	persisted := h.doc(cveID)
	require.NotNil(t, persisted)
	require.Equal(t, doc.ContentHash, attackkb.ContentHashForDoc(*persisted))
	require.Len(t, persisted.Ideas, 1)
	require.Equal(t, persisted.Ideas[0].ContentHash, attackkb.ContentHashForIdeaWithDoc(persisted.Ideas[0], *persisted))

	items, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, domain.KnowledgeVisibilityPublished, items[0].Visibility)
	require.Equal(t, domain.KnowledgeTrustDerived, items[0].Trust)
	ideaItems, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindTechniqueNote), 10)
	require.NoError(t, err)
	require.Len(t, ideaItems, 1)
	require.Equal(t, domain.KnowledgeVisibilityPublished, ideaItems[0].Visibility)
	require.Zero(t, h.provisionalCount())
	require.Equal(t, 1, h.attackHits("shell"))
}

func TestPublishResearchAtomicCleanup(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-2102"
	h.seedCVE(cveID, nil)

	baseline, _, err := h.svc.PublishResearch(ctx, newResearchPublishInput(cveID, "cres_atomic_1", "Baseline research document"))
	require.NoError(t, err)
	baselineHash := baseline.ContentHash
	baselineItems := h.knowledgeCount()
	require.Equal(t, 2, baselineItems)

	_, err = h.st.DB().Exec(`CREATE TRIGGER fail_research_idea_insert BEFORE INSERT ON cve_attack_ideas
		BEGIN SELECT RAISE(ABORT, 'forced research publish failure'); END`)
	require.NoError(t, err)
	_, _, err = h.svc.PublishResearch(ctx, newResearchPublishInput(cveID, "cres_atomic_2", "Failing research document"))
	require.Error(t, err)
	require.ErrorIs(t, err, ErrDistillPublishConflict)
	_, err = h.st.DB().Exec(`DROP TRIGGER fail_research_idea_insert`)
	require.NoError(t, err)

	doc := h.doc(cveID)
	require.NotNil(t, doc)
	require.Equal(t, domain.DistillStatusReady, doc.Status)
	require.Equal(t, domain.KnowledgeTrustDerived, doc.Trust)
	require.Equal(t, 1, doc.Version)
	require.Equal(t, baselineHash, doc.ContentHash)
	require.Equal(t, "Baseline research document", doc.Title)
	require.Len(t, doc.Ideas, 1)
	require.Equal(t, baselineItems, h.knowledgeCount(), "new provisional lake rows must be deleted on publish failure")
	require.Zero(t, h.provisionalCount())
	require.Equal(t, 1, h.attackHits("shell"))
}

func TestPublishResearchForceSupersedesVerifiedTrust(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	cveID := "CVE-2025-2103"
	h.seedCVE(cveID, nil)

	first, _, err := h.svc.PublishResearch(ctx, newResearchPublishInput(cveID, "cres_supersede_1", "First research version"))
	require.NoError(t, err)
	_, err = h.svc.PromoteTrust(ctx, cveID, "verified by operator review")
	require.NoError(t, err)
	verified := h.doc(cveID)
	require.Equal(t, domain.KnowledgeTrustVerified, verified.EffectiveTrust())

	second, ideas, err := h.svc.PublishResearch(ctx, newResearchPublishInput(cveID, "cres_supersede_2", "Second research version"))
	require.NoError(t, err)
	require.Equal(t, 2, second.Version)
	require.Equal(t, domain.KnowledgeTrustDerived, second.Trust)
	require.Empty(t, second.VerifiedBy)
	require.True(t, second.VerifiedAt.IsZero())
	require.NotEqual(t, first.ContentHash, second.ContentHash)
	require.Len(t, ideas, 1)
	require.Equal(t, domain.KnowledgeTrustDerived, ideas[0].Trust)
	require.Empty(t, ideas[0].VerifiedBy)

	var prov map[string]any
	require.NoError(t, json.Unmarshal([]byte(second.ProvenanceJSON), &prov))
	require.Equal(t, string(domain.KnowledgeTrustVerified), prov["superseded_trust"])
	require.Equal(t, float64(1), prov["superseded_version"])
	require.Equal(t, first.ContentHash, prov["superseded_content_hash"])
	_, hasAutoVerify := prov["auto_verify"]
	require.True(t, hasAutoVerify)
	persisted := h.doc(cveID)
	require.Equal(t, second.ContentHash, attackkb.ContentHashForDoc(*persisted))
	require.Len(t, persisted.Ideas, 1)
	require.Equal(t, persisted.Ideas[0].ContentHash, attackkb.ContentHashForIdeaWithDoc(persisted.Ideas[0], *persisted))
	require.Equal(t, 2, h.knowledgeCount(), "old lake rows must be replaced by the new version")
	require.Zero(t, h.provisionalCount())
	items, err := h.knowledge.ListByKind(ctx, string(domain.KnowledgeKindKBCVE), 10)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, domain.KnowledgeTrustDerived, items[0].Trust)
	require.Equal(t, domain.KnowledgeVisibilityPublished, items[0].Visibility)
}

func TestAcquireCVELockSharedWithCompile(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()

	release, err := h.svc.AcquireCVELock(ctx, "cve-2025-2200")
	require.NoError(t, err)
	acquired := make(chan error, 1)
	go func() {
		r2, err := h.svc.AcquireCVELock(ctx, "CVE-2025-2200")
		if err == nil {
			r2()
		}
		acquired <- err
	}()
	select {
	case <-acquired:
		t.Fatal("second AcquireCVELock must block while the first lock is held")
	case <-time.After(50 * time.Millisecond):
	}
	release()
	select {
	case err := <-acquired:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("second AcquireCVELock did not acquire after release")
	}

	held, err := h.svc.AcquireCVELock(ctx, "CVE-2025-2200")
	require.NoError(t, err)
	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	_, err = h.svc.AcquireCVELock(waitCtx, "CVE-2025-2200")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	held()

	// The same registry serializes D1 Compile for the same CVE.
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	source := h.seedFullCVE("CVE-2025-2201")
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-2201", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 910))
	blocker, err := h.svc.AcquireCVELock(ctx, "cve-2025-2201")
	require.NoError(t, err)
	compileDone := make(chan error, 1)
	go func() {
		_, err := h.svc.Compile(ctx, "CVE-2025-2201", CompileOptions{})
		compileDone <- err
	}()
	time.Sleep(50 * time.Millisecond)
	require.Zero(t, h.gateway.callCount(), "Compile must wait for the shared per-CVE lock")
	blocker()
	select {
	case err := <-compileDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Compile did not finish after shared lock release")
	}
	require.Equal(t, 1, h.gateway.callCount())
}

func TestAcquireCVELockReleaseIsIdempotent(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	release, err := h.svc.AcquireCVELock(ctx, "CVE-2025-2202")
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		release()
		release()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("calling the exported lock release twice must not block or deadlock")
	}
	// The CVE lock must be free again after the idempotent release pair.
	again, err := h.svc.AcquireCVELock(ctx, "cve-2025-2202")
	require.NoError(t, err)
	again()
}

func waitForGatewayCalls(t *testing.T, gw *fakeDistillGateway, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if gw.callCount() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("gateway did not start call %d (got %d)", want, gw.callCount())
}

func TestAcquireCVELockSerializesPromoteAndDeleteWithCompile(t *testing.T) {
	h := newCompileHarness(t)
	ctx := context.Background()
	h.seedProvider("profile-main", "active", domain.ProtocolOpenAIChat, []string{"model-a"})
	h.seedSettings("profile-main", "model-a")
	source := h.seedFullCVE("CVE-2025-2203")
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-2203", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 920))
	_, err := h.svc.Compile(ctx, "CVE-2025-2203", CompileOptions{})
	require.NoError(t, err)
	require.Equal(t, 1, h.gateway.callCount())

	// Hold the per-CVE lock inside a slow Compile, then call PromoteTrust.
	h.gateway.setDelay(150 * time.Millisecond)
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-2203", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 921))
	compileDone := make(chan error, 1)
	go func() {
		_, err := h.svc.Compile(ctx, "CVE-2025-2203", CompileOptions{Force: true})
		compileDone <- err
	}()
	waitForGatewayCalls(t, h.gateway, 2)
	promoteDone := make(chan error, 1)
	go func() {
		_, err := h.svc.PromoteTrust(ctx, "CVE-2025-2203", "verified after lock contention")
		promoteDone <- err
	}()
	select {
	case err := <-promoteDone:
		t.Fatalf("PromoteTrust must wait for the lock held by Compile, returned early: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	select {
	case err := <-compileDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Compile did not finish")
	}
	select {
	case err := <-promoteDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("PromoteTrust did not finish after Compile released the shared lock")
	}
	require.Equal(t, 2, h.gateway.callCount())
	doc := h.doc("CVE-2025-2203")
	require.NotNil(t, doc)
	require.Equal(t, 2, doc.Version)
	require.Equal(t, domain.KnowledgeTrustVerified, doc.Trust)

	// Hold the per-CVE lock inside another slow Compile, then call DeleteDoc.
	h.gateway.setResult(gateResult(t, compileOutput("CVE-2025-2203", source.URL, source.ArtifactID, source.SHA256, []string{"http_probe"}), 922))
	compileDone = make(chan error, 1)
	go func() {
		_, err := h.svc.Compile(ctx, "CVE-2025-2203", CompileOptions{Force: true})
		compileDone <- err
	}()
	waitForGatewayCalls(t, h.gateway, 3)
	deleteDone := make(chan error, 1)
	go func() {
		deleteDone <- h.svc.DeleteDoc(ctx, "CVE-2025-2203")
	}()
	select {
	case err := <-deleteDone:
		t.Fatalf("DeleteDoc must wait for the lock held by Compile, returned early: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	select {
	case err := <-compileDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Compile did not finish")
	}
	select {
	case err := <-deleteDone:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("DeleteDoc did not finish after Compile released the shared lock")
	}
	require.Equal(t, 3, h.gateway.callCount())
	require.Nil(t, h.doc("CVE-2025-2203"))
	require.Zero(t, h.knowledgeCount())
}
