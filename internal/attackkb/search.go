package attackkb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// SearchQuery is the bounded attack corpus search request. Free text fields
// feed sanitized FTS; structural fields are exact filters.
type SearchQuery struct {
	Query         string
	TargetContext string
	VulnClass     string
	CVEID         string
	CWE           string
	Tool          string
	Tactic        string
	Stack         []string
	Limit         int
	Offset        int
}

// SearchResult is the ranked, bounded corpus page.
type SearchResult struct {
	Items     []Item
	Total     int
	Limit     int
	Offset    int
	Truncated bool
}

// Probe is one suggested (never executed) harness probe.
type Probe struct {
	Tool           string `json:"tool"`
	Intent         string `json:"intent"`
	ExpectedSignal string `json:"expected_signal"`
	Risk           string `json:"risk"`
}

// Citation is one stored source citation. URL-only fabrication is never done:
// values come from the stored idea/document JSON.
type Citation struct {
	Title      string `json:"title"`
	URL        string `json:"url"`
	ArtifactID string `json:"artifact_id,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

// Provenance is the bounded provenance block attached to corpus results.
type Provenance struct {
	CVEID             string `json:"cve_id"`
	DocVersion        int    `json:"doc_version"`
	ProviderProfileID string `json:"provider_profile_id,omitempty"`
	Model             string `json:"model,omitempty"`
	PromptVersion     string `json:"prompt_version,omitempty"`
	SchemaVersion     string `json:"schema_version,omitempty"`
	SourceHash        string `json:"source_hash,omitempty"`
	ContentHash       string `json:"content_hash,omitempty"`
	VerifiedBy        string `json:"verified_by,omitempty"`
	VerifiedAt        string `json:"verified_at,omitempty"`
}

// Item is one compact attack idea.
type Item struct {
	ID                 string     `json:"id"`
	DocID              string     `json:"doc_id"`
	CVEIDs             []string   `json:"cve_ids"`
	Title              string     `json:"title"`
	PatternType        string     `json:"pattern_type"`
	VulnClass          string     `json:"vuln_class"`
	AppliesWhen        []string   `json:"applies_when"`
	TargetClues        []string   `json:"target_clues"`
	SourceSignals      []string   `json:"source_code_signals"`
	GrepHeuristics     []string   `json:"grep_heuristics"`
	AttackHypothesis   string     `json:"attack_hypothesis"`
	SuggestedProbes    []Probe    `json:"suggested_probes"`
	Tools              []string   `json:"tools"`
	CWE                []string   `json:"cwe"`
	CAPEC              []string   `json:"capec"`
	AttackTechniqueIDs []string   `json:"attack_technique_ids"`
	Confidence         float64    `json:"confidence"`
	Applicability      string     `json:"applicability"`
	Trust              string     `json:"trust"`
	VerifiedBy         string     `json:"verified_by,omitempty"`
	VerifiedAt         string     `json:"verified_at,omitempty"`
	Citations          []Citation `json:"citations"`
	Provenance         Provenance `json:"provenance"`
	ContentHash        string     `json:"content_hash"`
	Score              float64    `json:"score"`
}

// Doc is the full structured distill document returned by knowledge_attack_get
// for kdoc_* IDs (and for idea_* IDs with include_doc=true).
type Doc struct {
	ID                      string          `json:"id"`
	CVEID                   string          `json:"cve_id"`
	Status                  string          `json:"status"`
	Version                 int             `json:"version"`
	Title                   string          `json:"title"`
	VulnClass               string          `json:"vuln_class"`
	SourceHash              string          `json:"source_hash,omitempty"`
	Model                   string          `json:"model,omitempty"`
	PromptVersion           string          `json:"prompt_version,omitempty"`
	SchemaVersion           string          `json:"schema_version,omitempty"`
	ProviderProfileID       string          `json:"provider_profile_id,omitempty"`
	Trust                   string          `json:"trust"`
	VerifiedBy              string          `json:"verified_by,omitempty"`
	VerifiedAt              string          `json:"verified_at,omitempty"`
	LicenseNote             string          `json:"license_note,omitempty"`
	ContentHash             string          `json:"content_hash"`
	RootCause               string          `json:"root_cause,omitempty"`
	AffectedComponent       string          `json:"affected_component,omitempty"`
	AttackPrimitive         string          `json:"attack_primitive,omitempty"`
	DataFlow                string          `json:"data_flow,omitempty"`
	Detection               string          `json:"detection,omitempty"`
	Remediation             string          `json:"remediation,omitempty"`
	Methodology             string          `json:"methodology,omitempty"`
	CWE                     []string        `json:"cwe"`
	CAPEC                   []string        `json:"capec"`
	Preconditions           []string        `json:"preconditions"`
	ExploitationMethodology []string        `json:"exploitation_methodology"`
	Constraints             []string        `json:"constraints"`
	FailureModes            []string        `json:"failure_modes"`
	FutureTargetHypotheses  []string        `json:"future_target_hypotheses"`
	UnresolvedGaps          []string        `json:"unresolved_gaps"`
	References              []Citation      `json:"references"`
	DocJSON                 json.RawMessage `json:"doc_json,omitempty"`
	Confidence              float64         `json:"confidence"`
	Provenance              Provenance      `json:"provenance"`
	CreatedAt               string          `json:"created_at,omitempty"`
	UpdatedAt               string          `json:"updated_at,omitempty"`
	CompletedAt             string          `json:"completed_at,omitempty"`
}

// GetResult is the knowledge_attack_get output DTO.
type GetResult struct {
	SchemaVersion string     `json:"schema_version"`
	ID            string     `json:"id"`
	Kind          string     `json:"kind"`
	Doc           *Doc       `json:"doc"`
	Idea          *Item      `json:"idea"`
	Ideas         []Item     `json:"ideas"`
	Citations     []Citation `json:"citations"`
	Provenance    Provenance `json:"provenance"`
	Version       int        `json:"version"`
	ContentHash   string     `json:"content_hash"`
	Truncated     bool       `json:"truncated,omitempty"`
	Untrusted     bool       `json:"untrusted"`
	NoSecrets     bool       `json:"no_secrets"`
}

// Searcher is the read-only corpus retrieval interface.
type Searcher interface {
	Search(ctx context.Context, q SearchQuery) (SearchResult, error)
	Get(ctx context.Context, id string, includeDoc bool) (GetResult, error)
}

var attackIdeaIDPattern = regexp.MustCompile(`^(idea|kdoc)_[A-Za-z0-9-]{8,64}$`)

// Sentinel errors exposed to callers/tests. Executor errors also carry a
// structured code (not_found, integrity_error, invalid_arguments).
var (
	ErrNotFound    = errors.New("attackkb: not found")
	ErrIntegrity   = errors.New("attackkb: integrity error")
	ErrInvalid     = errors.New("attackkb: invalid arguments")
	ErrUnavailable = errors.New("attackkb: corpus store is not configured")
)

// Search ranks ready/stale, non-untrusted ideas through the local store and
// converts them into compact untrusted items. It never executes probes.
func (d *Default) Search(ctx context.Context, q SearchQuery) (SearchResult, error) {
	if d == nil || d.Store == nil {
		return SearchResult{}, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	limit := q.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxItems {
		limit = MaxItems
	}
	offset := q.Offset
	if offset < 0 {
		offset = 0
	}
	if offset > MaxOffset {
		offset = MaxOffset
	}
	hits, err := d.Store.SearchAttackIdeas(ctx, domain.AttackIdeaQuery{
		Query:         strings.TrimSpace(q.Query),
		TargetContext: strings.TrimSpace(q.TargetContext),
		VulnClass:     strings.TrimSpace(q.VulnClass),
		CVEID:         strings.TrimSpace(q.CVEID),
		CWE:           strings.TrimSpace(q.CWE),
		Tool:          strings.TrimSpace(q.Tool),
		Tactic:        strings.TrimSpace(q.Tactic),
		Stack:         append([]string(nil), q.Stack...),
		Limit:         limit,
		Offset:        offset,
	})
	if err != nil {
		return SearchResult{}, fmt.Errorf("attackkb: search: %w", err)
	}
	items := make([]Item, 0, len(hits))
	for _, hit := range hits {
		items = append(items, d.itemFromHit(hit))
	}
	truncated := len(items) >= limit
	total := offset + len(items)
	if truncated {
		total++
	}
	return SearchResult{Items: items, Total: total, Limit: limit, Offset: offset, Truncated: truncated}, nil
}

// Get returns one idea or document after visibility/trust and content-hash
// verification. Non-ready docs, untrusted rows and unknown IDs are not_found;
// hash mismatches are integrity_error.
func (d *Default) Get(ctx context.Context, id string, includeDoc bool) (GetResult, error) {
	if d == nil || d.Store == nil {
		return GetResult{}, ErrUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	id = strings.TrimSpace(id)
	if !attackIdeaIDPattern.MatchString(id) {
		return GetResult{}, fmt.Errorf("%w: id must be idea_* or kdoc_*", ErrInvalid)
	}
	switch {
	case strings.HasPrefix(id, "idea_"):
		return d.getIdea(ctx, id, includeDoc)
	case strings.HasPrefix(id, "kdoc_"):
		return d.getDoc(ctx, id)
	default:
		return GetResult{}, &ToolError{Code: "not_found", Message: "unknown corpus id", Err: ErrNotFound}
	}
}

func (d *Default) getIdea(ctx context.Context, id string, includeDoc bool) (GetResult, error) {
	idea, err := d.Store.GetAttackIdea(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return GetResult{}, notFound("idea not found")
		}
		return GetResult{}, fmt.Errorf("attackkb: get idea: %w", err)
	}
	if idea.EffectiveTrust() == domain.KnowledgeTrustUntrusted {
		return GetResult{}, notFound("idea is untrusted")
	}
	doc, err := d.Store.GetDistillDocByID(ctx, idea.DocID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return GetResult{}, notFound("owning document not found")
		}
		return GetResult{}, fmt.Errorf("attackkb: get owning document: %w", err)
	}
	if !doc.Status.Visible() || doc.EffectiveTrust() == domain.KnowledgeTrustUntrusted {
		return GetResult{}, notFound("owning document is not ready")
	}
	if err := verifyDocContentHash(*doc); err != nil {
		return GetResult{}, err
	}
	if err := verifyIdeaContentHash(*idea, *doc); err != nil {
		return GetResult{}, err
	}
	prov := d.provenanceFromDoc(*doc, doc.Version)
	item := d.itemFromIdea(*idea, prov)
	out := GetResult{
		SchemaVersion: SchemaVersion,
		ID:            idea.ID,
		Kind:          "idea",
		Ideas:         []Item{},
		Citations:     append([]Citation{}, item.Citations...),
		Provenance:    prov,
		Version:       doc.Version,
		ContentHash:   idea.ContentHash,
		Untrusted:     true,
		NoSecrets:     true,
	}
	out.Idea = &item
	if includeDoc {
		out.Doc = d.docFromDomain(*doc)
	}
	return out, nil
}

func (d *Default) getDoc(ctx context.Context, id string) (GetResult, error) {
	doc, err := d.Store.GetDistillDocByID(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return GetResult{}, notFound("document not found")
		}
		return GetResult{}, fmt.Errorf("attackkb: get document: %w", err)
	}
	if !doc.Status.Visible() || doc.EffectiveTrust() == domain.KnowledgeTrustUntrusted {
		return GetResult{}, notFound("document is not ready")
	}
	if err := verifyDocContentHash(*doc); err != nil {
		return GetResult{}, err
	}
	ideas := make([]Item, 0, len(doc.Ideas))
	prov := d.provenanceFromDoc(*doc, doc.Version)
	for _, idea := range doc.Ideas {
		if idea.EffectiveTrust() == domain.KnowledgeTrustUntrusted {
			continue
		}
		if err := verifyIdeaContentHash(idea, *doc); err != nil {
			return GetResult{}, err
		}
		if len(ideas) >= 50 {
			break
		}
		ideas = append(ideas, d.itemFromIdea(idea, prov))
	}
	full := d.docFromDomain(*doc)
	out := GetResult{
		SchemaVersion: SchemaVersion,
		ID:            doc.ID,
		Kind:          "doc",
		Doc:           full,
		Ideas:         ideas,
		Citations:     append([]Citation{}, full.References...),
		Provenance:    prov,
		Version:       doc.Version,
		ContentHash:   doc.ContentHash,
		Untrusted:     true,
		NoSecrets:     true,
	}
	return out, nil
}

func (d *Default) itemFromHit(hit domain.AttackIdeaHit) Item {
	prov := Provenance{
		CVEID:       hit.Idea.CVEID,
		DocVersion:  hit.DocVersion,
		ContentHash: hit.DocContentHash,
	}
	fillProvenance(&prov, hit.DocProvenanceJSON)
	if hit.Idea.EffectiveTrust() == domain.KnowledgeTrustVerified {
		if prov.VerifiedBy == "" {
			prov.VerifiedBy = string(hit.Idea.EffectiveVerifiedBy())
		}
		if prov.VerifiedAt == "" {
			prov.VerifiedAt = formatTime(hit.Idea.VerifiedAt)
		}
	}
	item := d.itemFromIdea(hit.Idea, prov)
	item.Applicability = hit.Applicability
	item.Score = hit.Score
	return item
}

func (d *Default) itemFromIdea(idea domain.AttackIdea, prov Provenance) Item {
	trust := string(idea.EffectiveTrust())
	verifiedBy, verifiedAt := "", ""
	if idea.EffectiveTrust() == domain.KnowledgeTrustVerified {
		verifiedBy = string(idea.EffectiveVerifiedBy())
		verifiedAt = formatTime(idea.VerifiedAt)
	}
	return Item{
		ID:                 idea.ID,
		DocID:              idea.DocID,
		CVEIDs:             []string{idea.CVEID},
		Title:              d.redact(idea.Title),
		PatternType:        d.redact(idea.PatternType),
		VulnClass:          d.redact(idea.VulnClass),
		AppliesWhen:        d.stringSlice(idea.AppliesWhenJSON),
		TargetClues:        d.stringSlice(idea.TargetCluesJSON),
		SourceSignals:      d.stringSlice(idea.SourceCodeSignalsJSON),
		GrepHeuristics:     d.stringSlice(idea.GrepHeuristicsJSON),
		AttackHypothesis:   d.redact(idea.AttackHypothesis),
		SuggestedProbes:    d.probes(idea.SuggestedProbesJSON),
		Tools:              d.stringSlice(idea.ToolsJSON),
		CWE:                d.stringSlice(idea.CWEJSON),
		CAPEC:              d.stringSlice(idea.CAPECJSON),
		AttackTechniqueIDs: d.stringSlice(idea.AttackTechniqueIDsJSON),
		Confidence:         idea.Confidence,
		Applicability:      domain.DistillApplicability(idea.Confidence, 0, false),
		Trust:              trust,
		VerifiedBy:         verifiedBy,
		VerifiedAt:         verifiedAt,
		Citations:          d.citations(idea.CitationsJSON),
		Provenance:         prov,
		ContentHash:        idea.ContentHash,
	}
}

func (d *Default) provenanceFromDoc(doc domain.DistillDoc, version int) Provenance {
	prov := Provenance{
		CVEID:       doc.CVEID,
		DocVersion:  version,
		SourceHash:  doc.SourceHash,
		ContentHash: doc.ContentHash,
	}
	fillProvenance(&prov, doc.ProvenanceJSON)
	if doc.EffectiveTrust() == domain.KnowledgeTrustVerified {
		prov.VerifiedBy = string(doc.EffectiveVerifiedBy())
		prov.VerifiedAt = formatTime(doc.VerifiedAt)
	}
	return prov
}

func fillProvenance(prov *Provenance, raw string) {
	if prov == nil || strings.TrimSpace(raw) == "" {
		return
	}
	var fields struct {
		ProviderProfileID string `json:"provider_profile_id"`
		Model             string `json:"model"`
		PromptVersion     string `json:"prompt_version"`
		SchemaVersion     string `json:"schema_version"`
		SourceHash        string `json:"source_hash"`
		ContentHash       string `json:"content_hash"`
		VerifiedBy        string `json:"verified_by"`
		VerifiedAt        string `json:"verified_at"`
		Verification      struct {
			VerifiedBy string `json:"verified_by"`
			VerifiedAt string `json:"verified_at"`
		} `json:"verification"`
	}
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		return
	}
	if prov.ProviderProfileID == "" {
		prov.ProviderProfileID = fields.ProviderProfileID
	}
	if prov.Model == "" {
		prov.Model = fields.Model
	}
	if prov.PromptVersion == "" {
		prov.PromptVersion = fields.PromptVersion
	}
	if prov.SchemaVersion == "" {
		prov.SchemaVersion = fields.SchemaVersion
	}
	if prov.SourceHash == "" {
		prov.SourceHash = fields.SourceHash
	}
	if prov.ContentHash == "" {
		prov.ContentHash = fields.ContentHash
	}
	if prov.VerifiedBy == "" {
		switch {
		case fields.VerifiedBy != "":
			prov.VerifiedBy = fields.VerifiedBy
		case fields.Verification.VerifiedBy != "":
			prov.VerifiedBy = fields.Verification.VerifiedBy
		}
	}
	if prov.VerifiedAt == "" {
		switch {
		case fields.VerifiedAt != "":
			prov.VerifiedAt = fields.VerifiedAt
		case fields.Verification.VerifiedAt != "":
			prov.VerifiedAt = fields.Verification.VerifiedAt
		}
	}
}

func (d *Default) docFromDomain(doc domain.DistillDoc) *Doc {
	raw := strings.TrimSpace(doc.DocJSON)
	var docJSON json.RawMessage
	if raw != "" && json.Valid([]byte(raw)) {
		docJSON = json.RawMessage(d.redact(raw))
		if !json.Valid(docJSON) {
			docJSON = nil
		}
	}
	verifiedBy, verifiedAt := "", ""
	if doc.EffectiveTrust() == domain.KnowledgeTrustVerified {
		verifiedBy = string(doc.EffectiveVerifiedBy())
		verifiedAt = formatTime(doc.VerifiedAt)
	}
	return &Doc{
		ID:                      doc.ID,
		CVEID:                   doc.CVEID,
		Status:                  string(doc.Status),
		Version:                 doc.Version,
		Title:                   d.redact(doc.Title),
		VulnClass:               d.redact(doc.VulnClass),
		SourceHash:              doc.SourceHash,
		Model:                   d.redact(doc.Model),
		PromptVersion:           d.redact(doc.PromptVersion),
		SchemaVersion:           d.redact(doc.SchemaVersion),
		ProviderProfileID:       d.redact(doc.ProviderProfileID),
		Trust:                   string(doc.EffectiveTrust()),
		VerifiedBy:              verifiedBy,
		VerifiedAt:              verifiedAt,
		LicenseNote:             d.redact(doc.LicenseNote),
		ContentHash:             doc.ContentHash,
		RootCause:               d.redact(doc.RootCause),
		AffectedComponent:       d.redact(doc.AffectedComponent),
		AttackPrimitive:         d.redact(doc.AttackPrimitive),
		DataFlow:                d.redact(doc.DataFlow),
		Detection:               d.redact(doc.Detection),
		Remediation:             d.redact(doc.Remediation),
		Methodology:             d.redact(doc.MethodologyText),
		CWE:                     d.stringSlice(doc.CWEJSON),
		CAPEC:                   d.stringSlice(doc.CAPECJSON),
		Preconditions:           d.stringSlice(doc.PreconditionsJSON),
		ExploitationMethodology: d.stringSlice(doc.ExploitationMethodologyJSON),
		Constraints:             d.stringSlice(doc.ConstraintsJSON),
		FailureModes:            d.stringSlice(doc.FailureModesJSON),
		FutureTargetHypotheses:  d.stringSlice(doc.FutureTargetHypothesesJSON),
		UnresolvedGaps:          d.stringSlice(doc.UnresolvedGapsJSON),
		References:              d.citations(doc.ReferencesJSON),
		DocJSON:                 docJSON,
		Confidence:              doc.Confidence,
		Provenance:              d.provenanceFromDoc(doc, doc.Version),
		CreatedAt:               formatTime(doc.CreatedAt),
		UpdatedAt:               formatTime(doc.UpdatedAt),
		CompletedAt:             formatTime(doc.CompletedAt),
	}
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func (d *Default) stringSlice(raw string) []string {
	out := []string{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	var values []string
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return out
	}
	for _, value := range values {
		value = strings.TrimSpace(d.redact(value))
		if value == "" {
			continue
		}
		out = append(out, value)
		if len(out) >= 20 {
			break
		}
	}
	return out
}

func (d *Default) probes(raw string) []Probe {
	out := []Probe{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	var values []Probe
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return out
	}
	for _, value := range values {
		value.Tool = strings.TrimSpace(d.redact(value.Tool))
		value.Intent = strings.TrimSpace(d.redact(value.Intent))
		value.ExpectedSignal = strings.TrimSpace(d.redact(value.ExpectedSignal))
		value.Risk = strings.TrimSpace(d.redact(value.Risk))
		if value.Tool == "" {
			continue
		}
		out = append(out, value)
		if len(out) >= 10 {
			break
		}
	}
	return out
}

func (d *Default) citations(raw string) []Citation {
	out := []Citation{}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return out
	}
	var values []Citation
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return out
	}
	for _, value := range values {
		value.Title = strings.TrimSpace(d.redact(value.Title))
		value.URL = strings.TrimSpace(d.redact(value.URL))
		value.ArtifactID = strings.TrimSpace(d.redact(value.ArtifactID))
		value.SHA256 = strings.TrimSpace(d.redact(value.SHA256))
		if value.Title == "" && value.URL == "" && value.ArtifactID == "" {
			continue
		}
		out = append(out, value)
		if len(out) >= 10 {
			break
		}
	}
	return out
}

func (d *Default) redact(text string) string {
	if d == nil {
		return RedactText(text)
	}
	return redactString(text, d.Redactor)
}

// ContentHashForIdea returns the legacy canonical SHA-256 for an idea when no
// owning document metadata is available. Production integrity verification uses
// ContentHashForIdeaWithDoc, which reproduces the distiller publish hash.
func ContentHashForIdea(idea domain.AttackIdea) string {
	return legacyIdeaHash(idea)
}

// ContentHashForIdeaWithDoc recomputes the distiller publish hash for an idea:
// SHA-256 of the canonical metadata + DistillerIdea payload. When the owning
// document snapshot contains the exact idea, that source is used; otherwise the
// stored idea columns are reconstructed deterministically.
func ContentHashForIdeaWithDoc(idea domain.AttackIdea, doc domain.DistillDoc) string {
	reconstructed := distillerIdeaFromDomain(idea)
	if out, ok := distillerOutputFromDoc(doc); ok {
		if exact := findMatchingDistillerIdea(out.AttackIdeas, reconstructed); exact != nil {
			return hashIdeaPayload(doc, *exact)
		}
	}
	return hashIdeaPayload(doc, reconstructed)
}

// ContentHashForDoc recomputes the distiller publish doc hash: SHA-256 of the
// canonical metadata + stored DistillerOutput snapshot. It falls back to the
// legacy doc+ideas canonical hash when DocJSON is unavailable.
func ContentHashForDoc(doc domain.DistillDoc) string {
	if out, ok := distillerOutputFromDoc(doc); ok {
		return hashDocPayload(doc, out)
	}
	return legacyDocHash(doc)
}

type distillDocHashPayload struct {
	CVEID             string                 `json:"cve_id"`
	SourceHash        string                 `json:"source_hash"`
	Model             string                 `json:"model"`
	PromptVersion     string                 `json:"prompt_version"`
	SchemaVersion     string                 `json:"schema_version"`
	ProviderProfileID string                 `json:"provider_profile_id"`
	Output            agents.DistillerOutput `json:"output"`
}

type distillIdeaHashPayload struct {
	CVEID             string               `json:"cve_id"`
	SourceHash        string               `json:"source_hash"`
	Model             string               `json:"model"`
	PromptVersion     string               `json:"prompt_version"`
	SchemaVersion     string               `json:"schema_version"`
	ProviderProfileID string               `json:"provider_profile_id"`
	Idea              agents.DistillerIdea `json:"idea"`
}

func hashDocPayload(doc domain.DistillDoc, out agents.DistillerOutput) string {
	return hashJSON(distillDocHashPayload{
		CVEID:             doc.CVEID,
		SourceHash:        doc.SourceHash,
		Model:             doc.Model,
		PromptVersion:     doc.PromptVersion,
		SchemaVersion:     domain.DistillSchemaVersion,
		ProviderProfileID: doc.ProviderProfileID,
		Output:            out,
	})
}

func hashIdeaPayload(doc domain.DistillDoc, idea agents.DistillerIdea) string {
	return hashJSON(distillIdeaHashPayload{
		CVEID:             doc.CVEID,
		SourceHash:        doc.SourceHash,
		Model:             doc.Model,
		PromptVersion:     doc.PromptVersion,
		SchemaVersion:     domain.DistillSchemaVersion,
		ProviderProfileID: doc.ProviderProfileID,
		Idea:              idea,
	})
}

func distillerOutputFromDoc(doc domain.DistillDoc) (agents.DistillerOutput, bool) {
	raw := strings.TrimSpace(doc.DocJSON)
	if raw == "" {
		return agents.DistillerOutput{}, false
	}
	var out agents.DistillerOutput
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return agents.DistillerOutput{}, false
	}
	return out, true
}

func findMatchingDistillerIdea(ideas []agents.DistillerIdea, want agents.DistillerIdea) *agents.DistillerIdea {
	want = normalizeDistillerIdea(want)
	for i := range ideas {
		candidate := normalizeDistillerIdea(ideas[i])
		if reflect.DeepEqual(candidate, want) {
			out := ideas[i]
			return &out
		}
	}
	return nil
}

func normalizeDistillerIdea(idea agents.DistillerIdea) agents.DistillerIdea {
	if idea.AppliesWhen == nil {
		idea.AppliesWhen = []string{}
	}
	if idea.TargetClues == nil {
		idea.TargetClues = []string{}
	}
	if idea.SourceCodeSignals == nil {
		idea.SourceCodeSignals = []string{}
	}
	if idea.GrepHeuristics == nil {
		idea.GrepHeuristics = []string{}
	}
	if idea.SuggestedProbes == nil {
		idea.SuggestedProbes = []agents.DistillerProbe{}
	}
	if idea.Tools == nil {
		idea.Tools = []string{}
	}
	if idea.CWE == nil {
		idea.CWE = []string{}
	}
	if idea.CAPEC == nil {
		idea.CAPEC = []string{}
	}
	if idea.AttackTechniqueIDs == nil {
		idea.AttackTechniqueIDs = []string{}
	}
	if idea.Citations == nil {
		idea.Citations = []agents.DistillerCitation{}
	}
	return idea
}

func distillerIdeaFromDomain(idea domain.AttackIdea) agents.DistillerIdea {
	return agents.DistillerIdea{
		Title:              idea.Title,
		PatternType:        idea.PatternType,
		AppliesWhen:        decodeIdeaStrings(idea.AppliesWhenJSON),
		TargetClues:        decodeIdeaStrings(idea.TargetCluesJSON),
		SourceCodeSignals:  decodeIdeaStrings(idea.SourceCodeSignalsJSON),
		GrepHeuristics:     decodeIdeaStrings(idea.GrepHeuristicsJSON),
		AttackHypothesis:   idea.AttackHypothesis,
		SuggestedProbes:    decodeDistillerProbes(idea.SuggestedProbesJSON),
		Tools:              decodeIdeaStrings(idea.ToolsJSON),
		CWE:                decodeIdeaStrings(idea.CWEJSON),
		CAPEC:              decodeIdeaStrings(idea.CAPECJSON),
		AttackTechniqueIDs: decodeIdeaStrings(idea.AttackTechniqueIDsJSON),
		Confidence:         idea.Confidence,
		Citations:          decodeDistillerCitations(idea.CitationsJSON),
	}
}

func decodeIdeaStrings(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var values []string
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil
	}
	return values
}

func decodeDistillerProbes(raw string) []agents.DistillerProbe {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var values []agents.DistillerProbe
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil
	}
	return values
}

func decodeDistillerCitations(raw string) []agents.DistillerCitation {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var values []agents.DistillerCitation
	if err := json.Unmarshal([]byte(raw), &values); err != nil {
		return nil
	}
	return values
}

func legacyIdeaHash(idea domain.AttackIdea) string {
	idea.ContentHash = ""
	idea.KnowledgeItemID = ""
	return hashJSON(idea)
}

func legacyDocHash(doc domain.DistillDoc) string {
	doc.ContentHash = ""
	doc.KnowledgeItemID = ""
	doc.Ideas = canonicalIdeas(doc.Ideas)
	return hashJSON(struct {
		Doc   domain.DistillDoc   `json:"doc"`
		Ideas []domain.AttackIdea `json:"ideas"`
	}{Doc: doc, Ideas: doc.Ideas})
}

func canonicalIdeas(ideas []domain.AttackIdea) []domain.AttackIdea {
	out := make([]domain.AttackIdea, len(ideas))
	for i, idea := range ideas {
		idea.ContentHash = ""
		idea.KnowledgeItemID = ""
		out[i] = idea
	}
	return out
}

func hashJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func verifyIdeaContentHash(idea domain.AttackIdea, doc domain.DistillDoc) error {
	stored := strings.ToLower(strings.TrimSpace(idea.ContentHash))
	if stored == "" {
		return integrityError("attack idea content_hash is missing")
	}
	for _, candidate := range ideaHashVariants(idea, doc) {
		if candidate != "" && candidate == stored {
			return nil
		}
	}
	return integrityError("attack idea content_hash mismatch")
}

func ideaHashVariants(idea domain.AttackIdea, doc domain.DistillDoc) []string {
	base := idea
	base.ContentHash = ""
	base.KnowledgeItemID = ""
	withTimes := legacyIdeaHash(base)

	noIDs := base
	noIDs.ID = ""
	noIDs.DocID = ""
	noTimes := noIDs
	noTimes.CreatedAt = time.Time{}
	noTimes.UpdatedAt = time.Time{}
	noTimesKeepIDs := base
	noTimesKeepIDs.CreatedAt = time.Time{}
	noTimesKeepIDs.UpdatedAt = time.Time{}

	withLake := idea
	withLake.ContentHash = ""

	return uniqueHashes(
		ContentHashForIdeaWithDoc(idea, doc),
		withTimes,
		hashJSON(noIDs),
		hashJSON(noTimes),
		hashJSON(noTimesKeepIDs),
		hashJSON(withLake),
	)
}

func verifyDocContentHash(doc domain.DistillDoc) error {
	stored := strings.ToLower(strings.TrimSpace(doc.ContentHash))
	if stored == "" {
		return integrityError("distill document content_hash is missing")
	}
	for _, candidate := range docHashVariants(doc) {
		if candidate != "" && candidate == stored {
			if err := verifyDocFlattenedFields(doc); err != nil {
				return err
			}
			return nil
		}
	}
	return integrityError("distill document content_hash mismatch")
}

// verifyDocFlattenedFields checks the served flattened doc columns against the
// canonical DocJSON snapshot (when present). Only snapshot keys that exist are
// checked so older/partial snapshots do not fail closed on absent fields.
func verifyDocFlattenedFields(doc domain.DistillDoc) error {
	out, ok := distillerOutputFromDoc(doc)
	if !ok {
		return nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(strings.TrimSpace(doc.DocJSON)), &raw); err != nil {
		return nil
	}
	bad := func() error { return integrityError("distill document fields do not match snapshot") }
	checkString := func(key, got, want string) bool {
		if _, present := raw[key]; !present {
			return true
		}
		return got == want
	}
	checkArray := func(key, got string, want any) bool {
		if _, present := raw[key]; !present {
			return true
		}
		return jsonArrayEqual(got, want)
	}
	if !checkString("schema_version", doc.SchemaVersion, out.SchemaVersion) ||
		!checkString("cve_id", doc.CVEID, out.CVEID) ||
		!checkString("title", doc.Title, out.Title) ||
		!checkString("vuln_class", doc.VulnClass, out.VulnClass) ||
		!checkString("root_cause", doc.RootCause, out.RootCause) ||
		!checkString("affected_component", doc.AffectedComponent, out.AffectedComponent) ||
		!checkString("attack_primitive", doc.AttackPrimitive, out.AttackPrimitive) ||
		!checkString("data_flow", doc.DataFlow, out.DataFlow) ||
		!checkString("detection", doc.Detection, out.Detection) ||
		!checkString("remediation", doc.Remediation, out.Remediation) {
		return bad()
	}
	if _, present := raw["confidence"]; present {
		var want float64
		if err := json.Unmarshal(raw["confidence"], &want); err != nil || want != doc.Confidence {
			return bad()
		}
	}
	if !checkArray("cwe", doc.CWEJSON, out.CWE) ||
		!checkArray("capec", doc.CAPECJSON, out.CAPEC) ||
		!checkArray("preconditions", doc.PreconditionsJSON, out.Preconditions) ||
		!checkArray("exploitation_methodology", doc.ExploitationMethodologyJSON, out.ExploitationMethodology) ||
		!checkArray("constraints", doc.ConstraintsJSON, out.Constraints) ||
		!checkArray("failure_modes", doc.FailureModesJSON, out.FailureModes) ||
		!checkArray("references", doc.ReferencesJSON, out.References) ||
		!checkArray("unresolved_gaps", doc.UnresolvedGapsJSON, out.UnresolvedGaps) ||
		!checkArray("future_target_hypotheses", doc.FutureTargetHypothesesJSON, out.FutureTargetHypotheses) {
		return bad()
	}
	return nil
}

func jsonArrayEqual(raw string, want any) bool {
	var got any
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &got); err != nil {
			return false
		}
	}
	got = normalizeJSONArray(got)
	want = normalizeJSONArray(want)
	return reflect.DeepEqual(got, want)
}

func normalizeJSONArray(value any) any {
	if value == nil {
		return []any{}
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var normalized any
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return value
	}
	if normalized == nil {
		return []any{}
	}
	return normalized
}

func docHashVariants(doc domain.DistillDoc) []string {
	ideas := doc.Ideas
	ideasCanonical := canonicalIdeas(ideas)

	base := doc
	base.ContentHash = ""
	base.KnowledgeItemID = ""
	base.Ideas = nil

	payload := func(d domain.DistillDoc, ideas []domain.AttackIdea) string {
		return hashJSON(struct {
			Doc   domain.DistillDoc   `json:"doc"`
			Ideas []domain.AttackIdea `json:"ideas"`
		}{Doc: d, Ideas: ideas})
	}

	noTimes := base
	noTimes.CreatedAt = time.Time{}
	noTimes.UpdatedAt = time.Time{}
	noTimes.CompletedAt = time.Time{}

	withLake := doc
	withLake.ContentHash = ""
	withLake.Ideas = nil

	rawDocJSON := hashJSON(strings.TrimSpace(doc.DocJSON))
	docAndIdeas := hashJSON(struct {
		DocJSON string              `json:"doc_json"`
		Ideas   []domain.AttackIdea `json:"ideas"`
	}{DocJSON: strings.TrimSpace(doc.DocJSON), Ideas: ideasCanonical})

	return uniqueHashes(
		ContentHashForDoc(doc),
		legacyDocHash(doc),
		payload(base, ideas),
		payload(base, nil),
		payload(base, ideasCanonical),
		payload(noTimes, ideasCanonical),
		payload(withLake, ideas),
		hashJSON(base),
		rawDocJSON,
		docAndIdeas,
	)
}

func uniqueHashes(values ...string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
}

func notFound(message string) error {
	return &ToolError{Code: "not_found", Message: message, Err: ErrNotFound}
}

func integrityError(message string) error {
	return &ToolError{Code: "integrity_error", Message: message, Err: ErrIntegrity}
}

// ToolError is a structured, code-bearing attack corpus tool error.
type ToolError struct {
	Code    string
	Message string
	Err     error
}

func (e *ToolError) Error() string {
	if e == nil {
		return "attackkb: tool error"
	}
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		return "attackkb: " + e.Code
	}
	return "attackkb: " + e.Code + ": " + msg
}

func (e *ToolError) Unwrap() error { return e.Err }
