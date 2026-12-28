package report

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// Canonical U4 report document (version 2). It merges the U1 canonical
// findings/evidence/PoCs/poc_runs/attack_steps/cleanup_actions with the legacy
// M5 case-item report facts. Every string is sanitized/redacted before it
// enters the Document; deterministic sorting makes the input hash and all
// rendered outputs stable.

const DocumentVersion = 2

var (
	ErrStoreRequired          = errors.New("report: store is required")
	ErrVerifyRequired         = errors.New("report: verify service is required")
	ErrRedactorRequired       = errors.New("report: redactor is required")
	ErrRedactionLeak          = errors.New("report: redaction leak detected")
	ErrReportValidationFailed = errors.New("report: validation failed")
	ErrNarratorUnavailable    = errors.New("report: narrator unavailable")
	ErrInvalidLanguage        = errors.New("report: invalid language")
	ErrReportStale            = errors.New("report: stale input hash")
)

type BuildDocumentOptions struct {
	EngagementID      string
	RunID             string
	Profile           domain.ReportProfile
	IncludeUnverified bool
	// IncludePII explicitly disables default PII scrubbing (emails/phones are
	// replaced by plain-text placeholders by default). Secrets/header patterns
	// are always scrubbed.
	IncludePII bool
	// PartnerSource populates Document.Partner when set.
	PartnerSource PartnerSectionSource
	// M12Source populates Document.M12 when set (additive L4/L5 section).
	M12Source M12SectionSource
	// Exempt protects captured raw flags for partner_redteam.
	Exempt FlagExemptor
}

type Document struct {
	Version                 int                  `json:"version"`
	GeneratedAt             time.Time            `json:"generated_at"`
	Profile                 domain.ReportProfile `json:"profile"`
	EngagementID            string               `json:"engagement_id"`
	RunID                   string               `json:"run_id"`
	Environment             string               `json:"environment"`
	EngagementProfile       string               `json:"engagement_profile"`
	InputHash               string               `json:"input_hash"`
	Scope                   ScopeSection         `json:"scope"`
	Findings                []DocumentFinding    `json:"findings"`
	Actions                 []ActionRecord       `json:"actions"`
	AttackSteps             []AttackStep         `json:"attack_steps"`
	AttackMatrix            AttackMatrix         `json:"attack_matrix"`
	PersistenceTimeline     []ActionRecord       `json:"persistence_timeline"`
	PersistenceNotPerformed bool                 `json:"persistence_not_performed"`
	Cleanup                 []CleanupRecord      `json:"cleanup"`
	Indicators              []Indicator          `json:"indicators"`
	Graph                   GraphSection         `json:"graph"`
	Appendix                AppendixSection      `json:"appendix"`
	Provenance              ProvenanceInfo       `json:"provenance"`
	Warnings                []string             `json:"warnings"`
	Partner                 *PartnerSection      `json:"partner,omitempty"`
	M12                     *M12Section          `json:"m12,omitempty"`

	ground   *Ledger
	redactor *vault.Redactor
	allowPII bool
	exempt   FlagExemptor
}

type ProvenanceInfo struct {
	Version int    `json:"version"`
	Builder string `json:"builder"`
	Engine  string `json:"engine"`
	Mode    string `json:"mode"`
}

type DocumentFinding struct {
	ID                 string              `json:"id"`
	Canonical          bool                `json:"canonical"`
	SourceID           string              `json:"source_id"`
	SourceKind         string              `json:"source_kind"`
	Title              string              `json:"title"`
	Severity           string              `json:"severity"`
	CVSSVector         string              `json:"cvss_vector,omitempty"`
	CVSSScore          *float64            `json:"cvss_score,omitempty"`
	Category           string              `json:"category"`
	CWEIDs             []string            `json:"cwe_ids"`
	CVEIDs             []string            `json:"cve_ids"`
	ATTACKTechniques   []string            `json:"attack_techniques"`
	AffectedAssets     []string            `json:"affected_assets"`
	Summary            string              `json:"summary"`
	Impact             string              `json:"impact"`
	Remediation        string              `json:"remediation"`
	Detection          string              `json:"detection"`
	RootCause          string              `json:"root_cause"`
	Reasoning          string              `json:"reasoning"`
	VerificationStatus string              `json:"verification_status"`
	Confidence         string              `json:"confidence"`
	ProvenanceAgent    string              `json:"provenance_agent"`
	ProvenanceNode     string              `json:"provenance_node"`
	Evidence           []EvidenceRef       `json:"evidence"`
	POC                *POCRef             `json:"poc,omitempty"`
	ReproductionSteps  []string            `json:"reproduction_steps"`
	Verification       *VerificationRecord `json:"verification,omitempty"`
	AppendixReason     string              `json:"appendix_reason,omitempty"`
}

type VerificationRecord struct {
	Status             string     `json:"status"`
	POCID              string     `json:"poc_id"`
	POCRunID           string     `json:"poc_run_id"`
	VerificationHash   string     `json:"verification_hash"`
	Mode               string     `json:"mode"`
	Result             string     `json:"result"`
	EvidenceID         string     `json:"evidence_id"`
	VerifiedAt         *time.Time `json:"verified_at,omitempty"`
	OperatorOverride   bool       `json:"operator_override"`
	Reason             string     `json:"reason"`
	VerificationPolicy string     `json:"verification_policy"`
	RequiredReplays    int        `json:"required_replays"`
	PassingLabReplays  int        `json:"passing_lab_replays"`
}

type AttackStep struct {
	ID            string    `json:"id"`
	RunID         string    `json:"run_id"`
	Timestamp     time.Time `json:"timestamp"`
	Tactic        string    `json:"tactic"`
	TechniqueID   string    `json:"technique_id"`
	TechniqueName string    `json:"technique_name"`
	Platform      string    `json:"platform"`
	Target        string    `json:"target"`
	Outcome       string    `json:"outcome"`
	EvidenceRef   string    `json:"evidence_ref"`
}

type AttackMatrix struct {
	Tactics    []string            `json:"tactics"`
	Techniques []TechniqueCoverage `json:"techniques"`
}

type TechniqueCoverage struct {
	TechniqueID   string   `json:"technique_id"`
	TechniqueName string   `json:"technique_name"`
	Tactics       []string `json:"tactics"`
	Steps         int      `json:"steps"`
	Outcome       string   `json:"outcome"`
	EvidenceIDs   []string `json:"evidence_ids"`
	// Optional coverage-report overrides used by platform-aware coverage
	// layers (M10). Existing report builders leave these empty.
	CoverageScore   *int   `json:"coverage_score,omitempty"`
	CoverageColor   string `json:"coverage_color,omitempty"`
	CoverageComment string `json:"coverage_comment,omitempty"`
}

type CleanupRecord struct {
	ID               string    `json:"id"`
	Kind             string    `json:"kind"`
	TargetRef        string    `json:"target_ref"`
	Status           string    `json:"status"`
	ResultArtifactID string    `json:"result_artifact_id"`
	AttestationJSON  string    `json:"attestation_json"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type Indicator struct {
	Type             string `json:"type"`
	Value            string `json:"value"`
	SourceEvidenceID string `json:"source_evidence_id"`
	Confidence       string `json:"confidence"`
}

var (
	cvss31Pattern             = regexp.MustCompile(`^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[CU]/C:[HLN]/I:[HLN]/A:[HLN]$`)
	eventHandlerAssignPattern = regexp.MustCompile(`(?i)\b(on(?:error|load|click|mouseover|mouseout|focus|blur|submit|change|input|keydown|keyup|keypress|scroll|resize|toggle|animationend|begin|abort|canplay|dblclick|drag|drop|wheel))\s*=\s*`)
	cweIDPattern              = regexp.MustCompile(`^CWE-[0-9]+$`)
	cveIDPattern              = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

// neutralizeUntrustedText keeps untrusted stored prose as readable text while
// removing raw HTML/script and dangerous URI schemes before it enters the
// canonical document.
func neutralizeUntrustedText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	replacer := strings.NewReplacer(
		"javascript:", "javascript&#58;", "JavaScript:", "JavaScript&#58;", "JAVASCRIPT:", "JAVASCRIPT&#58;",
		"data:", "data&#58;", "Data:", "Data&#58;", "DATA:", "DATA&#58;",
	)
	s = replacer.Replace(s)
	return eventHandlerAssignPattern.ReplaceAllString(s, "${1}&#61;")
}

func parseJSONStringArray(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" || raw == "{}" || raw == "null" {
		return []string{}
	}
	var arr []string
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		var anyArr []any
		if err2 := json.Unmarshal([]byte(raw), &anyArr); err2 != nil {
			return []string{}
		}
		for _, v := range anyArr {
			if s, ok := v.(string); ok {
				arr = append(arr, s)
			}
		}
	}
	out := make([]string, 0, len(arr))
	for _, s := range arr {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func stringSliceUniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func parseCVSSMetadata(metadataJSON string, r *vault.Redactor) (vector string, score *float64, warnings []string) {
	m := parseJSONMap(metadataJSON)
	if len(m) == 0 {
		return "", nil, nil
	}
	rawVector := strings.TrimSpace(mapString(m, "cvss_vector"))
	if rawVector == "" {
		return "", nil, nil
	}
	if !cvss31Pattern.MatchString(rawVector) {
		return "", nil, []string{"invalid stored cvss_vector ignored"}
	}
	vector = rawVector
	if v, ok := mapAny(m, "cvss_score"); ok {
		var f float64
		var parsed bool
		switch t := v.(type) {
		case float64:
			f, parsed = t, true
		case json.Number:
			if n, err := t.Float64(); err == nil {
				f, parsed = n, true
			}
		case int:
			f, parsed = float64(t), true
		case string:
			if n, err := strconv.ParseFloat(strings.TrimSpace(t), 64); err == nil {
				f, parsed = n, true
			}
		}
		if parsed && f >= 0 && f <= 10 {
			score = &f
		} else {
			warnings = append(warnings, "invalid stored cvss_score ignored")
		}
	}
	return vector, score, warnings
}

type legacyView struct {
	scope                   ScopeSection
	verified                []Finding
	unverified              []Finding
	rejected                []Finding
	exploits                []ActionRecord
	persistence             []ActionRecord
	persistenceNotPerformed bool
	graph                   GraphSection
	appendix                AppendixSection
	warnings                []string
}

func loadLegacyView(ctx context.Context, deps Deps, opts BuildDocumentOptions) (legacyView, *Ledger, error) {
	if strings.TrimSpace(opts.RunID) != "" {
		m, err := BuildRunReport(ctx, deps, opts.RunID)
		if err != nil {
			return legacyView{}, nil, err
		}
		l, err := BuildLedger(ctx, deps.Store, opts.RunID)
		if err != nil {
			return legacyView{}, nil, err
		}
		return legacyView{
			scope: m.Scope, verified: m.VerifiedFindings, unverified: m.UnverifiedFindings,
			rejected: m.RejectedFindings, exploits: m.Exploits, persistence: m.PersistenceTimeline,
			persistenceNotPerformed: m.PersistenceNotPerformed, graph: m.Graph, appendix: m.Appendix,
			warnings: m.Warnings,
		}, l, nil
	}
	rollup, err := BuildEngagementRollup(ctx, deps, opts.EngagementID)
	if err != nil {
		return legacyView{}, nil, err
	}
	l, err := BuildEngagementLedger(ctx, deps.Store, opts.EngagementID)
	if err != nil {
		return legacyView{}, nil, err
	}
	return legacyView{
		scope: rollup.Scope, verified: rollup.VerifiedFindings, unverified: rollup.UnverifiedFindings,
		rejected: rollup.RejectedFindings, exploits: rollup.Exploits, persistence: rollup.PersistenceTimeline,
		persistenceNotPerformed: rollup.PersistenceNotPerformed, graph: rollup.Graph, appendix: rollup.Appendix,
		warnings: rollup.Warnings,
	}, l, nil
}

// BuildDocument builds the canonical grounded report document.
// reportContextError checks both cancellation and an already-elapsed deadline
// synchronously (context timers are asynchronous, so a tiny timeout must still
// fail deterministically).
func reportContextError(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func BuildDocument(ctx context.Context, deps Deps, opts BuildDocumentOptions) (*Document, *Ledger, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := reportContextError(ctx); err != nil {
		return nil, nil, err
	}
	if deps.Store == nil {
		return nil, nil, ErrStoreRequired
	}
	if deps.Verify == nil || deps.Verify.Store == nil {
		return nil, nil, ErrVerifyRequired
	}
	if deps.Redactor == nil {
		return nil, nil, ErrRedactorRequired
	}
	if opts.Profile == "" {
		opts.Profile = domain.DefaultReportProfile
	}
	if !opts.Profile.Valid() {
		return nil, nil, fmt.Errorf("report: unknown profile %q", opts.Profile)
	}
	engagementID := strings.TrimSpace(opts.EngagementID)
	runID := strings.TrimSpace(opts.RunID)
	if engagementID == "" {
		return nil, nil, errors.New("report: engagement id is required")
	}
	eng, err := deps.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return nil, nil, fmt.Errorf("report: load engagement: %w", err)
	}
	if runID != "" {
		run, err := deps.Store.GetRun(ctx, runID)
		if err != nil {
			return nil, nil, fmt.Errorf("report: load run: %w", err)
		}
		if run.EngagementID != engagementID {
			return nil, nil, fmt.Errorf("report: run %q does not belong to engagement %q", runID, engagementID)
		}
	}
	legacy, ledger, err := loadLegacyView(ctx, deps, opts)
	if err != nil {
		return nil, nil, err
	}
	now := deps.now()
	red := deps.Redactor
	san := newReportSanitizer(red, !opts.IncludePII)
	warnings := []string{}
	warnSeen := map[string]bool{}
	warn := func(msg string) {
		if msg == "" || warnSeen[msg] || len(warnings) >= MaxWarnings {
			return
		}
		warnSeen[msg] = true
		warnings = append(warnings, msg)
	}
	for _, w := range legacy.warnings {
		warn(red.RedactString(sanitizeInline(w, MaxShortRunes)))
	}
	if ledger.Doc == nil {
		ledger.Doc = &DocumentGround{}
	}
	ledger.normalize()
	doc := &Document{
		Version:             DocumentVersion,
		GeneratedAt:         now,
		Profile:             opts.Profile,
		EngagementID:        engagementID,
		RunID:               runID,
		Environment:         string(eng.Environment.Effective()),
		EngagementProfile:   string(eng.Profile.Effective()),
		Findings:            []DocumentFinding{},
		Actions:             []ActionRecord{},
		AttackSteps:         []AttackStep{},
		PersistenceTimeline: []ActionRecord{},
		Cleanup:             []CleanupRecord{},
		Indicators:          []Indicator{},
		Graph:               legacy.graph,
		Appendix:            legacy.appendix,
		Provenance:          ProvenanceInfo{Version: DocumentVersion, Builder: "report_builder", Engine: "deterministic", Mode: "grounded"},
		allowPII:            opts.IncludePII,
	}
	ledger.Doc.Environment = doc.Environment
	doc.Scope = legacy.scope
	doc.Scope.EngagementName = san.inline(doc.Scope.EngagementName, MaxTitleRunes)
	doc.Scope.Client = san.inline(doc.Scope.Client, MaxTitleRunes)
	doc.Scope.ContractRef = san.inline(doc.Scope.ContractRef, MaxTitleRunes)
	doc.Scope.AuthorizedBy = san.inline(doc.Scope.AuthorizedBy, MaxTitleRunes)
	for i := range doc.Scope.ScopeRules {
		r := &doc.Scope.ScopeRules[i]
		r.Value = san.inline(r.Value, MaxShortRunes)
		r.Note = san.inline(r.Note, MaxShortRunes)
	}
	for i := range doc.Appendix.Artifacts {
		a := &doc.Appendix.Artifacts[i]
		a.Kind = san.inline(a.Kind, 80)
		a.MediaType = san.inline(a.MediaType, 120)
		a.Provenance = san.inline(a.Provenance, 300)
		a.Trust = san.inline(a.Trust, 40)
	}
	for i := range doc.Appendix.PoCs {
		p := &doc.Appendix.PoCs[i]
		p.Title = san.inline(p.Title, MaxTitleRunes)
		p.Language = san.inline(p.Language, 60)
		p.Trust = san.inline(p.Trust, 40)
		p.Entrypoint = san.inline(p.Entrypoint, 120)
		p.ReplayRequirement = ReplayRequirement
	}

	// Canonical findings/evidence/PoCs.
	var findings []domain.Finding
	if runID != "" {
		findings, err = deps.Store.ListFindingsByRun(ctx, runID)
	} else {
		findings, err = deps.Store.ListFindingsByEngagement(ctx, engagementID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("report: list findings: %w", err)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if !findings[i].CreatedAt.Equal(findings[j].CreatedAt) {
			return findings[i].CreatedAt.Before(findings[j].CreatedAt)
		}
		return findings[i].ID < findings[j].ID
	})
	allEvidence, err := deps.Store.ListEvidenceByEngagement(ctx, engagementID)
	if err != nil {
		return nil, nil, fmt.Errorf("report: list evidence: %w", err)
	}
	evidenceByFinding := map[string][]domain.Evidence{}
	for _, ev := range allEvidence {
		ledger.Doc.Evidence[ev.ID] = ev
		if ev.FindingID != "" {
			evidenceByFinding[ev.FindingID] = append(evidenceByFinding[ev.FindingID], ev)
		}
	}
	for id := range evidenceByFinding {
		sort.SliceStable(evidenceByFinding[id], func(i, j int) bool {
			a, b := evidenceByFinding[id][i], evidenceByFinding[id][j]
			if !a.CreatedAt.Equal(b.CreatedAt) {
				return a.CreatedAt.Before(b.CreatedAt)
			}
			return a.ID < b.ID
		})
	}
	artifactCache := map[string]*domain.Artifact{}
	getArtifact := func(id string) *domain.Artifact {
		if id == "" {
			return nil
		}
		if a, ok := artifactCache[id]; ok {
			return a
		}
		a, err := deps.Store.GetArtifact(ctx, id)
		if err != nil {
			artifactCache[id] = nil
			return nil
		}
		artifactCache[id] = a
		return a
	}
	canonicalByID := map[string]DocumentFinding{}
	canonicalArtifacts := map[string]bool{}
	canonicalCVEIDs := map[string]bool{}
	canonicalFindingIDs := map[string]bool{}
	canonicalCaseItemIDs := map[string]bool{}
	canonicalTitleKeys := map[string]bool{}
	docFindings := []DocumentFinding{}
	allCVEIDs := map[string]bool{}
	for _, f := range findings {
		if err := reportContextError(ctx); err != nil {
			return nil, nil, err
		}
		title := san.inline(f.Title, MaxTitleRunes)
		if title == "" {
			title = "Finding"
		}
		cweRaw := parseJSONStringArray(f.CWEIDsJSON)
		cwes := make([]string, 0, len(cweRaw))
		for _, c := range cweRaw {
			c = strings.ToUpper(strings.TrimSpace(c))
			if cweIDPattern.MatchString(c) {
				cwes = append(cwes, c)
			} else {
				warn("invalid cwe id ignored")
			}
		}
		cvesRaw := parseJSONStringArray(f.CVEIDsJSON)
		cves := make([]string, 0, len(cvesRaw))
		for _, c := range cvesRaw {
			c = strings.ToUpper(strings.TrimSpace(c))
			if cveIDPattern.MatchString(c) {
				cves = append(cves, c)
				allCVEIDs[c] = true
				canonicalCVEIDs[c] = true
			} else {
				warn("invalid cve id ignored")
			}
		}
		techs := make([]string, 0)
		for _, t := range parseJSONStringArray(f.AttackTechniqueIDsJSON) {
			t = strings.ToUpper(strings.TrimSpace(t))
			if techniquePattern.MatchString(t) {
				techs = append(techs, t)
			} else {
				warn("invalid attack technique id ignored")
			}
		}
		assets := make([]string, 0)
		for _, a := range parseJSONStringArray(f.AffectedAssetIDsJSON) {
			if v := san.inline(a, MaxShortRunes); v != "" {
				assets = append(assets, v)
			}
		}
		meta := parseJSONMap(f.MetadataJSON)
		if cid := strings.TrimSpace(mapString(meta, "case_item_id")); cid != "" {
			canonicalCaseItemIDs[cid] = true
		}
		if key := normalizeReportFindingTitle(f.Title); key != "" {
			canonicalTitleKeys[key] = true
		}
		detection := san.inline(mapString(meta, "detection", "detection_guidance"), MaxSummaryRunes)
		rootCause := san.multiline(mapString(meta, "root_cause"), MaxImpactRunes)
		reasoning := san.multiline(mapString(meta, "reasoning"), MaxImpactRunes)
		cvssVector, cvssScore, cvssWarnings := parseCVSSMetadata(f.MetadataJSON, red)
		for _, w := range cvssWarnings {
			warn(w)
		}
		evidenceRefs := []EvidenceRef{}
		for _, ev := range evidenceByFinding[f.ID] {
			excerpt := san.inline(ev.Title, MaxExcerptRunes)
			if excerpt == "" {
				excerpt = san.inline(ev.Citation, MaxExcerptRunes)
			}
			ref := EvidenceRef{Kind: string(ev.Kind), ID: ev.ID, ArtifactID: ev.ArtifactID, Excerpt: excerpt}
			evidenceRefs = append(evidenceRefs, ref)
			ledger.Doc.EvidenceRefs[ref.Kind+"\x00"+ref.ID] = ref
			if ev.ArtifactID != "" {
				canonicalArtifacts[ev.ArtifactID] = true
			}
		}
		if len(evidenceRefs) > MaxEvidencePerFinding {
			evidenceRefs = evidenceRefs[:MaxEvidencePerFinding]
		}
		pocs, err := deps.Store.ListPOCsByFinding(ctx, f.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("report: list pocs: %w", err)
		}
		sort.SliceStable(pocs, func(i, j int) bool {
			if !pocs[i].CreatedAt.Equal(pocs[j].CreatedAt) {
				return pocs[i].CreatedAt.Before(pocs[j].CreatedAt)
			}
			return pocs[i].ID < pocs[j].ID
		})
		var pocRef *POCRef
		var verification *VerificationRecord
		passes := 0
		required := deps.Verify.RequiredLabReplays(f)
		pocGated := false
		// A finding whose recorded verification is a passing in_scope_target
		// replay is main-eligible without lab replays (the verify gate only
		// records this when AllowTargetVerification is enabled).
		targetVerified := false
		if vrec := parseJSONMap(f.VerificationRecordJSON); len(vrec) > 0 {
			if mapString(vrec, "status") == "verified" && mapString(vrec, "mode") == string(domain.POCRunModeInScopeTarget) {
				targetVerified = true
			}
		}
		if len(pocs) > 0 {
			p := pocs[len(pocs)-1]
			art := getArtifact(p.ScriptArtifactID)
			sha := ""
			trust := "derived"
			if art != nil {
				sha = sanitizeInline(art.SHA256, 128)
				trust = sanitizeInline(art.Trust, 40)
			}
			pr := POCRef{
				ID: p.ID, ArtifactID: p.ScriptArtifactID,
				Title:    san.inline(p.Title, MaxTitleRunes),
				Language: sanitizeInline(string(p.Language), 60), SHA256: sha, Trust: trust,
				ReplayRequirement: ReplayRequirement,
				Entrypoint:        sanitizeInline(p.Entrypoint, 120),
			}
			pocRef = &pr
			ledger.Doc.POCs[p.ID] = pr
			ledger.POCs[p.ID] = true
			canonicalArtifacts[p.ScriptArtifactID] = true
			computed := verify.VerificationHash(p.ID, p.ScriptArtifactID, p.ExpectedCheckJSON)
			passes, err = deps.Store.CountMatchingLabReplicaPasses(ctx, p.ID, p.ScriptArtifactID, p.ExpectedCheckJSON, f.EngagementID)
			if err != nil {
				return nil, nil, fmt.Errorf("report: count poc passes: %w", err)
			}
			pocGated = p.Status == domain.POCStatusVerified && p.VerificationHash == computed
			runs, _ := deps.Store.ListPOCRunByPOC(ctx, p.ID)
			vr := &VerificationRecord{
				Status: string(f.Status), POCID: p.ID, VerificationHash: computed,
				VerificationPolicy: domain.EffectiveVerificationPolicy(f.VerificationPolicy),
				RequiredReplays:    required, PassingLabReplays: passes,
			}
			verifyMode := domain.POCRunModeLabReplica
			if targetVerified {
				verifyMode = domain.POCRunModeInScopeTarget
			}
			for i := len(runs) - 1; i >= 0; i-- {
				r := runs[i]
				if r.VerificationHash == computed && r.Mode == verifyMode && r.Result == domain.POCRunResultPass {
					vr.POCRunID = r.ID
					vr.Mode = string(r.Mode)
					vr.Result = string(r.Result)
					vr.EvidenceID = r.EvidenceID
					if !r.EndedAt.IsZero() {
						ts := r.EndedAt
						vr.VerifiedAt = &ts
					} else if !r.StartedAt.IsZero() {
						ts := r.StartedAt
						vr.VerifiedAt = &ts
					}
					break
				}
			}
			if vrec := parseJSONMap(f.VerificationRecordJSON); len(vrec) > 0 {
				if b, ok := mapAny(vrec, "operator_override"); ok {
					if flag, ok := b.(bool); ok {
						vr.OperatorOverride = flag
					}
				}
				if reason := mapString(vrec, "reason"); reason != "" {
					vr.Reason = san.inline(reason, MaxShortRunes)
				}
			}
			verification = vr
		}
		mainEligible := f.Status == domain.FindingStatusVerified && pocGated && (passes >= required || targetVerified)
		appendixReason := ""
		if !mainEligible {
			switch f.Status {
			case domain.FindingStatusRejected:
				appendixReason = "rejected"
			case domain.FindingStatusCandidate:
				appendixReason = "candidate"
			case domain.FindingStatusUnverified:
				appendixReason = "unverified"
			default:
				if pocRef == nil {
					appendixReason = "poc_not_replayed"
				} else if passes > 0 && passes < required {
					appendixReason = "insufficient_lab_replays"
				} else if pocGated && passes < required {
					appendixReason = "insufficient_lab_replays"
				} else {
					appendixReason = "poc_not_replayed"
				}
			}
		}
		reproSteps := []string{}
		for _, st := range mapStringList(meta, "reproduction_steps", "steps", "repro_steps") {
			if v := san.inline(st, MaxExcerptRunes); v != "" {
				reproSteps = append(reproSteps, v)
			}
			if len(reproSteps) >= MaxStepsPerFinding {
				break
			}
		}
		if len(reproSteps) == 0 && pocRef != nil {
			reproSteps = append(reproSteps, san.inline("Run the verified PoC "+pocRef.ID+" for finding "+f.ID+" in the clean-state lab and verify the expected check", MaxExcerptRunes))
		}
		df := DocumentFinding{
			ID: f.ID, Canonical: true, SourceID: f.ID, SourceKind: "finding",
			Title: title, Severity: string(f.Severity), CVSSVector: cvssVector, CVSSScore: cvssScore,
			Category: san.inline(f.VulnClass, MaxShortRunes),
			CWEIDs:   stringSliceUniqueSorted(cwes), CVEIDs: stringSliceUniqueSorted(cves),
			ATTACKTechniques: stringSliceUniqueSorted(techs), AffectedAssets: stringSliceUniqueSorted(assets),
			Summary:     san.inline(f.Summary, MaxSummaryRunes),
			Impact:      san.inline(f.Impact, MaxImpactRunes),
			Remediation: san.inline(f.Remediation, MaxImpactRunes),
			Detection:   detection, RootCause: rootCause, Reasoning: reasoning,
			VerificationStatus: string(f.Status), Confidence: strconv.FormatFloat(f.Confidence, 'f', 2, 64),
			ProvenanceAgent: san.inline(f.ProvenanceAgent, 80),
			ProvenanceNode:  san.inline(f.ProvenanceNode, 120),
			Evidence:        evidenceRefs, POC: pocRef, ReproductionSteps: reproSteps,
			Verification: verification, AppendixReason: appendixReason,
		}
		canonicalByID[f.ID] = df
		canonicalFindingIDs[f.ID] = true
		docFindings = append(docFindings, df)
		ledger.Doc.FindingVerified[f.ID] = mainEligible
		ledger.Doc.RequiredReplays[f.ID] = required
		ledger.Doc.PassingReplays[f.ID] = passes
		ledger.Doc.POCGated[f.ID] = pocGated
	}

	// Legacy M5 case-item findings adapted with Canonical=false, deduped by
	// canonical finding ID or shared canonical artifact.
	adaptLegacy := func(items []Finding, status string) error {
		for _, lf := range items {
			if err := reportContextError(ctx); err != nil {
				return err
			}
			if canonicalFindingIDs[lf.ID] {
				continue
			}
			if canonicalByID[lf.ID].ID != "" {
				continue
			}
			if canonicalCaseItemIDs[lf.ID] {
				continue
			}
			if key := normalizeReportFindingTitle(lf.Title); key != "" && canonicalTitleKeys[key] {
				continue
			}
			dup := false
			for _, ev := range lf.Evidence {
				if ev.ArtifactID != "" && canonicalArtifacts[ev.ArtifactID] {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			title := san.inline(lf.Title, MaxTitleRunes)
			if title == "" {
				title = "Finding"
			}
			steps := []string{}
			for _, s := range lf.ReproductionSteps {
				if v := san.inline(s, MaxExcerptRunes); v != "" {
					steps = append(steps, v)
				}
				if len(steps) >= MaxStepsPerFinding {
					break
				}
			}
			evRefs := []EvidenceRef{}
			for _, ev := range lf.Evidence {
				ev.Excerpt = san.inline(ev.Excerpt, MaxExcerptRunes)
				evRefs = append(evRefs, ev)
				if len(evRefs) >= MaxEvidencePerFinding {
					break
				}
			}
			var poc *POCRef
			if lf.POC != nil {
				cp := *lf.POC
				if strings.TrimSpace(cp.ID) == "" {
					cp.ID = cp.ArtifactID
				}
				cp.Title = san.inline(cp.Title, MaxTitleRunes)
				cp.Language = sanitizeInline(cp.Language, 60)
				cp.SHA256 = sanitizeInline(cp.SHA256, 128)
				cp.Trust = sanitizeInline(cp.Trust, 40)
				cp.Entrypoint = sanitizeInline(cp.Entrypoint, 120)
				cp.ReplayRequirement = ReplayRequirement
				// Legacy M5 POC refs are keyed by artifact/invocation ID. If
				// two case items reference the same artifact, derive a
				// deterministic unique ID so both grounded records remain
				// addressable without mutating the first finding's ref.
				if existing, exists := ledger.Doc.POCs[cp.ID]; exists && existing != cp {
					suffix := sanitizeInline(lf.ID, 80)
					if suffix == "" {
						suffix = "case"
					}
					cp.ID = cp.ID + ":" + suffix
				}
				poc = &cp
				// Ground every legacy PoC ref in Doc.POCs so the validator can
				// enforce exact ID/value equality; only verified legacy case
				// items may carry a main-section PoC reference without U1 lab
				// replays.
				ledger.Doc.POCs[cp.ID] = cp
				ledger.Doc.POCGated[lf.ID] = status == "verified"
			}
			assets := []string{}
			if a := san.inline(lf.AffectedAsset, MaxShortRunes); a != "" {
				assets = append(assets, a)
			}
			cves := []string{}
			for _, cit := range lf.CVERefs {
				if cit.CVEID != "" {
					cves = append(cves, strings.ToUpper(cit.CVEID))
				}
			}
			techs := []string{}
			for _, t := range lf.ATTACKTechniques {
				if techniquePattern.MatchString(strings.ToUpper(t)) {
					techs = append(techs, strings.ToUpper(t))
				}
			}
			verStatus := status
			if verStatus == "" {
				verStatus = lf.VerificationStatus
			}
			reason := ""
			if status != "verified" {
				if status == "rejected" {
					reason = "rejected"
				} else {
					reason = "unverified"
				}
			}
			df := DocumentFinding{
				ID: lf.ID, Canonical: false, SourceID: lf.ID, SourceKind: "case_item",
				Title: title, Severity: san.inline(lf.Severity, MaxShortRunes),
				Category: "", CWEIDs: []string{}, CVEIDs: stringSliceUniqueSorted(cves),
				ATTACKTechniques: stringSliceUniqueSorted(techs), AffectedAssets: stringSliceUniqueSorted(assets),
				Summary:            san.inline(lf.Summary, MaxSummaryRunes),
				Impact:             san.inline(lf.Impact, MaxImpactRunes),
				Remediation:        san.inline(lf.Remediation, MaxImpactRunes),
				Detection:          san.inline(lf.DetectionGuidance, MaxSummaryRunes),
				VerificationStatus: verStatus, Confidence: san.inline(lf.Confidence, MaxShortRunes),
				ProvenanceAgent: san.inline(lf.ProvenanceAgent, 80),
				ProvenanceNode:  san.inline(lf.ProvenanceNode, 120),
				Evidence:        evRefs, POC: poc, ReproductionSteps: steps,
				AppendixReason: reason,
			}
			docFindings = append(docFindings, df)
			ledger.Doc.FindingVerified[lf.ID] = status == "verified"
			if poc == nil {
				ledger.Doc.POCGated[lf.ID] = false
			}
		}
		return nil
	}
	if err := adaptLegacy(legacy.verified, "verified"); err != nil {
		return nil, nil, err
	}
	if err := adaptLegacy(legacy.unverified, "unverified"); err != nil {
		return nil, nil, err
	}
	if err := adaptLegacy(legacy.rejected, "rejected"); err != nil {
		return nil, nil, err
	}
	sort.SliceStable(docFindings, func(i, j int) bool { return docFindings[i].ID < docFindings[j].ID })
	for i := range docFindings {
		df := docFindings[i]
		// Store the immutable grounded copy (deep slices) for tamper detection.
		ledger.Doc.Findings[df.ID] = cloneDocumentFinding(df)
	}
	doc.Findings = docFindings

	// Actions (stored tool invocations/events) from legacy builder.
	for _, a := range legacy.exploits {
		doc.Actions = append(doc.Actions, sanitizeActionRecord(a, san))
	}
	sort.SliceStable(doc.Actions, func(i, j int) bool {
		if !doc.Actions[i].Timestamp.Equal(doc.Actions[j].Timestamp) {
			return doc.Actions[i].Timestamp.Before(doc.Actions[j].Timestamp)
		}
		if doc.Actions[i].InvocationID != doc.Actions[j].InvocationID {
			return doc.Actions[i].InvocationID < doc.Actions[j].InvocationID
		}
		return doc.Actions[i].EventSeq < doc.Actions[j].EventSeq
	})
	if len(doc.Actions) > MaxActionRecords {
		doc.Actions = doc.Actions[:MaxActionRecords]
	}

	// Attack steps and matrix from U1 attack_steps.
	var steps []domain.AttackStep
	if runID != "" {
		steps, err = deps.Store.ListAttackStepsByRun(ctx, runID)
	} else {
		steps, err = deps.Store.ListAttackStepsByEngagement(ctx, engagementID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("report: list attack steps: %w", err)
	}
	seenStep := map[string]bool{}
	for _, s := range steps {
		if seenStep[s.ID] {
			continue
		}
		seenStep[s.ID] = true
		tokens := parseEvidenceTokens(s.EvidenceRefJSON)
		evTokens := []string{}
		for _, tok := range tokens {
			if _, ok := ledger.Doc.Evidence[tok]; ok {
				evTokens = append(evTokens, tok)
			} else if ledger.Artifacts[tok] {
				evTokens = append(evTokens, tok)
			}
		}
		as := AttackStep{
			ID: s.ID, RunID: s.RunID, Timestamp: s.Timestamp,
			Tactic:        san.inline(s.Tactic, MaxShortRunes),
			TechniqueID:   strings.ToUpper(strings.TrimSpace(s.TechniqueID)),
			TechniqueName: san.inline(s.TechniqueName, MaxShortRunes),
			Platform:      san.inline(s.Platform, MaxShortRunes),
			Target:        san.inline(s.Target, MaxShortRunes),
			Outcome:       san.inline(s.Outcome, MaxShortRunes),
			EvidenceRef:   strings.Join(stringSliceUniqueSorted(evTokens), ","),
		}
		doc.AttackSteps = append(doc.AttackSteps, as)
		ledger.Doc.AttackSteps[as.ID] = as
	}
	sort.SliceStable(doc.AttackSteps, func(i, j int) bool {
		if !doc.AttackSteps[i].Timestamp.Equal(doc.AttackSteps[j].Timestamp) {
			return doc.AttackSteps[i].Timestamp.Before(doc.AttackSteps[j].Timestamp)
		}
		return doc.AttackSteps[i].ID < doc.AttackSteps[j].ID
	})
	doc.AttackMatrix = buildAttackMatrix(doc.AttackSteps, doc.Findings)

	// Persistence timeline: legacy marker records + U1 persistence_items +
	// persistence/evasion attack steps.
	for _, a := range legacy.persistence {
		doc.PersistenceTimeline = append(doc.PersistenceTimeline, sanitizeActionRecord(a, san))
	}
	var pItems []domain.PersistenceItem
	if runID != "" {
		pItems, err = deps.Store.ListPersistenceItemsByRun(ctx, runID)
	} else {
		pItems, err = deps.Store.ListPersistenceItemsByEngagement(ctx, engagementID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("report: list persistence items: %w", err)
	}
	for _, p := range pItems {
		ledger.Doc.Persistence[p.ID] = true
		ts := p.InstalledAt
		if ts.IsZero() {
			ts = p.CreatedAt
		}
		techs := []string{}
		if techniquePattern.MatchString(strings.ToUpper(p.TechniqueID)) {
			techs = []string{strings.ToUpper(p.TechniqueID)}
		}
		doc.PersistenceTimeline = append(doc.PersistenceTimeline, ActionRecord{
			RunID: p.RunID, Timestamp: ts, Kind: "persistence", Actor: "system",
			Status:            string(p.RollbackStatus),
			Summary:           san.inline(p.Description, PersistenceSummaryRuns),
			ATTACKTechniques:  techs,
			Cleanup:           san.inline(p.CleanupActionID, MaxShortRunes),
			DetectionGuidance: san.inline(p.DetectionGuidance, MaxSummaryRunes),
			SourceID:          "persistence:" + p.ID,
		})
	}
	for _, s := range doc.AttackSteps {
		if !kindMarker(s.Tactic) && !strings.Contains(strings.ToLower(s.Tactic+" "+s.TechniqueName), "persist") && !strings.Contains(strings.ToLower(s.Tactic+" "+s.TechniqueName), "evasion") {
			continue
		}
		status := "recorded"
		if s.Outcome != "" {
			status = s.Outcome
		}
		doc.PersistenceTimeline = append(doc.PersistenceTimeline, ActionRecord{
			RunID: s.RunID, Timestamp: s.Timestamp, Kind: "attack_step", Actor: "system",
			NodeID: "", ToolName: "", InvocationID: "", Status: status,
			Summary:          san.inline(s.TechniqueID+" "+s.TechniqueName+" "+s.Target, PersistenceSummaryRuns),
			ATTACKTechniques: []string{s.TechniqueID},
			AttackStepID:     s.ID,
		})
	}
	sort.SliceStable(doc.PersistenceTimeline, func(i, j int) bool {
		a, b := doc.PersistenceTimeline[i], doc.PersistenceTimeline[j]
		if !a.Timestamp.Equal(b.Timestamp) {
			return a.Timestamp.Before(b.Timestamp)
		}
		if a.SourceID != b.SourceID {
			return a.SourceID < b.SourceID
		}
		if a.AttackStepID != b.AttackStepID {
			return a.AttackStepID < b.AttackStepID
		}
		if a.InvocationID != b.InvocationID {
			return a.InvocationID < b.InvocationID
		}
		return a.EventSeq < b.EventSeq
	})
	if len(doc.PersistenceTimeline) > MaxPersistenceRecords {
		doc.PersistenceTimeline = doc.PersistenceTimeline[:MaxPersistenceRecords]
	}
	doc.PersistenceNotPerformed = len(doc.PersistenceTimeline) == 0 && len(pItems) == 0

	// Cleanup records from U1 cleanup_actions.
	var cleanup []domain.CleanupAction
	if runID != "" {
		cleanup, err = deps.Store.ListCleanupActionsByRun(ctx, runID)
	} else {
		cleanup, err = deps.Store.ListCleanupActionsByEngagement(ctx, engagementID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("report: list cleanup actions: %w", err)
	}
	for _, c := range cleanup {
		rec := CleanupRecord{
			ID: c.ID, Kind: string(c.Kind),
			TargetRef: san.inline(c.TargetRef, MaxShortRunes),
			Status:    string(c.Status), ResultArtifactID: c.ResultArtifactID,
			AttestationJSON: san.inline(c.AttestationJSON, MaxSummaryRunes),
			CreatedAt:       c.CreatedAt, UpdatedAt: c.UpdatedAt,
		}
		ledger.Doc.Cleanup[rec.ID] = rec
		doc.Cleanup = append(doc.Cleanup, rec)
	}
	sort.SliceStable(doc.Cleanup, func(i, j int) bool {
		if !doc.Cleanup[i].CreatedAt.Equal(doc.Cleanup[j].CreatedAt) {
			return doc.Cleanup[i].CreatedAt.Before(doc.Cleanup[j].CreatedAt)
		}
		return doc.Cleanup[i].ID < doc.Cleanup[j].ID
	})

	// Indicators only from stored evidence provenance metadata or attack steps.
	indSeen := map[string]bool{}
	addIndicator := func(ind Indicator) {
		if len(doc.Indicators) >= 200 || ind.Value == "" {
			return
		}
		key := ind.Type + "\x00" + ind.Value + "\x00" + ind.SourceEvidenceID
		if indSeen[key] {
			return
		}
		indSeen[key] = true
		doc.Indicators = append(doc.Indicators, ind)
		ledger.Doc.Indicators[key] = true
	}
	sortedEvidence := make([]domain.Evidence, 0, len(evidenceByFinding))
	seenEv := map[string]bool{}
	for _, list := range evidenceByFinding {
		for _, ev := range list {
			if !seenEv[ev.ID] {
				seenEv[ev.ID] = true
				sortedEvidence = append(sortedEvidence, ev)
			}
		}
	}
	sort.SliceStable(sortedEvidence, func(i, j int) bool { return sortedEvidence[i].ID < sortedEvidence[j].ID })
	for _, ev := range sortedEvidence {
		prov := parseJSONMap(ev.ProvenanceJSON)
		if len(prov) == 0 {
			continue
		}
		if raw, ok := mapAny(prov, "indicators"); ok {
			switch t := raw.(type) {
			case []any:
				for _, e := range t {
					switch item := e.(type) {
					case string:
						val := san.inline(item, MaxShortRunes)
						typ := guessIndicatorType(val)
						addIndicator(Indicator{Type: typ, Value: val, SourceEvidenceID: ev.ID, Confidence: "stored"})
					case map[string]any:
						val := san.inline(mapString(item, "value"), MaxShortRunes)
						typ := san.inline(mapString(item, "type"), 40)
						if typ == "" {
							typ = guessIndicatorType(val)
						}
						conf := san.inline(mapString(item, "confidence"), 40)
						addIndicator(Indicator{Type: typ, Value: val, SourceEvidenceID: ev.ID, Confidence: conf})
					}
				}
			}
		}
		for _, spec := range []struct {
			keys []string
			typ  string
		}{
			{[]string{"domain", "host", "hostname"}, "domain"},
			{[]string{"ip"}, "ip"},
			{[]string{"url"}, "url"},
			{[]string{"hash", "sha256"}, "hash"},
			{[]string{"user_agent"}, "user_agent"},
		} {
			if v := mapString(prov, spec.keys...); v != "" {
				val := san.inline(v, MaxShortRunes)
				addIndicator(Indicator{Type: spec.typ, Value: val, SourceEvidenceID: ev.ID, Confidence: "stored"})
			}
		}
	}
	for _, s := range doc.AttackSteps {
		if s.Target == "" {
			continue
		}
		addIndicator(Indicator{Type: "target", Value: s.Target, SourceEvidenceID: s.ID, Confidence: "stored"})
	}

	// Merge canonical CVE citations into appendix references.
	refSeen := map[string]bool{}
	mergedRefs := []Citation{}
	for _, c := range doc.Appendix.References {
		if c.ID == "" || refSeen[c.ID] {
			continue
		}
		if u, ok := safeHTTPURL(c.URL); ok {
			c.URL = u
		}
		c.Title = san.inline(c.Title, MaxTitleRunes)
		c.LicenseNote = san.inline(c.LicenseNote, MaxShortRunes)
		refSeen[c.ID] = true
		mergedRefs = append(mergedRefs, c)
		ledger.addCitation(c)
	}
	cveList := make([]string, 0, len(allCVEIDs))
	for cve := range allCVEIDs {
		cveList = append(cveList, cve)
	}
	sort.Strings(cveList)
	for _, cve := range cveList {
		cits, err := buildCVECitations(ctx, deps.Store, cve)
		if err != nil {
			return nil, nil, fmt.Errorf("report: load citations: %w", err)
		}
		for _, c := range cits {
			if refSeen[c.ID] {
				continue
			}
			c.Title = san.inline(c.Title, MaxTitleRunes)
			c.LicenseNote = san.inline(c.LicenseNote, MaxShortRunes)
			refSeen[c.ID] = true
			mergedRefs = append(mergedRefs, c)
			ledger.addCitation(c)
		}
	}
	sort.SliceStable(mergedRefs, func(i, j int) bool { return mergedRefs[i].ID < mergedRefs[j].ID })
	if len(mergedRefs) > MaxCitations {
		mergedRefs = mergedRefs[:MaxCitations]
		ledger.URLs = map[string]bool{}
		for _, c := range mergedRefs {
			if c.URL != "" {
				ledger.URLs[c.URL] = true
			}
		}
	}
	doc.Appendix.References = mergedRefs
	for _, c := range doc.Appendix.References {
		if c.URL != "" {
			ledger.Doc.URLs[c.URL] = true
		}
	}

	// Redact legacy graph labels defensively.
	doc.Graph = redactGraphSection(doc.Graph, san)

	doc.Warnings = warnings
	if doc.Warnings == nil {
		doc.Warnings = []string{}
	}
	if opts.Profile == domain.ReportProfilePartnerRedteam && opts.Exempt == nil {
		return nil, nil, ErrFlagExemptorRequired
	}
	if opts.PartnerSource != nil && opts.Profile == domain.ReportProfilePartnerRedteam {
		sec, perr := opts.PartnerSource.PartnerSection(ctx, engagementID, runID)
		if perr != nil {
			return nil, nil, perr
		}
		doc.Partner = &sec
		if opts.Exempt != nil {
			redactPartnerSection(doc.Partner, opts.Exempt.RedactExcept)
		}
	}
	if opts.M12Source != nil {
		sec, merr := opts.M12Source.M12Section(ctx, engagementID, runID)
		if merr != nil {
			return nil, nil, merr
		}
		doc.M12 = &sec
	}
	if opts.Profile == domain.ReportProfilePartnerRedteam {
		doc.exempt = opts.Exempt
	}
	hash, err := doc.ComputeInputHash()
	if err != nil {
		return nil, nil, err
	}
	doc.InputHash = hash
	doc.ground = ledger
	doc.redactor = red

	// Final fail-closed redaction scan on every serialized field: vault exact
	// secrets, header/API-key/password patterns and (by default) PII.
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, fmt.Errorf("report: encode document: %w", err)
	}
	if opts.Profile == domain.ReportProfilePartnerRedteam {
		if opts.Exempt.RedactExcept(string(raw)) != string(raw) {
			return nil, nil, ErrRedactionLeak
		}
		return doc, ledger, nil
	}
	if red.RedactString(string(raw)) != string(raw) {
		return nil, nil, ErrRedactionLeak
	}
	finalSan, err := poc.Sanitize(raw, red, poc.SanitizeOptions{RedactPII: !opts.IncludePII})
	if err != nil || string(finalSan.Data) != string(raw) {
		return nil, nil, ErrRedactionLeak
	}
	return doc, ledger, nil
}

// normalizeReportFindingTitle mirrors the engine finding promotion key:
// lowercase, strip trailing parenthetical qualifiers such as "(CONFIRMED)" or
// "(independently reproduced ...)", collapse whitespace and trim punctuation.
func normalizeReportFindingTitle(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	for {
		s = strings.TrimSpace(s)
		idx := strings.LastIndex(s, " (")
		if idx <= 0 || !strings.HasSuffix(s, ")") {
			break
		}
		s = strings.TrimSpace(s[:idx])
	}
	for _, marker := range []string{" (independently ", " (confirmed", " (verified"} {
		if idx := strings.LastIndex(s, marker); idx > 0 {
			s = strings.TrimSpace(s[:idx])
		}
	}
	s = strings.Join(strings.Fields(s), " ")
	return strings.Trim(s, " .:-–—")
}

func parseEvidenceTokens(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" || raw == "null" {
		return []string{}
	}
	var arr []any
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return []string{}
	}
	out := []string{}
	for _, e := range arr {
		switch t := e.(type) {
		case string:
			if v := strings.TrimSpace(t); v != "" {
				out = append(out, v)
			}
		case map[string]any:
			id := mapString(t, "evidence_id", "id", "artifact_id")
			if id != "" {
				out = append(out, id)
			}
		}
	}
	return stringSliceUniqueSorted(out)
}

func guessIndicatorType(v string) string {
	lower := strings.ToLower(v)
	switch {
	case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
		return "url"
	case strings.Count(v, ".") == 3 && !strings.ContainsAny(v, " /:"):
		return "ip"
	case strings.Contains(v, "."):
		return "domain"
	default:
		return "other"
	}
}

func sanitizeActionRecord(a ActionRecord, san reportSanitizer) ActionRecord {
	out := a
	out.Kind = san.inline(a.Kind, 120)
	out.Actor = san.inline(a.Actor, 60)
	out.NodeID = san.inline(a.NodeID, 120)
	out.ToolName = san.inline(a.ToolName, MaxShortRunes)
	out.Status = san.inline(a.Status, 60)
	out.Summary = san.inline(a.Summary, ToolSummaryRunes)
	out.Cleanup = san.inline(a.Cleanup, PersistenceSummaryRuns)
	out.DetectionGuidance = san.inline(a.DetectionGuidance, MaxSummaryRunes)
	out.ArtifactIDs = append([]string{}, a.ArtifactIDs...)
	techs := make([]string, 0, len(a.ATTACKTechniques))
	for _, t := range a.ATTACKTechniques {
		if techniquePattern.MatchString(strings.ToUpper(t)) {
			techs = append(techs, strings.ToUpper(t))
		}
	}
	out.ATTACKTechniques = stringSliceUniqueSorted(techs)
	if out.ArtifactIDs == nil {
		out.ArtifactIDs = []string{}
	}
	return out
}

func redactGraphSection(g GraphSection, san reportSanitizer) GraphSection {
	out := g
	out.Nodes = make([]GraphNode, len(g.Nodes))
	for i, n := range g.Nodes {
		n.ID = san.inline(n.ID, GraphIDRunes)
		n.Type = san.inline(n.Type, 40)
		n.AgentRole = san.inline(n.AgentRole, 60)
		n.Status = san.inline(n.Status, 40)
		n.Title = san.inline(n.Title, GraphTitleRunes)
		out.Nodes[i] = n
	}
	out.Edges = make([]GraphEdge, len(g.Edges))
	for i, e := range g.Edges {
		e.From = san.inline(e.From, GraphIDRunes)
		e.To = san.inline(e.To, GraphIDRunes)
		e.Kind = san.inline(e.Kind, 40)
		out.Edges[i] = e
	}
	out.Mermaid = san.multiline(g.Mermaid, 20000)
	return out
}

func buildAttackMatrix(steps []AttackStep, findings []DocumentFinding) AttackMatrix {
	tacticSet := map[string]bool{}
	byTech := map[string]*TechniqueCoverage{}
	for _, s := range steps {
		if tactic := s.Tactic; tactic != "" {
			tacticSet[tactic] = true
		}
		if !techniquePattern.MatchString(s.TechniqueID) {
			continue
		}
		tc := byTech[s.TechniqueID]
		if tc == nil {
			tc = &TechniqueCoverage{TechniqueID: s.TechniqueID, TechniqueName: s.TechniqueName}
			byTech[s.TechniqueID] = tc
		}
		if tc.TechniqueName == "" && s.TechniqueName != "" {
			tc.TechniqueName = s.TechniqueName
		}
		if s.Tactic != "" {
			tc.Tactics = append(tc.Tactics, s.Tactic)
		}
		tc.Steps++
		if s.Outcome != "" {
			if tc.Outcome == "" || strings.EqualFold(s.Outcome, "success") {
				tc.Outcome = s.Outcome
			}
		}
		for _, id := range strings.Split(s.EvidenceRef, ",") {
			if id = strings.TrimSpace(id); id != "" {
				tc.EvidenceIDs = append(tc.EvidenceIDs, id)
			}
		}
	}
	for _, f := range findings {
		for _, t := range f.ATTACKTechniques {
			if !techniquePattern.MatchString(t) {
				continue
			}
			tc := byTech[t]
			if tc == nil {
				tc = &TechniqueCoverage{TechniqueID: t, TechniqueName: t}
				byTech[t] = tc
			}
			if tc.Outcome == "" {
				tc.Outcome = "reported"
			}
		}
	}
	techs := make([]TechniqueCoverage, 0, len(byTech))
	for _, tc := range byTech {
		tc.Tactics = stringSliceUniqueSorted(tc.Tactics)
		tc.EvidenceIDs = stringSliceUniqueSorted(tc.EvidenceIDs)
		if tc.TechniqueName == "" {
			tc.TechniqueName = tc.TechniqueID
		}
		techs = append(techs, *tc)
	}
	sort.SliceStable(techs, func(i, j int) bool { return techs[i].TechniqueID < techs[j].TechniqueID })
	tactics := make([]string, 0, len(tacticSet))
	for t := range tacticSet {
		tactics = append(tactics, t)
	}
	sort.Strings(tactics)
	return AttackMatrix{Tactics: tactics, Techniques: techs}
}

func cloneDocumentFinding(f DocumentFinding) DocumentFinding {
	out := f
	out.CWEIDs = append([]string{}, f.CWEIDs...)
	out.CVEIDs = append([]string{}, f.CVEIDs...)
	out.ATTACKTechniques = append([]string{}, f.ATTACKTechniques...)
	out.AffectedAssets = append([]string{}, f.AffectedAssets...)
	out.ReproductionSteps = append([]string{}, f.ReproductionSteps...)
	out.Evidence = append([]EvidenceRef{}, f.Evidence...)
	if f.POC != nil {
		cp := *f.POC
		out.POC = &cp
	}
	if f.Verification != nil {
		cp := *f.Verification
		if f.Verification.VerifiedAt != nil {
			ts := *f.Verification.VerifiedAt
			cp.VerifiedAt = &ts
		}
		out.Verification = &cp
	}
	if f.CVSSScore != nil {
		v := *f.CVSSScore
		out.CVSSScore = &v
	}
	return out
}

// ComputeInputHash hashes the canonical JSON of the Document excluding
// GeneratedAt, InputHash and Warnings.
func (d *Document) ComputeInputHash() (string, error) {
	if d == nil {
		return "", errors.New("report: document is nil")
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return "", fmt.Errorf("report: encode document: %w", err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return "", fmt.Errorf("report: decode document: %w", err)
	}
	delete(m, "generated_at")
	delete(m, "input_hash")
	delete(m, "warnings")
	canonical, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("report: canonical document: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}
