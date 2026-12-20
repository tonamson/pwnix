package cveauto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"sort"
	"strings"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/attackkb"
	"pwnix/internal/domain"
)

// GatePolicyVersion identifies the deterministic verification gate policy
// snapshot recorded on every verification row.
const GatePolicyVersion = "cve_verify_gate_v1"

// GateConfig is the bounded, snapshotted policy applied after the verifier
// returns. GateConfigFromSettings derives it from validated settings.
type GateConfig struct {
	MinVerifierConfidence float64                           `json:"min_verifier_confidence"`
	MinVerifierScore      float64                           `json:"min_verifier_score"`
	MaxUnsupportedClaims  int                               `json:"max_unsupported_claims"`
	MaxContradictions     int                               `json:"max_contradictions"`
	RequiredIndependence  domain.VerifierIndependencePolicy `json:"verifier_independence_required"`
	AutoPromote           bool                              `json:"auto_promote"`
}

// GateConfigFromSettings snapshots the settings that affect gate decisions.
func GateConfigFromSettings(st domain.AutoVerifySettings) GateConfig {
	st = domain.NormalizeAutoVerifySettings(st)
	return GateConfig{
		MinVerifierConfidence: st.MinVerifierConfidence,
		MinVerifierScore:      st.MinVerifierScore,
		MaxUnsupportedClaims:  st.MaxUnsupportedClaims,
		MaxContradictions:     st.MaxContradictions,
		RequiredIndependence:  st.VerifierIndependenceRequired,
		AutoPromote:           st.AutoPromote,
	}
}

type gateConfigHashPayload struct {
	PolicyVersion         string                            `json:"policy_version"`
	MinVerifierConfidence float64                           `json:"min_verifier_confidence"`
	MinVerifierScore      float64                           `json:"min_verifier_score"`
	MaxUnsupportedClaims  int                               `json:"max_unsupported_claims"`
	MaxContradictions     int                               `json:"max_contradictions"`
	RequiredIndependence  domain.VerifierIndependencePolicy `json:"verifier_independence_required"`
	AutoPromote           bool                              `json:"auto_promote"`
}

// GateConfigHash returns the lowercase SHA-256 hex digest of the canonical
// gate config snapshot. Any threshold, policy or auto-promote change alters it.
func GateConfigHash(cfg GateConfig) string {
	raw, err := json.Marshal(gateConfigHashPayload{
		PolicyVersion:         GatePolicyVersion,
		MinVerifierConfidence: cfg.MinVerifierConfidence,
		MinVerifierScore:      cfg.MinVerifierScore,
		MaxUnsupportedClaims:  cfg.MaxUnsupportedClaims,
		MaxContradictions:     cfg.MaxContradictions,
		RequiredIndependence:  cfg.RequiredIndependence,
		AutoPromote:           cfg.AutoPromote,
	})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (cfg GateConfig) validate() error {
	if math.IsNaN(cfg.MinVerifierConfidence) || math.IsInf(cfg.MinVerifierConfidence, 0) ||
		cfg.MinVerifierConfidence < 0 || cfg.MinVerifierConfidence > 1 {
		return errors.New("min_verifier_confidence must be between 0 and 1")
	}
	if math.IsNaN(cfg.MinVerifierScore) || math.IsInf(cfg.MinVerifierScore, 0) ||
		cfg.MinVerifierScore < 0 || cfg.MinVerifierScore > 1 {
		return errors.New("min_verifier_score must be between 0 and 1")
	}
	if cfg.MaxUnsupportedClaims < 0 || cfg.MaxUnsupportedClaims > 20 {
		return errors.New("max_unsupported_claims must be between 0 and 20")
	}
	if cfg.MaxContradictions < 0 || cfg.MaxContradictions > 20 {
		return errors.New("max_contradictions must be between 0 and 20")
	}
	if !cfg.RequiredIndependence.Valid() {
		return errors.New("verifier_independence_required is invalid")
	}
	return nil
}

// GateInput is the complete, read-only input to the deterministic gate. Every
// field is already persisted/validated state; the gate performs no I/O.
type GateInput struct {
	CVEID            string
	Doc              domain.DistillDoc
	Ideas            []domain.AttackIdea
	ResearchRun      domain.ResearchRun
	Evidence         []domain.AutoEvidence
	ResearchClaims   []agents.ResearchClaim
	Verification     agents.VerificationOutput
	Independence     domain.VerifierIndependence
	TechniqueCatalog []agents.DistillerTechnique
	ProbeTools       []string
	Config           GateConfig
	Now              time.Time
}

// GateResult is the deterministic gate decision plus stable reason codes,
// counts and score. Warnings are structured row/API warnings; event emitters
// must use only WarningCodes/WarningCount.
type GateResult struct {
	Passed             bool
	Reasons            []string
	WarningCodes       []string
	Warnings           []domain.AutoWarning
	VerifierConfidence float64
	Score              float64
	ClaimsTotal        int
	ClaimsSupported    int
	ClaimsUnsupported  int
	ClaimsContradicted int
	ClaimsUnclear      int
	GateConfigHash     string
}

type gateEvidenceIndex struct {
	byID  map[string]domain.AutoEvidence
	byURL map[string][]domain.AutoEvidence
}

func gateNormalizeURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 2048 || strings.ContainsAny(s, " \t\r\n") {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return "", false
	}
	if (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) && u.Host == "" {
		return "", false
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Host != "" {
		u.Host = strings.ToLower(u.Host)
	}
	if u.Path != "" {
		u.Path = strings.TrimSuffix(u.Path, "/")
	}
	if u.RawPath != "" {
		u.RawPath = strings.TrimSuffix(u.RawPath, "/")
	}
	return u.String(), true
}

func gateBuildEvidenceIndex(rows []domain.AutoEvidence) gateEvidenceIndex {
	idx := gateEvidenceIndex{
		byID:  make(map[string]domain.AutoEvidence, len(rows)),
		byURL: make(map[string][]domain.AutoEvidence, len(rows)),
	}
	for _, row := range rows {
		if id := strings.TrimSpace(row.ID); id != "" {
			idx.byID[id] = row
		}
		if norm, ok := gateNormalizeURL(row.URL); ok {
			idx.byURL[norm] = append(idx.byURL[norm], row)
		}
	}
	return idx
}

func gateCitationMatches(c agents.DistillerCitation, idx gateEvidenceIndex, requireTriple bool) ([]domain.AutoEvidence, bool) {
	norm, ok := gateNormalizeURL(c.URL)
	if !ok {
		return nil, false
	}
	artifactID := strings.TrimSpace(c.ArtifactID)
	sha := strings.ToLower(strings.TrimSpace(c.SHA256))
	if requireTriple && (artifactID == "" || sha == "") {
		return nil, false
	}
	candidates := idx.byURL[norm]
	if len(candidates) == 0 {
		return nil, false
	}
	matched := make([]domain.AutoEvidence, 0, len(candidates))
	for _, row := range candidates {
		if artifactID != "" && row.ArtifactID != artifactID {
			continue
		}
		if sha != "" && row.TextSHA256 != sha {
			continue
		}
		matched = append(matched, row)
	}
	if len(matched) == 0 {
		return nil, false
	}
	return matched, true
}

func gateEvidenceFresh(row domain.AutoEvidence, now time.Time) bool {
	if row.Stale || row.ExpiresAt.IsZero() {
		return false
	}
	return now.Before(row.ExpiresAt)
}

func gateSortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// EvaluateGate applies the deterministic, no-I/O hard invariants and
// configurable thresholds. It returns an error only for invalid input/config;
// policy failures are reported as stable reason codes in GateResult.Reasons.
func EvaluateGate(in GateInput) (GateResult, error) {
	res := GateResult{
		Reasons:        []string{},
		WarningCodes:   []string{},
		Warnings:       []domain.AutoWarning{},
		GateConfigHash: GateConfigHash(in.Config),
	}
	if err := in.Config.validate(); err != nil {
		res.Reasons = []string{"gate_config_invalid"}
		return res, fmt.Errorf("cveauto: invalid gate config: %w", err)
	}
	if in.Now.IsZero() {
		return res, errors.New("cveauto: gate input now is required")
	}
	if strings.TrimSpace(in.Doc.ID) == "" || strings.TrimSpace(in.Doc.CVEID) == "" {
		return res, errors.New("cveauto: gate input document is required")
	}
	cveID := strings.ToUpper(strings.TrimSpace(in.CVEID))
	if cveID == "" {
		return res, errors.New("cveauto: gate input cve_id is required")
	}
	if !cveIDPattern.MatchString(cveID) {
		return res, errors.New("cveauto: gate input cve_id is invalid")
	}

	reasonSet := map[string]bool{}
	addReason := func(code string) {
		if code != "" {
			reasonSet[code] = true
		}
	}
	cited := map[string]bool{}
	citeRows := func(rows []domain.AutoEvidence) {
		for _, row := range rows {
			if id := strings.TrimSpace(row.ID); id != "" {
				cited[id] = true
			}
		}
	}

	doc := in.Doc
	ideas := in.Ideas
	if len(ideas) == 0 {
		ideas = doc.Ideas
	}

	// Document invariants.
	if !strings.EqualFold(doc.CVEID, cveID) ||
		doc.Status != domain.DistillStatusReady ||
		doc.EffectiveTrust() != domain.KnowledgeTrustDerived ||
		doc.EffectiveVerifiedBy() != domain.VerifiedByNone {
		addReason("doc_hash_mismatch")
	}
	if !isLowerHexSHA256(doc.ContentHash) || !isLowerHexSHA256(doc.SourceHash) {
		addReason("doc_hash_mismatch")
	} else if docJSON := strings.TrimSpace(doc.DocJSON); docJSON != "" && docJSON != "{}" {
		// Full document snapshots produced by research publishing must match
		// the canonical content hash. Minimal/no-snapshot fixtures are still
		// bound through the research run and verifier hash checks below.
		var out agents.DistillerOutput
		if err := json.Unmarshal([]byte(docJSON), &out); err == nil &&
			strings.TrimSpace(out.CVEID) != "" && strings.TrimSpace(out.Title) != "" {
			if recomputed := attackkb.ContentHashForDoc(doc); recomputed == "" || recomputed != doc.ContentHash {
				addReason("doc_hash_mismatch")
			}
		}
	}
	for _, idea := range ideas {
		if idea.DocID != "" && idea.DocID != doc.ID {
			addReason("doc_hash_mismatch")
		}
		if idea.CVEID != "" && !strings.EqualFold(idea.CVEID, cveID) {
			addReason("doc_hash_mismatch")
		}
	}

	// Research run binding invariants.
	run := in.ResearchRun
	if strings.TrimSpace(run.ID) == "" ||
		run.Status != domain.ResearchRunCompleted ||
		!strings.EqualFold(run.CVEID, cveID) ||
		run.DocID != doc.ID ||
		run.DocVersion != doc.Version ||
		run.DocContentHash != doc.ContentHash ||
		!isLowerHexSHA256(run.EvidenceManifestHash) ||
		run.EvidenceManifestHash != doc.SourceHash {
		addReason("doc_hash_mismatch")
	}

	// Evidence row integrity and warnings.
	idx := gateBuildEvidenceIndex(in.Evidence)
	seenEvidenceID := map[string]bool{}
	gateWarnings := []domain.AutoWarning{}
	for _, row := range in.Evidence {
		id := strings.TrimSpace(row.ID)
		if id == "" || seenEvidenceID[id] {
			addReason("evidence_missing")
			continue
		}
		seenEvidenceID[id] = true
		if row.CVEID != cveID || row.Validate() != nil {
			addReason("evidence_missing")
			continue
		}
		if row.ArtifactID == "" || !isLowerHexSHA256(row.RawSHA256) || !isLowerHexSHA256(row.TextSHA256) {
			addReason("evidence_missing")
		}
		for _, w := range parseWarnings(row.WarningsJSON) {
			gateWarnings = appendWarnUnique(gateWarnings, w)
		}
	}
	if len(in.Evidence) == 0 {
		addReason("evidence_missing")
	}
	if strings.TrimSpace(run.EvidenceIDsJSON) != "" {
		var ids []string
		if err := json.Unmarshal([]byte(run.EvidenceIDsJSON), &ids); err != nil {
			addReason("evidence_missing")
		} else {
			for _, rawID := range ids {
				id := strings.TrimSpace(rawID)
				if id == "" {
					addReason("evidence_missing")
					continue
				}
				if _, ok := idx.byID[id]; !ok {
					addReason("evidence_missing")
				}
			}
		}
	}

	// Verification output schema/hash bindings.
	ver := in.Verification
	if sv := strings.TrimSpace(ver.SchemaVersion); sv != "" && sv != agents.CVEVerifySchemaVersion {
		addReason("verifier_verdict_not_verified")
	}
	if !strings.EqualFold(strings.TrimSpace(ver.CVEID), cveID) ||
		strings.TrimSpace(ver.DocContentHash) != doc.ContentHash ||
		strings.TrimSpace(ver.EvidenceManifestHash) != run.EvidenceManifestHash {
		addReason("doc_hash_mismatch")
	}
	modelVerdict := strings.ToLower(strings.TrimSpace(ver.Verdict))
	if modelVerdict != "verified" {
		addReason("verifier_verdict_not_verified")
	}

	confidence := ver.Confidence
	confidenceValid := !math.IsNaN(confidence) && !math.IsInf(confidence, 0) && confidence >= 0 && confidence <= 1
	if !confidenceValid {
		addReason("verifier_confidence_below_threshold")
		res.VerifierConfidence = 0
	} else {
		res.VerifierConfidence = confidence
		if confidence < in.Config.MinVerifierConfidence {
			addReason("verifier_confidence_below_threshold")
		}
	}
	if len(ver.Hallucinations) > 0 {
		addReason("hallucination_reported")
	}
	if len(ver.CitationErrors) > 0 {
		addReason("citation_not_in_evidence")
	}
	if len(ver.CatalogErrors) > 0 {
		addReason("catalog_mismatch")
	}
	if len(ver.Contradictions) > 0 {
		addReason("contradictions_exceeded")
	}

	// Research references and ideas citations must be subsets of fetched evidence.
	if raw := strings.TrimSpace(doc.ReferencesJSON); raw != "" && raw != "[]" {
		var refs []agents.DistillerReference
		if err := json.Unmarshal([]byte(raw), &refs); err != nil {
			addReason("citation_not_in_evidence")
		} else {
			for _, ref := range refs {
				if strings.TrimSpace(ref.URL) == "" || strings.TrimSpace(ref.Title) == "" {
					addReason("citation_not_in_evidence")
					continue
				}
				c := agents.DistillerCitation{Title: ref.Title, URL: ref.URL, ArtifactID: ref.ArtifactID, SHA256: ref.SHA256}
				matched, ok := gateCitationMatches(c, idx, false)
				if !ok {
					addReason("citation_not_in_evidence")
					continue
				}
				citeRows(matched)
			}
		}
	}

	// Catalog and idea citation invariants.
	techniqueSet := map[string]bool{}
	for _, tech := range in.TechniqueCatalog {
		if id := strings.TrimSpace(tech.ID); id != "" {
			techniqueSet[id] = true
		}
	}
	probeSet := map[string]bool{}
	for _, tool := range in.ProbeTools {
		if name := strings.TrimSpace(tool); name != "" {
			probeSet[name] = true
		}
	}
	for _, idea := range ideas {
		if raw := strings.TrimSpace(idea.CitationsJSON); raw != "" && raw != "[]" {
			var citations []agents.DistillerCitation
			if err := json.Unmarshal([]byte(raw), &citations); err != nil {
				addReason("citation_not_in_evidence")
			} else {
				for _, c := range citations {
					if strings.TrimSpace(c.URL) == "" || strings.TrimSpace(c.Title) == "" {
						addReason("citation_not_in_evidence")
						continue
					}
					matched, ok := gateCitationMatches(c, idx, false)
					if !ok {
						addReason("citation_not_in_evidence")
						continue
					}
					citeRows(matched)
				}
			}
		}
		if raw := strings.TrimSpace(idea.AttackTechniqueIDsJSON); raw != "" && raw != "[]" {
			var ids []string
			if err := json.Unmarshal([]byte(raw), &ids); err != nil {
				addReason("catalog_mismatch")
			} else {
				for _, rawID := range ids {
					id := strings.TrimSpace(rawID)
					if id == "" || !techniqueSet[id] {
						addReason("catalog_mismatch")
					}
				}
			}
		}
		if raw := strings.TrimSpace(idea.ToolsJSON); raw != "" && raw != "[]" {
			var tools []string
			if err := json.Unmarshal([]byte(raw), &tools); err != nil {
				addReason("catalog_mismatch")
			} else {
				for _, rawTool := range tools {
					tool := strings.TrimSpace(rawTool)
					if tool == "" || !probeSet[tool] {
						addReason("catalog_mismatch")
					}
				}
			}
		}
		if raw := strings.TrimSpace(idea.SuggestedProbesJSON); raw != "" && raw != "[]" {
			var probes []agents.DistillerProbe
			if err := json.Unmarshal([]byte(raw), &probes); err != nil {
				addReason("catalog_mismatch")
			} else {
				for _, probe := range probes {
					tool := strings.TrimSpace(probe.Tool)
					if tool == "" || !probeSet[tool] {
						addReason("catalog_mismatch")
					}
				}
			}
		}
	}

	// Research claims must be grounded in the fetched evidence.
	researchByID := map[string]agents.ResearchClaim{}
	for _, claim := range in.ResearchClaims {
		id := strings.TrimSpace(claim.ClaimID)
		if id == "" {
			addReason("claim_missing")
			continue
		}
		if _, dup := researchByID[id]; dup {
			addReason("claim_duplicate")
		}
		researchByID[id] = claim
		if len(claim.EvidenceIDs) == 0 {
			addReason("evidence_missing")
		}
		for _, rawID := range claim.EvidenceIDs {
			evidenceID := strings.TrimSpace(rawID)
			if evidenceID == "" {
				addReason("evidence_missing")
				continue
			}
			if _, ok := idx.byID[evidenceID]; !ok {
				addReason("evidence_missing")
				continue
			}
			cited[evidenceID] = true
		}
		if len(claim.Citations) == 0 {
			addReason("citation_not_in_evidence")
		}
		for _, c := range claim.Citations {
			if strings.TrimSpace(c.URL) == "" || strings.TrimSpace(c.Title) == "" {
				addReason("citation_not_in_evidence")
				continue
			}
			matched, ok := gateCitationMatches(c, idx, true)
			if !ok {
				addReason("citation_not_in_evidence")
				continue
			}
			citeRows(matched)
		}
	}
	if len(in.ResearchClaims) == 0 {
		addReason("claim_missing")
	}

	// Verification claims: exactly one verdict per research claim, no unknown
	// IDs, valid citation triples and no unsupported/contradicted/unclear claims.
	seenVerdicts := map[string]bool{}
	for _, claim := range ver.Claims {
		id := strings.TrimSpace(claim.ClaimID)
		if id == "" {
			addReason("claim_missing")
			continue
		}
		if seenVerdicts[id] {
			addReason("claim_duplicate")
		}
		seenVerdicts[id] = true
		if _, ok := researchByID[id]; !ok {
			addReason("claim_missing")
		}
		for _, rawID := range claim.EvidenceIDs {
			evidenceID := strings.TrimSpace(rawID)
			if evidenceID == "" {
				addReason("citation_not_in_evidence")
				continue
			}
			if _, ok := idx.byID[evidenceID]; !ok {
				addReason("citation_not_in_evidence")
				continue
			}
			cited[evidenceID] = true
		}
		validCitations := 0
		for _, c := range claim.Citations {
			if strings.TrimSpace(c.URL) == "" || strings.TrimSpace(c.Title) == "" {
				addReason("citation_not_in_evidence")
				continue
			}
			matched, ok := gateCitationMatches(c, idx, true)
			if !ok {
				addReason("citation_not_in_evidence")
				continue
			}
			validCitations++
			citeRows(matched)
		}
		verdict := strings.ToLower(strings.TrimSpace(claim.Verdict))
		switch verdict {
		case "supported":
			res.ClaimsSupported++
			if validCitations == 0 {
				addReason("claim_unsupported")
			}
		case "unsupported":
			res.ClaimsUnsupported++
			addReason("claim_unsupported")
		case "contradicted":
			res.ClaimsContradicted++
			addReason("claim_contradicted")
		case "unclear":
			res.ClaimsUnclear++
			addReason("claim_unclear")
		default:
			res.ClaimsUnsupported++
			addReason("claim_unsupported")
		}
	}
	for id := range researchByID {
		if !seenVerdicts[id] {
			addReason("claim_missing")
		}
	}
	res.ClaimsTotal = len(in.ResearchClaims)
	if res.ClaimsTotal == 0 {
		res.ClaimsTotal = len(ver.Claims)
	}
	denom := res.ClaimsTotal
	if denom < 1 {
		denom = 1
	}
	score := float64(res.ClaimsSupported) / float64(denom)
	if score > 1 {
		score = 1
	}
	if score < 0 {
		score = 0
	}
	res.Score = math.Round(score*10000) / 10000
	if res.Score < in.Config.MinVerifierScore {
		addReason("verifier_score_below_threshold")
	}
	if res.ClaimsUnsupported > in.Config.MaxUnsupportedClaims {
		addReason("unsupported_claims_exceeded")
	}
	if res.ClaimsContradicted+len(ver.Contradictions) > in.Config.MaxContradictions {
		addReason("contradictions_exceeded")
	}

	// Every cited evidence row must be fresh (non-stale, non-expired) and at
	// least one fresh primary source must be present.
	for id := range cited {
		row, ok := idx.byID[id]
		if !ok {
			addReason("evidence_missing")
			continue
		}
		if !gateEvidenceFresh(row, in.Now) {
			addReason("evidence_stale")
		}
	}
	freshPrimary := false
	for _, row := range in.Evidence {
		policy, ok := SourcePolicyFor(row.SourceKey)
		if ok && policy.Primary && gateEvidenceFresh(row, in.Now) {
			freshPrimary = true
			break
		}
	}
	if !freshPrimary {
		addReason("primary_source_missing")
	}

	// Independence policy.
	if !in.Independence.Valid() || !in.Independence.Satisfies(in.Config.RequiredIndependence) {
		addReason("independence_policy_unsatisfied")
	}

	gateWarnings = normalizeResearchWarnings(gateWarnings)
	res.Warnings = gateWarnings
	res.WarningCodes = domain.WarningCodes(gateWarnings)
	if res.WarningCodes == nil {
		res.WarningCodes = []string{}
	}
	res.Reasons = gateSortedKeys(reasonSet)
	res.Passed = len(res.Reasons) == 0
	return res, nil
}
