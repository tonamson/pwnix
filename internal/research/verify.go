package research

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/report"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// FixSuggestion/FixFile aliases let research callers use either package name
// while sharing the strict advisory schema defined by agents.
type FixSuggestion = agents.FixSuggestion
type FixFile = agents.FixFile

// KBLookup is the read-only KB lookup surface used by research verification
// and candidate reports. Implementations must fail closed on store errors and
// return nil,nil for a missing CVE/patch (or store.ErrNotFound, which is also
// treated as absent).
type KBLookup interface {
	FindPatchByCVE(ctx context.Context, cveID string) (*domain.PatchRecord, error)
	LookupCVE(ctx context.Context, cveID string) (*domain.CVEEntry, error)
}

// StoreKBLookup adapts the shared SQLite store to KBLookup and additionally
// supports patch FTS search for candidate report references.
type StoreKBLookup struct {
	Store *store.Store
}

func (s *StoreKBLookup) FindPatchByCVE(ctx context.Context, cveID string) (*domain.PatchRecord, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("research: kb lookup store is not configured")
	}
	p, err := s.Store.FindPatchByCVE(ctx, cveID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return p, err
}

func (s *StoreKBLookup) LookupCVE(ctx context.Context, cveID string) (*domain.CVEEntry, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("research: kb lookup store is not configured")
	}
	c, err := s.Store.GetKBCVE(ctx, cveID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return c, err
}

func (s *StoreKBLookup) SearchPatchesFTS(ctx context.Context, query string, limit int) ([]domain.PatchSearchHit, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("research: kb lookup store is not configured")
	}
	return s.Store.SearchPatchesFTS(ctx, query, limit)
}

// VerifyRequest is one research verification gate invocation.
type VerifyRequest struct {
	EngagementID     string
	RunID            string
	FindingID        string
	Mode             string // "lab_replica" (default) | "live_target"
	RequireMinimized bool
	ApprovalID       string
	ApprovalHash     string
	// TargetRef is required for live_target HTTP PoC replay against authorized
	// engagement scope. It is bound into the live_verification approval hash.
	TargetRef string
	// PreapprovedLiveApprovalRef marks a live_verification approval consumed at
	// the API boundary for this exact finding/mode/target. Internal engine field.
	PreapprovedLiveApprovalRef string `json:"-"`
}

// ResearchVerificationRecord is the durable outcome of one verification gate
// attempt, stored as a generated artifact + derived evidence for grounded
// reporting.
type ResearchVerificationRecord struct {
	FindingID             string    `json:"finding_id"`
	EngagementID          string    `json:"engagement_id"`
	RunID                 string    `json:"run_id"`
	Policy                string    `json:"policy"`
	RootCause             string    `json:"root_cause"`
	FixSuggestion         string    `json:"fix_suggestion"`
	POCID                 string    `json:"poc_id"`
	VerificationHash      string    `json:"verification_hash"`
	MinimizedArtifactID   string    `json:"minimized_artifact_id"`
	MinimizedSHA256       string    `json:"minimized_sha256"`
	LabReplayRunIDs       []string  `json:"lab_replay_run_ids"`
	CleanupAttestationIDs []string  `json:"cleanup_attestation_ids"`
	Reasons               []string  `json:"reasons"`
	Status                string    `json:"status"` // verified|rejected|failed
	VerifiedAt            time.Time `json:"verified_at"`
	ArtifactID            string    `json:"artifact_id,omitempty"`
}

// POCSummary is the grounded PoC/package/replay input to a CVE candidate
// report.
type POCSummary struct {
	PackageArtifactID       string   `json:"package_artifact_id"`
	ScriptArtifactID        string   `json:"script_artifact_id"`
	PackageSHA256           string   `json:"package_sha256"`
	VerificationHash        string   `json:"verification_hash"`
	ReplayRunIDs            []string `json:"replay_run_ids"`
	MinimizedPoCArtifactID  string   `json:"minimized_poc_artifact_id"`
	MinimizedTestcaseSHA256 string   `json:"minimized_testcase_sha256"`
}

// AffectedProduct is one grounded affected product/version/commit entry.
type AffectedProduct struct {
	Product       string `json:"product"`
	Version       string `json:"version"`
	SourceAssetID string `json:"source_asset_id"`
	Commit        string `json:"commit"`
}

// CVSSGrounding records a CVSS score/vector only when grounded in a stored KB
// entry or explicit sourced metadata. Unsupported scores are omitted (nil).
type CVSSGrounding struct {
	Score  float64 `json:"score"`
	Vector string  `json:"vector"`
	Source string  `json:"source"`
}

// ReportReference is one KB/CVE/patch citation.
type ReportReference struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Source  string `json:"source"`
	License string `json:"license"`
}

// CVECandidateReport is a deterministic, grounded, not-submitted candidate
// report. It never claims external submission/publication.
type CVECandidateReport struct {
	SchemaVersion           string            `json:"schema_version"`
	Status                  string            `json:"status"` // candidate_not_submitted
	Title                   string            `json:"title"`
	CWEIDs                  []string          `json:"cwe_ids"`
	Affected                []AffectedProduct `json:"affected"`
	Severity                string            `json:"severity"`
	CVSS                    *CVSSGrounding    `json:"cvss,omitempty"`
	KEVStatus               string            `json:"kev_status"` // known_exploited|not_in_kev|unknown
	RootCause               string            `json:"root_cause"`
	POC                     POCSummary        `json:"poc"`
	MinimizedTestcaseSHA256 string            `json:"minimized_testcase_sha256"`
	ReproductionSteps       []string          `json:"reproduction_steps"`
	FixSuggestion           FixSuggestion     `json:"fix_suggestion"`
	References              []ReportReference `json:"references"`
	WriteupReportID         string            `json:"writeup_report_id,omitempty"`
}

const (
	researchVerifyPolicy         = domain.VerificationPolicyResearchRepro
	researchVerifyStatusVerified = "verified"
	researchVerifyStatusRejected = "rejected"
	researchVerifyStatusFailed   = "failed"

	cveCandidateStatus = "candidate_not_submitted"
	cveReportSchemaV1  = "u5-cve-candidate-v1"
)

// ResearchVerifier implements the U5 research verification gate and
// grounded CVE/KEV candidate report builder. It reuses U1 verify.Service, U4
// poc.Service/report.Service, the shared research approval/caps workflows and
// never duplicates replay or approval tables.
type ResearchVerifier struct {
	Store     *store.Store
	Verify    *verify.Service
	Artifacts *artifacts.Store
	POC       *poc.Service
	Reports   *report.Service
	Redactor  *vault.Redactor
	KB        KBLookup
	Approvals *ResearchApprovals
	Caps      *Caps
	Now       func() time.Time
}

func (v *ResearchVerifier) now() time.Time {
	if v != nil && v.Now != nil {
		return v.Now().UTC()
	}
	return time.Now().UTC()
}

func (v *ResearchVerifier) redactor() *vault.Redactor {
	if v != nil && v.Redactor != nil {
		return v.Redactor
	}
	return vault.NewRedactor()
}

func (v *ResearchVerifier) kb() KBLookup {
	if v != nil && v.KB != nil {
		return v.KB
	}
	if v != nil && v.Store != nil {
		return &StoreKBLookup{Store: v.Store}
	}
	return nil
}

func (v *ResearchVerifier) configured() error {
	if v == nil || v.Store == nil {
		return errors.New("research: verifier store is not configured")
	}
	if v.Verify == nil || v.Verify.Store == nil {
		return errors.New("research: verifier verify service is not configured")
	}
	if v.Artifacts == nil || v.Artifacts.Records == nil {
		return errors.New("research: verifier artifacts store is not configured")
	}
	if v.POC == nil || v.POC.Store == nil || v.POC.Artifacts == nil {
		return errors.New("research: verifier poc service is not configured")
	}
	if v.Caps == nil {
		return errors.New("research: verifier caps tracker is not configured")
	}
	return nil
}

func parseResearchMetadata(f domain.Finding) map[string]any {
	out := map[string]any{}
	trimmed := strings.TrimSpace(f.MetadataJSON)
	if trimmed == "" || trimmed == "{}" {
		return out
	}
	_ = json.Unmarshal([]byte(trimmed), &out)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func metadataStringValue(meta map[string]any, keys ...string) string {
	for _, key := range keys {
		if raw, ok := meta[key]; ok {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func parseStringArrayJSON(raw string) []string {
	out := []string{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out
	}
	var list []string
	if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
		return out
	}
	seen := map[string]bool{}
	for _, item := range list {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func sha256BytesHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (v *ResearchVerifier) findCrashMinimizedArtifact(ctx context.Context, findingID string) string {
	if v == nil || v.Store == nil || v.Store.DB() == nil || strings.TrimSpace(findingID) == "" {
		return ""
	}
	var minimized string
	err := v.Store.DB().QueryRowContext(ctx,
		`SELECT COALESCE(minimized_input_artifact_id,'') FROM fuzz_crashes WHERE finding_id=? ORDER BY updated_at DESC, id LIMIT 1`,
		findingID).Scan(&minimized)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(minimized)
}

func (v *ResearchVerifier) hasCrashRow(ctx context.Context, findingID string) bool {
	if v == nil || v.Store == nil || v.Store.DB() == nil || strings.TrimSpace(findingID) == "" {
		return false
	}
	var count int
	if err := v.Store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM fuzz_crashes WHERE finding_id=?`, findingID).Scan(&count); err != nil {
		return false
	}
	return count > 0
}

func (v *ResearchVerifier) hasSourceFindingLink(ctx context.Context, findingID string) bool {
	if v == nil || v.Store == nil || v.Store.DB() == nil || strings.TrimSpace(findingID) == "" {
		return false
	}
	var count int
	if err := v.Store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM source_findings WHERE finding_id=?`, findingID).Scan(&count); err != nil {
		return false
	}
	return count > 0
}

func (v *ResearchVerifier) sourceFindingPath(ctx context.Context, findingID string) string {
	if v == nil || v.Store == nil || v.Store.DB() == nil || strings.TrimSpace(findingID) == "" {
		return ""
	}
	var path string
	if err := v.Store.DB().QueryRowContext(ctx, `SELECT COALESCE(path,'') FROM source_findings WHERE finding_id=? ORDER BY created_at, id LIMIT 1`, findingID).Scan(&path); err != nil {
		return ""
	}
	return strings.TrimSpace(path)
}

func parseExpectedCheckStrict(raw string) (poc.ExpectedCheck, error) {
	var ec poc.ExpectedCheck
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ec); err != nil {
		return poc.ExpectedCheck{}, fmt.Errorf("invalid expected_check_json: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return poc.ExpectedCheck{}, errors.New("expected_check_json has trailing data")
	}
	if err := poc.ValidateExpectedCheck(ec); err != nil {
		return poc.ExpectedCheck{}, err
	}
	return ec, nil
}

type validatedPOCPackage struct {
	row            domain.POCPackage
	bundle         poc.PackageBundle
	packageSHA256  string
	manifestSHA256 string
	entrypoint     string
	interpreter    string
}

// validatePOCPackage loads the latest stored U4 PoC package via
// poc.Service.PreviewPackage and validates the bundle's expected check,
// script artifact and canonical verification hash. It never rebuilds or
// modifies the package.
func (v *ResearchVerifier) validatePOCPackage(ctx context.Context, finding domain.Finding, p domain.POC) (*validatedPOCPackage, error) {
	if v == nil || v.POC == nil || v.Store == nil || v.Artifacts == nil {
		return nil, errors.New("research: poc validation is not configured")
	}
	preview, err := v.POC.PreviewPackage(ctx, p.ID)
	if err != nil {
		return nil, err
	}
	if preview.POCID != p.ID || preview.FindingID != finding.ID {
		return nil, errors.New("poc package binding mismatch")
	}
	switch preview.Status {
	case string(domain.POCPackageStatusPackaged), string(domain.POCPackageStatusVerified):
	default:
		return nil, fmt.Errorf("poc package status %q is not packaged", preview.Status)
	}
	if strings.TrimSpace(preview.PackageID) == "" {
		return nil, errors.New("poc package id missing")
	}
	row, err := v.Store.GetPOCPackage(ctx, preview.PackageID)
	if err != nil {
		return nil, err
	}
	if row.FindingID != finding.ID || row.POCID != p.ID {
		return nil, errors.New("poc package row binding mismatch")
	}
	bundleBytes, _, err := v.Artifacts.Read(ctx, row.PackageArtifactID, 2<<20)
	if err != nil {
		return nil, errors.New("poc package bundle unreadable")
	}
	var bundle poc.PackageBundle
	if err := json.Unmarshal(bundleBytes, &bundle); err != nil {
		return nil, errors.New("poc package bundle invalid")
	}
	if bundle.FindingID != finding.ID || bundle.POCID != p.ID {
		return nil, errors.New("poc package bundle binding mismatch")
	}
	if bundle.ScriptArtifactID != p.ScriptArtifactID || strings.TrimSpace(p.ScriptArtifactID) == "" {
		return nil, errors.New("poc package script artifact mismatch")
	}
	if strings.TrimSpace(bundle.ExpectedCheckJSON) != strings.TrimSpace(p.ExpectedCheckJSON) || strings.TrimSpace(p.ExpectedCheckJSON) == "" {
		return nil, errors.New("poc package expected check mismatch")
	}
	if _, err := parseExpectedCheckStrict(p.ExpectedCheckJSON); err != nil {
		return nil, err
	}
	expectedHash := verify.VerificationHash(p.ID, p.ScriptArtifactID, p.ExpectedCheckJSON)
	if strings.TrimSpace(bundle.VerificationHash) == "" || bundle.VerificationHash != expectedHash {
		return nil, errors.New("poc package verification hash mismatch")
	}
	if strings.TrimSpace(preview.VerificationHash) != "" && preview.VerificationHash != expectedHash {
		return nil, errors.New("poc package preview verification hash mismatch")
	}
	if row.ManifestSHA256 == "" || bundle.ManifestSHA256 == "" || row.ManifestSHA256 != bundle.ManifestSHA256 {
		return nil, errors.New("poc package manifest hash mismatch")
	}
	// Reconstruct the U4 Package from the stored bundle and validate it with
	// the shared U4 ValidatePackage contract (paths, file hashes, manifest
	// digest, expected check/verification hash binding, redaction and secrets).
	pkg := &poc.Package{
		SchemaVersion: bundle.SchemaVersion, FindingID: bundle.FindingID, POCID: bundle.POCID,
		Title: bundle.Title, Language: bundle.Language, Entrypoint: bundle.Entrypoint,
		Interpreter: bundle.Interpreter, Manifest: bundle.Manifest,
		ManifestSHA256: row.ManifestSHA256, VerificationHash: bundle.VerificationHash,
		Status: string(row.Status), Warnings: append([]string(nil), bundle.Warnings...),
		RedactionCount: bundle.RedactionCount, ScriptArtifactID: bundle.ScriptArtifactID,
		ExpectedCheckJSON: bundle.ExpectedCheckJSON, Files: []poc.PackageFile{},
	}
	for _, bf := range bundle.Files {
		data, _, rerr := v.Artifacts.Read(ctx, bf.ArtifactID, 2<<20)
		if rerr != nil {
			return nil, errors.New("poc package file artifact unreadable")
		}
		pkg.Files = append(pkg.Files, poc.PackageFile{
			Path: bf.Path, Role: bf.Role, MediaType: bf.MediaType, Data: data,
			SHA256: bf.SHA256, Size: bf.Size, Redacted: bf.Redacted,
		})
	}
	ledger := &poc.ValidateLedger{
		FindingID: finding.ID, POCID: p.ID, ScriptArtifactID: p.ScriptArtifactID,
		ExpectedCheckJSON: p.ExpectedCheckJSON, ExpectedVerificationHash: expectedHash,
	}
	if errs := poc.ValidatePackage(pkg, ledger, v.redactor()); len(errs) > 0 {
		return nil, fmt.Errorf("poc package validation failed: %s", errs[0].Error())
	}
	art, err := v.Store.GetArtifact(ctx, row.PackageArtifactID)
	if err != nil {
		return nil, errors.New("poc package artifact metadata missing")
	}
	return &validatedPOCPackage{
		row: *row, bundle: bundle, packageSHA256: art.SHA256,
		manifestSHA256: row.ManifestSHA256, entrypoint: bundle.Entrypoint, interpreter: bundle.Interpreter,
	}, nil
}

func (v *ResearchVerifier) matchingLabPasses(ctx context.Context, finding domain.Finding, p domain.POC) ([]domain.POCRun, error) {
	expectedHash := verify.VerificationHash(p.ID, p.ScriptArtifactID, p.ExpectedCheckJSON)
	runs, err := v.Store.ListPOCRunByFinding(ctx, finding.ID)
	if err != nil {
		return nil, err
	}
	out := []domain.POCRun{}
	seen := map[string]bool{}
	for _, r := range runs {
		if r.FindingID != finding.ID || r.POCID != p.ID {
			continue
		}
		if r.Mode != domain.POCRunModeLabReplica || r.Result != domain.POCRunResultPass {
			continue
		}
		if strings.TrimSpace(r.VerificationHash) == "" || r.VerificationHash != expectedHash {
			continue
		}
		if seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (v *ResearchVerifier) syncFindingMetadata(ctx context.Context, finding domain.Finding, rootCause, fixSummary string, steps []string, fix agents.FixSuggestion) (map[string]any, error) {
	meta := parseResearchMetadata(finding)
	changed := false
	if strings.TrimSpace(rootCause) != "" && metadataStringValue(meta, "root_cause") == "" {
		meta["root_cause"] = rootCause
		changed = true
	}
	if strings.TrimSpace(fixSummary) != "" {
		if metadataStringValue(meta, "remediation") == "" {
			meta["remediation"] = fixSummary
			changed = true
		}
		if finding.Remediation != fixSummary {
			if err := v.Store.UpdateFindingRemediation(ctx, finding.ID, fixSummary, v.now()); err != nil {
				return nil, err
			}
		}
	}
	if len(steps) > 0 {
		if _, ok := meta["reproduction_steps"]; !ok {
			meta["reproduction_steps"] = steps
			changed = true
		}
	}
	if strings.TrimSpace(fix.FixSummary) != "" {
		if _, ok := meta["fix_suggestion"]; !ok {
			raw, err := json.Marshal(fix)
			if err != nil {
				return nil, err
			}
			var obj map[string]any
			if err := json.Unmarshal(raw, &obj); err == nil {
				meta["fix_suggestion"] = obj
				changed = true
			}
		}
	}
	if !changed {
		return meta, nil
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	if len(raw) > 60*1024 {
		return nil, errors.New("finding metadata exceeds size bound")
	}
	raw = []byte(v.redactor().RedactString(string(raw)))
	if err := v.Store.UpdateFindingMetadata(ctx, finding.ID, string(raw), v.now()); err != nil {
		return nil, err
	}
	return meta, nil
}

func (v *ResearchVerifier) recordResearchFailure(ctx context.Context, rec *ResearchVerificationRecord, status, mode string, reasons []string, cause error) (*ResearchVerificationRecord, error) {
	rec.Status = status
	rec.Reasons = uniqueSorted(append(rec.Reasons, reasons...))
	if rec.Reasons == nil {
		rec.Reasons = []string{}
	}
	if rec.VerifiedAt.IsZero() {
		rec.VerifiedAt = v.now()
	}
	if rec.LabReplayRunIDs == nil {
		rec.LabReplayRunIDs = []string{}
	}
	if rec.CleanupAttestationIDs == nil {
		rec.CleanupAttestationIDs = []string{}
	}
	recordRaw, marshalErr := json.Marshal(rec)
	if marshalErr == nil && v.Artifacts != nil && v.Store != nil && rec.FindingID != "" {
		recordRaw = []byte(v.redactor().RedactString(string(recordRaw)))
		if art, err := v.Artifacts.Put(ctx, rec.RunID, "research_verification_failed:"+rec.FindingID, domain.ArtifactGenerated, "application/json", recordRaw); err == nil {
			rec.ArtifactID = art.ID
			_, _ = v.Verify.AddEvidence(ctx, domain.Evidence{
				FindingID: rec.FindingID, EngagementID: rec.EngagementID, RunID: rec.RunID,
				Kind: domain.EvidenceKindArtifact, Title: "Research verification failure record",
				ArtifactID: art.ID, SHA256: art.SHA256,
				ProvenanceJSON: fmt.Sprintf(`{"kind":"research_verification_failed","status":%q,"mode":%q}`, status, mode),
				Trust:          domain.EvidenceTrustDerived,
				Citation:       "research_verification_failed:" + rec.FindingID,
				CreatedAt:      v.now(),
			})
			payload, _ := json.Marshal(map[string]any{
				"finding_id": rec.FindingID, "engagement_id": rec.EngagementID,
				"run_id": rec.RunID, "status": status, "mode": mode,
				"artifact_id": art.ID, "reasons": rec.Reasons,
				"policy": rec.Policy,
			})
			var runPtr *string
			if rec.RunID != "" {
				rid := rec.RunID
				runPtr = &rid
			}
			_, _ = v.Store.AppendEvent(ctx, domain.Event{
				RunID: runPtr, Ts: v.now(), Kind: "research_verification_failed",
				ActorType: domain.EventActorSystem, ActorID: "research_verifier",
				NodeID: "", PayloadJSON: string(payload),
			})
		}
	}
	if cause == nil {
		cause = fmt.Errorf("research: verification %s: %s", status, strings.Join(rec.Reasons, ","))
	}
	if len(rec.Reasons) > 0 {
		cause = fmt.Errorf("%w: %s", cause, strings.Join(rec.Reasons, ","))
	}
	return rec, cause
}

func (v *ResearchVerifier) recordResearchSuccess(ctx context.Context, rec *ResearchVerificationRecord) (*ResearchVerificationRecord, error) {
	rec.Status = researchVerifyStatusVerified
	rec.Reasons = []string{}
	if rec.VerifiedAt.IsZero() {
		rec.VerifiedAt = v.now()
	}
	recordRaw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	recordRaw = []byte(v.redactor().RedactString(string(recordRaw)))
	art, err := v.Artifacts.Put(ctx, rec.RunID, "research_verification_record:"+rec.FindingID, domain.ArtifactGenerated, "application/json", recordRaw)
	if err != nil {
		return nil, fmt.Errorf("research: store verification record artifact: %w", err)
	}
	rec.ArtifactID = art.ID
	prov, _ := json.Marshal(map[string]any{
		"kind": "research_verification_record", "status": rec.Status,
		"policy": rec.Policy, "poc_id": rec.POCID,
		"verification_hash": rec.VerificationHash,
		"run_ids":           rec.LabReplayRunIDs,
	})
	if _, err := v.Verify.AddEvidence(ctx, domain.Evidence{
		FindingID: rec.FindingID, EngagementID: rec.EngagementID, RunID: rec.RunID,
		Kind: domain.EvidenceKindArtifact, Title: "Research verification record",
		ArtifactID: art.ID, SHA256: art.SHA256,
		ProvenanceJSON: string(prov), Trust: domain.EvidenceTrustDerived,
		Citation: "research_verification_record:" + rec.FindingID, CreatedAt: v.now(),
	}); err != nil {
		return nil, fmt.Errorf("research: store verification evidence: %w", err)
	}
	return rec, nil
}

func (v *ResearchVerifier) cleanupAndScopeReasons(ctx context.Context, finding domain.Finding, runIDs []string) ([]string, []string, error) {
	reasons := []string{}
	attestations := []string{}
	seenRun := map[string]bool{}
	allRuns := []string{finding.RunID}
	allRuns = append(allRuns, runIDs...)
	for _, r := range allRuns {
		r = strings.TrimSpace(r)
		if r == "" || seenRun[r] {
			continue
		}
		seenRun[r] = true
		for _, kind := range []string{"scope_denied", "network_flow_denied", "scope_violation", "research_scope_violation"} {
			evs, err := v.Store.ListEventsFiltered(ctx, store.EventFilter{RunID: r, Kind: kind, Limit: 5})
			if err != nil {
				return nil, nil, err
			}
			if len(evs) > 0 {
				reasons = append(reasons, "scope_violation")
			}
		}
		actions, err := v.Store.ListCleanupActionsByRun(ctx, r)
		if err != nil {
			return nil, nil, err
		}
		for _, action := range actions {
			switch action.Status {
			case domain.CleanupStatusPending, domain.CleanupStatusRunning, domain.CleanupStatusFailed:
				reasons = append(reasons, "cleanup_"+string(action.Status))
				continue
			case domain.CleanupStatusDone:
				var att map[string]any
				if strings.TrimSpace(action.AttestationJSON) != "" {
					_ = json.Unmarshal([]byte(action.AttestationJSON), &att)
				}
				if verified, ok := att["cleanup_verified"].(bool); ok && !verified {
					reasons = append(reasons, "cleanup_unverified")
					continue
				}
				if verified, ok := att["verified"].(bool); ok && !verified {
					reasons = append(reasons, "cleanup_unverified")
					continue
				}
				attestations = append(attestations, action.ID)
			}
		}
	}
	return uniqueSorted(reasons), uniqueSorted(attestations), nil
}

func (v *ResearchVerifier) minimizedReasons(ctx context.Context, finding domain.Finding, meta map[string]any, evidence []domain.Evidence, require bool) (string, string, []string, error) {
	reasons := []string{}
	fuzzOrigin := require
	crashMin := ""
	if crashID := metadataStringValue(meta, "crash_id"); crashID != "" {
		fuzzOrigin = true
	}
	if metadataStringValue(meta, "campaign_id") != "" {
		fuzzOrigin = true
	}
	if v.hasCrashRow(ctx, finding.ID) {
		fuzzOrigin = true
	}
	for _, ev := range evidence {
		if ev.Kind == domain.EvidenceKindCrash {
			fuzzOrigin = true
		}
	}
	if !fuzzOrigin {
		return "", "", reasons, nil
	}
	artifactID := metadataStringValue(meta, "minimized_input_artifact_id")
	var evidenceSHA string
	for _, ev := range evidence {
		var prov map[string]any
		if strings.TrimSpace(ev.ProvenanceJSON) != "" {
			_ = json.Unmarshal([]byte(ev.ProvenanceJSON), &prov)
		}
		role := metadataStringValue(prov, "artifact_role")
		if role == "minimized_input" {
			if artifactID == "" {
				artifactID = strings.TrimSpace(ev.ArtifactID)
			}
			evidenceSHA = strings.TrimSpace(ev.SHA256)
		} else if artifactID == "" {
			if id := metadataStringValue(prov, "minimized_input_artifact_id"); id != "" {
				artifactID = id
				if strings.TrimSpace(ev.ArtifactID) == id {
					evidenceSHA = strings.TrimSpace(ev.SHA256)
				}
			}
		}
	}
	if artifactID == "" {
		crashMin = v.findCrashMinimizedArtifact(ctx, finding.ID)
		if crashMin != "" {
			artifactID = crashMin
		}
	}
	if artifactID == "" {
		return "", "", []string{"minimized_testcase_missing"}, nil
	}
	art, err := v.Store.GetArtifact(ctx, artifactID)
	if err != nil {
		return "", "", []string{"minimized_testcase_missing"}, nil
	}
	data, _, err := v.Artifacts.Read(ctx, artifactID, 2<<20)
	if err != nil {
		return "", "", []string{"minimized_testcase_missing"}, nil
	}
	gotSHA := sha256BytesHex(data)
	if strings.TrimSpace(art.SHA256) == "" || gotSHA != art.SHA256 {
		reasons = append(reasons, "minimized_testcase_hash_mismatch")
	}
	if evidenceSHA != "" && evidenceSHA != gotSHA {
		reasons = append(reasons, "minimized_testcase_hash_mismatch")
	}
	return artifactID, gotSHA, uniqueSorted(reasons), nil
}

func (v *ResearchVerifier) liveVerificationApprovalRequest(finding domain.Finding, runID string, p domain.POC, pkg *validatedPOCPackage, targetRef string) ResearchActionRequest {
	payload := map[string]any{
		"finding_id":        finding.ID,
		"poc_id":            p.ID,
		"poc_sha256":        pkg.packageSHA256,
		"verification_hash": verify.VerificationHash(p.ID, p.ScriptArtifactID, p.ExpectedCheckJSON),
		"target_ref":        strings.TrimSpace(targetRef),
		"engagement_id":     finding.EngagementID,
	}
	return ResearchActionRequest{
		EngagementID:    finding.EngagementID,
		RunID:           runID,
		ActionClass:     "live_verification",
		Risk:            "high",
		Description:     "Research live verification replay for finding " + finding.ID,
		Payload:         payload,
		BlastRadiusJSON: `{"hosts":1,"actions":1}`,
		CleanupPlanJSON: `{"cleanup":"no_persistent_state"}`,
	}
}

// resolveLiveTargetRef resolves the authorized target URL for live_verification
// replay. It prefers an explicit request target_ref, then grounded finding
// metadata, then the first engagement-scoped URL (or domain/ip) scope rule.
func (v *ResearchVerifier) resolveLiveTargetRef(ctx context.Context, finding domain.Finding, meta map[string]any, explicit string) string {
	if t := strings.TrimSpace(explicit); t != "" {
		return t
	}
	if t := metadataStringValue(meta, "target_ref", "target_url", "live_target_ref", "live_target", "target_uri", "target", "url", "endpoint", "poc_target", "affected_url"); t != "" {
		return t
	}
	if v == nil || v.Store == nil {
		return ""
	}
	rules, err := v.Store.ListScopeRules(ctx, finding.EngagementID)
	if err != nil {
		return ""
	}
	for _, rule := range rules {
		if rule.Type == domain.ScopeURL {
			val := strings.TrimSpace(rule.Value)
			if strings.HasPrefix(strings.ToLower(val), "http://") || strings.HasPrefix(strings.ToLower(val), "https://") {
				return val
			}
		}
	}
	for _, rule := range rules {
		val := strings.TrimSpace(rule.Value)
		if val == "" || rule.Type == domain.ScopeExclude || rule.Type == domain.ScopePort || rule.Type == domain.ScopeCIDR {
			continue
		}
		switch rule.Type {
		case domain.ScopeDomain, domain.ScopeWildcard, domain.ScopeIP:
			val = strings.TrimPrefix(val, "*.")
			return "https://" + val + "/"
		}
	}
	return ""
}

func (v *ResearchVerifier) evaluateLivePolicy(ctx context.Context, finding domain.Finding, targetRef string) (policy.DecisionV2, error) {
	if v == nil || v.Approvals == nil {
		return policy.DecisionV2{}, errors.New("research: approvals wrapper is not configured")
	}
	targetHost := ""
	if parsed, err := url.Parse(strings.TrimSpace(targetRef)); err == nil && parsed != nil {
		targetHost = parsed.Hostname()
	}
	return v.Approvals.Evaluate(ctx, finding.EngagementID, "live_verification", "high", targetHost)
}

func (v *ResearchVerifier) findApprovedReplayApproval(ctx context.Context, finding domain.Finding, runID string, p domain.POC, pkg *validatedPOCPackage, targetRef string) (*domain.Approval, string, error) {
	runs := []string{}
	if strings.TrimSpace(runID) != "" {
		runs = append(runs, strings.TrimSpace(runID))
	}
	if strings.TrimSpace(finding.RunID) != "" && finding.RunID != runID {
		runs = append(runs, strings.TrimSpace(finding.RunID))
	}
	for _, rid := range runs {
		approvals, err := v.Store.ListApprovalsByRun(ctx, rid)
		if err != nil {
			return nil, "", err
		}
		sort.SliceStable(approvals, func(i, j int) bool {
			if !approvals[i].RequestedAt.Equal(approvals[j].RequestedAt) {
				return approvals[i].RequestedAt.Before(approvals[j].RequestedAt)
			}
			return approvals[i].ID < approvals[j].ID
		})
		for i := range approvals {
			apr := approvals[i]
			if apr.ApprovalKind != domain.ApprovalKindPocReplay || apr.Status != domain.ApprovalApproved {
				continue
			}
			if !apr.ConsumedAt.IsZero() || strings.TrimSpace(apr.ConsumedRef) != "" {
				continue
			}
			if !apr.ExpiresAt.IsZero() && !apr.ExpiresAt.After(v.now()) {
				continue
			}
			if apr.EngagementID != "" && apr.EngagementID != finding.EngagementID {
				continue
			}
			var payload poc.ReplayApprovalPayload
			if err := json.Unmarshal([]byte(apr.ProposedActionJSON), &payload); err != nil {
				continue
			}
			if payload.Kind != string(domain.ApprovalKindPocReplay) || payload.EngagementID != finding.EngagementID ||
				payload.FindingID != finding.ID || payload.POCID != p.ID ||
				payload.PackageID != pkg.row.ID || payload.Mode != string(domain.POCRunModeInScopeTarget) ||
				payload.TargetRef != strings.TrimSpace(targetRef) {
				continue
			}
			hash, err := poc.ReplayApprovalHash(payload)
			if err != nil {
				continue
			}
			if hash != apr.InvocationHash {
				continue
			}
			approved := apr
			return &approved, hash, nil
		}
	}
	return nil, "", nil
}

// VerifyResearchFinding enforces the U5 research verification gate. It
// validates grounding, PoC package/hash, >=2 matching lab_replica passes,
// minimality for fuzz-origin findings and cleanup/scope hygiene, consumes the
// caps action budget, optionally runs an approval-gated live in_scope_target
// replay (never counting toward verification), then calls U1
// verify.Service.MarkVerifiedFromResearch. Failures leave the finding as
// candidate and record a rejected/failed verification record artifact + event.
func (v *ResearchVerifier) VerifyResearchFinding(ctx context.Context, req VerifyRequest) (*ResearchVerificationRecord, error) {
	if err := v.configured(); err != nil {
		return nil, err
	}
	ctx = contextOrBackground(ctx)
	findingID := strings.TrimSpace(req.FindingID)
	engagementID := strings.TrimSpace(req.EngagementID)
	if findingID == "" {
		return nil, errors.New("research: finding_id is required")
	}
	finding, err := v.Store.GetFinding(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if engagementID == "" {
		engagementID = finding.EngagementID
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "lab_replica"
	}
	if mode != "lab_replica" && mode != "live_target" {
		return nil, fmt.Errorf("research: invalid verification mode %q", req.Mode)
	}
	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		runID = finding.RunID
	}
	meta := parseResearchMetadata(*finding)
	rootCause := metadataStringValue(meta, "root_cause", "rootCause")
	if rootCause == "" {
		rootCause = strings.TrimSpace(metadataStringValue(meta, "reasoning"))
	}
	rootCause = strings.TrimSpace(v.redactor().RedactString(rootCause))
	fixSummary := strings.TrimSpace(v.redactor().RedactString(finding.Remediation))
	rec := &ResearchVerificationRecord{
		FindingID: finding.ID, EngagementID: finding.EngagementID, RunID: runID,
		Policy: researchVerifyPolicy, RootCause: rootCause, FixSuggestion: fixSummary,
		LabReplayRunIDs: []string{}, CleanupAttestationIDs: []string{}, Reasons: []string{},
		VerifiedAt: v.now(),
	}
	fail := func(reasons []string, cause error, status string) (*ResearchVerificationRecord, error) {
		if status == "" {
			status = researchVerifyStatusRejected
		}
		if cause == nil {
			cause = fmt.Errorf("research: verification rejected: %s", strings.Join(reasons, ","))
		}
		return v.recordResearchFailure(ctx, rec, status, mode, reasons, cause)
	}

	if finding.EngagementID != engagementID {
		return fail([]string{"out_of_scope"}, errors.New("research: finding engagement scope mismatch"), researchVerifyStatusRejected)
	}
	if finding.VerificationPolicy != domain.VerificationPolicyResearchRepro {
		return fail([]string{"verification_policy_mismatch"}, errors.New("research: finding is not research_repro"), researchVerifyStatusRejected)
	}
	switch finding.Status {
	case domain.FindingStatusCandidate, domain.FindingStatusUnverified:
	default:
		return fail([]string{"finding_not_candidate"}, fmt.Errorf("research: finding status is %s", finding.Status), researchVerifyStatusRejected)
	}
	eng, err := v.Store.GetEngagement(ctx, finding.EngagementID)
	if err != nil {
		return fail([]string{"engagement_unavailable"}, err, researchVerifyStatusFailed)
	}
	if eng == nil || eng.Status != domain.EngagementActive || !eng.Authorized(v.now()) {
		return fail([]string{"engagement_not_authorized"}, errors.New("research: engagement is not active or authorized"), researchVerifyStatusRejected)
	}

	evidence, err := v.Store.ListEvidenceByFinding(ctx, finding.ID)
	if err != nil {
		return fail([]string{"evidence_query_failed"}, err, researchVerifyStatusFailed)
	}
	grounded := false
	for _, ev := range evidence {
		var prov map[string]any
		if strings.TrimSpace(ev.ProvenanceJSON) != "" {
			_ = json.Unmarshal([]byte(ev.ProvenanceJSON), &prov)
		}
		if metadataStringValue(prov, "kind") == "research_verification_failed" {
			continue
		}
		grounded = true
		break
	}
	if !grounded && (v.hasCrashRow(ctx, finding.ID) || v.hasSourceFindingLink(ctx, finding.ID)) {
		grounded = true
	}
	reasons := []string{}
	if rootCause == "" {
		reasons = append(reasons, "root_cause_missing")
	}
	if !grounded {
		reasons = append(reasons, "root_cause_not_grounded")
	}

	// Locate a packaged, hash-valid PoC for this finding.
	pocs, err := v.Store.ListPOCsByFinding(ctx, finding.ID)
	if err != nil {
		return fail([]string{"poc_query_failed"}, err, researchVerifyStatusFailed)
	}
	if len(pocs) == 0 {
		return fail(append(reasons, "poc_missing"), errors.New("research: finding has no PoC"), researchVerifyStatusRejected)
	}
	required := v.Verify.RequiredLabReplays(*finding)
	if required < 2 {
		required = 2
	}
	var selectedPOC *domain.POC
	var selectedPkg *validatedPOCPackage
	var selectedLabRuns []domain.POCRun
	var fallbackPOC *domain.POC
	var fallbackPkg *validatedPOCPackage
	var fallbackLabRuns []domain.POCRun
	pocReasons := []string{}
	for i := range pocs {
		p := pocs[i]
		pkg, perr := v.validatePOCPackage(ctx, *finding, p)
		if perr != nil {
			pocReasons = append(pocReasons, "poc_package_invalid")
			continue
		}
		computedHash := verify.VerificationHash(p.ID, p.ScriptArtifactID, p.ExpectedCheckJSON)
		if p.VerificationHash != "" && p.VerificationHash != computedHash {
			pocReasons = append(pocReasons, "poc_verification_hash_mismatch")
			continue
		}
		labRuns, rerr := v.matchingLabPasses(ctx, *finding, p)
		if rerr != nil {
			return fail([]string{"poc_run_query_failed"}, rerr, researchVerifyStatusFailed)
		}
		if len(labRuns) >= required {
			selectedPOC = &p
			selectedPkg = pkg
			selectedLabRuns = labRuns
			break
		}
		if fallbackPOC == nil || len(labRuns) > len(fallbackLabRuns) {
			pp := p
			fallbackPOC = &pp
			fallbackPkg = pkg
			fallbackLabRuns = labRuns
		}
	}
	if selectedPOC == nil {
		if fallbackPOC == nil || fallbackPkg == nil {
			reasons = append(reasons, pocReasons...)
			if len(reasons) == 0 {
				reasons = append(reasons, "poc_package_invalid")
			}
			return fail(reasons, errors.New("research: PoC package is missing or invalid"), researchVerifyStatusRejected)
		}
		selectedPOC = fallbackPOC
		selectedPkg = fallbackPkg
		selectedLabRuns = fallbackLabRuns
	}
	rec.POCID = selectedPOC.ID
	rec.VerificationHash = verify.VerificationHash(selectedPOC.ID, selectedPOC.ScriptArtifactID, selectedPOC.ExpectedCheckJSON)
	labRuns := selectedLabRuns
	labIDs := make([]string, 0, len(labRuns))
	for _, r := range labRuns {
		labIDs = append(labIDs, r.ID)
	}
	rec.LabReplayRunIDs = uniqueSorted(append([]string(nil), labIDs...))
	if len(labIDs) < required {
		reasons = append(reasons, "insufficient_lab_replays")
	}
	storedPasses, err := v.Store.CountMatchingLabReplicaPasses(ctx, selectedPOC.ID, selectedPOC.ScriptArtifactID, selectedPOC.ExpectedCheckJSON, finding.EngagementID)
	if err != nil {
		return fail([]string{"poc_pass_count_failed"}, err, researchVerifyStatusFailed)
	}
	if storedPasses < required {
		reasons = append(reasons, "insufficient_lab_replays")
	}

	minArtifactID, minSHA, minReasons, err := v.minimizedReasons(ctx, *finding, meta, evidence, req.RequireMinimized)
	if err != nil {
		return fail([]string{"minimized_check_failed"}, err, researchVerifyStatusFailed)
	}
	rec.MinimizedArtifactID = minArtifactID
	rec.MinimizedSHA256 = minSHA
	reasons = append(reasons, minReasons...)

	runIDsForHygiene := append([]string{}, labIDs...)
	for _, r := range labRuns {
		runIDsForHygiene = append(runIDsForHygiene, r.RunID)
	}
	runIDsForHygiene = append(runIDsForHygiene, runID)
	cleanupReasons, attestations, err := v.cleanupAndScopeReasons(ctx, *finding, runIDsForHygiene)
	if err != nil {
		return fail([]string{"cleanup_check_failed"}, err, researchVerifyStatusFailed)
	}
	rec.CleanupAttestationIDs = attestations
	reasons = append(reasons, cleanupReasons...)
	reasons = uniqueSorted(reasons)
	blockingReasons := []string{}
	for _, r := range reasons {
		if r != "insufficient_lab_replays" {
			blockingReasons = append(blockingReasons, r)
		}
	}
	if len(blockingReasons) > 0 {
		return fail(blockingReasons, nil, researchVerifyStatusRejected)
	}
	if mode != "live_target" && len(reasons) > 0 {
		return fail(reasons, nil, researchVerifyStatusRejected)
	}

	// Live mode adds an approval-gated in_scope_target replay. The live pass is
	// additional evidence only and never replaces the >=2 lab_replica gate.
	var liveApprovalReq *ResearchActionRequest
	liveTargetRef := ""
	if mode == "live_target" {
		liveTargetRef = v.resolveLiveTargetRef(ctx, *finding, meta, req.TargetRef)
		decision, derr := v.evaluateLivePolicy(ctx, *finding, liveTargetRef)
		if derr != nil {
			return fail([]string{"live_policy_evaluation_failed"}, derr, researchVerifyStatusFailed)
		}
		if decision.Decision == policy.DecisionDeny {
			return fail([]string{"live_policy_denied"}, fmt.Errorf("research: live_verification denied: %s", decision.Reason), researchVerifyStatusRejected)
		}
		if strings.TrimSpace(req.PreapprovedLiveApprovalRef) != "" {
			genericReq, gerr := VerifyApprovalRequestForFinding(ctx, v.Store, *finding, runID, "live_target", req.RequireMinimized, liveTargetRef)
			if gerr != nil {
				return fail([]string{"live_approval_invalid"}, gerr, researchVerifyStatusRejected)
			}
			if _, cerr := ValidateConsumedActionApproval(ctx, v.Store, genericReq, req.ApprovalID, req.ApprovalHash, req.PreapprovedLiveApprovalRef); cerr != nil {
				return fail([]string{"live_approval_invalid"}, cerr, researchVerifyStatusRejected)
			}
		} else {
			actionReq := v.liveVerificationApprovalRequest(*finding, runID, *selectedPOC, selectedPkg, liveTargetRef)
			liveApprovalReq = &actionReq
			if strings.TrimSpace(req.ApprovalID) == "" && strings.TrimSpace(req.ApprovalHash) == "" {
				_, err := v.Approvals.RequireOrConsume(ctx, actionReq, "", "", "research_verifier", "")
				if err != nil {
					var step *StepUpRequiredError
					if errors.As(err, &step) {
						return nil, err
					}
					return fail([]string{"live_approval_request_failed"}, err, researchVerifyStatusFailed)
				}
				return nil, errors.New("research: live approval request returned no pending approval")
			}
			if err := v.Approvals.Validate(ctx, actionReq, req.ApprovalID, req.ApprovalHash); err != nil {
				return fail([]string{"live_approval_invalid"}, err, researchVerifyStatusRejected)
			}
		}
	}

	// Caps consume one action before any replay/verification side effect
	// unless an enclosing tool invocation already reserved it.
	if !capsAlreadyReserved(ctx, runID, "", domain.CapMetricActions) {
		if err := v.Caps.Consume(ctx, finding.EngagementID, runID, "", domain.CapMetricActions, 1); err != nil {
			status := researchVerifyStatusFailed
			if errors.Is(err, ErrCapReached) {
				status = researchVerifyStatusFailed
			}
			return fail([]string{"cap_reached"}, err, status)
		}
	}

	if mode == "live_target" && liveApprovalReq != nil {
		if _, err := v.Approvals.RequireOrConsume(ctx, *liveApprovalReq, req.ApprovalID, req.ApprovalHash, "research_verifier", "research_live_verification:"+finding.ID+":"+selectedPOC.ID); err != nil {
			return fail([]string{"live_approval_consume_failed"}, err, researchVerifyStatusRejected)
		}
		targetRef := strings.TrimSpace(liveTargetRef)
		if targetRef == "" {
			return fail([]string{"live_target_required"}, errors.New("research: live_target verification requires target_ref"), researchVerifyStatusRejected)
		}
		replayApproval, replayHash, err := v.findApprovedReplayApproval(ctx, *finding, runID, *selectedPOC, selectedPkg, targetRef)
		if err != nil {
			return fail([]string{"live_replay_approval_lookup_failed"}, err, researchVerifyStatusFailed)
		}
		if replayApproval == nil {
			return fail([]string{"poc_replay_approval_required"}, errors.New("research: live replay requires an approved poc_replay approval bound to the target"), researchVerifyStatusRejected)
		}
		var payload poc.ReplayApprovalPayload
		if err := json.Unmarshal([]byte(replayApproval.ProposedActionJSON), &payload); err != nil {
			return fail([]string{"poc_replay_approval_invalid"}, err, researchVerifyStatusRejected)
		}
		liveRun, err := v.POC.Replay(ctx, poc.ReplayRequest{
			EngagementID: finding.EngagementID, RunID: runID, FindingID: finding.ID,
			POCID: selectedPOC.ID, PackageID: selectedPkg.row.ID,
			Mode: domain.POCRunModeInScopeTarget, Interpreter: payload.Interpreter,
			Args: append([]string(nil), payload.Args...), TargetRef: targetRef,
			Timeout:    time.Duration(payload.TimeoutSeconds) * time.Second,
			ApprovalID: replayApproval.ID, ApprovalHash: replayHash,
			ReplayRequestID: "research-live-" + uuid.NewString(),
		})
		if err != nil {
			return fail([]string{"live_replay_failed"}, err, researchVerifyStatusRejected)
		}
		if liveRun.Mode != domain.POCRunModeInScopeTarget || liveRun.Result != domain.POCRunResultPass {
			return fail([]string{"live_replay_failed"}, fmt.Errorf("research: live replay result %s/%s", liveRun.Mode, liveRun.Result), researchVerifyStatusRejected)
		}
	}
	if len(reasons) > 0 {
		return fail(reasons, nil, researchVerifyStatusRejected)
	}

	// Final grounded fix suggestion and grounded metadata sync happen before
	// the atomic verification transition so a failure here leaves the finding
	// candidate with no partial verification.
	suggestion, err := v.buildFixSuggestion(ctx, *finding, meta, rootCause, fixSummary)
	if err != nil {
		return fail([]string{"fix_suggestion_invalid"}, err, researchVerifyStatusFailed)
	}
	rec.FixSuggestion = suggestion.FixSummary
	steps := []string{
		fmt.Sprintf("Prepare finding %s with verification hash %s.", finding.ID, rec.VerificationHash),
		fmt.Sprintf("Replay packaged PoC %s (%s) in a clean-state lab replica.", selectedPOC.ID, selectedPkg.entrypoint),
		fmt.Sprintf("Confirm %d distinct lab_replica runs pass with the same verification hash.", required),
	}
	if rec.MinimizedArtifactID != "" {
		steps = append(steps, "Use minimized testcase artifact "+rec.MinimizedArtifactID+" (sha256 "+rec.MinimizedSHA256+").")
	}
	if _, err := v.syncFindingMetadata(ctx, *finding, rootCause, suggestion.FixSummary, steps, suggestion); err != nil {
		return fail([]string{"metadata_update_failed"}, err, researchVerifyStatusFailed)
	}

	reason := fmt.Sprintf("research_repro: %d matching lab_replica passes verified", len(rec.LabReplayRunIDs))
	if err := v.Verify.MarkVerifiedFromResearch(ctx, finding.ID, rec.LabReplayRunIDs, reason); err != nil {
		return fail([]string{"mark_verified_failed"}, err, researchVerifyStatusFailed)
	}
	return v.recordResearchSuccess(ctx, rec)
}

func (v *ResearchVerifier) buildFixSuggestion(ctx context.Context, finding domain.Finding, meta map[string]any, rootCause, fallbackSummary string) (agents.FixSuggestion, error) {
	out := agents.FixSuggestion{}
	if raw, ok := meta["fix_suggestion"]; ok {
		if b, err := json.Marshal(raw); err == nil {
			var parsed agents.FixSuggestion
			if err := json.Unmarshal(b, &parsed); err == nil && strings.TrimSpace(parsed.FixSummary) != "" {
				out = parsed
			}
		}
	}
	if strings.TrimSpace(out.RootCause) == "" {
		out.RootCause = rootCause
	}
	if strings.TrimSpace(out.FixSummary) == "" {
		out.FixSummary = fallbackSummary
	}
	if strings.TrimSpace(out.FixSummary) == "" {
		out.FixSummary = metadataStringValue(meta, "remediation", "fix_summary")
	}
	if strings.TrimSpace(out.FixSummary) == "" {
		out.FixSummary = "Advisory remediation recommendation: patch the verified root cause and add regression coverage."
	}
	if !strings.Contains(strings.ToLower(out.FixSummary), "advisory") {
		out.FixSummary = "Advisory recommendation (not a verified patch): " + out.FixSummary
	}
	if strings.TrimSpace(out.TestGuidance) == "" {
		out.TestGuidance = "Replay the verified PoC against the patched build in a clean-state lab replica and confirm the expected check passes."
	}
	if len(out.Files) == 0 {
		if raw, ok := meta["fix_files"]; ok {
			if b, err := json.Marshal(raw); err == nil {
				var files []agents.FixFile
				if err := json.Unmarshal(b, &files); err == nil {
					out.Files = files
				}
			}
		}
	}
	if len(out.Files) == 0 {
		if path := v.sourceFindingPath(ctx, finding.ID); path != "" {
			out.Files = []agents.FixFile{{Path: path, Recommendation: out.FixSummary}}
		}
	}
	if out.Files == nil {
		out.Files = []agents.FixFile{}
	}
	red := v.redactor()
	out.RootCause = strings.TrimSpace(red.RedactString(out.RootCause))
	out.FixSummary = strings.TrimSpace(red.RedactString(out.FixSummary))
	out.TestGuidance = strings.TrimSpace(red.RedactString(out.TestGuidance))
	for i := range out.Files {
		out.Files[i].Recommendation = strings.TrimSpace(red.RedactString(out.Files[i].Recommendation))
	}
	if err := agents.ValidateFixSuggestion(out); err != nil {
		return agents.FixSuggestion{}, err
	}
	return out, nil
}

func contextOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// --- CVE/KEV candidate report -------------------------------------------

var cvssValidVectorRE = regexp.MustCompile(`^CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[CU]/C:[HLN]/I:[HLN]/A:[HLN]$`)

func validCVSSVector(vector string) bool {
	return cvssValidVectorRE.MatchString(strings.TrimSpace(vector))
}

func sortedCWEIDs(raw string) []string {
	ids := []string{}
	for _, id := range parseStringArrayJSON(raw) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if strings.HasPrefix(id, "CWE-") {
			ids = append(ids, id)
		}
	}
	return uniqueSorted(ids)
}

func (v *ResearchVerifier) affectedProducts(ctx context.Context, finding domain.Finding, meta map[string]any) []AffectedProduct {
	out := []AffectedProduct{}
	if raw, ok := meta["affected_products"]; ok {
		if b, err := json.Marshal(raw); err == nil {
			var list []AffectedProduct
			if err := json.Unmarshal(b, &list); err == nil {
				for _, p := range list {
					p.Product = strings.TrimSpace(v.redactor().RedactString(p.Product))
					p.Version = strings.TrimSpace(v.redactor().RedactString(p.Version))
					p.SourceAssetID = strings.TrimSpace(p.SourceAssetID)
					p.Commit = strings.TrimSpace(v.redactor().RedactString(p.Commit))
					if p.Product != "" || p.SourceAssetID != "" {
						out = append(out, p)
					}
				}
			}
		}
	}
	if len(out) == 0 {
		product := metadataStringValue(meta, "product", "affected_product")
		version := metadataStringValue(meta, "version", "affected_version")
		sourceAssetID := metadataStringValue(meta, "source_asset_id")
		commit := metadataStringValue(meta, "commit", "source_commit")
		if product != "" || sourceAssetID != "" {
			out = append(out, AffectedProduct{Product: product, Version: version, SourceAssetID: sourceAssetID, Commit: commit})
		}
	}
	if len(out) == 0 {
		for _, id := range parseStringArrayJSON(finding.AffectedAssetIDsJSON) {
			if v != nil && v.Store != nil {
				if asset, err := v.Store.GetSourceAsset(ctx, id); err == nil && asset != nil {
					out = append(out, AffectedProduct{
						Product: asset.URI, Version: metadataStringValue(meta, "version"),
						SourceAssetID: asset.ID, Commit: asset.RefCommit,
					})
					continue
				}
			}
			out = append(out, AffectedProduct{Product: id})
		}
	}
	if len(out) == 0 && v != nil && v.Store != nil && v.Store.DB() != nil {
		rows, err := v.Store.DB().QueryContext(ctx,
			`SELECT DISTINCT source_asset_id FROM source_findings WHERE finding_id=? AND source_asset_id <> '' ORDER BY source_asset_id`, finding.ID)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var assetID string
				if rows.Scan(&assetID) != nil || strings.TrimSpace(assetID) == "" {
					continue
				}
				ap := AffectedProduct{
					Product: assetID, Version: metadataStringValue(meta, "version"),
					SourceAssetID: assetID, Commit: metadataStringValue(meta, "commit", "source_commit"),
				}
				if asset, aerr := v.Store.GetSourceAsset(ctx, assetID); aerr == nil && asset != nil {
					ap.Product = asset.URI
					ap.Commit = asset.RefCommit
				}
				out = append(out, ap)
			}
		}
	}
	for i := range out {
		out[i].Product = strings.TrimSpace(v.redactor().RedactString(out[i].Product))
		out[i].Version = strings.TrimSpace(v.redactor().RedactString(out[i].Version))
		out[i].Commit = strings.TrimSpace(v.redactor().RedactString(out[i].Commit))
	}
	return out
}

type researchVerificationEvidence struct {
	Record     ResearchVerificationRecord
	RootCause  string
	FixSummary string
	MinArtID   string
	MinSHA     string
}

func (v *ResearchVerifier) loadVerificationRecord(ctx context.Context, finding domain.Finding) researchVerificationEvidence {
	out := researchVerificationEvidence{}
	meta := parseResearchMetadata(finding)
	out.RootCause = metadataStringValue(meta, "root_cause")
	out.FixSummary = strings.TrimSpace(finding.Remediation)
	out.MinArtID = metadataStringValue(meta, "minimized_input_artifact_id")
	evidence, err := v.Store.ListEvidenceByFinding(ctx, finding.ID)
	if err == nil {
		sort.SliceStable(evidence, func(i, j int) bool {
			if !evidence[i].CreatedAt.Equal(evidence[j].CreatedAt) {
				return evidence[i].CreatedAt.Before(evidence[j].CreatedAt)
			}
			return evidence[i].ID < evidence[j].ID
		})
		for i := len(evidence) - 1; i >= 0; i-- {
			ev := evidence[i]
			var prov map[string]any
			if strings.TrimSpace(ev.ProvenanceJSON) != "" {
				_ = json.Unmarshal([]byte(ev.ProvenanceJSON), &prov)
			}
			kind := metadataStringValue(prov, "kind")
			if kind != "research_verification_record" {
				if ev.Kind == domain.EvidenceKindCrash && out.MinArtID == "" {
					if role := metadataStringValue(prov, "minimized_input_artifact_id"); role != "" {
						out.MinArtID = role
					}
				}
				continue
			}
			if strings.TrimSpace(ev.ArtifactID) != "" {
				if data, _, err := v.Artifacts.Read(ctx, ev.ArtifactID, 2<<20); err == nil {
					var rec ResearchVerificationRecord
					if err := json.Unmarshal(data, &rec); err == nil {
						out.Record = rec
						if out.RootCause == "" {
							out.RootCause = rec.RootCause
						}
						if out.FixSummary == "" {
							out.FixSummary = rec.FixSuggestion
						}
						if out.MinArtID == "" {
							out.MinArtID = rec.MinimizedArtifactID
						}
						if out.MinSHA == "" {
							out.MinSHA = rec.MinimizedSHA256
						}
					}
				}
			}
		}
	}
	if out.MinArtID == "" {
		out.MinArtID = v.findCrashMinimizedArtifact(ctx, finding.ID)
	}
	return out
}

func (v *ResearchVerifier) buildReferences(ctx context.Context, finding domain.Finding, cves []string, kbEntries map[string]*domain.CVEEntry, kb KBLookup) ([]ReportReference, error) {
	refs := []ReportReference{}
	seen := map[string]bool{}
	add := func(r ReportReference) {
		r.Title = strings.TrimSpace(v.redactor().RedactString(r.Title))
		r.URL = strings.TrimSpace(v.redactor().RedactString(r.URL))
		r.Source = strings.TrimSpace(r.Source)
		r.License = strings.TrimSpace(v.redactor().RedactString(r.License))
		if r.Title == "" && r.URL == "" && r.Source == "" {
			return
		}
		key := r.Source + "\x00" + r.Title + "\x00" + r.URL
		if seen[key] {
			return
		}
		seen[key] = true
		refs = append(refs, r)
	}
	for _, cve := range cves {
		if entry := kbEntries[cve]; entry != nil {
			title := entry.Title
			if title == "" {
				title = cve + " KB entry"
			}
			add(ReportReference{Title: title, URL: "", Source: "kb_cve:" + cve})
			for _, u := range parseStringArrayJSON(entry.ReferencesJSON) {
				if strings.HasPrefix(strings.ToLower(u), "http://") || strings.HasPrefix(strings.ToLower(u), "https://") {
					add(ReportReference{Title: cve + " advisory reference", URL: u, Source: "kb_cve:" + cve})
				}
			}
		}
		if kb != nil {
			patch, err := kb.FindPatchByCVE(ctx, cve)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			if patch != nil {
				title := patch.Title
				if title == "" {
					title = cve + " patch"
				}
				add(ReportReference{Title: title, URL: patch.RepoURL, Source: "kb_patch:" + patch.Source, License: patch.License})
			} else if searcher, ok := kb.(interface {
				SearchPatchesFTS(ctx context.Context, query string, limit int) ([]domain.PatchSearchHit, error)
			}); ok {
				hits, err := searcher.SearchPatchesFTS(ctx, cve, 5)
				if err != nil {
					return nil, err
				}
				for _, hit := range hits {
					add(ReportReference{Title: hit.Title, URL: hit.RepoURL, Source: "kb_patch:" + hit.Source, License: hit.License})
				}
			}
		}
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].Source != refs[j].Source {
			return refs[i].Source < refs[j].Source
		}
		if refs[i].Title != refs[j].Title {
			return refs[i].Title < refs[j].Title
		}
		return refs[i].URL < refs[j].URL
	})
	return refs, nil
}

// BuildCVECandidateReport builds a deterministic, grounded, candidate-only
// CVE/KEV report from stored verified finding/evidence/PoC/verification
// records plus optional KB lookups, renders and persists the U4
// technical_writeup report, and stores the candidate artifact/evidence. It
// never submits or publishes anything externally.
func (v *ResearchVerifier) BuildCVECandidateReport(ctx context.Context, engagementID, findingID string) (*CVECandidateReport, error) {
	if v == nil || v.Store == nil || v.Artifacts == nil || v.POC == nil || v.Reports == nil || v.Verify == nil {
		return nil, errors.New("research: candidate report dependencies are not configured")
	}
	ctx = contextOrBackground(ctx)
	findingID = strings.TrimSpace(findingID)
	if findingID == "" {
		return nil, errors.New("research: finding_id is required")
	}
	finding, err := v.Store.GetFinding(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(engagementID) != "" && finding.EngagementID != strings.TrimSpace(engagementID) {
		return nil, errors.New("research: finding engagement scope mismatch")
	}
	if finding.VerificationPolicy != domain.VerificationPolicyResearchRepro {
		return nil, errors.New("research: candidate report requires research_repro finding")
	}
	if finding.Status != domain.FindingStatusVerified {
		return nil, fmt.Errorf("research: candidate report requires verified finding (got %s)", finding.Status)
	}
	meta := parseResearchMetadata(*finding)
	verRec := v.loadVerificationRecord(ctx, *finding)
	rootCause := strings.TrimSpace(v.redactor().RedactString(verRec.RootCause))
	if rootCause == "" {
		return nil, errors.New("research: verified finding has no grounded root cause")
	}

	// Select verified PoC with matching canonical hash and >=2 lab passes.
	pocs, err := v.Store.ListPOCsByFinding(ctx, finding.ID)
	if err != nil {
		return nil, err
	}
	if len(pocs) == 0 {
		return nil, errors.New("research: verified finding has no PoC")
	}
	sort.SliceStable(pocs, func(i, j int) bool {
		if !pocs[i].CreatedAt.Equal(pocs[j].CreatedAt) {
			return pocs[i].CreatedAt.Before(pocs[j].CreatedAt)
		}
		return pocs[i].ID < pocs[j].ID
	})
	var selected *domain.POC
	var selectedPkg *validatedPOCPackage
	var selectedRuns []domain.POCRun
	required := v.Verify.RequiredLabReplays(*finding)
	if required < 2 {
		required = 2
	}
	for i := len(pocs) - 1; i >= 0; i-- {
		p := pocs[i]
		if p.Status != domain.POCStatusVerified {
			continue
		}
		hash := verify.VerificationHash(p.ID, p.ScriptArtifactID, p.ExpectedCheckJSON)
		if strings.TrimSpace(p.VerificationHash) == "" || p.VerificationHash != hash {
			continue
		}
		pkg, perr := v.validatePOCPackage(ctx, *finding, p)
		if perr != nil {
			continue
		}
		runs, rerr := v.matchingLabPasses(ctx, *finding, p)
		if rerr != nil {
			return nil, rerr
		}
		if len(runs) < required {
			continue
		}
		selected = &p
		selectedPkg = pkg
		selectedRuns = runs
		break
	}
	if selected == nil || selectedPkg == nil {
		return nil, errors.New("research: no verified PoC package with sufficient matching lab replays")
	}
	replayIDs := make([]string, 0, len(selectedRuns))
	for _, r := range selectedRuns {
		replayIDs = append(replayIDs, r.ID)
	}
	replayIDs = uniqueSorted(replayIDs)
	verHash := verify.VerificationHash(selected.ID, selected.ScriptArtifactID, selected.ExpectedCheckJSON)

	minArtID := verRec.MinArtID
	minSHA := verRec.MinSHA
	if minArtID != "" {
		art, err := v.Store.GetArtifact(ctx, minArtID)
		if err != nil {
			return nil, fmt.Errorf("research: minimized testcase artifact unavailable: %w", err)
		}
		if art == nil || strings.TrimSpace(art.SHA256) == "" {
			return nil, errors.New("research: minimized testcase artifact metadata missing")
		}
		data, _, rerr := v.Artifacts.Read(ctx, minArtID, 2<<20)
		if rerr != nil {
			return nil, errors.New("research: minimized testcase artifact unreadable")
		}
		got := sha256BytesHex(data)
		if got != art.SHA256 || (minSHA != "" && minSHA != got) {
			return nil, errors.New("research: minimized testcase artifact hash mismatch")
		}
		minSHA = got
	} else if minSHA != "" {
		return nil, errors.New("research: minimized testcase artifact id missing")
	}

	cves := []string{}
	for _, id := range parseStringArrayJSON(finding.CVEIDsJSON) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if strings.HasPrefix(id, "CVE-") {
			cves = append(cves, id)
		}
	}
	for _, id := range parseStringArrayJSONFromMetadata(meta["cve_ids"]) {
		id = strings.ToUpper(strings.TrimSpace(id))
		if strings.HasPrefix(id, "CVE-") {
			cves = append(cves, id)
		}
	}
	if id := strings.ToUpper(strings.TrimSpace(metadataStringValue(meta, "cve_id"))); strings.HasPrefix(id, "CVE-") {
		cves = append(cves, id)
	}
	cves = uniqueSorted(cves)
	kbEntries := map[string]*domain.CVEEntry{}
	kevStatus := "unknown"
	var cvss *CVSSGrounding
	kb := v.kb()
	if kb != nil {
		for _, cve := range cves {
			entry, err := kb.LookupCVE(ctx, cve)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return nil, err
			}
			if entry == nil {
				continue
			}
			kbEntries[cve] = entry
			if entry.CISAKEV {
				kevStatus = "known_exploited"
			} else if kevStatus != "known_exploited" {
				kevStatus = "not_in_kev"
			}
			vector := strings.TrimSpace(entry.CVSSVector)
			if cvss == nil && entry.CVSSScore >= 0 && entry.CVSSScore <= 10 &&
				((entry.CVSSScore > 0) || vector != "") &&
				(vector == "" || validCVSSVector(vector)) {
				cvss = &CVSSGrounding{
					Score: entry.CVSSScore, Vector: vector,
					Source: "kb:" + cve,
				}
			}
		}
	}
	// CVSS is never derived from finding/model metadata; only trusted KB/CVE
	// records with a valid score/vector grounding populate this field.
	refs, err := v.buildReferences(ctx, *finding, cves, kbEntries, kb)
	if err != nil {
		return nil, err
	}
	fix, err := v.buildFixSuggestion(ctx, *finding, meta, rootCause, verRec.FixSummary)
	if err != nil {
		return nil, err
	}
	affected := v.affectedProducts(ctx, *finding, meta)
	steps := []string{}
	for _, raw := range parseStringArrayJSONFromMetadata(meta["reproduction_steps"]) {
		step := strings.TrimSpace(v.redactor().RedactString(raw))
		if step != "" {
			steps = append(steps, step)
		}
	}
	if len(steps) == 0 {
		steps = []string{
			fmt.Sprintf("Prepare verified finding %s (verification hash %s).", finding.ID, verHash),
			fmt.Sprintf("Replay packaged PoC %s (%s) in a clean-state lab replica.", selected.ID, selectedPkg.entrypoint),
			fmt.Sprintf("Confirm %d matching distinct lab_replica passes with the same verification hash.", required),
		}
		if minArtID != "" {
			steps = append(steps, "Use minimized testcase artifact "+minArtID+" (sha256 "+minSHA+").")
		}
	}
	summary := POCSummary{
		PackageArtifactID:       selectedPkg.row.PackageArtifactID,
		ScriptArtifactID:        selected.ScriptArtifactID,
		PackageSHA256:           selectedPkg.packageSHA256,
		VerificationHash:        verHash,
		ReplayRunIDs:            replayIDs,
		MinimizedPoCArtifactID:  minArtID,
		MinimizedTestcaseSHA256: minSHA,
	}
	// Ensure the report builder sees grounded root cause/remediation/steps
	// without overwriting existing metadata values.
	if _, err := v.syncFindingMetadata(ctx, *finding, rootCause, fix.FixSummary, steps, fix); err != nil {
		return nil, err
	}
	renderRes, err := v.Reports.RenderProfileReport(ctx, report.RenderRequest{
		EngagementID: finding.EngagementID,
		RunID:        finding.RunID,
		Profile:      domain.ReportProfileTechnicalWriteup,
		Language:     "en",
		Persist:      true,
	})
	if err != nil {
		return nil, fmt.Errorf("research: render technical_writeup report: %w", err)
	}
	if renderRes.ReportRun == nil || strings.TrimSpace(renderRes.ReportRun.ID) == "" {
		return nil, errors.New("research: technical_writeup report was not persisted")
	}
	reportOut := &CVECandidateReport{
		SchemaVersion:           cveReportSchemaV1,
		Status:                  cveCandidateStatus,
		Title:                   strings.TrimSpace(v.redactor().RedactString(finding.Title)),
		CWEIDs:                  sortedCWEIDs(finding.CWEIDsJSON),
		Affected:                affected,
		Severity:                string(finding.Severity),
		CVSS:                    cvss,
		KEVStatus:               kevStatus,
		RootCause:               rootCause,
		POC:                     summary,
		MinimizedTestcaseSHA256: minSHA,
		ReproductionSteps:       steps,
		FixSuggestion:           fix,
		References:              refs,
		WriteupReportID:         renderRes.ReportRun.ID,
	}
	if reportOut.CWEIDs == nil {
		reportOut.CWEIDs = []string{}
	}
	if reportOut.Affected == nil {
		reportOut.Affected = []AffectedProduct{}
	}
	if reportOut.References == nil {
		reportOut.References = []ReportReference{}
	}
	// The persisted writeup report ID is volatile; persist the writeup
	// separately and keep the deterministic candidate payload free of that ID
	// (the returned struct still carries WriteupReportID for the caller).
	deterministic := *reportOut
	deterministic.WriteupReportID = ""
	raw, err := json.Marshal(deterministic)
	if err != nil {
		return nil, err
	}
	raw = []byte(v.redactor().RedactString(string(raw)))
	art, err := v.Artifacts.Put(ctx, finding.RunID, "research_cve_candidate:"+finding.ID, domain.ArtifactGenerated, "application/json", raw)
	if err != nil {
		return nil, fmt.Errorf("research: store cve candidate artifact: %w", err)
	}
	prov, _ := json.Marshal(map[string]any{
		"kind": "research_cve_candidate", "status": cveCandidateStatus,
		"writeup_report_id": reportOut.WriteupReportID,
		"kev_status":        reportOut.KEVStatus,
		"has_cvss":          reportOut.CVSS != nil,
	})
	if _, err := v.Verify.AddEvidence(ctx, domain.Evidence{
		FindingID: finding.ID, EngagementID: finding.EngagementID, RunID: finding.RunID,
		Kind: domain.EvidenceKindArtifact, Title: "CVE candidate report (candidate_not_submitted)",
		ArtifactID: art.ID, SHA256: art.SHA256, ProvenanceJSON: string(prov),
		Trust: domain.EvidenceTrustDerived, Citation: "research_cve_candidate:" + finding.ID,
		CreatedAt: v.now(),
	}); err != nil {
		return nil, fmt.Errorf("research: store cve candidate evidence: %w", err)
	}
	payload, _ := json.Marshal(map[string]any{
		"finding_id": finding.ID, "engagement_id": finding.EngagementID,
		"status": cveCandidateStatus, "artifact_id": art.ID,
		"writeup_report_id": reportOut.WriteupReportID,
		"kev_status":        reportOut.KEVStatus, "has_cvss": reportOut.CVSS != nil,
		"no_external_submission": true,
	})
	var runPtr *string
	if finding.RunID != "" {
		rid := finding.RunID
		runPtr = &rid
	}
	_, _ = v.Store.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: v.now(), Kind: "research_cve_candidate",
		ActorType: domain.EventActorSystem, ActorID: "research_verifier",
		PayloadJSON: string(payload),
	})
	return reportOut, nil
}

func parseStringArrayJSONFromMetadata(raw any) []string {
	if raw == nil {
		return nil
	}
	if list, ok := raw.([]any); ok {
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	if list, ok := raw.([]string); ok {
		return append([]string(nil), list...)
	}
	return nil
}
