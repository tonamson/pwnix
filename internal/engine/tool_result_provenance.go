package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/inteltools"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// ToolResultProvenanceMediaType marks dedicated structured tool result
	// provenance artifacts. Legacy manifest provenance strings ("tool:<name>"
	// and "tool:<name>:out:<file>") are never modified or replaced.
	ToolResultProvenanceMediaType = "application/vnd.pwnix.tool-result-provenance+json"

	toolResultProvenanceMaxBytes    = int64(1 << 20)
	toolResultProvenanceMaxArtifact = int64(256 << 20)
)

var (
	// ErrToolResultProvenanceInvalid reports malformed provenance metadata or
	// an unconfigured dependency (generic error, never containing raw values).
	ErrToolResultProvenanceInvalid = errors.New("engine: invalid tool result provenance")
	// ErrToolResultProvenanceHashMismatch reports a tampered, missing or
	// mismatched result/provenance artifact hash.
	ErrToolResultProvenanceHashMismatch = errors.New("engine: tool result provenance hash mismatch")
	// ErrToolResultProvenanceMismatch reports expected-vs-stored provenance
	// metadata disagreement.
	ErrToolResultProvenanceMismatch = errors.New("engine: tool result provenance mismatch")
	// ErrEvidenceLinkInvalid reports an invalid evidence link request,
	// unsealed/raw artifact, missing hash or unconfigured service.
	ErrEvidenceLinkInvalid = errors.New("engine: invalid tool result evidence link")
	// ErrEvidenceLinkScope reports foreign engagement/finding/run references.
	ErrEvidenceLinkScope = errors.New("engine: tool result evidence link scope denied")
	// ErrEvidenceLinkATECClass reports non-target or operator ATEC classes.
	ErrEvidenceLinkATECClass = errors.New("engine: tool result evidence link ATEC class denied")
)

// ToolResultProvenance is the structured provenance binding for one tool
// result. It contains only server-generated IDs and hashes (never raw args,
// output or secrets) and is encoded as JSON into a dedicated content-addressed
// provenance artifact. Existing manifest artifact provenance strings
// ("tool:<toolName>" and "tool:<toolName>:out:<file>") remain byte-identical.
type ToolResultProvenance struct {
	RunID             string `json:"run_id"`
	NodeID            string `json:"node_id"`
	ToolName          string `json:"tool_name"`
	InvocationID      string `json:"invocation_id"`
	CanonicalArgsHash string `json:"canonical_args_hash"`
	ExitCode          int    `json:"exit_code"`
	SHA256            string `json:"sha256"`
}

// ToolResultProvenanceRequest is the input for WriteToolResultProvenance.
// ResultArtifactID must reference an already stored content-addressed result
// artifact whose bytes hash to its recorded SHA256. ResultSHA256, when set,
// must equal that actual hash.
type ToolResultProvenanceRequest struct {
	RunID            string
	NodeID           string
	ToolName         string
	InvocationID     string
	CanonicalArgs    string
	ExitCode         int
	ResultArtifactID string
	ResultSHA256     string
	// Redactor, when configured, rejects identifiers carrying exact operator
	// secrets. Secret-shaped identifiers are always rejected statically.
	Redactor *vault.Redactor
}

// ToolResultCanonicalArgsHash returns "sha256:<hex>" over the canonical JSON
// form of rawArgs. Only the hash is ever persisted; raw arguments (which may
// contain operator secrets) never enter provenance artifacts.
func ToolResultCanonicalArgsHash(rawArgs string) string {
	canonical := canonicalToolCallArgs(rawArgs)
	sum := sha256.Sum256([]byte(canonical))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func toolResultValidHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func toolResultValidSHA256Ref(v string) bool {
	return strings.HasPrefix(v, "sha256:") && toolResultValidHex64(strings.TrimPrefix(v, "sha256:"))
}

func toolResultValidProvenanceID(field, v string) error {
	if v == "" || strings.TrimSpace(v) != v || len(v) > 256 {
		return fmt.Errorf("%w: %s is required", ErrToolResultProvenanceInvalid, field)
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c <= 0x20 || c >= 0x7f {
			return fmt.Errorf("%w: %s contains invalid characters", ErrToolResultProvenanceInvalid, field)
		}
	}
	return nil
}

func validateToolResultProvenanceID(field, value string, redactor *vault.Redactor) error {
	if err := toolResultValidProvenanceID(field, value); err != nil {
		return err
	}
	if redactor != nil && (redactor.ContainsExactSecret(value) || redactor.RedactString(value) != value) {
		return fmt.Errorf("%w: %s contains secret-like content", ErrToolResultProvenanceInvalid, field)
	}
	if inteltools.RedactText(value) != value {
		return fmt.Errorf("%w: %s contains secret-like content", ErrToolResultProvenanceInvalid, field)
	}
	return nil
}

func validateToolResultProvenance(p ToolResultProvenance, redactor *vault.Redactor) error {
	if err := validateToolResultProvenanceID("run_id", p.RunID, redactor); err != nil {
		return err
	}
	if err := validateToolResultProvenanceID("node_id", p.NodeID, redactor); err != nil {
		return err
	}
	if err := validateToolResultProvenanceID("tool_name", p.ToolName, redactor); err != nil {
		return err
	}
	if err := validateToolResultProvenanceID("invocation_id", p.InvocationID, redactor); err != nil {
		return err
	}
	if !toolResultValidSHA256Ref(p.CanonicalArgsHash) {
		return fmt.Errorf("%w: canonical_args_hash is required", ErrToolResultProvenanceInvalid)
	}
	if !toolResultValidHex64(p.SHA256) {
		return fmt.Errorf("%w: sha256 is required", ErrToolResultProvenanceInvalid)
	}
	return nil
}

// ValidateToolResultProvenance validates all required fields, identifier
// bounds and hash formats fail-closed without echoing any values.
func ValidateToolResultProvenance(p ToolResultProvenance) error {
	return validateToolResultProvenance(p, nil)
}

func readVerifiedToolResultArtifact(ctx context.Context, arts *artifacts.Store, rec domain.Artifact) (domain.Artifact, error) {
	if rec.ID == "" || !toolResultValidHex64(rec.SHA256) {
		return domain.Artifact{}, fmt.Errorf("%w: result artifact hash missing", ErrToolResultProvenanceHashMismatch)
	}
	if rec.Size < 0 || rec.Size > toolResultProvenanceMaxArtifact {
		return domain.Artifact{}, fmt.Errorf("%w: result artifact size invalid", ErrToolResultProvenanceInvalid)
	}
	data, loaded, err := arts.Read(ctx, rec.ID, rec.Size+1)
	if err != nil || loaded == nil {
		return domain.Artifact{}, fmt.Errorf("%w: result artifact unreadable", ErrToolResultProvenanceHashMismatch)
	}
	if int64(len(data)) != rec.Size || loaded.Size != rec.Size || loaded.SHA256 != rec.SHA256 {
		return domain.Artifact{}, fmt.Errorf("%w: result artifact metadata mismatch", ErrToolResultProvenanceHashMismatch)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != rec.SHA256 {
		return domain.Artifact{}, fmt.Errorf("%w: result artifact bytes mismatch", ErrToolResultProvenanceHashMismatch)
	}
	return *loaded, nil
}

// WriteToolResultProvenance is the shared writer for manifest and internal
// tool results. It verifies the referenced result artifact actually exists and
// hashes to its recorded SHA256, then stores a dedicated provenance artifact
// whose content and provenance string both contain the structured JSON.
func WriteToolResultProvenance(ctx context.Context, arts *artifacts.Store, req ToolResultProvenanceRequest) (*domain.Artifact, ToolResultProvenance, error) {
	var zero ToolResultProvenance
	if ctx == nil || arts == nil || arts.Records == nil || strings.TrimSpace(arts.Dir) == "" {
		return nil, zero, fmt.Errorf("%w: artifacts store is not configured", ErrToolResultProvenanceInvalid)
	}
	if err := ctx.Err(); err != nil {
		return nil, zero, err
	}
	if err := validateToolResultProvenanceID("run_id", req.RunID, req.Redactor); err != nil {
		return nil, zero, err
	}
	if err := validateToolResultProvenanceID("node_id", req.NodeID, req.Redactor); err != nil {
		return nil, zero, err
	}
	if err := validateToolResultProvenanceID("tool_name", req.ToolName, req.Redactor); err != nil {
		return nil, zero, err
	}
	if err := validateToolResultProvenanceID("invocation_id", req.InvocationID, req.Redactor); err != nil {
		return nil, zero, err
	}
	if req.ResultArtifactID == "" || strings.TrimSpace(req.ResultArtifactID) != req.ResultArtifactID || len(req.ResultArtifactID) > 256 {
		return nil, zero, fmt.Errorf("%w: result artifact id is required", ErrToolResultProvenanceInvalid)
	}
	rec, err := arts.Records.GetArtifact(ctx, req.ResultArtifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, zero, fmt.Errorf("%w: result artifact not found", ErrToolResultProvenanceHashMismatch)
		}
		return nil, zero, fmt.Errorf("%w: load result artifact", ErrToolResultProvenanceInvalid)
	}
	if rec == nil || rec.ID != req.ResultArtifactID {
		return nil, zero, fmt.Errorf("%w: result artifact not found", ErrToolResultProvenanceHashMismatch)
	}
	if rec.MediaType == ToolResultProvenanceMediaType {
		return nil, zero, fmt.Errorf("%w: result artifact must not be a provenance artifact", ErrToolResultProvenanceInvalid)
	}
	if rec.RunID != req.RunID {
		return nil, zero, fmt.Errorf("%w: result artifact belongs to another run", ErrToolResultProvenanceInvalid)
	}
	verified, err := readVerifiedToolResultArtifact(ctx, arts, *rec)
	if err != nil {
		return nil, zero, err
	}
	if req.ResultSHA256 != "" && req.ResultSHA256 != verified.SHA256 {
		return nil, zero, fmt.Errorf("%w: result hash mismatch", ErrToolResultProvenanceHashMismatch)
	}
	prov := ToolResultProvenance{
		RunID:             req.RunID,
		NodeID:            req.NodeID,
		ToolName:          req.ToolName,
		InvocationID:      req.InvocationID,
		CanonicalArgsHash: ToolResultCanonicalArgsHash(req.CanonicalArgs),
		ExitCode:          req.ExitCode,
		SHA256:            verified.SHA256,
	}
	if err := validateToolResultProvenance(prov, req.Redactor); err != nil {
		return nil, zero, err
	}
	provJSON, err := json.Marshal(prov)
	if err != nil {
		return nil, zero, fmt.Errorf("%w: encode provenance", ErrToolResultProvenanceInvalid)
	}
	art, err := arts.Put(ctx, req.RunID, string(provJSON), domain.ArtifactUntrusted, ToolResultProvenanceMediaType, provJSON)
	if err != nil {
		return nil, zero, fmt.Errorf("%w: store provenance artifact", ErrToolResultProvenanceInvalid)
	}
	return art, prov, nil
}

// LoadToolResultProvenance reads and verifies a dedicated provenance artifact:
// its content hash, provenance string binding, JSON structure and field
// validity, and that a matching stored result artifact exists with content
// hashing to the bound SHA256. Tampered, missing or mismatched hashes fail
// closed with generic errors containing no raw values.
func LoadToolResultProvenance(ctx context.Context, arts *artifacts.Store, provenanceArtifactID string) (ToolResultProvenance, error) {
	var zero ToolResultProvenance
	if ctx == nil || arts == nil || arts.Records == nil || strings.TrimSpace(arts.Dir) == "" {
		return zero, fmt.Errorf("%w: artifacts store is not configured", ErrToolResultProvenanceInvalid)
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if provenanceArtifactID == "" || strings.TrimSpace(provenanceArtifactID) != provenanceArtifactID || len(provenanceArtifactID) > 256 {
		return zero, fmt.Errorf("%w: provenance artifact id is required", ErrToolResultProvenanceInvalid)
	}
	data, rec, err := arts.Read(ctx, provenanceArtifactID, toolResultProvenanceMaxBytes+1)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: provenance artifact not found", ErrToolResultProvenanceInvalid)
		}
		return zero, fmt.Errorf("%w: provenance artifact unavailable", ErrToolResultProvenanceInvalid)
	}
	if rec == nil || rec.ID != provenanceArtifactID || rec.MediaType != ToolResultProvenanceMediaType || rec.Trust != domain.ArtifactUntrusted {
		return zero, fmt.Errorf("%w: provenance artifact metadata mismatch", ErrToolResultProvenanceInvalid)
	}
	if int64(len(data)) > toolResultProvenanceMaxBytes {
		return zero, fmt.Errorf("%w: provenance artifact size mismatch", ErrToolResultProvenanceInvalid)
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if !toolResultValidHex64(rec.SHA256) || rec.SHA256 != actual {
		return zero, fmt.Errorf("%w: provenance artifact hash mismatch", ErrToolResultProvenanceHashMismatch)
	}
	if int64(len(data)) != rec.Size {
		return zero, fmt.Errorf("%w: provenance artifact size mismatch", ErrToolResultProvenanceInvalid)
	}
	if rec.Provenance == "" || rec.Provenance != string(data) {
		return zero, fmt.Errorf("%w: provenance string mismatch", ErrToolResultProvenanceHashMismatch)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var prov ToolResultProvenance
	if err := dec.Decode(&prov); err != nil {
		return zero, fmt.Errorf("%w: invalid provenance encoding", ErrToolResultProvenanceInvalid)
	}
	var trailing any
	if err := dec.Decode(&trailing); err == nil {
		return zero, fmt.Errorf("%w: trailing provenance data", ErrToolResultProvenanceInvalid)
	} else if !errors.Is(err, io.EOF) {
		return zero, fmt.Errorf("%w: invalid provenance encoding", ErrToolResultProvenanceInvalid)
	}
	if err := ValidateToolResultProvenance(prov); err != nil {
		return zero, err
	}
	if prov.RunID != rec.RunID {
		return zero, fmt.Errorf("%w: provenance run mismatch", ErrToolResultProvenanceHashMismatch)
	}

	// Resolve and verify the actual result artifact bound by SHA256. Missing
	// rows, missing files, empty hashes or changed bytes all fail closed.
	rows, err := arts.Records.ListArtifactsByRun(ctx, prov.RunID)
	if err != nil {
		return zero, fmt.Errorf("%w: list run artifacts", ErrToolResultProvenanceInvalid)
	}
	found := false
	for i := range rows {
		art := rows[i]
		if art.ID == provenanceArtifactID || art.ID == "" || art.RunID != prov.RunID {
			continue
		}
		if art.MediaType == ToolResultProvenanceMediaType || art.SHA256 != prov.SHA256 || !toolResultValidHex64(art.SHA256) {
			continue
		}
		if _, verr := readVerifiedToolResultArtifact(ctx, arts, art); verr != nil {
			continue
		}
		found = true
		break
	}
	if !found {
		return zero, fmt.Errorf("%w: result artifact missing or hash mismatch", ErrToolResultProvenanceHashMismatch)
	}
	return prov, nil
}

// VerifyToolResultProvenance verifies the stored provenance artifact and
// exact equality with the caller's expected metadata.
func VerifyToolResultProvenance(ctx context.Context, arts *artifacts.Store, provenanceArtifactID string, expected ToolResultProvenance) error {
	if err := ValidateToolResultProvenance(expected); err != nil {
		return err
	}
	loaded, err := LoadToolResultProvenance(ctx, arts, provenanceArtifactID)
	if err != nil {
		return err
	}
	if loaded != expected {
		return fmt.Errorf("%w: expected metadata does not match stored provenance", ErrToolResultProvenanceMismatch)
	}
	return nil
}

// recordToolResultProvenance is the shared additive engine hook for both
// manifest and internal tool outcomes. Existing artifact provenance strings
// are left untouched; a dedicated provenance artifact ID is linked into
// outcome.ArtifactRefs. Missing result artifacts (for example synthetic test
// fixtures or small internal results without an artifact) are a nil-safe
// no-op; actual store errors fail closed to the caller for safe hinting.
func (e *Engine) recordToolResultProvenance(
	ctx context.Context,
	runID, nodeID, toolName, invocationID, canonicalArgs string,
	exitCode int,
	artifactIDs []string,
	outcome *agents.ToolCallOutcome,
) (bool, error) {
	if e == nil || e.Artifacts == nil || e.Artifacts.Records == nil || strings.TrimSpace(e.Artifacts.Dir) == "" || outcome == nil {
		return false, nil
	}
	if strings.TrimSpace(invocationID) == "" || strings.TrimSpace(toolName) == "" {
		return false, nil
	}
	seen := map[string]bool{}
	sawArtifactID := false
	for _, rawID := range artifactIDs {
		id := strings.TrimSpace(rawID)
		if id == "" || seen[id] {
			continue
		}
		sawArtifactID = true
		seen[id] = true
		rec, err := e.Artifacts.Records.GetArtifact(ctx, id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return false, fmt.Errorf("engine: load tool result artifact for provenance: %w", err)
		}
		if rec == nil || rec.ID == "" || rec.MediaType == ToolResultProvenanceMediaType {
			continue
		}
		art, _, err := WriteToolResultProvenance(ctx, e.Artifacts, ToolResultProvenanceRequest{
			RunID:            runID,
			NodeID:           nodeID,
			ToolName:         toolName,
			InvocationID:     invocationID,
			CanonicalArgs:    canonicalArgs,
			ExitCode:         exitCode,
			ResultArtifactID: id,
			Redactor:         e.effectiveRedactor(),
		})
		if err != nil {
			return false, err
		}
		linked := false
		if art != nil && art.ID != "" {
			outcome.ArtifactRefs = mergeUniqueRefs(outcome.ArtifactRefs, []string{art.ID})
			outcome.Trust = ToolResultTrustUntrusted
			linked = true
		}
		return linked, nil
	}
	if sawArtifactID {
		return false, fmt.Errorf("%w: stored result artifact missing", ErrToolResultProvenanceHashMismatch)
	}
	return false, nil
}

func (e *Engine) recordManifestToolResultProvenance(ctx context.Context, run *domain.Run, node *domain.Node, toolName string, inv domain.ToolInvocation, callArgs string, outcome *agents.ToolCallOutcome) bool {
	if e == nil || outcome == nil || run == nil || node == nil {
		return false
	}
	args := inv.ArgsJSON
	if strings.TrimSpace(args) == "" {
		args = callArgs
	}
	linked, err := e.recordToolResultProvenance(ctx, run.ID, node.ID, toolName, inv.ID, args, inv.ExitCode, outcome.ArtifactIDs, outcome)
	if err != nil {
		outcome.Hint = redactOutcomeText(e.effectiveRedactor(), strings.TrimSpace(outcome.Hint+"; tool result provenance storage failed"))
		return false
	}
	return linked
}

// verifyToolResultProvenanceInvocation verifies the stored ToolInvocation
// referenced by provenance exists, is terminal and binds the same run, node,
// tool, exit code and canonical arguments hash.
func verifyToolResultProvenanceInvocation(ctx context.Context, st *store.Store, prov ToolResultProvenance) error {
	if st == nil {
		return fmt.Errorf("%w: store is not configured", ErrEvidenceLinkInvalid)
	}
	inv, err := st.GetToolInvocation(ctx, prov.InvocationID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: tool invocation not found", ErrEvidenceLinkInvalid)
		}
		return fmt.Errorf("%w: load tool invocation", ErrEvidenceLinkInvalid)
	}
	if inv == nil || inv.ID != prov.InvocationID || inv.RunID != prov.RunID ||
		inv.NodeID != prov.NodeID || inv.ToolName != prov.ToolName || inv.ExitCode != prov.ExitCode {
		return fmt.Errorf("%w: tool invocation binding mismatch", ErrEvidenceLinkInvalid)
	}
	if inv.Status != domain.InvocationDone && inv.Status != domain.InvocationFailed {
		return fmt.Errorf("%w: tool invocation is not terminal", ErrEvidenceLinkInvalid)
	}
	if ToolResultCanonicalArgsHash(inv.ArgsJSON) != prov.CanonicalArgsHash {
		return fmt.Errorf("%w: tool invocation args hash mismatch", ErrEvidenceLinkInvalid)
	}
	return nil
}

// ToolResultEvidenceLinkRequest binds one stored sealed ATEC target evidence
// capture and its hashes to an existing finding evidence row together with the
// tool result provenance metadata. Only IDs and hashes are persisted.
type ToolResultEvidenceLinkRequest struct {
	EngagementID         string
	FindingID            string
	CaptureID            string
	Provenance           ToolResultProvenance
	ProvenanceArtifactID string
}

// LinkToolResultEvidence links sealed authorized target evidence (ATEC
// target_evidence class only) to a finding through the existing evidence
// service's Verify.AddEvidence path. Raw/unsealed artifacts, missing hashes,
// foreign engagement/finding/run references, lab-seed captures and
// operator-class secrets are rejected fail-closed. It never uses the P1
// request/response traffic binding and stores only capture IDs/hashes and
// provenance metadata.
func LinkToolResultEvidence(ctx context.Context, svc *evidence.Service, req ToolResultEvidenceLinkRequest) (domain.Evidence, error) {
	var zero domain.Evidence
	if svc == nil || svc.Store == nil || svc.Artifacts == nil || svc.Verify == nil || svc.Verify.Store == nil {
		return zero, fmt.Errorf("%w: evidence service is not configured", ErrEvidenceLinkInvalid)
	}
	if ctx == nil {
		return zero, fmt.Errorf("%w: context is required", ErrEvidenceLinkInvalid)
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	requireTrimmed := func(field, value string) (string, error) {
		if value == "" || strings.TrimSpace(value) != value || len(value) > 256 {
			return "", fmt.Errorf("%w: %s is required", ErrEvidenceLinkInvalid, field)
		}
		return value, nil
	}
	engID, err := requireTrimmed("engagement_id", req.EngagementID)
	if err != nil {
		return zero, err
	}
	findingID, err := requireTrimmed("finding_id", req.FindingID)
	if err != nil {
		return zero, err
	}
	captureID, err := requireTrimmed("capture_id", req.CaptureID)
	if err != nil {
		return zero, err
	}
	if err := validateToolResultProvenance(req.Provenance, svc.Redactor); err != nil {
		return zero, fmt.Errorf("%w: invalid provenance metadata", ErrEvidenceLinkInvalid)
	}
	provArtifactID, err := requireTrimmed("provenance_artifact_id", req.ProvenanceArtifactID)
	if err != nil {
		return zero, err
	}
	if err := VerifyToolResultProvenance(ctx, svc.Artifacts, provArtifactID, req.Provenance); err != nil {
		return zero, fmt.Errorf("%w: provenance artifact verification failed", ErrEvidenceLinkInvalid)
	}

	finding, err := svc.Store.GetFinding(ctx, findingID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: finding not found", ErrEvidenceLinkScope)
		}
		return zero, fmt.Errorf("%w: load finding", ErrEvidenceLinkInvalid)
	}
	if finding == nil || finding.EngagementID != engID {
		return zero, fmt.Errorf("%w: finding belongs to another engagement", ErrEvidenceLinkScope)
	}
	run, err := svc.Store.GetRun(ctx, req.Provenance.RunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: run not found", ErrEvidenceLinkScope)
		}
		return zero, fmt.Errorf("%w: load run", ErrEvidenceLinkInvalid)
	}
	if run == nil || run.EngagementID != engID {
		return zero, fmt.Errorf("%w: run belongs to another engagement", ErrEvidenceLinkScope)
	}
	if finding.RunID != "" && finding.RunID != req.Provenance.RunID {
		return zero, fmt.Errorf("%w: finding belongs to another run", ErrEvidenceLinkScope)
	}
	if err := verifyToolResultProvenanceInvocation(ctx, svc.Store, req.Provenance); err != nil {
		return zero, err
	}

	cap, err := svc.Store.GetEvidenceCapture(ctx, captureID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: evidence capture not found", ErrEvidenceLinkScope)
		}
		return zero, fmt.Errorf("%w: load evidence capture", ErrEvidenceLinkInvalid)
	}
	if cap == nil || cap.EngagementID != engID {
		return zero, fmt.Errorf("%w: evidence capture belongs to another engagement", ErrEvidenceLinkScope)
	}
	if cap.FindingID != "" && cap.FindingID != findingID {
		return zero, fmt.Errorf("%w: evidence capture belongs to another finding", ErrEvidenceLinkScope)
	}
	if cap.RunID != req.Provenance.RunID {
		return zero, fmt.Errorf("%w: evidence capture belongs to another run", ErrEvidenceLinkScope)
	}
	if cap.NodeID != "" && cap.NodeID != req.Provenance.NodeID {
		return zero, fmt.Errorf("%w: evidence capture belongs to another node", ErrEvidenceLinkScope)
	}
	if cap.Custody == domain.CustodyPurged || !cap.PurgedAt.IsZero() {
		return zero, fmt.Errorf("%w: evidence capture is purged or custody-inactive", ErrEvidenceLinkInvalid)
	}
	if cap.Class == domain.SecretClassOperator || cap.OriginClass == domain.SecretClassOperator {
		return zero, fmt.Errorf("%w: operator-class secrets are never linked", ErrEvidenceLinkATECClass)
	}
	if cap.Class != domain.SecretClassTargetEvidence || cap.OriginClass != domain.SecretClassTargetEvidence {
		return zero, fmt.Errorf("%w: only authorized target evidence ATEC class may be linked", ErrEvidenceLinkATECClass)
	}
	if cap.MediaType != evidence.SealedEvidenceMediaType {
		return zero, fmt.Errorf("%w: evidence capture is not sealed", ErrEvidenceLinkInvalid)
	}
	if err := cap.Validate(); err != nil {
		return zero, fmt.Errorf("%w: evidence capture metadata invalid", ErrEvidenceLinkInvalid)
	}
	if !toolResultValidSHA256Ref(cap.PlaintextSHA256) || !toolResultValidSHA256Ref(cap.CiphertextSHA256) {
		return zero, fmt.Errorf("%w: evidence capture hashes missing", ErrEvidenceLinkInvalid)
	}
	if cap.ArtifactID == "" || cap.StorageRef != "artifact:"+cap.ArtifactID {
		return zero, fmt.Errorf("%w: evidence capture artifact binding mismatch", ErrEvidenceLinkInvalid)
	}
	rec, err := svc.Store.GetArtifact(ctx, cap.ArtifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: sealed evidence artifact not found", ErrEvidenceLinkInvalid)
		}
		return zero, fmt.Errorf("%w: load sealed evidence artifact", ErrEvidenceLinkInvalid)
	}
	if rec == nil || rec.ID != cap.ArtifactID {
		return zero, fmt.Errorf("%w: sealed evidence artifact not found", ErrEvidenceLinkInvalid)
	}
	if rec.MediaType != evidence.SealedEvidenceMediaType {
		return zero, fmt.Errorf("%w: evidence artifact is raw or unsealed", ErrEvidenceLinkInvalid)
	}
	if rec.Trust != domain.ArtifactGenerated {
		return zero, fmt.Errorf("%w: evidence artifact trust mismatch", ErrEvidenceLinkInvalid)
	}
	if rec.RunID != cap.RunID {
		return zero, fmt.Errorf("%w: evidence artifact belongs to another run", ErrEvidenceLinkScope)
	}
	if !toolResultValidHex64(rec.SHA256) {
		return zero, fmt.Errorf("%w: evidence artifact hash missing", ErrEvidenceLinkInvalid)
	}
	if cap.CiphertextSHA256 != "sha256:"+rec.SHA256 {
		return zero, fmt.Errorf("%w: evidence artifact hash mismatch", ErrEvidenceLinkInvalid)
	}
	if rec.Size <= 0 || rec.Size > toolResultProvenanceMaxArtifact {
		return zero, fmt.Errorf("%w: evidence artifact size invalid", ErrEvidenceLinkInvalid)
	}
	data, readRec, err := svc.Artifacts.Read(ctx, rec.ID, rec.Size+1)
	if err != nil || readRec == nil {
		return zero, fmt.Errorf("%w: sealed evidence artifact unreadable", ErrEvidenceLinkInvalid)
	}
	if int64(len(data)) != rec.Size || readRec.SHA256 != rec.SHA256 {
		return zero, fmt.Errorf("%w: sealed evidence artifact metadata mismatch", ErrEvidenceLinkInvalid)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != rec.SHA256 {
		return zero, fmt.Errorf("%w: sealed evidence artifact hash mismatch", ErrEvidenceLinkInvalid)
	}

	provenance := map[string]any{
		"evidence_capture_id":    cap.ID,
		"secret_class":           string(cap.Class),
		"origin_class":           string(cap.OriginClass),
		"evidence_kind":          string(cap.Kind),
		"artifact_id":            cap.ArtifactID,
		"artifact_sha256":        rec.SHA256,
		"plaintext_sha256":       cap.PlaintextSHA256,
		"ciphertext_sha256":      cap.CiphertextSHA256,
		"size_bytes":             cap.SizeBytes,
		"run_id":                 req.Provenance.RunID,
		"node_id":                req.Provenance.NodeID,
		"tool_name":              req.Provenance.ToolName,
		"invocation_id":          req.Provenance.InvocationID,
		"canonical_args_hash":    req.Provenance.CanonicalArgsHash,
		"exit_code":              req.Provenance.ExitCode,
		"tool_result_sha256":     req.Provenance.SHA256,
		"provenance_artifact_id": req.ProvenanceArtifactID,
		"link_source":            "tool_result_provenance",
	}
	provenanceJSON, err := json.Marshal(provenance)
	if err != nil {
		return zero, fmt.Errorf("%w: encode evidence provenance", ErrEvidenceLinkInvalid)
	}
	evidenceRow := domain.Evidence{
		EngagementID:   engID,
		RunID:          req.Provenance.RunID,
		FindingID:      findingID,
		Kind:           domain.EvidenceKindArtifact,
		Title:          "tool result sealed evidence " + cap.ID,
		ArtifactID:     cap.ArtifactID,
		SHA256:         rec.SHA256,
		ProvenanceJSON: string(provenanceJSON),
		Trust:          domain.EvidenceTrustDerived,
	}
	linked, err := svc.Verify.AddEvidence(ctx, evidenceRow)
	if err != nil {
		return zero, fmt.Errorf("%w: link finding evidence", ErrEvidenceLinkInvalid)
	}
	return linked, nil
}
