package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// Traffic evidence binding (Priority 1, ARTEX parity).
//
// A finding created with a captured request/response pair persists both exact
// payloads as authorized target evidence through the V5 evidence service:
// AES-256-GCM sealed artifacts, hash-chained custody entries, scoped
// exemptions and access audit. The finding row stores only a summary binding
// (evidence IDs, artifact IDs, SHA-256 hashes and masked previews) in
// metadata_json["traffic_evidence"]; raw payload bytes never enter finding
// metadata, events, access logs or SQLite.

const (
	// TrafficMetadataKey is the findings.metadata_json key holding the traffic
	// evidence binding summary.
	TrafficMetadataKey = "traffic_evidence"

	trafficCaptureSourceDefault = "finding_traffic"
	trafficRoleRequest          = "request"
	trafficRoleResponse         = "response"
	trafficRollbackTimeout      = 5 * time.Second
)

// ErrTrafficRollbackFailed reports that compensating a failed traffic evidence
// binding did not complete; callers must retain the finding so evidence
// linkage is not silently lost and operator remediation stays possible.
var ErrTrafficRollbackFailed = errors.New("evidence: traffic capture rollback failed")

// TrafficPayload describes one side of a captured HTTP request/response pair.
// When Payload is non-empty its exact bytes (UTF-8 string) are captured
// verbatim. Otherwise the structured fields are deterministically encoded as
// JSON (encoding/json sorts header map keys).
type TrafficPayload struct {
	Method  string              `json:"method,omitempty"`
	URL     string              `json:"url,omitempty"`
	Status  int                 `json:"status,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    string              `json:"body,omitempty"`
	Payload string              `json:"payload,omitempty"`
}

// Bytes returns the exact payload bytes that are sealed as target evidence and
// hashed for the binding. Empty payloads are rejected; callers must supply
// either a structured request/response or an explicit raw payload.
func (p TrafficPayload) Bytes() ([]byte, error) {
	if p.Payload != "" {
		return []byte(p.Payload), nil
	}
	if strings.TrimSpace(p.Method) == "" && strings.TrimSpace(p.URL) == "" &&
		p.Status == 0 && len(p.Headers) == 0 && p.Body == "" {
		return nil, errors.New("evidence: traffic payload is required")
	}
	cp := p
	cp.Payload = ""
	raw, err := json.Marshal(cp)
	if err != nil {
		return nil, fmt.Errorf("evidence: encode traffic payload: %w", err)
	}
	return raw, nil
}

// TrafficBindingRequest is the input for binding a request/response pair to a
// finding that already exists in the store.
type TrafficBindingRequest struct {
	EngagementID    string
	RunID           string
	NodeID          string
	FindingID       string
	Request         TrafficPayload
	Response        TrafficPayload
	CaptureSource   string
	ScopeRef        string
	ApprovalID      string
	ArtifactID      string
	ExemptionScopes []string
	CapturedBy      string
}

// TrafficEvidenceRef is the non-sensitive binding for one payload capture.
type TrafficEvidenceRef struct {
	EvidenceID       string `json:"evidence_id"`
	CaptureID        string `json:"capture_id"`
	ArtifactID       string `json:"artifact_id"`
	SHA256           string `json:"sha256"`
	CiphertextSHA256 string `json:"ciphertext_sha256"`
	SizeBytes        int64  `json:"size_bytes"`
	MaskedPreview    string `json:"masked_preview"`
	RawAvailable     bool   `json:"raw_available"`
	RawReadPath      string `json:"raw_read_path"`
}

// TrafficEvidence is the finding-level binding summary persisted in
// metadata_json["traffic_evidence"] and returned by the findings API.
type TrafficEvidence struct {
	FindingID      string             `json:"finding_id"`
	Request        TrafficEvidenceRef `json:"request"`
	Response       TrafficEvidenceRef `json:"response"`
	EvidenceIDs    []string           `json:"evidence_ids"`
	RequestSHA256  string             `json:"request_sha256"`
	ResponseSHA256 string             `json:"response_sha256"`
	CapturedAt     time.Time          `json:"captured_at"`
	CaptureSource  string             `json:"capture_source,omitempty"`
}

func trafficFormat(data []byte) string {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return "binary"
	}
	if json.Valid(bytes.TrimSpace(data)) {
		return "json"
	}
	return "text"
}

func defaultTrafficExemptionScopes() []string {
	return []string{
		domain.EvidenceScopeUI,
		domain.EvidenceScopeVerifier,
		domain.EvidenceScopeReport,
		domain.EvidenceScopeExport,
	}
}

func trafficEvidenceRef(cap domain.EvidenceCapture) TrafficEvidenceRef {
	preview := strings.TrimSpace(cap.MaskedPreview)
	if preview == "" {
		preview = "[MASKED:" + string(cap.Kind) + "]"
	}
	return TrafficEvidenceRef{
		EvidenceID:       cap.ID,
		CaptureID:        cap.ID,
		ArtifactID:       cap.ArtifactID,
		SHA256:           cap.PlaintextSHA256,
		CiphertextSHA256: cap.CiphertextSHA256,
		SizeBytes:        cap.SizeBytes,
		MaskedPreview:    preview,
		RawAvailable: cap.Class == domain.SecretClassTargetEvidence &&
			cap.RawReadable && cap.Custody != domain.CustodyPurged && cap.PurgedAt.IsZero(),
		RawReadPath: "/api/v1/evidence/" + url.PathEscape(cap.ID) + "/raw",
	}
}

// CaptureFindingTraffic captures the exact request and response payloads as
// target-evidence captures linked to findingID. Operator secrets anywhere in
// the payloads or binding metadata fail closed (ErrOperatorSecretInTarget)
// before any artifact is stored. Both captures are rolled back if the second
// capture or the finding metadata update fails.
func (s *Service) CaptureFindingTraffic(ctx context.Context, in TrafficBindingRequest) (TrafficEvidence, error) {
	var zero TrafficEvidence
	if s == nil || s.Store == nil || s.Artifacts == nil || s.Sealer == nil || s.Verify == nil {
		return zero, errors.New("evidence: service store/artifacts/sealer/verify are not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if strings.TrimSpace(in.EngagementID) == "" || strings.TrimSpace(in.FindingID) == "" {
		return zero, fmt.Errorf("%w: traffic evidence requires engagement_id and finding_id", ErrEvidenceScopeRequired)
	}
	if strings.TrimSpace(in.FindingID) != in.FindingID || strings.TrimSpace(in.EngagementID) != in.EngagementID {
		return zero, fmt.Errorf("%w: traffic evidence binding is malformed", ErrEvidenceScopeRequired)
	}
	finding, err := s.Store.GetFinding(ctx, in.FindingID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return zero, fmt.Errorf("%w: finding %q is not bound to engagement %q", ErrEvidenceScopeRequired, in.FindingID, in.EngagementID)
		}
		return zero, err
	}
	if finding.EngagementID != in.EngagementID {
		return zero, fmt.Errorf("%w: finding %q belongs to another engagement", ErrEvidenceScopeRequired, in.FindingID)
	}
	reqBytes, err := in.Request.Bytes()
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrEvidenceScopeRequired, err)
	}
	respBytes, err := in.Response.Bytes()
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrEvidenceScopeRequired, err)
	}
	reqHash := sha256Ref(reqBytes)
	respHash := sha256Ref(respBytes)
	scopes := in.ExemptionScopes
	if len(scopes) == 0 {
		scopes = defaultTrafficExemptionScopes()
	}
	if _, err := normalizeRequestedScopes(scopes); err != nil {
		return zero, err
	}
	source := strings.TrimSpace(in.CaptureSource)
	if source == "" {
		source = trafficCaptureSourceDefault
	}
	capturedBy := strings.TrimSpace(in.CapturedBy)
	if capturedBy == "" {
		capturedBy = "operator"
	}
	sourceArtifactID := in.ArtifactID
	sourceArtifactSHA := ""
	if sourceArtifactID != "" {
		if strings.TrimSpace(sourceArtifactID) != sourceArtifactID {
			return zero, fmt.Errorf("%w: traffic source artifact id is malformed", ErrEvidenceScopeRequired)
		}
		art, aerr := s.Store.GetArtifact(ctx, sourceArtifactID)
		if aerr != nil {
			if errors.Is(aerr, store.ErrNotFound) {
				return zero, fmt.Errorf("%w: traffic source artifact %q is not bound to engagement %q", ErrEvidenceScopeRequired, sourceArtifactID, in.EngagementID)
			}
			return zero, aerr
		}
		if strings.TrimSpace(art.RunID) == "" {
			return zero, fmt.Errorf("%w: traffic source artifact %q is not bound to a run", ErrEvidenceScopeRequired, sourceArtifactID)
		}
		expectedRunID := strings.TrimSpace(in.RunID)
		if expectedRunID == "" {
			expectedRunID = strings.TrimSpace(finding.RunID)
		}
		if expectedRunID != "" && art.RunID != expectedRunID {
			return zero, fmt.Errorf("%w: traffic source artifact %q belongs to another run", ErrEvidenceScopeRequired, sourceArtifactID)
		}
		run, rerr := s.Store.GetRun(ctx, art.RunID)
		if rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				return zero, fmt.Errorf("%w: traffic source artifact run is not authorized", ErrEvidenceScopeRequired)
			}
			return zero, rerr
		}
		if run.EngagementID != in.EngagementID {
			return zero, fmt.Errorf("%w: traffic source artifact %q belongs to another engagement", ErrEvidenceScopeRequired, sourceArtifactID)
		}
		sourceArtifactSHA = art.SHA256
	}
	prov := map[string]any{
		"traffic_binding": true,
		"traffic_role":    trafficRoleRequest,
		"finding_id":      in.FindingID,
		"request_sha256":  reqHash,
		"response_sha256": respHash,
		"capture_source":  source,
	}
	if sourceArtifactID != "" {
		prov["source_artifact_id"] = sourceArtifactID
		prov["source_artifact_sha256"] = sourceArtifactSHA
	}
	if strings.TrimSpace(in.ScopeRef) != "" {
		prov["scope_ref"] = strings.TrimSpace(in.ScopeRef)
	}
	if strings.TrimSpace(in.ApprovalID) != "" {
		prov["approval_id"] = strings.TrimSpace(in.ApprovalID)
	}
	provReq, err := json.Marshal(prov)
	if err != nil {
		return zero, fmt.Errorf("evidence: encode traffic request provenance: %w", err)
	}
	prov["traffic_role"] = trafficRoleResponse
	provResp, err := json.Marshal(prov)
	if err != nil {
		return zero, fmt.Errorf("evidence: encode traffic response provenance: %w", err)
	}

	capture := func(role string, payload []byte, provJSON []byte) (domain.EvidenceCapture, error) {
		return s.Capture(ctx, CaptureRequest{
			EngagementID:           in.EngagementID,
			RunID:                  in.RunID,
			NodeID:                 in.NodeID,
			FindingID:              in.FindingID,
			Class:                  domain.SecretClassTargetEvidence,
			Kind:                   domain.EvidenceKindOther,
			Format:                 trafficFormat(payload),
			Source:                 source,
			SourceRef:              role,
			Data:                   payload,
			ProvenanceJSON:         json.RawMessage(provJSON),
			RequestExemptionScopes: scopes,
			CapturedBy:             capturedBy,
		})
	}

	reqCap, err := capture(trafficRoleRequest, reqBytes, provReq)
	if err != nil {
		return zero, err
	}
	created := []domain.EvidenceCapture{reqCap}
	rollback := func(cause error) (TrafficEvidence, error) {
		if rollbackErr := s.rollbackTrafficCaptures(ctx, created); rollbackErr != nil {
			return zero, trafficRollbackError(cause, rollbackErr)
		}
		return zero, cause
	}
	if reqCap.PlaintextSHA256 != reqHash {
		return rollback(fmt.Errorf("%w: traffic request hash mismatch", ErrEvidenceHashMismatch))
	}
	respCap, err := capture(trafficRoleResponse, respBytes, provResp)
	if err != nil {
		return rollback(err)
	}
	created = append(created, respCap)
	if respCap.PlaintextSHA256 != respHash {
		return rollback(fmt.Errorf("%w: traffic response hash mismatch", ErrEvidenceHashMismatch))
	}

	out := TrafficEvidence{
		FindingID:      in.FindingID,
		Request:        trafficEvidenceRef(reqCap),
		Response:       trafficEvidenceRef(respCap),
		EvidenceIDs:    []string{reqCap.ID, respCap.ID},
		RequestSHA256:  reqHash,
		ResponseSHA256: respHash,
		CapturedAt:     s.nowUTC(),
		CaptureSource:  source,
	}
	if err := s.persistTrafficMetadata(ctx, in.FindingID, out); err != nil {
		return rollback(err)
	}
	return out, nil
}

func (s *Service) persistTrafficMetadata(ctx context.Context, findingID string, traffic TrafficEvidence) error {
	finding, err := s.Store.GetFinding(ctx, findingID)
	if err != nil {
		return err
	}
	obj := map[string]any{}
	if strings.TrimSpace(finding.MetadataJSON) != "" {
		if err := json.Unmarshal([]byte(finding.MetadataJSON), &obj); err != nil {
			return fmt.Errorf("evidence: finding metadata is not a JSON object: %w", err)
		}
	}
	obj[TrafficMetadataKey] = traffic
	raw, err := json.Marshal(obj)
	if err != nil {
		return fmt.Errorf("evidence: encode finding traffic metadata: %w", err)
	}
	if len(raw) > 64*1024 {
		return fmt.Errorf("%w: finding traffic metadata exceeds metadata limit", ErrEvidenceScopeRequired)
	}
	return s.Store.UpdateFindingMetadata(ctx, findingID, string(raw), s.nowUTC())
}

func trafficRollbackError(cause, rollbackErr error) error {
	return errors.Join(cause, fmt.Errorf("%w: %w", ErrTrafficRollbackFailed, rollbackErr))
}

// rollbackTrafficCaptures compensates captures persisted by a failed binding.
// It always runs on a detached bounded context so request cancellation cannot
// skip cleanup, returns every cleanup failure, and keeps registry/raw
// protection for any capture whose rollback failed.
func (s *Service) rollbackTrafficCaptures(ctx context.Context, captures []domain.EvidenceCapture) error {
	if s == nil || s.Store == nil {
		return errors.New("evidence: service store is not configured for traffic rollback")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), trafficRollbackTimeout)
	defer cancel()
	reg := s.ensureRegistry()
	var errs []error
	for i := len(captures) - 1; i >= 0; i-- {
		cap := captures[i]
		capFailed := false
		verifyEvidenceID := ""
		rows, listErr := s.Store.ListEvidenceByFinding(rollbackCtx, cap.FindingID)
		if listErr != nil {
			errs = append(errs, fmt.Errorf("list evidence for capture %s: %w", cap.ID, listErr))
			capFailed = true
		} else {
			for _, ev := range rows {
				if ev.ArtifactID == cap.ArtifactID {
					verifyEvidenceID = ev.ID
					break
				}
			}
		}
		if err := s.Store.RollbackEvidenceCaptureWrites(rollbackCtx, cap.ID, verifyEvidenceID); err != nil {
			errs = append(errs, fmt.Errorf("rollback capture %s: %w", cap.ID, err))
			capFailed = true
		}
		if s.Artifacts != nil && cap.ArtifactID != "" && !capFailed {
			if _, err := s.Artifacts.DeleteIfUnreferenced(rollbackCtx, cap.ArtifactID); err != nil {
				errs = append(errs, fmt.Errorf("delete capture artifact %s: %w", cap.ID, err))
				capFailed = true
			}
		}
		if reg != nil && !capFailed {
			reg.Remove(cap.ID)
		}
	}
	return errors.Join(errs...)
}

// ParseTrafficEvidenceMetadata extracts the persisted finding traffic binding
// summary from metadata_json. It returns false when no binding is present or
// the stored value is malformed.
func ParseTrafficEvidenceMetadata(metadataJSON string) (TrafficEvidence, bool) {
	var wrapper map[string]json.RawMessage
	if err := json.Unmarshal([]byte(metadataJSON), &wrapper); err != nil {
		return TrafficEvidence{}, false
	}
	raw, ok := wrapper[TrafficMetadataKey]
	if !ok || len(raw) == 0 {
		return TrafficEvidence{}, false
	}
	var traffic TrafficEvidence
	if err := json.Unmarshal(raw, &traffic); err != nil {
		return TrafficEvidence{}, false
	}
	if traffic.FindingID == "" || len(traffic.EvidenceIDs) == 0 {
		return TrafficEvidence{}, false
	}
	return traffic, true
}

// TrafficRoleForCapture returns the request/response role recorded in a
// traffic capture provenance or empty string for non-traffic evidence.
func TrafficRoleForCapture(cap domain.EvidenceCapture) string {
	var meta map[string]any
	if err := json.Unmarshal([]byte(cap.ProvenanceJSON), &meta); err == nil {
		if role, ok := meta["traffic_role"].(string); ok {
			switch role {
			case trafficRoleRequest, trafficRoleResponse:
				return role
			}
		}
	}
	switch cap.SourceRef {
	case trafficRoleRequest, trafficRoleResponse:
		return cap.SourceRef
	}
	return ""
}
