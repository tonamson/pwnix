package partnertools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/intel"
	"pwnix/internal/partner"
	"pwnix/internal/policy"
)

const SourceManifestToolName = "partner_source_manifest"

const AnonymityCheckToolName = "partner_anonymity_check"

type Services struct {
	Source *partner.SourceService
	Proof  *partner.ProofService
}

const sourceManifestSchema = `{"type":"object","additionalProperties":false,"required":["operation_id"],"properties":{"operation_id":{"type":"string","minLength":1,"maxLength":128}}}`

func decodeSourceManifestArgs(raw json.RawMessage) (string, error) {
	var in struct {
		OperationID string `json:"operation_id"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return "", err
	}
	id := strings.TrimSpace(in.OperationID)
	if id == "" || len(id) > 128 {
		return "", errors.New("operation_id is required")
	}
	return id, nil
}

var registerMu sync.Mutex
var registered = false

// Spec returns the partner_source_manifest internal tool spec bound to svc.
func Spec(svc *Services) engine.InternalToolSpec {
	return engine.InternalToolSpec{
		Name:        SourceManifestToolName,
		Description: "Return the bounded partner source inventory summary, top findings and artifact IDs for an operation (never full source bytes).",
		Roles:       []string{"analyst", "verifier"}, AllowedRoles: []string{"analyst", "verifier"},
		Schema: json.RawMessage(sourceManifestSchema), AdditionalProperties: false, RequiresApproval: false,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{Name: SourceManifestToolName, Risk: "low", Pack: "partner-ops", Class: "internal", NetworkMode: "local", ApprovalClass: "partner_operation"}, nil
		},
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			id, err := decodeSourceManifestArgs(raw)
			if err != nil {
				return nil, err
			}
			out, _ := json.Marshal(map[string]any{"operation_id": id})
			return json.RawMessage(out), nil
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			if _, err := decodeSourceManifestArgs(canonical); err != nil {
				return nil, err
			}
			return canonical, nil
		},
		Execute: func(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
			if svc == nil || svc.Source == nil {
				return engine.InternalToolResult{}, errors.New("partnertools: source service is not configured")
			}
			id, err := decodeSourceManifestArgs(json.RawMessage(req.CanonicalArgs))
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			summary, findings, artifactIDs, err := svc.Source.ManifestForOperation(ctx, id)
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			if len(findings) > 20 {
				findings = findings[:20]
			}
			top := make([]map[string]any, 0, len(findings))
			for _, f := range findings {
				top = append(top, map[string]any{"id": f.ID, "path": f.Path, "line": f.Line, "severity": f.Severity, "title": f.Title, "kind": f.Kind})
			}
			out, _ := json.Marshal(map[string]any{
				"operation_id": id, "summary": summary, "top_findings": top, "artifact_ids": artifactIDs,
			})
			return engine.InternalToolResult{Output: string(out), ArtifactIDs: artifactIDs}, nil
		},
		License: "MIT", LicenseNote: "in-repo M11 partner source manifest tool",
		GateMode: engine.GateModeReadonlyLocal, NetworkMode: "local", PlannerSelectable: true,
	}
}

func anonymityCheckSpec(svc *Services) engine.InternalToolSpec {
	return engine.InternalToolSpec{
		Name:        AnonymityCheckToolName,
		Description: "Collect an anonymity proof (Tor circuits + leak checks) for a partner operation; records hashes/status only.",
		Roles:       []string{"verifier", "analyst"}, AllowedRoles: []string{"verifier", "analyst"},
		Schema: json.RawMessage(sourceManifestSchema), AdditionalProperties: false, RequiresApproval: true,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{Name: AnonymityCheckToolName, Risk: "medium", Pack: "partner-ops", Class: "internal", NetworkMode: "local", ApprovalClass: "anonymity"}, nil
		},
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			id, err := decodeSourceManifestArgs(raw)
			if err != nil {
				return nil, err
			}
			out, _ := json.Marshal(map[string]any{"operation_id": id})
			return json.RawMessage(out), nil
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			if _, err := decodeSourceManifestArgs(canonical); err != nil {
				return nil, err
			}
			return canonical, nil
		},
		GateMode: engine.GateModeGated, ApprovalKind: domain.ApprovalKindAnonymityConfig,
		ApprovalPayloadBuilder: func(_ context.Context, _ engine.InternalToolGateRequest, canonical json.RawMessage) (json.RawMessage, error) {
			return append(json.RawMessage(nil), canonical...), nil
		},
		TargetExtractor: engine.NoTargetExtractor(), NetworkMode: "local", CapMetric: domain.CapMetricActions,
		PlannerSelectable: false,
		Execute: func(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
			if svc == nil || svc.Proof == nil {
				return engine.InternalToolResult{}, errors.New("partnertools: proof service is not configured")
			}
			opID, err := decodeSourceManifestArgs(json.RawMessage(req.CanonicalArgs))
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			proof, err := svc.Proof.Collect(ctx, partner.ProofRequest{EngagementID: req.EngagementID, RunID: req.RunID, OperationID: opID})
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			out, _ := json.Marshal(map[string]any{
				"proof_id": proof.ID, "status": proof.Status, "exit_fingerprint_hash": proof.ExitFingerprintHash,
				"socks_credential_hash": proof.SocksCredentialHash, "evidence_artifact_id": proof.EvidenceArtifactID,
			})
			return engine.InternalToolResult{Output: string(out)}, nil
		},
		License: "MIT", LicenseNote: "in-repo M11 anonymity proof tool",
	}
}

func RegisterInternalTools(svc *Services) error {
	registerMu.Lock()
	defer registerMu.Unlock()
	if registered {
		return nil
	}
	if err := engine.RegisterInternalTool(Spec(svc)); err != nil {
		return err
	}
	if err := engine.RegisterInternalTool(anonymityCheckSpec(svc)); err != nil {
		return err
	}
	registered = true
	return nil
}
