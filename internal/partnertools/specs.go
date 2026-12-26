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
const DevReportToolName = "partner_dev_report"

type Services struct {
	Source  *partner.SourceService
	Proof   *partner.ProofService
	Reports *partner.DevReportService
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

const devReportSchema = `{"type":"object","additionalProperties":false,"required":["engagement_id","run_id","language"],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128},"run_id":{"type":"string","minLength":1,"maxLength":128},"language":{"type":"string","enum":["en","vi"]}}}`

type devReportArgs struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	Language     string `json:"language"`
}

func decodeDevReportArgs(raw json.RawMessage) (devReportArgs, error) {
	var in devReportArgs
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return in, err
	}
	in.EngagementID = strings.TrimSpace(in.EngagementID)
	in.RunID = strings.TrimSpace(in.RunID)
	in.Language = strings.ToLower(strings.TrimSpace(in.Language))
	if in.EngagementID == "" || len(in.EngagementID) > 128 {
		return in, errors.New("engagement_id is required")
	}
	if in.RunID == "" || len(in.RunID) > 128 {
		return in, errors.New("run_id is required")
	}
	if in.Language != "en" && in.Language != "vi" {
		return in, errors.New("language must be en|vi")
	}
	return in, nil
}

func devReportSpec(svc *Services) engine.InternalToolSpec {
	return engine.InternalToolSpec{
		Name:        DevReportToolName,
		Description: "Generate a grounded simple developer fix report (EN/VI) with raw captured flag values and deterministic Mermaid attack path.",
		Roles:       []string{"reporter"}, AllowedRoles: []string{"reporter"},
		Schema: json.RawMessage(devReportSchema), AdditionalProperties: false, RequiresApproval: false,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{Name: DevReportToolName, Risk: "low", Pack: "partner-ops", Class: "internal", NetworkMode: "local", ApprovalClass: "partner_operation"}, nil
		},
		Validate: func(raw json.RawMessage) (json.RawMessage, error) {
			args, err := decodeDevReportArgs(raw)
			if err != nil {
				return nil, err
			}
			out, _ := json.Marshal(args)
			return json.RawMessage(out), nil
		},
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			if _, err := decodeDevReportArgs(canonical); err != nil {
				return nil, err
			}
			return canonical, nil
		},
		Execute: func(ctx context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
			if svc == nil || svc.Reports == nil {
				return engine.InternalToolResult{}, errors.New("partnertools: dev report service is not configured")
			}
			args, err := decodeDevReportArgs(json.RawMessage(req.CanonicalArgs))
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			if req.EngagementID != "" && args.EngagementID != req.EngagementID {
				return engine.InternalToolResult{}, errors.New("engagement_id does not match the active request")
			}
			rep, err := svc.Reports.Generate(ctx, partner.DevReportRequest{
				EngagementID: args.EngagementID, RunID: args.RunID, Language: args.Language,
			})
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			out, _ := json.Marshal(map[string]any{
				"engagement_id": rep.EngagementID, "run_id": rep.RunID, "language": rep.Language,
				"issue_count": len(rep.Issues), "appendix_count": len(rep.Appendix),
				"artifact_id": rep.ArtifactID, "input_hash": rep.InputHash,
			})
			ids := []string{}
			if rep.ArtifactID != "" {
				ids = append(ids, rep.ArtifactID)
			}
			return engine.InternalToolResult{Output: string(out), ArtifactIDs: ids}, nil
		},
		GateMode: engine.GateModeGated, ApprovalKind: domain.ApprovalKindToolInvocation,
		ApprovalPayloadBuilder: func(_ context.Context, _ engine.InternalToolGateRequest, canonical json.RawMessage) (json.RawMessage, error) {
			return append(json.RawMessage(nil), canonical...), nil
		},
		TargetExtractor: engine.NoTargetExtractor(), NetworkMode: "local", CapMetric: domain.CapMetricActions,
		License: "MIT", LicenseNote: "in-repo M11 partner developer fix report tool",
		PlannerSelectable: false,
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
	if err := engine.RegisterInternalTool(devReportSpec(svc)); err != nil {
		return err
	}
	registered = true
	return nil
}

// RegisterAll is the final-wiring registration entry point for all M11
// partner internal tools.
func RegisterAll(svc *Services) error { return RegisterInternalTools(svc) }
