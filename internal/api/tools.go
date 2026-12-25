package api

import (
	"encoding/json"
	"net/http"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/policy"
	"pwnix/internal/toolcatalog"
)

type toolManifestResponse struct {
	Name                string                     `json:"name"`
	Description         string                     `json:"description"`
	Pack                string                     `json:"pack"`
	Class               string                     `json:"class"`
	Image               string                     `json:"image"`
	Risk                string                     `json:"risk"`
	NetworkMode         string                     `json:"network_mode"`
	InputSchema         json.RawMessage            `json:"input_schema"`
	RequiresApproval    bool                       `json:"requires_approval"`
	AllowedRoles        []string                   `json:"allowed_roles"`
	TimeoutMaxS         int                        `json:"timeout_max_s"`
	MaxOutputBytes      int                        `json:"max_output_bytes"`
	Version             string                     `json:"version"`
	Internal            bool                       `json:"internal,omitempty"`
	License             string                     `json:"license,omitempty"`
	LicenseNote         string                     `json:"license_note,omitempty"`
	UsesCredentials     bool                       `json:"uses_credentials,omitempty"`
	DataInputs          []string                   `json:"data_inputs,omitempty"`
	GatewayProtocols    []string                   `json:"gateway_protocols,omitempty"`
	ApprovalClass       string                     `json:"approval_class,omitempty"`
	ActionClasses       map[string]string          `json:"action_classes,omitempty"`
	LabProfile          string                     `json:"lab_profile,omitempty"`
	LabLimits           *toolcatalog.LabLimits     `json:"lab_limits,omitempty"`
	SandboxLimits       *toolcatalog.SandboxLimits `json:"sandbox_limits,omitempty"`
	AttackTechniqueIDs  []string                   `json:"attack_technique_ids,omitempty"`
	RequiresPolicyAllow bool                       `json:"requires_policy_allow,omitempty"`
	// Shared ToolMatrix metadata (H1 additive fields; existing fields above
	// keep their exact meaning/order).
	Source            string   `json:"source"`
	OperatorOnly      bool     `json:"operator_only"`
	PlannerSelectable bool     `json:"planner_selectable"`
	Capabilities      []string `json:"capabilities,omitempty"`
	CapMetric         string   `json:"cap_metric,omitempty"`
	Available         bool     `json:"available"`
	UnavailableReason string   `json:"unavailable_reason,omitempty"`
}

func (s *Server) listTools(w http.ResponseWriter, r *http.Request) {
	manifests, err := toolcatalog.Load()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	matrixEntries, err := engine.BuildToolMatrix(s.deps.Store, nil, domain.EngagementPolicy{}, "", s.deps.Now().UTC(), nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	matrixByKey := make(map[string]engine.ToolMatrixEntry, len(matrixEntries))
	matrixInternalByName := make(map[string]engine.ToolMatrixEntry)
	for _, entry := range matrixEntries {
		matrixByKey[entry.Source+"\x00"+entry.Name] = entry
		switch engine.ToolSource(entry.Source) {
		case engine.ToolSourceInternal, engine.ToolSourceV4, engine.ToolSourceU3,
			engine.ToolSourceU4, engine.ToolSourceU5, engine.ToolSourceU8, engine.ToolSourceV5:
			if _, exists := matrixInternalByName[entry.Name]; !exists {
				matrixInternalByName[entry.Name] = entry
			}
		}
	}
	internalTools := engine.ListInternalTools("")
	out := make([]toolManifestResponse, 0, len(manifests)+len(internalTools))
	for _, m := range manifests {
		roles := append([]string(nil), m.AllowedRoles...)
		if roles == nil {
			roles = []string{}
		}
		risk := m.Risk
		class := m.Class
		networkMode := m.NetworkMode
		requiresApproval := m.RequiresApproval
		approvalClass := m.ApprovalClass
		labProfile := m.LabProfile
		if effective, perr := toolcatalog.ActionPolicyForManifest(m, map[string]any{}); perr == nil {
			risk = effective.Risk
			class = effective.Class
			networkMode = effective.NetworkMode
			requiresApproval = effective.RequiresApproval
			if effective.ApprovalClass != "" {
				approvalClass = effective.ApprovalClass
			}
			labProfile = effective.LabProfile
		} else {
			// Action-based manifests require an action argument; expose their
			// manifest-level policy metadata and apply risk escalations that
			// do not depend on the selected action.
			if policy.IsDangerousApprovalClass(approvalClass) {
				if risk == "low" || risk == "medium" {
					risk = "high"
				}
				requiresApproval = true
			}
			if risk == "high" || risk == "critical" || class == string(policy.ClassAPT) {
				requiresApproval = true
			}
		}
		var actionClasses map[string]string
		if m.ActionClasses != nil {
			actionClasses = make(map[string]string, len(m.ActionClasses))
			for k, v := range m.ActionClasses {
				actionClasses[k] = v
			}
		}
		matrixSource := engine.ToolSourceManifest
		if m.Name == toolcatalog.GatedBashToolName {
			matrixSource = engine.ToolSourceGatedBash
		}
		matrixEntry, ok := matrixByKey[string(matrixSource)+"\x00"+m.Name]
		if !ok {
			matrixEntry = engine.ToolMatrixEntry{
				Name: m.Name, Source: string(matrixSource),
				UnavailableReason: "tool matrix metadata unavailable",
			}
		}
		out = append(out, toolManifestResponse{
			Name:                m.Name,
			Description:         m.Description,
			Pack:                m.Pack,
			Class:               class,
			Image:               m.Image,
			Risk:                risk,
			NetworkMode:         networkMode,
			InputSchema:         m.InputSchema,
			RequiresApproval:    requiresApproval,
			AllowedRoles:        roles,
			TimeoutMaxS:         m.TimeoutMaxS,
			MaxOutputBytes:      m.MaxOutputBytes,
			Version:             m.Version,
			License:             m.License,
			LicenseNote:         m.LicenseNote,
			UsesCredentials:     m.UsesCredentials,
			DataInputs:          append([]string(nil), m.DataInputs...),
			GatewayProtocols:    append([]string(nil), m.GatewayProtocols...),
			ApprovalClass:       approvalClass,
			ActionClasses:       actionClasses,
			LabProfile:          labProfile,
			LabLimits:           cloneLabLimits(m.LabLimits),
			SandboxLimits:       cloneSandboxLimits(m.SandboxLimits),
			AttackTechniqueIDs:  append([]string(nil), m.AttackTechniqueIDs...),
			RequiresPolicyAllow: m.Name == toolcatalog.GatedBashToolName,
			Source:              matrixEntry.Source,
			OperatorOnly:        matrixEntry.OperatorOnly,
			PlannerSelectable:   matrixEntry.PlannerSelectable,
			Capabilities:        append([]string(nil), matrixEntry.Capabilities...),
			CapMetric:           matrixEntry.CapMetric,
			Available:           matrixEntry.Available,
			UnavailableReason:   matrixEntry.UnavailableReason,
		})
	}
	for _, spec := range internalTools {
		roles := append([]string(nil), spec.Roles...)
		if roles == nil {
			roles = []string{}
		}
		meta, metaErr := spec.PolicyMeta(json.RawMessage(`{}`))
		if metaErr != nil {
			// Specs whose policy metadata requires invocation arguments still
			// need complete listing metadata; fall back to conservative
			// static metadata (never expose an argument error in the listing).
			meta = policy.ToolMeta{
				Name:        spec.Name,
				Pack:        spec.Pack,
				Class:       policy.ToolClass(spec.Class),
				NetworkMode: spec.NetworkMode,
				Risk:        "high",
			}
		}
		if meta.Name == "" {
			meta.Name = spec.Name
		}
		requiresApproval := meta.RequiresApproval ||
			meta.Class == policy.ClassWebResearch ||
			meta.Risk == "high" ||
			meta.Risk == "critical" ||
			meta.Class == policy.ClassAPT ||
			policy.IsDangerousApprovalClass(meta.ApprovalClass)
		var actionClasses map[string]string
		if len(meta.ActionClasses) > 0 {
			actionClasses = make(map[string]string, len(meta.ActionClasses))
			for k, v := range meta.ActionClasses {
				actionClasses[k] = v
			}
		}
		matrixEntry, ok := matrixInternalByName[spec.Name]
		if !ok {
			matrixEntry = engine.ToolMatrixEntry{
				Name: spec.Name, Source: string(engine.ToolSourceInternal),
				UnavailableReason: "tool matrix metadata unavailable",
			}
		}
		if metaErr != nil {
			if matrixEntry.Risk != "" {
				meta.Risk = matrixEntry.Risk
			}
			meta.ApprovalClass = matrixEntry.ApprovalClass
			meta.RequiresApproval = matrixEntry.RequiresApproval || meta.Risk == "high" || meta.Risk == "critical"
		}
		out = append(out, toolManifestResponse{
			Name:               spec.Name,
			Description:        spec.Description,
			Pack:               meta.Pack,
			Class:              string(meta.Class),
			Image:              "",
			Risk:               meta.Risk,
			NetworkMode:        meta.NetworkMode,
			InputSchema:        spec.Schema,
			RequiresApproval:   requiresApproval,
			AllowedRoles:       roles,
			TimeoutMaxS:        engine.InternalToolDefaultTimeoutMaxS,
			MaxOutputBytes:     engine.InternalToolMaxOutputBytes,
			Version:            "1",
			Internal:           true,
			License:            spec.License,
			LicenseNote:        spec.LicenseNote,
			ApprovalClass:      meta.ApprovalClass,
			ActionClasses:      actionClasses,
			LabProfile:         meta.LabProfile,
			AttackTechniqueIDs: append([]string(nil), spec.AttackTechniqueIDs...),
			Source:             matrixEntry.Source,
			OperatorOnly:       matrixEntry.OperatorOnly,
			PlannerSelectable:  matrixEntry.PlannerSelectable,
			Capabilities:       append([]string(nil), matrixEntry.Capabilities...),
			CapMetric:          matrixEntry.CapMetric,
			Available:          matrixEntry.Available,
			UnavailableReason:  matrixEntry.UnavailableReason,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func cloneLabLimits(in *toolcatalog.LabLimits) *toolcatalog.LabLimits {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}

func cloneSandboxLimits(in *toolcatalog.SandboxLimits) *toolcatalog.SandboxLimits {
	if in == nil {
		return nil
	}
	cp := *in
	return &cp
}
