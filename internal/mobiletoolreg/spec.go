// Package mobiletoolreg registers the pure M10 mobile internal tool
// mobile_frida_catalog. It lives outside internal/mobiletools because
// mobiletools is imported by toolcatalog/toolexec, which internal/engine
// imports; placing the engine adapter here avoids an import cycle.
package mobiletoolreg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/intel"
	"pwnix/internal/mobiletools"
	"pwnix/internal/policy"
)

const ToolName = "mobile_frida_catalog"

const schemaJSON = `{"type":"object","additionalProperties":false,"required":["engagement_id"],"properties":{"engagement_id":{"type":"string","minLength":1,"maxLength":128},"script_id":{"type":"string","maxLength":128}}}`

type args struct {
	EngagementID string `json:"engagement_id"`
	ScriptID     string `json:"script_id,omitempty"`
}

func decode(raw json.RawMessage) (args, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return args{}, errors.New("mobile_frida_catalog args: required")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	var in args
	if err := dec.Decode(&in); err != nil {
		return args{}, fmt.Errorf("mobile_frida_catalog args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return args{}, errors.New("mobile_frida_catalog args: unexpected trailing content")
	}
	if strings.TrimSpace(in.EngagementID) == "" {
		return args{}, errors.New("mobile_frida_catalog args: engagement_id is required")
	}
	if strings.TrimSpace(in.ScriptID) != "" {
		found := false
		for _, id := range mobiletools.FridaScripts() {
			if string(id) == strings.TrimSpace(in.ScriptID) {
				found = true
				break
			}
		}
		if !found {
			return args{}, fmt.Errorf("mobile_frida_catalog args: unknown script_id %q", in.ScriptID)
		}
	}
	return in, nil
}

func ValidateArgs(raw json.RawMessage) (json.RawMessage, error) {
	in, err := decode(raw)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"engagement_id": in.EngagementID}
	if strings.TrimSpace(in.ScriptID) != "" {
		out["script_id"] = strings.TrimSpace(in.ScriptID)
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(encoded), nil
}

// Spec returns the engine internal tool spec for mobile_frida_catalog. It
// returns metadata + SHA-256 only; script bodies are never included.
func Spec() engine.InternalToolSpec {
	return engine.InternalToolSpec{
		Name:                 ToolName,
		Description:          "Return curated mobile Frida script metadata and SHA-256 hashes only (never script bodies).",
		Roles:                []string{"analyst", "verifier"},
		AllowedRoles:         []string{"analyst", "verifier"},
		Schema:               json.RawMessage(schemaJSON),
		AdditionalProperties: false,
		RequiresApproval:     false,
		PolicyMeta: func(json.RawMessage) (policy.ToolMeta, error) {
			return policy.ToolMeta{
				Name: ToolName, Risk: "low", Pack: policy.PackMobile,
				Class: policy.ClassMobile, NetworkMode: "none",
				ApprovalClass: "recon", RequiresApproval: false,
			}, nil
		},
		Validate: ValidateArgs,
		Sanitize: func(canonical json.RawMessage, _ domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
			if _, err := decode(canonical); err != nil {
				return nil, err
			}
			return canonical, nil
		},
		Execute: func(_ context.Context, req engine.InternalToolRequest) (engine.InternalToolResult, error) {
			in, err := decode(json.RawMessage(req.CanonicalArgs))
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			catalog := mobiletools.FridaScriptCatalog()
			out := make([]mobiletools.FridaScriptProfile, 0, len(catalog))
			for _, profile := range catalog {
				if in.ScriptID != "" && string(profile.ID) != in.ScriptID {
					continue
				}
				profile.SourceSHA256 = strings.TrimSpace(profile.SourceSHA256)
				out = append(out, profile)
			}
			encoded, err := json.Marshal(map[string]any{"scripts": out})
			if err != nil {
				return engine.InternalToolResult{}, err
			}
			return engine.InternalToolResult{Output: string(encoded)}, nil
		},
		License:           "MIT",
		LicenseNote:       "In-repo curated mobile Frida catalogue metadata; no third-party script copied.",
		GateMode:          engine.GateModeReadonlyLocal,
		NetworkMode:       "none",
		PlannerSelectable: true,
	}
}

// Register registers mobile_frida_catalog in the engine internal tool
// registry. Duplicate registration fails closed.
func Register() error {
	return engine.RegisterInternalTool(Spec())
}
