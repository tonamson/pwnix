package oasttools

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/policy"
)

func TestInteractshPollSchemaRolesAndPolicyMeta(t *testing.T) {
	require.Equal(t, "interactsh_poll", ToolName)
	require.Equal(t, []string{"analyst", "exploit", "verifier"}, Roles())
	require.Equal(t, []string{"T1190"}, AttackTechniqueIDs())
	require.NotEmpty(t, License)
	require.NotEmpty(t, LicenseNote)

	var schemaObj map[string]any
	require.NoError(t, json.Unmarshal(Schema(), &schemaObj))
	require.Equal(t, "object", schemaObj["type"])
	require.Equal(t, false, schemaObj["additionalProperties"])
	props := schemaObj["properties"].(map[string]any)
	action := props["action"].(map[string]any)
	require.Equal(t, []any{"register", "poll"}, action["enum"])
	corr := props["correlation_id"].(map[string]any)
	require.Equal(t, "^[A-Za-z0-9_-]{1,64}$", corr["pattern"])
	require.Contains(t, schemaObj["required"], "action")
	require.NotContains(t, schemaObj["required"], "correlation_id")

	meta, err := PolicyMeta(json.RawMessage(`{}`))
	require.NoError(t, err)
	require.Equal(t, ToolName, meta.Name)
	require.Equal(t, policy.PackWebPhase2, meta.Pack)
	require.Equal(t, policy.ClassWebResearch, meta.Class)
	require.Equal(t, "high", meta.Risk)
	require.True(t, meta.RequiresApproval)
	require.Equal(t, "local", meta.NetworkMode)
	require.Equal(t, "web_scan", meta.ApprovalClass)
	require.Equal(t, "_default", meta.ActionKey)
	require.Equal(t, map[string]string{"_default": "web_scan"}, meta.ActionClasses)
	require.Empty(t, meta.LabProfile)
}

func TestInteractshPollValidateStrictArgs(t *testing.T) {
	args, canonical, err := ValidateArgs(json.RawMessage(`{"action":"register"}`))
	require.NoError(t, err)
	require.Equal(t, Args{Action: "register"}, args)
	require.JSONEq(t, `{"action":"register"}`, string(canonical))

	args, canonical, err = ValidateArgs(json.RawMessage(`{"action":"poll","correlation_id":"abc_DEF-123"}`))
	require.NoError(t, err)
	require.Equal(t, Args{Action: "poll", CorrelationID: "abc_DEF-123"}, args)
	require.JSONEq(t, `{"action":"poll","correlation_id":"abc_DEF-123"}`, string(canonical))

	sanitized, err := SanitizeToolArgs(canonical, domain.Engagement{}, nil, nil)
	require.NoError(t, err)
	require.Equal(t, string(canonical), string(sanitized))

	bad := []struct {
		name string
		raw  string
	}{
		{"empty", ``},
		{"missing action", `{}`},
		{"unknown action", `{"action":"deregister"}`},
		{"action wrong type", `{"action":1}`},
		{"action whitespace", `{"action":" register"}`},
		{"poll missing correlation", `{"action":"poll"}`},
		{"poll empty correlation", `{"action":"poll","correlation_id":""}`},
		{"poll bad char slash", `{"action":"poll","correlation_id":"abc/def"}`},
		{"poll bad char space", `{"action":"poll","correlation_id":"abc def"}`},
		{"poll bad char dot", `{"action":"poll","correlation_id":"abc.def"}`},
		{"poll too long", `{"action":"poll","correlation_id":"` + strings.Repeat("a", 65) + `"}`},
		{"poll null correlation", `{"action":"poll","correlation_id":null}`},
		{"register with correlation", `{"action":"register","correlation_id":"abc"}`},
		{"register with empty correlation", `{"action":"register","correlation_id":""}`},
		{"unknown field", `{"action":"register","extra":true}`},
		{"trailing content", `{"action":"register"} {}`},
		{"array", `[]`},
		{"null", `null`},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ValidateArgs(json.RawMessage(tc.raw))
			require.Error(t, err)
		})
	}
}
