package agents

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSupervisorRequestReportAcceptsPartnerProfile(t *testing.T) {
	for _, spec := range SupervisorToolSpecs() {
		if spec.Name != ToolRequestReport {
			continue
		}
		var schema struct {
			Properties struct {
				Profile struct {
					Enum []string `json:"enum"`
				} `json:"profile"`
			} `json:"properties"`
		}
		require.NoError(t, json.Unmarshal(spec.InputSchema, &schema))
		require.Contains(t, schema.Properties.Profile.Enum, "partner_redteam")
		return
	}
	t.Fatal("request_report schema not found")
}
