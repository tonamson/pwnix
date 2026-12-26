package impact_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/impact"
)

func TestImpactRules(t *testing.T) {
	good := []byte(`[{"id":"i1","action_class":"impact","decision":"step_up"},{"id":"d1","action_class":"impact_destructive","decision":"step_up"}]`)
	require.NoError(t, impact.RequireCampaignRule(good, "impact"))
	require.NoError(t, impact.RequireCampaignRule(good, "impact_destructive"))

	// Missing class, wrong decision, deny, malformed and empty all deny.
	for _, tc := range []struct {
		name  string
		rules string
		class string
	}{
		{"empty", "", "impact"},
		{"missing-class", `[{"id":"r1","action_class":"recon","decision":"step_up"}]`, "impact"},
		{"auto_allow", `[{"id":"r1","action_class":"impact","decision":"auto_allow"}]`, "impact"},
		{"deny-wins", `[{"id":"r1","action_class":"impact","decision":"step_up"},{"id":"r2","action_class":"impact","decision":"deny"}]`, "impact"},
		{"malformed", `{`, "impact"},
		{"unknown-field", `[{"id":"r1","action_class":"impact","decision":"step_up","bogus":true}]`, "impact"},
		{"empty-class", good2(), ""},
	} {
		err := impact.RequireCampaignRule([]byte(tc.rules), tc.class)
		require.ErrorIs(t, err, impact.ErrImpactPolicyRule, tc.name)
	}
}

func good2() string { return `[{"id":"i1","action_class":"impact","decision":"step_up"}]` }
