package domain

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

func TestV4ImpactGoalValidation(t *testing.T) {
	expected := []string{
		"payment_or_entitlement_abuse",
		"currency_or_item_minting",
		"player_data_breach",
		"admin_backoffice_takeover",
		"server_rce",
		"source_db_env_exfil",
		"ato_user",
		"ato_admin",
		"privilege_escalation",
	}
	goals := ImpactGoalsV4()
	require.Len(t, goals, 9)
	got := make([]string, 0, len(goals))
	seen := map[ImpactGoalV4]bool{}
	for _, goal := range goals {
		require.True(t, goal.Valid(), "expected valid V4 goal %q", goal)
		require.False(t, seen[goal], "duplicate V4 goal %q", goal)
		seen[goal] = true
		got = append(got, string(goal))
	}
	require.Equal(t, expected, got)

	for _, id := range expected {
		require.True(t, ImpactGoalV4(id).Valid(), "goal %q must validate", id)
	}
	for _, bad := range []string{
		"", "unknown", "business_impact", "account_takeover_user",
		"rce_code_execution", "RCE_CODE_EXECUTION",
		" payment_or_entitlement_abuse", "payment_or_entitlement_abuse ",
	} {
		require.False(t, ImpactGoalV4(bad).Valid(), "goal %q must be rejected", bad)
	}

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	valid := ImpactProof{
		ID: "proof-1", EngagementID: "eng-1",
		Goal: GoalCurrencyOrItemMinting, Kind: "server_ledger", TargetRef: "/api/ledger",
		BeforeJSON: `{"balance":0}`, AfterJSON: `{"balance":100}`,
		ProofSHA256: "sha256:" + strings.Repeat("a", 64),
		EvidenceIDs: []string{"ev-1"}, ExploitActor: "exploit-agent",
		VerifiedBy: "verifier-agent", Status: ImpactProofVerified,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, valid.Validate())

	tests := []struct {
		name   string
		mutate func(*ImpactProof)
		code   string
	}{
		{name: "unknown goal", mutate: func(p *ImpactProof) { p.Goal = "bogus" }},
		{name: "screenshot kind", mutate: func(p *ImpactProof) { p.Kind = "screenshot" }, code: "evidence_proof_required"},
		{name: "screenshot prefix kind", mutate: func(p *ImpactProof) { p.Kind = "screenshot_only" }, code: "evidence_proof_required"},
		{name: "screenshot embedded kind", mutate: func(p *ImpactProof) { p.Kind = "server_screenshot_marker" }, code: "evidence_proof_required"},
		{name: "screen shot spaced kind", mutate: func(p *ImpactProof) { p.Kind = "Screen Shot" }, code: "evidence_proof_required"},
		{name: "screen capture hyphen kind", mutate: func(p *ImpactProof) { p.Kind = "screen-capture" }, code: "evidence_proof_required"},
		{name: "client log kind", mutate: func(p *ImpactProof) { p.Kind = "client_log" }, code: "evidence_proof_required"},
		{name: "client claim spaced kind", mutate: func(p *ImpactProof) { p.Kind = "CLIENT CLAIM" }, code: "evidence_proof_required"},
		{name: "client only kind", mutate: func(p *ImpactProof) { p.Kind = "client_only" }, code: "evidence_proof_required"},
		{name: "client side kind", mutate: func(p *ImpactProof) { p.Kind = "client-side" }, code: "evidence_proof_required"},
		{name: "self reported kind", mutate: func(p *ImpactProof) { p.Kind = "self_reported" }, code: "evidence_proof_required"},
		{name: "self reported spaced kind", mutate: func(p *ImpactProof) { p.Kind = "Self Reported" }, code: "evidence_proof_required"},
		{name: "missing target ref", mutate: func(p *ImpactProof) { p.TargetRef = "" }, code: "evidence_proof_required"},
		{name: "blank target ref", mutate: func(p *ImpactProof) { p.TargetRef = "   " }, code: "evidence_proof_required"},
		{name: "missing exploit actor", mutate: func(p *ImpactProof) { p.ExploitActor = "" }, code: "evidence_proof_required"},
		{name: "blank exploit actor", mutate: func(p *ImpactProof) { p.ExploitActor = "  " }, code: "evidence_proof_required"},
		{name: "missing before json", mutate: func(p *ImpactProof) { p.BeforeJSON = "" }},
		{name: "invalid before json", mutate: func(p *ImpactProof) { p.BeforeJSON = "not-json" }},
		{name: "empty before object", mutate: func(p *ImpactProof) { p.BeforeJSON = `{}` }, code: "evidence_proof_required"},
		{name: "empty after object", mutate: func(p *ImpactProof) { p.AfterJSON = `{}` }, code: "evidence_proof_required"},
		{name: "array after json", mutate: func(p *ImpactProof) { p.AfterJSON = `[1,2]` }},
		{name: "identical before after", mutate: func(p *ImpactProof) {
			p.BeforeJSON = `{"balance":100}`
			p.AfterJSON = `{"balance":100}`
		}, code: "evidence_proof_required"},
		{name: "canonical identical before after", mutate: func(p *ImpactProof) {
			p.BeforeJSON = `{"b":2,"a":1}`
			p.AfterJSON = `{"a":1,"b":2}`
		}, code: "evidence_proof_required"},
		{name: "missing proof sha", mutate: func(p *ImpactProof) { p.ProofSHA256 = "" }},
		{name: "malformed proof sha", mutate: func(p *ImpactProof) { p.ProofSHA256 = "sha256:bad" }},
		{name: "empty evidence ids", mutate: func(p *ImpactProof) { p.EvidenceIDs = nil }, code: "evidence_proof_required"},
		{name: "missing verifier", mutate: func(p *ImpactProof) { p.VerifiedBy = "" }, code: "evidence_proof_required"},
		{name: "self verification", mutate: func(p *ImpactProof) { p.VerifiedBy = p.ExploitActor }},
		{name: "unknown status", mutate: func(p *ImpactProof) { p.Status = "pending" }},
		{name: "non-utc timestamp", mutate: func(p *ImpactProof) {
			p.UpdatedAt = now.In(time.FixedZone("UTC+7", 7*3600))
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			proof := valid
			proof.EvidenceIDs = append([]string(nil), valid.EvidenceIDs...)
			tc.mutate(&proof)
			err := proof.Validate()
			require.Error(t, err)
			if tc.code != "" {
				require.Equal(t, tc.code, platform.Code(err))
			}
		})
	}
}

func TestV4ImpactGoalMapping(t *testing.T) {
	anchors := map[ImpactGoalV4]string{
		GoalPaymentOrEntitlementAbuse: "business_impact",
		GoalCurrencyOrItemMinting:     "business_impact",
		GoalPlayerDataBreach:          "data_exfil_db_source_env",
		GoalAdminBackofficeTakeover:   "account_takeover_admin",
		GoalServerRCE:                 "rce_code_execution",
		GoalSourceDBEnvExfil:          "data_exfil_db_source_env",
		GoalATOUser:                   "account_takeover_user",
		GoalATOAdmin:                  "account_takeover_admin",
		GoalPrivilegeEscalation:       "privilege_escalation",
	}
	require.Equal(t, "rce_code_execution", string(GoalServerRCE.Anchor()))
	require.Equal(t, "business_impact", string(GoalCurrencyOrItemMinting.Anchor()))
	for goal, want := range anchors {
		require.Equal(t, want, goal.Anchor(), "anchor for %s", goal)
	}

	require.Equal(t, ImpactDimensionBusiness, GoalPaymentOrEntitlementAbuse.Dimension())
	require.Equal(t, ImpactDimensionBusiness, GoalCurrencyOrItemMinting.Dimension())
	for _, goal := range []ImpactGoalV4{
		GoalPlayerDataBreach, GoalAdminBackofficeTakeover, GoalServerRCE,
		GoalSourceDBEnvExfil, GoalATOUser, GoalATOAdmin, GoalPrivilegeEscalation,
	} {
		require.Equal(t, ImpactDimensionSecurity, goal.Dimension(), "dimension for %s", goal)
	}
	require.Empty(t, ImpactGoalV4("bogus").Anchor())
	require.Empty(t, ImpactGoalV4("bogus").Dimension())
	require.Nil(t, ImpactGoalV4("bogus").RequiredEvidence())

	requiredKinds := map[ImpactGoalV4][]EvidenceKind{
		GoalPaymentOrEntitlementAbuse: {EvidenceKindReceipt, EvidenceKindLedgerState},
		GoalCurrencyOrItemMinting:     {EvidenceKindLedgerState},
		GoalPlayerDataBreach:          {EvidenceKindUserData, EvidenceKindPrivateMessage},
		GoalAdminBackofficeTakeover:   {EvidenceKindSessionToken, EvidenceKindAuthToken},
		GoalServerRCE:                 {EvidenceKindFlag, EvidenceKindPrivateKey, EvidenceKindOther},
		GoalSourceDBEnvExfil:          {EvidenceKindSourceDump, EvidenceKindDBDump, EvidenceKindEnvDump},
		GoalATOUser:                   {EvidenceKindSessionToken, EvidenceKindAuthToken},
		GoalATOAdmin:                  {EvidenceKindSessionToken, EvidenceKindAuthToken},
		GoalPrivilegeEscalation:       {EvidenceKindSessionToken, EvidenceKindAuthToken},
	}
	for goal, wants := range requiredKinds {
		got := goal.RequiredEvidence()
		require.NotEmpty(t, got, "required evidence for %s", goal)
		for _, want := range wants {
			require.Contains(t, got, want, "required evidence for %s must include %s", goal, want)
		}
		for _, kind := range got {
			require.True(t, kind.ValidTargetEvidenceKind(), "goal %s returned invalid kind %q", goal, kind)
		}
	}
}
