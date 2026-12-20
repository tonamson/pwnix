package domain

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	testCampaignHashA = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testCampaignHashB = "sha256:" + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestCampaignDomainValidationAndEnums(t *testing.T) {
	require.True(t, CampaignDraft.Valid())
	require.False(t, CampaignStatus("bogus").Valid())
	b := CampaignBrief{
		EngagementID:       "eng-1",
		Version:            1,
		Status:             CampaignBriefProposed,
		BriefJSON:          `{"objective":"x"}`,
		TargetSnapshotHash: testCampaignHashB,
		ContentHash:        testCampaignHashA,
	}
	require.NoError(t, b.Validate())
	b.Version = 0
	require.Error(t, b.Validate())
	c := CampaignCoverageItem{
		EngagementID: "eng-1",
		Kind:         CoverageInput,
		DedupeKey:    "form:login:email",
		Title:        "login email",
		Status:       CoverageUntested,
		Source:       "recon",
	}
	require.NoError(t, c.Validate())
	c.Status = CoverageSkipped
	require.Error(t, c.Validate(), "skipped requires skip reason enum")
	c.Reason = string(SkipOutOfScope)
	require.NoError(t, c.Validate())
}

func TestCampaignStatusValuesAndTransitions(t *testing.T) {
	valid := map[CampaignStatus]bool{
		CampaignDraft: true, CampaignPlanned: true, CampaignIterating: true,
		CampaignConverged: true, CampaignReporting: true, CampaignCompleted: true,
		CampaignPaused: true, CampaignBlocked: true, CampaignStopped: true,
	}
	for status, want := range valid {
		require.Equal(t, want, status.Valid(), string(status))
		require.Equal(t, want, CampaignStatus(string(status)).Valid())
	}
	for _, bogus := range []CampaignStatus{"", "bogus", "DRAFT", "draft "} {
		require.False(t, bogus.Valid(), string(bogus))
	}

	require.True(t, CampaignDraft.CanTransitionTo(CampaignPlanned))
	require.False(t, CampaignDraft.CanTransitionTo(CampaignIterating))
	require.True(t, CampaignPlanned.CanTransitionTo(CampaignIterating))
	require.True(t, CampaignIterating.CanTransitionTo(CampaignConverged))
	require.True(t, CampaignConverged.CanTransitionTo(CampaignIterating))
	require.True(t, CampaignIterating.CanTransitionTo(CampaignBlocked))
	require.True(t, CampaignBlocked.CanTransitionTo(CampaignIterating))
	require.True(t, CampaignIterating.CanTransitionTo(CampaignReporting))
	require.True(t, CampaignConverged.CanTransitionTo(CampaignReporting))
	require.True(t, CampaignBlocked.CanTransitionTo(CampaignReporting))
	require.True(t, CampaignReporting.CanTransitionTo(CampaignCompleted))
	require.True(t, CampaignIterating.CanTransitionTo(CampaignPaused))
	require.True(t, CampaignBlocked.CanTransitionTo(CampaignStopped))
	require.False(t, CampaignCompleted.CanTransitionTo(CampaignIterating))
	require.False(t, CampaignStopped.CanTransitionTo(CampaignIterating))
	require.False(t, CampaignDraft.CanTransitionTo(CampaignDraft))
	require.False(t, CampaignStatus("bogus").CanTransitionTo(CampaignPlanned))
}

func TestCampaignBriefStatusPlanAndCoverageEnums(t *testing.T) {
	briefValid := []CampaignBriefStatus{CampaignBriefProposed, CampaignBriefApproved, CampaignBriefSuperseded}
	for _, v := range briefValid {
		require.True(t, v.Valid(), string(v))
	}
	require.False(t, CampaignBriefStatus("bogus").Valid())

	for _, v := range []CampaignPlanStatus{
		CampaignPlanProposed, CampaignPlanApproved, CampaignPlanRunning,
		CampaignPlanCompleted, CampaignPlanSuperseded, CampaignPlanFailed,
	} {
		require.True(t, v.Valid(), string(v))
	}
	require.False(t, CampaignPlanStatus("bogus").Valid())

	for _, v := range []CampaignPlanKind{CampaignPlanInitial, CampaignPlanUpdate, CampaignPlanFollowup} {
		require.True(t, v.Valid(), string(v))
	}
	require.False(t, CampaignPlanKind("bogus").Valid())

	for _, v := range []CoverageKind{
		CoverageAsset, CoverageEndpoint, CoverageInput, CoverageParam, CoverageAuthState,
		CoverageHypothesis, CoverageReconLead, CoverageChainCandidate, CoverageImpactGoal,
	} {
		require.True(t, v.Valid(), string(v))
	}
	require.False(t, CoverageKind("bogus").Valid())

	for _, v := range []CoverageStatus{
		CoverageUntested, CoverageInProgress, CoverageVerified,
		CoverageNotVulnerable, CoverageBlocked, CoverageSkipped,
	} {
		require.True(t, v.Valid(), string(v))
	}
	require.False(t, CoverageStatus("bogus").Valid())

	for _, v := range []CoverageSkipReason{
		SkipOutOfScope, SkipPolicyDenied, SkipCapBlocked,
		SkipCapabilityUnavailable, SkipOwnerWaived,
	} {
		require.True(t, v.Valid(), string(v))
	}
	require.False(t, CoverageSkipReason("bogus").Valid())

	for _, v := range []LabStatus{
		LabPlanned, LabBuilding, LabReady, LabRunning, LabVerified, LabFailed, LabStopped,
	} {
		require.True(t, v.Valid(), string(v))
	}
	require.False(t, LabStatus("bogus").Valid())

	for _, v := range []TriggerPhase{TriggerPhaseLab, TriggerPhaseLive} {
		require.True(t, v.Valid(), string(v))
	}
	require.False(t, TriggerPhase("bogus").Valid())

	for _, v := range []TriggerKind{TriggerVictimTrigger, TriggerChainMilestone, TriggerLabInteraction} {
		require.True(t, v.Valid(), string(v))
	}
	require.False(t, TriggerKind("bogus").Valid())

	for _, v := range []ScopeProposalStatus{
		ScopeProposalProposed, ScopeProposalApproved, ScopeProposalRejected, ScopeProposalSuperseded,
	} {
		require.True(t, v.Valid(), string(v))
	}
	require.False(t, ScopeProposalStatus("bogus").Valid())
}

func TestCampaignBriefValidationStrictness(t *testing.T) {
	valid := CampaignBrief{
		ID:                 "brief-1",
		EngagementID:       "eng-1",
		Version:            1,
		Status:             CampaignBriefProposed,
		BriefJSON:          `{"objective":"x"}`,
		ScopeJSON:          `[]`,
		ImpactGoalsJSON:    `["account_takeover_admin"]`,
		TargetSnapshotHash: testCampaignHashB,
		ContentHash:        testCampaignHashA,
		CreatedBy:          "supervisor",
	}
	require.NoError(t, valid.Validate())

	mutations := map[string]func(*CampaignBrief){
		"missing engagement":   func(b *CampaignBrief) { b.EngagementID = "" },
		"blank id":             func(b *CampaignBrief) { b.ID = " " },
		"bad status":           func(b *CampaignBrief) { b.Status = "bogus" },
		"bad brief json":       func(b *CampaignBrief) { b.BriefJSON = `{` },
		"array brief json":     func(b *CampaignBrief) { b.BriefJSON = `[]` },
		"empty brief json":     func(b *CampaignBrief) { b.BriefJSON = "" },
		"bad scope json":       func(b *CampaignBrief) { b.ScopeJSON = `{}` },
		"bad goals json":       func(b *CampaignBrief) { b.ImpactGoalsJSON = `{}` },
		"fake snapshot hash":   func(b *CampaignBrief) { b.TargetSnapshotHash = "sha256:" + strings.Repeat("a", 63) },
		"uppercase snapshot":   func(b *CampaignBrief) { b.TargetSnapshotHash = "sha256:" + strings.Repeat("A", 64) },
		"missing prefix":       func(b *CampaignBrief) { b.TargetSnapshotHash = strings.Repeat("b", 64) },
		"bad content hash":     func(b *CampaignBrief) { b.ContentHash = "sha256:" + strings.Repeat("g", 64) },
		"missing content hash": func(b *CampaignBrief) { b.ContentHash = "" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			b := valid
			mutate(&b)
			require.Error(t, b.Validate())
		})
	}
}

func TestCampaignPlanValidationStrictness(t *testing.T) {
	valid := CampaignPlan{
		ID:           "plan-1",
		EngagementID: "eng-1",
		BriefID:      "brief-1",
		Iteration:    1,
		Kind:         CampaignPlanInitial,
		Status:       CampaignPlanProposed,
		PlanJSON:     `{"nodes":[]}`,
		ReasonJSON:   `{}`,
		ContentHash:  testCampaignHashA,
	}
	require.NoError(t, valid.Validate())

	for _, kind := range []CampaignPlanKind{CampaignPlanUpdate, CampaignPlanFollowup} {
		p := valid
		p.Kind = kind
		p.Status = CampaignPlanApproved
		p.RunID = "run-1"
		require.NoError(t, p.Validate())
	}

	mutations := map[string]func(*CampaignPlan){
		"missing engagement":   func(p *CampaignPlan) { p.EngagementID = "" },
		"bad iteration":        func(p *CampaignPlan) { p.Iteration = 0 },
		"bad kind":             func(p *CampaignPlan) { p.Kind = "bogus" },
		"bad status":           func(p *CampaignPlan) { p.Status = "bogus" },
		"missing plan json":    func(p *CampaignPlan) { p.PlanJSON = "" },
		"invalid plan json":    func(p *CampaignPlan) { p.PlanJSON = `{` },
		"array plan json":      func(p *CampaignPlan) { p.PlanJSON = `[]` },
		"invalid reason json":  func(p *CampaignPlan) { p.ReasonJSON = `nope` },
		"array reason json":    func(p *CampaignPlan) { p.ReasonJSON = `[]` },
		"invalid content hash": func(p *CampaignPlan) { p.ContentHash = "md5:abc" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			p := valid
			mutate(&p)
			require.Error(t, p.Validate())
		})
	}
}

func TestCampaignCoverageValidationStrictness(t *testing.T) {
	valid := CampaignCoverageItem{
		ID:           "cov-1",
		EngagementID: "eng-1",
		RunID:        "run-1",
		NodeID:       "node-1",
		Kind:         CoverageChainCandidate,
		DedupeKey:    "chain:xss:ato",
		Title:        "XSS to admin ATO",
		Status:       CoverageBlocked,
		Source:       "analyst",
		Reason:       "approval pending",
		MetadataJSON: `{"note":"x"}`,
	}
	require.NoError(t, valid.Validate())

	skipped := valid
	skipped.Status = CoverageSkipped
	require.Error(t, skipped.Validate(), "skipped requires a skip reason enum")
	skipped.Reason = ""
	require.Error(t, skipped.Validate(), "empty skipped reason rejected")
	skipped.Reason = "not a skip reason"
	require.Error(t, skipped.Validate(), "unknown skipped reason rejected")
	skipped.Reason = string(SkipCapabilityUnavailable)
	require.NoError(t, skipped.Validate())

	blocked := valid
	blocked.Reason = ""
	require.Error(t, blocked.Validate(), "blocked requires a reason")

	mutations := map[string]func(*CampaignCoverageItem){
		"missing engagement":  func(c *CampaignCoverageItem) { c.EngagementID = "" },
		"blank id":            func(c *CampaignCoverageItem) { c.ID = " " },
		"bad kind":            func(c *CampaignCoverageItem) { c.Kind = "bogus" },
		"bad status":          func(c *CampaignCoverageItem) { c.Status = "bogus" },
		"empty dedupe":        func(c *CampaignCoverageItem) { c.DedupeKey = "" },
		"blank dedupe":        func(c *CampaignCoverageItem) { c.DedupeKey = "  " },
		"empty title":         func(c *CampaignCoverageItem) { c.Title = "" },
		"empty source":        func(c *CampaignCoverageItem) { c.Source = " " },
		"bad evidence json":   func(c *CampaignCoverageItem) { c.EvidenceRefsJSON = `{}` },
		"bad findings json":   func(c *CampaignCoverageItem) { c.FindingIDsJSON = `{"id":1}` },
		"bad metadata json":   func(c *CampaignCoverageItem) { c.MetadataJSON = `[]` },
		"invalid metadata":    func(c *CampaignCoverageItem) { c.MetadataJSON = `{` },
		"bad run id controls": func(c *CampaignCoverageItem) { c.RunID = "run\x01" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			c := valid
			mutate(&c)
			require.Error(t, c.Validate())
		})
	}
}

func TestCampaignStateLabTriggerScopeValidation(t *testing.T) {
	state := CampaignState{
		EngagementID:    "eng-1",
		State:           CampaignDraft,
		ConvergenceJSON: `{}`,
		WaiverJSON:      `{}`,
	}
	require.NoError(t, state.Validate())
	state.State = "bogus"
	require.Error(t, state.Validate())
	state.State = CampaignDraft
	state.EngagementID = ""
	require.Error(t, state.Validate())
	state.EngagementID = "eng-1"
	state.ConvergenceJSON = `[]`
	require.Error(t, state.Validate())
	state.ConvergenceJSON = `{`
	require.Error(t, state.Validate())
	state.ConvergenceJSON = `{}`
	state.WaiverJSON = `[]`
	require.Error(t, state.Validate())

	lab := CampaignLab{
		ID:                  "lab-1",
		EngagementID:        "eng-1",
		PlanID:              "plan-1",
		SourceArtifactID:    "art-1",
		Status:              LabPlanned,
		SpecJSON:            `{"kind":"source_build"}`,
		CredentialsRefsJSON: `["cred-1"]`,
		RuntimeRefsJSON:     `{}`,
		EvidenceRefsJSON:    `[]`,
	}
	require.NoError(t, lab.Validate())
	for name, mutate := range map[string]func(*CampaignLab){
		"missing id":       func(l *CampaignLab) { l.ID = "" },
		"missing eng":      func(l *CampaignLab) { l.EngagementID = "" },
		"bad status":       func(l *CampaignLab) { l.Status = "bogus" },
		"missing spec":     func(l *CampaignLab) { l.SpecJSON = "" },
		"invalid spec":     func(l *CampaignLab) { l.SpecJSON = `{` },
		"array spec":       func(l *CampaignLab) { l.SpecJSON = `[]` },
		"bad creds json":   func(l *CampaignLab) { l.CredentialsRefsJSON = `{}` },
		"bad runtime json": func(l *CampaignLab) { l.RuntimeRefsJSON = `[]` },
		"bad evidence":     func(l *CampaignLab) { l.EvidenceRefsJSON = `{}` },
	} {
		t.Run("lab/"+name, func(t *testing.T) {
			l := lab
			mutate(&l)
			require.Error(t, l.Validate())
		})
	}

	trig := CampaignTrigger{
		ID:                  "tr-1",
		EngagementID:        "eng-1",
		Phase:               TriggerPhaseLab,
		Kind:                TriggerVictimTrigger,
		RunID:               "run-1",
		NodeID:              "node-1",
		LabID:               "lab-1",
		DedupeKey:           "lab:1:admin-visit",
		PayloadRedactedJSON: `{"milestone":"victim_trigger"}`,
	}
	require.NoError(t, trig.Validate())
	for name, mutate := range map[string]func(*CampaignTrigger){
		"missing id":      func(x *CampaignTrigger) { x.ID = "" },
		"missing eng":     func(x *CampaignTrigger) { x.EngagementID = "" },
		"bad phase":       func(x *CampaignTrigger) { x.Phase = "bogus" },
		"bad kind":        func(x *CampaignTrigger) { x.Kind = "bogus" },
		"missing dedupe":  func(x *CampaignTrigger) { x.DedupeKey = "" },
		"invalid payload": func(x *CampaignTrigger) { x.PayloadRedactedJSON = `{` },
		"array payload":   func(x *CampaignTrigger) { x.PayloadRedactedJSON = `[]` },
	} {
		t.Run("trigger/"+name, func(t *testing.T) {
			x := trig
			mutate(&x)
			require.Error(t, x.Validate())
		})
	}

	prop := CampaignScopeProposal{
		ID:              "scope-1",
		EngagementID:    "eng-1",
		Status:          ScopeProposalProposed,
		DeltaJSON:       `{"add":[]}`,
		AttestationText: "I am authorized",
	}
	require.NoError(t, prop.Validate())
	for name, mutate := range map[string]func(*CampaignScopeProposal){
		"missing id":    func(p *CampaignScopeProposal) { p.ID = "" },
		"missing eng":   func(p *CampaignScopeProposal) { p.EngagementID = "" },
		"bad status":    func(p *CampaignScopeProposal) { p.Status = "bogus" },
		"missing delta": func(p *CampaignScopeProposal) { p.DeltaJSON = "" },
		"invalid delta": func(p *CampaignScopeProposal) { p.DeltaJSON = `{` },
		"array delta":   func(p *CampaignScopeProposal) { p.DeltaJSON = `[]` },
	} {
		t.Run("scope/"+name, func(t *testing.T) {
			p := prop
			mutate(&p)
			require.Error(t, p.Validate())
		})
	}
}

func TestValidateCoverageStatusReason(t *testing.T) {
	require.NoError(t, ValidateCoverageStatusReason(CoverageUntested, ""))
	require.NoError(t, ValidateCoverageStatusReason(CoverageSkipped, string(SkipOutOfScope)))
	require.Error(t, ValidateCoverageStatusReason(CoverageSkipped, ""))
	require.Error(t, ValidateCoverageStatusReason(CoverageSkipped, "bogus"))
	require.Error(t, ValidateCoverageStatusReason(CoverageBlocked, ""))
	require.NoError(t, ValidateCoverageStatusReason(CoverageBlocked, "cap reached"))
	require.Error(t, ValidateCoverageStatusReason(CoverageStatus("bogus"), ""))
}
