package cloud

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
	"pwnix/internal/verify"
)

func TestCloudFindingsHookParserFixtureIntegration(t *testing.T) {
	ctx := context.Background()
	f := newCloudFixture(t, false, "", "", "")
	raw, err := os.ReadFile(filepath.Join("..", "toolexec", "testdata", "cloud", "prowler_ocsf.json"))
	require.NoError(t, err)
	out, ok := toolexec.ParseToolOutput("prowler-json", raw, 1<<20)
	require.True(t, ok)
	var parsed toolexec.CloudNormalizedOutput
	require.NoError(t, json.Unmarshal([]byte(out), &parsed))
	hook := &FindingsHook{
		Store: f.st, Verify: &verify.Service{Store: f.st, Now: func() time.Time { return testNow }},
		Attack: attack.NewRecorder(f.st, func() time.Time { return testNow }), Caps: f.caps,
		Now: func() time.Time { return testNow },
	}
	res, err := hook.Record(ctx, FindingsInput{
		EngagementID: testEngagement, RunID: "run-fixture", NodeID: "node-fixture", InvocationID: "inv-fixture",
		ArtifactID: "art-fixture", Tool: "prowler_scan", Provider: "aws", Account: testAccountID,
		Region: testRegion, Parsed: &parsed,
	})
	require.NoError(t, err)
	require.Len(t, res.Findings, 2)
	for _, finding := range res.Findings {
		require.Equal(t, domain.FindingStatusCandidate, finding.Status)
		require.Contains(t, finding.AttackTechniqueIDsJSON, "T1526")
	}
	require.Len(t, res.Evidence, 2)
	require.NotEmpty(t, res.Resources)
	encoded, err := json.Marshal(res)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "AKIAIOSFODNN7EXAMPLE")
	require.NotContains(t, string(encoded), "supersecretvalue")
}

func TestCloudFindingsHookCreatesCandidatesEvidenceResourcesAndAttackSteps(t *testing.T) {
	ctx := context.Background()
	f := newCloudFixture(t, false, "", "", "")
	verifySvc := &verify.Service{Store: f.st, Now: func() time.Time { return testNow }}
	recorder := attack.NewRecorder(f.st, func() time.Time { return testNow })
	hook := &FindingsHook{Store: f.st, Verify: verifySvc, Attack: recorder, Caps: f.caps, Now: func() time.Time { return testNow }}

	// Read (Prowler-style) findings -> candidate + untrusted evidence, no auto-verify.
	parsed := &toolexec.CloudNormalizedOutput{
		Tool: "prowler-json", Provider: "aws", AccountRef: testAccountID,
		Findings: []toolexec.CloudFinding{{
			ID: "s3-public", Title: "S3 bucket allows public read", Severity: "high",
			Status: "FAIL", Resource: "arn:aws:s3:::acme-logs", Region: testRegion, Service: "s3",
			Description: "Bucket policy grants public read",
		}},
		Resources: []toolexec.CloudResource{{
			ID: "arn:aws:s3:::acme-logs", Type: "bucket", Name: "acme-logs", Region: testRegion, Provider: "aws",
		}},
	}
	res, err := hook.Record(ctx, FindingsInput{
		EngagementID: testEngagement, RunID: "run-f", NodeID: "node-f", InvocationID: "inv-f",
		ArtifactID: "art-f", Tool: "prowler_scan", Provider: "aws", Account: testAccountID,
		Region: testRegion, Parsed: parsed,
	})
	require.NoError(t, err)
	require.Len(t, res.Findings, 1)
	finding := res.Findings[0]
	require.Equal(t, domain.FindingStatusCandidate, finding.Status)
	require.Equal(t, domain.SeverityHigh, finding.Severity)
	require.Contains(t, finding.AttackTechniqueIDsJSON, "T1526")
	require.Contains(t, finding.AffectedAssetIDsJSON, "cloud-asset-1")
	require.NotEmpty(t, finding.Remediation)
	require.Contains(t, finding.MetadataJSON, "detection_guidance")
	require.Contains(t, finding.MetadataJSON, "remediation_guidance")
	require.Len(t, res.Evidence, 1)
	require.Equal(t, domain.EvidenceTrustUntrusted, res.Evidence[0].Trust)
	require.Equal(t, "art-f", res.Evidence[0].ArtifactID)
	require.Equal(t, finding.ID, res.Evidence[0].FindingID)
	storedFinding, err := f.st.GetFinding(ctx, finding.ID)
	require.NoError(t, err)
	require.Equal(t, domain.FindingStatusCandidate, storedFinding.Status, "hook must never auto-verify")
	evidence, err := f.st.ListEvidenceByFinding(ctx, finding.ID)
	require.NoError(t, err)
	require.Len(t, evidence, 1)
	require.Len(t, res.Resources, 1)
	require.Equal(t, domain.CloudResourceStatusDiscovered, res.Resources[0].Status)
	// Read does not record attack steps.
	steps, err := f.st.ListAttackStepsByRun(ctx, "run-f")
	require.NoError(t, err)
	require.Empty(t, steps)

	// Write Stratus/Pacu detonation -> created resources + ATT&CK steps.
	writeParsed := &toolexec.CloudNormalizedOutput{
		Tool: "stratus-json", Provider: "aws", AccountRef: testAccountID,
		CleanupStatus: "success",
		Findings:      []toolexec.CloudFinding{{ID: "tech", Title: "Lab cloud technique created user", Severity: "medium", Status: "success", Service: "detonate"}},
		Resources: []toolexec.CloudResource{{
			ID: "user/admin", Type: "iam-user", Name: "admin", Region: testRegion, Provider: "aws",
		}},
	}
	wres, err := hook.Record(ctx, FindingsInput{
		EngagementID: testEngagement, RunID: "run-w", NodeID: "node-w", InvocationID: "inv-w",
		ArtifactID: "art-w", Tool: "stratus_run", TechniqueID: "aws.persistence.iam-create-admin-user",
		Provider: "aws", Account: testAccountID, Region: testRegion, Parsed: writeParsed, Write: true,
	})
	require.NoError(t, err)
	require.NotEmpty(t, wres.Steps)
	techniques := map[string]bool{}
	for _, step := range wres.Steps {
		techniques[step.TechniqueID] = true
		require.Equal(t, "cloud", step.Platform)
	}
	require.True(t, techniques["T1537"])
	require.True(t, techniques["T1530"])
	storedSteps, err := f.st.ListAttackStepsByRun(ctx, "run-w")
	require.NoError(t, err)
	require.NotEmpty(t, storedSteps)
	require.Contains(t, wres.Findings[0].AttackTechniqueIDsJSON, "T1537")
	foundCreated := false
	for _, r := range wres.Resources {
		if r.ResourceID == "user/admin" {
			foundCreated = true
			require.Equal(t, domain.CloudResourceStatusCreated, r.Status)
			require.Contains(t, r.TagsJSON, "rt-engagement")
		}
	}
	require.True(t, foundCreated)
	var resourceCap int
	require.NoError(t, f.st.DB().QueryRowContext(ctx, `SELECT value FROM cap_counters WHERE engagement_id=? AND run_id='run-w' AND metric='cloud_resources'`, testEngagement).Scan(&resourceCap))
	require.Equal(t, 1, resourceCap)
	// Events from attack recorder/config contain no secret.
	events, err := f.st.ListEventsFiltered(ctx, store.EventFilter{Limit: 100})
	require.NoError(t, err)
	encoded, _ := json.Marshal(events)
	require.NotContains(t, string(encoded), testAccessKey)
	require.NotContains(t, string(encoded), testSecretKey)
}

func TestCloudFindingsHookCapsAndCounterErrorFailClosed(t *testing.T) {
	ctx := context.Background()
	// max_cloud_resources=1; write with 2 new resources denied before side effects.
	f := newCloudFixture(t, false, `{"max_cloud_resources":1}`, "", "")
	hook := &FindingsHook{
		Store: f.st, Verify: &verify.Service{Store: f.st, Now: func() time.Time { return testNow }},
		Attack: attack.NewRecorder(f.st, func() time.Time { return testNow }), Caps: f.caps,
		Now: func() time.Time { return testNow },
	}
	parsed := &toolexec.CloudNormalizedOutput{
		Tool: "stratus-json", Provider: "aws", AccountRef: testAccountID,
		Findings: []toolexec.CloudFinding{{ID: "f1", Title: "finding", Severity: "high"}},
		Resources: []toolexec.CloudResource{
			{ID: "r1", Type: "instance", Region: testRegion},
			{ID: "r2", Type: "instance", Region: testRegion},
		},
	}
	_, err := hook.Record(ctx, FindingsInput{
		EngagementID: testEngagement, RunID: "run-cap", NodeID: "node-cap", InvocationID: "inv-cap",
		ArtifactID: "art-cap", Tool: "stratus_run", Provider: "aws", Account: testAccountID,
		Region: testRegion, Parsed: parsed, Write: true,
	})
	require.ErrorIs(t, err, ErrCapDenied)
	require.ErrorIs(t, err, policy.ErrCapExceeded)
	events, err := f.st.ListEventsFiltered(ctx, store.EventFilter{Kind: "cap_reached", Limit: 10})
	require.NoError(t, err)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"metric":"cloud_resources"`)
	require.Contains(t, events[0].PayloadJSON, `"limit":1`)
	findings, err := f.st.ListFindingsByRun(ctx, "run-cap")
	require.NoError(t, err)
	require.Empty(t, findings)
	resources, err := f.st.ListCloudResourcesByRun(ctx, "run-cap")
	require.NoError(t, err)
	require.Empty(t, resources)
	steps, err := f.st.ListAttackStepsByRun(ctx, "run-cap")
	require.NoError(t, err)
	require.Empty(t, steps)

	// Counter/tracker error fails closed.
	f2 := newCloudFixture(t, false, "", "", "")
	hook2 := &FindingsHook{Store: f2.st, Caps: &policy.CapTracker{}, Now: func() time.Time { return testNow }}
	_, err = hook2.Record(ctx, FindingsInput{
		EngagementID: testEngagement, RunID: "run-err", NodeID: "node-err", ArtifactID: "art-e",
		Tool: "stratus_run", Provider: "aws", Account: testAccountID, Region: testRegion,
		Parsed: parsed, Write: true,
	})
	require.ErrorIs(t, err, ErrCapDenied)
	findings, err = f2.st.ListFindingsByRun(ctx, "run-err")
	require.NoError(t, err)
	require.Empty(t, findings)
}

func TestCloudFindingsHookMergesTagsAndRedactsResourceFields(t *testing.T) {
	ctx := context.Background()
	f := newCloudFixture(t, false, "", "", "")
	redactor := newTestRedactor("secret-resource-token")
	hook := &FindingsHook{
		Store: f.st, Redactor: redactor, Caps: f.caps,
		Verify: &verify.Service{Store: f.st, Now: func() time.Time { return testNow }},
		Attack: attack.NewRecorder(f.st, func() time.Time { return testNow }),
		Now:    func() time.Time { return testNow },
	}
	_, err := f.st.UpsertCloudResource(ctx, domain.CloudResource{
		ID: "cr-existing", EngagementID: testEngagement, RunID: "run-old",
		Provider: "aws", Account: testAccountID, Region: testRegion,
		ResourceID: "r-existing", Kind: "bucket", Name: "old", TagsJSON: `{"owner":"keep","note":"secret-resource-token"}`,
		Status: domain.CloudResourceStatusDiscovered, FirstSeen: testNow, LastSeen: testNow,
		CreatedAt: testNow, UpdatedAt: testNow,
	})
	require.NoError(t, err)
	parsed := &toolexec.CloudNormalizedOutput{
		Tool: "stratus-json", Provider: "aws", AccountRef: testAccountID,
		Resources: []toolexec.CloudResource{{
			ID: "r-existing", Name: "secret-resource-token", Type: "bucket", Region: testRegion,
		}},
	}
	res, err := hook.Record(ctx, FindingsInput{
		EngagementID: testEngagement, RunID: "run-new", NodeID: "node-new", InvocationID: "inv-new",
		ArtifactID: "art-new", Tool: "stratus_run", Provider: "aws", Account: testAccountID,
		Region: testRegion, Parsed: parsed, Write: true,
	})
	require.NoError(t, err)
	require.Len(t, res.Resources, 1)
	row := res.Resources[0]
	require.Equal(t, "cr-existing", row.ID)
	require.Equal(t, "run-new", row.RunID)
	require.Equal(t, domain.CloudResourceStatusCreated, row.Status)
	require.Contains(t, row.TagsJSON, `"owner":"keep"`)
	require.Contains(t, row.TagsJSON, `"rt-engagement":"`+testEngagement+`"`)
	require.NotContains(t, row.TagsJSON, "secret-resource-token")
	require.NotContains(t, row.Name, "secret-resource-token")
}
