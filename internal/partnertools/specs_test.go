package partnertools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/partner"
	"pwnix/internal/store"
)

func TestPartnerSourceManifestTool(t *testing.T) {
	require.NoError(t, RegisterInternalTools(&Services{}))
	spec, ok := engine.LookupInternalTool(SourceManifestToolName)
	require.True(t, ok)
	require.Equal(t, []string{"analyst", "verifier"}, spec.Roles)
	require.False(t, spec.RequiresApproval)
	meta, err := spec.PolicyMeta(spec.Schema)
	require.NoError(t, err)
	require.Equal(t, "partner-ops", meta.Pack)
	require.Equal(t, "internal", string(meta.Class))
	require.Equal(t, "low", meta.Risk)
	require.Equal(t, "partner_operation", meta.ApprovalClass)
	validated, err := spec.Validate([]byte(`{"operation_id":"op-1"}`))
	require.NoError(t, err)
	require.JSONEq(t, `{"operation_id":"op-1"}`, string(validated))
	_, err = spec.Validate([]byte(`{"operation_id":""}`))
	require.Error(t, err)
	_, err = spec.Validate([]byte(`{"operation_id":"op-1","extra":1}`))
	require.Error(t, err)
	// Nil source fails closed rather than fabricating output.
	_, err = spec.Execute(context.Background(), engine.InternalToolRequest{CanonicalArgs: `{"operation_id":"op-1"}`})
	require.Error(t, err)
	// Schema itself carries only operation_id and rejects extra properties.
	var schema map[string]any
	require.NoError(t, json.Unmarshal(spec.Schema, &schema))
	require.Equal(t, false, schema["additionalProperties"])
}

func TestPartnerSourceManifestExecute(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 27, 4, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-1", Name: "e", Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now}))
	require.NoError(t, st.CreatePartnerSourceTransfer(ctx, domain.SourceTransfer{
		ID: "tr-1", EngagementID: "eng-1", OperationID: "op-1", SessionID: "sess-1",
		RootPath: "/src", ManifestSHA256: "sha-manifest", TotalBytes: 10, Status: "verified",
		ManifestEvidenceRef: "ev-manifest", ArchiveEvidenceRef: "ev-archive", ArchiveArtifactID: "art-1", UpdatedAt: now,
	}))
	for i := 0; i < 25; i++ {
		require.NoError(t, st.CreatePartnerSourceFindingForOperation(ctx, "eng-1", "op-1", domain.SourceFinding{
			ID: "f-" + strconv.Itoa(i), Path: "a.txt", Line: i + 1, Kind: "heuristic", Severity: "high", Title: "finding", Description: "rule",
		}))
	}
	svc := &partner.SourceService{Store: st}
	spec := Spec(&Services{Source: svc})
	res, err := spec.Execute(ctx, engine.InternalToolRequest{EngagementID: "eng-1", CanonicalArgs: `{"operation_id":"op-1"}`})
	require.NoError(t, err)
	require.Contains(t, res.Output, `"operation_id":"op-1"`)
	require.Contains(t, res.Output, `"manifest_sha256":"sha-manifest"`)
	require.Contains(t, res.Output, `"artifact_ids"`)
	require.Contains(t, res.Output, `"top_findings"`)
	var parsed struct {
		TopFindings []map[string]any      `json:"top_findings"`
		Summary     partner.SourceSummary `json:"summary"`
	}
	require.NoError(t, json.Unmarshal([]byte(res.Output), &parsed))
	require.Len(t, parsed.TopFindings, 20)
	require.Equal(t, 25, parsed.Summary.Findings)
	require.Contains(t, res.ArtifactIDs, "ev-manifest")
	require.Contains(t, res.ArtifactIDs, "art-1")
}

func TestPartnerAnonymityCheckTool(t *testing.T) {
	spec := anonymityCheckSpec(&Services{})
	require.Equal(t, AnonymityCheckToolName, spec.Name)
	require.Equal(t, []string{"verifier", "analyst"}, spec.Roles)
	require.True(t, spec.RequiresApproval)
	require.Equal(t, domain.ApprovalKindAnonymityConfig, spec.ApprovalKind)
	meta, err := spec.PolicyMeta(spec.Schema)
	require.NoError(t, err)
	require.Equal(t, "partner-ops", meta.Pack)
	require.Equal(t, "internal", string(meta.Class))
	require.Equal(t, "medium", meta.Risk)
	require.Equal(t, "anonymity", meta.ApprovalClass)
	_, err = spec.Validate([]byte(`{"operation_id":"op-1"}`))
	require.NoError(t, err)
	_, err = spec.Validate([]byte(`{"operation_id":""}`))
	require.Error(t, err)
	// Nil proof service fails closed.
	_, err = spec.Execute(context.Background(), engine.InternalToolRequest{EngagementID: "eng-1", CanonicalArgs: `{"operation_id":"op-1"}`})
	require.Error(t, err)
}

func TestPartnerDevReportTool(t *testing.T) {
	spec := devReportSpec(&Services{})
	require.Equal(t, DevReportToolName, spec.Name)
	require.Equal(t, []string{"reporter"}, spec.Roles)
	require.False(t, spec.RequiresApproval)
	meta, err := spec.PolicyMeta(spec.Schema)
	require.NoError(t, err)
	require.Equal(t, "partner-ops", meta.Pack)
	require.Equal(t, "internal", string(meta.Class))
	require.Equal(t, "low", meta.Risk)
	require.Equal(t, "partner_operation", meta.ApprovalClass)
	validated, err := spec.Validate([]byte(`{"engagement_id":"eng-1","run_id":"run-1","language":"vi"}`))
	require.NoError(t, err)
	require.JSONEq(t, `{"engagement_id":"eng-1","run_id":"run-1","language":"vi"}`, string(validated))
	_, err = spec.Validate([]byte(`{"engagement_id":"eng-1","run_id":"run-1","language":"fr"}`))
	require.Error(t, err)
	_, err = spec.Validate([]byte(`{"engagement_id":"eng-1","run_id":"run-1","language":"en","extra":1}`))
	require.Error(t, err)
	_, err = spec.Execute(context.Background(), engine.InternalToolRequest{EngagementID: "eng-1", CanonicalArgs: `{"engagement_id":"eng-1","run_id":"run-1","language":"en"}`})
	require.Error(t, err)
}
