package report

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func TestProfileExportZIPExpiredExemptionSkipsTargetEvidence(t *testing.T) {
	f := newCanonicalFixture(t, 1)
	current := f.now
	sealer, err := secrets.New(bytes.Repeat([]byte{0x74}, 32))
	require.NoError(t, err)
	svc := &evidence.Service{
		Store: f.st, Artifacts: f.arts, Sealer: sealer, Verify: f.ver,
		Redactor: f.red, Now: func() time.Time { return current },
	}
	f.deps.Evidence = svc
	f.deps.Now = func() time.Time { return current }
	finding := f.seedFinding(t, "f-expired-exemption", "Expired exemption finding", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)
	traffic, err := svc.CaptureFindingTraffic(f.ctx, evidence.TrafficBindingRequest{
		EngagementID: f.engID, RunID: f.runID, NodeID: "node-1", FindingID: finding.ID,
		Request:         evidence.TrafficPayload{Payload: "GET /expired HTTP/1.1\r\n\r\n" + reportTrafficTargetSentinel},
		Response:        evidence.TrafficPayload{Payload: "HTTP/1.1 200 OK\r\n\r\n" + reportTrafficTargetSentinel},
		ExemptionScopes: []string{domain.EvidenceScopeVerifier},
	})
	require.NoError(t, err)
	_, err = svc.GrantExemption(f.ctx, traffic.Request.EvidenceID, domain.EvidenceScopeReport, "operator", "short lived report scope", current.Add(time.Hour))
	require.NoError(t, err)
	_, err = svc.GrantExemption(f.ctx, traffic.Response.EvidenceID, domain.EvidenceScopeReport, "operator", "short lived report scope", current.Add(time.Hour))
	require.NoError(t, err)
	opts := ProfileExportOptions{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty,
		Language: "en", IncludeEvidence: true, RedactPII: true,
		Now: func() time.Time { return current },
	}
	zipBefore, manBefore, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	require.Len(t, manBefore.Evidence, 2)
	zBefore := readReportZip(t, zipBefore)
	for _, ev := range manBefore.Evidence {
		require.Equal(t, string(evidence.PurposeReport), ev.Purpose)
		require.Contains(t, string(zBefore[ev.Path]), reportTrafficTargetSentinel)
	}

	// Advance beyond exemption expiry: raw evidence must not be included and
	// the export records a scope_required skip instead of leaking.
	current = current.Add(2 * time.Hour)
	zipAfter, manAfter, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	require.Empty(t, manAfter.Evidence)
	zAfter := readReportZip(t, zipAfter)
	for name, data := range zAfter {
		require.NotContains(t, string(data), reportTrafficTargetSentinel, name)
	}
	skipped := map[string]string{}
	for _, s := range manAfter.Skipped {
		skipped[s.ArtifactID] = s.Reason
	}
	require.Equal(t, ExportSkipScopeRequired, skipped[traffic.Request.EvidenceID])
	require.Equal(t, ExportSkipScopeRequired, skipped[traffic.Response.EvidenceID])
}

const (
	reportTrafficOperatorSecret = "REPORT_TRAFFIC_OPERATOR_SENTINEL_2b7d"
	reportTrafficTargetSentinel = "REPORT_TRAFFIC_TARGET_PROOF_SENTINEL_a1b2c3"
	reportTrafficLabSeed        = "REPORT_TRAFFIC_LAB_SEED_SENTINEL_d4e5f6"
)

func newReportEvidenceService(t *testing.T, st *store.Store, art *artifacts.Store, ver *verify.Service, red *vault.Redactor, now time.Time) *evidence.Service {
	t.Helper()
	sealer, err := secrets.New(bytes.Repeat([]byte{0x73}, 32))
	require.NoError(t, err)
	return &evidence.Service{
		Store: st, Artifacts: art, Sealer: sealer, Verify: ver,
		Redactor: red, Now: func() time.Time { return now },
	}
}

func readReportZip(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	out := map[string][]byte{}
	for _, f := range zr.File {
		require.False(t, strings.HasPrefix(f.Name, "/"))
		require.NotContains(t, f.Name, "..")
		require.NotContains(t, f.Name, "\\")
		require.NotContains(t, f.Name, "\x00")
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		rc, err := f.Open()
		require.NoError(t, err)
		b, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		out[f.Name] = b
	}
	return out
}

func TestProfileExportZIPTrafficEvidenceATECBundleManifest(t *testing.T) {
	f := newCanonicalFixture(t, 1)
	f.red.AddSecret(reportTrafficOperatorSecret)
	svc := newReportEvidenceService(t, f.st, f.arts, f.ver, f.red, f.now)
	f.deps.Evidence = svc
	finding := f.seedFinding(t, "f-traffic", "Traffic finding "+reportTrafficOperatorSecret, domain.FindingStatusCandidate, domain.VerificationPolicyStandard)

	reqPayload := "POST /api/redeem HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer target-traffic-token-123\r\n\r\n{\"receipt\":\"" + reportTrafficTargetSentinel + "\"}"
	respPayload := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true,\"proof\":\"" + reportTrafficTargetSentinel + "\"}"
	traffic, err := svc.CaptureFindingTraffic(f.ctx, evidence.TrafficBindingRequest{
		EngagementID: f.engID, RunID: f.runID, NodeID: "node-1", FindingID: finding.ID,
		Request:       evidence.TrafficPayload{Payload: reqPayload},
		Response:      evidence.TrafficPayload{Payload: respPayload},
		CaptureSource: "mitm_capture",
	})
	require.NoError(t, err)

	// A regular scrubbed evidence artifact containing the operator secret must
	// remain redacted while authorized target traffic evidence stays raw.
	evArt, err := f.arts.Put(f.ctx, f.runID, "http_response", domain.ArtifactUntrusted, "text/plain", []byte("HTTP/1.1 200 OK\n"+reportTrafficOperatorSecret+" operator-only"))
	require.NoError(t, err)
	require.NoError(t, f.st.CreateEvidence(f.ctx, domain.Evidence{
		ID: "ev-operator-artifact", EngagementID: f.engID, RunID: f.runID, FindingID: finding.ID,
		Kind: domain.EvidenceKindArtifact, Title: "operator artifact", ArtifactID: evArt.ID,
		SHA256: evArt.SHA256, ProvenanceJSON: "{}", Trust: domain.EvidenceTrustDerived, CreatedAt: f.now,
	}))

	// Unpromoted lab seed is masked/omitted; no-scope target evidence is
	// skipped fail-closed.
	labCap, err := svc.Capture(f.ctx, evidence.CaptureRequest{
		EngagementID: f.engID, RunID: f.runID, Class: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindOther, Format: "text", Source: "lab_seed", LabID: "lab-1",
		Data: []byte("lab seed " + reportTrafficLabSeed), ProvenanceJSON: json.RawMessage(`{"lab_id":"lab-1"}`),
		CapturedBy: "operator",
	})
	require.NoError(t, err)
	noScopeCap, err := svc.Capture(f.ctx, evidence.CaptureRequest{
		EngagementID: f.engID, RunID: f.runID, FindingID: finding.ID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindOther,
		Format: "text", Source: "mitm_capture", SourceRef: "request",
		Data: []byte("no scope target " + reportTrafficTargetSentinel), ProvenanceJSON: json.RawMessage(`{"traffic_role":"request"}`),
		CapturedBy: "operator",
	})
	require.NoError(t, err)

	opts := ProfileExportOptions{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty,
		Language: "en", IncludeEvidence: true, RedactPII: true,
		Now: func() time.Time { return f.now },
	}
	zip1, man1, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	zip2, man2, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	require.Equal(t, zip1, zip2)
	require.Equal(t, man1, man2)

	z := readReportZip(t, zip1)
	require.NoError(t, ValidateExportZip(zip1, man1, f.red, true))

	// Manifest hashes all files and registers the exported evidence bundle.
	var parsed ExportManifest
	require.NoError(t, json.Unmarshal(z["manifest.json"], &parsed))
	require.Equal(t, man1, parsed)
	require.Len(t, parsed.Evidence, 2)
	roles := map[string]ExportEvidenceRef{}
	for _, ev := range parsed.Evidence {
		roles[ev.Role] = ev
		require.Equal(t, string(domain.SecretClassTargetEvidence), ev.Class)
		require.Equal(t, finding.ID, ev.FindingID)
		require.True(t, strings.HasPrefix(ev.Path, "evidence/"))
		data, ok := z[ev.Path]
		require.True(t, ok, ev.Path)
		sum := sha256.Sum256(data)
		require.Equal(t, hex.EncodeToString(sum[:]), ev.SHA256)
		require.Equal(t, int64(len(data)), ev.SizeBytes)
		require.Equal(t, "export", ev.Purpose)
		require.NotEmpty(t, ev.MaskedPreview)
		require.NotContains(t, ev.MaskedPreview, reportTrafficTargetSentinel)
	}
	require.Contains(t, roles, "request")
	require.Contains(t, roles, "response")
	require.Equal(t, strings.TrimPrefix(traffic.RequestSHA256, "sha256:"), roles["request"].SHA256)
	require.Equal(t, strings.TrimPrefix(traffic.ResponseSHA256, "sha256:"), roles["response"].SHA256)
	require.Equal(t, reqPayload, string(z[roles["request"].Path]))
	require.Equal(t, respPayload, string(z[roles["response"].Path]))
	require.Contains(t, string(z[roles["request"].Path]), reportTrafficTargetSentinel)
	require.Contains(t, string(z[roles["response"].Path]), reportTrafficTargetSentinel)
	require.Equal(t, traffic.Request.EvidenceID, roles["request"].CaptureID)
	require.Equal(t, traffic.Response.EvidenceID, roles["response"].CaptureID)

	// Skipped evidence: unpromoted lab seed masked and no-scope target omitted.
	skipped := map[string]string{}
	for _, s := range parsed.Skipped {
		skipped[s.ArtifactID] = s.Reason
	}
	require.Equal(t, ExportSkipLabSeedMasked, skipped[labCap.ID])
	require.Equal(t, ExportSkipScopeRequired, skipped[noScopeCap.ID])

	// Manifest file hashes verify for every content file.
	for _, mf := range parsed.Files {
		data, ok := z[mf.Path]
		require.True(t, ok, mf.Path)
		require.Equal(t, int64(len(data)), mf.Size)
		sum := sha256.Sum256(data)
		require.Equal(t, hex.EncodeToString(sum[:]), mf.SHA256)
	}

	// ATEC: operator sentinel absent everywhere; target sentinel present only
	// in authorized target evidence entries; lab seed sentinel absent.
	allNames := strings.Join(func() []string {
		names := make([]string, 0, len(z))
		for n := range z {
			names = append(names, n)
		}
		return names
	}(), "\n")
	require.NotContains(t, allNames, reportTrafficOperatorSecret)
	require.NotContains(t, string(z["manifest.json"]), reportTrafficOperatorSecret)
	require.NotContains(t, string(z["manifest.json"]), reportTrafficTargetSentinel)
	for name, data := range z {
		require.NotContains(t, string(data), reportTrafficOperatorSecret, name)
		if name != roles["request"].Path && name != roles["response"].Path {
			require.NotContains(t, string(data), reportTrafficTargetSentinel, name)
		}
		require.NotContains(t, string(data), reportTrafficLabSeed, name)
	}
	// The sealed ciphertext artifact is not duplicated into the generic
	// evidence folder entries.
	for name, data := range z {
		if name == roles["request"].Path || name == roles["response"].Path {
			continue
		}
		if strings.HasPrefix(name, "evidence/") {
			require.NotContains(t, string(data), "application/vnd.pwnix.evidence+sealed")
		}
	}
}

func TestProfileExportZIPLabSeedPromotionAndScopeRevocation(t *testing.T) {
	f := newCanonicalFixture(t, 1)
	f.red.AddSecret(reportTrafficOperatorSecret)
	svc := newReportEvidenceService(t, f.st, f.arts, f.ver, f.red, f.now)
	f.deps.Evidence = svc
	f.seedFinding(t, "f-lab", "Lab seed finding", domain.FindingStatusCandidate, domain.VerificationPolicyStandard)

	labCap, err := svc.Capture(f.ctx, evidence.CaptureRequest{
		EngagementID: f.engID, RunID: f.runID, FindingID: "f-lab",
		Class: domain.SecretClassLabSeed, Kind: domain.EvidenceKindOther, Format: "text",
		Source: "lab_seed", LabID: "lab-1",
		Data:           []byte("PROMOTED_LAB_SENTINEL_9988 " + reportTrafficTargetSentinel),
		ProvenanceJSON: json.RawMessage(`{"lab_id":"lab-1"}`), CapturedBy: "operator",
	})
	require.NoError(t, err)
	opts := ProfileExportOptions{
		EngagementID: f.engID, RunID: f.runID, Profile: domain.ReportProfileBugBounty,
		Language: "en", IncludeEvidence: true, RedactPII: true,
		Now: func() time.Time { return f.now },
	}
	// Before promotion: lab seed raw is masked/omitted.
	zipBefore, manBefore, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	require.Empty(t, manBefore.Evidence)
	zBefore := readReportZip(t, zipBefore)
	for name, data := range zBefore {
		require.NotContains(t, string(data), "PROMOTED_LAB_SENTINEL_9988", name)
	}
	foundMasked := false
	for _, s := range manBefore.Skipped {
		if s.ArtifactID == labCap.ID && s.Reason == ExportSkipLabSeedMasked {
			foundMasked = true
		}
	}
	require.True(t, foundMasked)

	// Promotion alone does not grant raw exemption.
	promoted, err := svc.PromoteLabSeed(f.ctx, labCap.ID, "operator", "verified in lab")
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassTargetEvidence, promoted.Class)
	require.Equal(t, domain.SecretClassLabSeed, promoted.OriginClass)
	zipScope, manScope, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	require.Empty(t, manScope.Evidence)
	zScope := readReportZip(t, zipScope)
	for name, data := range zScope {
		require.NotContains(t, string(data), "PROMOTED_LAB_SENTINEL_9988", name)
	}
	foundScope := false
	for _, s := range manScope.Skipped {
		if s.ArtifactID == labCap.ID && s.Reason == ExportSkipScopeRequired {
			foundScope = true
		}
	}
	require.True(t, foundScope)

	// Explicit report-scope exemption allows promoted lab-seed target
	// evidence raw in the report export bundle.
	_, err = svc.GrantExemption(f.ctx, labCap.ID, domain.EvidenceScopeReport, "operator", "authorized report", time.Time{})
	require.NoError(t, err)
	zipAfter, manAfter, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	require.Len(t, manAfter.Evidence, 1)
	ev := manAfter.Evidence[0]
	require.Equal(t, labCap.ID, ev.CaptureID)
	require.Equal(t, string(domain.SecretClassTargetEvidence), ev.Class)
	require.Equal(t, string(evidence.PurposeReport), ev.Purpose)
	zAfter := readReportZip(t, zipAfter)
	require.Contains(t, string(zAfter[ev.Path]), "PROMOTED_LAB_SENTINEL_9988")
	require.NoError(t, ValidateExportZip(zipAfter, manAfter, f.red, true))

	// Revoking the exemption fails closed again: raw target sentinel disappears.
	require.NoError(t, svc.RevokeExemption(f.ctx, labCap.ID, domain.EvidenceScopeReport, "operator", "revoked"))
	zipRevoked, manRevoked, err := ExportProfileZIP(f.ctx, f.deps, opts)
	require.NoError(t, err)
	require.Empty(t, manRevoked.Evidence)
	zRevoked := readReportZip(t, zipRevoked)
	for name, data := range zRevoked {
		require.NotContains(t, string(data), "PROMOTED_LAB_SENTINEL_9988", name)
	}
}

func TestRunExportZIPTrafficEvidenceBundleAndManifestHashes(t *testing.T) {
	f := newFixture(t)
	redactor := vault.NewRedactor()
	redactor.AddSecret(reportTrafficOperatorSecret)
	ver := &verify.Service{Store: f.st, Now: func() time.Time { return f.now }, MinLabReplays: 1}
	svc := newReportEvidenceService(t, f.st, f.art, ver, redactor, f.now)
	require.NoError(t, f.st.CreateFinding(f.ctx, domain.Finding{
		ID: "finding-run-traffic", EngagementID: f.engID, RunID: f.runID,
		Title: "Run traffic finding", Severity: domain.SeverityHigh, Status: domain.FindingStatusVerified,
		Summary: "traffic", Impact: "impact", Remediation: "fix", Confidence: 0.9,
		ProvenanceAgent: "analyst", ProvenanceNode: "node-1",
		VerificationPolicy: domain.VerificationPolicyStandard,
		MetadataJSON:       `{}`, CreatedAt: f.now, UpdatedAt: f.now,
	}))
	payload := "GET /api/me HTTP/1.1\r\nAuthorization: Bearer target-run-token\r\n\r\n"
	_, err := svc.CaptureFindingTraffic(f.ctx, evidence.TrafficBindingRequest{
		EngagementID: f.engID, RunID: f.runID, NodeID: "node-1", FindingID: "finding-run-traffic",
		Request:  evidence.TrafficPayload{Payload: payload},
		Response: evidence.TrafficPayload{Payload: "HTTP/1.1 200 OK\r\n\r\n{\"proof\":\"" + reportTrafficTargetSentinel + "\"}"},
	})
	require.NoError(t, err)
	deps := f.deps
	deps.Redactor = redactor
	deps.Evidence = svc
	zipBytes, manifest, err := ExportRunZIP(f.ctx, deps, f.runID, "en")
	require.NoError(t, err)
	require.Len(t, manifest.Evidence, 2)
	z := readReportZip(t, zipBytes)
	foundTarget := false
	for _, ev := range manifest.Evidence {
		data, ok := z[ev.Path]
		require.True(t, ok, ev.Path)
		require.True(t, strings.HasPrefix(ev.Path, "evidence/"))
		sum := sha256.Sum256(data)
		require.Equal(t, hex.EncodeToString(sum[:]), ev.SHA256)
		if strings.Contains(string(data), reportTrafficTargetSentinel) {
			foundTarget = true
		}
	}
	require.True(t, foundTarget)
	for name, data := range z {
		require.NotContains(t, string(data), reportTrafficOperatorSecret, name)
	}
	// Every manifest file matches ZIP bytes and hash.
	for _, mf := range manifest.Files {
		data, ok := z[mf.Path]
		require.True(t, ok, mf.Path)
		sum := sha256.Sum256(data)
		require.Equal(t, hex.EncodeToString(sum[:]), mf.SHA256)
		require.Equal(t, int64(len(data)), mf.Size)
	}
	// Export is deterministic with fixed clock.
	zip2, manifest2, err := ExportRunZIP(f.ctx, deps, f.runID, "en")
	require.NoError(t, err)
	require.Equal(t, zipBytes, zip2)
	require.Equal(t, manifest, manifest2)
}
