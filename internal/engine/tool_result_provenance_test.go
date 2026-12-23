package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

func newProvenanceArtifactStores(t *testing.T) (context.Context, *store.Store, *artifacts.Store, time.Time) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	arts := &artifacts.Store{
		Records: st,
		Dir:     filepath.Join(t.TempDir(), "artifacts"),
		Now:     func() time.Time { return now },
	}
	return ctx, st, arts, now
}

func hexSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestToolResultProvenanceRoundTripVerifyAndFailClosed(t *testing.T) {
	ctx, st, arts, _ := newProvenanceArtifactStores(t)
	runID := "run-prov-1"
	nodeID := "node-prov-1"
	result, err := arts.Put(ctx, runID, "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", []byte("legacy result payload"))
	require.NoError(t, err)

	req := ToolResultProvenanceRequest{
		RunID:            runID,
		NodeID:           nodeID,
		ToolName:         "http_fetch",
		InvocationID:     "inv-prov-1",
		CanonicalArgs:    `{"z":2,"a":1}`,
		ExitCode:         7,
		ResultArtifactID: result.ID,
	}
	provArt, prov, err := WriteToolResultProvenance(ctx, arts, req)
	require.NoError(t, err)
	require.NotNil(t, provArt)
	require.Equal(t, runID, prov.RunID)
	require.Equal(t, nodeID, prov.NodeID)
	require.Equal(t, "http_fetch", prov.ToolName)
	require.Equal(t, "inv-prov-1", prov.InvocationID)
	require.Equal(t, ToolResultCanonicalArgsHash(`{"z":2,"a":1}`), prov.CanonicalArgsHash)
	sum := sha256.Sum256([]byte(`{"a":1,"z":2}`))
	require.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), prov.CanonicalArgsHash)
	require.Equal(t, 7, prov.ExitCode)
	require.Equal(t, result.SHA256, prov.SHA256)
	require.Equal(t, hexSHA256([]byte("legacy result payload")), prov.SHA256)
	require.Equal(t, ToolResultProvenanceMediaType, provArt.MediaType)
	require.Equal(t, domain.ArtifactUntrusted, provArt.Trust)
	require.Equal(t, runID, provArt.RunID)
	require.NotEqual(t, result.ID, provArt.ID)

	// Dedicated provenance artifact content and provenance string both carry
	// the structured JSON round-trip.
	data, rec, err := arts.Read(ctx, provArt.ID, 0)
	require.NoError(t, err)
	require.Equal(t, provArt.ID, rec.ID)
	var decoded ToolResultProvenance
	require.NoError(t, json.Unmarshal(data, &decoded))
	require.Equal(t, prov, decoded)
	require.Equal(t, string(data), rec.Provenance)
	require.Equal(t, rec.SHA256, hexSHA256(data))

	// Legacy manifest artifact provenance is byte-identical and untouched.
	legacy, err := st.GetArtifact(ctx, result.ID)
	require.NoError(t, err)
	require.Equal(t, "tool:http_fetch", legacy.Provenance)
	require.Equal(t, result.SHA256, legacy.SHA256)

	require.NoError(t, VerifyToolResultProvenance(ctx, arts, provArt.ID, prov))
	loaded, err := LoadToolResultProvenance(ctx, arts, provArt.ID)
	require.NoError(t, err)
	require.Equal(t, prov, loaded)
	loadErr := func(id string) error {
		_, err := LoadToolResultProvenance(ctx, arts, id)
		return err
	}

	// Expected metadata mismatch fails closed.
	bad := prov
	bad.ToolName = "other_tool"
	require.ErrorIs(t, VerifyToolResultProvenance(ctx, arts, provArt.ID, bad), ErrToolResultProvenanceMismatch)
	require.ErrorIs(t, VerifyToolResultProvenance(ctx, arts, provArt.ID, ToolResultProvenance{}), ErrToolResultProvenanceInvalid)

	// Tampered result artifact bytes fail closed with a generic hash error.
	origResultData := []byte("legacy result payload")
	require.NoError(t, os.WriteFile(result.Path, []byte("tampered result payload"), 0o600))
	require.ErrorIs(t, loadErr(provArt.ID), ErrToolResultProvenanceHashMismatch)
	require.ErrorIs(t, VerifyToolResultProvenance(ctx, arts, provArt.ID, prov), ErrToolResultProvenanceHashMismatch)
	require.NoError(t, os.WriteFile(result.Path, origResultData, 0o600))
	require.NoError(t, loadErr(provArt.ID))

	// Tampered provenance artifact bytes fail closed.
	provData, err := os.ReadFile(provArt.Path)
	require.NoError(t, err)
	tampered := bytes.Replace(provData, []byte(`"http_fetch"`), []byte(`"other_tool"`), 1)
	require.NotEqual(t, provData, tampered)
	require.NoError(t, os.WriteFile(provArt.Path, tampered, 0o600))
	require.ErrorIs(t, loadErr(provArt.ID), ErrToolResultProvenanceHashMismatch)
	require.NoError(t, os.WriteFile(provArt.Path, provData, 0o600))
	require.NoError(t, loadErr(provArt.ID))

	// Missing hash inside a stored provenance artifact fails closed.
	missing := prov
	missing.SHA256 = ""
	missingJSON, err := json.Marshal(missing)
	require.NoError(t, err)
	missingArt, err := arts.Put(ctx, runID, string(missingJSON), domain.ArtifactUntrusted, ToolResultProvenanceMediaType, missingJSON)
	require.NoError(t, err)
	require.ErrorIs(t, loadErr(missingArt.ID), ErrToolResultProvenanceInvalid)

	// Missing result artifact row fails closed.
	result2, err := arts.Put(ctx, runID, "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", []byte("second result payload"))
	require.NoError(t, err)
	provArt2, prov2, err := WriteToolResultProvenance(ctx, arts, ToolResultProvenanceRequest{
		RunID: runID, NodeID: nodeID, ToolName: "http_fetch", InvocationID: "inv-prov-2",
		CanonicalArgs: `{}`, ExitCode: 0, ResultArtifactID: result2.ID,
	})
	require.NoError(t, err)
	deleted, err := arts.DeleteIfUnreferenced(ctx, result2.ID)
	require.NoError(t, err)
	require.True(t, deleted)
	require.ErrorIs(t, loadErr(provArt2.ID), ErrToolResultProvenanceHashMismatch)
	require.ErrorIs(t, VerifyToolResultProvenance(ctx, arts, provArt2.ID, prov2), ErrToolResultProvenanceHashMismatch)

	// Nil dependencies, malformed references and unsupported hashes fail
	// closed before storing anything.
	_, _, err = WriteToolResultProvenance(ctx, nil, req)
	require.ErrorIs(t, err, ErrToolResultProvenanceInvalid)
	_, _, err = WriteToolResultProvenance(ctx, &artifacts.Store{Records: st}, req)
	require.ErrorIs(t, err, ErrToolResultProvenanceInvalid)
	_, _, err = WriteToolResultProvenance(ctx, arts, ToolResultProvenanceRequest{
		RunID: runID, NodeID: "", ToolName: "http_fetch", InvocationID: "inv-bad",
		CanonicalArgs: `{}`, ResultArtifactID: result.ID,
	})
	require.ErrorIs(t, err, ErrToolResultProvenanceInvalid)
	_, _, err = WriteToolResultProvenance(ctx, arts, ToolResultProvenanceRequest{
		RunID: runID, NodeID: nodeID, ToolName: "http_fetch", InvocationID: "inv-bad",
		CanonicalArgs: `{}`, ResultArtifactID: "",
	})
	require.ErrorIs(t, err, ErrToolResultProvenanceInvalid)
	_, _, err = WriteToolResultProvenance(ctx, arts, ToolResultProvenanceRequest{
		RunID: runID, NodeID: nodeID, ToolName: "http_fetch", InvocationID: "inv-bad",
		CanonicalArgs: `{}`, ResultArtifactID: result.ID, ResultSHA256: strings.Repeat("0", 64),
	})
	require.ErrorIs(t, err, ErrToolResultProvenanceHashMismatch)
	_, err = LoadToolResultProvenance(ctx, nil, provArt.ID)
	require.ErrorIs(t, err, ErrToolResultProvenanceInvalid)
	_, err = LoadToolResultProvenance(ctx, arts, "")
	require.ErrorIs(t, err, ErrToolResultProvenanceInvalid)
	require.ErrorIs(t, VerifyToolResultProvenance(ctx, nil, provArt.ID, prov), ErrToolResultProvenanceInvalid)
	require.ErrorIs(t, VerifyToolResultProvenance(ctx, arts, "missing-artifact-id", prov), ErrToolResultProvenanceInvalid)

	// Caller-supplied identifiers must not carry exact or secret-shaped values.
	secretRedactor := vault.NewRedactor()
	secretRedactor.AddSecret("provenance-exact-secret-3f9c")
	_, _, err = WriteToolResultProvenance(ctx, arts, ToolResultProvenanceRequest{
		RunID: runID, NodeID: nodeID, ToolName: "provenance-exact-secret-3f9c", InvocationID: "inv-secret-id",
		CanonicalArgs: `{}`, ResultArtifactID: result.ID, Redactor: secretRedactor,
	})
	require.ErrorIs(t, err, ErrToolResultProvenanceInvalid)
	_, _, err = WriteToolResultProvenance(ctx, arts, ToolResultProvenanceRequest{
		RunID: runID, NodeID: nodeID, ToolName: "sk-live-secret-tool-name", InvocationID: "inv-secret-id",
		CanonicalArgs: `{}`, ResultArtifactID: result.ID,
	})
	require.ErrorIs(t, err, ErrToolResultProvenanceInvalid)
	_, _, err = WriteToolResultProvenance(ctx, arts, ToolResultProvenanceRequest{
		RunID: runID, NodeID: nodeID, ToolName: "http_fetch", InvocationID: "inv-sk-live-secret-id",
		CanonicalArgs: `{}`, ResultArtifactID: result.ID,
	})
	require.ErrorIs(t, err, ErrToolResultProvenanceInvalid)
}

func TestToolResultProvenanceEngineHooksInternalAndManifest(t *testing.T) {
	t.Run("internal tool result provenance stored", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		arts := &artifacts.Store{Records: h.st, Dir: t.TempDir(), Now: func() time.Time { return *h.now }}
		h.eng.Artifacts = arts
		run, node := newInternalRunNode(h, agents.RoleRecon)
		name := "protocol_provenance_internal"
		resultArt, err := arts.Put(h.ctx, run.ID, "tool_result:"+name, domain.ArtifactUntrusted, "application/json", []byte(`{"ok":true}`))
		require.NoError(t, err)
		registerProtocolTool(t, h, name, policy.ToolMeta{Risk: "low"}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{"ok":true}`, ArtifactIDs: []string{resultArt.ID}}, nil
		})
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"prov"}`), "nonce-prov", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.ArtifactRefs, resultArt.ID)
		provenanceID := ""
		for _, ref := range outcome.ArtifactRefs {
			if ref == resultArt.ID {
				continue
			}
			art, aerr := h.st.GetArtifact(h.ctx, ref)
			require.NoError(t, aerr)
			if art.MediaType == ToolResultProvenanceMediaType {
				provenanceID = ref
			}
		}
		require.NotEmpty(t, provenanceID)
		prov, err := LoadToolResultProvenance(h.ctx, arts, provenanceID)
		require.NoError(t, err)
		invocations, err := h.st.ListToolInvocationsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Len(t, invocations, 1)
		require.Equal(t, run.ID, prov.RunID)
		require.Equal(t, node.ID, prov.NodeID)
		require.Equal(t, name, prov.ToolName)
		require.Equal(t, invocations[0].ID, prov.InvocationID)
		require.Equal(t, resultArt.SHA256, prov.SHA256)
		require.Equal(t, 0, prov.ExitCode)
		require.Equal(t, ToolResultCanonicalArgsHash(`{"note":"prov"}`), prov.CanonicalArgsHash)
		require.NoError(t, VerifyToolResultProvenance(h.ctx, arts, provenanceID, prov))
		legacy, err := h.st.GetArtifact(h.ctx, resultArt.ID)
		require.NoError(t, err)
		require.Equal(t, "tool_result:"+name, legacy.Provenance)
	})

	t.Run("manifest legacy provenance strings preserved with linked provenance artifact", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		arts := &artifacts.Store{Records: h.st, Dir: t.TempDir(), Now: func() time.Time { return *h.now }}
		h.eng.Artifacts = arts
		run, node := newInternalRunNode(h, agents.RoleRecon)
		resultBody := []byte("legacy manifest stdout body")
		stdoutArt, err := arts.Put(h.ctx, run.ID, "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", resultBody)
		require.NoError(t, err)
		collectedBody := []byte(`{"report":true}`)
		outArt, err := arts.Put(h.ctx, run.ID, "tool:http_fetch:out:report.json", domain.ArtifactUntrusted, "application/json", collectedBody)
		require.NoError(t, err)
		h.tools.fn = func(context.Context, toolexec.ExecuteRequest, int) (toolexec.ExecuteResult, error) {
			return toolexec.ExecuteResult{
				Invocation: domain.ToolInvocation{
					ID: "inv-manifest-legacy", RunID: run.ID, NodeID: node.ID,
					ToolName: "http_fetch", Status: domain.InvocationDone,
					ExitCode: 3, StdoutArtifactID: stdoutArt.ID,
				},
				Output:    string(resultBody),
				Artifacts: []domain.Artifact{*stdoutArt, *outArt},
			}, nil
		}
		call := internalToolCall("http_fetch", `{"url":"http://example.com/legacy"}`)
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce-manifest-prov", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.ArtifactRefs, stdoutArt.ID)
		require.Contains(t, outcome.ArtifactRefs, outArt.ID)
		provenanceID := ""
		for _, ref := range outcome.ArtifactRefs {
			if ref == stdoutArt.ID || ref == outArt.ID {
				continue
			}
			art, aerr := h.st.GetArtifact(h.ctx, ref)
			require.NoError(t, aerr)
			if art.MediaType == ToolResultProvenanceMediaType {
				provenanceID = ref
			}
		}
		require.NotEmpty(t, provenanceID)
		prov, err := LoadToolResultProvenance(h.ctx, arts, provenanceID)
		require.NoError(t, err)
		require.Equal(t, run.ID, prov.RunID)
		require.Equal(t, node.ID, prov.NodeID)
		require.Equal(t, "http_fetch", prov.ToolName)
		require.Equal(t, "inv-manifest-legacy", prov.InvocationID)
		require.Equal(t, 3, prov.ExitCode)
		require.Equal(t, stdoutArt.SHA256, prov.SHA256)
		require.Equal(t, ToolResultCanonicalArgsHash(`{"url":"http://example.com/legacy"}`), prov.CanonicalArgsHash)
		require.NoError(t, VerifyToolResultProvenance(h.ctx, arts, provenanceID, prov))

		// Explicit legacy provenance regression contract: existing manifest
		// artifact provenance strings are byte-identical and content unchanged.
		gotStdout, err := h.st.GetArtifact(h.ctx, stdoutArt.ID)
		require.NoError(t, err)
		require.Equal(t, "tool:http_fetch", gotStdout.Provenance)
		require.Equal(t, stdoutArt.SHA256, gotStdout.SHA256)
		gotData, _, err := arts.Read(h.ctx, stdoutArt.ID, 0)
		require.NoError(t, err)
		require.Equal(t, resultBody, gotData)
		gotOut, err := h.st.GetArtifact(h.ctx, outArt.ID)
		require.NoError(t, err)
		require.Equal(t, "tool:http_fetch:out:report.json", gotOut.Provenance)
		require.Equal(t, outArt.SHA256, gotOut.SHA256)
		gotOutData, _, err := arts.Read(h.ctx, outArt.ID, 0)
		require.NoError(t, err)
		require.Equal(t, collectedBody, gotOutData)
	})

	t.Run("missing stored result artifact reports safe provenance hint", func(t *testing.T) {
		h := newHarness(t)
		seedIntelPolicy(t, h, nil)
		arts := &artifacts.Store{Records: h.st, Dir: t.TempDir(), Now: func() time.Time { return *h.now }}
		h.eng.Artifacts = arts
		run, node := newInternalRunNode(h, agents.RoleRecon)
		name := "protocol_provenance_missing_result"
		registerProtocolTool(t, h, name, policy.ToolMeta{Risk: "low"}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
			return InternalToolResult{Output: `{"ok":true}`, ArtifactIDs: []string{"missing-result-artifact-id"}}, nil
		})
		outcome, err := h.eng.executeToolCall(h.ctx, run, node, internalToolCall(name, `{"note":"missing artifact"}`), "nonce-missing-result", "")
		require.NoError(t, err)
		require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
		require.Contains(t, outcome.Hint, "tool result provenance storage failed")
		require.NotContains(t, outcome.Hint, "missing-result-artifact-id")
		rows, err := h.st.ListArtifactsByRun(h.ctx, run.ID)
		require.NoError(t, err)
		require.Empty(t, rows)
	})
}

func TestToolResultProvenanceNoRawSecretInArtifactsDBEvents(t *testing.T) {
	h := newHarness(t)
	seedIntelPolicy(t, h, nil)
	exactSecret := "vault-provenance-secret-5a7c"
	patternSecret := "sk-provenance-live-abc1234567890"
	red := vault.NewRedactor()
	red.AddSecret(exactSecret)
	h.eng.Redactor = red
	arts := &artifacts.Store{Records: h.st, Dir: t.TempDir(), Now: func() time.Time { return *h.now }}
	h.eng.Artifacts = arts
	name := "protocol_provenance_secret"
	big := `{"secret":"` + exactSecret + `","key":"` + patternSecret + `","pad":"` + strings.Repeat("x", 70000) + `"}`
	registerProtocolTool(t, h, name, policy.ToolMeta{Risk: "low"}, func(context.Context, InternalToolRequest) (InternalToolResult, error) {
		return InternalToolResult{Output: big}, nil
	})
	run, node := newInternalRunNode(h, agents.RoleRecon)
	call := internalToolCall(name, `{"note":"`+exactSecret+` `+patternSecret+`"}`)
	outcome, err := h.eng.executeToolCall(h.ctx, run, node, call, "nonce-prov-secret", "")
	require.NoError(t, err)
	require.Equal(t, agents.ToolStatusDone, outcome.Status, outcome.Error)
	require.True(t, outcome.Truncated)

	provenanceID := ""
	for _, ref := range outcome.ArtifactRefs {
		art, aerr := h.st.GetArtifact(h.ctx, ref)
		require.NoError(t, aerr)
		if art.MediaType == ToolResultProvenanceMediaType {
			provenanceID = ref
			require.NotContains(t, art.Provenance, exactSecret)
			require.NotContains(t, art.Provenance, patternSecret)
		}
	}
	require.NotEmpty(t, provenanceID)
	prov, err := LoadToolResultProvenance(h.ctx, arts, provenanceID)
	require.NoError(t, err)
	require.NoError(t, VerifyToolResultProvenance(h.ctx, arts, provenanceID, prov))
	provJSON, err := json.Marshal(prov)
	require.NoError(t, err)
	require.NotContains(t, string(provJSON), exactSecret)
	require.NotContains(t, string(provJSON), patternSecret)

	rows, err := h.st.ListArtifactsByRun(h.ctx, run.ID)
	require.NoError(t, err)
	require.NotEmpty(t, rows)
	for _, row := range rows {
		require.NotContains(t, row.Provenance, exactSecret)
		require.NotContains(t, row.Provenance, patternSecret)
	}
	require.NoError(t, filepath.WalkDir(arts.Dir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		data, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		require.False(t, bytes.Contains(data, []byte(exactSecret)), "artifact file %s leaked exact secret", path)
		require.False(t, bytes.Contains(data, []byte(patternSecret)), "artifact file %s leaked pattern secret", path)
		return nil
	}))
	for _, ev := range h.events(run.ID) {
		require.NotContains(t, ev.PayloadJSON, exactSecret)
		require.NotContains(t, ev.PayloadJSON, patternSecret)
	}
	assertRawAbsentFromDatabase(t, h, exactSecret)
	assertRawAbsentFromDatabase(t, h, patternSecret)
}

type toolEvidenceLinkEnv struct {
	ctx       context.Context
	st        *store.Store
	art       *artifacts.Store
	red       *vault.Redactor
	svc       *evidence.Service
	dir       string
	dbPath    string
	now       time.Time
	engID     string
	runID     string
	findingID string
	provSeq   int
}

func newToolEvidenceLinkEnv(t *testing.T) *toolEvidenceLinkEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 11, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x5a}, 32))
	require.NoError(t, err)
	red := vault.NewRedactor()
	red.AddSecret("OPERATOR_SECRET_H7_SENTINEL_4b2a")
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn, MinLabReplays: 1}
	svc := &evidence.Service{
		Store: st, Artifacts: art, Sealer: sealer, Verify: verifySvc,
		Redactor: red, Now: nowFn,
	}
	eng := domain.Engagement{
		ID: "eng-h7-link", Name: "H7 evidence link engagement", Client: "owner",
		AuthorizedBy: "owner", Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	runID := "run-h7-link"
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: eng.ID, Goal: "link tool result evidence", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	finding := domain.Finding{
		ID: "finding-h7-link", EngagementID: eng.ID, RunID: runID, NodeID: "node-h7-link",
		Title: "Tool result evidence finding", Severity: domain.SeverityHigh, VulnClass: "web",
		Status: domain.FindingStatusCandidate, Summary: "summary", Impact: "impact",
		Remediation: "remediate", Confidence: 0.9, ProvenanceAgent: "analyst",
		ProvenanceNode: "node-h7-link", VerificationPolicy: domain.VerificationPolicyStandard,
		MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateFinding(ctx, finding))
	return &toolEvidenceLinkEnv{
		ctx: ctx, st: st, art: art, red: red, svc: svc, dir: dir, dbPath: dbPath,
		now: now, engID: eng.ID, runID: runID, findingID: finding.ID,
	}
}

func (e *toolEvidenceLinkEnv) captureTarget(t *testing.T, idSuffix string, data []byte) domain.EvidenceCapture {
	t.Helper()
	cap, err := e.svc.Capture(e.ctx, evidence.CaptureRequest{
		EngagementID: e.engID, RunID: e.runID, NodeID: "node-h7-link", FindingID: e.findingID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindFlag,
		Format: string(domain.KeyFormatCTFFlag), Source: "tool_result_provenance",
		SourceRef: "tool-result:" + idSuffix, Data: append([]byte(nil), data...),
		ProvenanceJSON:         []byte(`{"tool":"http_fetch","source":"unit_test"}`),
		RequestExemptionScopes: []string{domain.EvidenceScopeUI, domain.EvidenceScopeVerifier, domain.EvidenceScopeReport, domain.EvidenceScopeExport},
		CapturedBy:             "operator",
	})
	require.NoError(t, err)
	return cap
}

func (e *toolEvidenceLinkEnv) provenance(t *testing.T, resultData []byte) (ToolResultProvenance, *domain.Artifact) {
	t.Helper()
	e.provSeq++
	invID := "inv-h7-link"
	if e.provSeq > 1 {
		invID = fmt.Sprintf("inv-h7-link-%d", e.provSeq)
	}
	argsJSON := `{"url":"https://target.example/flag"}`
	require.NoError(t, e.st.CreateToolInvocation(e.ctx, domain.ToolInvocation{
		ID: invID, RunID: e.runID, NodeID: "node-h7-link", ToolName: "http_fetch",
		ArgsJSON: argsJSON, NormalizedArgvJSON: "[]", Status: domain.InvocationDone,
		ExitCode: 0, Risk: "low", CreatedAt: e.now, UpdatedAt: e.now,
	}))
	result, err := e.art.Put(e.ctx, e.runID, "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", resultData)
	require.NoError(t, err)
	provArt, prov, err := WriteToolResultProvenance(e.ctx, e.art, ToolResultProvenanceRequest{
		RunID: e.runID, NodeID: "node-h7-link", ToolName: "http_fetch", InvocationID: invID,
		CanonicalArgs: argsJSON, ExitCode: 0, ResultArtifactID: result.ID, Redactor: e.red,
	})
	require.NoError(t, err)
	return prov, provArt
}

func TestToolResultProvenanceEvidenceLinkATECSealedFailClosed(t *testing.T) {
	env := newToolEvidenceLinkEnv(t)
	targetProof := "flag{synthetic_target_proof_h7_sealed_9c1e}"
	cap := env.captureTarget(t, "capture-1", []byte(targetProof))
	prov, provArt := env.provenance(t, []byte("tool result metadata only"))
	req := ToolResultEvidenceLinkRequest{
		EngagementID:         env.engID,
		FindingID:            env.findingID,
		CaptureID:            cap.ID,
		Provenance:           prov,
		ProvenanceArtifactID: provArt.ID,
	}
	linked, err := LinkToolResultEvidence(env.ctx, env.svc, req)
	require.NoError(t, err)
	require.NotEmpty(t, linked.ID)
	require.Equal(t, env.engID, linked.EngagementID)
	require.Equal(t, env.findingID, linked.FindingID)
	require.Equal(t, env.runID, linked.RunID)
	require.Equal(t, domain.EvidenceKindArtifact, linked.Kind)
	require.Equal(t, cap.ArtifactID, linked.ArtifactID)
	require.Equal(t, strings.TrimPrefix(cap.CiphertextSHA256, "sha256:"), linked.SHA256)
	require.Equal(t, domain.EvidenceTrustDerived, linked.Trust)
	require.NotContains(t, linked.Title, targetProof)
	require.NotContains(t, linked.ProvenanceJSON, targetProof)
	require.NotContains(t, linked.ProvenanceJSON, "OPERATOR_SECRET_H7_SENTINEL_4b2a")
	var provenanceMeta map[string]any
	require.NoError(t, json.Unmarshal([]byte(linked.ProvenanceJSON), &provenanceMeta))
	require.Equal(t, cap.ID, provenanceMeta["evidence_capture_id"])
	require.Equal(t, cap.PlaintextSHA256, provenanceMeta["plaintext_sha256"])
	require.Equal(t, cap.CiphertextSHA256, provenanceMeta["ciphertext_sha256"])
	require.Equal(t, "http_fetch", provenanceMeta["tool_name"])
	require.Equal(t, "inv-h7-link", provenanceMeta["invocation_id"])
	require.Equal(t, prov.CanonicalArgsHash, provenanceMeta["canonical_args_hash"])
	require.Equal(t, prov.SHA256, provenanceMeta["tool_result_sha256"])
	require.Equal(t, provArt.ID, provenanceMeta["provenance_artifact_id"])
	require.Equal(t, cap.ArtifactID, provenanceMeta["artifact_id"])

	rows, err := env.st.ListEvidenceByFinding(env.ctx, env.findingID)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	foundLinked := false
	for _, row := range rows {
		if row.ID == linked.ID {
			foundLinked = true
			require.Equal(t, cap.ArtifactID, row.ArtifactID)
			require.NotContains(t, row.ProvenanceJSON, targetProof)
		}
	}
	require.True(t, foundLinked)

	// The helper links metadata through the existing evidence service without
	// misusing the request/response-specific P1 traffic binding or altering
	// the ATEC capture/raw read boundary.
	storedFinding, err := env.st.GetFinding(env.ctx, env.findingID)
	require.NoError(t, err)
	require.NotContains(t, storedFinding.MetadataJSON, "traffic_evidence")
	captures, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, captures, 1)
	raw, err := env.svc.OpenRaw(env.ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-h7"}, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, []byte(targetProof), raw)

	// No raw target proof or operator sentinel enters artifact files or the
	// SQLite database.
	for _, needle := range []string{targetProof, "OPERATOR_SECRET_H7_SENTINEL_4b2a"} {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			data, rerr := os.ReadFile(env.dbPath + suffix)
			if errors.Is(rerr, os.ErrNotExist) {
				continue
			}
			require.NoError(t, rerr)
			require.False(t, bytes.Contains(data, []byte(needle)), "database %s leaked %q", suffix, needle)
		}
		require.NoError(t, filepath.WalkDir(env.art.Dir, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			data, readErr := os.ReadFile(path)
			require.NoError(t, readErr)
			require.False(t, bytes.Contains(data, []byte(needle)), "artifact %s leaked %q", path, needle)
			return nil
		}))
	}

	assertRejectedForFinding := func(t *testing.T, svc *evidence.Service, findingID string, linkReq ToolResultEvidenceLinkRequest) {
		t.Helper()
		before, lerr := env.st.ListEvidenceByFinding(env.ctx, findingID)
		require.NoError(t, lerr)
		_, linkErr := LinkToolResultEvidence(env.ctx, svc, linkReq)
		require.Error(t, linkErr)
		after, lerr := env.st.ListEvidenceByFinding(env.ctx, findingID)
		require.NoError(t, lerr)
		require.Len(t, after, len(before), "failed evidence link must not persist evidence")
	}
	assertRejected := func(t *testing.T, svc *evidence.Service, linkReq ToolResultEvidenceLinkRequest) {
		t.Helper()
		assertRejectedForFinding(t, svc, env.findingID, linkReq)
	}

	// Nil dependencies and missing/invalid bindings fail closed.
	_, err = LinkToolResultEvidence(env.ctx, nil, req)
	require.ErrorIs(t, err, ErrEvidenceLinkInvalid)
	_, err = LinkToolResultEvidence(env.ctx, &evidence.Service{Store: env.st}, req)
	require.ErrorIs(t, err, ErrEvidenceLinkInvalid)
	badReq := req
	badReq.CaptureID = ""
	assertRejected(t, env.svc, badReq)
	badReq = req
	badReq.Provenance.SHA256 = ""
	assertRejected(t, env.svc, badReq)
	badReq = req
	badReq.FindingID = "missing-finding"
	assertRejected(t, env.svc, badReq)
	badReq = req
	badReq.CaptureID = "missing-capture"
	assertRejected(t, env.svc, badReq)

	writeProv := func(t *testing.T, runID, toolName, invID, args string, exit int, resultData []byte) (ToolResultProvenance, *domain.Artifact) {
		t.Helper()
		result, err := env.art.Put(env.ctx, runID, "tool:"+toolName, domain.ArtifactUntrusted, "text/plain", resultData)
		require.NoError(t, err)
		provArt, prov, err := WriteToolResultProvenance(env.ctx, env.art, ToolResultProvenanceRequest{
			RunID: runID, NodeID: "node-h7-link", ToolName: toolName, InvocationID: invID,
			CanonicalArgs: args, ExitCode: exit, ResultArtifactID: result.ID, Redactor: env.red,
		})
		require.NoError(t, err)
		return prov, provArt
	}

	// Provenance metadata is never accepted unverified: a non-empty verified
	// provenance artifact binding is mandatory, and a forged unbound copy must
	// fail without persisting evidence.
	unboundReq := req
	unboundReq.ProvenanceArtifactID = ""
	assertRejected(t, env.svc, unboundReq)
	missingProvReq := req
	missingProvReq.ProvenanceArtifactID = "missing-provenance-artifact"
	assertRejected(t, env.svc, missingProvReq)
	wrongHashReq := req
	wrongHashReq.Provenance.SHA256 = strings.Repeat("0", 64)
	assertRejected(t, env.svc, wrongHashReq)

	// Forged provenance artifact metadata (no stored invocation, wrong tool,
	// wrong args hash, wrong exit code, wrong result hash) is rejected even
	// when the artifact itself is well-formed and hash-valid.
	forgedProv, forgedArt := writeProv(t, env.runID, "forged_tool", "forged-invocation", `{"x":1}`, 1, []byte("forged result no invocation"))
	forgedReq := req
	forgedReq.Provenance = forgedProv
	forgedReq.ProvenanceArtifactID = forgedArt.ID
	assertRejected(t, env.svc, forgedReq)

	toolMismatchProv, toolMismatchArt := writeProv(t, env.runID, "forged_tool", "inv-h7-link", `{"url":"https://target.example/flag"}`, 0, []byte("forged result tool mismatch"))
	toolMismatchReq := req
	toolMismatchReq.Provenance = toolMismatchProv
	toolMismatchReq.ProvenanceArtifactID = toolMismatchArt.ID
	assertRejected(t, env.svc, toolMismatchReq)

	argsMismatchProv, argsMismatchArt := writeProv(t, env.runID, "http_fetch", "inv-h7-link", `{"url":"https://other.example/flag"}`, 0, []byte("forged result args mismatch"))
	argsMismatchReq := req
	argsMismatchReq.Provenance = argsMismatchProv
	argsMismatchReq.ProvenanceArtifactID = argsMismatchArt.ID
	assertRejected(t, env.svc, argsMismatchReq)

	exitMismatchProv, exitMismatchArt := writeProv(t, env.runID, "http_fetch", "inv-h7-link", `{"url":"https://target.example/flag"}`, 9, []byte("forged result exit mismatch"))
	exitMismatchReq := req
	exitMismatchReq.Provenance = exitMismatchProv
	exitMismatchReq.ProvenanceArtifactID = exitMismatchArt.ID
	assertRejected(t, env.svc, exitMismatchReq)

	missingInvProv, missingInvArt := writeProv(t, env.runID, "http_fetch", "inv-missing-h7", `{"url":"https://target.example/flag"}`, 0, []byte("missing invocation result"))
	missingInvReq := req
	missingInvReq.Provenance = missingInvProv
	missingInvReq.ProvenanceArtifactID = missingInvArt.ID
	assertRejected(t, env.svc, missingInvReq)

	missingResultArt, err := env.art.Put(env.ctx, env.runID, "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", []byte("missing result artifact data"))
	require.NoError(t, err)
	missingResultProvArt, missingResultProv, err := WriteToolResultProvenance(env.ctx, env.art, ToolResultProvenanceRequest{
		RunID: env.runID, NodeID: "node-h7-link", ToolName: "http_fetch", InvocationID: "inv-h7-link",
		CanonicalArgs: `{"url":"https://target.example/flag"}`, ExitCode: 0, ResultArtifactID: missingResultArt.ID, Redactor: env.red,
	})
	require.NoError(t, err)
	deletedResult, err := env.art.DeleteIfUnreferenced(env.ctx, missingResultArt.ID)
	require.NoError(t, err)
	require.True(t, deletedResult)
	missingResultReq := req
	missingResultReq.Provenance = missingResultProv
	missingResultReq.ProvenanceArtifactID = missingResultProvArt.ID
	assertRejected(t, env.svc, missingResultReq)

	// Caller-supplied secret-shaped identifiers are rejected before any link.
	secretShapedReq := req
	secretShapedReq.Provenance.ToolName = "OPERATOR_SECRET_H7_SENTINEL_4b2a"
	assertRejected(t, env.svc, secretShapedReq)
	secretPatternReq := req
	secretPatternReq.Provenance.ToolName = "sk-live-h7-secret-token"
	assertRejected(t, env.svc, secretPatternReq)

	// Foreign engagement/finding references fail closed.
	otherEng := domain.Engagement{
		ID: "eng-h7-other", Name: "Other engagement", Client: "owner",
		AuthorizedBy: "owner", Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab, ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateEngagement(env.ctx, otherEng))
	otherFinding := domain.Finding{
		ID: "finding-h7-other", EngagementID: otherEng.ID, RunID: env.runID, NodeID: "node-h7-link",
		Title: "Other finding", Severity: domain.SeverityHigh, VulnClass: "web",
		Status: domain.FindingStatusCandidate, Summary: "summary", Impact: "impact",
		Remediation: "remediate", Confidence: 0.9, ProvenanceAgent: "analyst",
		ProvenanceNode: "node-h7-link", VerificationPolicy: domain.VerificationPolicyStandard,
		MetadataJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateFinding(env.ctx, otherFinding))
	foreignReq := req
	foreignReq.EngagementID = otherEng.ID
	foreignReq.FindingID = otherFinding.ID
	assertRejected(t, env.svc, foreignReq)
	foreignReq = req
	foreignReq.FindingID = otherFinding.ID
	assertRejected(t, env.svc, foreignReq)

	// Foreign run references are rejected even when the capture and provenance
	// artifacts are otherwise valid and share the same foreign run ID.
	otherRunID := "run-h7-other"
	require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
		ID: otherRunID, EngagementID: otherEng.ID, Goal: "foreign run ownership", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: env.now,
	}))
	foreignRunFinding := domain.Finding{
		ID: "finding-h7-foreign-run", EngagementID: env.engID, RunID: otherRunID, NodeID: "node-h7-link",
		Title: "Foreign run finding", Severity: domain.SeverityHigh, VulnClass: "web",
		Status: domain.FindingStatusCandidate, Summary: "summary", Impact: "impact",
		Remediation: "remediate", Confidence: 0.9, ProvenanceAgent: "analyst",
		ProvenanceNode: "node-h7-link", VerificationPolicy: domain.VerificationPolicyStandard,
		MetadataJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateFinding(env.ctx, foreignRunFinding))
	foreignRunCap, err := env.svc.Capture(env.ctx, evidence.CaptureRequest{
		EngagementID: env.engID, RunID: otherRunID, NodeID: "node-h7-link", FindingID: foreignRunFinding.ID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindFlag,
		Format: string(domain.KeyFormatCTFFlag), Source: "tool_result_provenance",
		SourceRef: "tool-result:capture-foreign-run", Data: []byte("flag{foreign_run_capture}"),
		ProvenanceJSON:         []byte(`{"tool":"http_fetch","source":"unit_test"}`),
		RequestExemptionScopes: []string{domain.EvidenceScopeUI, domain.EvidenceScopeVerifier, domain.EvidenceScopeReport, domain.EvidenceScopeExport},
		CapturedBy:             "operator",
	})
	require.NoError(t, err)
	foreignRunArgs := `{"url":"https://target.example/flag"}`
	require.NoError(t, env.st.CreateToolInvocation(env.ctx, domain.ToolInvocation{
		ID: "inv-h7-foreign-run", RunID: otherRunID, NodeID: "node-h7-link", ToolName: "http_fetch",
		ArgsJSON: foreignRunArgs, NormalizedArgvJSON: "[]", Status: domain.InvocationDone,
		ExitCode: 0, Risk: "low", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	foreignRunResult, err := env.art.Put(env.ctx, otherRunID, "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", []byte("foreign run result"))
	require.NoError(t, err)
	foreignRunProvArt, foreignRunProv, err := WriteToolResultProvenance(env.ctx, env.art, ToolResultProvenanceRequest{
		RunID: otherRunID, NodeID: "node-h7-link", ToolName: "http_fetch", InvocationID: "inv-h7-foreign-run",
		CanonicalArgs: foreignRunArgs, ExitCode: 0, ResultArtifactID: foreignRunResult.ID, Redactor: env.red,
	})
	require.NoError(t, err)
	foreignRunReq := ToolResultEvidenceLinkRequest{
		EngagementID: env.engID, FindingID: foreignRunFinding.ID, CaptureID: foreignRunCap.ID,
		Provenance: foreignRunProv, ProvenanceArtifactID: foreignRunProvArt.ID,
	}
	assertRejectedForFinding(t, env.svc, foreignRunFinding.ID, foreignRunReq)

	// Nonexistent run references fail closed as well.
	missingRunID := "run-h7-missing"
	missingRunFinding := domain.Finding{
		ID: "finding-h7-missing-run", EngagementID: env.engID, RunID: missingRunID, NodeID: "node-h7-link",
		Title: "Missing run finding", Severity: domain.SeverityHigh, VulnClass: "web",
		Status: domain.FindingStatusCandidate, Summary: "summary", Impact: "impact",
		Remediation: "remediate", Confidence: 0.9, ProvenanceAgent: "analyst",
		ProvenanceNode: "node-h7-link", VerificationPolicy: domain.VerificationPolicyStandard,
		MetadataJSON: "{}", CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateFinding(env.ctx, missingRunFinding))
	missingRunCap, err := env.svc.Capture(env.ctx, evidence.CaptureRequest{
		EngagementID: env.engID, RunID: missingRunID, NodeID: "node-h7-link", FindingID: missingRunFinding.ID,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindFlag,
		Format: string(domain.KeyFormatCTFFlag), Source: "tool_result_provenance",
		SourceRef: "tool-result:capture-missing-run", Data: []byte("flag{missing_run_capture}"),
		ProvenanceJSON:         []byte(`{"tool":"http_fetch","source":"unit_test"}`),
		RequestExemptionScopes: []string{domain.EvidenceScopeUI, domain.EvidenceScopeVerifier, domain.EvidenceScopeReport, domain.EvidenceScopeExport},
		CapturedBy:             "operator",
	})
	require.NoError(t, err)
	require.NoError(t, env.st.CreateToolInvocation(env.ctx, domain.ToolInvocation{
		ID: "inv-h7-missing-run", RunID: missingRunID, NodeID: "node-h7-link", ToolName: "http_fetch",
		ArgsJSON: foreignRunArgs, NormalizedArgvJSON: "[]", Status: domain.InvocationDone,
		ExitCode: 0, Risk: "low", CreatedAt: env.now, UpdatedAt: env.now,
	}))
	missingRunResult, err := env.art.Put(env.ctx, missingRunID, "tool:http_fetch", domain.ArtifactUntrusted, "text/plain", []byte("missing run result"))
	require.NoError(t, err)
	missingRunProvArt, missingRunProv, err := WriteToolResultProvenance(env.ctx, env.art, ToolResultProvenanceRequest{
		RunID: missingRunID, NodeID: "node-h7-link", ToolName: "http_fetch", InvocationID: "inv-h7-missing-run",
		CanonicalArgs: foreignRunArgs, ExitCode: 0, ResultArtifactID: missingRunResult.ID, Redactor: env.red,
	})
	require.NoError(t, err)
	missingRunReq := ToolResultEvidenceLinkRequest{
		EngagementID: env.engID, FindingID: missingRunFinding.ID, CaptureID: missingRunCap.ID,
		Provenance: missingRunProv, ProvenanceArtifactID: missingRunProvArt.ID,
	}
	assertRejectedForFinding(t, env.svc, missingRunFinding.ID, missingRunReq)

	// Purged / custody-inactive captures are rejected defense-in-depth.
	purgedCap := env.captureTarget(t, "capture-purged", []byte("flag{purged_capture_target}"))
	_, err = env.st.DB().ExecContext(env.ctx,
		`UPDATE target_evidence SET custody_status='purged', purged_at=?, raw_readable=0 WHERE id=?`,
		env.now.UTC().Format("2006-01-02T15:04:05.000000000Z"), purgedCap.ID)
	require.NoError(t, err)
	purgedReq := req
	purgedReq.CaptureID = purgedCap.ID
	assertRejected(t, env.svc, purgedReq)

	// Operator-class values are never capturable; lab-seed and class-tampered
	// captures are rejected as ATEC class mismatches.
	_, err = env.svc.Capture(env.ctx, evidence.CaptureRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: "node-h7-link", FindingID: env.findingID,
		Class: domain.SecretClassOperator, Kind: domain.EvidenceKindFlag,
		Format: string(domain.KeyFormatCTFFlag), Source: "tool_result_provenance",
		Data: []byte("operator"), CapturedBy: "operator",
	})
	require.ErrorIs(t, err, evidence.ErrOperatorClassNotCapturable)

	labSeedCap, err := env.svc.Capture(env.ctx, evidence.CaptureRequest{
		EngagementID: env.engID, RunID: env.runID, NodeID: "node-h7-link", FindingID: env.findingID,
		Class: domain.SecretClassLabSeed, Kind: domain.EvidenceKindFlag,
		Format: string(domain.KeyFormatCTFFlag), Source: "tool_result_provenance",
		Data: []byte("LAB{synthetic_lab_seed}"), CapturedBy: "operator",
	})
	require.NoError(t, err)
	labSeedReq := req
	labSeedReq.CaptureID = labSeedCap.ID
	assertRejected(t, env.svc, labSeedReq)

	classTamperedCap := env.captureTarget(t, "capture-class-tampered", []byte("flag{class_tampered_target}"))
	_, err = env.st.DB().ExecContext(env.ctx,
		`UPDATE target_evidence SET secret_class=?, origin_class=?, access_policy=?, exempt=0 WHERE id=?`,
		string(domain.SecretClassLabSeed), string(domain.SecretClassLabSeed), "masked", classTamperedCap.ID)
	require.NoError(t, err)
	classTamperedReq := req
	classTamperedReq.CaptureID = classTamperedCap.ID
	assertRejected(t, env.svc, classTamperedReq)

	// Raw/unsealed artifact refs are rejected.
	rawArt, err := env.art.Put(env.ctx, env.runID, "tool:raw_unsealed", domain.ArtifactUntrusted, "text/plain", []byte("raw target proof"))
	require.NoError(t, err)
	rawCap := env.captureTarget(t, "capture-raw", []byte("flag{raw_capture_target}"))
	_, err = env.st.DB().ExecContext(env.ctx,
		`UPDATE target_evidence SET artifact_id=?, storage_ref=?, media_type=?, ciphertext_sha256=? WHERE id=?`,
		rawArt.ID, "artifact:"+rawArt.ID, "text/plain", "sha256:"+rawArt.SHA256, rawCap.ID)
	require.NoError(t, err)
	rawReq := req
	rawReq.CaptureID = rawCap.ID
	assertRejected(t, env.svc, rawReq)

	// Missing hashes on capture or artifact records fail closed.
	missingHashCap := env.captureTarget(t, "capture-missing-hash", []byte("flag{missing_hash_target}"))
	_, err = env.st.DB().ExecContext(env.ctx,
		`UPDATE target_evidence SET ciphertext_sha256=? WHERE id=?`, "", missingHashCap.ID)
	require.NoError(t, err)
	missingHashReq := req
	missingHashReq.CaptureID = missingHashCap.ID
	assertRejected(t, env.svc, missingHashReq)

	blankArtSHA := env.captureTarget(t, "capture-blank-artifact-sha", []byte("flag{blank_artifact_sha_target}"))
	_, err = env.st.DB().ExecContext(env.ctx,
		`UPDATE artifacts SET sha256=? WHERE id=?`, "", blankArtSHA.ArtifactID)
	require.NoError(t, err)
	blankArtSHAReq := req
	blankArtSHAReq.CaptureID = blankArtSHA.ID
	assertRejected(t, env.svc, blankArtSHAReq)

	// Tampered or missing sealed artifact bytes fail closed.
	tamperedCap := env.captureTarget(t, "capture-tampered-bytes", []byte("flag{tampered_bytes_target}"))
	tamperedArt, err := env.st.GetArtifact(env.ctx, tamperedCap.ArtifactID)
	require.NoError(t, err)
	tamperData, err := os.ReadFile(tamperedArt.Path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(tamperedArt.Path, append(tamperData, byte('x')), 0o600))
	tamperedReq := req
	tamperedReq.CaptureID = tamperedCap.ID
	assertRejected(t, env.svc, tamperedReq)

	missingFileCap := env.captureTarget(t, "capture-missing-file", []byte("flag{missing_file_target}"))
	missingFileArt, err := env.st.GetArtifact(env.ctx, missingFileCap.ArtifactID)
	require.NoError(t, err)
	require.NoError(t, os.Remove(missingFileArt.Path))
	missingFileReq := req
	missingFileReq.CaptureID = missingFileCap.ID
	assertRejected(t, env.svc, missingFileReq)

	// Foreign capture IDs are rejected.
	foreignCap := env.captureTarget(t, "capture-foreign-owner", []byte("flag{foreign_owner_capture}"))
	_, err = env.st.DB().ExecContext(env.ctx,
		`UPDATE target_evidence SET engagement_id=? WHERE id=?`, otherEng.ID, foreignCap.ID)
	require.NoError(t, err)
	foreignCaptureReq := req
	foreignCaptureReq.CaptureID = foreignCap.ID
	assertRejected(t, env.svc, foreignCaptureReq)
}
