package evidence_test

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
	"sync"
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

const (
	trafficTestOperatorSecret = "TRAFFIC_OPERATOR_SENTINEL_7f3a9c"
	trafficTestTargetSentinel = "TRAFFIC_TARGET_PROOF_SENTINEL_f00dcafe"
)

type trafficTestEnv struct {
	ctx    context.Context
	now    time.Time
	nowFn  func() time.Time
	st     *store.Store
	art    *artifacts.Store
	sealer *secrets.Sealer
	red    *vault.Redactor
	verify *verify.Service
	svc    *evidence.Service
	engID  string
	runID  string
	dir    string
	evDir  string
	artDir string
	dbPath string
}

func newTrafficTestEnv(t *testing.T) *trafficTestEnv {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x61}, 32))
	require.NoError(t, err)
	red := vault.NewRedactor()
	red.AddSecret(trafficTestOperatorSecret)
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn, MinLabReplays: 1}
	svc := &evidence.Service{
		Store: st, Artifacts: art, Sealer: sealer, Verify: verifySvc,
		Redactor: red, Now: nowFn,
	}
	engID := "eng-traffic-1"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "Traffic evidence engagement", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab,
		ValidFrom:   now.Add(-time.Hour), ValidTo: now.Add(24 * time.Hour),
		CreatedAt: now, UpdatedAt: now,
	}))
	runID := "run-traffic-1"
	require.NoError(t, st.CreateRun(ctx, domain.Run{
		ID: runID, EngagementID: engID, Goal: "bind traffic evidence", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: now,
	}))
	return &trafficTestEnv{
		ctx: ctx, now: now, nowFn: nowFn, st: st, art: art, sealer: sealer, red: red,
		verify: verifySvc, svc: svc, engID: engID, runID: runID,
		dir: dir, evDir: filepath.Join(dir, "evidence"), artDir: filepath.Join(dir, "artifacts"),
		dbPath: dbPath,
	}
}

func (e *trafficTestEnv) seedFinding(t *testing.T, id, metadata string) domain.Finding {
	t.Helper()
	if metadata == "" {
		metadata = "{}"
	}
	f := domain.Finding{
		ID: id, EngagementID: e.engID, RunID: e.runID, NodeID: "node-1",
		Title: "Traffic finding " + id, Severity: domain.SeverityHigh, VulnClass: "web",
		Status: domain.FindingStatusCandidate, Summary: "traffic proof", Impact: "impact",
		Remediation: "fix", Confidence: 0.9, ProvenanceAgent: "analyst", ProvenanceNode: "node-1",
		VerificationPolicy: domain.VerificationPolicyStandard, MetadataJSON: metadata,
		CreatedAt: e.now, UpdatedAt: e.now,
	}
	require.NoError(t, e.st.CreateFinding(e.ctx, f))
	return f
}

func sha256RefBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (e *trafficTestEnv) assertNoPlaintextInStorage(t *testing.T, needle string) {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(e.dbPath + suffix)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			require.NoError(t, err)
		}
		require.NotContains(t, string(data), needle, "plaintext must not be stored in SQLite %s", suffix)
	}
	rows, err := e.st.DB().Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	require.NoError(t, err)
	var tables []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		tables = append(tables, name)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	for _, table := range tables {
		q, qerr := e.st.DB().Query(`SELECT * FROM "` + table + `"`)
		require.NoError(t, qerr)
		cols, cerr := q.Columns()
		require.NoError(t, cerr)
		for q.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			require.NoError(t, q.Scan(ptrs...))
			for _, v := range vals {
				switch tv := v.(type) {
				case string:
					require.NotContains(t, tv, needle, "table %s leaked plaintext", table)
				case []byte:
					require.False(t, bytes.Contains(tv, []byte(needle)), "table %s leaked plaintext", table)
				}
			}
		}
		require.NoError(t, q.Err())
		require.NoError(t, q.Close())
	}
	for _, dir := range []string{e.artDir, e.evDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			require.NoError(t, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			require.NoError(t, err)
			require.False(t, bytes.Contains(data, []byte(needle)), "stored blob %s/%s leaked plaintext", dir, entry.Name())
		}
	}
}

func TestFindingTrafficEvidenceBindingHashesCustodyAndATEC(t *testing.T) {
	env := newTrafficTestEnv(t)
	finding := env.seedFinding(t, "finding-traffic-1", `{"existing":"keep"}`)

	reqPayload := "POST /api/redeem HTTP/1.1\r\nHost: app.example\r\nAuthorization: Bearer target-session-token-123456\r\nContent-Type: application/json\r\n\r\n{\"receipt\":\"" + trafficTestTargetSentinel + "\"}"
	respPayload := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true,\"proof\":\"" + trafficTestTargetSentinel + "\"}"
	binding := evidence.TrafficBindingRequest{
		EngagementID:  env.engID,
		RunID:         env.runID,
		NodeID:        "node-1",
		FindingID:     finding.ID,
		Request:       evidence.TrafficPayload{Payload: reqPayload},
		Response:      evidence.TrafficPayload{Payload: respPayload},
		CaptureSource: "mitm_capture",
		ScopeRef:      "scope-ref-1",
		ApprovalID:    "approval-ref-1",
	}
	traffic, err := env.svc.CaptureFindingTraffic(env.ctx, binding)
	require.NoError(t, err)
	require.Equal(t, finding.ID, traffic.FindingID)
	require.Len(t, traffic.EvidenceIDs, 2)
	require.Equal(t, traffic.EvidenceIDs[0], traffic.Request.EvidenceID)
	require.Equal(t, traffic.EvidenceIDs[1], traffic.Response.EvidenceID)
	require.Equal(t, sha256RefBytes([]byte(reqPayload)), traffic.RequestSHA256)
	require.Equal(t, sha256RefBytes([]byte(respPayload)), traffic.ResponseSHA256)
	require.Equal(t, traffic.RequestSHA256, traffic.Request.SHA256)
	require.Equal(t, traffic.ResponseSHA256, traffic.Response.SHA256)
	require.Equal(t, int64(len(reqPayload)), traffic.Request.SizeBytes)
	require.Equal(t, int64(len(respPayload)), traffic.Response.SizeBytes)
	require.NotEmpty(t, traffic.Request.ArtifactID)
	require.NotEmpty(t, traffic.Response.ArtifactID)
	require.NotEqual(t, traffic.Request.ArtifactID, traffic.Response.ArtifactID)
	require.NotEmpty(t, traffic.Request.MaskedPreview)
	require.NotContains(t, traffic.Request.MaskedPreview, trafficTestTargetSentinel)
	require.True(t, traffic.Request.RawAvailable)
	require.True(t, traffic.Response.RawAvailable)
	require.Equal(t, "/api/v1/evidence/"+traffic.Request.EvidenceID+"/raw", traffic.Request.RawReadPath)

	// Captures persisted as authorized target evidence, linked to the finding.
	captures, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, captures, 2)
	byID := map[string]domain.EvidenceCapture{}
	for _, cap := range captures {
		byID[cap.ID] = cap
		require.Equal(t, domain.SecretClassTargetEvidence, cap.Class)
		require.Equal(t, domain.SecretClassTargetEvidence, cap.OriginClass)
		require.Equal(t, domain.EvidenceKindOther, cap.Kind)
		require.Equal(t, finding.ID, cap.FindingID)
		require.Equal(t, env.runID, cap.RunID)
		require.NotEmpty(t, cap.ArtifactID)
		require.Equal(t, "mitm_capture", cap.Source)
		require.True(t, cap.RawReadable)
		require.NoError(t, cap.Validate())
		entries, cerr := env.st.ListEvidenceCustodyEntries(env.ctx, cap.ID)
		require.NoError(t, cerr)
		require.Len(t, entries, 2)
		require.Equal(t, domain.EvidenceCustodyCaptured, entries[0].Action)
		require.Equal(t, domain.EvidenceCustodySealed, entries[1].Action)
		require.NoError(t, env.st.VerifyEvidenceCustodyChain(env.ctx, cap.ID))
		exemptions, xerr := env.st.ListEvidenceExemptions(env.ctx, cap.ID)
		require.NoError(t, xerr)
		require.Len(t, exemptions, 4)
	}
	reqCap := byID[traffic.Request.EvidenceID]
	respCap := byID[traffic.Response.EvidenceID]
	require.Equal(t, traffic.RequestSHA256, reqCap.PlaintextSHA256)
	require.Equal(t, traffic.ResponseSHA256, respCap.PlaintextSHA256)
	require.Equal(t, "request", evidence.TrafficRoleForCapture(reqCap))
	require.Equal(t, "response", evidence.TrafficRoleForCapture(respCap))

	// Legacy evidence metadata rows link finding <-> sealed artifact IDs.
	evRows, err := env.st.ListEvidenceByFinding(env.ctx, finding.ID)
	require.NoError(t, err)
	require.Len(t, evRows, 2) // one sealed evidence metadata row per capture
	artifactIDs := map[string]bool{}
	for _, row := range evRows {
		if row.ArtifactID != "" {
			artifactIDs[row.ArtifactID] = true
		}
		require.Equal(t, finding.ID, row.FindingID)
		require.Equal(t, env.engID, row.EngagementID)
	}
	require.True(t, artifactIDs[reqCap.ArtifactID])
	require.True(t, artifactIDs[respCap.ArtifactID])

	// Finding metadata stores only binding summary IDs/hashes/masked previews.
	storedFinding, err := env.st.GetFinding(env.ctx, finding.ID)
	require.NoError(t, err)
	parsed, ok := evidence.ParseTrafficEvidenceMetadata(storedFinding.MetadataJSON)
	require.True(t, ok)
	require.Equal(t, traffic.EvidenceIDs, parsed.EvidenceIDs)
	require.Equal(t, traffic.RequestSHA256, parsed.RequestSHA256)
	require.Equal(t, traffic.ResponseSHA256, parsed.ResponseSHA256)
	require.Contains(t, storedFinding.MetadataJSON, `"existing":"keep"`)
	require.NotContains(t, storedFinding.MetadataJSON, trafficTestTargetSentinel)
	require.NotContains(t, storedFinding.MetadataJSON, reqPayload)
	require.NotContains(t, storedFinding.MetadataJSON, respPayload)

	// Raw target proof is encrypted at rest and decryptable through the
	// scoped report exemption with access audit.
	for _, cap := range []domain.EvidenceCapture{reqCap, respCap} {
		art, aerr := env.st.GetArtifact(env.ctx, cap.ArtifactID)
		require.NoError(t, aerr)
		blob, rerr := os.ReadFile(art.Path)
		require.NoError(t, rerr)
		require.False(t, bytes.Contains(blob, []byte(trafficTestTargetSentinel)))
	}
	env.assertNoPlaintextInStorage(t, trafficTestTargetSentinel)
	raw, err := env.svc.OpenRaw(env.ctx, reqCap.ID, evidence.Actor{Kind: "operator", ID: "auditor"}, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, reqPayload, string(raw))
	logs, err := env.st.ListEvidenceAccessLogs(env.ctx, reqCap.ID)
	require.NoError(t, err)
	foundAllowed := false
	for _, log := range logs {
		require.NotContains(t, log.RequestHash, trafficTestTargetSentinel)
		if log.Action == domain.EvidenceAccessRawRead && log.Allowed && log.Purpose == string(evidence.PurposeReport) {
			foundAllowed = true
		}
	}
	require.True(t, foundAllowed)
	events, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: evidence.EventCryptoEvidenceRevealed, Limit: 100})
	require.NoError(t, err)
	require.NotEmpty(t, events)
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, trafficTestTargetSentinel)
	}

	// Tampering with the sealed artifact fails hash verification closed.
	artRec, err := env.st.GetArtifact(env.ctx, reqCap.ArtifactID)
	require.NoError(t, err)
	original, err := os.ReadFile(artRec.Path)
	require.NoError(t, err)
	tampered := append([]byte(nil), original...)
	tampered[0] ^= 0xff
	require.NoError(t, os.WriteFile(artRec.Path, tampered, 0o600))
	_, err = env.svc.OpenRaw(env.ctx, reqCap.ID, evidence.Actor{Kind: "operator", ID: "auditor"}, evidence.PurposeReport)
	require.Error(t, err)
	require.True(t, errors.Is(err, evidence.ErrEvidenceHashMismatch), err)
	require.NoError(t, os.WriteFile(artRec.Path, original, 0o600))

	// Operator secrets are rejected fail-closed before storage; no partial
	// capture remains and no raw secret enters errors/events/metadata.
	badFinding := env.seedFinding(t, "finding-traffic-bad", "{}")
	capturesBefore, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	_, err = env.svc.CaptureFindingTraffic(env.ctx, evidence.TrafficBindingRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: badFinding.ID,
		Request:  evidence.TrafficPayload{Payload: "GET /ok HTTP/1.1\r\n\r\nok"},
		Response: evidence.TrafficPayload{Payload: "HTTP/1.1 200 OK\r\nX-Operator: " + trafficTestOperatorSecret},
	})
	require.Error(t, err)
	require.True(t, errors.Is(err, evidence.ErrOperatorSecretInTarget), err)
	require.NotContains(t, err.Error(), trafficTestOperatorSecret)
	capturesAfter, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, capturesAfter, len(capturesBefore))
	evAfter, err := env.st.ListEvidenceByFinding(env.ctx, badFinding.ID)
	require.NoError(t, err)
	require.Empty(t, evAfter)
	updatedBad, err := env.st.GetFinding(env.ctx, badFinding.ID)
	require.NoError(t, err)
	_, hasTraffic := evidence.ParseTrafficEvidenceMetadata(updatedBad.MetadataJSON)
	require.False(t, hasTraffic)
	badEvents, err := env.st.ListEventsFiltered(env.ctx, store.EventFilter{Kind: evidence.EventOperatorSecretInTarget, Limit: 100})
	require.NoError(t, err)
	require.NotEmpty(t, badEvents)
	for _, ev := range badEvents {
		require.NotContains(t, ev.PayloadJSON, trafficTestOperatorSecret)
	}
	env.assertNoPlaintextInStorage(t, trafficTestOperatorSecret)
}

func TestFindingTrafficEvidenceStructuredPayloadConcurrentCapture(t *testing.T) {
	env := newTrafficTestEnv(t)
	const workers = 6
	findings := make([]domain.Finding, workers)
	for i := 0; i < workers; i++ {
		findings[i] = env.seedFinding(t, fmt.Sprintf("finding-concurrent-%d", i), "{}")
	}
	type result struct {
		idx     int
		traffic evidence.TrafficEvidence
		err     error
	}
	results := make(chan result, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			req := evidence.TrafficPayload{
				Method:  "POST",
				URL:     fmt.Sprintf("https://app.example/api/item/%d", idx),
				Headers: map[string][]string{"X-Trace": {fmt.Sprintf("trace-%d", idx)}},
				Body:    fmt.Sprintf(`{"item":%d,"proof":"%s"}`, idx, trafficTestTargetSentinel),
			}
			resp := evidence.TrafficPayload{
				Status:  200,
				Headers: map[string][]string{"Content-Type": {"application/json"}},
				Body:    fmt.Sprintf(`{"ok":true,"item":%d}`, idx),
			}
			tr, err := env.svc.CaptureFindingTraffic(env.ctx, evidence.TrafficBindingRequest{
				EngagementID: env.engID, RunID: env.runID, NodeID: "node-1",
				FindingID: findings[idx].ID, Request: req, Response: resp,
				CaptureSource: "mitm_capture", CapturedBy: "operator",
			})
			results <- result{idx: idx, traffic: tr, err: err}
			if err == nil {
				// Concurrent raw access alongside other captures exercises
				// registry/capture serialization and audit paths.
				_, _ = env.svc.OpenRaw(env.ctx, tr.Request.EvidenceID, evidence.Actor{Kind: "operator", ID: "auditor"}, evidence.PurposeVerifier)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	seenIDs := map[string]bool{}
	for res := range results {
		require.NoError(t, res.err, "worker %d", res.idx)
		require.Len(t, res.traffic.EvidenceIDs, 2)
		for _, id := range res.traffic.EvidenceIDs {
			require.False(t, seenIDs[id], "duplicate capture id %s", id)
			seenIDs[id] = true
		}
		reqBytes, err := evidence.TrafficPayload{
			Method:  "POST",
			URL:     fmt.Sprintf("https://app.example/api/item/%d", res.idx),
			Headers: map[string][]string{"X-Trace": {fmt.Sprintf("trace-%d", res.idx)}},
			Body:    fmt.Sprintf(`{"item":%d,"proof":"%s"}`, res.idx, trafficTestTargetSentinel),
		}.Bytes()
		require.NoError(t, err)
		require.Equal(t, sha256RefBytes(reqBytes), res.traffic.RequestSHA256)
		cap, gerr := env.st.GetEvidenceCapture(env.ctx, res.traffic.Request.EvidenceID)
		require.NoError(t, gerr)
		require.Equal(t, res.traffic.RequestSHA256, cap.PlaintextSHA256)
		require.NoError(t, env.st.VerifyEvidenceCustodyChain(env.ctx, cap.ID))
	}
	require.Len(t, seenIDs, workers*2)
	captures, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, captures, workers*2)
}

func countTableRows(t *testing.T, env *trafficTestEnv, table string) int {
	t.Helper()
	var n int
	require.NoError(t, env.st.DB().QueryRow(`SELECT COUNT(*) FROM `+table).Scan(&n))
	return n
}

func TestFindingTrafficEvidenceOwnershipArtifactAndMetadataFailureRollback(t *testing.T) {
	env := newTrafficTestEnv(t)
	finding := env.seedFinding(t, "finding-ownership", "{}")

	// Wrong engagement (finding belongs to eng-traffic-1) fails closed before
	// any capture/artifact side effect.
	_, err := env.svc.CaptureFindingTraffic(env.ctx, evidence.TrafficBindingRequest{
		EngagementID: "eng-wrong", RunID: env.runID, FindingID: finding.ID,
		Request:  evidence.TrafficPayload{Payload: "GET /x HTTP/1.1\r\n\r\n"},
		Response: evidence.TrafficPayload{Payload: "HTTP/1.1 200 OK\r\n\r\n"},
	})
	require.Error(t, err)
	require.True(t, errors.Is(err, evidence.ErrEvidenceScopeRequired), err)
	captures, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Empty(t, captures)
	artifactsBefore, err := env.st.ListArtifactsByRun(env.ctx, env.runID)
	require.NoError(t, err)
	require.Empty(t, artifactsBefore)

	// Valid source artifact binding is validated and recorded in provenance.
	sourceArt, err := env.art.Put(env.ctx, env.runID, "mitm_capture", domain.ArtifactUntrusted, "text/plain", []byte("raw mitm capture artifact"))
	require.NoError(t, err)
	traffic, err := env.svc.CaptureFindingTraffic(env.ctx, evidence.TrafficBindingRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: finding.ID,
		ArtifactID: sourceArt.ID,
		Request:    evidence.TrafficPayload{Payload: "GET /artifact HTTP/1.1\r\n\r\n"},
		Response:   evidence.TrafficPayload{Payload: "HTTP/1.1 200 OK\r\n\r\nok"},
	})
	require.NoError(t, err)
	require.Len(t, traffic.EvidenceIDs, 2)
	reqCap, err := env.st.GetEvidenceCapture(env.ctx, traffic.Request.EvidenceID)
	require.NoError(t, err)
	var prov map[string]any
	require.NoError(t, json.Unmarshal([]byte(reqCap.ProvenanceJSON), &prov))
	require.Equal(t, sourceArt.ID, prov["source_artifact_id"])
	require.Equal(t, sourceArt.SHA256, prov["source_artifact_sha256"])

	// Unknown source artifact is rejected without silent ignore, and no capture
	// is created for that finding.
	badFinding := env.seedFinding(t, "finding-bad-artifact", "{}")
	capturesBefore, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	_, err = env.svc.CaptureFindingTraffic(env.ctx, evidence.TrafficBindingRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: badFinding.ID,
		ArtifactID: "artifact-does-not-exist",
		Request:    evidence.TrafficPayload{Payload: "GET /bad HTTP/1.1\r\n\r\n"},
		Response:   evidence.TrafficPayload{Payload: "HTTP/1.1 200 OK\r\n\r\n"},
	})
	require.Error(t, err)
	require.True(t, errors.Is(err, evidence.ErrEvidenceScopeRequired), err)
	capturesAfter, err := env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, capturesAfter, len(capturesBefore))
	badEv, err := env.st.ListEvidenceByFinding(env.ctx, badFinding.ID)
	require.NoError(t, err)
	require.Empty(t, badEv)
	badLoaded, err := env.st.GetFinding(env.ctx, badFinding.ID)
	require.NoError(t, err)
	_, hasTraffic := evidence.ParseTrafficEvidenceMetadata(badLoaded.MetadataJSON)
	require.False(t, hasTraffic)

	// Cross-engagement source artifact is rejected.
	require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
		ID: "eng-other", Name: "Other", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, Profile: domain.EngagementProfileWeb,
		Environment: domain.EnvironmentLab,
		ValidFrom:   env.now.Add(-time.Hour), ValidTo: env.now.Add(24 * time.Hour),
		CreatedAt: env.now, UpdatedAt: env.now,
	}))
	require.NoError(t, env.st.CreateRun(env.ctx, domain.Run{
		ID: "run-other", EngagementID: "eng-other", Goal: "other", Origin: domain.OriginAPI,
		Status: domain.RunRunning, ModelRoutingJSON: "{}", CreatedAt: env.now,
	}))
	otherArt, err := env.art.Put(env.ctx, "run-other", "mitm_capture", domain.ArtifactUntrusted, "text/plain", []byte("other engagement artifact"))
	require.NoError(t, err)
	// Finding in eng-traffic-1 bound to an artifact from eng-other/run-other is
	// rejected (cross-run and cross-engagement).
	crossFinding := env.seedFinding(t, "finding-cross-artifact", "{}")
	_, err = env.svc.CaptureFindingTraffic(env.ctx, evidence.TrafficBindingRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: crossFinding.ID,
		ArtifactID: otherArt.ID,
		Request:    evidence.TrafficPayload{Payload: "GET /x HTTP/1.1\r\n\r\n"},
		Response:   evidence.TrafficPayload{Payload: "HTTP/1.1 200 OK\r\n\r\n"},
	})
	require.Error(t, err)
	require.True(t, errors.Is(err, evidence.ErrEvidenceScopeRequired), err)
	_, err = env.svc.CaptureFindingTraffic(env.ctx, evidence.TrafficBindingRequest{
		EngagementID: env.engID, RunID: "", FindingID: crossFinding.ID,
		ArtifactID: otherArt.ID,
		Request:    evidence.TrafficPayload{Payload: "GET /x HTTP/1.1\r\n\r\n"},
		Response:   evidence.TrafficPayload{Payload: "HTTP/1.1 200 OK\r\n\r\n"},
	})
	require.Error(t, err)
	require.True(t, errors.Is(err, evidence.ErrEvidenceScopeRequired), err)
	// Finding in another engagement is rejected as well.
	otherFinding := domain.Finding{
		ID: "finding-other", EngagementID: "eng-other", RunID: "run-other", NodeID: "node-1",
		Title: "Other", Severity: domain.SeverityHigh, VulnClass: "web",
		Status: domain.FindingStatusCandidate, Summary: "s", Impact: "i", Remediation: "r",
		Confidence: 0.5, ProvenanceAgent: "a", ProvenanceNode: "n",
		VerificationPolicy: domain.VerificationPolicyStandard, MetadataJSON: "{}",
		CreatedAt: env.now, UpdatedAt: env.now,
	}
	require.NoError(t, env.st.CreateFinding(env.ctx, otherFinding))
	_, err = env.svc.CaptureFindingTraffic(env.ctx, evidence.TrafficBindingRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: otherFinding.ID,
		Request:  evidence.TrafficPayload{Payload: "GET /x HTTP/1.1\r\n\r\n"},
		Response: evidence.TrafficPayload{Payload: "HTTP/1.1 200 OK\r\n\r\n"},
	})
	require.Error(t, err)
	require.True(t, errors.Is(err, evidence.ErrEvidenceScopeRequired), err)

	// Metadata update failure after both captures are persisted triggers a
	// rollback that removes captures, custody/exemptions/access rows, evidence
	// metadata rows and artifacts; the finding remains without traffic binding.
	metaFailureFinding := env.seedFinding(t, "finding-meta-failure", "{}")
	_, err = env.st.DB().ExecContext(env.ctx, `UPDATE findings SET metadata_json=? WHERE id=?`, `[]`, metaFailureFinding.ID)
	require.NoError(t, err)
	capturesBefore, err = env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	artifactsCountBefore := countTableRows(t, env, "artifacts")
	_, err = env.svc.CaptureFindingTraffic(env.ctx, evidence.TrafficBindingRequest{
		EngagementID: env.engID, RunID: env.runID, FindingID: metaFailureFinding.ID,
		Request:  evidence.TrafficPayload{Payload: "POST /meta HTTP/1.1\r\n\r\n" + trafficTestTargetSentinel},
		Response: evidence.TrafficPayload{Payload: "HTTP/1.1 200 OK\r\n\r\n" + trafficTestTargetSentinel},
	})
	require.Error(t, err)
	require.False(t, errors.Is(err, evidence.ErrTrafficRollbackFailed), err)
	capturesAfter, err = env.st.ListEvidenceCaptures(env.ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, capturesAfter, len(capturesBefore), "failed metadata update must roll back both captures")
	metaEv, err := env.st.ListEvidenceByFinding(env.ctx, metaFailureFinding.ID)
	require.NoError(t, err)
	require.Empty(t, metaEv)
	require.Equal(t, artifactsCountBefore, countTableRows(t, env, "artifacts"), "failed metadata update must roll back sealed artifacts")
	stillThere, err := env.st.GetFinding(env.ctx, metaFailureFinding.ID)
	require.NoError(t, err)
	require.Equal(t, "[]", stillThere.MetadataJSON)
}
