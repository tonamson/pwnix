package mitm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type mitmEvidenceEnv struct {
	ctx     context.Context
	dbPath  string
	records *store.Store
	sealer  *secrets.Sealer
	dir     string
	st      *evidence.Store
	base    *vault.Redactor
	exempt  *evidence.ScopedExemptor
}

func newMITMEvidenceEnv(t *testing.T) *mitmEvidenceEnv {
	t.Helper()
	ctx := context.Background()
	temp := t.TempDir()
	dbPath := filepath.Join(temp, "rt.db")
	records, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = records.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x31}, 32))
	require.NoError(t, err)
	base := vault.NewRedactor()
	exempt := evidence.NewExemptor(base)
	st := &evidence.Store{
		Records: records, Sealer: sealer, Dir: filepath.Join(temp, "evidence"),
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
		Now:             func() time.Time { return mitmFixedNow },
		OperatorSecrets: base,
		Base:            base,
		Exempt:          exempt,
	}
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	require.NoError(t, records.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-1", Name: "MITM test engagement", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementDraft, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, records.CreateEngagement(ctx, domain.Engagement{
		ID: "eng-2", Name: "MITM other engagement", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementDraft, CreatedAt: now, UpdatedAt: now,
	}))
	return &mitmEvidenceEnv{
		ctx: ctx, dbPath: dbPath, records: records, sealer: sealer,
		dir: st.Dir, st: st, base: base, exempt: exempt,
	}
}

func mitmDBContains(t *testing.T, env *mitmEvidenceEnv, raw []byte) bool {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(env.dbPath + suffix)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			require.NoError(t, err)
		}
		if bytes.Contains(data, raw) {
			return true
		}
	}
	rows, err := env.records.DB().Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	require.NoError(t, err)
	var tables []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		tables = append(tables, name)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	needle := string(raw)
	for _, table := range tables {
		q, err := env.records.DB().Query(`SELECT * FROM "` + table + `"`)
		require.NoError(t, err)
		cols, err := q.Columns()
		require.NoError(t, err)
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
					if strings.Contains(tv, needle) {
						_ = q.Close()
						return true
					}
				case []byte:
					if bytes.Contains(tv, raw) {
						_ = q.Close()
						return true
					}
				}
			}
		}
		require.NoError(t, q.Err())
		require.NoError(t, q.Close())
	}
	return false
}

func TestTargetTokenRetainedAsEvidence(t *testing.T) {
	env := newMITMEvidenceEnv(t)
	ctx := env.ctx

	c := Capture{
		EngagementID: "eng-1",
		HTTP: []HTTPRecord{{
			Method:     "GET",
			URL:        "https://app.example/api/me",
			ReqHeaders: map[string][]string{"Authorization": {"Bearer target-token-session-9f8e7d"}},
			RespHeaders: map[string][]string{
				"Content-Type": {"application/json"},
				"Set-Cookie":   {"session=target-token-session-9f8e7d; HttpOnly"},
			},
			RespBody: `{"user":"player-1"}`,
		}},
	}
	handoff := EvidenceHandoff{
		Store: env.st,
		Scope: mustMatcher(t, mitmTestRules()),
		Binding: EvidenceBinding{
			EngagementID: "eng-1", RunID: "run-1", NodeID: "node-1",
			ScopeRef: "brief-1", ApprovalID: "apr-mitm", CaptureSource: "mitm_capture",
		},
	}
	ids, err := handoff.CaptureTargetProofs(ctx, &c)
	require.NoError(t, err)
	require.NotEmpty(t, ids)
	require.Equal(t, ids, c.EvidenceIDs)
	require.Contains(t, ids, c.EvidenceIDs[0])

	// The raw target token is retained encrypted in the evidence store and
	// readable through OpenRaw by an authorized verifier.
	var rawFound bool
	for _, id := range ids {
		rc, meta, err := env.st.OpenRaw(ctx, id, "verifier")
		require.NoError(t, err)
		raw, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		require.Equal(t, domain.SecretClassTargetEvidence, meta.SecretClass)
		if strings.Contains(string(raw), "target-token-session-9f8e7d") {
			rawFound = true
		}
	}
	require.True(t, rawFound, "OpenRaw must return the captured target token")
	require.False(t, mitmDBContains(t, env, []byte("target-token-session-9f8e7d")),
		"plaintext target token must never be stored in SQLite")

	// Register the exact raw exemption as Task 5's capture pipeline does. The
	// report summary must still mask credential headers while keeping the
	// evidence IDs for the evidence appendix/verifier.
	require.NoError(t, env.exempt.AddScoped("eng-1", ids[0], []byte("Bearer target-token-session-9f8e7d")))
	clean, err := SanitizeForReport(c, env.base, env.exempt)
	require.NoError(t, err)
	require.Equal(t, ids, clean.EvidenceIDs)
	require.NotContains(t, strings.Join(clean.HTTP[0].ReqHeaders["Authorization"], " "), "target-token-session-9f8e7d")
	require.NotContains(t, strings.Join(clean.HTTP[0].RespHeaders["Set-Cookie"], " "), "target-token-session-9f8e7d")
	encoded, err := json.Marshal(clean)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "target-token-session-9f8e7d")
	require.Contains(t, string(encoded), vault.RedactionMarker)
	// The input capture is not mutated by sanitization.
	require.Contains(t, c.HTTP[0].ReqHeaders["Authorization"][0], "target-token-session-9f8e7d")
}

func TestHAROperatorSecretRedacted(t *testing.T) {
	base := vault.NewRedactor()
	base.AddSecret("telegram-bot-sentinel-9911")
	base.AddSecret("bridge-socks-sentinel-7744")
	exempt := evidence.NewExemptor(base)

	har := `{"log":{"version":"1.2","entries":[{
		"startedDateTime":"2026-12-20T12:00:00Z",
		"request":{
			"method":"POST",
			"url":"https://app.example/api/hook?token=telegram-bot-sentinel-9911",
			"httpVersion":"HTTP/2",
			"headers":[
				{"name":"X-Bridge-Auth","value":"bridge-socks-sentinel-7744"},
				{"name":"Content-Type","value":"application/json"}
			],
			"postData":{"mimeType":"application/json","text":"{\"note\":\"operator telegram-bot-sentinel-9911 bridge bridge-socks-sentinel-7744\"}"}
		},
		"response":{
			"status":200,
			"httpVersion":"HTTP/2",
			"headers":[{"name":"Content-Type","value":"application/json"}],
			"content":{"size":10,"mimeType":"application/json","text":"telegram-bot-sentinel-9911"}
		},
		"_webSocketMessages":[
			{"type":"send","opcode":1,"data":"bridge-socks-sentinel-7744"},
			{"type":"receive","opcode":1,"data":"telegram-bot-sentinel-9911"}
		]
	}]}}`
	c, err := ParseHAR([]byte(har), 1<<20)
	require.NoError(t, err)
	require.Len(t, c.HTTP, 1)
	require.Len(t, c.WS, 2)

	clean, err := SanitizeForReport(c, base, exempt)
	require.NoError(t, err)
	encoded, err := json.Marshal(clean)
	require.NoError(t, err)
	text := string(encoded)
	for _, sentinel := range []string{"telegram-bot-sentinel-9911", "bridge-socks-sentinel-7744"} {
		require.NotContains(t, text, sentinel)
		require.NotContains(t, strings.Join(clean.HTTP[0].ReqHeaders["X-Bridge-Auth"], " "), sentinel)
		require.NotContains(t, clean.HTTP[0].URL, sentinel)
		require.NotContains(t, clean.HTTP[0].ReqBody, sentinel)
		require.NotContains(t, clean.HTTP[0].RespBody, sentinel)
	}
	for _, frame := range clean.WS {
		require.NotContains(t, frame.Payload, "telegram-bot-sentinel-9911")
		require.NotContains(t, frame.Payload, "bridge-socks-sentinel-7744")
	}
	require.Contains(t, text, vault.RedactionMarker)
}

func TestSanitizeForReportScopedProofAndFailClosed(t *testing.T) {
	base := vault.NewRedactor()
	base.AddSecret("telegram-operator-sentinel")
	exempt := evidence.NewExemptor(base)

	proof := "target-proof-receipt-9f8e7d"
	foreign := "foreign-engagement-proof-5544"
	require.NoError(t, exempt.AddScoped("eng-1", "ev-proof", []byte(proof)))
	require.NoError(t, exempt.AddScoped("eng-2", "ev-foreign", []byte(foreign)))

	c := Capture{
		EngagementID: "eng-1",
		EvidenceIDs:  []string{"ev-proof"},
		HTTP: []HTTPRecord{{
			Method: "POST",
			URL:    "https://app.example/api/redeem?receipt=" + proof,
			ReqHeaders: map[string][]string{
				"X-Session-Token": {"plain-session-secret-value"},
				"X-Auth":          {"plain-x-auth-secret"},
				"X-Access-Key":    {"plain-access-key-secret"},
				"X-Private-Key":   {"plain-private-key-secret"},
				"X-Custom-Token":  {"plain-custom-token-secret"},
				"Cookie":          {"sid=plain-cookie-secret"},
				"X-Author":        {"alice-author"},
				"X-Trace":         {"operator telegram-operator-sentinel"},
			},
			ReqBody:  "receipt=" + proof + " operator telegram-operator-sentinel foreign " + foreign,
			RespBody: "status=ok operator telegram-operator-sentinel",
		}},
		WS: []WSFrame{{URL: "https://app.example/ws", Payload: "proof=" + proof + " operator telegram-operator-sentinel"}},
		GRPC: []GRPCall{{
			URL: "https://app.example/game.Store/Purchase", FullMethod: "/game.Store/Purchase",
			RequestMetadata: map[string][]string{"x-receipt": {proof}, "x-operator": {"telegram-operator-sentinel"}},
		}},
		Limitations: []string{"operator telegram-operator-sentinel"},
	}

	clean, err := SanitizeForReport(c, base, exempt)
	require.NoError(t, err)
	require.Equal(t, []string{"ev-proof"}, clean.EvidenceIDs)
	encoded, err := json.Marshal(clean)
	require.NoError(t, err)
	text := string(encoded)
	require.NotContains(t, text, "telegram-operator-sentinel")
	require.NotContains(t, text, foreign)
	require.Contains(t, text, proof, "scoped exempt target proof must be preserved for the owning engagement")
	require.Contains(t, clean.HTTP[0].URL, proof)
	require.Contains(t, clean.HTTP[0].ReqBody, proof)
	require.Contains(t, clean.WS[0].Payload, proof)
	require.Equal(t, proof, clean.GRPC[0].RequestMetadata["x-receipt"][0])
	require.Contains(t, text, vault.RedactionMarker)
	// Sensitive headers are never part of the report summary view.
	for header, secret := range map[string]string{
		"X-Session-Token": "plain-session-secret-value",
		"X-Auth":          "plain-x-auth-secret",
		"X-Access-Key":    "plain-access-key-secret",
		"X-Private-Key":   "plain-private-key-secret",
		"X-Custom-Token":  "plain-custom-token-secret",
		"Cookie":          "plain-cookie-secret",
	} {
		require.NotContains(t, strings.Join(clean.HTTP[0].ReqHeaders[header], " "), secret, header)
		require.Equal(t, []string{vault.RedactionMarker}, clean.HTTP[0].ReqHeaders[header], header)
	}
	// Author is not a credential token word and stays a benign field.
	require.Equal(t, []string{"alice-author"}, clean.HTTP[0].ReqHeaders["X-Author"])
	// The input capture is not mutated.
	require.Contains(t, c.HTTP[0].ReqBody, "telegram-operator-sentinel")

	// A different engagement must not preserve eng-1 proof values.
	other, err := SanitizeForReport(Capture{EngagementID: "eng-2", HTTP: []HTTPRecord{{Method: "GET", URL: "https://app.example/?p=" + proof}}}, base, exempt)
	require.NoError(t, err)
	otherJSON, err := json.Marshal(other)
	require.NoError(t, err)
	require.NotContains(t, string(otherJSON), proof)

	// Redaction is fail-closed when no redactor/exemptor is configured.
	_, err = SanitizeForReport(c, nil, nil)
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceRedactionFailed, platform.Code(err))
}

func TestSanitizeCaptureForStorageStagesUntrustedMaskedCapture(t *testing.T) {
	base := vault.NewRedactor()
	base.AddSecret("operator-storage-sentinel")
	c := Capture{
		EngagementID: "eng-1",
		HTTP: []HTTPRecord{{
			URL:        "https://app.example/api?token=query-secret",
			ReqHeaders: map[string][]string{"X-Auth": {"header-secret"}, "X-Author": {"alice-author"}},
			ReqBody:    "operator-storage-sentinel token=body-token-secret",
		}},
	}
	clean, err := SanitizeCaptureForStorage(c, base)
	require.NoError(t, err)
	require.Equal(t, []string{vault.RedactionMarker}, clean.HTTP[0].ReqHeaders["X-Auth"])
	require.Equal(t, []string{"alice-author"}, clean.HTTP[0].ReqHeaders["X-Author"])
	encoded, err := json.Marshal(clean)
	require.NoError(t, err)
	for _, leaked := range []string{"header-secret", "operator-storage-sentinel", "body-token-secret", "query-secret"} {
		require.NotContains(t, string(encoded), leaked)
	}
	_, err = SanitizeCaptureForStorage(c, nil)
	require.Equal(t, platform.CodeTargetEvidenceRedactionFailed, platform.Code(err))
}

func TestCaptureProofHandoffRejectsOperatorSecretAndBadBinding(t *testing.T) {
	env := newMITMEvidenceEnv(t)
	ctx := env.ctx
	env.base.AddSecret("operator-sentinel-1234")
	scope := mustMatcher(t, mitmTestRules())

	c := Capture{EngagementID: "eng-1", HTTP: []HTTPRecord{{URL: "https://app.example/api", ReqHeaders: map[string][]string{"Authorization": {"Bearer operator-sentinel-1234"}}}}}
	handoff := EvidenceHandoff{
		Store: env.st,
		Scope: scope,
		Binding: EvidenceBinding{
			EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-mitm", CaptureSource: "mitm_capture",
		},
	}
	_, err := handoff.CaptureTargetProofs(ctx, &c)
	require.Error(t, err)
	require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(err))
	require.Empty(t, c.EvidenceIDs)

	// Missing binding is rejected before any capture.
	badBinding := EvidenceHandoff{
		Store: env.st,
		Scope: scope,
		Binding: EvidenceBinding{
			EngagementID: "eng-1",
		},
	}
	c2 := Capture{EngagementID: "eng-1", HTTP: []HTTPRecord{{URL: "https://app.example/api", ReqHeaders: map[string][]string{"Authorization": {"Bearer target-token"}}}}}
	_, err = badBinding.CaptureTargetProofs(ctx, &c2)
	require.Error(t, err)
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
	require.Empty(t, c2.EvidenceIDs)

	// No proof values leaves the capture untouched.
	c3 := Capture{EngagementID: "eng-1", HTTP: []HTTPRecord{{Method: "GET", URL: "https://app.example/health"}}}
	ids, err := EvidenceHandoff{
		Store: env.st,
		Scope: scope,
		Binding: EvidenceBinding{
			EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-mitm", CaptureSource: "mitm_capture",
		},
	}.CaptureTargetProofs(ctx, &c3)
	require.NoError(t, err)
	require.Empty(t, ids)
	require.Empty(t, c3.EvidenceIDs)
}

func TestCaptureTargetProofsScopeEngagementAndIdempotency(t *testing.T) {
	env := newMITMEvidenceEnv(t)
	ctx := env.ctx
	scope := mustMatcher(t, mitmTestRules())
	binding := EvidenceBinding{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-mitm", CaptureSource: "mitm_capture",
	}

	// Out-of-scope capture records are rejected before any evidence capture.
	outOfScope := Capture{
		EngagementID: "eng-1",
		HTTP: []HTTPRecord{{
			URL:        "https://out-of-scope.example/api",
			ReqHeaders: map[string][]string{"Authorization": {"Bearer target-out-token"}},
		}},
	}
	_, err := (EvidenceHandoff{Store: env.st, Scope: scope, Binding: binding}).CaptureTargetProofs(ctx, &outOfScope)
	require.Error(t, err)
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))
	require.Empty(t, outOfScope.EvidenceIDs)
	records, err := env.records.ListTargetEvidence(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, records)

	// Missing scope fails closed.
	_, err = (EvidenceHandoff{Store: env.st, Binding: binding}).CaptureTargetProofs(ctx, &outOfScope)
	require.Equal(t, platform.CodeScopeDenied, platform.Code(err))

	// Engagement mismatch between capture and evidence binding is rejected.
	mismatch := Capture{
		EngagementID: "eng-2",
		HTTP:         []HTTPRecord{{URL: "https://app.example/api", ReqHeaders: map[string][]string{"Authorization": {"Bearer target-token"}}}},
	}
	_, err = (EvidenceHandoff{Store: env.st, Scope: scope, Binding: binding}).CaptureTargetProofs(ctx, &mismatch)
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))
	require.Empty(t, mismatch.EvidenceIDs)

	// Author-like JSON keys are not credential false positives; token/session/
	// receipt keys are captured; a repeated call is idempotent.
	c := Capture{
		EngagementID: "eng-1",
		HTTP: []HTTPRecord{{
			URL: "https://app.example/api/profile",
			ReqHeaders: map[string][]string{
				"X-Auth":   {"x-auth-header-token-77"},
				"X-Author": {"not-a-token-author"},
			},
			RespBody: `{"author":"alice-author","author_name":"bob","access_token":"access-token-55","session_token":"session-token-66","receipt_id":"receipt-44","receipt_secret":"receipt-secret-88"}`,
		}},
	}
	handoff := EvidenceHandoff{Store: env.st, Scope: scope, Binding: binding}
	firstIDs, err := handoff.CaptureTargetProofs(ctx, &c)
	require.NoError(t, err)
	require.NotEmpty(t, firstIDs)
	require.Equal(t, firstIDs, c.EvidenceIDs)
	rows, err := env.records.ListTargetEvidence(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, rows, len(firstIDs))
	var capturedValues []string
	for _, ev := range rows {
		rc, _, err := env.st.OpenRaw(ctx, ev.ID, "verifier")
		require.NoError(t, err)
		raw, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		capturedValues = append(capturedValues, string(raw))
	}
	joined := strings.Join(capturedValues, "\n")
	require.Contains(t, joined, "x-auth-header-token-77")
	require.Contains(t, joined, "access-token-55")
	require.Contains(t, joined, "session-token-66")
	require.Contains(t, joined, "receipt-44")
	require.Contains(t, joined, "receipt-secret-88")
	require.NotContains(t, joined, "alice-author")
	require.NotContains(t, joined, "bob")
	require.NotContains(t, joined, "not-a-token-author")

	secondIDs, err := handoff.CaptureTargetProofs(ctx, &c)
	require.NoError(t, err)
	require.Empty(t, secondIDs)
	require.Equal(t, firstIDs, c.EvidenceIDs)
	rowsAfter, err := env.records.ListTargetEvidence(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, rowsAfter, len(firstIDs), "repeated handoff must not duplicate evidence")

	// X-Auth token is masked in report summary even with a scoped exemption,
	// while the raw value remains readable from encrypted evidence.
	require.NoError(t, env.exempt.AddScoped("eng-1", firstIDs[0], []byte("x-auth-header-token-77")))
	clean, err := SanitizeForReport(c, env.base, env.exempt)
	require.NoError(t, err)
	require.Equal(t, []string{vault.RedactionMarker}, clean.HTTP[0].ReqHeaders["X-Auth"])
	cleanJSON, err := json.Marshal(clean)
	require.NoError(t, err)
	require.NotContains(t, string(cleanJSON), "x-auth-header-token-77")
}

func TestCaptureTargetProofsLimitAndRollback(t *testing.T) {
	env := newMITMEvidenceEnv(t)
	ctx := env.ctx
	scope := mustMatcher(t, mitmTestRules())
	binding := EvidenceBinding{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-mitm", CaptureSource: "mitm_capture",
	}

	// At the MaxEvidenceIDs limit, no captureOne call is made (no orphan row).
	atLimit := Capture{
		EngagementID: "eng-1",
		EvidenceIDs:  make([]string, MaxEvidenceIDs),
		HTTP: []HTTPRecord{{
			URL:        "https://app.example/api",
			ReqHeaders: map[string][]string{"Authorization": {"Bearer target-limit-token"}},
		}},
	}
	for i := range atLimit.EvidenceIDs {
		atLimit.EvidenceIDs[i] = "opaque-existing-id"
	}
	_, err := (EvidenceHandoff{Store: env.st, Scope: scope, Binding: binding}).CaptureTargetProofs(ctx, &atLimit)
	require.Equal(t, platform.CodeTargetEvidenceTooLarge, platform.Code(err))
	require.Len(t, atLimit.EvidenceIDs, MaxEvidenceIDs)
	rows, err := env.records.ListTargetEvidence(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, rows, "limit rejection must not create orphan evidence")

	// A later failure rolls back earlier captures from the same call and
	// leaves the capture EvidenceIDs unchanged.
	env.base.AddSecret("operator-secret-rollback-2")
	rollbackCapture := Capture{
		EngagementID: "eng-1",
		HTTP: []HTTPRecord{{
			URL: "https://app.example/api",
			ReqHeaders: map[string][]string{
				"Authorization": {"Bearer target-first-token"},
				"X-Leak-Token":  {"operator-secret-rollback-2"},
			},
		}},
	}
	_, err = (EvidenceHandoff{Store: env.st, Scope: scope, Binding: binding}).CaptureTargetProofs(ctx, &rollbackCapture)
	require.Error(t, err)
	require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(err))
	require.Empty(t, rollbackCapture.EvidenceIDs)
	rows, err = env.records.ListTargetEvidence(ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, rows, "earlier captures must be rolled back on later failure")
}
