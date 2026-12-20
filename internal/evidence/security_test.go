package evidence_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/api"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/platformapp"
	"pwnix/internal/policy"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	evidenceSecurityOperatorSentinel = "OPERATOR_SECRET_SENTINEL_EVIDENCE_9c1f2a"
	evidenceSecurityToken            = "v4-evidence-security-token-0123456789abcdef"
)

type evidenceSecurityEnv struct {
	t        *testing.T
	ctx      context.Context
	dir      string
	dbPath   string
	now      time.Time
	nowFn    func() time.Time
	st       *store.Store
	sealer   *secrets.Sealer
	art      *artifacts.Store
	redactor *vault.Redactor
	exempt   *evidence.ScopedExemptor
	evStore  *evidence.Store
	artSvc   *platformapp.ArtifactService
	ts       *httptest.Server
	engID    string
	appID    string
	scopeRef string
	approval string
	apiToken string
}

func newEvidenceSecurityEnv(t *testing.T) *evidenceSecurityEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x51}, 32))
	require.NoError(t, err)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	art := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	redactor := vault.NewRedactor()
	redactor.AddSecret(evidenceSecurityOperatorSentinel)
	exempt := evidence.NewExemptor(redactor)
	evStore := &evidence.Store{
		Records: st, Sealer: sealer, Dir: filepath.Join(dir, "evidence"),
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
		OperatorSecrets: redactor, Base: redactor, Exempt: exempt, Now: nowFn,
	}
	binder := evidence.NewScopeCaptureBinder(st)
	binder.Now = nowFn
	evStore.Binder = binder

	engID := "eng-v4-evidence"
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{
		ID: engID, Name: "evidence security", Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour),
		ValidTo: now.Add(24 * time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	artSvc := &platformapp.ArtifactService{Store: st, Artifacts: art}
	app, err := artSvc.Ingest(ctx, engID, "fixture.apk", "mobile_android",
		bytes.NewReader(append([]byte("PK\x03\x04"), []byte("evidence-security-fixture")...)),
		"owner authorized")
	require.NoError(t, err)
	scopeRef := "scope-evidence"
	require.NoError(t, st.AddScopeRule(ctx, domain.ScopeRule{
		ID: scopeRef, EngagementID: engID, Type: domain.ScopeIP,
		Value: "127.0.0.1", Note: "authorized lab scope", CreatedAt: now,
	}))
	approvalID := "apr-rea-evidence"
	proposal, err := json.Marshal(map[string]any{
		"tool": "rea_analyze_artifact", "approval_class": "rea_static",
		"artifact_id": app.ID, "scope_ref": scopeRef,
	})
	require.NoError(t, err)
	require.NoError(t, st.CreateApproval(ctx, domain.Approval{
		ID: approvalID, EngagementID: engID, ApprovalKind: domain.ApprovalKindToolInvocation,
		Risk: "medium", Description: "rea_static evidence capture",
		ProposedActionJSON: string(proposal), Status: domain.ApprovalApproved,
		RequestedAt: now, ExpiresAt: now.Add(time.Hour), DecidedAt: now,
	}))

	auth := api.NewAuth(evidenceSecurityToken)
	srv := api.New(api.Deps{
		Store: st, Sealer: sealer, Auth: auth, Artifacts: art, Now: nowFn,
		Vault:             &vault.Service{Store: st, Sealer: sealer, Redactor: redactor, Now: nowFn},
		Approvals:         &approval.Service{Store: st, Now: nowFn},
		Caps:              &policy.CapTracker{Store: st, Now: nowFn},
		PlatformArtifacts: artSvc, PlatformTargets: &platformapp.TargetService{Store: st},
		EvidenceStore: evStore,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &evidenceSecurityEnv{
		t: t, ctx: ctx, dir: dir, dbPath: dbPath, now: now, nowFn: nowFn,
		st: st, sealer: sealer, art: art, redactor: redactor, exempt: exempt,
		evStore: evStore, artSvc: artSvc, ts: ts, engID: engID, appID: app.ID,
		scopeRef: scopeRef, approval: approvalID, apiToken: evidenceSecurityToken,
	}
}

func (e *evidenceSecurityEnv) capture(kind domain.EvidenceKind, raw []byte) domain.TargetEvidence {
	e.t.Helper()
	ev, err := e.evStore.Capture(e.ctx, evidence.Capture{
		EngagementID: e.engID,
		ArtifactID:   e.appID, CaptureSource: "rea_static",
		ScopeRef: e.scopeRef, ApprovalID: e.approval,
		Class: domain.SecretClassTargetEvidence, Kind: kind, Encoding: "utf-8", Raw: raw,
	})
	require.NoError(e.t, err)
	return ev
}

func (e *evidenceSecurityEnv) apiRequest(method, path string, body []byte) (*http.Response, []byte) {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(e.ctx, method, e.ts.URL+path, reader)
	require.NoError(e.t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if e.apiToken != "" {
		req.Header.Set("Authorization", "Bearer "+e.apiToken)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	return resp, data
}

func evidenceSecuritySHA(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func evidenceSecurityDBContains(t *testing.T, st *store.Store, dbPath, needle string) bool {
	t.Helper()
	if needle == "" {
		return false
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(dbPath + suffix)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			require.NoError(t, err)
		}
		if strings.Contains(string(data), needle) {
			return true
		}
	}
	rows, err := st.DB().Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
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
		q, err := st.DB().Query(`SELECT * FROM "` + table + `"`)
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
					if strings.Contains(string(tv), needle) {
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

func evidenceSecurityBlobFiles(t *testing.T, dir string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	return files
}

// TestV4TargetEvidenceRetainedAndReadable proves that authorized target proof
// (raw private key, session token, database dump, ledger state) is retained
// encrypted, readable via the authenticated raw API/OpenRaw/verifier/report,
// and that operator secrets remain redacted everywhere outside target-evidence
// surfaces. It also verifies scoped exemption, retention/purge and audit.
func TestV4TargetEvidenceRetainedAndReadable(t *testing.T) {
	env := newEvidenceSecurityEnv(t)
	ctx := env.ctx

	pemRaw := []byte("-----BEGIN PRIVATE KEY-----\nMIIEsecurityTargetPrivateKeySentinel\n-----END PRIVATE KEY-----\n")
	tokenRaw := []byte("Bearer target-session-token-security-sentinel-0123456789")
	dumpRaw := []byte("CREATE TABLE users(id INTEGER, email TEXT); INSERT INTO users VALUES (1,'victim@lab.example');")
	ledgerRaw := []byte(`{"account_id":"acct-1","ledger":[{"delta":100,"balance_after":100}],"balance":100}`)

	pemEv := env.capture(domain.EvidenceKindPrivateKey, pemRaw)
	tokenEv := env.capture(domain.EvidenceKindSessionToken, tokenRaw)
	dumpEv := env.capture(domain.EvidenceKindDBDump, dumpRaw)
	ledgerEv := env.capture(domain.EvidenceKindLedgerState, ledgerRaw)

	captures := []struct {
		ev  domain.TargetEvidence
		raw []byte
	}{
		{pemEv, pemRaw},
		{tokenEv, tokenRaw},
		{dumpEv, dumpRaw},
		{ledgerEv, ledgerRaw},
	}
	for _, tc := range captures {
		ev, raw := tc.ev, tc.raw
		require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass)
		require.Equal(t, domain.CustodyCaptured, ev.Custody)
		require.Equal(t, evidenceSecuritySHA(raw), ev.PlaintextSHA256)
		require.Regexp(t, `^sha256:[0-9a-f]{64}$`, ev.CiphertextSHA256)
		require.Equal(t, int64(len(raw)), ev.SizeBytes)
		require.NotEmpty(t, ev.StorageRef)
		require.NotEmpty(t, ev.KeyVersion)
		require.Equal(t, "evidence_raw:read", ev.AccessPolicy)
		require.True(t, ev.Exempt)
		require.True(t, ev.RetentionUntil.Equal(env.now.AddDate(0, 0, 90)), "retention %s", ev.RetentionUntil)
		require.False(t, evidenceSecurityDBContains(t, env.st, env.dbPath, string(raw)),
			"raw target proof must never be stored plaintext in SQLite")

		// Encrypted blob exists, differs from plaintext, and has restrictive
		// permissions.
		blobPath := filepath.Join(env.evStore.Dir, ev.StorageRef)
		info, err := os.Stat(blobPath)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		ciphertext, err := os.ReadFile(blobPath)
		require.NoError(t, err)
		require.NotEqual(t, raw, ciphertext)
		require.False(t, bytes.Contains(ciphertext, raw), "ciphertext must not contain plaintext")
		require.Equal(t, evidenceSecuritySHA(ciphertext), ev.CiphertextSHA256)

		// OpenRaw with server-side verifier actor returns exact bytes and is
		// audited.
		rc, opened, err := env.evStore.OpenRaw(ctx, ev.ID, "verifier-security")
		require.NoError(t, err)
		got, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		require.Equal(t, raw, got)
		require.Equal(t, ev.ID, opened.ID)
		logs, err := env.st.ListEvidenceAccessLog(ctx, ev.ID)
		require.NoError(t, err)
		var rawReadAudited bool
		for _, row := range logs {
			if row.Action == domain.EvidenceAccessRawRead && row.Actor == "verifier-security" {
				rawReadAudited = true
			}
		}
		require.True(t, rawReadAudited, "OpenRaw must audit actor for %s", ev.ID)

		// Metadata API is masked; raw API returns exact bytes with no-store.
		resp, body := env.apiRequest(http.MethodGet, "/api/v1/evidence/"+ev.ID, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
		require.Contains(t, string(body), `"raw_available":true`)
		require.NotContains(t, string(body), string(raw))
		require.NotContains(t, string(body), "TARGET_PRIVATE_KEY")
		resp, body = env.apiRequest(http.MethodGet, "/api/v1/evidence/"+ev.ID+"/raw", nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
		require.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		require.Equal(t, raw, body)

		// Authenticated verifier endpoint validates raw integrity and advances
		// custody from captured to verified.
		verifyBody, err := json.Marshal(map[string]any{})
		require.NoError(t, err)
		resp, body = env.apiRequest(http.MethodPost, "/api/v1/evidence/"+ev.ID+"/verify", verifyBody)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(body))
		var verified map[string]any
		require.NoError(t, json.Unmarshal(body, &verified))
		require.Equal(t, true, verified["verified"])
		require.Equal(t, "verified", verified["custody"])
		require.NotContains(t, string(body), string(raw))
		persisted, err := env.st.GetTargetEvidence(ctx, ev.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CustodyVerified, persisted.Custody)
	}

	// The Proof-gated coverage ledger requires verified target evidence proof.
	cov := campaign.NewCoverageService(env.st, env.redactor)
	goals := []domain.ImpactGoalV4{
		domain.GoalSourceDBEnvExfil,
		domain.GoalATOUser,
		domain.GoalServerRCE,
		domain.GoalCurrencyOrItemMinting,
	}
	require.NoError(t, cov.AddPlatformGoals(ctx, env.engID, goals))
	err := cov.RequireProof(ctx, env.engID, string(domain.GoalCurrencyOrItemMinting))
	require.Error(t, err)
	require.Equal(t, platform.CodeEvidenceProofRequired, platform.Code(err))

	seedProof := func(id string, goal domain.ImpactGoalV4, evID string) {
		t.Helper()
		proof := domain.ImpactProof{
			ID: id, EngagementID: env.engID, Goal: goal, Kind: "server_side_proof",
			TargetRef: "/api/ledger", BeforeJSON: `{"balance":0}`,
			AfterJSON:   `{"balance":100}`,
			ProofSHA256: evidenceSecuritySHA([]byte(id)),
			EvidenceIDs: []string{evID}, ExploitActor: "exploit-security",
			Status: domain.ImpactProofDraft, CreatedAt: env.now, UpdatedAt: env.now,
		}
		require.NoError(t, env.st.CreateImpactProof(ctx, proof))
		require.NoError(t, env.st.UpdateImpactProofStatus(ctx, id, domain.ImpactProofVerified, "verifier-security"))
	}
	seedProof("proof-db-dump", domain.GoalSourceDBEnvExfil, dumpEv.ID)
	seedProof("proof-session-token", domain.GoalATOUser, tokenEv.ID)
	seedProof("proof-private-key", domain.GoalServerRCE, pemEv.ID)
	seedProof("proof-ledger", domain.GoalCurrencyOrItemMinting, ledgerEv.ID)
	for _, goal := range goals {
		require.NoError(t, cov.RequireProof(ctx, env.engID, string(goal)), string(goal))
	}

	// Report appendix renders raw target proof inline with hashes/custody while
	// operator secrets in non-evidence report text stay redacted.
	appendixSrc := &evidence.AppendixSource{Reader: env.evStore, Exempt: env.exempt, Base: env.redactor}
	appendix, err := appendixSrc.Build(ctx, env.engID, []string{pemEv.ID, tokenEv.ID, dumpEv.ID, ledgerEv.ID})
	require.NoError(t, err)
	for _, raw := range [][]byte{pemRaw, tokenRaw, dumpRaw, ledgerRaw} {
		require.Contains(t, appendix, string(raw))
	}
	for _, ev := range []domain.TargetEvidence{pemEv, tokenEv, dumpEv, ledgerEv} {
		require.Contains(t, appendix, ev.ID)
		require.Contains(t, appendix, "Plaintext SHA-256: "+ev.PlaintextSHA256)
		require.Contains(t, appendix, "Ciphertext SHA-256: "+ev.CiphertextSHA256)
		require.Contains(t, appendix, "Custody: verified")
	}
	require.NotContains(t, appendix, evidenceSecurityOperatorSentinel)

	report := env.exempt.RedactExcept(env.engID,
		"# Engagement report summary\nOperator credential: "+evidenceSecurityOperatorSentinel+"\n\n"+appendix+"\n")
	require.NotContains(t, report, evidenceSecurityOperatorSentinel)
	require.Contains(t, report, vault.RedactionMarker)
	require.Contains(t, report, string(pemRaw))
	require.Contains(t, report, string(tokenRaw))
	require.Contains(t, report, string(dumpRaw))

	nonEvidence := env.exempt.RedactExcept(env.engID, "executive summary "+evidenceSecurityOperatorSentinel)
	require.NotContains(t, nonEvidence, evidenceSecurityOperatorSentinel)
	require.Contains(t, nonEvidence, vault.RedactionMarker)
	foreignReport := env.exempt.RedactExcept("eng-other", "copy "+string(pemRaw))
	require.NotContains(t, foreignReport, string(pemRaw))
	require.Contains(t, foreignReport, vault.RedactionMarker)
	_, err = appendixSrc.Build(ctx, "eng-other", []string{pemEv.ID})
	require.Equal(t, platform.CodeTargetEvidenceScopeDenied, platform.Code(err))

	// Exact operator-secret matches and SecretClassOperator are rejected from
	// target evidence, leave no blob/row, and never enter DB/logs/report.
	beforeFiles := evidenceSecurityBlobFiles(t, env.evStore.Dir)
	beforeList, err := env.st.ListTargetEvidence(ctx, env.engID)
	require.NoError(t, err)
	_, err = env.evStore.Capture(ctx, evidence.Capture{
		EngagementID: env.engID, ArtifactID: env.appID, CaptureSource: "rea_static",
		ScopeRef: env.scopeRef, ApprovalID: env.approval,
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey,
		Raw: []byte("-----BEGIN PRIVATE KEY-----\nprefix " + evidenceSecurityOperatorSentinel + " suffix\n-----END PRIVATE KEY-----"),
	})
	require.Error(t, err)
	require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(err))
	_, err = env.evStore.Capture(ctx, evidence.Capture{
		EngagementID: env.engID, ArtifactID: env.appID, CaptureSource: "rea_static",
		ScopeRef: env.scopeRef, ApprovalID: env.approval,
		Class: domain.SecretClassOperator, Kind: domain.EvidenceKindSessionToken,
		Raw: []byte(evidenceSecurityOperatorSentinel),
	})
	require.Error(t, err)
	require.Equal(t, platform.CodeOperatorSecretDetected, platform.Code(err))
	afterFiles := evidenceSecurityBlobFiles(t, env.evStore.Dir)
	require.Len(t, afterFiles, len(beforeFiles))
	afterList, err := env.st.ListTargetEvidence(ctx, env.engID)
	require.NoError(t, err)
	require.Len(t, afterList, len(beforeList))
	require.False(t, evidenceSecurityDBContains(t, env.st, env.dbPath, evidenceSecurityOperatorSentinel))
	for _, path := range afterFiles {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NotContains(t, string(data), evidenceSecurityOperatorSentinel)
	}

	// Lab seeds stay masked: no raw read, no exemption, no raw appendix value.
	seedRaw := []byte("lab-seed-owner-password-security-sentinel")
	seedEv, err := env.evStore.Capture(ctx, evidence.Capture{
		EngagementID: env.engID, ArtifactID: env.appID, CaptureSource: "rea_static",
		ScopeRef: env.scopeRef, ApprovalID: env.approval,
		Class: domain.SecretClassLabSeed, Kind: domain.EvidenceKindOther, Raw: seedRaw,
	})
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassLabSeed, seedEv.SecretClass)
	require.Equal(t, "masked", seedEv.AccessPolicy)
	require.False(t, seedEv.Exempt)
	require.False(t, env.exempt.Has(env.engID, seedEv.ID))
	_, _, err = env.evStore.OpenRaw(ctx, seedEv.ID, "verifier-security")
	require.Equal(t, platform.CodeTargetEvidenceUnauthorized, platform.Code(err))
	seedAppendix, err := appendixSrc.Build(ctx, env.engID, []string{seedEv.ID})
	require.NoError(t, err)
	require.NotContains(t, seedAppendix, string(seedRaw))
	require.Contains(t, seedAppendix, "MASKED")

	// Retention/purge removes ciphertext, preserves metadata/hash/audit and
	// removes the scoped exemption.
	purgeRaw := []byte("flag{purge_target_proof_security}")
	purgeEv := env.capture(domain.EvidenceKindFlag, purgeRaw)
	purgeBlob := filepath.Join(env.evStore.Dir, purgeEv.StorageRef)
	require.NoError(t, env.evStore.TransitionCustody(ctx, purgeEv.ID, "verifier-security", domain.CustodyVerified))
	require.NoError(t, env.evStore.TransitionCustody(ctx, purgeEv.ID, "operator-security", domain.CustodyReportIncluded))
	require.NoError(t, env.evStore.TransitionCustody(ctx, purgeEv.ID, "operator-security", domain.CustodyRetained))
	require.NoError(t, env.evStore.Purge(ctx, purgeEv.ID, "operator-security"))
	_, err = os.Stat(purgeBlob)
	require.True(t, os.IsNotExist(err))
	purged, err := env.st.GetTargetEvidence(ctx, purgeEv.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyPurged, purged.Custody)
	require.Empty(t, purged.StorageRef)
	require.Equal(t, purgeEv.PlaintextSHA256, purged.PlaintextSHA256)
	require.False(t, env.exempt.Has(env.engID, purgeEv.ID))
	_, _, err = env.evStore.OpenRaw(ctx, purgeEv.ID, "verifier-security")
	require.Equal(t, platform.CodeTargetEvidenceMissing, platform.Code(err))
	purgeLogs, err := env.st.ListEvidenceAccessLog(ctx, purgeEv.ID)
	require.NoError(t, err)
	var sawPurgeAudit bool
	for _, row := range purgeLogs {
		if row.Action == domain.EvidenceAccessPurge && row.Actor == "operator-security" {
			sawPurgeAudit = true
		}
	}
	require.True(t, sawPurgeAudit)

	for _, raw := range [][]byte{pemRaw, tokenRaw, dumpRaw, ledgerRaw, purgeRaw, seedRaw} {
		require.False(t, evidenceSecurityDBContains(t, env.st, env.dbPath, string(raw)),
			"raw target/seed proof must never enter SQLite plaintext")
	}
	require.False(t, evidenceSecurityDBContains(t, env.st, env.dbPath, evidenceSecurityOperatorSentinel))
}
