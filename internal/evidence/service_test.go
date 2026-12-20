package evidence_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

type v5Sentinels struct {
	OperatorSecret string `json:"operator_secret"`
	LabSeed        string `json:"lab_seed"`
	EVMPrivateKey  string `json:"evm_private_key"`
	Mnemonic       string `json:"mnemonic"`
	BitcoinWIF     string `json:"bitcoin_wif"`
	Flag           string `json:"flag"`
	DBDump         string `json:"db_dump"`
	SourceDump     string `json:"source_dump"`
	EnvDump        string `json:"env_dump"`
	SessionToken   string `json:"session_token"`
	AuthToken      string `json:"auth_token"`
	PrivateMessage string `json:"private_message"`
	Credential     string `json:"credential"`
	WalletBalance  string `json:"wallet_balance"`
	TxProof        string `json:"tx_proof"`
}

func loadV5Sentinels(t *testing.T) v5Sentinels {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "sentinels.json"))
	require.NoError(t, err)
	var s v5Sentinels
	require.NoError(t, json.Unmarshal(data, &s))
	require.NotEmpty(t, s.OperatorSecret)
	require.NotEmpty(t, s.LabSeed)
	require.NotEmpty(t, s.EVMPrivateKey)
	return s
}

type v5EvidenceEnv struct {
	t         *testing.T
	ctx       context.Context
	dir       string
	dbPath    string
	st        *store.Store
	sealer    *secrets.Sealer
	artifacts *artifacts.Store
	redactor  *vault.Redactor
	verifySvc *verify.Service
	svc       *evidence.Service
	sentinels v5Sentinels
	now       time.Time
	nowFn     func() time.Time
	idMu      sync.Mutex
	idSeq     int
}

func (e *v5EvidenceEnv) nextID() string {
	e.idMu.Lock()
	defer e.idMu.Unlock()
	e.idSeq++
	return fmt.Sprintf("cap_v5t3_%04d", e.idSeq)
}

func newV5EvidenceEnv(t *testing.T) *v5EvidenceEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rt.db")
	st, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x73}, 32))
	require.NoError(t, err)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	sentinels := loadV5Sentinels(t)
	redactor := vault.NewRedactor()
	redactor.AddSecret(sentinels.OperatorSecret)
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	env := &v5EvidenceEnv{
		t: t, ctx: ctx, dir: dir, dbPath: dbPath, st: st, sealer: sealer,
		artifacts: artStore, redactor: redactor, verifySvc: verifySvc,
		sentinels: sentinels, now: now, nowFn: nowFn,
	}
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = artStore
	registry.Sealer = sealer
	registry.Now = nowFn
	env.svc = &evidence.Service{
		Store: st, Artifacts: artStore, Sealer: sealer, Verify: verifySvc,
		Redactor: redactor, Registry: registry, Now: nowFn, NewID: env.nextID,
	}
	return env
}

func newEvidenceService(t *testing.T) (*evidence.Service, *store.Store) {
	t.Helper()
	env := newV5EvidenceEnv(t)
	return env.svc, env.st
}

func seedEngagement(t *testing.T, st *store.Store) domain.Engagement {
	t.Helper()
	now := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	eng := domain.Engagement{
		ID: "eng-v5t3", Name: "V5 Task 3 evidence", Client: "owner",
		AuthorizedBy: "owner", Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(context.Background(), eng))
	return eng
}

func v5DBContainsRaw(t *testing.T, st *store.Store, dbPath string, raw []byte) bool {
	t.Helper()
	if len(raw) == 0 {
		return false
	}
	needle := string(raw)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		data, err := os.ReadFile(dbPath + suffix)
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

func v5FilesUnder(t *testing.T, dir string) []string {
	t.Helper()
	if _, err := os.Stat(dir); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		require.NoError(t, err)
	}
	var files []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			files = append(files, path)
		}
		return nil
	})
	require.NoError(t, err)
	return files
}

func v5Events(t *testing.T, st *store.Store, kind string) []domain.Event {
	t.Helper()
	events, err := st.ListEvents(t.Context(), nil, 0, 200)
	require.NoError(t, err)
	var out []domain.Event
	for _, ev := range events {
		if ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

func TestTargetEvidenceRawRetainedReadableAndEncryptedAtRest(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.EVMPrivateKey)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "app/config.json", Data: raw,
		RequestExemptionScopes: []string{"evidence_ui", "verifier", "report"},
		CapturedBy:             "operator",
	})
	require.NoError(t, err)
	require.NotEmpty(t, cap.ID)
	require.NotEmpty(t, cap.ArtifactID)
	require.Equal(t, evidence.SealedEvidenceMediaType, cap.MediaType)
	require.True(t, cap.RawReadable)
	require.NotContains(t, cap.MaskedPreview, "4c0883")
	require.NotContains(t, cap.MaskedPreview, env.sentinels.EVMPrivateKey)
	require.False(t, v5DBContainsRaw(t, env.st, env.dbPath, raw), "raw target evidence must not enter SQLite")

	cipher, rec, err := env.svc.Artifacts.Read(ctx, cap.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.NotEmpty(t, cipher)
	require.Equal(t, evidence.SealedEvidenceMediaType, rec.MediaType)
	require.NotContains(t, string(cipher), string(raw))
	require.True(t, bytes.Contains(cipher, []byte(env.sentinels.EVMPrivateKey)) == false)

	got, err := env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, raw, got)

	logs, err := env.st.ListEvidenceAccessLogs(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, logs, 1)
	require.True(t, logs[0].Allowed)
	require.Equal(t, domain.EvidenceAccessRawRead, logs[0].Action)
	require.Equal(t, string(evidence.PurposeReport), logs[0].Purpose)
	require.Equal(t, "operator:op-1", logs[0].Actor)
	require.NotEmpty(t, logs[0].RequestHash)

	exemptions, err := env.st.ListEvidenceExemptions(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, exemptions, 3)

	require.NoError(t, env.st.VerifyEvidenceCustodyChain(ctx, cap.ID))
	entries, err := env.st.ListEvidenceCustodyEntries(ctx, cap.ID)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(entries), 3)
	require.Equal(t, domain.EvidenceCustodyCaptured, entries[0].Action)
	require.Equal(t, domain.EvidenceCustodySealed, entries[1].Action)
	require.Equal(t, domain.EvidenceCustodyAccessed, entries[2].Action)

	events := v5Events(t, env.st, evidence.EventCryptoEvidenceCaptured)
	require.Len(t, events, 1)
	require.NotContains(t, events[0].PayloadJSON, string(raw))
	require.Contains(t, events[0].PayloadJSON, cap.ID)
	require.Contains(t, events[0].PayloadJSON, cap.PlaintextSHA256)
}

func TestOperatorSecretNeverCapturedAndLabSeedMasked(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	_, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassOperator,
		Kind: domain.EvidenceKindCredential, Source: "operator",
		Data: []byte("vault-master-key"),
	})
	require.ErrorIs(t, err, evidence.ErrOperatorClassNotCapturable)
	caps, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, caps)
	require.Empty(t, v5FilesUnder(t, env.artifacts.Dir))

	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Source: "lab-seed",
		Data: []byte(env.sentinels.LabSeed),
	})
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassLabSeed, cap.Class)
	require.Equal(t, domain.SecretClassLabSeed, cap.OriginClass)
	require.False(t, cap.RawReadable)
	require.Equal(t, "masked", cap.AccessPolicy)
	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeUIReveal)
	require.ErrorIs(t, err, evidence.ErrLabSeedNotPromoted)
	exemptions, err := env.st.ListEvidenceExemptions(ctx, cap.ID)
	require.NoError(t, err)
	require.Empty(t, exemptions)

	promoted, err := env.svc.PromoteLabSeed(ctx, cap.ID, "op-1", "captured from lab target as proof")
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassTargetEvidence, promoted.Class)
	require.Equal(t, domain.SecretClassLabSeed, promoted.OriginClass)
	require.True(t, promoted.RawReadable)
	require.Contains(t, promoted.ProvenanceJSON, domain.LabSeedPromotionProvenanceKey)

	// Promotion is the operator action approving the class change; raw access
	// still requires a separate explicit scoped exemption.
	_, err = env.svc.OpenRaw(ctx, promoted.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeUIReveal)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)

	text := "before " + env.sentinels.LabSeed + " after"
	require.NotContains(t, env.svc.Registry.RedactExcept(text, env.redactor.RedactString), env.sentinels.LabSeed)
	require.NotContains(t, env.svc.Registry.RedactAll(text, env.redactor.RedactString), env.sentinels.LabSeed)

	_, err = env.svc.GrantExemption(ctx, promoted.ID, "evidence_ui", "op-1", "lab proof reveal", env.now.Add(time.Hour))
	require.NoError(t, err)
	raw, err := env.svc.OpenRaw(ctx, promoted.ID, evidence.Actor{Kind: "operator", ID: "op-2"}, evidence.PurposeUIReveal)
	require.NoError(t, err)
	require.Equal(t, env.sentinels.LabSeed, string(raw))

	require.NoError(t, env.st.VerifyEvidenceCustodyChain(ctx, promoted.ID))
	require.Len(t, v5Events(t, env.st, evidence.EventCryptoEvidencePromoted), 1)
}

func TestEvidenceDumpSessionMessageKinds(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	cases := []struct {
		name          string
		kind          domain.EvidenceKind
		canonicalKind domain.EvidenceKind
		format        string
		raw           string
		source        string
		provenance    string
	}{
		{"db_dump", domain.EvidenceKindDBDump, domain.EvidenceKindDBDump, "text", env.sentinels.DBDump, "target/db/dump.sql", `{"run":"run-1","path":"/dump.sql"}`},
		{"source_dump", domain.EvidenceKindSourceDump, domain.EvidenceKindSourceDump, "text", env.sentinels.SourceDump, "target/source.zip", `{"run":"run-1","path":"src/main.go"}`},
		{"env_dump", domain.EvidenceKindEnvDump, domain.EvidenceKindEnvDump, "text", env.sentinels.EnvDump, "target/.env", `{"run":"run-1","path":".env"}`},
		{"session_token", domain.EvidenceKindSessionToken, domain.EvidenceKindSessionToken, "generic_secret", env.sentinels.SessionToken, "target/cookies.txt", `{"run":"run-1"}`},
		{"auth_token", domain.EvidenceKindAuthToken, domain.EvidenceKindCredential, "generic_secret", env.sentinels.AuthToken, "target/auth.json", `{"run":"run-1"}`},
		{"private_message", domain.EvidenceKindPrivateMessage, domain.EvidenceKindMessage, "text", env.sentinels.PrivateMessage, "target/messages.json", `{"run":"run-1"}`},
		{"credential", domain.EvidenceKindCredential, domain.EvidenceKindCredential, "generic_secret", env.sentinels.Credential, "target/credentials.txt", `{"run":"run-1"}`},
		{"message", domain.EvidenceKindMessage, domain.EvidenceKindMessage, "text", env.sentinels.PrivateMessage + " (direct)", "target/chat.log", `{"run":"run-1"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.raw)
			cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
				EngagementID: eng.ID, RunID: "run-1", NodeID: "node-1",
				Class: domain.SecretClassTargetEvidence, Kind: tc.kind,
				Format: tc.format, Source: tc.source, SourceRef: "/" + tc.name,
				Data: raw, ProvenanceJSON: json.RawMessage(tc.provenance),
				RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
			})
			require.NoError(t, err)
			require.Equal(t, tc.canonicalKind, cap.Kind)
			require.Contains(t, cap.ProvenanceJSON, "run-1")
			require.NotContains(t, cap.MaskedPreview, string(raw))
			got, err := env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "verifier", ID: "ver-1"}, evidence.PurposeReport)
			require.NoError(t, err)
			require.Equal(t, raw, got)
			require.False(t, v5DBContainsRaw(t, env.st, env.dbPath, raw))
		})
	}
}

func TestEvidenceExemptionScopeAndTamper(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.Flag)
	actor := evidence.Actor{Kind: "operator", ID: "op-1"}

	// prompt is never auto-granted at capture.
	_, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag", Source: "target/app",
		Data: raw, RequestExemptionScopes: []string{"prompt"}, CapturedBy: "operator",
	})
	require.Error(t, err)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)
	caps, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, caps)

	// No requested scope: encrypted metadata only, raw fails closed.
	noScope, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag", Source: "target/app",
		Data: raw, CapturedBy: "operator",
	})
	require.NoError(t, err)
	_, err = env.svc.OpenRaw(ctx, noScope.ID, actor, evidence.PurposeReport)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)

	// Requested report scope succeeds only for the matching purpose.
	reportCap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag", Source: "target/app",
		Data: raw, RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	got, err := env.svc.OpenRaw(ctx, reportCap.ID, actor, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	_, err = env.svc.OpenRaw(ctx, reportCap.ID, actor, evidence.PurposeUIReveal)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)

	// Wrong content hash exemption fails closed with hash mismatch.
	otherRaw := []byte(env.sentinels.SessionToken)
	otherCap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindSessionToken, Format: "generic_secret",
		Source: "target/session", Data: otherRaw, CapturedBy: "operator",
	})
	require.NoError(t, err)
	// Use a syntactically valid but wrong content hash for otherCap.
	wrongHash := "sha256:" + strings.Repeat("d", 64)
	require.NoError(t, env.st.CreateEvidenceExemption(ctx, domain.EvidenceExemption{
		CaptureID: otherCap.ID, ArtifactID: otherCap.ArtifactID,
		ContentSHA256: wrongHash, Scope: domain.EvidenceScopeUI,
		Reason: "wrong hash ui", ApprovedBy: "op-1", ApprovedAt: env.now, CreatedAt: env.now,
	}))
	_, err = env.svc.OpenRaw(ctx, otherCap.ID, actor, evidence.PurposeUIReveal)
	require.ErrorIs(t, err, evidence.ErrEvidenceHashMismatch)

	// Expired exemption fails closed.
	require.NoError(t, env.st.CreateEvidenceExemption(ctx, domain.EvidenceExemption{
		CaptureID: otherCap.ID, ArtifactID: otherCap.ArtifactID,
		ContentSHA256: otherCap.PlaintextSHA256, Scope: domain.EvidenceScopeExport,
		Reason: "expired export", ApprovedBy: "op-1",
		ApprovedAt: env.now.Add(-2 * time.Hour), ExpiresAt: env.now.Add(-time.Hour),
		CreatedAt: env.now.Add(-2 * time.Hour),
	}))
	_, err = env.svc.OpenRaw(ctx, otherCap.ID, actor, evidence.PurposeExport)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)

	// Revoked exemption fails closed.
	revoked, err := env.svc.GrantExemption(ctx, otherCap.ID, domain.EvidenceScopeVerifier, "op-1", "verifier read", env.now.Add(time.Hour))
	require.NoError(t, err)
	require.NoError(t, env.st.RevokeEvidenceExemption(ctx, revoked.ID, env.now.Add(time.Minute)))
	_, err = env.svc.OpenRaw(ctx, otherCap.ID, actor, evidence.PurposeVerifier)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)

	// Active scope succeeds; all denied attempts are audited.
	active, err := env.svc.GrantExemption(ctx, otherCap.ID, domain.EvidenceScopeReport, "op-1", "report read", env.now.Add(time.Hour))
	require.NoError(t, err)
	require.NotEmpty(t, active.ID)
	got, err = env.svc.OpenRaw(ctx, otherCap.ID, actor, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, otherRaw, got)

	logs, err := env.st.ListEvidenceAccessLogs(ctx, otherCap.ID)
	require.NoError(t, err)
	var denied, allowed int
	for _, l := range logs {
		if l.Action == domain.EvidenceAccessRawRead || l.Action == domain.EvidenceAccessVerify {
			if l.Allowed {
				allowed++
			} else {
				denied++
			}
		}
	}
	require.GreaterOrEqual(t, denied, 3)
	require.GreaterOrEqual(t, allowed, 1)
	for _, l := range logs {
		require.NotContains(t, l.Reason, string(otherRaw))
		require.NotContains(t, l.RequestHash, string(otherRaw))
	}
}

func TestOperatorSecretInTargetRejected(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte("target-payload " + env.sentinels.OperatorSecret + " tail")
	_, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "target/config.json", Data: raw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.ErrorIs(t, err, evidence.ErrOperatorSecretInTarget)

	caps, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, caps)
	require.Empty(t, v5FilesUnder(t, env.artifacts.Dir))
	exemptions, err := env.st.ListEvidenceExemptions(ctx, "")
	require.NoError(t, err)
	require.Empty(t, exemptions)

	events := v5Events(t, env.st, evidence.EventOperatorSecretInTarget)
	require.Len(t, events, 1)
	require.NotContains(t, events[0].PayloadJSON, env.sentinels.OperatorSecret)
	require.Contains(t, events[0].PayloadJSON, env.sentinels.OperatorSecret[:0]+"sha256:")
	require.Contains(t, events[0].PayloadJSON, "operator_secret")
	require.False(t, v5DBContainsRaw(t, env.st, env.dbPath, []byte(env.sentinels.OperatorSecret)))
}

func TestLabSeedPromotionRules(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		Source: "lab-seed", Data: []byte(env.sentinels.LabSeed),
	})
	require.NoError(t, err)
	_, err = env.svc.PromoteLabSeed(ctx, cap.ID, "", "reason")
	require.Error(t, err)
	_, err = env.svc.PromoteLabSeed(ctx, cap.ID, "op-1", "  ")
	require.Error(t, err)
	promoted, err := env.svc.PromoteLabSeed(ctx, cap.ID, "op-1", "captured from lab target as proof")
	require.NoError(t, err)
	require.True(t, promoted.IsPromotedLabSeed())
	_, err = env.svc.PromoteLabSeed(ctx, promoted.ID, "op-1", "second promotion")
	require.Error(t, err)
}
