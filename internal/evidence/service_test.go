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
	sentinels := loadV5Sentinels(t)
	redactor := vault.NewRedactor()
	redactor.AddSecret(sentinels.OperatorSecret)
	env := &v5EvidenceEnv{
		t: t, ctx: ctx, dir: dir, dbPath: dbPath, st: st, sealer: sealer,
		redactor: redactor, sentinels: sentinels, now: now,
	}
	env.nowFn = func() time.Time { return env.now }
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: env.nowFn}
	verifySvc := &verify.Service{Store: st, Now: env.nowFn}
	env.artifacts = artStore
	env.verifySvc = verifySvc
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = artStore
	registry.Sealer = sealer
	registry.Now = env.nowFn
	env.svc = &evidence.Service{
		Store: st, Artifacts: artStore, Sealer: sealer, Verify: verifySvc,
		Redactor: redactor, Registry: registry, Now: env.nowFn, NewID: env.nextID,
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
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		LabID: "lab-seed-v5t3", Source: "lab-seed",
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
		{"db_dump", domain.EvidenceKindDBDump, domain.EvidenceKindDBDump, "db_dump", env.sentinels.DBDump, "target/db/dump.sql", `{"run":"run-1","path":"/dump.sql"}`},
		{"source_dump", domain.EvidenceKindSourceDump, domain.EvidenceKindSourceDump, "source_dump", env.sentinels.SourceDump, "target/source.zip", `{"run":"run-1","path":"src/main.go"}`},
		{"env_dump", domain.EvidenceKindEnvDump, domain.EvidenceKindEnvDump, "env_dump", env.sentinels.EnvDump, "target/.env", `{"run":"run-1","path":".env"}`},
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
	// Source alone is required for all captures and is NOT lab provenance.
	noProv, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		Source: "lab-seed", Data: []byte(env.sentinels.LabSeed),
	})
	require.NoError(t, err)
	_, err = env.svc.PromoteLabSeed(ctx, noProv.ID, "op-1", "not lab provenance")
	require.Error(t, err)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)

	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		LabID: "lab-xenforo-1", Source: "lab-target",
		ProvenanceJSON: json.RawMessage(`{"lab_source":"xenforo-fixture"}`),
		Data:           []byte(env.sentinels.LabSeed),
	})
	require.NoError(t, err)
	_, err = env.svc.PromoteLabSeed(ctx, cap.ID, "", "reason")
	require.Error(t, err)
	_, err = env.svc.PromoteLabSeed(ctx, cap.ID, "op-1", "  ")
	require.Error(t, err)
	promoted, err := env.svc.PromoteLabSeed(ctx, cap.ID, "op-1", "captured from lab target as proof")
	require.NoError(t, err)
	require.True(t, promoted.IsPromotedLabSeed())
	require.False(t, promoted.Exempt, "promotion must not mark exempt without an exemption row")
	_, err = env.svc.PromoteLabSeed(ctx, promoted.ID, "op-1", "second promotion")
	require.Error(t, err)

	// After promotion raw access still requires an explicit scoped exemption,
	// and the exempt flag tracks active exemptions.
	_, err = env.svc.OpenRaw(ctx, promoted.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeUIReveal)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)
	ex, err := env.svc.GrantExemption(ctx, promoted.ID, "evidence_ui", "op-1", "lab proof reveal", env.now.Add(time.Hour))
	require.NoError(t, err)
	withEx, err := env.st.GetEvidenceCapture(ctx, promoted.ID)
	require.NoError(t, err)
	require.True(t, withEx.Exempt, "active exemption must set exempt=1")
	raw, err := env.svc.OpenRaw(ctx, promoted.ID, evidence.Actor{Kind: "operator", ID: "op-2"}, evidence.PurposeUIReveal)
	require.NoError(t, err)
	require.Equal(t, env.sentinels.LabSeed, string(raw))
	require.NoError(t, env.svc.RevokeExemption(ctx, ex.ID, "op-1", "revoke lab reveal"))
	withoutEx, err := env.st.GetEvidenceCapture(ctx, promoted.ID)
	require.NoError(t, err)
	require.False(t, withoutEx.Exempt, "revoked exemption must clear exempt=0")
	_, err = env.svc.OpenRaw(ctx, promoted.ID, evidence.Actor{Kind: "operator", ID: "op-3"}, evidence.PurposeUIReveal)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)
}

func TestEvidenceExemptionArtifactBindingRequired(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.Flag)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/app", Data: raw, CapturedBy: "operator",
	})
	require.NoError(t, err)

	// Domain/store validation rejects an exemption with empty artifact_id.
	err = env.st.CreateEvidenceExemption(ctx, domain.EvidenceExemption{
		CaptureID: cap.ID, ContentSHA256: cap.PlaintextSHA256,
		Scope: domain.EvidenceScopeReport, Reason: "missing artifact",
		ApprovedBy: "op-1", ApprovedAt: env.now, CreatedAt: env.now,
	})
	require.Error(t, err)

	// Bypass validation with raw SQL to prove every lookup treats an empty
	// artifact binding as non-matching (fail closed).
	stamp := env.now.UTC().Format("2006-01-02T15:04:05.000000000Z")
	_, err = env.st.DB().ExecContext(ctx,
		`INSERT INTO evidence_exemptions (id, capture_id, artifact_id, content_sha256, scope, reason, approved_by, approved_at, expires_at, revoked_at, created_at)
		 VALUES (?, ?, '', ?, ?, 'bypass', 'op-1', ?, '', '', ?)`,
		"ex-empty-artifact", cap.ID, cap.PlaintextSHA256, domain.EvidenceScopeReport, stamp, stamp)
	require.NoError(t, err)

	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.ErrorIs(t, err, evidence.ErrEvidenceHashMismatch)

	m, err := env.svc.BuildManifest(ctx, eng.ID)
	require.NoError(t, err)
	require.Equal(t, 0, m.ActiveExemptions)

	freshReg := evidence.NewRegistry(env.st, env.redactor)
	freshReg.Artifacts = env.artifacts
	freshReg.Sealer = env.sealer
	freshReg.Now = env.nowFn
	require.NoError(t, freshReg.LoadExemptions(ctx))
	out := freshReg.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(raw)+" y", env.redactor.RedactString)
	require.NotContains(t, out, string(raw))
}

func TestGrantAndRevokeExemptionEventFailureFailClosed(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.Flag)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/app", Data: raw, CapturedBy: "operator",
	})
	require.NoError(t, err)

	_, err = env.st.DB().ExecContext(ctx, `CREATE TRIGGER inject_fail_grant_event
		BEFORE INSERT ON events WHEN NEW.kind = 'crypto_custody_updated'
		BEGIN SELECT RAISE(ABORT, 'injected grant event failure'); END`)
	require.NoError(t, err)
	_, err = env.svc.GrantExemption(ctx, cap.ID, domain.EvidenceScopeReport, "op-1", "grant event fail", env.now.Add(time.Hour))
	require.Error(t, err)
	// Grant was compensated: no active exemption, flag false, registry does not restore.
	loaded, err := env.st.GetEvidenceCapture(ctx, cap.ID)
	require.NoError(t, err)
	require.False(t, loaded.Exempt)
	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)
	require.NotContains(t, env.svc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(raw)+" y", env.redactor.RedactString), string(raw))
	rows, err := env.st.ListEvidenceExemptions(ctx, cap.ID)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.False(t, rows[0].RevokedAt.IsZero())

	_, err = env.st.DB().ExecContext(ctx, `DROP TRIGGER inject_fail_grant_event`)
	require.NoError(t, err)
	ex, err := env.svc.GrantExemption(ctx, cap.ID, domain.EvidenceScopeReport, "op-1", "grant ok", env.now.Add(time.Hour))
	require.NoError(t, err)
	require.Contains(t, env.svc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(raw)+" y", env.redactor.RedactString), string(raw))

	// Revoke event failure is returned fail-closed: the exemption stays
	// revoked, flag/registry update immediately, and raw restores nothing.
	_, err = env.st.DB().ExecContext(ctx, `CREATE TRIGGER inject_fail_revoke_event2
		BEFORE INSERT ON events WHEN NEW.kind = 'crypto_custody_updated'
		BEGIN SELECT RAISE(ABORT, 'injected revoke event failure'); END`)
	require.NoError(t, err)
	err = env.svc.RevokeExemption(ctx, ex.ID, "op-1", "revoke event fail")
	require.Error(t, err)
	loaded, err = env.st.GetEvidenceCapture(ctx, cap.ID)
	require.NoError(t, err)
	require.False(t, loaded.Exempt)
	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)
	require.NotContains(t, env.svc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(raw)+" y", env.redactor.RedactString), string(raw))
}

func TestPurgeSharedArtifactFileNotDeleted(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.EVMPrivateKey)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "target/config.json", Data: raw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	_, rec, err := env.svc.Artifacts.Read(ctx, cap.ArtifactID, 1<<20)
	require.NoError(t, err)
	require.FileExists(t, rec.Path)

	// A second artifact metadata row shares the same content-addressed file.
	shared := domain.Artifact{
		ID: "art-shared", RunID: cap.RunID, Path: rec.Path,
		MediaType: rec.MediaType, Size: rec.Size, SHA256: rec.SHA256,
		Provenance: "shared-owner", Trust: domain.ArtifactGenerated, CreatedAt: env.now,
	}
	require.NoError(t, env.st.CreateArtifact(ctx, shared))

	require.NoError(t, env.svc.Purge(ctx, cap.ID, "op-1", "purge shared artifact test"))
	require.FileExists(t, rec.Path, "shared content-addressed artifact file must not be deleted")
	data, sharedRec, err := env.svc.Artifacts.Read(ctx, shared.ID, 1<<20)
	require.NoError(t, err)
	require.NotEmpty(t, data)
	require.Equal(t, shared.SHA256, sharedRec.SHA256)
	purged, err := env.st.GetEvidenceCapture(ctx, cap.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyPurged, purged.Custody)
	events := v5Events(t, env.st, evidence.EventCryptoEvidencePurged)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"artifacts_detached":1`)
	require.Contains(t, events[0].PayloadJSON, `"artifact_files_deleted":0`)
	require.Contains(t, events[0].PayloadJSON, `"artifacts_deleted":0`)
	custodyEntries, err := env.st.ListEvidenceCustodyEntries(ctx, cap.ID)
	require.NoError(t, err)
	var purgedMeta string
	for _, e := range custodyEntries {
		if e.Action == domain.EvidenceCustodyPurged {
			purgedMeta = e.MetadataJSON
		}
	}
	require.Contains(t, purgedMeta, `"artifact_detached":true`)
	require.Contains(t, purgedMeta, `"artifact_file_deleted":false`)
}

func TestPurgeBlockedByActiveWalletFinding(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.EVMPrivateKey)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: "evm_private_key",
		Source: "target/config.json", Data: raw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	_, rec, err := env.svc.Artifacts.Read(ctx, cap.ArtifactID, 1<<20)
	require.NoError(t, err)

	finding := domain.CryptoWalletFinding{
		ID: "find-wallet-ref", EngagementID: eng.ID, ProofRunID: "proof-1",
		NodeID: "node-1", EvidenceID: cap.ID, SourceKind: domain.SourceConfig,
		SourceRef: "target/config.json", ArtifactID: cap.ArtifactID,
		Path: "config.json", Line: 1, Format: domain.KeyFormatEVMPrivateKey,
		Chain: domain.ChainEVM, KeyFingerprint: strings.Repeat("a", 64),
		RawSHA256: cap.PlaintextSHA256, MaskedPreview: "0x…",
		Confidence: 0.9, Validated: true, ProvenanceJSON: "{}", CreatedAt: env.now,
	}
	require.NoError(t, env.st.UpsertCryptoWalletFinding(ctx, finding))

	err = env.svc.Purge(ctx, cap.ID, "op-1", "attempt purge while referenced")
	require.Error(t, err)
	require.Contains(t, err.Error(), "wallet finding")
	still, err := env.st.GetEvidenceCapture(ctx, cap.ID)
	require.NoError(t, err)
	require.True(t, still.PurgedAt.IsZero())
	require.FileExists(t, rec.Path)

	// Purging/rejecting the wallet finding unblocks purge.
	finding.PurgedAt = env.now
	require.NoError(t, env.st.UpsertCryptoWalletFinding(ctx, finding))
	require.NoError(t, env.svc.Purge(ctx, cap.ID, "op-1", "purge after finding purged"))
	require.NoFileExists(t, rec.Path)
}

func TestPurgeFailureRemovesRegistryAndRetryCountsExemptions(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.Flag)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/app", Data: raw,
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	})
	require.NoError(t, err)
	base := env.redactor.RedactString
	require.Contains(t, env.svc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(raw)+" y", base), string(raw))

	_, err = env.st.DB().ExecContext(ctx, `CREATE TRIGGER inject_fail_v5_purge_update
		BEFORE UPDATE OF custody_status ON target_evidence
		WHEN NEW.custody_status = 'purged'
		BEGIN SELECT RAISE(ABORT, 'injected purge update failure'); END`)
	require.NoError(t, err)
	err = env.svc.Purge(ctx, cap.ID, "op-1", "fail purge update")
	require.Error(t, err)
	// Registry entry removed fail-closed and artifact gone: raw not restorable.
	require.NotContains(t, env.svc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, "x "+string(raw)+" y", base), string(raw))
	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.Error(t, err)

	_, err = env.st.DB().ExecContext(ctx, `DROP TRIGGER inject_fail_v5_purge_update`)
	require.NoError(t, err)
	require.NoError(t, env.svc.Purge(ctx, cap.ID, "op-1", "retry purge"))
	events := v5Events(t, env.st, evidence.EventCryptoEvidencePurged)
	require.Len(t, events, 1)
	require.Contains(t, events[0].PayloadJSON, `"exemptions_revoked":1`)
}

func TestCaptureMetadataOperatorSecretScan(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	secret := env.sentinels.OperatorSecret
	cases := []struct {
		name string
		req  evidence.CaptureRequest
	}{
		{"source", evidence.CaptureRequest{Source: "target/" + secret}},
		{"source_ref", evidence.CaptureRequest{Source: "target/app", SourceRef: "/" + secret}},
		{"address", evidence.CaptureRequest{Source: "target/app", Address: "addr-" + secret}},
		{"provenance_json", evidence.CaptureRequest{Source: "target/app", ProvenanceJSON: json.RawMessage(`{"note":"` + secret + `"}`)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.req
			req.EngagementID = eng.ID
			req.Class = domain.SecretClassTargetEvidence
			req.Kind = domain.EvidenceKindFlag
			req.Format = "ctf_flag"
			if req.Source == "" {
				req.Source = "target/app"
			}
			req.Data = []byte(env.sentinels.Flag)
			req.CapturedBy = "operator"
			_, err := env.svc.Capture(ctx, req)
			require.ErrorIs(t, err, evidence.ErrOperatorSecretInTarget)
		})
	}
	caps, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, caps)
	exemptions, err := env.st.ListEvidenceExemptions(ctx, "")
	require.NoError(t, err)
	require.Empty(t, exemptions)
	require.Empty(t, v5FilesUnder(t, env.artifacts.Dir))
	events := v5Events(t, env.st, evidence.EventOperatorSecretInTarget)
	require.Len(t, events, len(cases))
	for _, ev := range events {
		require.NotContains(t, ev.PayloadJSON, secret)
		require.Contains(t, ev.PayloadJSON, "sha256:")
	}
}

func TestCaptureQuotaLimits(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	baseReq := func(runID string, data []byte) evidence.CaptureRequest {
		return evidence.CaptureRequest{
			EngagementID: eng.ID, RunID: runID,
			Class: domain.SecretClassTargetEvidence,
			Kind:  domain.EvidenceKindOther, Format: "other",
			Source: "target/app", Data: data, CapturedBy: "operator",
		}
	}

	// Configurable per-item limit within [1 KiB, 8 MiB].
	env.svc.MaxItemBytes = 1024
	tooBig := bytes.Repeat([]byte("A"), 1025)
	_, err := env.svc.Capture(ctx, baseReq("run-item", tooBig))
	require.Error(t, err)
	require.Contains(t, err.Error(), "evidence_too_large")
	caps, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
	require.NoError(t, err)
	require.Empty(t, caps)
	require.Empty(t, v5FilesUnder(t, env.artifacts.Dir))

	_, err = env.svc.Capture(ctx, baseReq("run-item", bytes.Repeat([]byte("B"), 1024)))
	require.NoError(t, err)
	require.Len(t, v5FilesUnder(t, env.artifacts.Dir), 1)

	env.svc.MaxItemBytes = 512
	_, err = env.svc.Capture(ctx, baseReq("run-item2", []byte("small")))
	require.Error(t, err)
	require.Contains(t, err.Error(), "MaxItemBytes")
	env.svc.MaxItemBytes = (8 << 20) + 1
	_, err = env.svc.Capture(ctx, baseReq("run-item2", []byte("small")))
	require.Error(t, err)
	env.svc.MaxItemBytes = 0

	// Per-run capture count cap (default 200; configurable for test).
	env.svc.MaxRunCaptures = 2
	_, err = env.svc.Capture(ctx, baseReq("run-count", []byte("one")))
	require.NoError(t, err)
	_, err = env.svc.Capture(ctx, baseReq("run-count", []byte("two")))
	require.NoError(t, err)
	_, err = env.svc.Capture(ctx, baseReq("run-count", []byte("three")))
	require.Error(t, err)
	require.Contains(t, err.Error(), "evidence_quota_exceeded")
	// Different run ID is independent.
	_, err = env.svc.Capture(ctx, baseReq("run-count-other", []byte("three")))
	require.NoError(t, err)
	env.svc.MaxRunCaptures = 0

	// Per-run byte cap (default 256 MiB; configurable for test).
	env.svc.MaxRunBytes = 15
	_, err = env.svc.Capture(ctx, baseReq("run-bytes", []byte("12345678")))
	require.NoError(t, err)
	_, err = env.svc.Capture(ctx, baseReq("run-bytes", []byte("12345678")))
	require.Error(t, err)
	require.Contains(t, err.Error(), "evidence_quota_exceeded")
	env.svc.MaxRunBytes = -1
	_, err = env.svc.Capture(ctx, baseReq("run-bytes", []byte("x")))
	require.Error(t, err)
}

func TestCaptureFailureInjectionCleansUp(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	req := evidence.CaptureRequest{
		EngagementID: eng.ID, RunID: "run-atomic",
		Class: domain.SecretClassTargetEvidence,
		Kind:  domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/app", Data: []byte(env.sentinels.Flag),
		RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
	}
	assertClean := func(t *testing.T, capID string) {
		t.Helper()
		caps, err := env.st.ListEvidenceCaptures(ctx, eng.ID)
		require.NoError(t, err)
		require.Empty(t, caps)
		exemptions, err := env.st.ListEvidenceExemptions(ctx, "")
		require.NoError(t, err)
		require.Empty(t, exemptions)
		custody, err := env.st.ListEvidenceCustodyEntries(ctx, capID)
		require.NoError(t, err)
		require.Empty(t, custody)
		var counts struct {
			evidence, access int
		}
		require.NoError(t, env.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence`).Scan(&counts.evidence))
		require.NoError(t, env.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence_access_log`).Scan(&counts.access))
		require.Zero(t, counts.evidence)
		require.Zero(t, counts.access)
		require.Empty(t, v5FilesUnder(t, env.artifacts.Dir))
		require.False(t, env.svc.Registry.Has(capID))
	}

	t.Run("custody_failure", func(t *testing.T) {
		_, err := env.st.DB().ExecContext(ctx, `CREATE TRIGGER inject_fail_capture_custody
			BEFORE INSERT ON evidence_custody_entries WHEN NEW.action = 'sealed'
			BEGIN SELECT RAISE(ABORT, 'injected capture custody failure'); END`)
		require.NoError(t, err)
		_, err = env.svc.Capture(ctx, req)
		require.Error(t, err)
		assertClean(t, "cap_v5t3_0001")
		_, err = env.st.DB().ExecContext(ctx, `DROP TRIGGER inject_fail_capture_custody`)
		require.NoError(t, err)
	})

	t.Run("event_failure", func(t *testing.T) {
		_, err := env.st.DB().ExecContext(ctx, `CREATE TRIGGER inject_fail_capture_event
			BEFORE INSERT ON events WHEN NEW.kind = 'crypto_evidence_captured'
			BEGIN SELECT RAISE(ABORT, 'injected capture event failure'); END`)
		require.NoError(t, err)
		startID := env.idSeq
		_, err = env.svc.Capture(ctx, req)
		require.Error(t, err)
		assertClean(t, fmt.Sprintf("cap_v5t3_%04d", startID+1))
		_, err = env.st.DB().ExecContext(ctx, `DROP TRIGGER inject_fail_capture_event`)
		require.NoError(t, err)
	})

	// Retry succeeds after triggers removed.
	cap, err := env.svc.Capture(ctx, req)
	require.NoError(t, err)
	require.NotEmpty(t, cap.ID)
	require.Len(t, v5FilesUnder(t, env.artifacts.Dir), 1)
}

func TestPromoteLabSeedPreservesExemptionExpiry(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.LabSeed)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassLabSeed,
		Kind: domain.EvidenceKindCredential, Format: "generic_secret",
		LabID: "lab-expiry-1", Source: "lab-target", Data: raw,
	})
	require.NoError(t, err)
	require.NoError(t, env.st.CreateEvidenceExemption(ctx, domain.EvidenceExemption{
		CaptureID: cap.ID, ArtifactID: cap.ArtifactID,
		ContentSHA256: cap.PlaintextSHA256, Scope: domain.EvidenceScopeReport,
		Reason: "pre-promotion expiring exemption", ApprovedBy: "op-1",
		ApprovedAt: env.now, ExpiresAt: env.now.Add(time.Hour), CreatedAt: env.now,
	}))
	// Lab seed row must remain non-exempt before promotion (sync is bound to
	// target_evidence class).
	pre, err := env.st.GetEvidenceCapture(ctx, cap.ID)
	require.NoError(t, err)
	require.False(t, pre.Exempt)

	promoted, err := env.svc.PromoteLabSeed(ctx, cap.ID, "op-1", "promote expiring lab seed")
	require.NoError(t, err)
	base := env.redactor.RedactString
	text := "x " + string(raw) + " y"
	require.Contains(t, env.svc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, text, base), string(raw))
	// Advance time past exemption expiry: registry must stop restoring without
	// waiting for LoadExemptions (promotion did not lose the expiry timestamp).
	env.now = env.now.Add(2 * time.Hour)
	out := env.svc.Registry.RedactExceptFor(eng.ID, evidence.PurposeReport, text, base)
	require.NotContains(t, out, string(raw))
	_ = promoted
}

func TestExemptFlagRequiresMatchingBindingAndScope(t *testing.T) {
	env := newV5EvidenceEnv(t)
	ctx := env.ctx
	eng := seedEngagement(t, env.st)
	raw := []byte(env.sentinels.Flag)
	cap, err := env.svc.Capture(ctx, evidence.CaptureRequest{
		EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
		Source: "target/app", Data: raw, CapturedBy: "operator",
	})
	require.NoError(t, err)
	getExempt := func() bool {
		loaded, gerr := env.st.GetEvidenceCapture(ctx, cap.ID)
		require.NoError(t, gerr)
		return loaded.Exempt
	}
	require.False(t, getExempt())

	// Wrong content hash row with allowed scope/artifact must not set exempt.
	wrongHash := "sha256:" + strings.Repeat("e", 64)
	require.NoError(t, env.st.CreateEvidenceExemption(ctx, domain.EvidenceExemption{
		CaptureID: cap.ID, ArtifactID: cap.ArtifactID, ContentSHA256: wrongHash,
		Scope: domain.EvidenceScopeReport, Reason: "wrong hash", ApprovedBy: "op-1",
		ApprovedAt: env.now, CreatedAt: env.now,
	}))
	require.False(t, getExempt())
	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.ErrorIs(t, err, evidence.ErrEvidenceHashMismatch)

	// Wrong artifact row with allowed scope/matching hash must not set exempt.
	require.NoError(t, env.st.CreateEvidenceExemption(ctx, domain.EvidenceExemption{
		CaptureID: cap.ID, ArtifactID: "art-wrong", ContentSHA256: cap.PlaintextSHA256,
		Scope: domain.EvidenceScopeUI, Reason: "wrong artifact", ApprovedBy: "op-1",
		ApprovedAt: env.now, CreatedAt: env.now,
	}))
	require.False(t, getExempt())
	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeUIReveal)
	require.ErrorIs(t, err, evidence.ErrEvidenceHashMismatch)

	// prompt scope row must never set exempt (prompt is not an allowed scope).
	require.NoError(t, env.st.CreateEvidenceExemption(ctx, domain.EvidenceExemption{
		CaptureID: cap.ID, ArtifactID: cap.ArtifactID, ContentSHA256: cap.PlaintextSHA256,
		Scope: domain.EvidenceScopePrompt, Reason: "prompt row", ApprovedBy: "op-1",
		ApprovedAt: env.now, CreatedAt: env.now,
	}))
	require.False(t, getExempt())
	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeExport)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)

	// Valid matching exemption sets exempt=1 and gates OpenRaw on scope/hash.
	require.NoError(t, env.st.CreateEvidenceExemption(ctx, domain.EvidenceExemption{
		CaptureID: cap.ID, ArtifactID: cap.ArtifactID, ContentSHA256: cap.PlaintextSHA256,
		Scope: domain.EvidenceScopeReport, Reason: "valid report", ApprovedBy: "op-1",
		ApprovedAt: env.now, CreatedAt: env.now,
	}))
	require.True(t, getExempt())
	got, err := env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeReport)
	require.NoError(t, err)
	require.Equal(t, raw, got)
	_, err = env.svc.OpenRaw(ctx, cap.ID, evidence.Actor{Kind: "operator", ID: "op-1"}, evidence.PurposeUIReveal)
	require.ErrorIs(t, err, evidence.ErrEvidenceHashMismatch)
}

func TestPurgePostUpdateFailureRetryCompletes(t *testing.T) {
	newPurgeEnv := func(t *testing.T) (*v5EvidenceEnv, domain.EvidenceCapture) {
		t.Helper()
		env := newV5EvidenceEnv(t)
		eng := seedEngagement(t, env.st)
		cap, err := env.svc.Capture(env.ctx, evidence.CaptureRequest{
			EngagementID: eng.ID, Class: domain.SecretClassTargetEvidence,
			Kind: domain.EvidenceKindFlag, Format: "ctf_flag",
			Source: "target/app", Data: []byte(env.sentinels.Flag),
			RequestExemptionScopes: []string{"report"}, CapturedBy: "operator",
		})
		require.NoError(t, err)
		return env, cap
	}
	assertComplete := func(t *testing.T, env *v5EvidenceEnv, cap domain.EvidenceCapture) {
		t.Helper()
		entries, err := env.st.ListEvidenceCustodyEntries(env.ctx, cap.ID)
		require.NoError(t, err)
		var purgedCustody int
		for _, e := range entries {
			if e.Action == domain.EvidenceCustodyPurged {
				purgedCustody++
				require.Contains(t, e.MetadataJSON, `"artifact_detached":true`)
				require.Contains(t, e.MetadataJSON, `"artifact_file_deleted":true`)
			}
		}
		require.Equal(t, 1, purgedCustody)
		logs, err := env.st.ListEvidenceAccessLogs(env.ctx, cap.ID)
		require.NoError(t, err)
		var purgeAudits int
		for _, l := range logs {
			if l.Action == domain.EvidenceAccessPurge && l.Allowed {
				purgeAudits++
			}
		}
		require.Equal(t, 1, purgeAudits)
		events := v5Events(t, env.st, evidence.EventCryptoEvidencePurged)
		require.Len(t, events, 1)
		require.Contains(t, events[0].PayloadJSON, `"exemptions_revoked":1`)
		require.Contains(t, events[0].PayloadJSON, `"artifacts_detached":1`)
		require.Contains(t, events[0].PayloadJSON, `"artifact_files_deleted":1`)
		require.Contains(t, events[0].PayloadJSON, `"artifacts_deleted":1`)
		require.NotContains(t, env.svc.Registry.RedactExceptFor(cap.EngagementID, evidence.PurposeReport, "x "+env.sentinels.Flag+" y", env.redactor.RedactString), env.sentinels.Flag)
	}

	t.Run("event_failure_after_db_update", func(t *testing.T) {
		env, cap := newPurgeEnv(t)
		_, err := env.st.DB().ExecContext(env.ctx, `CREATE TRIGGER inject_fail_purge_event
			BEFORE INSERT ON events WHEN NEW.kind = 'crypto_evidence_purged'
			BEGIN SELECT RAISE(ABORT, 'injected purge event failure'); END`)
		require.NoError(t, err)
		err = env.svc.Purge(env.ctx, cap.ID, "op-1", "fail purge event")
		require.Error(t, err)
		purged, err := env.st.GetEvidenceCapture(env.ctx, cap.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CustodyPurged, purged.Custody)
		// Custody + audit were already written; event is missing.
		require.Empty(t, v5Events(t, env.st, evidence.EventCryptoEvidencePurged))
		_, err = env.st.DB().ExecContext(env.ctx, `DROP TRIGGER inject_fail_purge_event`)
		require.NoError(t, err)
		require.NoError(t, env.svc.Purge(env.ctx, cap.ID, "op-1", "retry purge event"))
		assertComplete(t, env, cap)
	})

	t.Run("custody_failure_after_db_update", func(t *testing.T) {
		env, cap := newPurgeEnv(t)
		_, err := env.st.DB().ExecContext(env.ctx, `CREATE TRIGGER inject_fail_purge_custody
			BEFORE INSERT ON evidence_custody_entries WHEN NEW.action = 'purged'
			BEGIN SELECT RAISE(ABORT, 'injected purge custody failure'); END`)
		require.NoError(t, err)
		err = env.svc.Purge(env.ctx, cap.ID, "op-1", "fail purge custody")
		require.Error(t, err)
		purged, err := env.st.GetEvidenceCapture(env.ctx, cap.ID)
		require.NoError(t, err)
		require.Equal(t, domain.CustodyPurged, purged.Custody)
		_, err = env.st.DB().ExecContext(env.ctx, `DROP TRIGGER inject_fail_purge_custody`)
		require.NoError(t, err)
		require.NoError(t, env.svc.Purge(env.ctx, cap.ID, "op-1", "retry purge custody"))
		assertComplete(t, env, cap)
	})
}
