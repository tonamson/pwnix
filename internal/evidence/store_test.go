package evidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

type evidenceTestEnv struct {
	ctx     context.Context
	dbPath  string
	records *store.Store
	sealer  *secrets.Sealer
	dir     string
	st      *Store
	clock   time.Time
	base    *vault.Redactor
	exempt  *ScopedExemptor
}

func newEvidenceTestEnv(t *testing.T) *evidenceTestEnv {
	t.Helper()
	ctx := context.Background()
	temp := t.TempDir()
	dbPath := filepath.Join(temp, "rt.db")
	records, err := store.Open(ctx, dbPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = records.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x42}, 32))
	require.NoError(t, err)
	env := &evidenceTestEnv{
		ctx:     ctx,
		dbPath:  dbPath,
		records: records,
		sealer:  sealer,
		dir:     filepath.Join(temp, "evidence"),
		clock:   time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	}
	env.st = &Store{
		Records: records, Sealer: sealer, Dir: env.dir,
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
		Now: func() time.Time { return env.clock },
	}
	env.base = vault.NewRedactor()
	env.exempt = NewExemptor(env.base)
	env.st.OperatorSecrets = env.base
	seedEvidenceTestEngagement(t, records, "eng-1")
	seedEvidenceTestEngagement(t, records, "eng-2")
	return env
}

func seedEvidenceTestEngagement(t *testing.T, st *store.Store, id string) {
	t.Helper()
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "engagement " + id, Client: "owner", AuthorizedBy: "owner",
		Status: domain.EngagementDraft, CreatedAt: now, UpdatedAt: now,
	}))
}

func evidenceSHA256Ref(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func mustCaptureEvidence(t *testing.T, env *evidenceTestEnv, engagementID string, class domain.SecretClass, kind domain.EvidenceKind, raw []byte) domain.TargetEvidence {
	t.Helper()
	ev, err := env.st.Capture(env.ctx, Capture{
		EngagementID: engagementID, RunID: "run-1", NodeID: "node-1",
		CaptureSource: "rea_static", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: class, Kind: kind, Encoding: "raw", Raw: raw,
	})
	require.NoError(t, err)
	return ev
}

func mustCaptureEvidenceWith(t *testing.T, st *Store, engagementID string, raw []byte) domain.TargetEvidence {
	t.Helper()
	ev, err := st.Capture(context.Background(), Capture{
		EngagementID: engagementID, RunID: "run-1", NodeID: "node-1",
		CaptureSource: "rea_static", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindOther, Raw: raw,
	})
	require.NoError(t, err)
	return ev
}

func evidenceDBContainsRawBytes(t *testing.T, env *evidenceTestEnv, raw []byte) bool {
	t.Helper()
	if len(raw) == 0 {
		return false
	}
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

func evidenceBlobFiles(t *testing.T, dir string) []string {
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

func TestCaptureRawPrivateKeyRoundTrip(t *testing.T) {
	env := newEvidenceTestEnv(t)
	cases := []struct {
		name string
		kind domain.EvidenceKind
		raw  []byte
	}{
		{
			name: "pem-private-key",
			kind: domain.EvidenceKindPrivateKey,
			raw:  []byte("-----BEGIN PRIVATE KEY-----\nMIIEtarget-pem-proof-sentinel\n-----END PRIVATE KEY-----\n"),
		},
		{
			name: "seed-phrase",
			kind: domain.EvidenceKindSeedPhrase,
			raw:  []byte("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon target-proof"),
		},
		{
			name: "keystore",
			kind: domain.EvidenceKindKeystore,
			raw:  []byte(`{"crypto":{"cipher":"aes-128-ctr","ciphertext":"target-keystore-proof-sentinel"}}`),
		},
		{
			name: "flag",
			kind: domain.EvidenceKindFlag,
			raw:  []byte("flag{v4_target_evidence_proof_0123456789}"),
		},
	}
	var first domain.TargetEvidence
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, tc.kind, tc.raw)
			if first.ID == "" {
				first = ev
			}
			require.True(t, strings.HasPrefix(ev.ID, "ev_"))
			require.Equal(t, "eng-1", ev.EngagementID)
			require.Equal(t, "run-1", ev.RunID)
			require.Equal(t, "node-1", ev.NodeID)
			require.Equal(t, "rea_static", ev.CaptureSource)
			require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass)
			require.Equal(t, tc.kind, ev.Kind)
			require.Equal(t, "raw", ev.Encoding)
			require.Equal(t, evidenceSHA256Ref(tc.raw), ev.PlaintextSHA256)
			require.Regexp(t, `^sha256:[0-9a-f]{64}$`, ev.CiphertextSHA256)
			require.Equal(t, int64(len(tc.raw)), ev.SizeBytes)
			require.NotEmpty(t, ev.StorageRef)
			require.NotEmpty(t, ev.KeyVersion)
			require.Equal(t, domain.CustodyCaptured, ev.Custody)
			require.Equal(t, "evidence_raw:read", ev.AccessPolicy)
			require.True(t, ev.Exempt)
			require.Equal(t, env.clock, ev.CreatedAt)
			require.Equal(t, env.clock, ev.UpdatedAt)
			require.True(t, ev.RetentionUntil.Equal(env.clock.AddDate(0, 0, 90)))

			stored, err := env.records.GetTargetEvidence(env.ctx, ev.ID)
			require.NoError(t, err)
			require.Equal(t, ev, *stored)

			blobPath, err := resolveBlobPath(env.dir, ev.StorageRef)
			require.NoError(t, err)
			ciphertext, err := os.ReadFile(blobPath)
			require.NoError(t, err)
			require.NotEqual(t, tc.raw, ciphertext)
			if len(tc.raw) >= 8 {
				require.False(t, bytes.Contains(ciphertext, tc.raw), "ciphertext must not contain plaintext")
			}
			require.Equal(t, evidenceSHA256Ref(ciphertext), ev.CiphertextSHA256)
			fileInfo, err := os.Stat(blobPath)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), fileInfo.Mode().Perm())
			for _, d := range []string{env.dir, filepath.Dir(blobPath)} {
				info, err := os.Stat(d)
				require.NoError(t, err)
				require.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "directory %s", d)
			}

			require.False(t, evidenceDBContainsRawBytes(t, env, tc.raw), "raw plaintext must never enter SQLite")

			rc, opened, err := env.st.OpenRaw(env.ctx, ev.ID, "operator-1")
			require.NoError(t, err)
			got, err := io.ReadAll(rc)
			require.NoError(t, rc.Close())
			require.NoError(t, err)
			require.Equal(t, tc.raw, got)
			require.Equal(t, ev, opened)

			logs, err := env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
			require.NoError(t, err)
			var actions []domain.EvidenceAccessAction
			var readActor string
			for _, entry := range logs {
				actions = append(actions, entry.Action)
				if entry.Action == domain.EvidenceAccessRawRead {
					readActor = entry.Actor
				}
			}
			require.Contains(t, actions, domain.EvidenceAccessCapture)
			require.Contains(t, actions, domain.EvidenceAccessRawRead)
			require.Equal(t, "operator-1", readActor)
		})
	}
	require.NotEmpty(t, first.ID)
}

func TestOperatorSecretRejected(t *testing.T) {
	env := newEvidenceTestEnv(t)
	_, err := env.st.Capture(env.ctx, Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: domain.SecretClassOperator, Kind: domain.EvidenceKindSessionToken,
		Raw: []byte("operator-sentinel"),
	})
	require.Error(t, err)
	require.Equal(t, "operator_secret_detected", platform.Code(err))

	// Operator classification is rejected before binding validation (Task 2 contract).
	_, err = env.st.Capture(env.ctx, Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1",
		Class: domain.SecretClassOperator, Kind: domain.EvidenceKindSessionToken,
		Raw: []byte("operator-sentinel"),
	})
	require.Error(t, err)
	require.Equal(t, "operator_secret_detected", platform.Code(err))

	// Provider/system secret tokens are also operator class and never captured.
	_, err = env.st.Capture(env.ctx, Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: domain.SecretClassOperator, Kind: domain.EvidenceKindAuthToken,
		Raw: []byte("sk-provider-operator-secret-sentinel"),
	})
	require.Equal(t, "operator_secret_detected", platform.Code(err))

	list, err := env.records.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, list)
	var accessCount int
	require.NoError(t, env.records.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM evidence_access_log`).Scan(&accessCount))
	require.Zero(t, accessCount)
	require.Empty(t, evidenceBlobFiles(t, env.dir))
	require.False(t, evidenceDBContainsRawBytes(t, env, []byte("operator-sentinel")))
}

func TestCaptureRejectsKnownOperatorSecret(t *testing.T) {
	env := newEvidenceTestEnv(t)
	env.base.AddSecret("operator-sentinel")

	raws := [][]byte{
		[]byte("operator-sentinel"),
		[]byte("-----BEGIN PRIVATE KEY-----\ntarget operator-sentinel\n-----END PRIVATE KEY-----"),
	}
	for _, raw := range raws {
		_, err := env.st.Capture(env.ctx, Capture{
			EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
			Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey, Raw: raw,
		})
		require.Error(t, err)
		require.Equal(t, "operator_secret_detected", platform.Code(err))
	}
	list, err := env.records.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, list)
	var accessCount int
	require.NoError(t, env.records.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM evidence_access_log`).Scan(&accessCount))
	require.Zero(t, accessCount)
	require.Empty(t, evidenceBlobFiles(t, env.dir))
	require.False(t, evidenceDBContainsRawBytes(t, env, []byte("operator-sentinel")))

	// Target-shaped pattern keys remain allowed: only exact known operator
	// secrets are rejected.
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindAuthToken, []byte("AKIAIOSFODNN7EXAMPLE"))
	require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass)

	// The additive Base alias is honored equivalently to OperatorSecrets.
	alias := &Store{Records: env.records, Sealer: env.sealer, Dir: env.dir, Now: env.st.Now, Base: env.base}
	_, err = alias.Capture(env.ctx, Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindPrivateKey,
		Raw: []byte("prefix operator-sentinel suffix"),
	})
	require.Error(t, err)
	require.Equal(t, "operator_secret_detected", platform.Code(err))
}

type testCaptureBinder struct {
	called bool
	err    error
}

func (b *testCaptureBinder) ValidateCaptureBinding(_ context.Context, _ Capture) error {
	b.called = true
	return b.err
}

func TestCaptureBinderHook(t *testing.T) {
	env := newEvidenceTestEnv(t)
	binder := &testCaptureBinder{err: platform.Errorf(platform.CodeTargetEvidenceScopeDenied, "approval not approved")}
	env.st.Binder = binder
	_, err := env.st.Capture(env.ctx, Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindFlag, Raw: []byte("binder-proof"),
	})
	require.Error(t, err)
	require.Equal(t, "target_evidence_scope_denied", platform.Code(err))
	require.True(t, binder.called)
	require.Empty(t, evidenceBlobFiles(t, env.dir))
	list, err := env.records.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, list)

	binder.err = nil
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindFlag, []byte("binder-proof-ok"))
	require.NotEmpty(t, ev.ID)
}

func TestTargetShapedKeyAllowed(t *testing.T) {
	env := newEvidenceTestEnv(t)
	shapes := []struct {
		name string
		kind domain.EvidenceKind
		raw  []byte
	}{
		{"aws-access-key", domain.EvidenceKindAuthToken, []byte("AKIAIOSFODNN7EXAMPLE")},
		{"jwt", domain.EvidenceKindAuthToken, []byte("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0YXJnZXQifQ.target-signature-proof")},
		{"pem", domain.EvidenceKindPrivateKey, []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAx\n-----END RSA PRIVATE KEY-----\n")},
		{"seed-phrase", domain.EvidenceKindSeedPhrase, []byte("legal winner thank year wave sausage worth useful legal winner thank yellow")},
	}
	for _, shape := range shapes {
		ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, shape.kind, shape.raw)
		require.Equal(t, domain.SecretClassTargetEvidence, ev.SecretClass, shape.name)
		rc, _, err := env.st.OpenRaw(env.ctx, ev.ID, "verifier-1")
		require.NoError(t, err, shape.name)
		got, err := io.ReadAll(rc)
		require.NoError(t, rc.Close())
		require.NoError(t, err)
		require.Equal(t, shape.raw, got, shape.name)
		require.False(t, evidenceDBContainsRawBytes(t, env, shape.raw), shape.name)
	}
}

func TestCaptureRequiresBinding(t *testing.T) {
	env := newEvidenceTestEnv(t)
	raw := []byte("target-proof-binding-check")
	base := Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
		CaptureSource: "rea_static", Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindFlag, Encoding: "raw", Raw: raw,
	}
	cases := []struct {
		name   string
		mutate func(*Capture)
		code   string
	}{
		{"missing engagement", func(c *Capture) { c.EngagementID = "" }, "target_evidence_scope_denied"},
		{"blank engagement", func(c *Capture) { c.EngagementID = "  " }, "target_evidence_scope_denied"},
		{"missing scope", func(c *Capture) { c.ScopeRef = "" }, "target_evidence_scope_denied"},
		{"blank scope", func(c *Capture) { c.ScopeRef = " \t " }, "target_evidence_scope_denied"},
		{"missing approval", func(c *Capture) { c.ApprovalID = "" }, "target_evidence_scope_denied"},
		{"blank approval", func(c *Capture) { c.ApprovalID = "   " }, "target_evidence_scope_denied"},
		{"unknown engagement", func(c *Capture) { c.EngagementID = "eng-missing" }, "target_evidence_scope_denied"},
		{"wrong kind", func(c *Capture) { c.Kind = domain.EvidenceKindScreenshot }, "target_evidence_missing"},
		{"empty raw", func(c *Capture) { c.Raw = nil }, "target_evidence_missing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			c.Raw = append([]byte(nil), raw...)
			tc.mutate(&c)
			_, err := env.st.Capture(env.ctx, c)
			require.Error(t, err)
			require.Equal(t, tc.code, platform.Code(err))
			list, err := env.records.ListTargetEvidence(env.ctx, "eng-1")
			require.NoError(t, err)
			require.Empty(t, list)
			require.Empty(t, evidenceBlobFiles(t, env.dir))
		})
	}
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindFlag, raw)
	require.NotEmpty(t, ev.ID)
}

func TestProviderAndLabSeedClassification(t *testing.T) {
	env := newEvidenceTestEnv(t)
	providerSentinels := [][]byte{
		[]byte("123456789:AAHtelegram-provider-sentinel"),
		[]byte("sk-live-provider-secret-sentinel-123456"),
		[]byte("vault-master-sealing-key-sentinel"),
	}
	for _, raw := range providerSentinels {
		_, err := env.st.Capture(env.ctx, Capture{
			EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
			Class: domain.SecretClassOperator, Kind: domain.EvidenceKindAuthToken, Raw: raw,
		})
		require.Equal(t, "operator_secret_detected", platform.Code(err))
	}
	require.Empty(t, evidenceBlobFiles(t, env.dir))

	seedRaw := []byte("labseed-owner-test-password-sentinel")
	seed := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassLabSeed, domain.EvidenceKindOther, seedRaw)
	require.Equal(t, domain.SecretClassLabSeed, seed.SecretClass)
	require.Equal(t, "masked", seed.AccessPolicy)
	require.False(t, seed.Exempt)
	require.Equal(t, domain.CustodyCaptured, seed.Custody)
	require.NotEmpty(t, seed.PlaintextSHA256)
	require.NotEmpty(t, seed.CiphertextSHA256)
	require.NotEmpty(t, seed.StorageRef)
	require.NotEmpty(t, seed.KeyVersion)
	require.False(t, env.exempt.Has("eng-1", seed.ID))
	require.False(t, evidenceDBContainsRawBytes(t, env, seedRaw))

	rc, _, err := env.st.OpenRaw(env.ctx, seed.ID, "operator-1")
	require.Nil(t, rc)
	require.Error(t, err)
	require.Equal(t, "target_evidence_unauthorized", platform.Code(err))

	out, err := (&AppendixSource{Reader: env.st, Exempt: NewExemptor(env.base), Base: env.base}).Build(env.ctx, "eng-1", []string{seed.ID})
	require.NoError(t, err)
	require.Contains(t, out, seed.ID)
	require.Contains(t, out, seed.PlaintextSHA256)
	require.NotContains(t, out, string(seedRaw))
	require.Contains(t, out, "MASKED")

	target := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindFlag, []byte("flag{target-ok}"))
	require.Equal(t, "evidence_raw:read", target.AccessPolicy)
	require.True(t, target.Exempt)
}

func TestPurgeRemovesCiphertextKeepsAudit(t *testing.T) {
	env := newEvidenceTestEnv(t)
	raw := []byte("-----BEGIN PRIVATE KEY-----\npurge-proof-sentinel\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, raw)
	blobPath, err := resolveBlobPath(env.dir, ev.StorageRef)
	require.NoError(t, err)
	_, err = os.Stat(blobPath)
	require.NoError(t, err)

	err = env.st.Purge(env.ctx, ev.ID, "operator-1")
	require.Error(t, err)
	require.Equal(t, "target_evidence_purge_refused", platform.Code(err))
	got, err := env.records.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyCaptured, got.Custody)
	require.NotEmpty(t, got.StorageRef)
	_, err = os.Stat(blobPath)
	require.NoError(t, err)

	err = env.st.Purge(env.ctx, ev.ID, " ")
	require.Equal(t, "target_evidence_unauthorized", platform.Code(err))

	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "verifier-1", domain.CustodyVerified))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyReportIncluded))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyRetained))
	require.NoError(t, env.st.Purge(env.ctx, ev.ID, "operator-1"))

	_, err = os.Stat(blobPath)
	require.True(t, os.IsNotExist(err))
	got, err = env.records.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyPurged, got.Custody)
	require.Empty(t, got.StorageRef)
	require.Empty(t, got.KeyVersion)
	require.Equal(t, ev.PlaintextSHA256, got.PlaintextSHA256)
	require.Equal(t, ev.CiphertextSHA256, got.CiphertextSHA256)
	require.Equal(t, ev.SizeBytes, got.SizeBytes)

	logsBefore, err := env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	rc, _, err := env.st.OpenRaw(env.ctx, ev.ID, "operator-1")
	require.Nil(t, rc)
	require.Error(t, err)
	require.Equal(t, "target_evidence_missing", platform.Code(err))
	logsAfter, err := env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Len(t, logsAfter, len(logsBefore))

	actions := map[domain.EvidenceAccessAction]string{}
	for _, entry := range logsAfter {
		actions[entry.Action] = entry.Actor
	}
	require.Equal(t, "evidence_capture", actions[domain.EvidenceAccessCapture])
	require.Equal(t, "verifier-1", actions[domain.EvidenceAccessVerify])
	require.Equal(t, "operator-1", actions[domain.EvidenceAccessReportInclude])
	require.Equal(t, "operator-1", actions[domain.EvidenceAccessRetain])
	require.Equal(t, "operator-1", actions[domain.EvidenceAccessPurge])

	err = env.st.Purge(env.ctx, ev.ID, "operator-1")
	require.Equal(t, "target_evidence_purge_refused", platform.Code(err))
	err = env.st.Purge(env.ctx, "ev_missing", "operator-1")
	require.Equal(t, "target_evidence_missing", platform.Code(err))
	require.False(t, evidenceDBContainsRawBytes(t, env, raw))
}

func TestOpenRawUnauthorizedAndIntegrity(t *testing.T) {
	env := newEvidenceTestEnv(t)
	raw := []byte("-----BEGIN PRIVATE KEY-----\nintegrity-check-proof\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, raw)
	logsBefore, err := env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)

	for _, actor := range []string{"", "   ", "*"} {
		rc, _, err := env.st.OpenRaw(env.ctx, ev.ID, actor)
		require.Nil(t, rc)
		require.Error(t, err)
		require.Equal(t, "target_evidence_unauthorized", platform.Code(err), "actor %q", actor)
	}
	rc, _, err := env.st.OpenRaw(env.ctx, "ev_missing", "operator-1")
	require.Nil(t, rc)
	require.Equal(t, "target_evidence_missing", platform.Code(err))
	logsAfter, err := env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Len(t, logsAfter, len(logsBefore), "failed opens must not add raw_read audit")

	otherSealer, err := secrets.New(bytes.Repeat([]byte{0x24}, 32))
	require.NoError(t, err)
	wrong := &Store{Records: env.records, Sealer: otherSealer, Dir: env.dir, Now: env.st.Now}
	rc, _, err = wrong.OpenRaw(env.ctx, ev.ID, "operator-1")
	require.Nil(t, rc)
	require.Error(t, err)

	rc, _, err = env.st.OpenRaw(env.ctx, ev.ID, "operator-1")
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, rc.Close())
	require.NoError(t, err)
	require.Equal(t, raw, got)

	blobPath, err := resolveBlobPath(env.dir, ev.StorageRef)
	require.NoError(t, err)
	ciphertext, err := os.ReadFile(blobPath)
	require.NoError(t, err)
	ciphertext[len(ciphertext)-1] ^= 0xff
	require.NoError(t, os.WriteFile(blobPath, ciphertext, 0o600))
	rc, _, err = env.st.OpenRaw(env.ctx, ev.ID, "operator-1")
	require.Nil(t, rc)
	require.Error(t, err)
}

func TestCaptureSizeCaps(t *testing.T) {
	env := newEvidenceTestEnv(t)
	capped := &Store{
		Records: env.records, Sealer: env.sealer, Dir: env.dir,
		MaxItemBytes: 16, MaxCampaignBytes: 24, Now: env.st.Now,
	}
	_, err := capped.Capture(env.ctx, Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindOther,
		Raw: bytes.Repeat([]byte("a"), 17),
	})
	require.Equal(t, "target_evidence_too_large", platform.Code(err))
	require.Empty(t, evidenceBlobFiles(t, env.dir))

	first := mustCaptureEvidenceWith(t, capped, "eng-1", []byte("0123456789ab"))
	_, err = capped.Capture(env.ctx, Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindOther,
		Raw: []byte("0123456789abc"),
	})
	require.Equal(t, "target_evidence_too_large", platform.Code(err))
	require.Len(t, evidenceBlobFiles(t, env.dir), 1)
	list, err := env.records.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, list, 1)

	require.NoError(t, capped.TransitionCustody(env.ctx, first.ID, "verifier-1", domain.CustodyVerified))
	require.NoError(t, capped.TransitionCustody(env.ctx, first.ID, "operator-1", domain.CustodyReportIncluded))
	require.NoError(t, capped.TransitionCustody(env.ctx, first.ID, "operator-1", domain.CustodyRetained))
	require.NoError(t, capped.Purge(env.ctx, first.ID, "operator-1"))
	require.Empty(t, evidenceBlobFiles(t, env.dir))

	second := mustCaptureEvidenceWith(t, capped, "eng-1", []byte("0123456789abc"))
	require.Equal(t, int64(13), second.SizeBytes)
	require.Len(t, evidenceBlobFiles(t, env.dir), 1)
}

func TestStoreCaptureFailClosedConfig(t *testing.T) {
	env := newEvidenceTestEnv(t)
	raw := []byte("proof")
	cases := []*Store{
		{Records: env.records, Sealer: nil, Dir: env.dir},
		{Records: nil, Sealer: env.sealer, Dir: env.dir},
		{Records: env.records, Sealer: env.sealer, Dir: ""},
	}
	for _, st := range cases {
		_, err := st.Capture(env.ctx, Capture{
			EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
			Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindFlag, Raw: raw,
		})
		require.Error(t, err)
		require.Equal(t, "target_evidence_redaction_failed", platform.Code(err))
	}
	var nilStore *Store
	_, err := nilStore.Capture(env.ctx, Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindFlag, Raw: raw,
	})
	require.Equal(t, "target_evidence_redaction_failed", platform.Code(err))
	require.Empty(t, evidenceBlobFiles(t, env.dir))
	list, err := env.records.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestCaptureBlobSymlinkOutsideDirRejected(t *testing.T) {
	env := newEvidenceTestEnv(t)
	outside := t.TempDir()
	require.NoError(t, os.MkdirAll(env.dir, 0o700))
	require.NoError(t, os.Symlink(outside, filepath.Join(env.dir, "blobs")))

	_, err := env.st.Capture(env.ctx, Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindFlag,
		Raw: []byte("target-proof-symlink-check"),
	})
	require.Error(t, err)
	require.Equal(t, "target_evidence_unauthorized", platform.Code(err))
	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	require.Empty(t, entries, "nothing may be written outside Dir through the blobs symlink")
	list, err := env.records.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, list)
	var accessCount int
	require.NoError(t, env.records.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM evidence_access_log`).Scan(&accessCount))
	require.Zero(t, accessCount)
}

func TestSymlinkBlobOutsideDirReadAndPurgeRejected(t *testing.T) {
	env := newEvidenceTestEnv(t)
	raw := []byte("-----BEGIN PRIVATE KEY-----\nsymlink-read-purge-proof\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, raw)
	blobPath, err := resolveBlobPath(env.dir, ev.StorageRef)
	require.NoError(t, err)
	outsidePath := filepath.Join(t.TempDir(), "outside.blob")
	require.NoError(t, os.Rename(blobPath, outsidePath))
	require.NoError(t, os.Symlink(outsidePath, blobPath))

	rc, _, err := env.st.OpenRaw(env.ctx, ev.ID, "operator-1")
	require.Nil(t, rc)
	require.Error(t, err)
	require.Equal(t, "target_evidence_unauthorized", platform.Code(err))

	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "verifier-1", domain.CustodyVerified))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyReportIncluded))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyRetained))
	err = env.st.Purge(env.ctx, ev.ID, "operator-1")
	require.Error(t, err)
	require.Equal(t, "target_evidence_unauthorized", platform.Code(err))
	got, err := env.records.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyRetained, got.Custody)
	_, err = os.Stat(outsidePath)
	require.NoError(t, err, "outside blob must not be deleted through symlink")
}

func TestOpenRawRejectsKeyVersionMismatch(t *testing.T) {
	env := newEvidenceTestEnv(t)
	raw := []byte("-----BEGIN PRIVATE KEY-----\nkey-version-proof\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, raw)
	_, err := env.records.DB().ExecContext(env.ctx, `UPDATE target_evidence SET key_version=? WHERE id=?`, "kv-mismatch", ev.ID)
	require.NoError(t, err)
	rc, _, err := env.st.OpenRaw(env.ctx, ev.ID, "operator-1")
	require.Nil(t, rc)
	require.Error(t, err)
	require.Equal(t, "target_evidence_missing", platform.Code(err))
}

func TestCaptureAuditFailureRollsBackRowAndBlob(t *testing.T) {
	env := newEvidenceTestEnv(t)
	_, err := env.records.DB().ExecContext(env.ctx, `CREATE TRIGGER inject_fail_capture_audit
		BEFORE INSERT ON evidence_access_log WHEN NEW.action = 'capture'
		BEGIN SELECT RAISE(ABORT, 'injected capture audit failure'); END`)
	require.NoError(t, err)

	_, err = env.st.Capture(env.ctx, Capture{
		EngagementID: "eng-1", ScopeRef: "brief-1", ApprovalID: "apr-1",
		Class: domain.SecretClassTargetEvidence, Kind: domain.EvidenceKindFlag, Raw: []byte("capture-audit-rollback-proof"),
	})
	require.Error(t, err)
	list, err := env.records.ListTargetEvidence(env.ctx, "eng-1")
	require.NoError(t, err)
	require.Empty(t, list)
	var accessCount int
	require.NoError(t, env.records.DB().QueryRowContext(env.ctx, `SELECT COUNT(*) FROM evidence_access_log`).Scan(&accessCount))
	require.Zero(t, accessCount)
	require.Empty(t, evidenceBlobFiles(t, env.dir))

	_, err = env.records.DB().ExecContext(env.ctx, `DROP TRIGGER inject_fail_capture_audit`)
	require.NoError(t, err)
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindFlag, []byte("capture-audit-retry-proof"))
	require.NotEmpty(t, ev.ID)
}

func TestCustodyTransitionAuditFailureRollsBack(t *testing.T) {
	env := newEvidenceTestEnv(t)
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindFlag, []byte("custody-tx-proof"))
	_, err := env.records.DB().ExecContext(env.ctx, `CREATE TRIGGER inject_fail_verify_audit
		BEFORE INSERT ON evidence_access_log WHEN NEW.action = 'verify'
		BEGIN SELECT RAISE(ABORT, 'injected verify audit failure'); END`)
	require.NoError(t, err)

	err = env.st.TransitionCustody(env.ctx, ev.ID, "verifier-1", domain.CustodyVerified)
	require.Error(t, err)
	got, err := env.records.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyCaptured, got.Custody, "custody transition must roll back with failed audit")
	logs, err := env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Len(t, logs, 1)
	require.Equal(t, domain.EvidenceAccessCapture, logs[0].Action)

	_, err = env.records.DB().ExecContext(env.ctx, `DROP TRIGGER inject_fail_verify_audit`)
	require.NoError(t, err)
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "verifier-1", domain.CustodyVerified))
	got, err = env.records.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyVerified, got.Custody)
	logs, err = env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Len(t, logs, 2)
	var foundVerify bool
	var foundCapture bool
	for _, entry := range logs {
		switch entry.Action {
		case domain.EvidenceAccessVerify:
			foundVerify = true
			require.Equal(t, "verifier-1", entry.Actor)
		case domain.EvidenceAccessCapture:
			foundCapture = true
		}
	}
	require.True(t, foundVerify, "verify audit row must be present")
	require.True(t, foundCapture, "capture audit row must remain")
}

func TestPurgeAuditFailureRollsBackStateAndKeepsBlob(t *testing.T) {
	env := newEvidenceTestEnv(t)
	raw := []byte("-----BEGIN PRIVATE KEY-----\npurge-audit-rollback-proof\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, raw)
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "verifier-1", domain.CustodyVerified))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyReportIncluded))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyRetained))
	blobPath, err := resolveBlobPath(env.dir, ev.StorageRef)
	require.NoError(t, err)
	_, err = os.Stat(blobPath)
	require.NoError(t, err)

	_, err = env.records.DB().ExecContext(env.ctx, `CREATE TRIGGER inject_fail_purge_audit
		BEFORE INSERT ON evidence_access_log WHEN NEW.action = 'purge'
		BEGIN SELECT RAISE(ABORT, 'injected purge audit failure'); END`)
	require.NoError(t, err)

	err = env.st.Purge(env.ctx, ev.ID, "operator-1")
	require.Error(t, err)
	got, err := env.records.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyRetained, got.Custody)
	require.Equal(t, ev.StorageRef, got.StorageRef)
	require.NotEmpty(t, got.KeyVersion)
	_, err = os.Stat(blobPath)
	require.NoError(t, err, "blob must remain when purge audit fails")
	rc, _, err := env.st.OpenRaw(env.ctx, ev.ID, "operator-1")
	require.NoError(t, err)
	gotRaw, readErr := io.ReadAll(rc)
	require.NoError(t, rc.Close())
	require.NoError(t, readErr)
	require.Equal(t, raw, gotRaw)
	logs, err := env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	for _, entry := range logs {
		require.NotEqual(t, domain.EvidenceAccessPurge, entry.Action)
	}

	_, err = env.records.DB().ExecContext(env.ctx, `DROP TRIGGER inject_fail_purge_audit`)
	require.NoError(t, err)
	require.NoError(t, env.st.Purge(env.ctx, ev.ID, "operator-1"))
	got, err = env.records.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyPurged, got.Custody)
	require.Empty(t, got.StorageRef)
	require.Empty(t, got.KeyVersion)
	_, err = os.Stat(blobPath)
	require.True(t, os.IsNotExist(err))
	logs, err = env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	var purgeActor string
	for _, entry := range logs {
		if entry.Action == domain.EvidenceAccessPurge {
			purgeActor = entry.Actor
		}
	}
	require.Equal(t, "operator-1", purgeActor)
}

func TestPurgeBlobDeletionFailureRecoverable(t *testing.T) {
	env := newEvidenceTestEnv(t)
	raw := []byte("-----BEGIN PRIVATE KEY-----\npurge-blob-failure-proof\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, raw)
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "verifier-1", domain.CustodyVerified))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyReportIncluded))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyRetained))
	blobPath, err := resolveBlobPath(env.dir, ev.StorageRef)
	require.NoError(t, err)
	backupPath := blobPath + ".backup"
	require.NoError(t, os.Rename(blobPath, backupPath))
	require.NoError(t, os.Mkdir(blobPath, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(blobPath, "child"), []byte("x"), 0o600))
	t.Cleanup(func() {
		_ = os.RemoveAll(blobPath)
		_ = os.Rename(backupPath, blobPath)
	})

	err = env.st.Purge(env.ctx, ev.ID, "operator-1")
	require.Error(t, err)
	require.Equal(t, "target_evidence_purge_refused", platform.Code(err))
	got, err := env.records.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyRetained, got.Custody)
	require.Equal(t, ev.StorageRef, got.StorageRef)
	require.NotEmpty(t, got.KeyVersion)
	logs, err := env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	for _, entry := range logs {
		require.NotEqual(t, domain.EvidenceAccessPurge, entry.Action)
	}

	require.NoError(t, os.RemoveAll(blobPath))
	require.NoError(t, os.Rename(backupPath, blobPath))
	require.NoError(t, env.st.Purge(env.ctx, ev.ID, "operator-1"))
	got, err = env.records.GetTargetEvidence(env.ctx, ev.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyPurged, got.Custody)
	_, err = os.Stat(blobPath)
	require.True(t, os.IsNotExist(err))
	logs, err = env.records.ListEvidenceAccessLog(env.ctx, ev.ID)
	require.NoError(t, err)
	var foundPurge bool
	for _, entry := range logs {
		if entry.Action == domain.EvidenceAccessPurge {
			foundPurge = true
		}
	}
	require.True(t, foundPurge)
}

func TestPurgeRemovesConfiguredExemption(t *testing.T) {
	env := newEvidenceTestEnv(t)
	raw := []byte("-----BEGIN PRIVATE KEY-----\npurge-exempt-proof\n-----END PRIVATE KEY-----")
	ev := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, raw)
	ex := NewExemptor(vault.NewRedactor())
	require.NoError(t, ex.AddScoped("eng-1", ev.ID, raw))
	env.st.Exempt = ex
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "verifier-1", domain.CustodyVerified))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyReportIncluded))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev.ID, "operator-1", domain.CustodyRetained))
	require.NoError(t, env.st.Purge(env.ctx, ev.ID, "operator-1"))
	require.False(t, ex.Has("eng-1", ev.ID))
	require.NotContains(t, ex.RedactExcept("eng-1", string(raw)), "purge-exempt-proof")

	// Without Store.Exempt, the caller is responsible for calling Remove on its
	// external exemptor after purge; Remove fails closed to redaction.
	env.st.Exempt = nil
	ev2 := mustCaptureEvidence(t, env, "eng-1", domain.SecretClassTargetEvidence, domain.EvidenceKindPrivateKey, []byte("-----BEGIN PRIVATE KEY-----\nexternal-exempt-proof\n-----END PRIVATE KEY-----"))
	ex2 := NewExemptor(vault.NewRedactor())
	require.NoError(t, ex2.AddScoped("eng-1", ev2.ID, []byte("-----BEGIN PRIVATE KEY-----\nexternal-exempt-proof\n-----END PRIVATE KEY-----")))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev2.ID, "verifier-1", domain.CustodyVerified))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev2.ID, "operator-1", domain.CustodyReportIncluded))
	require.NoError(t, env.st.TransitionCustody(env.ctx, ev2.ID, "operator-1", domain.CustodyRetained))
	require.NoError(t, env.st.Purge(env.ctx, ev2.ID, "operator-1"))
	require.True(t, ex2.Has("eng-1", ev2.ID))
	ex2.Remove(ev2.ID)
	require.False(t, ex2.Has("eng-1", ev2.ID))
	require.NotContains(t, ex2.RedactExcept("eng-1", "-----BEGIN PRIVATE KEY-----\nexternal-exempt-proof\n-----END PRIVATE KEY-----"), "external-exempt-proof")
}
