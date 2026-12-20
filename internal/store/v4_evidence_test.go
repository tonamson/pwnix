package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
)

func TestTargetEvidenceRejectsOperatorClass(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v4SeedEngagement(t, st, "eng-1")

	_, err := st.CreateTargetEvidence(ctx, domain.TargetEvidence{
		EngagementID:     "eng-1",
		SecretClass:      domain.SecretClassOperator,
		Kind:             domain.EvidenceKindSessionToken,
		PlaintextSHA256:  v4StoreHash('a'),
		CiphertextSHA256: v4StoreHash('b'),
	})
	require.Error(t, err)
	require.Equal(t, "operator_secret_detected", platform.Code(err))

	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM target_evidence`).Scan(&count))
	require.Zero(t, count, "operator secret must never be stored as target evidence")
}

func dbHasColumn(t *testing.T, st *Store, table, column string) bool {
	t.Helper()
	rows, err := st.DB().Query(`PRAGMA table_info(` + table + `)`)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt any
		require.NoError(t, rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk))
		if name == column {
			return true
		}
	}
	require.NoError(t, rows.Err())
	return false
}

func tableContainsText(t *testing.T, st *Store, table, needle string) bool {
	t.Helper()
	rows, err := st.DB().Query(`SELECT * FROM ` + table)
	require.NoError(t, err)
	defer rows.Close()
	cols, err := rows.Columns()
	require.NoError(t, err)
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		require.NoError(t, rows.Scan(ptrs...))
		for _, v := range vals {
			switch tv := v.(type) {
			case string:
				if strings.Contains(tv, needle) {
					return true
				}
			case []byte:
				if strings.Contains(string(tv), needle) {
					return true
				}
			}
		}
	}
	require.NoError(t, rows.Err())
	return false
}

func TestTargetEvidenceRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v4SeedEngagement(t, st, "eng-1")
	v4SeedEngagement(t, st, "eng-2")
	now := v4StoreTime()
	raw := []byte("-----BEGIN PRIVATE KEY-----\nraw-target-proof-sentinel\n-----END PRIVATE KEY-----")
	plainSum := sha256.Sum256(raw)
	cipherSum := sha256.Sum256([]byte("ciphertext-blob"))
	plainHash := "sha256:" + hex.EncodeToString(plainSum[:])
	cipherHash := "sha256:" + hex.EncodeToString(cipherSum[:])

	created, err := st.CreateTargetEvidence(ctx, domain.TargetEvidence{
		EngagementID:     "eng-1",
		RunID:            "run-1",
		NodeID:           "node-1",
		CaptureSource:    "rea_static",
		SecretClass:      domain.SecretClassTargetEvidence,
		Kind:             domain.EvidenceKindPrivateKey,
		Encoding:         "utf8",
		PlaintextSHA256:  plainHash,
		CiphertextSHA256: cipherHash,
		SizeBytes:        int64(len(raw)),
		StorageRef:       "evidence/blobs/ev-1.bin",
		KeyVersion:       "key-v1",
		RetentionUntil:   now.AddDate(0, 0, 90),
		CreatedAt:        now,
		UpdatedAt:        now,
	})
	require.NoError(t, err)
	require.NotEmpty(t, created.ID)
	require.Equal(t, domain.SecretClassTargetEvidence, created.SecretClass)
	require.Equal(t, domain.CustodyCaptured, created.Custody)
	require.True(t, created.Exempt)
	require.Equal(t, "evidence_raw:read", created.AccessPolicy)

	got, err := st.GetTargetEvidence(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, created, *got)
	require.Equal(t, plainHash, got.PlaintextSHA256)
	require.Equal(t, cipherHash, got.CiphertextSHA256)
	require.Equal(t, domain.CustodyCaptured, got.Custody)

	// Structural guarantee: TargetEvidence has no Raw field and the
	// target_evidence schema has no raw/plaintext/ciphertext/blob columns; only
	// plaintext/ciphertext SHA-256 refs, storage_ref and key_version persist,
	// so raw plaintext bytes cannot be stored through this API.
	for _, forbidden := range []string{
		"raw", "raw_bytes", "plaintext", "plaintext_bytes", "ciphertext",
		"ciphertext_bytes", "blob", "blob_bytes", "content", "data",
	} {
		require.False(t, dbHasColumn(t, st, "target_evidence", forbidden), "target_evidence must not have %s column", forbidden)
	}
	require.False(t, tableContainsText(t, st, "target_evidence", "raw-target-proof-sentinel"))
	require.False(t, tableContainsText(t, st, "target_evidence", "-----BEGIN PRIVATE KEY-----"))

	list, err := st.ListTargetEvidence(ctx, "eng-1")
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, created.ID, list[0].ID)
	empty, err := st.ListTargetEvidence(ctx, "eng-2")
	require.NoError(t, err)
	require.Empty(t, empty)

	// Invalid purge transition from captured is rejected and metadata is preserved.
	err = st.UpdateEvidenceCustody(ctx, created.ID, domain.CustodyPurged)
	require.Error(t, err)
	require.Equal(t, "target_evidence_purge_refused", platform.Code(err))
	got, err = st.GetTargetEvidence(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyCaptured, got.Custody)
	require.Equal(t, "evidence/blobs/ev-1.bin", got.StorageRef)

	require.Error(t, st.UpdateEvidenceCustody(ctx, created.ID, domain.CustodyStatus("bogus")))
	require.ErrorIs(t, st.UpdateEvidenceCustody(ctx, "missing", domain.CustodyVerified), ErrNotFound)

	// Valid linear custody chain.
	require.NoError(t, st.UpdateEvidenceCustody(ctx, created.ID, domain.CustodyVerified))
	require.NoError(t, st.UpdateEvidenceCustody(ctx, created.ID, domain.CustodyReportIncluded))
	require.NoError(t, st.UpdateEvidenceCustody(ctx, created.ID, domain.CustodyRetained))
	require.NoError(t, st.UpdateEvidenceCustody(ctx, created.ID, domain.CustodyPurged))
	got, err = st.GetTargetEvidence(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, domain.CustodyPurged, got.Custody)
	require.Empty(t, got.StorageRef, "purge erases storage reference")
	require.Empty(t, got.KeyVersion, "purge erases key reference")
	require.Equal(t, plainHash, got.PlaintextSHA256, "purge retains hash metadata")
	require.Equal(t, cipherHash, got.CiphertextSHA256)
	require.Error(t, st.UpdateEvidenceCustody(ctx, created.ID, domain.CustodyRetained), "purged is terminal")

	// Lab seeds are masked and never exempt by default.
	labSeed, err := st.CreateTargetEvidence(ctx, domain.TargetEvidence{
		EngagementID:     "eng-1",
		SecretClass:      domain.SecretClassLabSeed,
		Kind:             domain.EvidenceKindOther,
		PlaintextSHA256:  v4StoreHash('c'),
		CiphertextSHA256: v4StoreHash('d'),
		SizeBytes:        8,
		Exempt:           true,
		AccessPolicy:     "evidence_raw:read",
		CreatedAt:        now,
		UpdatedAt:        now,
	})
	require.NoError(t, err)
	require.Equal(t, domain.SecretClassLabSeed, labSeed.SecretClass)
	require.False(t, labSeed.Exempt)
	require.Equal(t, "masked", labSeed.AccessPolicy)

	// Evidence access audit round-trip and cascade.
	access := domain.EvidenceAccessLog{
		EvidenceID:  created.ID,
		Actor:       "operator-1",
		Action:      domain.EvidenceAccessPurge,
		RequestHash: strings.Repeat("9", 64),
		CreatedAt:   now,
	}
	require.NoError(t, st.RecordEvidenceAccess(ctx, access))
	logEntries, err := st.ListEvidenceAccessLog(ctx, created.ID)
	require.NoError(t, err)
	require.Len(t, logEntries, 1)
	require.Equal(t, "operator-1", logEntries[0].Actor)
	require.NotEmpty(t, logEntries[0].ID)

	require.NoError(t, st.DeleteEngagement(ctx, "eng-1"))
	_, err = st.GetTargetEvidence(ctx, created.ID)
	require.ErrorIs(t, err, ErrNotFound)
	logEntries, err = st.ListEvidenceAccessLog(ctx, created.ID)
	require.NoError(t, err)
	require.Empty(t, logEntries)
}

func TestTargetEvidenceKindVocabulary(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v4SeedEngagement(t, st, "eng-1")
	now := v4StoreTime()

	base := domain.TargetEvidence{
		EngagementID:     "eng-1",
		CaptureSource:    "rea_static",
		SecretClass:      domain.SecretClassTargetEvidence,
		Encoding:         "raw",
		PlaintextSHA256:  v4StoreHash('a'),
		CiphertextSHA256: v4StoreHash('b'),
		SizeBytes:        16,
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	// Legacy V2 finding-evidence kinds must be rejected by domain validation
	// with a canonical platform code, not a raw SQLite CHECK error.
	for _, legacy := range []domain.EvidenceKind{
		domain.EvidenceKindScreenshot, domain.EvidenceKindLog, domain.EvidenceKindHTTPRequest,
	} {
		ev := base
		ev.Kind = legacy
		_, err := st.CreateTargetEvidence(ctx, ev)
		require.Error(t, err, string(legacy))
		require.Equal(t, "target_evidence_missing", platform.Code(err), string(legacy))
	}
	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM target_evidence`).Scan(&count))
	require.Zero(t, count, "rejected kinds must not insert rows")

	v4Kinds := []domain.EvidenceKind{
		domain.EvidenceKindPrivateKey, domain.EvidenceKindSeedPhrase, domain.EvidenceKindKeystore,
		domain.EvidenceKindFlag, domain.EvidenceKindDBDump, domain.EvidenceKindSourceDump,
		domain.EvidenceKindEnvDump, domain.EvidenceKindSessionToken, domain.EvidenceKindAuthToken,
		domain.EvidenceKindPrivateMessage, domain.EvidenceKindUserData, domain.EvidenceKindCryptoBalance,
		domain.EvidenceKindTxProof, domain.EvidenceKindReceipt, domain.EvidenceKindLedgerState,
		domain.EvidenceKindOther,
	}
	for _, kind := range v4Kinds {
		ev := base
		ev.ID = "ev-kind-" + string(kind)
		ev.Kind = kind
		created, err := st.CreateTargetEvidence(ctx, ev)
		require.NoError(t, err, string(kind))
		require.Equal(t, kind, created.Kind)
	}
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM target_evidence`).Scan(&count))
	require.Equal(t, len(v4Kinds), count)
}

func TestTargetEvidenceRejectsNonCapturedInitialCustody(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v4SeedEngagement(t, st, "eng-1")
	now := v4StoreTime()

	base := domain.TargetEvidence{
		EngagementID:     "eng-1",
		SecretClass:      domain.SecretClassTargetEvidence,
		Kind:             domain.EvidenceKindPrivateKey,
		Encoding:         "raw",
		PlaintextSHA256:  v4StoreHash('a'),
		CiphertextSHA256: v4StoreHash('b'),
		SizeBytes:        16,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	for _, custody := range []domain.CustodyStatus{
		domain.CustodyPurged, domain.CustodyVerified, domain.CustodyReportIncluded, domain.CustodyRetained,
	} {
		ev := base
		ev.Custody = custody
		_, err := st.CreateTargetEvidence(ctx, ev)
		require.Error(t, err, string(custody))
		require.Equal(t, "target_evidence_purge_refused", platform.Code(err), string(custody))
	}
	withPurgedRefs := base
	withPurgedRefs.Custody = domain.CustodyPurged
	withPurgedRefs.StorageRef = "evidence/blobs/left"
	withPurgedRefs.KeyVersion = "key-v1"
	_, err := st.CreateTargetEvidence(ctx, withPurgedRefs)
	require.Error(t, err)
	require.Equal(t, "target_evidence_purge_refused", platform.Code(err))

	var count int
	require.NoError(t, st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM target_evidence`).Scan(&count))
	require.Zero(t, count)
}

func TestTargetEvidenceRejectsInvalidBindingAndHash(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	v4SeedEngagement(t, st, "eng-1")
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

	_, err := st.CreateTargetEvidence(ctx, domain.TargetEvidence{
		EngagementID:     "",
		SecretClass:      domain.SecretClassTargetEvidence,
		Kind:             domain.EvidenceKindPrivateKey,
		PlaintextSHA256:  v4StoreHash('a'),
		CiphertextSHA256: v4StoreHash('b'),
		CreatedAt:        now,
		UpdatedAt:        now,
	})
	require.Error(t, err)
	require.Equal(t, "target_evidence_scope_denied", platform.Code(err))

	_, err = st.CreateTargetEvidence(ctx, domain.TargetEvidence{
		EngagementID:     "eng-1",
		SecretClass:      domain.SecretClassTargetEvidence,
		Kind:             domain.EvidenceKindPrivateKey,
		PlaintextSHA256:  "sha256:abc",
		CiphertextSHA256: v4StoreHash('b'),
		CreatedAt:        now,
		UpdatedAt:        now,
	})
	require.Error(t, err)

	_, err = st.CreateTargetEvidence(ctx, domain.TargetEvidence{
		EngagementID:     "missing",
		SecretClass:      domain.SecretClassTargetEvidence,
		Kind:             domain.EvidenceKindPrivateKey,
		PlaintextSHA256:  v4StoreHash('a'),
		CiphertextSHA256: v4StoreHash('b'),
		CreatedAt:        now,
		UpdatedAt:        now,
	})
	require.Error(t, err, "engagement foreign key must reject unbound evidence")
}
