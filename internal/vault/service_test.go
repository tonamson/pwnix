package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

func newVaultHarness(t *testing.T) (*store.Store, *secrets.Sealer, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.db")
	st, err := store.Open(context.Background(), path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	return st, sealer, path
}

func seedVaultEngagement(t *testing.T, st *store.Store) string {
	t.Helper()
	now := time.Now().UTC()
	id := "eng-" + uuid.NewString()
	require.NoError(t, st.CreateEngagement(context.Background(), domain.Engagement{
		ID: id, Name: "vault-test", Status: domain.EngagementActive,
		ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now,
	}))
	return id
}

// assertNoPlaintextOnDisk checks the main database file and its WAL sidecar.
func assertNoPlaintextOnDisk(t *testing.T, dbPath, plaintext string) {
	t.Helper()
	for _, path := range []string{dbPath, dbPath + "-wal"} {
		raw, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		require.NoError(t, err)
		require.NotContains(t, string(raw), plaintext, "plaintext leaked into %s", path)
	}
}

func TestCredentialEncryptedAtRestAndMasked(t *testing.T) {
	ctx := context.Background()
	st, sealer, dbPath := newVaultHarness(t)
	engID := seedVaultEngagement(t, st)
	otherEng := seedVaultEngagement(t, st)
	svc := &Service{Store: st, Sealer: sealer}

	cred, err := svc.AddCredential(ctx, AddCredentialInput{
		EngagementID: engID, Kind: domain.CredentialPassword, Principal: "Administrator", Domain: "CORP",
		Secret: []byte("Sup3rSecret!"), MetadataJSON: `{"source":"lab"}`,
	})
	require.NoError(t, err)
	require.NotEmpty(t, cred.ID)
	require.NotContains(t, string(cred.SecretEncrypted), "Sup3rSecret!")
	assertNoPlaintextOnDisk(t, dbPath, "Sup3rSecret!")

	got, err := svc.Resolve(ctx, cred.ID, engID)
	require.NoError(t, err)
	require.Equal(t, []byte("Sup3rSecret!"), got)

	_, err = svc.Resolve(ctx, cred.ID, otherEng)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	_, err = svc.Resolve(ctx, "missing", engID)
	require.ErrorIs(t, err, ErrCredentialUnavailable)

	masked, err := svc.ListMasked(ctx, engID)
	require.NoError(t, err)
	require.Len(t, masked, 1)
	require.Equal(t, "****", masked[0].SecretMasked)
	require.True(t, masked[0].HasSecret)
	require.Equal(t, domain.CredentialPassword, masked[0].Kind)
	require.Equal(t, "Administrator", masked[0].Principal)
	require.Equal(t, `{"source":"lab"}`, masked[0].MetadataJSON)

	raw, err := json.Marshal(masked)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "Sup3rSecret!")

	other, err := svc.ListMasked(ctx, otherEng)
	require.NoError(t, err)
	require.NotNil(t, other)
	require.Empty(t, other)

	require.NoError(t, svc.Revoke(ctx, cred.ID))
	_, err = svc.Resolve(ctx, cred.ID, engID)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
}

func TestResolveRejectsExpiredRevokedAndTampered(t *testing.T) {
	ctx := context.Background()
	st, sealer, _ := newVaultHarness(t)
	engID := seedVaultEngagement(t, st)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	svc := &Service{Store: st, Sealer: sealer, Now: func() time.Time { return now }}

	add := func(validUntil time.Time) *domain.Credential {
		t.Helper()
		cred, err := svc.AddCredential(ctx, AddCredentialInput{
			EngagementID: engID, Kind: domain.CredentialAPIToken,
			Secret: []byte("token-value"), ValidUntil: validUntil,
		})
		require.NoError(t, err)
		return cred
	}

	// No expiry and future expiry both resolve.
	noExpiry := add(time.Time{})
	_, err := svc.Resolve(ctx, noExpiry.ID, engID)
	require.NoError(t, err)
	future := add(now.Add(time.Minute))
	_, err = svc.Resolve(ctx, future.ID, engID)
	require.NoError(t, err)

	// Past valid_until fails closed.
	expired := add(now.Add(-time.Minute))
	_, err = svc.Resolve(ctx, expired.ID, engID)
	require.ErrorIs(t, err, ErrCredentialUnavailable)

	// Explicit expired/revoked status fails closed.
	require.NoError(t, st.UpdateCredentialStatus(ctx, future.ID, domain.CredentialStatusExpired, now))
	_, err = svc.Resolve(ctx, future.ID, engID)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	require.NoError(t, svc.Revoke(ctx, noExpiry.ID))
	_, err = svc.Resolve(ctx, noExpiry.ID, engID)
	require.ErrorIs(t, err, ErrCredentialUnavailable)

	// Tampered ciphertext fails closed.
	tampered := domain.Credential{
		ID: "cred-tampered", EngagementID: engID, Kind: domain.CredentialPassword,
		SecretEncrypted: []byte("not-a-sealed-value"), Status: domain.CredentialStatusActive,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateCredential(ctx, tampered))
	_, err = svc.Resolve(ctx, tampered.ID, engID)
	require.ErrorIs(t, err, ErrCredentialUnavailable)

	// Missing dependencies fail closed.
	_, err = (&Service{Store: st}).Resolve(ctx, noExpiry.ID, engID)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
	_, err = (&Service{Sealer: sealer}).Resolve(ctx, noExpiry.ID, engID)
	require.ErrorIs(t, err, ErrCredentialUnavailable)
}

func TestRecordUse(t *testing.T) {
	ctx := context.Background()
	st, sealer, _ := newVaultHarness(t)
	engID := seedVaultEngagement(t, st)
	otherEng := seedVaultEngagement(t, st)
	now := time.Date(2026, 12, 18, 13, 0, 0, 0, time.UTC)
	svc := &Service{Store: st, Sealer: sealer, Now: func() time.Time { return now }}

	cred, err := svc.AddCredential(ctx, AddCredentialInput{
		EngagementID: engID, Kind: domain.CredentialNTLMHash, Secret: []byte("hash"),
	})
	require.NoError(t, err)

	// Engagement is derived from the credential when omitted; ID/UsedAt default.
	require.NoError(t, svc.RecordUse(ctx, domain.SecretUse{CredentialID: cred.ID, Purpose: "lateral"}))
	uses, err := st.ListSecretUses(ctx, cred.ID)
	require.NoError(t, err)
	require.Len(t, uses, 1)
	require.NotEmpty(t, uses[0].ID)
	require.Equal(t, engID, uses[0].EngagementID)
	require.Equal(t, "lateral", uses[0].Purpose)
	require.True(t, now.Equal(uses[0].UsedAt))

	// Explicit mismatch is rejected by the store.
	err = svc.RecordUse(ctx, domain.SecretUse{CredentialID: cred.ID, EngagementID: otherEng})
	require.ErrorIs(t, err, store.ErrConflict)
	// Unknown credential is not found.
	err = svc.RecordUse(ctx, domain.SecretUse{CredentialID: "missing", EngagementID: engID})
	require.ErrorIs(t, err, store.ErrNotFound)
}

func TestLootRedactionMaskingAndUpdate(t *testing.T) {
	ctx := context.Background()
	st, sealer, dbPath := newVaultHarness(t)
	engID := seedVaultEngagement(t, st)
	svc := &Service{Store: st, Sealer: sealer}

	secret := "Sup3rSecret!"
	item, err := svc.AddLootItem(ctx, AddLootInput{
		EngagementID: engID, Kind: "file", Title: "dump containing " + secret,
		MetadataJSON: `{"password":"` + secret + `","note":"ok"}`,
		SecretKind:   "ntlm_hash", Secret: []byte(secret),
	})
	require.NoError(t, err)
	require.NotEmpty(t, item.ID)
	require.NotContains(t, item.Title, secret)
	require.NotContains(t, item.MetadataJSON, secret)
	require.True(t, item.HasSecret)
	require.Equal(t, "****", item.SecretMasked)
	assertNoPlaintextOnDisk(t, dbPath, secret)

	// Persisted copy is already redacted; only ciphertext is stored.
	persisted, err := st.GetLootItem(ctx, item.ID)
	require.NoError(t, err)
	require.NotContains(t, persisted.Title, secret)
	require.NotContains(t, persisted.MetadataJSON, secret)
	require.NotEmpty(t, persisted.SecretEncrypted)
	require.NotEqual(t, []byte(secret), persisted.SecretEncrypted)

	masked, err := svc.ListLootMasked(ctx, engID)
	require.NoError(t, err)
	require.Len(t, masked, 1)
	require.NotContains(t, masked[0].Title, secret)
	require.NotContains(t, masked[0].MetadataJSON, secret)
	require.Equal(t, "****", masked[0].SecretMasked)
	require.True(t, masked[0].HasSecret)
	raw, err := json.Marshal(masked)
	require.NoError(t, err)
	require.NotContains(t, string(raw), secret)

	// Update redacts new title/metadata using both the old and the new secret.
	newSecret := "N3wSecret!"
	updated, err := svc.UpdateLootItem(ctx, UpdateLootInput{
		ID: item.ID, Title: "now " + newSecret, MetadataJSON: `{"token":"` + newSecret + `"}`,
		Secret: []byte(newSecret),
	})
	require.NoError(t, err)
	require.NotContains(t, updated.Title, newSecret)
	require.NotContains(t, updated.MetadataJSON, newSecret)
	require.True(t, updated.HasSecret)
	assertNoPlaintextOnDisk(t, dbPath, newSecret)
	assertNoPlaintextOnDisk(t, dbPath, secret)

	// Clearing the secret removes it.
	cleared, err := svc.UpdateLootItem(ctx, UpdateLootInput{ID: item.ID, Secret: []byte{}})
	require.NoError(t, err)
	require.False(t, cleared.HasSecret)
	require.Empty(t, cleared.SecretMasked)

	_, err = svc.UpdateLootItem(ctx, UpdateLootInput{ID: "missing"})
	require.ErrorIs(t, err, ErrLootNotFound)

	// Loot without a secret stays unmasked.
	bare, err := svc.AddLootItem(ctx, AddLootInput{EngagementID: engID, Kind: "note", Title: "observed host"})
	require.NoError(t, err)
	require.False(t, bare.HasSecret)
	require.Empty(t, bare.SecretMasked)
	require.Equal(t, "{}", bare.MetadataJSON)
}

func TestCredentialValidationAndRedactorIsolation(t *testing.T) {
	ctx := context.Background()
	st, sealer, _ := newVaultHarness(t)
	engID := seedVaultEngagement(t, st)
	shared := NewRedactor()
	svc := &Service{Store: st, Sealer: sealer, Redactor: shared}

	_, err := svc.AddCredential(ctx, AddCredentialInput{EngagementID: engID, Kind: domain.CredentialPassword})
	require.Error(t, err) // empty secret
	_, err = svc.AddCredential(ctx, AddCredentialInput{EngagementID: engID, Kind: "bogus", Secret: []byte("x")})
	require.Error(t, err)
	_, err = svc.AddCredential(ctx, AddCredentialInput{EngagementID: engID, Kind: domain.CredentialPassword, Secret: []byte("x"), MetadataJSON: `[]`})
	require.Error(t, err)
	_, err = (&Service{Store: st}).AddCredential(ctx, AddCredentialInput{EngagementID: engID, Kind: domain.CredentialPassword, Secret: []byte("x")})
	require.Error(t, err)

	// Per-request secrets are added to a clone, never to the caller's redactor.
	lootSecret := "per-request-secret"
	_, err = svc.AddLootItem(ctx, AddLootInput{EngagementID: engID, Kind: "note", Title: "t " + lootSecret, Secret: []byte(lootSecret)})
	require.NoError(t, err)
	require.Equal(t, lootSecret, shared.RedactString(lootSecret))
}
