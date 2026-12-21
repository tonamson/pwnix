package vault

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

func TestBuildRedactorLoadsActiveCredentialAndLootSecrets(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "vault.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(make([]byte, 32))
	require.NoError(t, err)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	require.NoError(t, st.CreateEngagement(ctx, domain.Engagement{ID: "eng-v", Name: "V", Status: domain.EngagementActive, ValidFrom: now.Add(-time.Hour), ValidTo: now.Add(time.Hour), CreatedAt: now, UpdatedAt: now}))
	svc := &Service{Store: st, Sealer: sealer, Now: func() time.Time { return now }}
	cred, err := svc.AddCredential(ctx, AddCredentialInput{EngagementID: "eng-v", Kind: domain.CredentialPassword, Principal: "alice", Secret: []byte("CredSecret!42")})
	require.NoError(t, err)
	_, err = svc.AddLootItem(ctx, AddLootInput{EngagementID: "eng-v", Kind: "file", Title: "loot", SecretKind: "api_token", Secret: []byte("LootSecret!99")})
	require.NoError(t, err)
	// Revoked credential must not enter the redactor.
	revCred, err := svc.AddCredential(ctx, AddCredentialInput{EngagementID: "eng-v", Kind: domain.CredentialPassword, Principal: "bob", Secret: []byte("RevokedSecret!77")})
	require.NoError(t, err)
	require.NoError(t, svc.Revoke(ctx, revCred.ID))
	r, err := BuildRedactor(ctx, st, sealer)
	require.NoError(t, err)
	text := "CredSecret!42 LootSecret!99 RevokedSecret!77"
	out := r.RedactString(text)
	require.NotContains(t, out, "CredSecret!42")
	require.NotContains(t, out, "LootSecret!99")
	require.Contains(t, r.RedactString("CredSecret!42"), RedactionMarker)
	require.Contains(t, out, "RevokedSecret!77")
	// Missing deps fail closed.
	_, err = BuildRedactor(ctx, nil, sealer)
	require.Error(t, err)
	_, err = BuildRedactor(ctx, st, nil)
	require.Error(t, err)
	_ = cred
}
