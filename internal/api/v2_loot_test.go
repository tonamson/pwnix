package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/domain"
	"rtresearch/internal/vault"
)

func TestLootAPIRawDBSecretScanAndCrossEngagement(t *testing.T) {
	env := newV2TestEnv(t)
	engID := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileAPTInternal, domain.EnvironmentLab)
	otherEng := seedV2APIEngagement(t, env.st, *env.now, domain.EngagementProfileWeb, domain.EnvironmentProduction)
	const secretOne = "RawScanSecretOne!999"
	const secretTwo = "RawScanSecretTwo!888"

	resp, data := env.do(http.MethodPost, "/api/v1/loot", map[string]any{
		"engagement_id": engID,
		"kind":          "config",
		"title":         "config with " + secretOne,
		"metadata_json": map[string]any{"value": secretOne, "password": "password=supersecret"},
		"secret":        secretOne,
		"secret_kind":   "password",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secretOne)
	require.NotContains(t, string(data), "supersecret")
	item := decodeObject(t, data)
	id := item["id"].(string)
	require.Equal(t, "****", item["secret_masked"])
	require.Equal(t, true, item["has_secret"])
	requireNotContainsAnySecrets := func() {
		requireNoPlaintextInDB(t, env.dbPath, secretOne, secretTwo)
		stored, err := env.st.GetLootItem(env.ctx, id)
		require.NoError(t, err)
		require.NotContains(t, string(stored.SecretEncrypted), secretOne)
		require.NotContains(t, string(stored.SecretEncrypted), secretTwo)
		require.NotContains(t, stored.Title, secretOne)
		require.NotContains(t, stored.MetadataJSON, secretOne)
		for _, ev := range eventsOfKind(t, env.st, lootAuditAdded) {
			require.NotContains(t, ev.PayloadJSON, secretOne)
		}
		for _, ev := range eventsOfKind(t, env.st, lootAuditUpdated) {
			require.NotContains(t, ev.PayloadJSON, secretOne)
			require.NotContains(t, ev.PayloadJSON, secretTwo)
		}
	}
	requireNotContainsAnySecrets()

	resp, data = env.do(http.MethodGet, "/api/v1/loot?engagement_id="+engID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secretOne)
	var list struct {
		Data []vault.MaskedLootItem `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &list))
	require.Len(t, list.Data, 1)
	require.True(t, list.Data[0].HasSecret)
	require.Equal(t, "****", list.Data[0].SecretMasked)
	require.NotContains(t, list.Data[0].Title, secretOne)
	require.NotContains(t, list.Data[0].MetadataJSON, secretOne)

	// Replace secret and ensure old/new plaintext never appears in storage/api/events.
	resp, data = env.do(http.MethodPut, "/api/v1/loot/"+id, map[string]any{
		"title": "replaced", "metadata_json": map[string]any{"value": secretTwo},
		"secret": secretTwo, "secret_kind": "password",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.NotContains(t, string(data), secretOne)
	require.NotContains(t, string(data), secretTwo)
	require.Equal(t, "****", decodeObject(t, data)["secret_masked"])
	requireNotContainsAnySecrets()

	// Cross-engagement update returns 404 without modifying data or appending events.
	before, err := env.st.GetLootItem(env.ctx, id)
	require.NoError(t, err)
	eventsBefore := len(eventsOfKind(t, env.st, lootAuditUpdated))
	resp, data = env.do(http.MethodPut, "/api/v1/loot/"+id+"?engagement_id="+otherEng, map[string]any{"title": "stolen"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	resp, data = env.do(http.MethodPut, "/api/v1/loot/"+id, map[string]any{"engagement_id": otherEng, "title": "stolen"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
	after, err := env.st.GetLootItem(env.ctx, id)
	require.NoError(t, err)
	require.Equal(t, before.Title, after.Title)
	require.Equal(t, before.MetadataJSON, after.MetadataJSON)
	require.Equal(t, eventsBefore, len(eventsOfKind(t, env.st, lootAuditUpdated)))

	// Clearing the secret is allowed with empty secret and must also clear
	// secret_kind in both the response and the stored row.
	resp, data = env.do(http.MethodPut, "/api/v1/loot/"+id, map[string]any{"secret": ""})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	cleared := decodeObject(t, data)
	require.Equal(t, false, cleared["has_secret"])
	require.Equal(t, "", cleared["secret_masked"])
	require.Equal(t, "", cleared["secret_kind"])
	storedCleared, err := env.st.GetLootItem(env.ctx, id)
	require.NoError(t, err)
	require.Empty(t, storedCleared.SecretEncrypted)
	require.Equal(t, "", storedCleared.SecretKind)
	resp, data = env.do(http.MethodGet, "/api/v1/loot?engagement_id="+engID, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var clearedList struct {
		Data []vault.MaskedLootItem `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &clearedList))
	require.Len(t, clearedList.Data, 1)
	require.False(t, clearedList.Data[0].HasSecret)
	require.Equal(t, "", clearedList.Data[0].SecretKind)

	// Validation and list errors.
	resp, _ = env.do(http.MethodGet, "/api/v1/loot", nil)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = env.do(http.MethodGet, "/api/v1/loot?engagement_id=missing", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = env.do(http.MethodPut, "/api/v1/loot/missing", map[string]any{"title": "x"})
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = env.do(http.MethodPost, "/api/v1/loot", map[string]any{
		"engagement_id": engID, "kind": "file", "title": "bad json", "metadata_json": "not-json",
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.NoError(t, env.st.VerifyEventChain(env.ctx))
}
