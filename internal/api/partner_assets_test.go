package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func seedPartnerAssetOperation(t *testing.T, env *cryptoAPIEnv) string {
	t.Helper()
	now := env.now
	require.NoError(t, env.st.UpsertPartnerEngagement(env.ctx, domain.PartnerEngagement{
		EngagementID: env.engRow.ID, PartnerName: "AssetPartner", TargetKind: domain.TargetKindHoneypot,
		BlueTeamTelemetry: "not_available", AuthorizationRecordArtifactID: "art-auth",
		EgressMode: domain.PartnerEgressTorOnly, SourceMaxTotalBytes: 8 << 20,
		SourceChunkBytes: 1 << 20, SourceMaxFiles: 100, RetentionDays: 30,
		FlagFingerprintSalt: bytes.Repeat([]byte{0x66}, 32), CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, env.st.UpsertPartnerOperation(env.ctx, domain.PartnerOperation{
		ID: "op-asset", EngagementID: env.engRow.ID, RunID: "run-partner-asset", NodeID: "node-1",
		Kind: "impact", Plane: "tor", Status: "running", CreatedAt: now, UpdatedAt: now,
	}))
	raw := []byte(env.rawKey)
	sum := sha256.Sum256(raw)
	fp := hex.EncodeToString(bytes.Repeat([]byte{0xcd}, 16))
	require.NoError(t, env.st.CreatePartnerFlag(env.ctx, domain.FlagRecord{
		ID: "flag-asset", EngagementID: env.engRow.ID, OperationID: "op-asset", CollectionID: "coll-asset",
		Label: "key.pem", Path: "keys/key.pem", Filename: "key.pem",
		Format: "pem_private_key", SizeBytes: int64(len(raw)), SHA256: hex.EncodeToString(sum[:]),
		WalletAddress: cryptoAPIFromAddress, Chain: "ethereum", KeyType: "pem",
		Fingerprint: fp, RawValue: string(raw), RawEncoding: "utf8", Captured: true,
		StorageRef: "vault-asset", ProvenanceJSON: "{}", CapturedAt: now, CreatedAt: now,
	}))
	return cryptoAPIToAddress
}

func TestPartnerAssetApprovalAndTransfers(t *testing.T) {
	env := newCryptoAPIServer(t)
	destAddr := seedPartnerAssetOperation(t, env)

	resp, data := env.do(http.MethodPost, "/api/v1/partner/operations/op-asset/asset-approval", map[string]any{
		"flag_id": "flag-asset", "chain": "evm", "custody_address": destAddr,
		"amount": "not-allowed-with-sweep", "sweep": true,
	})
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, string(data))

	resp, data = env.do(http.MethodPost, "/api/v1/partner/operations/op-asset/asset-approval", map[string]any{
		"flag_id": "flag-asset", "chain": "evm", "custody_address": destAddr, "dry_run": true,
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	var created map[string]any
	require.NoError(t, json.Unmarshal(data, &created))
	require.NotEmpty(t, created["intent_hash"])
	require.NotEmpty(t, created["plan_hash"])
	require.NotEmpty(t, created["proof_run_id"])
	ids, ok := created["approval_ids"].(map[string]any)
	require.True(t, ok)
	require.NotEmpty(t, ids["tool_invocation"])
	hashes, ok := created["approval_hashes"].(map[string]any)
	require.True(t, ok)
	require.NotEmpty(t, hashes["tool_invocation"])
	require.Equal(t, false, created["mainnet"])
	require.Equal(t, "op-asset", created["operation_id"])
	proofID := created["proof_run_id"].(string)

	// Wrong custody address fails closed without creating a second proof.
	resp, data = env.do(http.MethodPost, "/api/v1/partner/operations/op-asset/asset-approval", map[string]any{
		"flag_id": "flag-asset", "chain": "evm", "custody_address": cryptoAPISecondTo,
	})
	require.Equal(t, http.StatusConflict, resp.StatusCode, string(data))
	require.Equal(t, "crypto_destination_mismatch", errorCode(t, data))

	resp, data = env.do(http.MethodGet, "/api/v1/partner/operations/op-asset/asset-transfers", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var listed struct {
		OperationID string           `json:"operation_id"`
		Proofs      []map[string]any `json:"proofs"`
		Transfers   []map[string]any `json:"transfers"`
	}
	require.NoError(t, json.Unmarshal(data, &listed))
	require.Equal(t, "op-asset", listed.OperationID)
	require.Len(t, listed.Proofs, 1)
	require.Equal(t, proofID, listed.Proofs[0]["proof_run_id"])
	require.Len(t, listed.Transfers, 1)
	require.Equal(t, proofID, listed.Transfers[0]["proof_run_id"])
	require.NotEmpty(t, listed.Transfers[0]["transfer_id"])
	require.NotEmpty(t, listed.Transfers[0]["status"])

	// Unknown operation and unknown flag fail closed.
	resp, _ = env.do(http.MethodGet, "/api/v1/partner/operations/missing/asset-transfers", nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, data = env.do(http.MethodPost, "/api/v1/partner/operations/op-asset/asset-approval", map[string]any{
		"flag_id": "missing-flag", "chain": "evm", "custody_address": destAddr,
	})
	require.Equal(t, http.StatusNotFound, resp.StatusCode, string(data))
}

func TestPartnerAssetAPIUnavailable(t *testing.T) {
	env := newPartnerAPITestEnv(t)
	resp, _ := doJSON(t, http.MethodPost, env.ts.URL+"/api/v1/partner/operations/op-1/asset-approval", env.token, map[string]any{
		"flag_id": "f", "chain": "evm", "custody_address": cryptoAPIToAddress,
	})
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, env.ts.URL+"/api/v1/partner/operations/op-1/asset-transfers", env.token, nil)
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}
