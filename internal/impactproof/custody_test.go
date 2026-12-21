package impactproof_test

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
)

func TestCustodyHashChainExemption(t *testing.T) {
	env := newApprovalEnv(t)
	const operatorSentinel = "OPERATOR_SECRET_SENTINEL_T8_CUSTODY"
	env.redactor.AddSecret(operatorSentinel)
	lab := env.seedLabProof()
	captureID := lab.finding.EvidenceID
	require.NotEmpty(t, captureID)

	// Capture created captured+sealed custody entries and a verifier exemption.
	entries, err := env.svc.ReadCustody(env.ctx, captureID)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	require.Equal(t, domain.EvidenceCustodyCaptured, entries[0].Action)
	require.Equal(t, domain.EvidenceCustodySealed, entries[1].Action)
	require.Equal(t, domain.GenesisCustodyHash, entries[0].HashPrev)
	require.Equal(t, entries[0].Hash, entries[1].HashPrev)
	require.NoError(t, env.svc.VerifyCustody(env.ctx, captureID))
	require.NoError(t, env.svc.VerifyCustodyExemptions(env.ctx, lab.proof.ID))

	// Verifier exemption exists; report exemption is missing and fails closed.
	require.NoError(t, env.svc.RequireEvidenceExemption(env.ctx, captureID, domain.EvidenceScopeVerifier))
	err = env.svc.RequireEvidenceExemption(env.ctx, captureID, domain.EvidenceScopeReport)
	require.ErrorIs(t, err, impactproof.ErrCustodyExemptionRequired)
	require.ErrorIs(t, err, evidence.ErrEvidenceScopeRequired)
	err = env.svc.RequireEvidenceExemption(env.ctx, captureID, domain.EvidenceScopePrompt)
	require.ErrorIs(t, err, impactproof.ErrCustodyExemptionRequired)

	// Grant report exemption -> passes; revoke -> fails closed immediately.
	ex, err := env.ev.GrantExemption(env.ctx, captureID, domain.EvidenceScopeReport, "operator", "test report access", env.now.Add(time.Hour))
	require.NoError(t, err)
	require.NoError(t, env.svc.RequireEvidenceExemption(env.ctx, captureID, domain.EvidenceScopeReport))
	require.NoError(t, env.ev.RevokeExemption(env.ctx, ex.ID, "operator", "test revoke"))
	err = env.svc.RequireEvidenceExemption(env.ctx, captureID, domain.EvidenceScopeReport)
	require.ErrorIs(t, err, impactproof.ErrCustodyExemptionRequired)

	// A capture with no requested exemption fails closed for raw/verifier/report.
	raw2 := sha256Bytes("pwnix-v5-t8-custody-no-exemption")
	noExemptCapture, err := env.ev.Capture(env.ctx, evidence.CaptureRequest{
		EngagementID: env.eng.ID, Class: domain.SecretClassTargetEvidence,
		Kind: domain.EvidenceKindPrivateKey, Format: string(domain.KeyFormatEVMPrivateKey),
		Chain: string(domain.ChainEVM), Address: env.from, Source: "test.config",
		SourceRef: "test/no-exemption", Data: raw2, ProvenanceJSON: json.RawMessage(`{"test":"custody"}`),
		CapturedBy: "operator", KeyFingerprint: strings.TrimPrefix(sha256Ref(raw2), "sha256:"),
	})
	require.NoError(t, err)
	for _, scope := range []string{domain.EvidenceScopeVerifier, domain.EvidenceScopeReport, domain.EvidenceScopeUI} {
		err = env.svc.RequireEvidenceExemption(env.ctx, noExemptCapture.ID, scope)
		require.ErrorIs(t, err, impactproof.ErrCustodyExemptionRequired, scope)
	}

	// Create server-known transfer and approval rows for metadata binding tests.
	require.NoError(t, env.st.ReserveCryptoTransfer(env.ctx, domain.CryptoAssetTransfer{
		ID: "tr_custody_test", PlanID: lab.plan.ID, ProofRunID: lab.proof.ID,
		EngagementID: env.eng.ID, Chain: domain.ChainEVM, Network: domain.NetworkLabLocal,
		FromAddress: env.from, ToAddress: env.to, AssetKind: domain.AssetNative,
		AssetIDsJSON: "[]", AmountAtomic: "1", Decimals: 18, FeeAmountAtomic: "0",
		Status: domain.TransferPlanned, IdempotencyKey: "idem-tr-custody-test",
		Attempt: 1, CreatedAt: env.now, UpdatedAt: env.now,
	}))
	custodyApproval, err := env.approvals.Request(env.ctx, approval.RequestInput{
		ID: "apr-custody-1", EngagementID: env.eng.ID,
		ApprovalKind: domain.ApprovalKindToolInvocation, InvocationHash: "hash-custody",
	})
	require.NoError(t, err)

	// Append a signed custody lifecycle entry linked to proof/transfer; raw
	// key values never enter metadata.
	err = env.svc.AppendCustodyEntry(env.ctx, lab.proof.ID, captureID, domain.EvidenceCustodySigned,
		"tr_custody_test", custodyApproval.ID, map[string]any{
			"proof_run_id":     lab.proof.ID,
			"engagement_id":    env.eng.ID,
			"capture_id":       captureID,
			"evidence_id":      captureID,
			"artifact_id":      entries[0].ArtifactID,
			"plan_id":          lab.plan.ID,
			"transfer_id":      "tr_custody_test",
			"approval_id":      custodyApproval.ID,
			"intent_hash":      lab.plan.IntentHash,
			"plan_hash":        lab.plan.PlanHash,
			"plaintext_sha256": lab.finding.RawSHA256,
			"signing_mode":     "test",
			"reason":           "owner_approved",
			"created_at":       env.now.Format(time.RFC3339Nano),
			"attempt":          1,
			"dry_run":          false,
		})
	require.NoError(t, err)
	entries, err = env.svc.ReadCustody(env.ctx, captureID)
	require.NoError(t, err)
	require.Len(t, entries, 3)
	require.Equal(t, domain.EvidenceCustodySigned, entries[2].Action)
	require.Equal(t, entries[1].Hash, entries[2].HashPrev)
	require.Contains(t, entries[2].MetadataJSON, lab.proof.ID)
	require.Contains(t, entries[2].MetadataJSON, "tr_custody_test")
	require.Contains(t, entries[2].MetadataJSON, lab.finding.RawSHA256)
	require.NotContains(t, entries[2].MetadataJSON, string(env.rawKey))
	require.NotContains(t, entries[2].MetadataJSON, hex.EncodeToString(env.rawKey))

	// Disallowed metadata fields/actions and raw/sensitive values under any key
	// fail closed without appending a custody entry.
	rawKeyHex := "0x" + hex.EncodeToString(env.rawKey)
	plainKeyHex := hex.EncodeToString(env.rawKey)
	wifP2PKH := "5" + strings.Repeat("Hn", 25)
	wifCompressed := "K" + strings.Repeat("L", 51)
	base64URLKey := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-abc"
	lowerBase36Key := "0abcdefghijklmnopqrstuvwxyz0123456789abcdef"
	lowerBase32Key := "abcdefghijklmnopqrstuvwxyz234567abcdefghijk"
	lowerBase64URLZeroKey := "0abcdefghijklmnopqrstuvwxyz_-0123456789abcd"
	for name, metadata := range map[string]map[string]any{
		"unknown key":                     {"note": "details"},
		"raw private key hex in id":       {"plan_id": rawKeyHex},
		"plain 64-hex key in intent hash": {"intent_hash": plainKeyHex},
		"plain 64-hex key in plan hash":   {"plan_hash": plainKeyHex},
		"raw private key 0x in hash":      {"intent_hash": rawKeyHex},
		"removed tx_hash field":           {"tx_hash": "0x" + strings.Repeat("ab", 32)},
		"removed signed_tx_sha field":     {"signed_tx_sha": strings.Repeat("cd", 32)},
		"WIF P2PKH in id":                 {"plan_id": wifP2PKH},
		"WIF compressed in reason":        {"reason": wifCompressed},
		"base64url key in id":             {"plan_id": base64URLKey},
		"lowercase base36 key in plan_id": {"plan_id": lowerBase36Key},
		"lowercase base32 key in reason":  {"reason": lowerBase32Key},
		"base64url zero key in plan_id":   {"plan_id": lowerBase64URLZeroKey},
		"lowercase key in signing_mode":   {"signing_mode": lowerBase36Key},
		"freeform reason rejected":        {"reason": "freeform_reason"},
		"seed phrase in token":            {"signing_mode": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
		"operator sentinel in reason":     {"reason": operatorSentinel},
		"raw capture bytes in id":         {"plan_id": string(env.rawKey)},
		"private key pem":                 {"reason": "-----BEGIN PRIVATE KEY-----"},
		"unknown plan_id rejected":        {"plan_id": "plan_00000000-0000-0000-0000-000000000000"},
		"unknown transfer_id rejected":    {"transfer_id": "tr_00000000-0000-0000-0000-000000000000"},
		"unknown approval_id rejected":    {"approval_id": "apr_00000000-0000-0000-0000-000000000000"},
	} {
		t.Run("reject "+name, func(t *testing.T) {
			err := env.svc.AppendCustodyEntry(env.ctx, lab.proof.ID, captureID, domain.EvidenceCustodyRetained,
				"", "", metadata)
			require.ErrorIs(t, err, impactproof.ErrCustodyInvalid)
		})
	}
	err = env.svc.AppendCustodyEntry(env.ctx, lab.proof.ID, captureID, domain.EvidenceCustodyRetained,
		"", "", map[string]any{"private_key": "sentinel"})
	require.ErrorIs(t, err, impactproof.ErrCustodyInvalid)
	err = env.svc.AppendCustodyEntry(env.ctx, lab.proof.ID, captureID, domain.EvidenceCustodyAction("not_a_custody_action"),
		"", "", nil)
	require.ErrorIs(t, err, impactproof.ErrCustodyInvalid)
	afterRejected, err := env.svc.ReadCustody(env.ctx, captureID)
	require.NoError(t, err)
	require.Len(t, afterRejected, 3, "rejected metadata must not append custody entries")

	// crypto_custody_updated audit event uses IDs/hashes only.
	evs := requireEventKind(t, env.st, "crypto_custody_updated")
	foundCustody := false
	for _, ev := range evs {
		if strings.Contains(ev.PayloadJSON, captureID) {
			require.NotContains(t, ev.PayloadJSON, string(env.rawKey))
			require.NotContains(t, ev.PayloadJSON, hex.EncodeToString(env.rawKey))
			if strings.Contains(ev.PayloadJSON, `"signed"`) {
				foundCustody = true
				require.Contains(t, ev.PayloadJSON, "custody_hash")
			}
		}
	}
	require.True(t, foundCustody, "expected crypto_custody_updated event for signed custody entry")

	// Tampering with any custody link breaks verification fail-closed.
	_, err = env.st.DB().ExecContext(env.ctx, `UPDATE evidence_custody_entries SET hash=? WHERE id=?`,
		strings.Repeat("f", 64), entries[1].ID)
	require.NoError(t, err)
	err = env.svc.VerifyCustody(env.ctx, captureID)
	require.ErrorIs(t, err, impactproof.ErrCustodyInvalid)
	_, err = env.svc.ReadCustody(env.ctx, captureID)
	require.ErrorIs(t, err, impactproof.ErrCustodyInvalid)
}

func TestCustodyExemptionsFailClosed(t *testing.T) {
	seed := func(t *testing.T) (*approvalEnv, *labSetup) {
		t.Helper()
		env := newApprovalEnv(t)
		lab := env.seedLabProof()
		require.NoError(t, env.svc.VerifyCustodyExemptions(env.ctx, lab.proof.ID))
		return env, lab
	}

	t.Run("missing key finding rejected", func(t *testing.T) {
		env, lab := seed(t)
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.KeyFindingID = ""
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		err = env.svc.VerifyCustodyExemptions(env.ctx, lab.proof.ID)
		require.ErrorIs(t, err, impactproof.ErrCustodyInvalid)
	})

	t.Run("dangling key finding rejected", func(t *testing.T) {
		env, lab := seed(t)
		proof, err := env.st.GetCryptoProofRun(env.ctx, lab.proof.ID)
		require.NoError(t, err)
		proof.KeyFindingID = "find_does_not_exist"
		proof.UpdatedAt = env.now
		require.NoError(t, env.st.UpdateCryptoProofRun(env.ctx, *proof))
		err = env.svc.VerifyCustodyExemptions(env.ctx, lab.proof.ID)
		require.ErrorIs(t, err, impactproof.ErrCustodyInvalid)
	})

	t.Run("empty finding evidence linkage rejected", func(t *testing.T) {
		env, lab := seed(t)
		_, err := env.st.DB().ExecContext(env.ctx,
			`UPDATE crypto_wallet_findings SET evidence_id=NULL WHERE id=?`, lab.finding.ID)
		require.NoError(t, err)
		err = env.svc.VerifyCustodyExemptions(env.ctx, lab.proof.ID)
		require.ErrorIs(t, err, impactproof.ErrCustodyInvalid)
	})

	t.Run("wrong engagement finding rejected", func(t *testing.T) {
		env, lab := seed(t)
		require.NoError(t, env.st.CreateEngagement(env.ctx, domain.Engagement{
			ID: "other-custody-eng", Name: "other", Client: "owner", ContractRef: "c",
			AuthorizedBy: "owner", Status: domain.EngagementActive,
			ValidFrom: env.now.Add(-time.Hour), ValidTo: env.now.Add(time.Hour),
			CreatedAt: env.now, UpdatedAt: env.now,
		}))
		_, err := env.st.DB().ExecContext(env.ctx,
			`UPDATE crypto_wallet_findings SET engagement_id=? WHERE id=?`, "other-custody-eng", lab.finding.ID)
		require.NoError(t, err)
		err = env.svc.VerifyCustodyExemptions(env.ctx, lab.proof.ID)
		require.ErrorIs(t, err, impactproof.ErrCustodyInvalid)
	})

	t.Run("db error rejected", func(t *testing.T) {
		env, lab := seed(t)
		_, err := env.st.DB().ExecContext(env.ctx, `DROP TABLE crypto_wallet_findings`)
		require.NoError(t, err)
		err = env.svc.VerifyCustodyExemptions(env.ctx, lab.proof.ID)
		require.ErrorIs(t, err, impactproof.ErrCustodyInvalid)
	})
}
