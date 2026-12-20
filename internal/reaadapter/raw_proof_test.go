package reaadapter

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

func TestImportEvidenceRawProofSideChannelAndSanitizedSummary(t *testing.T) {
	pem := "-----BEGIN PRIVATE KEY-----\nMIIErawProofSideChannelSentinel\n-----END PRIVATE KEY-----\n"
	raw := []byte(fmt.Sprintf(`{
		"authorization": "Basic opaqueAuthorizationSentinel",
		"passcode": "opaquePasscodeSentinel",
		"masterkey": "opaqueMasterKeySentinel",
		"keymaterial": "opaqueKeyMaterialSentinel",
		"facts": [
			{"id":"f-1","kind":"private_key","summary":"pem","value":%q,"evidence_id":"rea-1"},
			{"id":"f-2","kind":"auth_token","summary":"token","value":"Bearer opaqueBearerSentinel123456","evidence_id":"rea-2"},
			{"id":"f-3","kind":"credential","summary":"opaque credential","value":"opaqueCredentialSentinel","evidence_id":"rea-3"}
		],
		"evidence_ids": ["rea-1","rea-2","rea-3"],
		"limitations": ["summary detail"]
	}`, pem))
	result, err := ImportEvidence(raw, ImportOptions{AnalysisID: "an-raw-side", Command: "inspect-artifact", TargetKind: "mobile_android"})
	require.NoError(t, err)
	require.NotEmpty(t, result.RawProofs)
	values := make(map[string]RawProof)
	for _, rp := range result.RawProofs {
		require.True(t, rp.RedactedInSummary)
		require.Equal(t, string(domainSecretClassTargetEvidence), rp.SecretClass)
		require.NotEmpty(t, rp.Source)
		require.NotEmpty(t, rp.Kind)
		values[rp.Value] = rp
	}
	for _, want := range []string{
		pem, "Bearer opaqueBearerSentinel123456", "opaqueCredentialSentinel",
		"Basic opaqueAuthorizationSentinel", "opaquePasscodeSentinel",
		"opaqueMasterKeySentinel", "opaqueKeyMaterialSentinel",
	} {
		_, ok := values[want]
		require.True(t, ok, "missing raw proof %q in %+v", want, result.RawProofs)
	}
	require.Equal(t, string(domainEvidenceKindPrivateKey), values[pem].Kind)
	require.Equal(t, string(domainEvidenceKindAuthToken), values["Bearer opaqueBearerSentinel123456"].Kind)

	sanitized := string(result.EvidenceJSON)
	factsJSON, _ := json.Marshal(result.Facts)
	for _, secret := range []string{
		"MIIErawProofSideChannelSentinel", "opaqueBearerSentinel123456",
		"opaqueCredentialSentinel", "opaqueAuthorizationSentinel",
		"opaquePasscodeSentinel", "opaqueMasterKeySentinel", "opaqueKeyMaterialSentinel",
	} {
		require.NotContains(t, sanitized, secret)
		require.NotContains(t, string(factsJSON), secret)
	}
	require.Contains(t, sanitized, "[REDACTED]")
	require.GreaterOrEqual(t, result.Redactions, 4)
}

func TestImportEvidenceRawProofBoundsAndDedupe(t *testing.T) {
	repeated := make([]map[string]any, 0, 300)
	for i := 0; i < 300; i++ {
		repeated = append(repeated, map[string]any{
			"id": fmt.Sprintf("f-%d", i), "kind": "token", "value": "same-duplicate-token-sentinel",
		})
	}
	raw, err := json.Marshal(map[string]any{"facts": repeated})
	require.NoError(t, err)
	result, err := ImportEvidence(raw, ImportOptions{AnalysisID: "an-dedupe"})
	require.NoError(t, err)
	require.Len(t, result.RawProofs, 1)

	distinct := make([]map[string]any, 0, 257)
	for i := 0; i < 257; i++ {
		distinct = append(distinct, map[string]any{
			"id": fmt.Sprintf("d-%d", i), "kind": "token", "value": fmt.Sprintf("distinct-opaque-token-%03d", i),
		})
	}
	rawDistinct, err := json.Marshal(map[string]any{"facts": distinct})
	require.NoError(t, err)
	_, err = ImportEvidence(rawDistinct, ImportOptions{AnalysisID: "an-limit"})
	require.Error(t, err)
	require.Equal(t, platform.CodeREAEvidenceTooLarge, platform.Code(err))
}

func TestImportEvidenceSuffixedSensitiveKeys(t *testing.T) {
	raw := []byte(`{
		"userSigningKey": "opaqueUserSigningKeySentinel",
		"userRecoveryPhrase": "opaqueUserRecoveryPhraseSentinel",
		"userKeystore": "opaqueUserKeystoreSentinel",
		"userPasscode": "opaqueUserPasscodeSentinel",
		"userMasterKey": "opaqueUserMasterKeySentinel",
		"userKeyMaterial": "opaqueUserKeyMaterialSentinel",
		"facts": [{"id":"f-1","kind":"permission","summary":"uses INTERNET","evidence_id":"rea-1"}],
		"evidence_ids": ["rea-1"]
	}`)
	result, err := ImportEvidence(raw, ImportOptions{AnalysisID: "an-suffixed-keys"})
	require.NoError(t, err)
	values := map[string]bool{}
	for _, rp := range result.RawProofs {
		values[rp.Value] = true
		require.True(t, rp.RedactedInSummary)
	}
	for _, want := range []string{
		"opaqueUserSigningKeySentinel", "opaqueUserRecoveryPhraseSentinel",
		"opaqueUserKeystoreSentinel", "opaqueUserPasscodeSentinel",
		"opaqueUserMasterKeySentinel", "opaqueUserKeyMaterialSentinel",
	} {
		require.True(t, values[want], "missing suffixed sensitive raw proof %q", want)
		require.NotContains(t, string(result.EvidenceJSON), want)
	}
}

func TestCLIAdapterPopulatesRawProofsWithoutLeakingSummary(t *testing.T) {
	raw := []byte(`{
		"facts": [
			{"id":"f-key","kind":"private_key","summary":"pem","value":"-----BEGIN PRIVATE KEY-----\nMIIEcliAdapterRawSentinel\n-----END PRIVATE KEY-----","evidence_id":"rea-key"},
			{"id":"f-token","kind":"auth_token","summary":"token","value":"Bearer cli-adapter-token-sentinel","evidence_id":"rea-token"}
		],
		"evidence_ids":["rea-key","rea-token"]
	}`)
	adapter := NewCLI(&fakeExec{analyzeRaw: raw})
	res, err := adapter.Analyze(context.Background(), Request{
		AnalysisID: "an-cli-raw", Command: "inspect-artifact",
		ArtifactPath: "/work/input/app.apk", TargetKind: "mobile_android",
		EngagementID: "eng-1",
	})
	require.NoError(t, err)
	var rawValues []string
	for _, rp := range res.RawProofs {
		rawValues = append(rawValues, rp.Value)
	}
	joined := strings.Join(rawValues, "|")
	require.Contains(t, joined, "MIIEcliAdapterRawSentinel")
	require.Contains(t, joined, "cli-adapter-token-sentinel")
	require.NotContains(t, string(res.EvidenceJSON), "MIIEcliAdapterRawSentinel")
	require.NotContains(t, string(res.EvidenceJSON), "cli-adapter-token-sentinel")
}

// Local aliases keep this test independent of internal/domain import cycles.
const (
	domainSecretClassTargetEvidence = "target_evidence"
	domainEvidenceKindPrivateKey    = "private_key"
	domainEvidenceKindAuthToken     = "auth_token"
)
