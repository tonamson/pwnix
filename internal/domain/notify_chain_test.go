package domain

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestNotifyChainDomainEnumsAndMasking(t *testing.T) {
	require.True(t, ValidNotificationChannelKind(NotificationChannelKindTelegram))
	require.False(t, ValidNotificationChannelKind(""))
	require.False(t, ValidNotificationChannelKind("slack"))

	for _, status := range []string{
		NotificationDeliveryStatusQueued, NotificationDeliveryStatusRetrying,
		NotificationDeliveryStatusSent, NotificationDeliveryStatusFailed,
		NotificationDeliveryStatusSkipped,
	} {
		require.True(t, ValidNotificationDeliveryStatus(status), status)
	}
	require.False(t, ValidNotificationDeliveryStatus(""))
	require.False(t, ValidNotificationDeliveryStatus("done"))

	for _, status := range []string{
		FindingChainStatusCandidate, FindingChainStatusVerified, FindingChainStatusRejected,
	} {
		require.True(t, ValidFindingChainStatus(status), status)
	}
	require.False(t, ValidFindingChainStatus(""))
	require.False(t, ValidFindingChainStatus("draft"))

	require.True(t, FindingChainStatusCanTransition(FindingChainStatusCandidate, FindingChainStatusCandidate))
	require.True(t, FindingChainStatusCanTransition(FindingChainStatusCandidate, FindingChainStatusVerified))
	require.True(t, FindingChainStatusCanTransition(FindingChainStatusCandidate, FindingChainStatusRejected))
	require.True(t, FindingChainStatusCanTransition(FindingChainStatusVerified, FindingChainStatusVerified))
	require.False(t, FindingChainStatusCanTransition(FindingChainStatusVerified, FindingChainStatusCandidate))
	require.False(t, FindingChainStatusCanTransition(FindingChainStatusVerified, FindingChainStatusRejected))
	require.True(t, FindingChainStatusCanTransition(FindingChainStatusRejected, FindingChainStatusRejected))
	require.False(t, FindingChainStatusCanTransition(FindingChainStatusRejected, FindingChainStatusCandidate))
	require.False(t, FindingChainStatusCanTransition("bogus", FindingChainStatusCandidate))

	require.Equal(t, `["new_finding","finding_verified","chain_created","chain_upgraded"]`, DefaultNotifyOnJSON)

	now := time.Date(2026, 12, 22, 18, 0, 0, 0, time.UTC)
	ch := NotificationChannel{
		ID: "ch-1", Name: "Ops", Kind: NotificationChannelKindTelegram,
		BotTokenEncrypted: []byte("secret-bytes"), ChatIDsJSON: `["111"]`, Enabled: true,
		MinSeverity: SeverityLow, NotifyOnJSON: DefaultNotifyOnJSON,
		EngagementFilterJSON: "[]", CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, ch.Validate())
	masked := ch.Masked()
	require.True(t, masked.TokenSet)
	require.Equal(t, "****", masked.TokenMasked)
	require.Equal(t, ch.ID, masked.ID)
	require.Equal(t, ch.UpdatedAt, masked.UpdatedAt)
	raw, err := json.Marshal(masked)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "secret-bytes")
	require.NotContains(t, string(raw), "bot_token_encrypted")

	empty := ch
	empty.BotTokenEncrypted = nil
	require.Error(t, empty.Validate())
	emptyMasked := empty.Masked()
	require.False(t, emptyMasked.TokenSet)
	require.Empty(t, emptyMasked.TokenMasked)

	badChannel := ch
	badChannel.Kind = "slack"
	require.Error(t, badChannel.Validate())
	badChannel = ch
	badChannel.MinSeverity = "urgent"
	require.Error(t, badChannel.Validate())
	badChannel = ch
	badChannel.ChatIDsJSON = `{}`
	require.Error(t, badChannel.Validate())

	d := NotificationDelivery{
		ID: "d-1", ChannelID: "ch-1", DedupeKey: "finding:f-1:new_finding",
		EventKind: NotificationEventNewFinding, ChatID: "111",
		Status: NotificationDeliveryStatusQueued,
	}
	require.NoError(t, d.Validate())
	badDelivery := d
	badDelivery.Status = "bogus"
	require.Error(t, badDelivery.Validate())
	badDelivery = d
	badDelivery.Attempts = -1
	require.Error(t, badDelivery.Validate())
	badDelivery = d
	badDelivery.DedupeKey = "  "
	require.Error(t, badDelivery.Validate())

	chain := FindingChain{
		ID: "chain-1", EngagementID: "eng-1", RunID: "run-1", Title: "Gadget chain",
		Status: FindingChainStatusCandidate, ChainSeverity: SeverityMedium,
		ProposedSeverity: SeverityCritical, PrerequisitesJSON: `["session"]`,
		StepsJSON: "[]", VerificationRecordJSON: "{}",
	}
	require.NoError(t, chain.Validate())
	badChain := chain
	badChain.Status = "draft"
	require.Error(t, badChain.Validate())
	badChain = chain
	badChain.ProposedSeverity = "urgent"
	require.Error(t, badChain.Validate())
	badChain = chain
	badChain.VerificationRecordJSON = "[]"
	require.Error(t, badChain.Validate())

	verified := chain
	verified.Status = FindingChainStatusVerified
	verified.ChainSeverity = SeverityCritical
	require.Error(t, verified.Validate(), "verified chain requires artifact and approval")
	verified.VerificationArtifactID = "art-1"
	verified.ApprovalID = "appr-1"
	verified.VerificationRecordJSON = `{"approval_id":"appr-1"}`
	require.NoError(t, verified.Validate())
	emptyRecord := verified
	emptyRecord.VerificationRecordJSON = "{}"
	require.Error(t, emptyRecord.Validate())

	step := FindingChainStep{ID: "step-1", ChainID: "chain-1", Seq: 1, FindingID: "f-1"}
	require.NoError(t, step.Validate())
	badStep := step
	badStep.Seq = 0
	require.Error(t, badStep.Validate())
	badStep = step
	badStep.FindingID = ""
	require.Error(t, badStep.Validate())
	badStep = step
	badStep.EvidenceRefJSON = "{}"
	require.Error(t, badStep.Validate())
}
