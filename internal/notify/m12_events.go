package notify

// Additive M12 L4/L5 event kinds routed through the V3 trigger notification
// pipeline. Payloads remain metadata-only; raw target data, secrets and
// decrypted exfil content never enter notification messages.
const (
	EventM12CampaignStarted   = "m12_campaign_started"
	EventM12CampaignCompleted = "m12_campaign_completed"
	EventM12CampaignStopped   = "m12_campaign_stopped"
	EventM12CampaignFailed    = "m12_campaign_failed"
	EventM12CrashVerified     = "m12_crash_verified"
	EventM12ReviewRequired    = "m12_review_required"
)

// M12EventKinds returns the additive M12 event kinds in stable order.
func M12EventKinds() []string {
	return []string{
		EventM12CampaignStarted,
		EventM12CampaignCompleted,
		EventM12CampaignStopped,
		EventM12CampaignFailed,
		EventM12CrashVerified,
		EventM12ReviewRequired,
	}
}
