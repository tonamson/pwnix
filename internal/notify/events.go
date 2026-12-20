package notify

// Additive V4 platform event kinds routed through the V3 trigger notification
// pipeline. These constants are identifiers only; raw target evidence never
// appears in a notification payload or rendered Telegram summary.
const (
	EventPlatformLabCreated      = "platform_lab_created"
	EventPlatformLabStarted      = "platform_lab_started"
	EventPlatformLabReplayPassed = "platform_lab_replay_passed"
	EventPlatformLabReplayFailed = "platform_lab_replay_failed"
	EventPlatformLabCleanup      = "platform_lab_cleanup"
	EventCapabilitySkip          = "capability_skip"
	EventTargetEvidenceCaptured  = "target_evidence_captured"
	EventIAPReplayStarted        = "iap_replay_started"
	EventIAPProofRecorded        = "iap_proof_recorded"
	EventImpactGoalVerified      = "impact_goal_verified"
	EventLivePromotionGranted    = "live_promotion_granted"
	EventLivePromotionDenied     = "live_promotion_denied"
)

// PlatformEventKinds returns the additive V4 platform event kinds in stable
// order. A fresh slice is returned.
func PlatformEventKinds() []string {
	return []string{
		EventPlatformLabCreated,
		EventPlatformLabStarted,
		EventPlatformLabReplayPassed,
		EventPlatformLabReplayFailed,
		EventPlatformLabCleanup,
		EventCapabilitySkip,
		EventTargetEvidenceCaptured,
		EventIAPReplayStarted,
		EventIAPProofRecorded,
		EventImpactGoalVerified,
		EventLivePromotionGranted,
		EventLivePromotionDenied,
	}
}
