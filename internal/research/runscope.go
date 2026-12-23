package research

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// ValidateEngagementRunScope verifies runID exists and belongs to
// engagementID. Missing and cross-engagement runs fail closed with
// ErrScopeDenied so callers never emit events, caps, approvals, or rows for a
// foreign run.
func ValidateEngagementRunScope(ctx context.Context, st *store.Store, engagementID, runID string) (*domain.Run, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	engID := strings.TrimSpace(engagementID)
	rid := strings.TrimSpace(runID)
	if st == nil || engID == "" || rid == "" {
		return nil, fmt.Errorf("%w: run_id is required", ErrScopeDenied)
	}
	run, err := st.GetRun(ctx, rid)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: run not found", ErrScopeDenied)
		}
		return nil, err
	}
	if run == nil || run.EngagementID != engID {
		return nil, fmt.Errorf("%w: run does not belong to engagement", ErrScopeDenied)
	}
	return run, nil
}

// CampaignRunID resolves the run associated with a fuzz campaign from the
// consumed approval or fuzz_started event. It never invents a run id from the
// campaign id.
func CampaignRunID(ctx context.Context, st *store.Store, campaign *domain.FuzzCampaign) string {
	if st == nil || campaign == nil {
		return ""
	}
	fs := &FuzzService{Store: st}
	return strings.TrimSpace(fs.campaignRunID(ctx, campaign))
}

// ResolveCampaignRunScope resolves and validates a campaign's real run scope.
func ResolveCampaignRunScope(ctx context.Context, st *store.Store, campaign *domain.FuzzCampaign) (string, error) {
	if campaign == nil {
		return "", fmt.Errorf("%w: campaign is required", ErrScopeDenied)
	}
	runID := CampaignRunID(ctx, st, campaign)
	if runID == "" {
		return "", fmt.Errorf("%w: campaign run_id is missing", ErrScopeDenied)
	}
	if _, err := ValidateEngagementRunScope(ctx, st, campaign.EngagementID, runID); err != nil {
		return "", err
	}
	return runID, nil
}

// ResolveCrashRunScope resolves the real run for crash minimize conversion.
// draftRunID, when supplied, must exist and belong to the crash engagement.
// When empty, the campaign's real run is resolved and validated.
func ResolveCrashRunScope(ctx context.Context, st *store.Store, crash *domain.FuzzCrash, campaign *domain.FuzzCampaign, draftRunID string) (string, error) {
	if crash == nil || campaign == nil {
		return "", fmt.Errorf("%w: crash campaign is required", ErrScopeDenied)
	}
	runID := strings.TrimSpace(draftRunID)
	if runID == "" {
		runID = CampaignRunID(ctx, st, campaign)
	}
	if runID == "" {
		return "", fmt.Errorf("%w: crash run_id is missing", ErrScopeDenied)
	}
	if _, err := ValidateEngagementRunScope(ctx, st, crash.EngagementID, runID); err != nil {
		return "", err
	}
	return runID, nil
}

func runIsTerminalForCap(status domain.RunStatus) bool {
	switch status {
	case domain.RunCompleted, domain.RunStopped, domain.RunFailed, domain.RunPaused:
		return true
	}
	return false
}

// PauseRunForCap marks the real run paused with reason cap_reached. Repeated
// calls are idempotent and never append duplicate run_paused events.
func PauseRunForCap(ctx context.Context, st *store.Store, runID string, now time.Time) error {
	if st == nil || strings.TrimSpace(runID) == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	run, err := st.GetRun(ctx, strings.TrimSpace(runID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	if run == nil || runIsTerminalForCap(run.Status) {
		return nil
	}
	if err := st.UpdateRunStatus(ctx, run.ID, domain.RunPaused, "cap_reached"); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	payload, _ := json.Marshal(map[string]any{"run_id": run.ID, "reason": "cap_reached"})
	_, _ = st.AppendEvent(ctx, domain.Event{
		Ts: now.UTC(), Kind: "run_paused", ActorType: domain.EventActorSystem,
		ActorID: "research", PayloadJSON: string(payload),
	})
	return nil
}

// BlockFuzzCampaignForCap marks a queued/running campaign failed/blocked at
// cap_reached and appends a single fuzz_campaign_blocked event carrying the
// real run scope. Repeated calls are idempotent.
func BlockFuzzCampaignForCap(ctx context.Context, st *store.Store, campaignID, reason string, runID string, now time.Time) error {
	if st == nil || strings.TrimSpace(campaignID) == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if strings.TrimSpace(reason) == "" {
		reason = "cap_reached"
	}
	campaign, err := st.GetFuzzCampaign(ctx, strings.TrimSpace(campaignID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	if campaign == nil {
		return nil
	}
	if campaign.Status == domain.FuzzCampaignStatusQueued || campaign.Status == domain.FuzzCampaignStatusRunning {
		campaign.Status = domain.FuzzCampaignStatusFailed
		campaign.Error = reason
		campaign.UpdatedAt = now.UTC()
		campaign.EndedAt = &now
		if err := st.UpdateFuzzCampaign(ctx, *campaign); err != nil {
			return err
		}
	} else {
		// Terminal campaigns cannot transition again, but still record the
		// cap block on the campaign error and emit the blocked event.
		if campaign.Error == reason {
			return nil
		}
		campaign.Error = reason
		campaign.UpdatedAt = now.UTC()
		if err := st.UpdateFuzzCampaign(ctx, *campaign); err != nil {
			return err
		}
	}
	payload := map[string]any{
		"campaign_id": campaign.ID, "engagement_id": campaign.EngagementID,
		"status": string(campaign.Status), "reason": reason,
	}
	if resolved := strings.TrimSpace(runID); resolved != "" {
		payload["run_id"] = resolved
	}
	encoded, _ := json.Marshal(payload)
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		r := strings.TrimSpace(runID)
		runPtr = &r
	}
	_, _ = st.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: now.UTC(), Kind: "fuzz_campaign_blocked",
		ActorType: domain.EventActorSystem, ActorID: campaign.EngagementID,
		NodeID: campaign.NodeID, PayloadJSON: string(encoded),
	})
	return nil
}

// PauseRunAndBlockCampaignForCap applies both cap-block side effects for a
// crash tied to a fuzz campaign and real run.
func PauseRunAndBlockCampaignForCap(ctx context.Context, st *store.Store, runID string, campaign *domain.FuzzCampaign, now time.Time) error {
	if campaign == nil {
		return nil
	}
	if strings.TrimSpace(runID) == "" {
		runID = CampaignRunID(ctx, st, campaign)
	}
	if err := PauseRunForCap(ctx, st, runID, now); err != nil {
		return err
	}
	return BlockFuzzCampaignForCap(ctx, st, campaign.ID, "cap_reached", runID, now)
}
