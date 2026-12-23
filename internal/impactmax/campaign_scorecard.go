package impactmax

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"pwnix/internal/campaign"
	"pwnix/internal/chaingraph"
	"pwnix/internal/evidence"
	"pwnix/internal/impactplanner"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Autonomous Impact Maximization Task A8: read-only campaign scorecard builder
// over the existing A4 ledger, A2 impact score, A1 impact graph and A6 chain
// progress. It persists nothing, emits no events and never verifies findings
// or chains. Candidate impact is always separated from verified impact.

// ErrScorecardNotConfigured rejects a builder missing required canonical
// dependencies.
var ErrScorecardNotConfigured = errors.New("impactmax: scorecard builder is not configured")

// CampaignScorecardDeps are the existing canonical read services required to
// derive an A7 scorecard for a durable campaign.
type CampaignScorecardDeps struct {
	Store    *store.Store
	Evidence *evidence.Service
	Coverage *campaign.CoverageService
	Planner  *impactplanner.Planner
	Redactor *vault.Redactor
	Now      func() time.Time
}

func (d CampaignScorecardDeps) nowUTC() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

func (d CampaignScorecardDeps) validate() error {
	if d.Store == nil || d.Evidence == nil || d.Evidence.Store != d.Store ||
		d.Planner == nil || d.Redactor == nil {
		return ErrScorecardNotConfigured
	}
	return nil
}

// BuildCampaignScorecard derives the A7 scorecard for campaignID (campaign ID
// == run ID) in engagementID. It validates ownership, ledger schema, candidate
// vs verified separation and the scorecard invariants fail-closed. LiveSkips
// is always an empty non-nil slice because no live acceptance is attempted;
// FakeClaimRejects counts rejected advisory planner claims/proposals recorded
// in the ledger as llm_reject records.
func BuildCampaignScorecard(ctx context.Context, deps CampaignScorecardDeps, engagementID, campaignID string) (Scorecard, error) {
	var zero Scorecard
	if err := deps.validate(); err != nil {
		return zero, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	engagementID = strings.TrimSpace(engagementID)
	campaignID = strings.TrimSpace(campaignID)
	if engagementID == "" || campaignID == "" {
		return zero, fmt.Errorf("%w: engagement_id and campaign_id are required", ErrInvalidBenchmarkRequest)
	}
	state, err := deps.Planner.CampaignState(ctx, campaignID)
	if err != nil {
		return zero, err
	}
	if state.EngagementID != engagementID {
		return zero, fmt.Errorf("%w: campaign engagement mismatch", ErrCrossEngagement)
	}
	if state.RunID != campaignID {
		return zero, fmt.Errorf("%w: campaign run mismatch", ErrCrossEngagement)
	}

	iterations, err := deps.Planner.ListIterations(ctx, campaignID)
	if err != nil {
		return zero, fmt.Errorf("impactmax: list campaign iterations: %w", err)
	}
	actions := 0
	for _, it := range iterations {
		if strings.TrimSpace(it.ActionID) != "" {
			actions++
		}
	}

	events, err := listAllEvents(ctx, deps.Store, store.EventFilter{
		RunID: campaignID, Kind: impactplanner.EventKindImpactPlannerIteration, ActorID: campaignID,
	})
	if err != nil {
		return zero, fmt.Errorf("impactmax: list campaign ledger events: %w", err)
	}
	var (
		interventions   int
		fakeRejects     int
		timeToImpactMS  int64
		foundPositive   bool
		terminalFound   bool
		terminalStop    benchmarkLedgerRecord
		firstEventTime  time.Time
		ledgerDecoded   = make([]benchmarkLedgerRecord, 0, len(events))
		ledgerEventList = make([]time.Time, 0, len(events))
	)
	for _, ev := range events {
		var rec benchmarkLedgerRecord
		if err := json.Unmarshal([]byte(ev.PayloadJSON), &rec); err != nil {
			return zero, fmt.Errorf("%w: invalid ledger payload", impactplanner.ErrLedgerCorrupt)
		}
		if rec.SchemaVersion != impactplanner.LedgerSchemaVersion || rec.CampaignID != campaignID {
			return zero, fmt.Errorf("%w: ledger schema or campaign mismatch", impactplanner.ErrLedgerCorrupt)
		}
		if rec.EngagementID != engagementID {
			return zero, fmt.Errorf("%w: ledger engagement mismatch", ErrCrossEngagement)
		}
		if rec.RunID != "" && rec.RunID != campaignID {
			return zero, fmt.Errorf("%w: ledger run mismatch", impactplanner.ErrLedgerCorrupt)
		}
		if firstEventTime.IsZero() || ev.Ts.Before(firstEventTime) {
			firstEventTime = ev.Ts
		}
		ledgerDecoded = append(ledgerDecoded, rec)
		ledgerEventList = append(ledgerEventList, ev.Ts)
		switch rec.RecordType {
		case "iteration":
			if progressDeltaPositive(rec.ProgressDelta) && !foundPositive {
				foundPositive = true
			}
		case "pause":
			if rec.StopReason == impactplanner.StopReasonApprovalWait {
				interventions++
			}
		case "stop":
			terminalFound = true
			terminalStop = rec
		case "llm_reject":
			fakeRejects++
		}
	}
	if foundPositive && !firstEventTime.IsZero() {
		for i := range ledgerDecoded {
			if ledgerDecoded[i].RecordType == "iteration" && progressDeltaPositive(ledgerDecoded[i].ProgressDelta) {
				delta := ledgerEventList[i].Sub(firstEventTime).Milliseconds()
				if delta < 0 {
					delta = 0
				}
				timeToImpactMS = delta
				break
			}
		}
	}
	if terminalFound {
		if terminalStop.StopReason != state.StopReason {
			return zero, fmt.Errorf("%w: terminal stop reason mismatch", impactplanner.ErrLedgerCorrupt)
		}
	} else if state.Status != impactplanner.CampaignStatusApprovalWait && state.Status != impactplanner.CampaignStatusRunning {
		return zero, fmt.Errorf("%w: terminal stop record is missing", impactplanner.ErrLedgerCorrupt)
	}
	loopStalls := 0
	budgetExhausted := 0
	if terminalFound {
		switch terminalStop.StopReason {
		case impactplanner.StopReasonStalled:
			loopStalls = 1
		case impactplanner.StopReasonBudgetExhausted:
			budgetExhausted = 1
		}
	}
	cleanupComplete := state.CleanupComplete && strings.TrimSpace(state.CleanupAttestationRef) != ""
	if terminalFound {
		cleanupComplete = cleanupComplete && terminalStop.CleanupComplete &&
			strings.TrimSpace(terminalStop.CleanupAttestationRef) != "" &&
			terminalStop.CleanupAttestationRef == state.CleanupAttestationRef
	}

	coverage := deps.Coverage
	if coverage == nil {
		coverage = campaign.NewCoverageService(deps.Store, deps.Redactor)
		coverage.Now = deps.nowUTC
	}
	score, err := coverage.ComputeImpactScore(ctx, engagementID, campaign.ImpactValueModel{})
	if err != nil {
		if errors.Is(err, campaign.ErrImpactScoreCrossEngagement) || errors.Is(err, chaingraph.ErrCrossEngagement) {
			return zero, fmt.Errorf("%w: %w", ErrCrossEngagement, err)
		}
		return zero, fmt.Errorf("impactmax: compute impact score: %w", err)
	}
	if scoreSeparationViolations(score) > MaxCandidateCountedAsVerified {
		return zero, ErrCandidateCountedAsVerified
	}
	progress, err := deps.Planner.ChainProgress(ctx, engagementID)
	if err != nil {
		if errors.Is(err, impactplanner.ErrCrossEngagement) {
			return zero, fmt.Errorf("%w: %w", ErrCrossEngagement, err)
		}
		return zero, fmt.Errorf("impactmax: compute chain progress: %w", err)
	}
	if math.Abs(progress.VerifiedImpact-score.VerifiedImpact) > 1e-9 ||
		math.Abs(progress.CandidateImpact-score.CandidateImpact) > 1e-9 {
		return zero, ErrCandidateCountedAsVerified
	}
	graph, err := chaingraph.BuildImpactGraph(ctx, chaingraph.GraphDeps{
		Store: deps.Store, Evidence: deps.Evidence, Now: deps.nowUTC,
	}, engagementID)
	if err != nil {
		if errors.Is(err, chaingraph.ErrCrossEngagement) {
			return zero, fmt.Errorf("%w: %w", ErrCrossEngagement, err)
		}
		return zero, fmt.Errorf("impactmax: build impact graph: %w", err)
	}

	scorecard := Scorecard{
		Iterations:                 len(iterations),
		Actions:                    actions,
		VerifiedImpact:             score.VerifiedImpact,
		CandidateImpact:            score.CandidateImpact,
		VerifiedChains:             len(progress.VerifiedChains),
		AttackCoverage:             attackCoverage(graph),
		TimeToImpact:               timeToImpactMS,
		Interventions:              interventions,
		CleanupAttestationComplete: cleanupComplete,
		FakeClaimRejects:           fakeRejects,
		LoopStalls:                 loopStalls,
		BudgetExhausted:            budgetExhausted,
		LiveSkips:                  []LiveSkip{},
	}
	if err := scorecard.Validate(); err != nil {
		return zero, err
	}
	return scorecard, nil
}
