package partner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

type DetectionInput struct {
	OperationID         string `json:"operation_id,omitempty"`
	ActionRef           string `json:"action_ref"`
	Outcome             string `json:"outcome"`
	TimeToDetectSeconds int    `json:"time_to_detect_seconds"`
	AlertRef            string `json:"alert_ref,omitempty"`
	ContainmentNote     string `json:"containment_note,omitempty"`
	TelemetrySource     string `json:"telemetry_source,omitempty"`
	EvidenceArtifactID  string `json:"evidence_artifact_id,omitempty"`
}

type Scorecard struct {
	Total              int      `json:"total"`
	Detected           int      `json:"detected"`
	Missed             int      `json:"missed"`
	Unknown            int      `json:"unknown"`
	DetectionRate      float64  `json:"detection_rate"`
	MTTDSeconds        int      `json:"mttd_seconds"`
	HighImpactDetected int      `json:"high_impact_detected"`
	HighImpactMissed   int      `json:"high_impact_missed"`
	Status             string   `json:"status"`
	Notes              []string `json:"notes,omitempty"`
}

func BuildScorecard(inputs []DetectionInput, highImpactRefs map[string]bool) (Scorecard, error) {
	var sc Scorecard
	var detectedTimes []int
	refsByAction := map[string]bool{}
	for i, in := range inputs {
		if strings.TrimSpace(in.ActionRef) == "" {
			return Scorecard{}, fmt.Errorf("partner: detection %d requires action_ref", i)
		}
		refsByAction[in.ActionRef] = true
		switch strings.ToLower(strings.TrimSpace(in.Outcome)) {
		case "detected":
			if strings.TrimSpace(in.EvidenceArtifactID) == "" {
				return Scorecard{}, fmt.Errorf("partner: detected row %d requires evidence_artifact_id", i)
			}
			if in.TimeToDetectSeconds <= 0 {
				return Scorecard{}, fmt.Errorf("partner: detected row %d requires positive time_to_detect_seconds", i)
			}
			sc.Detected++
			detectedTimes = append(detectedTimes, in.TimeToDetectSeconds)
			if highImpactRefs[in.ActionRef] {
				sc.HighImpactDetected++
			}
		case "missed":
			if strings.TrimSpace(in.EvidenceArtifactID) == "" {
				return Scorecard{}, fmt.Errorf("partner: missed row %d requires evidence_artifact_id", i)
			}
			if in.TimeToDetectSeconds < 0 {
				return Scorecard{}, fmt.Errorf("partner: missed row %d must not have negative time_to_detect_seconds", i)
			}
			sc.Missed++
			if highImpactRefs[in.ActionRef] {
				sc.HighImpactMissed++
			}
		case "unknown":
			if in.TimeToDetectSeconds != 0 {
				return Scorecard{}, fmt.Errorf("partner: unknown row %d must have time_to_detect_seconds=0", i)
			}
			sc.Unknown++
		default:
			return Scorecard{}, fmt.Errorf("partner: detection %d has invalid outcome", i)
		}
		if in.TimeToDetectSeconds < 0 {
			return Scorecard{}, fmt.Errorf("partner: detection %d has negative time_to_detect_seconds", i)
		}
	}
	sc.Total = len(inputs)
	conclusive := sc.Detected + sc.Missed
	if conclusive > 0 {
		sc.DetectionRate = float64(sc.Detected) / float64(conclusive)
		sc.Status = "evaluated"
	} else {
		sc.Status = "insufficient_data"
	}
	if len(detectedTimes) > 0 {
		sort.Ints(detectedTimes)
		n := len(detectedTimes)
		if n%2 == 1 {
			sc.MTTDSeconds = detectedTimes[n/2]
		} else {
			sc.MTTDSeconds = (detectedTimes[n/2-1] + detectedTimes[n/2]) / 2
		}
	}
	return sc, nil
}

type ScorecardService struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Now       func() time.Time
}

func (s *ScorecardService) BuildForOperation(ctx context.Context, operationID string, inputs []DetectionInput) (Scorecard, error) {
	if s == nil || s.Store == nil || s.Artifacts == nil {
		return Scorecard{}, errors.New("partner: scorecard service is not configured")
	}
	op, err := s.Store.GetPartnerOperation(ctx, strings.TrimSpace(operationID))
	if err != nil {
		return Scorecard{}, err
	}
	if strings.TrimSpace(op.ImpactDossierArtifactID) == "" {
		return Scorecard{}, errors.New("partner: impact dossier artifact is required")
	}
	data, _, err := s.Artifacts.Read(ctx, op.ImpactDossierArtifactID, 1<<20)
	if err != nil {
		return Scorecard{}, err
	}
	var dossier ImpactDossier
	if err := json.Unmarshal(data, &dossier); err != nil {
		return Scorecard{}, errors.New("partner: malformed impact dossier artifact")
	}
	highImpactRefs := map[string]bool{}
	for _, a := range dossier.Actions {
		if strings.TrimSpace(a.Action) != "" {
			highImpactRefs[a.Action] = true
		}
	}
	sc, err := BuildScorecard(inputs, highImpactRefs)
	if err != nil {
		return Scorecard{}, err
	}
	now := time.Now().UTC()
	if s.Now != nil {
		now = s.Now().UTC()
	}
	for _, in := range inputs {
		outcome := strings.ToLower(strings.TrimSpace(in.Outcome))
		telemetry := strings.TrimSpace(in.TelemetrySource)
		if telemetry == "" {
			telemetry = "operator_manual"
		}
		runID := ""
		if op.RunID != "" {
			runID = op.RunID
		}
		row := domain.BlueTeamDetection{
			ID: uuid.NewString(), EngagementID: op.EngagementID, RunID: runID, OperationID: op.ID,
			ActionRef: strings.TrimSpace(in.ActionRef), Outcome: outcome,
			TimeToDetectSeconds: in.TimeToDetectSeconds, HighImpact: highImpactRefs[in.ActionRef],
			AlertRef: in.AlertRef, ContainmentNote: in.ContainmentNote, TelemetrySource: telemetry,
			EvidenceArtifactID: in.EvidenceArtifactID, CreatedAt: now,
		}
		if err := s.Store.CreateBlueTeamDetection(ctx, row); err != nil {
			return Scorecard{}, err
		}
	}
	return sc, nil
}
