package autocampaign

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
)

const (
	StatusPlanned   = "planned"
	StatusRunning   = "running"
	StatusPaused    = "paused"
	StatusStopped   = "stopped"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
)

type StepState struct {
	ID          string `json:"id"`
	Index       int    `json:"index"`
	CandidateID string `json:"candidate_id"`
	Status      string `json:"status"`
	InputHash   string `json:"input_hash,omitempty"`
	OutputHash  string `json:"output_hash,omitempty"`
	ApprovalID  string `json:"approval_id,omitempty"`
}

type persistedMeta struct {
	RunID            string      `json:"run_id,omitempty"`
	ConfirmedBy      string      `json:"confirmed_by"`
	ConfirmedAt      time.Time   `json:"confirmed_at"`
	Budget           BudgetState `json:"budget"`
	Round            int         `json:"round"`
	NoProgress       int         `json:"no_progress"`
	LastProgressHash string      `json:"last_progress_hash,omitempty"`
	GoalComplete     bool        `json:"goal_complete,omitempty"`
}

type State struct {
	CampaignID       string
	EngagementID     string
	RunID            string
	Goal             string
	Confirmed        ConfirmedProfile
	Profile          domain.AutonomousAPTProfile
	Status           string
	Budget           BudgetState
	Steps            []StepState
	Round            int
	NoProgress       int
	LastProgressHash string
	GoalComplete     bool
	StartedAt        time.Time
	EndedAt          time.Time
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

func (s State) CompletedCandidates() map[string]bool {
	out := map[string]bool{}
	for _, step := range s.Steps {
		if step.Status == "completed" {
			out[step.CandidateID] = true
		}
	}
	return out
}

func (s State) StepForCandidate(candidateID string) (StepState, bool) {
	for _, step := range s.Steps {
		if step.CandidateID == candidateID {
			return step, true
		}
	}
	return StepState{}, false
}

func candidateInputHash(c Candidate) string {
	raw, _ := json.Marshal(c)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// LoadState reconstructs durable campaign state from apt_campaigns and
// apt_campaign_steps.
func LoadState(ctx context.Context, st *store.Store, campaignID string) (State, error) {
	var zero State
	if st == nil || strings.TrimSpace(campaignID) == "" {
		return zero, ErrInvalidState
	}
	row, err := st.GetAPTCampaign(ctx, campaignID)
	if err != nil {
		return zero, err
	}
	profile, err := domain.DecodeAutonomousAPTProfile([]byte(row.ProfileJSON))
	if err != nil {
		return zero, fmt.Errorf("%w: persisted profile invalid: %v", ErrInvalidState, err)
	}
	meta := persistedMeta{}
	if strings.TrimSpace(row.BudgetJSON) != "" && row.BudgetJSON != "{}" {
		if err := json.Unmarshal([]byte(row.BudgetJSON), &meta); err != nil {
			return zero, fmt.Errorf("%w: persisted meta invalid: %v", ErrInvalidState, err)
		}
	}
	confirmed := ConfirmedProfile{Profile: profile, ConfirmedBy: meta.ConfirmedBy, ConfirmedAt: meta.ConfirmedAt}
	if err := confirmed.Validate(); err != nil {
		return zero, fmt.Errorf("%w: confirmed profile invalid: %v", ErrInvalidState, err)
	}
	steps, err := st.ListAPTCampaignSteps(ctx, campaignID)
	if err != nil {
		return zero, err
	}
	stepStates := make([]StepState, 0, len(steps))
	for _, step := range steps {
		stepStates = append(stepStates, StepState{
			ID: step.ID, Index: int(step.StepIndex), CandidateID: step.Kind,
			Status: step.Status, InputHash: step.InputHash, OutputHash: step.OutputHash,
			ApprovalID: step.ApprovalID,
		})
	}
	sort.Slice(stepStates, func(i, j int) bool { return stepStates[i].Index < stepStates[j].Index })
	state := State{
		CampaignID: row.ID, EngagementID: row.EngagementID, RunID: meta.RunID,
		Goal: row.Goal, Confirmed: confirmed, Profile: profile, Status: row.Status,
		Budget: meta.Budget, Steps: stepStates, Round: meta.Round, NoProgress: meta.NoProgress,
		LastProgressHash: meta.LastProgressHash, GoalComplete: meta.GoalComplete,
		StartedAt: row.StartedAt, EndedAt: row.StoppedAt, CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
	}
	if state.Budget.StartedAt.IsZero() && !state.StartedAt.IsZero() {
		state.Budget.StartedAt = state.StartedAt
	}
	state.Budget.normalize(state.Budget.StartedAt)
	return state, nil
}

func (e *Engine) saveMeta(ctx context.Context, state *State) error {
	meta := persistedMeta{
		RunID: state.RunID, ConfirmedBy: state.Confirmed.ConfirmedBy, ConfirmedAt: state.Confirmed.ConfirmedAt,
		Budget: state.Budget, Round: state.Round, NoProgress: state.NoProgress,
		LastProgressHash: state.LastProgressHash, GoalComplete: state.GoalComplete,
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	now := e.now()
	if err := e.Store.UpdateAPTCampaignBudget(ctx, state.CampaignID, string(raw), now); err != nil {
		return err
	}
	state.UpdatedAt = now
	return nil
}

func (e *Engine) setStatus(ctx context.Context, state *State, status string) error {
	now := e.now()
	if err := e.Store.UpdateAPTCampaignStatus(ctx, state.CampaignID, status, now); err != nil {
		return err
	}
	state.Status = status
	if status == StatusStopped || status == StatusCompleted || status == StatusFailed {
		state.EndedAt = now
	}
	state.UpdatedAt = now
	return e.saveMeta(ctx, state)
}

func (e *Engine) ensureStep(ctx context.Context, state *State, c Candidate, status string) (StepState, error) {
	if existing, ok := state.StepForCandidate(c.ID); ok {
		if existing.Status != status && status != "" {
			if err := e.Store.UpdateAPTCampaignStepStatus(ctx, existing.ID, status, "", ""); err != nil {
				return StepState{}, err
			}
			existing.Status = status
			state.replaceStep(existing)
		}
		return existing, nil
	}
	index := 0
	for _, step := range state.Steps {
		if step.Index+1 > index {
			index = step.Index + 1
		}
	}
	id := "step_" + state.CampaignID + "_" + fmt.Sprintf("%d", index)
	now := e.now()
	row := domain.APTCampaignStep{
		ID: id, CampaignID: state.CampaignID, StepIndex: int64(index), Kind: c.ID,
		Status: status, InputHash: candidateInputHash(c), CreatedAt: now, UpdatedAt: now,
	}
	if err := e.Store.CreateAPTCampaignStep(ctx, row); err != nil {
		return StepState{}, err
	}
	step := StepState{ID: id, Index: index, CandidateID: c.ID, Status: status, InputHash: row.InputHash}
	state.Steps = append(state.Steps, step)
	return step, nil
}

func (s *State) replaceStep(step StepState) {
	for i := range s.Steps {
		if s.Steps[i].ID == step.ID {
			s.Steps[i] = step
			return
		}
	}
	s.Steps = append(s.Steps, step)
}

func (e *Engine) updateStep(ctx context.Context, state *State, step StepState, status, outputHash, approvalID string) error {
	if err := e.Store.UpdateAPTCampaignStepStatus(ctx, step.ID, status, outputHash, approvalID); err != nil {
		return err
	}
	step.Status = status
	if outputHash != "" {
		step.OutputHash = outputHash
	}
	if approvalID != "" {
		step.ApprovalID = approvalID
	}
	state.replaceStep(step)
	return nil
}

func (e *Engine) appendEvent(ctx context.Context, campaignID, runID, kind string, payload map[string]any) {
	if e == nil || e.Store == nil {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	var rid *string
	if strings.TrimSpace(runID) != "" {
		r := runID
		rid = &r
	}
	_, _ = e.Store.AppendEvent(ctx, domain.Event{
		RunID: rid, Ts: e.now(), Kind: kind, ActorType: "operator", ActorID: "m12-autocampaign",
		NodeID: campaignID, PayloadJSON: string(raw),
	})
}

var _ = errors.New
