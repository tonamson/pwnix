package autocampaign

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Candidate is one action proposed by the planner from the H1–H10/tool matrix
// registry. ActionClass must match the AutonomousAPTProfile action classes.
type Candidate struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	ActionClass string `json:"action_class"`
	Tool        string `json:"tool"`
	TargetID    string `json:"target_id"`
	HostID      string `json:"host_id,omitempty"`
	Destructive bool   `json:"destructive,omitempty"`
	Tokens      int64  `json:"tokens,omitempty"`
	Bytes       int64  `json:"bytes,omitempty"`
}

var candidateIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func (c Candidate) Validate() error {
	if !candidateIDRE.MatchString(c.ID) || strings.TrimSpace(c.Kind) == "" || strings.TrimSpace(c.Tool) == "" || strings.TrimSpace(c.TargetID) == "" {
		return errors.New("autocampaign: candidate id/kind/tool/target_id required")
	}
	if !validCandidateClass(c.ActionClass) {
		return fmt.Errorf("%w: unknown action class %q", ErrProfileDenied, c.ActionClass)
	}
	if c.Tokens < 0 || c.Bytes < 0 {
		return errors.New("autocampaign: candidate cost invalid")
	}
	return nil
}

func validCandidateClass(class string) bool {
	switch class {
	case "persistence", "stealth_evasion", "real_exfiltration", "implant_c2", "autonomous_campaign", "exploit_research":
		return true
	}
	return false
}

// PlanContext carries durable campaign state into the planner.
type PlanContext struct {
	CampaignID   string
	EngagementID string
	RunID        string
	Goal         string
	Round        int
	Completed    map[string]bool
}

// CandidateSource is the H1–H10/tool matrix registry boundary. Production wires
// the shared toolcatalog/tool matrix; tests inject a deterministic fake.
type CandidateSource interface {
	Candidates(ctx context.Context, planCtx PlanContext) ([]Candidate, error)
}

// StaticSource returns a fixed ordered candidate sequence and is used for
// deterministic tests/fakes.
type StaticSource struct {
	Steps []Candidate
}

func (s StaticSource) Candidates(_ context.Context, _ PlanContext) ([]Candidate, error) {
	out := make([]Candidate, 0, len(s.Steps))
	for _, c := range s.Steps {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// Planner consumes a CandidateSource and returns bounded candidates. It does
// not itself execute or approve actions.
type Planner struct {
	Source     CandidateSource
	MaxPerPlan int
}

func NewPlanner(source CandidateSource) (*Planner, error) {
	if source == nil {
		return nil, errors.New("autocampaign: candidate source is required")
	}
	return &Planner{Source: source, MaxPerPlan: 64}, nil
}

func (p *Planner) Plan(ctx context.Context, planCtx PlanContext) ([]Candidate, error) {
	if p == nil || p.Source == nil {
		return nil, errors.New("autocampaign: planner is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cands, err := p.Source.Candidates(ctx, planCtx)
	if err != nil {
		return nil, err
	}
	limit := p.MaxPerPlan
	if limit <= 0 || limit > 256 {
		limit = 64
	}
	if len(cands) > limit {
		cands = cands[:limit]
	}
	out := make([]Candidate, 0, len(cands))
	seen := map[string]bool{}
	for _, c := range cands {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("autocampaign: duplicate candidate id %q", c.ID)
		}
		seen[c.ID] = true
		out = append(out, c)
	}
	return out, nil
}
