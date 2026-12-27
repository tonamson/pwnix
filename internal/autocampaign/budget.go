package autocampaign

import (
	"encoding/json"
	"fmt"
	"time"

	"pwnix/internal/domain"
)

// BudgetState is the durable per-campaign budget counter snapshot.
type BudgetState struct {
	StartedAt  time.Time       `json:"started_at"`
	Actions    int64           `json:"actions_used"`
	Tokens     int64           `json:"tokens_used"`
	Bytes      int64           `json:"bytes_used"`
	Hosts      map[string]bool `json:"hosts_used"`
	LastUpdate time.Time       `json:"last_update"`
}

func (b *BudgetState) normalize(started time.Time) {
	if b.StartedAt.IsZero() {
		b.StartedAt = started.UTC()
	}
	if b.Hosts == nil {
		b.Hosts = map[string]bool{}
	}
}

// Consume checks and records one candidate against the profile budgets. It
// fails closed with ErrBudgetExhausted before any side effect when a limit
// would be exceeded.
func (b *BudgetState) Consume(c Candidate, budget domain.CampaignBudget, now time.Time) error {
	if b == nil {
		return fmt.Errorf("%w: budget state missing", ErrInvalidState)
	}
	now = now.UTC()
	b.normalize(now)
	if !b.StartedAt.IsZero() && now.Sub(b.StartedAt) > time.Duration(budget.MaxDurationSeconds)*time.Second {
		return fmt.Errorf("%w: duration", ErrBudgetExhausted)
	}
	if b.Actions+1 > budget.MaxActions {
		return fmt.Errorf("%w: actions", ErrBudgetExhausted)
	}
	if c.Tokens > 0 && b.Tokens+c.Tokens > budget.MaxTokens {
		return fmt.Errorf("%w: tokens", ErrBudgetExhausted)
	}
	if c.Bytes > 0 && b.Bytes+c.Bytes > budget.MaxBytes {
		return fmt.Errorf("%w: bytes", ErrBudgetExhausted)
	}
	nextHosts := len(b.Hosts)
	if c.HostID != "" && !b.Hosts[c.HostID] {
		nextHosts++
	}
	if int64(nextHosts) > budget.MaxHosts {
		return fmt.Errorf("%w: hosts", ErrBudgetExhausted)
	}
	b.Actions++
	b.Tokens += c.Tokens
	b.Bytes += c.Bytes
	if c.HostID != "" {
		b.Hosts[c.HostID] = true
	}
	b.LastUpdate = now
	return nil
}

func (b BudgetState) JSON() (string, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
