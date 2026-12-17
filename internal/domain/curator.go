package domain

import "time"

// KBCurationTrigger identifies what launched a curation run.
type KBCurationTrigger string

const (
	KBCurationTriggerScheduled KBCurationTrigger = "scheduled"
	KBCurationTriggerManual    KBCurationTrigger = "manual"
	KBCurationTriggerRecheck   KBCurationTrigger = "recheck"
)

func (t KBCurationTrigger) Valid() bool {
	switch t {
	case KBCurationTriggerScheduled, KBCurationTriggerManual, KBCurationTriggerRecheck, "schedule":
		return true
	}
	return false
}

// KBCurationStatus is the lifecycle state of a curation run.
type KBCurationStatus string

const (
	KBCurationStatusRunning   KBCurationStatus = "running"
	KBCurationStatusPaused    KBCurationStatus = "paused"
	KBCurationStatusCompleted KBCurationStatus = "completed"
	KBCurationStatusFailed    KBCurationStatus = "failed"
	KBCurationStatusStopped   KBCurationStatus = "stopped"
)

func (s KBCurationStatus) Valid() bool {
	switch s {
	case KBCurationStatusRunning, KBCurationStatusPaused, KBCurationStatusCompleted,
		KBCurationStatusFailed, KBCurationStatusStopped:
		return true
	}
	return false
}

// KBCurationRun is one curator execution record with counters/usage/cursor
// payloads preserved as JSON text.
type KBCurationRun struct {
	ID           string            `json:"id"`
	Trigger      KBCurationTrigger `json:"trigger"`
	Status       KBCurationStatus  `json:"status"`
	CountersJSON string            `json:"counters_json"`
	UsageJSON    string            `json:"usage_json"`
	CursorJSON   string            `json:"cursor_json"`
	Error        string            `json:"error"`
	StartedAt    time.Time         `json:"started_at"`
	EndedAt      time.Time         `json:"ended_at"`
}

// KBCursor is the incremental discovery checkpoint for one intel source.
type KBCursor struct {
	Source     string    `json:"source"`
	CursorJSON string    `json:"cursor_json"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// CuratorSettings is the curator_settings singleton (id=1).
type CuratorSettings struct {
	Enabled             bool      `json:"enabled"`
	IntervalMinutes     int       `json:"interval_minutes"`
	InitialBackfillDays int       `json:"initial_backfill_days"`
	PendingRecheckDays  int       `json:"pending_recheck_days"`
	MaxItemsPerRun      int       `json:"max_items_per_run"`
	TokenBudgetPerRun   int       `json:"token_budget_per_run"`
	ModelRoutingJSON    string    `json:"model_routing_json"`
	EnabledSourcesJSON  string    `json:"enabled_sources_json"`
	Paused              bool      `json:"paused"`
	LastRunAt           time.Time `json:"last_run_at"`
	UpdatedAt           time.Time `json:"updated_at"`
	UpdatedBy           string    `json:"updated_by"`
}
