// Package attack records ATT&CK steps, detection guidance and the single
// persistence/cleanup registration API used by the engine playbook hooks.
//
// Records never carry secret plaintext: credentials are referenced only by
// vault credential_ref IDs, evidence references are artifact IDs, and the
// attack_step_recorded event payload contains only technique/tactic/target/
// outcome.
package attack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Valid outcome values recorded on an ATT&CK step.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
	OutcomePartial = "partial"
	OutcomeUnknown = "unknown"
)

var validOutcomes = map[string]bool{
	OutcomeSuccess: true,
	OutcomeFailure: true,
	OutcomeDenied:  true,
	OutcomePartial: true,
	OutcomeUnknown: true,
}

// Recorder persists ATT&CK steps, detection/TTP knowledge and persistence
// cleanup obligations. It is safe for concurrent use; Store owns transactions.
// Caps and Redactor are optional for the legacy U2 registration path but are
// required/fail-closed for RecordPersistence (U3) and service hooks.
type Recorder struct {
	Store    *store.Store
	Now      func() time.Time
	Caps     *policy.CapTracker
	Redactor *vault.Redactor
}

// NewRecorder builds a recorder. A nil clock falls back to time.Now.
func NewRecorder(st *store.Store, now func() time.Time) *Recorder {
	if now == nil {
		now = time.Now
	}
	return &Recorder{Store: st, Now: now}
}

// PersistenceRecorder is the single U2 persistence registration API. U3
// extends the implementation with session/cloud cleanup kinds; it must not add
// a parallel RecordPersistence entry point.
type PersistenceRecorder interface {
	RegisterCleanupForPersistence(ctx context.Context, item domain.PersistenceItem, action domain.CleanupAction) error
}

var _ PersistenceRecorder = (*Recorder)(nil)

func (r *Recorder) now() time.Time {
	if r == nil || r.Now == nil {
		return time.Now().UTC()
	}
	return r.Now().UTC()
}

// RecordStep validates and stores one ATT&CK step, then appends the
// attack_step_recorded audit event. The event payload is deliberately limited
// to technique/tactic/target/outcome; evidence references stay on the step row.
func (r *Recorder) RecordStep(ctx context.Context, step domain.AttackStep) error {
	if r == nil || r.Store == nil {
		return errors.New("attack: store is not configured")
	}
	if strings.TrimSpace(step.ID) == "" {
		step.ID = uuid.NewString()
	}
	if step.Timestamp.IsZero() {
		step.Timestamp = r.now()
	}
	step.TechniqueID = strings.ToUpper(strings.TrimSpace(step.TechniqueID))
	tech, ok := playbooks.LookupTechnique(step.TechniqueID)
	if !ok {
		return fmt.Errorf("attack: unknown ATT&CK technique %q", step.TechniqueID)
	}
	tactic := strings.TrimSpace(step.Tactic)
	if tactic == "" {
		tactic = tech.Tactic
	}
	if !strings.EqualFold(tactic, tech.Tactic) {
		return fmt.Errorf("attack: technique %s tactic %q does not match verified tactic %q", tech.ID, tactic, tech.Tactic)
	}
	step.Tactic = tech.Tactic
	if strings.TrimSpace(step.TechniqueName) == "" {
		step.TechniqueName = tech.Name
	}
	if strings.TrimSpace(step.Outcome) == "" {
		step.Outcome = OutcomeUnknown
	}
	if !validOutcomes[step.Outcome] {
		return fmt.Errorf("attack: invalid outcome %q", step.Outcome)
	}
	red := r.redactor()
	step.Target = sanitizeCleanupText(red, step.Target, 2048)
	step.TechniqueName = sanitizeCleanupText(red, step.TechniqueName, 256)
	step.Platform = sanitizeCleanupText(red, step.Platform, 64)
	refs, err := normalizeEvidenceRefs(step.EvidenceRefJSON, red)
	if err != nil {
		return err
	}
	step.EvidenceRefJSON = refs
	if err := step.Validate(); err != nil {
		return err
	}
	if err := r.Store.CreateAttackStep(ctx, step); err != nil {
		return fmt.Errorf("attack: create attack step: %w", err)
	}
	payload := map[string]any{
		"technique": step.TechniqueID,
		"tactic":    step.Tactic,
		"target":    step.Target,
		"outcome":   step.Outcome,
	}
	if err := r.appendEvent(ctx, step.RunID, step.NodeID, "attack_step_recorded", payload); err != nil {
		return err
	}
	return nil
}

// RegisterDetection upserts a detection rule with provenance/license/trust.
func (r *Recorder) RegisterDetection(ctx context.Context, rule domain.DetectionRule) error {
	if r == nil || r.Store == nil {
		return errors.New("attack: store is not configured")
	}
	if _, err := r.Store.UpsertDetectionRule(ctx, rule); err != nil {
		return fmt.Errorf("attack: register detection rule: %w", err)
	}
	return nil
}

// RegisterTTPSync upserts a KB TTP row sourced from an embedded or curator
// catalog with provenance/license/trust preserved.
func (r *Recorder) RegisterTTPSync(ctx context.Context, ttp domain.KB_TTP) error {
	if r == nil || r.Store == nil {
		return errors.New("attack: store is not configured")
	}
	if strings.TrimSpace(ttp.ID) == "" {
		ttp.ID = uuid.NewString()
	}
	ttp.TechniqueID = strings.ToUpper(strings.TrimSpace(ttp.TechniqueID))
	if !playbooks.IsVerifiedTechnique(ttp.TechniqueID) {
		return fmt.Errorf("attack: unknown ATT&CK technique %q", ttp.TechniqueID)
	}
	if _, err := r.Store.UpsertTTP(ctx, ttp); err != nil {
		return fmt.Errorf("attack: register TTP: %w", err)
	}
	return nil
}

var cleanupKindsAllowed = map[domain.CleanupKind]bool{
	domain.CleanupKindPersistence:   true,
	domain.CleanupKindAccount:       true,
	domain.CleanupKindFile:          true,
	domain.CleanupKindSession:       true,
	domain.CleanupKindCloudResource: true,
	domain.CleanupKindDNS:           true,
	domain.CleanupKindOther:         true,
}

// RegisterCleanupForPersistence is the single U2/U3 persistence registration
// API. It validates the cleanup rollback spec (required, bounded, redacted,
// fail-closed for unknown kinds or missing specs), creates the pending cleanup
// action first, then the persistence item linked to it in one transaction and
// appends the persistence_registered audit event. A persistence item can never
// be stored without a pending cleanup action.
func (r *Recorder) RegisterCleanupForPersistence(ctx context.Context, item domain.PersistenceItem, action domain.CleanupAction) error {
	if r == nil || r.Store == nil {
		return errors.New("attack: store is not configured")
	}
	now := r.now()
	if strings.TrimSpace(item.ID) == "" {
		item.ID = uuid.NewString()
	}
	if strings.TrimSpace(action.ID) == "" {
		action.ID = uuid.NewString()
	}
	if strings.TrimSpace(item.CleanupActionID) != "" && item.CleanupActionID != action.ID {
		return fmt.Errorf("attack: persistence item cleanup_action_id %q does not match cleanup action %q", item.CleanupActionID, action.ID)
	}
	item.CleanupActionID = action.ID
	item.RollbackStatus = domain.RollbackStatusPending
	if item.InstalledAt.IsZero() {
		item.InstalledAt = now
	}
	if item.CreatedAt.IsZero() {
		item.CreatedAt = now
	}
	item.UpdatedAt = now

	if action.EngagementID == "" {
		action.EngagementID = item.EngagementID
	}
	if action.RunID == "" {
		action.RunID = item.RunID
	}
	if action.EngagementID != item.EngagementID {
		return fmt.Errorf("attack: cleanup action engagement %q does not match persistence item engagement %q", action.EngagementID, item.EngagementID)
	}
	if action.RunID != "" && item.RunID != "" && action.RunID != item.RunID {
		return fmt.Errorf("attack: cleanup action run %q does not match persistence item run %q", action.RunID, item.RunID)
	}
	if !cleanupKindsAllowed[action.Kind] {
		return fmt.Errorf("attack: unsupported persistence cleanup kind %q", action.Kind)
	}
	if strings.TrimSpace(action.TargetRef) == "" {
		action.TargetRef = item.Target
	}
	red := r.redactor()
	item.Target = sanitizeCleanupText(red, item.Target, 2048)
	item.Description = sanitizeCleanupText(red, item.Description, 4096)
	item.DetectionGuidance = sanitizeCleanupText(red, item.DetectionGuidance, 4096)
	action.TargetRef = sanitizeCleanupText(red, action.TargetRef, 2048)
	commandJSON, err := prepareCleanupCommandJSON(action.Kind, action.CommandJSON, red)
	if err != nil {
		return err
	}
	action.CommandJSON = commandJSON
	action.Status = domain.CleanupStatusPending
	attestationJSON, err := sanitizeCleanupAttestationJSON(action.AttestationJSON, red)
	if err != nil {
		return err
	}
	action.AttestationJSON = attestationJSON
	if action.CreatedAt.IsZero() {
		action.CreatedAt = now
	}
	action.UpdatedAt = now

	if err := action.Validate(); err != nil {
		return fmt.Errorf("attack: invalid cleanup action: %w", err)
	}
	if err := item.Validate(); err != nil {
		return fmt.Errorf("attack: invalid persistence item: %w", err)
	}
	if err := r.Store.CreatePersistenceItemWithCleanup(ctx, item, action); err != nil {
		return fmt.Errorf("attack: create persistence item with cleanup: %w", err)
	}
	payload := map[string]any{
		"engagement_id":       item.EngagementID,
		"run_id":              item.RunID,
		"persistence_item_id": item.ID,
		"cleanup_action_id":   action.ID,
		"kind":                string(action.Kind),
		"technique_id":        item.TechniqueID,
		"target":              item.Target,
		"rollback_status":     string(domain.RollbackStatusPending),
	}
	if err := r.appendEvent(ctx, item.RunID, "", "persistence_registered", payload); err != nil {
		return err
	}
	return nil
}

func (r *Recorder) appendEvent(ctx context.Context, runID, nodeID, kind string, payload map[string]any) error {
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		id := strings.TrimSpace(runID)
		runPtr = &id
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("attack: encode %s event: %w", kind, err)
	}
	_, err = r.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          r.now(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     "attack",
		NodeID:      nodeID,
		PayloadJSON: string(b),
	})
	if err != nil {
		return fmt.Errorf("attack: append %s event: %w", kind, err)
	}
	return nil
}

// normalizeEvidenceRefs accepts an empty column, a JSON array of strings or a
// JSON null, redacts exact secrets and secret-like content from each reference,
// and returns the canonical array JSON. Raw target evidence stays readable;
// only credentials and known secret patterns are redacted.
func normalizeEvidenceRefs(raw string, red *vault.Redactor) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "null") {
		return "[]", nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return "", errors.New("attack: evidence_ref_json must be a JSON array of strings")
	}
	var refs []string
	if err := json.Unmarshal([]byte(trimmed), &refs); err != nil {
		return "", fmt.Errorf("attack: evidence_ref_json must be a JSON array of strings: %w", err)
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		out = append(out, sanitizeCleanupText(red, strings.TrimSpace(ref), 512))
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("attack: encode evidence refs: %w", err)
	}
	return string(b), nil
}

func truncateUTF8(v string, max int) string {
	if max <= 0 || len(v) <= max {
		return v
	}
	b := []byte(v[:max])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}
