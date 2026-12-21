package attack

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
)

// ServiceTechniqueIDs is the curated set of verified ATT&CK technique IDs
// recorded by U3 service hooks (C2 listeners, pivot routes, lateral tool
// transfer, remote access software and persistence teardown). Every ID must
// exist in the U2 verified playbook map; tests assert this set stays verified.
var ServiceTechniqueIDs = []string{
	"T1071", "T1571", "T1572", "T1570", "T1219",
	"T1053", "T1053.005", "T1136", "T1136.001", "T1547", "T1547.001",
	"T1033", "T1082", "T1057", "T1049",
}

// ServiceStepInput is one non-tool ATT&CK observation emitted by U3 service
// hooks (Sliver/Caldera/Metasploit/pivot/etc.).
type ServiceStepInput struct {
	EngagementID    string
	RunID           string
	NodeID          string
	SessionID       string
	InvocationID    string
	TechniqueID     string
	TechniqueName   string
	Platform        string
	Target          string
	Outcome         string
	EvidenceRefs    []string
	EvidenceRefJSON string
}

// RecordServiceStep records one service ATT&CK step through the single Recorder
// (same attack_steps table and attack_step_recorded event as U2 tool hooks).
// Technique IDs and tactics are validated against the verified map.
func (r *Recorder) RecordServiceStep(ctx context.Context, in ServiceStepInput) error {
	if r == nil || r.Store == nil {
		return errors.New("attack: store is not configured")
	}
	techID := strings.ToUpper(strings.TrimSpace(in.TechniqueID))
	tech, ok := playbooks.LookupTechnique(techID)
	if !ok {
		return fmt.Errorf("attack: unknown service ATT&CK technique %q", in.TechniqueID)
	}
	red := r.redactor()
	target := sanitizeCleanupText(red, strings.TrimSpace(in.Target), 2048)
	if target == "" {
		target = "service"
	}
	outcome := strings.TrimSpace(in.Outcome)
	if outcome == "" {
		outcome = OutcomeSuccess
	}
	if !validOutcomes[outcome] {
		return fmt.Errorf("attack: invalid outcome %q", outcome)
	}
	refJSON, err := normalizeEvasionEvidenceRefs(in.EvidenceRefs, in.EvidenceRefJSON, red)
	if err != nil {
		return err
	}
	platform := sanitizeCleanupText(red, strings.TrimSpace(in.Platform), 64)
	if platform == "" {
		platform = "linux"
	}
	name := strings.TrimSpace(in.TechniqueName)
	if name == "" {
		name = tech.Name
	}
	step := domain.AttackStep{
		ID:              uuid.NewString(),
		EngagementID:    strings.TrimSpace(in.EngagementID),
		RunID:           strings.TrimSpace(in.RunID),
		NodeID:          strings.TrimSpace(in.NodeID),
		InvocationID:    strings.TrimSpace(in.InvocationID),
		SessionID:       strings.TrimSpace(in.SessionID),
		Tactic:          tech.Tactic,
		TechniqueID:     tech.ID,
		TechniqueName:   sanitizeCleanupText(red, name, 256),
		Platform:        platform,
		Target:          target,
		Outcome:         outcome,
		Timestamp:       r.now(),
		EvidenceRefJSON: refJSON,
	}
	return r.RecordStep(ctx, step)
}

// ServiceTechniqueMetadata exposes verified metadata for service hooks.
func ServiceTechniqueMetadata(id string) (playbooks.Technique, bool) {
	return playbooks.LookupTechnique(strings.ToUpper(strings.TrimSpace(id)))
}
