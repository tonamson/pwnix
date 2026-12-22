package verify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Verification service (V2 U1 Task 9).
//
// A finding is verified only by matching lab_replica PoC replay passes.
// MinLabReplays configures the standard policy (<=0 defaults to 1). Findings
// with VerificationPolicy == "research_repro" always require at least two
// matching lab_replica passes regardless of MinLabReplays, so a single
// research pass never auto-verifies. in_scope_target passes are recorded as
// evidence but never verify; fail/error runs never verify.
//
// The canonical replay identity is sha256(poc id + script artifact id +
// expected check JSON). Every pass run snapshots that hash in poc_runs so a
// later edit to the PoC cannot reuse stale replays.

var (
	// ErrResearchHookNotConfigured is returned by MarkVerifiedFromResearch
	// until U5 Task 11 installs the research verification hook.
	ErrResearchHookNotConfigured = errors.New("verify: research verification hook not configured")
	// ErrVerificationIncomplete is reserved for research verification paths
	// that have fewer matching lab_replica passes than required.
	ErrVerificationIncomplete = errors.New("verify: verification incomplete")
)

const (
	eventKindPOCReplayed     = "poc_replayed"
	eventKindFindingVerified = "finding_verified"
	eventKindFindingOverride = "finding_override"
)

// POCRun aliases domain.POCRun so engine VerificationRunner integrations can
// name the recorded replay result through the verify package without a second
// parallel type.
type POCRun = domain.POCRun

// FindingEventHook is the optional best-effort callback invoked after finding
// create/verify commits. It is declared here (not in engine) so verify never
// imports engine; panics are recovered and hook problems never fail finding
// creation or verification.
type FindingEventHook func(ctx context.Context, finding domain.Finding, eventKind string)

// Service coordinates finding/evidence/PoC persistence with the verification
// gate. Store is required; Now (UTC) is injectable for deterministic tests.
type Service struct {
	Store         *store.Store
	Now           func() time.Time
	MinLabReplays int
	// OnFindingEvent is an optional best-effort notification hook invoked with
	// domain.NotificationEventNewFinding after CreateFinding commits and with
	// domain.NotificationEventFindingVerified after RecordPOCRun transitions a
	// finding to verified. Nil is a no-op.
	OnFindingEvent FindingEventHook
}

func (s *Service) emitFindingEvent(ctx context.Context, finding domain.Finding, eventKind string) {
	if s == nil || s.OnFindingEvent == nil {
		return
	}
	defer func() { _ = recover() }()
	s.OnFindingEvent(ctx, finding, eventKind)
}

func (s *Service) check(ctx context.Context) error {
	if s == nil || s.Store == nil {
		return errors.New("verify: store is required")
	}
	if ctx == nil {
		return errors.New("verify: context is required")
	}
	return ctx.Err()
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func formatVerifyTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

// VerificationHash computes the canonical replay/verification hash:
// sha256(poc id + script artifact id + expected check JSON). U4/U5 reuse this
// exact formula for the pocs.verification_hash gate.
func VerificationHash(pocID, scriptArtifactID, expectedCheckJSON string) string {
	sum := sha256.Sum256([]byte(pocID + scriptArtifactID + expectedCheckJSON))
	return hex.EncodeToString(sum[:])
}

// RequiredLabReplays returns the number of matching lab_replica passing runs
// required to verify f. Standard findings use max(1, MinLabReplays);
// research_repro findings use max(2, max(1, MinLabReplays)).
func (s *Service) RequiredLabReplays(f domain.Finding) int {
	min := 1
	if s != nil && s.MinLabReplays > 0 {
		min = s.MinLabReplays
	}
	if domain.EffectiveVerificationPolicy(f.VerificationPolicy) == domain.VerificationPolicyResearchRepro {
		if min < 2 {
			return 2
		}
	}
	return min
}

// CreateFinding persists a canonical finding, generating an ID and defaults
// (candidate status, standard verification policy, timestamps) when omitted.
func (s *Service) CreateFinding(ctx context.Context, f domain.Finding) (domain.Finding, error) {
	if err := s.check(ctx); err != nil {
		return domain.Finding{}, err
	}
	now := s.nowUTC()
	if strings.TrimSpace(f.ID) == "" {
		f.ID = uuid.NewString()
	}
	if f.Status == "" {
		f.Status = domain.FindingStatusCandidate
	}
	f.VerificationPolicy = domain.EffectiveVerificationPolicy(f.VerificationPolicy)
	if f.CreatedAt.IsZero() {
		f.CreatedAt = now
	}
	if f.UpdatedAt.IsZero() {
		f.UpdatedAt = f.CreatedAt
	}
	if err := s.Store.CreateFinding(ctx, f); err != nil {
		return domain.Finding{}, err
	}
	created, err := s.Store.GetFinding(ctx, f.ID)
	if err != nil {
		return domain.Finding{}, err
	}
	s.emitFindingEvent(ctx, *created, domain.NotificationEventNewFinding)
	return *created, nil
}

// AddEvidence persists evidence. When FindingID is set the finding must exist
// and the evidence engagement must match the finding engagement; an empty
// EngagementID is filled from the finding.
func (s *Service) AddEvidence(ctx context.Context, e domain.Evidence) (domain.Evidence, error) {
	if err := s.check(ctx); err != nil {
		return domain.Evidence{}, err
	}
	now := s.nowUTC()
	if strings.TrimSpace(e.ID) == "" {
		e.ID = uuid.NewString()
	}
	if strings.TrimSpace(e.FindingID) != "" {
		f, err := s.Store.GetFinding(ctx, e.FindingID)
		if err != nil {
			return domain.Evidence{}, err
		}
		if e.EngagementID == "" {
			e.EngagementID = f.EngagementID
		} else if e.EngagementID != f.EngagementID {
			return domain.Evidence{}, fmt.Errorf("verify: evidence engagement %s does not match finding engagement %s", e.EngagementID, f.EngagementID)
		}
	}
	if e.Trust == "" {
		e.Trust = domain.EvidenceTrustUntrusted
	}
	if strings.TrimSpace(e.ProvenanceJSON) == "" {
		e.ProvenanceJSON = "{}"
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	if err := s.Store.CreateEvidence(ctx, e); err != nil {
		return domain.Evidence{}, err
	}
	return e, nil
}

// SubmitPOC persists a PoC for an existing finding, generating an ID and
// draft/default metadata when omitted.
func (s *Service) SubmitPOC(ctx context.Context, p domain.POC) (domain.POC, error) {
	if err := s.check(ctx); err != nil {
		return domain.POC{}, err
	}
	now := s.nowUTC()
	if strings.TrimSpace(p.ID) == "" {
		p.ID = uuid.NewString()
	}
	if p.Status == "" {
		p.Status = domain.POCStatusDraft
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = p.CreatedAt
	}
	if _, err := s.Store.GetFinding(ctx, p.FindingID); err != nil {
		return domain.POC{}, err
	}
	if err := s.Store.CreatePOC(ctx, p); err != nil {
		return domain.POC{}, err
	}
	created, err := s.Store.GetPOC(ctx, p.ID)
	if err != nil {
		return domain.POC{}, err
	}
	return *created, nil
}

type lastRunRecord struct {
	POCRunID           string `json:"poc_run_id"`
	FindingID          string `json:"finding_id"`
	POCID              string `json:"poc_id"`
	RunID              string `json:"run_id,omitempty"`
	InvocationID       string `json:"invocation_id,omitempty"`
	Mode               string `json:"mode"`
	Result             string `json:"result"`
	VerificationHash   string `json:"verification_hash"`
	PassingLabReplays  int    `json:"passing_lab_replays"`
	RequiredLabReplays int    `json:"required_lab_replays"`
	RecordedAt         string `json:"recorded_at"`
}

type verificationRecord struct {
	Status             string `json:"status"`
	VerificationPolicy string `json:"verification_policy"`
	POCID              string `json:"poc_id"`
	POCRunID           string `json:"poc_run_id"`
	VerificationHash   string `json:"verification_hash"`
	Mode               string `json:"mode"`
	Result             string `json:"result"`
	PassingLabReplays  int    `json:"passing_lab_replays"`
	RequiredLabReplays int    `json:"required_lab_replays"`
	OperatorOverride   bool   `json:"operator_override"`
	VerifiedAt         string `json:"verified_at"`
}

type pocReplayedPayload struct {
	FindingID          string `json:"finding_id"`
	POCID              string `json:"poc_id"`
	POCRunID           string `json:"poc_run_id"`
	RunID              string `json:"run_id,omitempty"`
	Mode               string `json:"mode"`
	Result             string `json:"result"`
	VerificationHash   string `json:"verification_hash"`
	PassingLabReplays  int    `json:"passing_lab_replays"`
	RequiredLabReplays int    `json:"required_lab_replays"`
}

type findingVerifiedPayload struct {
	FindingID          string `json:"finding_id"`
	POCID              string `json:"poc_id"`
	POCRunID           string `json:"poc_run_id"`
	Severity           string `json:"severity"`
	Status             string `json:"status"`
	VerificationPolicy string `json:"verification_policy"`
	VerificationHash   string `json:"verification_hash"`
	PassingLabReplays  int    `json:"passing_lab_replays"`
	RequiredLabReplays int    `json:"required_lab_replays"`
}

type findingOverridePayload struct {
	FindingID          string `json:"finding_id"`
	PreviousStatus     string `json:"previous_status"`
	Status             string `json:"status"`
	Reason             string `json:"reason"`
	VerificationPolicy string `json:"verification_policy"`
}

// RecordPOCRun atomically records one replay run, counts matching
// lab_replica passes for the same canonical replay identity, updates the PoC
// and finding when the policy threshold is met, and appends hash-chained
// events (poc_replayed, plus finding_verified on the transition to verified).
// in_scope_target passes and fail/error runs never verify; rejected findings
// are never auto-verified.
func (s *Service) RecordPOCRun(ctx context.Context, run domain.POCRun) (domain.POCRun, error) {
	if err := s.check(ctx); err != nil {
		return domain.POCRun{}, err
	}
	now := s.nowUTC()
	if strings.TrimSpace(run.ID) == "" {
		run.ID = uuid.NewString()
	}
	if run.StartedAt.IsZero() {
		run.StartedAt = now
	} else {
		run.StartedAt = run.StartedAt.UTC()
	}
	if run.EndedAt.IsZero() {
		run.EndedAt = run.StartedAt
	} else {
		run.EndedAt = run.EndedAt.UTC()
	}

	var out domain.POCRun
	var eventFinding domain.Finding
	verifiedFinding := false
	err := s.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		finding, err := s.Store.GetFindingTx(ctx, conn, run.FindingID)
		if err != nil {
			return err
		}
		poc, err := s.Store.GetPOCTx(ctx, conn, run.POCID)
		if err != nil {
			return err
		}
		if poc.FindingID != finding.ID {
			return fmt.Errorf("verify: poc %s does not belong to finding %s", poc.ID, finding.ID)
		}
		run.VerificationHash = VerificationHash(poc.ID, poc.ScriptArtifactID, poc.ExpectedCheckJSON)
		if err := run.Validate(); err != nil {
			return err
		}
		created, err := s.Store.CreatePOCRunTx(ctx, conn, run)
		if err != nil {
			return err
		}
		created.VerificationHash = run.VerificationHash

		passing, err := s.Store.CountMatchingLabReplicaPassesTx(ctx, conn, poc.ID, poc.ScriptArtifactID, poc.ExpectedCheckJSON, finding.EngagementID)
		if err != nil {
			return err
		}
		required := s.RequiredLabReplays(*finding)

		lastRunRaw, err := json.Marshal(lastRunRecord{
			POCRunID: created.ID, FindingID: finding.ID, POCID: poc.ID,
			RunID: created.RunID, InvocationID: created.InvocationID,
			Mode: string(created.Mode), Result: string(created.Result),
			VerificationHash:  created.VerificationHash,
			PassingLabReplays: passing, RequiredLabReplays: required,
			RecordedAt: formatVerifyTime(now),
		})
		if err != nil {
			return fmt.Errorf("verify: encode last_run_json: %w", err)
		}

		shouldVerify := created.Result == domain.POCRunResultPass &&
			created.Mode == domain.POCRunModeLabReplica &&
			passing >= required

		if shouldVerify {
			updatedPOC := *poc
			updatedPOC.Status = domain.POCStatusVerified
			updatedPOC.VerificationHash = created.VerificationHash
			updatedPOC.LastRunJSON = string(lastRunRaw)
			updatedPOC.UpdatedAt = now
			if err := s.Store.UpdatePOCTx(ctx, conn, updatedPOC); err != nil {
				return err
			}
			if finding.Status != domain.FindingStatusRejected && finding.Status != domain.FindingStatusVerified {
				recordRaw, err := json.Marshal(verificationRecord{
					Status: "verified", VerificationPolicy: domain.EffectiveVerificationPolicy(finding.VerificationPolicy),
					POCID: poc.ID, POCRunID: created.ID, VerificationHash: created.VerificationHash,
					Mode: string(created.Mode), Result: string(created.Result),
					PassingLabReplays: passing, RequiredLabReplays: required,
					OperatorOverride: false, VerifiedAt: formatVerifyTime(now),
				})
				if err != nil {
					return fmt.Errorf("verify: encode verification_record_json: %w", err)
				}
				if err := s.Store.UpdateFindingVerificationTx(ctx, conn, finding.ID, domain.FindingStatusVerified, string(recordRaw), now); err != nil {
					return err
				}
				eventFinding = *finding
				eventFinding.Status = domain.FindingStatusVerified
				verifiedFinding = true
			}
		} else {
			updatedPOC := *poc
			updatedPOC.LastRunJSON = string(lastRunRaw)
			if (created.Result == domain.POCRunResultFail || created.Result == domain.POCRunResultError) &&
				poc.Status == domain.POCStatusDraft {
				updatedPOC.Status = domain.POCStatusFailed
			}
			updatedPOC.UpdatedAt = now
			if err := s.Store.UpdatePOCTx(ctx, conn, updatedPOC); err != nil {
				return err
			}
		}

		var runPtr *string
		if finding.RunID != "" {
			rid := finding.RunID
			runPtr = &rid
		}
		pocPayload, err := json.Marshal(pocReplayedPayload{
			FindingID: finding.ID, POCID: poc.ID, POCRunID: created.ID,
			RunID: created.RunID, Mode: string(created.Mode), Result: string(created.Result),
			VerificationHash:  created.VerificationHash,
			PassingLabReplays: passing, RequiredLabReplays: required,
		})
		if err != nil {
			return fmt.Errorf("verify: encode poc_replayed event: %w", err)
		}
		if _, err := s.Store.AppendEventTx(ctx, conn, domain.Event{
			RunID: runPtr, Ts: now, Kind: eventKindPOCReplayed,
			ActorType: domain.EventActorSystem, ActorID: "verifier",
			NodeID: finding.NodeID, PayloadJSON: string(pocPayload),
		}); err != nil {
			return err
		}
		if verifiedFinding {
			verifiedPayload, err := json.Marshal(findingVerifiedPayload{
				FindingID: finding.ID, POCID: poc.ID, POCRunID: created.ID,
				Severity: string(finding.Severity), Status: string(domain.FindingStatusVerified),
				VerificationPolicy: domain.EffectiveVerificationPolicy(finding.VerificationPolicy),
				VerificationHash:   created.VerificationHash,
				PassingLabReplays:  passing, RequiredLabReplays: required,
			})
			if err != nil {
				return fmt.Errorf("verify: encode finding_verified event: %w", err)
			}
			if _, err := s.Store.AppendEventTx(ctx, conn, domain.Event{
				RunID: runPtr, Ts: now, Kind: eventKindFindingVerified,
				ActorType: domain.EventActorSystem, ActorID: "verifier",
				NodeID: finding.NodeID, PayloadJSON: string(verifiedPayload),
			}); err != nil {
				return err
			}
		}
		out = created
		return nil
	})
	if err != nil {
		return domain.POCRun{}, err
	}
	if verifiedFinding {
		if updated, getErr := s.Store.GetFinding(ctx, eventFinding.ID); getErr == nil && updated != nil {
			eventFinding = *updated
		}
		s.emitFindingEvent(ctx, eventFinding, domain.NotificationEventFindingVerified)
	}
	return out, nil
}

// OverrideFinding records an operator override reason and moves the finding
// to status. The reason must be non-empty and bounded. Rejected findings are
// terminal and cannot be overridden. Status update and finding_override event
// commit atomically.
func (s *Service) OverrideFinding(ctx context.Context, findingID string, status domain.FindingStatus, reason string) error {
	if err := s.check(ctx); err != nil {
		return err
	}
	if !status.Valid() {
		return fmt.Errorf("verify: unknown finding status %q", status)
	}
	if err := domain.ValidateFindingReason(reason); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	now := s.nowUTC()
	return s.Store.WithImmediateTx(ctx, func(conn *sql.Conn) error {
		finding, err := s.Store.GetFindingTx(ctx, conn, findingID)
		if err != nil {
			return err
		}
		if !finding.Status.CanTransitionTo(status) {
			return fmt.Errorf("%w: finding %s cannot transition from %s to %s", store.ErrConflict, findingID, finding.Status, status)
		}
		if err := s.Store.UpdateFindingStatusTx(ctx, conn, findingID, status, now); err != nil {
			return err
		}
		var runPtr *string
		if finding.RunID != "" {
			rid := finding.RunID
			runPtr = &rid
		}
		payload, err := json.Marshal(findingOverridePayload{
			FindingID: finding.ID, PreviousStatus: string(finding.Status),
			Status: string(status), Reason: vault.NewRedactor().RedactString(reason),
			VerificationPolicy: domain.EffectiveVerificationPolicy(finding.VerificationPolicy),
		})
		if err != nil {
			return fmt.Errorf("verify: encode finding_override event: %w", err)
		}
		_, err = s.Store.AppendEventTx(ctx, conn, domain.Event{
			RunID: runPtr, Ts: now, Kind: eventKindFindingOverride,
			ActorType: domain.EventActorOperator, ActorID: "operator",
			NodeID: finding.NodeID, PayloadJSON: string(payload),
		})
		return err
	})
}

// MarkVerifiedFromResearch is the U5 Task 11 extension hook. Until that task
// implements research verification it fails closed with
// ErrResearchHookNotConfigured.
func (s *Service) MarkVerifiedFromResearch(ctx context.Context, findingID string, runIDs []string, reason string) error {
	return ErrResearchHookNotConfigured
}
