package partner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/tor"
)

type TorProvider interface {
	BuildSpec(ctx context.Context, engagementID string) (sandbox.TorSpec, error)
	EnsureTor(ctx context.Context, engagementID string, spec sandbox.TorSpec) (sandbox.TorEndpoint, error)
	Retry(ctx context.Context, engagementID string, op func(context.Context) error) error
	Rotate(ctx context.Context, engagementID string) (domain.TorProfile, error)
}

type JumpSessionRequest struct {
	EngagementID  string
	RunID         string
	NodeID        string
	CredentialRef string
	Endpoint      string
}

type JumpProvider interface {
	EnsureJumpSession(ctx context.Context, req JumpSessionRequest) (sessionID string, err error)
	ExecInSession(ctx context.Context, sessionID string, cmd []string) (stdout []byte, exitCode int, err error)
}

type OperationService struct {
	Store       *store.Store
	Partner     *Service
	Approvals   *approval.Service
	Tor         TorProvider
	Jump        JumpProvider
	Resolver    Resolver
	Matcher     *scope.Matcher
	Guards      GuardProfilePusher
	TorSettings *tor.SettingsService
	Now         func() time.Time
}

type StartRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	Kind         string
	TargetID     string
	ApprovalID   string
	ApprovalHash string
}

type Operation struct {
	ID                      string `json:"id"`
	EngagementID            string `json:"engagement_id"`
	RunID                   string `json:"run_id"`
	NodeID                  string `json:"node_id"`
	Kind                    string `json:"kind"`
	Plane                   string `json:"plane"`
	Status                  string `json:"status"`
	FailureReason           string `json:"failure_reason"`
	JumpSessionID           string `json:"jump_session_id"`
	AnonymityProfileHash    string `json:"anonymity_profile_hash"`
	AnonymityProofID        string `json:"anonymity_proof_id"`
	ImpactDossierArtifactID string `json:"impact_dossier_artifact_id"`
}

func operationFromDomain(o domain.PartnerOperation) Operation {
	return Operation{
		ID: o.ID, EngagementID: o.EngagementID, RunID: o.RunID, NodeID: o.NodeID,
		Kind: o.Kind, Plane: o.Plane, Status: o.Status, FailureReason: o.FailureReason,
		JumpSessionID: o.JumpSessionID, AnonymityProfileHash: o.AnonymityProfileHash, AnonymityProofID: o.AnonymityProofID,
		ImpactDossierArtifactID: o.ImpactDossierArtifactID,
	}
}

func (s *OperationService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func validOperationKind(kind string) bool {
	switch kind {
	case "recon", "collection", "source_capture", "impact", "validation":
		return true
	}
	return false
}

func (s *OperationService) operationBindingHash(req StartRequest, plane domain.Plane, circuitGeneration int) string {
	payload := struct {
		EngagementID string `json:"engagement_id"`
		TargetID     string `json:"target_id"`
		Plane        string `json:"plane"`
		Kind         string `json:"kind"`
		RunID        string `json:"run_id"`
		NodeID       string `json:"node_id"`
		Circuit      int    `json:"circuit_generation"`
	}{req.EngagementID, req.TargetID, string(plane), req.Kind, req.RunID, req.NodeID, circuitGeneration}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *OperationService) validateDependencies() error {
	switch {
	case s == nil || s.Store == nil || s.Partner == nil || s.Approvals == nil:
		return errors.New("partner: operation service dependencies are not configured")
	case s.Tor == nil:
		return errors.New("partner: tor provider is required")
	case s.Jump == nil:
		return errors.New("partner: jump provider is required")
	case s.Resolver == nil:
		return ErrTorResolutionFailed
	case s.Matcher == nil:
		return ErrOutOfScope
	case s.Guards == nil:
		return tor.ErrTorUnavailable
	case s.TorSettings == nil:
		return ErrTorSettingsRequired
	}
	return nil
}

func (s *OperationService) Start(ctx context.Context, req StartRequest) (Operation, error) {
	if err := s.validateDependencies(); err != nil {
		return Operation{}, err
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	if req.EngagementID == "" || !validOperationKind(req.Kind) || req.TargetID == "" {
		return Operation{}, errors.New("partner: engagement_id, target_id and valid kind are required")
	}
	partnerRow, err := s.Store.GetPartnerEngagement(ctx, req.EngagementID)
	if err != nil {
		return Operation{}, err
	}
	profile, perr := s.Store.GetTorProfile(ctx, req.EngagementID)
	if perr != nil || profile == nil || !profile.Enabled || len(profile.SocksPasswordEncrypted) == 0 {
		return Operation{}, tor.ErrTorProfileRequired
	}
	settings, serr := s.Store.GetTorSettings(ctx)
	if serr != nil {
		return Operation{}, serr
	}
	if settings.ControlEnabled && len(settings.ControlPasswordEncrypted) == 0 {
		return Operation{}, tor.ErrTorControlUnavailable
	}
	if _, cerr := s.TorSettings.ControlPassword(ctx); cerr != nil && settings.ControlEnabled {
		return Operation{}, cerr
	}
	target, terr := s.Store.GetPartnerTarget(ctx, req.TargetID)
	if terr != nil {
		return Operation{}, terr
	}
	if target.EngagementID != req.EngagementID {
		return Operation{}, errors.New("partner: target belongs to another engagement")
	}
	jumpPolicy := JumpHostPolicy{}
	if partnerRow.EgressMode == domain.PartnerEgressTorOrJump && partnerRow.JumpHostEndpoint != "" && partnerRow.JumpHostCredentialRef != "" {
		jumpPolicy = JumpHostPolicy{Allowed: true, Endpoint: partnerRow.JumpHostEndpoint, CredentialRef: partnerRow.JumpHostCredentialRef}
	}
	decision, derr := SelectPlane(ctx, *target, s.Matcher, s.Resolver, jumpPolicy)
	if derr != nil {
		return Operation{}, derr
	}
	now := s.nowUTC()
	op := domain.PartnerOperation{
		ID: uuid.NewString(), EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		Kind: req.Kind, Plane: string(decision.Plane), Status: "preflight",
		CreatedAt: now, UpdatedAt: now,
	}
	fail := func(cause error) (Operation, error) {
		op.Status = "failed"
		op.FailureReason = cause.Error()
		op.EndedAt = s.nowUTC()
		op.UpdatedAt = op.EndedAt
		if uerr := s.Store.UpsertPartnerOperation(ctx, op); uerr != nil {
			return Operation{}, fmt.Errorf("%v (and persist failure failed: %w)", cause, uerr)
		}
		return operationFromDomain(op), cause
	}
	bindingHash := s.operationBindingHash(req, decision.Plane, profile.CircuitGeneration)
	op.AnonymityProfileHash = bindingHash
	if err := s.Store.UpsertPartnerOperation(ctx, op); err != nil {
		return Operation{}, err
	}
	switch decision.Plane {
	case domain.PlaneTor:
		spec, bErr := s.Tor.BuildSpec(ctx, req.EngagementID)
		if bErr != nil {
			return fail(fmt.Errorf("partner: build tor spec: %w", bErr))
		}
		if rErr := s.Tor.Retry(ctx, req.EngagementID, func(rctx context.Context) error {
			_, eErr := s.Tor.EnsureTor(rctx, req.EngagementID, spec)
			return eErr
		}); rErr != nil {
			if errors.Is(rErr, tor.ErrTorExitBlocked) {
				return fail(rErr)
			}
			return fail(fmt.Errorf("%w: %v", tor.ErrTorUnavailable, rErr))
		}
	case domain.PlaneJump:
		if !jumpPolicy.Allowed {
			return fail(ErrPrivateTargetRequiresJump)
		}
		sessionID, jErr := s.Jump.EnsureJumpSession(ctx, JumpSessionRequest{
			EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
			CredentialRef: jumpPolicy.CredentialRef, Endpoint: jumpPolicy.Endpoint,
		})
		if jErr != nil {
			return fail(jErr)
		}
		op.JumpSessionID = sessionID
	default:
		return fail(ErrTorUnsupportedNetworkMode)
	}
	reqJSON, _ := json.Marshal(map[string]any{
		"engagement_id": req.EngagementID, "target_id": req.TargetID, "plane": decision.Plane,
		"kind": req.Kind, "run_id": req.RunID, "node_id": req.NodeID,
		"circuit_generation": profile.CircuitGeneration,
	})
	approvalReq := approval.RequestInput{
		EngagementID: req.EngagementID, ApprovalKind: domain.ApprovalKindPartnerOperation,
		RunID: req.RunID, NodeID: req.NodeID, Description: "Partner operation: " + req.Kind,
		Risk: "high", ProposedActionJSON: string(reqJSON), InvocationHash: bindingHash,
	}
	if strings.TrimSpace(req.ApprovalID) == "" {
		ap, aerr := s.Approvals.Request(ctx, approvalReq)
		if aerr != nil {
			return fail(aerr)
		}
		op.Status = "awaiting_approval"
		op.UpdatedAt = s.nowUTC()
		if err := s.Store.UpsertPartnerOperation(ctx, op); err != nil {
			return Operation{}, err
		}
		opCopy := op
		_ = ap
		return operationFromDomain(opCopy), nil
	}
	if _, cerr := s.Approvals.Consume(ctx, req.ApprovalID, req.ApprovalHash, "partner", "partner_operation:"+op.ID); cerr != nil {
		return fail(cerr)
	}
	op.Status = "running"
	op.StartedAt = s.nowUTC()
	op.UpdatedAt = op.StartedAt
	if err := s.Store.UpsertPartnerOperation(ctx, op); err != nil {
		return Operation{}, err
	}
	return operationFromDomain(op), nil
}

func (s *OperationService) Get(ctx context.Context, id string) (Operation, error) {
	if s == nil || s.Store == nil {
		return Operation{}, errors.New("partner: store is not configured")
	}
	row, err := s.Store.GetPartnerOperation(ctx, strings.TrimSpace(id))
	if err != nil {
		return Operation{}, err
	}
	return operationFromDomain(*row), nil
}

func (s *OperationService) ListByEngagement(ctx context.Context, engagementID string) ([]Operation, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("partner: store is not configured")
	}
	rows, err := s.Store.ListPartnerOperationsByEngagement(ctx, strings.TrimSpace(engagementID))
	if err != nil {
		return nil, err
	}
	out := make([]Operation, 0, len(rows))
	for _, row := range rows {
		out = append(out, operationFromDomain(row))
	}
	return out, nil
}

func (s *OperationService) RecordFailure(ctx context.Context, id, reason string) error {
	if s == nil || s.Store == nil {
		return errors.New("partner: store is not configured")
	}
	row, err := s.Store.GetPartnerOperation(ctx, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	now := s.nowUTC()
	row.Status = "failed"
	row.FailureReason = strings.TrimSpace(reason)
	row.EndedAt = now
	row.UpdatedAt = now
	return s.Store.UpsertPartnerOperation(ctx, *row)
}
