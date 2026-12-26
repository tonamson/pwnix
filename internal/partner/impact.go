package partner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/impact"
	"pwnix/internal/scope"
	"pwnix/internal/store"
)

type AssignedTargetDescriptor struct {
	ID               string
	Kind             domain.AssignedTargetKind
	AuthorizationRef string
	Endpoints        []domain.AssignedTargetEndpoint
	CredentialRefs   []string
	Services         []domain.AssignedTargetService
	Recipients       []domain.AssignedRecipient
	Packages         []domain.AssignedPackage
	DemoUsers        []domain.AssignedDemoUser
}

func MapAssignedTargetKind(kind domain.TargetKind) (domain.AssignedTargetKind, error) {
	switch kind {
	case domain.TargetKindHoneypot:
		return domain.AssignedTargetHoneypot, nil
	case domain.TargetKindWeb, domain.TargetKindSaaS, domain.TargetKindK8s:
		return domain.AssignedTargetSandbox, nil
	case domain.TargetKindAD:
		return domain.AssignedTargetServer, nil
	default:
		return "", errors.New("partner: unsupported target kind")
	}
}

func validHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, c := range v {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func BuildAssignedTargetDescriptor(target domain.PartnerTarget, partner domain.PartnerEngagement) (AssignedTargetDescriptor, error) {
	if strings.TrimSpace(partner.AuthorizationRecordArtifactID) == "" {
		return AssignedTargetDescriptor{}, errors.New("partner: authorization artifact is required")
	}
	kind, err := MapAssignedTargetKind(partner.TargetKind)
	if err != nil {
		return AssignedTargetDescriptor{}, err
	}
	if strings.TrimSpace(target.CredentialRef) == "" {
		return AssignedTargetDescriptor{}, errors.New("partner: partner target requires credential_ref")
	}
	if target.Port < 1 || target.Port > 65535 {
		return AssignedTargetDescriptor{}, errors.New("partner: partner target requires a valid port")
	}
	if strings.ToLower(strings.TrimSpace(target.Protocol)) != "tcp" {
		return AssignedTargetDescriptor{}, ErrTorUnsupportedProtocol
	}
	if strings.TrimSpace(target.FingerprintKind) != string(domain.FingerprintProtocolBannerSHA256) || !validHex64(strings.TrimSpace(target.ExpectedFingerprint)) {
		return AssignedTargetDescriptor{}, errors.New("partner: partner target requires protocol_banner_sha256 fingerprint")
	}
	rawEndpoint := strings.TrimSpace(target.Endpoint)
	if rawEndpoint == "" {
		return AssignedTargetDescriptor{}, errors.New("partner: partner target endpoint is required")
	}
	if strings.Contains(rawEndpoint, "/") && !strings.Contains(rawEndpoint, "://") {
		return AssignedTargetDescriptor{}, errors.New("partner: CIDR or path endpoints are not allowed")
	}
	host, port, err := endpointHostAndPort(rawEndpoint, target.Port)
	if err != nil || port != target.Port {
		return AssignedTargetDescriptor{}, errors.New("partner: partner target endpoint must be a single host")
	}
	if strings.Contains(rawEndpoint, "://") {
		u, uerr := url.Parse(rawEndpoint)
		if uerr != nil || u.Hostname() == "" || strings.Contains(u.Path, "/") && u.Path != "/" {
			return AssignedTargetDescriptor{}, errors.New("partner: URL endpoint with path is not allowed")
		}
	}
	if strings.Contains(host, ":") && strings.HasPrefix(host, "[") {
		return AssignedTargetDescriptor{}, errors.New("partner: IPv6 endpoint requires explicit host")
	}
	return AssignedTargetDescriptor{
		ID: target.ID, Kind: kind, AuthorizationRef: partner.AuthorizationRecordArtifactID,
		Endpoints: []domain.AssignedTargetEndpoint{{
			Ref: target.ID, Host: host, Port: target.Port, Protocol: "tcp",
			FingerprintKind:     domain.FingerprintKind(target.FingerprintKind),
			ExpectedFingerprint: target.ExpectedFingerprint,
		}},
		CredentialRefs: []string{target.CredentialRef},
	}, nil
}

func descriptorToDomain(d AssignedTargetDescriptor) domain.AssignedTarget {
	return domain.AssignedTarget{
		ID: d.ID, Kind: d.Kind, AuthorizationRef: d.AuthorizationRef,
		Endpoints:      append([]domain.AssignedTargetEndpoint(nil), d.Endpoints...),
		CredentialRefs: append([]string(nil), d.CredentialRefs...),
	}
}

type AssignedTargetPolicy interface {
	Merge(ctx context.Context, engagementID, targetID string) (domain.AssignedTarget, error)
	Remove(ctx context.Context, engagementID, targetID string) error
}

type AssignedTargetRegistrar = AssignedTargetPolicy

type AssignedTargetService struct {
	Store   *store.Store
	Matcher *scope.Matcher
	Now     func() time.Time
}

func NewAssignedTargetPolicy(st *store.Store, matcher *scope.Matcher, now func() time.Time) *AssignedTargetService {
	if st == nil || matcher == nil {
		return nil
	}
	return &AssignedTargetService{Store: st, Matcher: matcher, Now: now}
}

var _ AssignedTargetPolicy = (*AssignedTargetService)(nil)
var _ AssignedTargetRegistrar = (*AssignedTargetService)(nil)

func (s *AssignedTargetService) Merge(ctx context.Context, engagementID, targetID string) (domain.AssignedTarget, error) {
	if s == nil || s.Store == nil || s.Matcher == nil {
		return domain.AssignedTarget{}, errors.New("partner: assigned target service is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	targetID = strings.TrimSpace(targetID)
	target, err := s.Store.GetPartnerTarget(ctx, targetID)
	if err != nil {
		return domain.AssignedTarget{}, err
	}
	if target.EngagementID != engagementID {
		return domain.AssignedTarget{}, errors.New("partner: target belongs to another engagement")
	}
	partnerRow, err := s.Store.GetPartnerEngagement(ctx, engagementID)
	if err != nil {
		return domain.AssignedTarget{}, err
	}
	desc, err := BuildAssignedTargetDescriptor(*target, *partnerRow)
	if err != nil {
		return domain.AssignedTarget{}, err
	}
	ep := desc.Endpoints[0]
	match := s.Matcher.CheckHost(ep.Host, ep.Port)
	if match.Excluded || !match.Allowed {
		return domain.AssignedTarget{}, ErrOutOfScope
	}
	cred, err := s.Store.GetCredential(ctx, target.CredentialRef)
	if err != nil || cred.EngagementID != engagementID {
		return domain.AssignedTarget{}, errors.New("partner: target credential is not owned by engagement")
	}
	pol, err := s.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return domain.AssignedTarget{}, err
	}
	var existing []domain.AssignedTarget
	if pol != nil && strings.TrimSpace(pol.AssignedTargetsJSON) != "" {
		if uerr := json.Unmarshal([]byte(pol.AssignedTargetsJSON), &existing); uerr != nil {
			return domain.AssignedTarget{}, errors.New("partner: existing assigned targets JSON is malformed")
		}
	}
	newTarget := descriptorToDomain(desc)
	replaced := false
	for i := range existing {
		if existing[i].ID == newTarget.ID {
			existing[i] = newTarget
			replaced = true
			break
		}
	}
	if !replaced {
		existing = append(existing, newTarget)
	}
	raw, err := json.Marshal(existing)
	if err != nil {
		return domain.AssignedTarget{}, err
	}
	if err := domain.ValidateAssignedTargetsJSON(raw); err != nil {
		return domain.AssignedTarget{}, err
	}
	if pol == nil {
		pol = &domain.EngagementPolicy{EngagementID: engagementID, ApprovalMode: domain.ApprovalModeRiskBased}
	}
	pol.EngagementID = engagementID
	pol.AssignedTargetsJSON = string(raw)
	pol.UpdatedAt = time.Now().UTC()
	if s.Now != nil {
		pol.UpdatedAt = s.Now().UTC()
	}
	if err := s.Store.UpsertEngagementPolicy(ctx, *pol); err != nil {
		return domain.AssignedTarget{}, err
	}
	return newTarget, nil
}

func (s *AssignedTargetService) Remove(ctx context.Context, engagementID, targetID string) error {
	if s == nil || s.Store == nil || s.Matcher == nil {
		return errors.New("partner: assigned target service is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	targetID = strings.TrimSpace(targetID)
	pol, err := s.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil {
		return err
	}
	var existing []domain.AssignedTarget
	if strings.TrimSpace(pol.AssignedTargetsJSON) != "" {
		if err := json.Unmarshal([]byte(pol.AssignedTargetsJSON), &existing); err != nil {
			return errors.New("partner: existing assigned targets JSON is malformed")
		}
	}
	filtered := existing[:0]
	for _, t := range existing {
		if t.ID != targetID {
			filtered = append(filtered, t)
		}
	}
	if len(filtered) == 0 {
		pol.AssignedTargetsJSON = ""
	} else {
		raw, err := json.Marshal(filtered)
		if err != nil {
			return err
		}
		if err := domain.ValidateAssignedTargetsJSON(raw); err != nil {
			return err
		}
		pol.AssignedTargetsJSON = string(raw)
	}
	if s.Now != nil {
		pol.UpdatedAt = s.Now().UTC()
	} else {
		pol.UpdatedAt = time.Now().UTC()
	}
	return s.Store.UpsertEngagementPolicy(ctx, *pol)
}

type ImpactExecutor interface {
	Execute(ctx context.Context, req impact.Request) (impact.Result, error)
}

type ImpactProofService struct {
	Store     *store.Store
	Impact    ImpactExecutor
	Targets   AssignedTargetRegistrar
	Artifacts *artifacts.Store
	Now       func() time.Time
}

type ImpactProofRequest struct {
	EngagementID, RunID, OperationID, NodeID, TargetID, EndpointRef, SessionID, Action, TargetPath string
	Destructive                                                                                    bool
	ConfirmationApprovalID, ConfirmationHash, ApprovalID, ApprovalHash                             string
	Timeout                                                                                        time.Duration
}

type DossierAction struct {
	Action, Status, BackupSHA256, AttestationJSON, CleanupActionID, AttackStepID, ConfirmationRef string
	Restored, Verified                                                                            bool
}

type ImpactDossier struct {
	OperationID     string          `json:"operation_id"`
	Actions         []DossierAction `json:"actions"`
	AchievedImpact  []string        `json:"achieved_impact"`
	Restored        bool            `json:"restored"`
	AttestationHash string          `json:"attestation_hash"`
	ArtifactID      string          `json:"artifact_id,omitempty"`
}

func (s *ImpactProofService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *ImpactProofService) Prove(ctx context.Context, req ImpactProofRequest) (ImpactDossier, error) {
	if s == nil || s.Store == nil || s.Impact == nil || s.Targets == nil {
		return ImpactDossier{}, errors.New("partner: impact proof service is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.OperationID = strings.TrimSpace(req.OperationID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.Action = strings.TrimSpace(req.Action)
	if req.EngagementID == "" || req.OperationID == "" || req.TargetID == "" || req.Action == "" {
		return ImpactDossier{}, errors.New("partner: engagement_id, operation_id, target_id and action are required")
	}
	target, err := s.Store.GetPartnerTarget(ctx, req.TargetID)
	if err != nil {
		return ImpactDossier{}, err
	}
	if target.EngagementID != req.EngagementID {
		return ImpactDossier{}, errors.New("partner: target belongs to another engagement")
	}
	endpointRef := strings.TrimSpace(req.EndpointRef)
	if endpointRef == "" {
		endpointRef = target.ID
	}
	if endpointRef != target.ID {
		return ImpactDossier{}, errors.New("partner: endpoint_ref does not match stored target")
	}
	descriptor, err := s.Targets.Merge(ctx, req.EngagementID, req.TargetID)
	if err != nil {
		return ImpactDossier{}, err
	}
	defer func() { _ = s.Targets.Remove(context.Background(), req.EngagementID, req.TargetID) }()
	timeout := req.Timeout
	if timeout == 0 {
		timeout = 120 * time.Second
	}
	result, err := s.Impact.Execute(ctx, impact.Request{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: descriptor.ID, EndpointRef: endpointRef, SessionID: req.SessionID,
		Action: req.Action, Destructive: req.Destructive, TargetPath: req.TargetPath,
		ConfirmationApprovalID: req.ConfirmationApprovalID, ConfirmationHash: req.ConfirmationHash,
		ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash, Timeout: timeout,
	})
	if err != nil {
		return ImpactDossier{}, err
	}
	if !result.Restored || !result.Verified || strings.TrimSpace(result.AttestationJSON) == "" {
		return ImpactDossier{}, errors.New("partner: impact action did not restore and verify")
	}
	sum := sha256.Sum256([]byte(result.AttestationJSON))
	attestationHash := hex.EncodeToString(sum[:])
	dossier := ImpactDossier{
		OperationID: req.OperationID,
		Actions: []DossierAction{{
			Action: result.Action, Status: result.Status, BackupSHA256: result.BackupSHA256,
			AttestationJSON: result.AttestationJSON, CleanupActionID: result.CleanupActionID,
			AttackStepID: result.AttackStepID, ConfirmationRef: result.ConfirmationRef,
			Restored: result.Restored, Verified: result.Verified,
		}},
		AchievedImpact: []string{result.Action},
		Restored:       result.Restored, AttestationHash: attestationHash,
	}
	if s.Artifacts != nil {
		raw, _ := json.Marshal(dossier)
		art, aerr := s.Artifacts.Put(ctx, req.RunID, "partner_impact_dossier:"+req.OperationID, domain.ArtifactGenerated, "application/json", raw)
		if aerr != nil {
			return ImpactDossier{}, aerr
		}
		dossier.ArtifactID = art.ID
	}
	if op, oerr := s.Store.GetPartnerOperation(ctx, req.OperationID); oerr == nil {
		op.ImpactDossierArtifactID = dossier.ArtifactID
		op.UpdatedAt = s.now()
		if uerr := s.Store.UpsertPartnerOperation(ctx, *op); uerr != nil {
			return ImpactDossier{}, uerr
		}
	}
	return dossier, nil
}

var _ = uuid.Nil
