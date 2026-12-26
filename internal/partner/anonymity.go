package partner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/tor"
)

var ErrProofRequired = errors.New("partner: anonymity proof required")

type ProofClient interface {
	CircuitStatus(ctx context.Context) ([]tor.Circuit, error)
}

type ProofService struct {
	Store     *store.Store
	Tor       ProofClient
	Leaks     LeakRunner
	Partner   *Service
	Artifacts *artifacts.Store
	Now       func() time.Time
}

type ProofRequest struct {
	EngagementID string
	RunID        string
	OperationID  string
}

func (s *ProofService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *ProofService) Collect(ctx context.Context, req ProofRequest) (domain.AnonymityProof, error) {
	if s == nil || s.Store == nil || s.Leaks == nil {
		return domain.AnonymityProof{}, ErrProofRequired
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	if req.EngagementID == "" {
		return domain.AnonymityProof{}, errors.New("partner: engagement_id is required")
	}
	profile, err := s.Store.GetTorProfile(ctx, req.EngagementID)
	if err != nil || profile == nil || !profile.Enabled || len(profile.SocksPasswordEncrypted) == 0 {
		return domain.AnonymityProof{}, tor.ErrTorProfileRequired
	}
	settings, serr := s.Store.GetTorSettings(ctx)
	if serr != nil {
		return domain.AnonymityProof{}, serr
	}
	proof := domain.AnonymityProof{
		ID: uuid.NewString(), EngagementID: req.EngagementID, RunID: req.RunID, OperationID: req.OperationID,
		CircuitGeneration: profile.CircuitGeneration, ExitFingerprintHash: profile.ExitFingerprintHash,
		Status: "inconclusive", CreatedAt: s.now(), LeakChecksJSON: "[]",
	}
	if s.Partner != nil && s.Partner.Tor != nil {
		if creds, cerr := s.Partner.Tor.Resolve(ctx, req.EngagementID); cerr == nil {
			proof.SocksCredentialHash = tor.CredentialHash(creds)
		}
	}
	persist := func() (domain.AnonymityProof, error) {
		proof.UpdatedAt = s.now()
		if serr := s.Store.UpsertAnonymityProof(ctx, proof); serr != nil {
			return domain.AnonymityProof{}, serr
		}
		return proof, nil
	}
	if !settings.ControlEnabled || len(settings.ControlPasswordEncrypted) == 0 {
		proof.Status = "inconclusive"
		proof.LeakChecksJSON = "[]"
		if _, err := persist(); err != nil {
			return domain.AnonymityProof{}, err
		}
		return proof, ErrProofRequired
	}
	report, rerr := s.Leaks.Run(ctx, LeakRequest{EngagementID: req.EngagementID, OperationID: req.OperationID})
	if rerr != nil {
		return domain.AnonymityProof{}, rerr
	}
	rawChecks, _ := json.Marshal(report.Checks)
	proof.LeakChecksJSON = string(rawChecks)
	var fpParts []string
	if s.Tor != nil {
		circuits, cerr := s.Tor.CircuitStatus(ctx)
		if cerr != nil {
			return domain.AnonymityProof{}, cerr
		}
		for _, c := range circuits {
			if strings.TrimSpace(c.ExitFingerprint) != "" {
				fpParts = append(fpParts, c.ExitFingerprint)
			}
		}
		sort.Strings(fpParts)
		sum := sha256.Sum256([]byte(strings.Join(fpParts, "\n")))
		proof.ExitFingerprintHash = hex.EncodeToString(sum[:])
	}
	proof.Status = report.Status
	if s.Artifacts != nil {
		evidence, _ := json.Marshal(map[string]any{"status": report.Status, "leaks": report.Leaks, "checks": report.Checks})
		if art, aerr := s.Artifacts.Put(ctx, req.RunID, "anonymity_proof:"+proof.ID, domain.ArtifactGenerated, "application/json", evidence); aerr == nil {
			proof.EvidenceArtifactID = art.ID
		}
	}
	if _, err := persist(); err != nil {
		return domain.AnonymityProof{}, err
	}
	if report.Status != "passed" {
		return proof, ErrProofRequired
	}
	return proof, nil
}

func (s *ProofService) AttachPartnerConfirmation(ctx context.Context, proofID, artifactID, confirmedBy string) error {
	if s == nil || s.Store == nil {
		return errors.New("partner: proof service is not configured")
	}
	proofID = strings.TrimSpace(proofID)
	artifactID = strings.TrimSpace(artifactID)
	confirmedBy = strings.TrimSpace(confirmedBy)
	if proofID == "" || artifactID == "" || confirmedBy == "" {
		return errors.New("partner: proof id, artifact id and confirmed_by are required")
	}
	if _, err := s.Store.GetArtifact(ctx, artifactID); err != nil {
		return errors.New("partner: confirmation artifact not found")
	}
	return s.Store.UpdateAnonymityProofConfirmation(ctx, proofID, artifactID, confirmedBy, s.now())
}
