package partner

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/store"
)

// FlagExemption implements report.FlagExemptor: raw captured flags survive
// while the base redactor still removes Tor/vault/IP/intel/provider secrets.
type FlagExemption struct {
	Registry     *ExemptionRegistry
	BaseRedactor func(string) string
}

func (e *FlagExemption) RedactExcept(s string) string {
	if e == nil || e.Registry == nil {
		if e != nil && e.BaseRedactor != nil {
			return e.BaseRedactor(s)
		}
		return s
	}
	return e.Registry.RedactExcept(s, e.BaseRedactor)
}

var _ report.FlagExemptor = (*FlagExemption)(nil)

type SectionSource struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Flags     *FlagService
	Now       func() time.Time
}

func NewSectionSource(st *store.Store, arts *artifacts.Store, flags *FlagService, now func() time.Time) *SectionSource {
	return &SectionSource{Store: st, Artifacts: arts, Flags: flags, Now: now}
}

var _ report.PartnerSectionSource = (*SectionSource)(nil)

func (s *SectionSource) PartnerSection(ctx context.Context, engagementID, runID string) (report.PartnerSection, error) {
	if s == nil || s.Store == nil {
		return report.PartnerSection{}, errors.New("partner: section source store is not configured")
	}
	_ = runID
	var out report.PartnerSection
	ops, err := s.Store.ListPartnerOperationsByEngagement(ctx, engagementID)
	if err != nil {
		return report.PartnerSection{}, err
	}
	for _, op := range ops {
		out.Operations = append(out.Operations, report.PartnerOperationSummary{
			ID: op.ID, Kind: op.Kind, Plane: op.Plane, Status: op.Status, StartedAt: op.StartedAt,
		})
		proofs, _ := s.Store.ListAnonymityProofsByOperation(ctx, op.ID)
		if len(proofs) > 0 && out.Anonymity.Status == "" {
			out.Anonymity.Status = proofs[0].Status
			out.Anonymity.ExitFingerprintHash = proofs[0].ExitFingerprintHash
			var checks []struct {
				Status string `json:"status"`
			}
			_ = json.Unmarshal([]byte(proofs[0].LeakChecksJSON), &checks)
			for _, c := range checks {
				if c.Status == "failed" {
					out.Anonymity.Leaks++
				}
			}
		}
		flags, _ := s.Store.ListPartnerFlagsByOperation(ctx, op.ID)
		for _, fl := range flags {
			out.Flags = append(out.Flags, report.PartnerFlagSummary{
				Label: fl.Label, Path: fl.Path, Format: fl.Format, Address: fl.WalletAddress, Chain: fl.Chain,
				Fingerprint: fl.Fingerprint, SHA256: fl.SHA256, RawValue: fl.RawValue, RawEncoding: fl.RawEncoding,
			})
		}
		summary, findings, _, merr := func() (SourceSummary, []domain.SourceFinding, []string, error) {
			src := &SourceService{Store: s.Store}
			return src.ManifestForOperation(ctx, op.ID)
		}()
		if merr == nil {
			out.Source.Files += summary.Files
			out.Source.Bytes += summary.Bytes
			out.Source.Findings += len(findings)
			if out.Source.ManifestSHA256 == "" {
				out.Source.ManifestSHA256 = summary.ManifestSHA256
			}
		}
		if op.ImpactDossierArtifactID != "" && s.Artifacts != nil {
			if data, _, rerr := s.Artifacts.Read(ctx, op.ImpactDossierArtifactID, 1<<20); rerr == nil {
				var dossier ImpactDossier
				if json.Unmarshal(data, &dossier) == nil {
					out.Impact.Actions += len(dossier.Actions)
					out.Impact.Restored = dossier.Restored
					out.Impact.AttestationHash = dossier.AttestationHash
				}
			}
		}
	}
	if out.Source.Languages == nil {
		out.Source.Languages = []string{}
	}
	return out, nil
}

var _ = strings.TrimSpace
