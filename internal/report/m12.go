package report

import (
	"context"
	"errors"
	"sort"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	MaxM12Campaigns   = 100
	MaxM12ExfilJobs   = 200
	MaxM12Persistence = 200
	MaxM12Stealth     = 200
	MaxM12VulnRuns    = 100
	MaxM12Candidates  = 200
)

// M12Section is the additive L4/L5 autonomous APT report section. It carries
// only metadata, hashes and status; raw exfil data remains gated behind the
// operator-only decrypt path.
type M12Section struct {
	Campaigns        []M12CampaignReport    `json:"campaigns"`
	ExfilJobs        []M12ExfilJobReport    `json:"exfil_jobs"`
	Persistence      []M12PersistenceReport `json:"persistence"`
	StealthActions   []M12StealthReport     `json:"stealth_actions"`
	VulnRuns         []M12VulnRunReport     `json:"vuln_runs"`
	AttackTechniques []string               `json:"attack_techniques"`
	RawDataLinkGated bool                   `json:"raw_data_link_gated"`
	GeneratedAt      time.Time              `json:"generated_at"`
}

type M12CampaignReport struct {
	CampaignID string          `json:"campaign_id"`
	Goal       string          `json:"goal"`
	Status     string          `json:"status"`
	Steps      []M12StepReport `json:"steps"`
}

type M12StepReport struct {
	StepID     string `json:"step_id"`
	Index      int64  `json:"index"`
	Kind       string `json:"kind"`
	Status     string `json:"status"`
	OutputHash string `json:"output_hash,omitempty"`
	ApprovalID string `json:"approval_id,omitempty"`
}

type M12ExfilJobReport struct {
	JobID            string           `json:"job_id"`
	RunID            string           `json:"run_id"`
	TargetID         string           `json:"target_id"`
	DestinationID    string           `json:"destination_id"`
	Status           string           `json:"status"`
	TotalBytes       int64            `json:"total_bytes"`
	ChunkCount       int64            `json:"chunk_count"`
	ManifestSHA256   string           `json:"manifest_sha256,omitempty"`
	Chunks           []M12ChunkReport `json:"chunks,omitempty"`
	RawDataLinkGated bool             `json:"raw_data_link_gated"`
}

type M12ChunkReport struct {
	ChunkID          string `json:"chunk_id"`
	ChunkIndex       int64  `json:"chunk_index"`
	SizeBytes        int64  `json:"size_bytes"`
	SHA256           string `json:"sha256,omitempty"`
	CiphertextSHA256 string `json:"ciphertext_sha256,omitempty"`
	Status           string `json:"status"`
}

type M12PersistenceReport struct {
	ID          string    `json:"id"`
	TargetID    string    `json:"target_id"`
	ImplantID   string    `json:"implant_id"`
	Technique   string    `json:"technique"`
	Status      string    `json:"status"`
	ArtifactID  string    `json:"artifact_id,omitempty"`
	InstalledAt time.Time `json:"installed_at,omitempty"`
	RemovedAt   time.Time `json:"removed_at,omitempty"`
}

type M12StealthReport struct {
	ID           string    `json:"id"`
	ImplantID    string    `json:"implant_id"`
	Class        string    `json:"class"`
	Action       string    `json:"action"`
	Status       string    `json:"status"`
	ApprovalID   string    `json:"approval_id,omitempty"`
	ArtifactID   string    `json:"artifact_id,omitempty"`
	TechniqueIDs []string  `json:"technique_ids"`
	CreatedAt    time.Time `json:"created_at"`
}

type M12VulnRunReport struct {
	RunID              string               `json:"run_id"`
	TargetID           string               `json:"target_id"`
	Status             string               `json:"status"`
	FindingsArtifactID string               `json:"findings_artifact_id,omitempty"`
	Candidates         []M12CandidateReport `json:"candidates,omitempty"`
}

type M12CandidateReport struct {
	CandidateID string  `json:"candidate_id"`
	FindingID   string  `json:"finding_id,omitempty"`
	Status      string  `json:"status"`
	Confidence  float64 `json:"confidence"`
	ArtifactID  string  `json:"artifact_id,omitempty"`
}

// M12SectionSource supplies the additive M12 section during BuildDocument.
type M12SectionSource interface {
	M12Section(ctx context.Context, engagementID, runID string) (M12Section, error)
}

type StoreM12SectionSource struct {
	Store    *store.Store
	Redactor *vault.Redactor
	Now      func() time.Time
}

func (s *StoreM12SectionSource) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func m12Sanitize(red *vault.Redactor, raw string, max int) string {
	if red != nil {
		raw = red.RedactString(raw)
	}
	return sanitizeInline(raw, max)
}

var m12StealthTechniques = map[string][]string{
	"amsi_patch":       {"T1562.001"},
	"etw_patch":        {"T1562.001"},
	"hook_evasion":     {"T1562.001"},
	"process_inject":   {"T1055"},
	"log_tamper":       {"T1070"},
	"log_clear":        {"T1070.001"},
	"in_memory_exec":   {"T1059.001"},
	"obfuscate_loader": {"T1027"},
}

// BuildM12Section builds the bounded, redacted M12 report section from stored
// L4/L5 records. Raw exfil data is never read; chunk/manifest hashes only.
func BuildM12Section(ctx context.Context, st *store.Store, red *vault.Redactor, engagementID, runID string) (M12Section, error) {
	if st == nil {
		return M12Section{}, errors.New("report: M12 section store is required")
	}
	sec := M12Section{
		Campaigns: []M12CampaignReport{}, ExfilJobs: []M12ExfilJobReport{},
		Persistence: []M12PersistenceReport{}, StealthActions: []M12StealthReport{},
		VulnRuns: []M12VulnRunReport{}, AttackTechniques: []string{},
		RawDataLinkGated: true,
	}
	techSet := map[string]bool{}
	addTech := func(raw string) {
		t := sanitizeInline(raw, 32)
		if t != "" && techniquePattern.MatchString(t) {
			techSet[t] = true
		}
	}
	campaigns, err := st.ListAPTCampaignsByEngagement(ctx, engagementID)
	if err != nil {
		return sec, err
	}
	for i, c := range campaigns {
		if i >= MaxM12Campaigns {
			break
		}
		rep := M12CampaignReport{
			CampaignID: sanitizeInline(c.ID, 128), Goal: m12Sanitize(red, c.Goal, MaxSummaryRunes),
			Status: sanitizeInline(c.Status, 32), Steps: []M12StepReport{},
		}
		steps, err := st.ListAPTCampaignSteps(ctx, c.ID)
		if err != nil {
			return sec, err
		}
		for j, step := range steps {
			if j >= MaxActionRecords {
				break
			}
			if step.ApprovalID != "" && step.ApprovalID != "auto_profile" && step.ApprovalID != "two_key" {
				// Approval IDs are operator metadata, not secret values.
				step.ApprovalID = sanitizeInline(step.ApprovalID, 128)
			}
			rep.Steps = append(rep.Steps, M12StepReport{
				StepID: sanitizeInline(step.ID, 128), Index: step.StepIndex,
				Kind: sanitizeInline(step.Kind, 200), Status: sanitizeInline(step.Status, 32),
				OutputHash: sanitizeInline(step.OutputHash, 128), ApprovalID: sanitizeInline(step.ApprovalID, 128),
			})
		}
		sec.Campaigns = append(sec.Campaigns, rep)
	}
	jobs, err := st.ListAPTExfilJobsByEngagement(ctx, engagementID)
	if err != nil {
		return sec, err
	}
	for i, job := range jobs {
		if i >= MaxM12ExfilJobs {
			break
		}
		if runID != "" && job.RunID != runID {
			continue
		}
		rep := M12ExfilJobReport{
			JobID: sanitizeInline(job.ID, 128), RunID: sanitizeInline(job.RunID, 128),
			TargetID: sanitizeInline(job.TargetID, 128), DestinationID: sanitizeInline(job.DestinationID, 128),
			Status: sanitizeInline(job.Status, 32), TotalBytes: job.TotalBytes, ChunkCount: job.ChunkCount,
			ManifestSHA256: sanitizeInline(job.ManifestSHA256, 128), RawDataLinkGated: true,
		}
		chunks, err := st.ListAPTExfilChunks(ctx, job.ID)
		if err != nil {
			return sec, err
		}
		for j, ch := range chunks {
			if j >= MaxActionRecords {
				break
			}
			rep.Chunks = append(rep.Chunks, M12ChunkReport{
				ChunkID: sanitizeInline(ch.ID, 128), ChunkIndex: ch.ChunkIndex, SizeBytes: ch.SizeBytes,
				SHA256: sanitizeInline(ch.SHA256, 128), CiphertextSHA256: sanitizeInline(ch.CiphertextSHA256, 128),
				Status: sanitizeInline(ch.Status, 32),
			})
		}
		sec.ExfilJobs = append(sec.ExfilJobs, rep)
	}
	persistence, err := st.ListAPTPersistenceRecordsByEngagement(ctx, engagementID)
	if err != nil {
		return sec, err
	}
	for i, p := range persistence {
		if i >= MaxM12Persistence {
			break
		}
		addTech(p.Technique)
		sec.Persistence = append(sec.Persistence, M12PersistenceReport{
			ID: sanitizeInline(p.ID, 128), TargetID: sanitizeInline(p.TargetID, 128),
			ImplantID: sanitizeInline(p.ImplantID, 128), Technique: sanitizeInline(p.Technique, 32),
			Status: sanitizeInline(p.Status, 32), ArtifactID: sanitizeInline(p.ArtifactID, 128),
			InstalledAt: p.InstalledAt, RemovedAt: p.RemovedAt,
		})
	}
	actions, err := st.ListAPTStealthActionsByEngagement(ctx, engagementID)
	if err != nil {
		return sec, err
	}
	for i, a := range actions {
		if i >= MaxM12Stealth {
			break
		}
		techs := m12StealthTechniques[a.Action]
		for _, t := range techs {
			addTech(t)
		}
		sec.StealthActions = append(sec.StealthActions, M12StealthReport{
			ID: sanitizeInline(a.ID, 128), ImplantID: sanitizeInline(a.ImplantID, 128),
			Class: sanitizeInline(a.Class, 64), Action: sanitizeInline(a.Action, 64),
			Status: sanitizeInline(a.Status, 32), ApprovalID: sanitizeInline(a.ApprovalID, 128),
			ArtifactID: sanitizeInline(a.ArtifactID, 128), TechniqueIDs: append([]string(nil), techs...),
			CreatedAt: a.CreatedAt,
		})
	}
	vulnRuns, err := st.ListAPTVulnRunsByEngagement(ctx, engagementID)
	if err != nil {
		return sec, err
	}
	for i, vr := range vulnRuns {
		if i >= MaxM12VulnRuns {
			break
		}
		rep := M12VulnRunReport{
			RunID: sanitizeInline(vr.ID, 128), TargetID: sanitizeInline(vr.TargetID, 128),
			Status:             sanitizeInline(vr.Status, 32),
			FindingsArtifactID: sanitizeInline(vr.ArtifactID, 128),
		}
		cands, err := st.ListAPTExploitCandidatesByRun(ctx, vr.ID)
		if err != nil {
			return sec, err
		}
		for j, c := range cands {
			if j >= MaxM12Candidates {
				break
			}
			rep.Candidates = append(rep.Candidates, M12CandidateReport{
				CandidateID: sanitizeInline(c.ID, 128), FindingID: sanitizeInline(c.FindingID, 128),
				Status: sanitizeInline(c.Status, 32), Confidence: c.Confidence,
				ArtifactID: sanitizeInline(c.ArtifactID, 128),
			})
		}
		sec.VulnRuns = append(sec.VulnRuns, rep)
	}
	for t := range techSet {
		sec.AttackTechniques = append(sec.AttackTechniques, t)
	}
	sort.Strings(sec.AttackTechniques)
	sec.GeneratedAt = (&StoreM12SectionSource{Now: nil}).now()
	return sec, nil
}

// M12Section returns the additive M12 section for BuildDocument.
func (s *StoreM12SectionSource) M12Section(ctx context.Context, engagementID, runID string) (M12Section, error) {
	if s == nil || s.Store == nil {
		return M12Section{}, errors.New("report: M12 section source store is required")
	}
	sec, err := BuildM12Section(ctx, s.Store, s.Redactor, engagementID, runID)
	if err != nil {
		return sec, err
	}
	sec.GeneratedAt = s.now()
	return sec, nil
}

// M12NavigatorLayer builds an ATT&CK Navigator layer for the M12 techniques
// using the existing canonical report Navigator builder.
func M12NavigatorLayer(sec M12Section) ([]byte, error) {
	techniques := make([]TechniqueCoverage, 0, len(sec.AttackTechniques))
	for _, id := range sec.AttackTechniques {
		if !techniquePattern.MatchString(id) {
			continue
		}
		techniques = append(techniques, TechniqueCoverage{
			TechniqueID: id, TechniqueName: id, Steps: 1, Outcome: "success",
			EvidenceIDs: []string{},
		})
	}
	doc := &Document{AttackMatrix: AttackMatrix{Tactics: []string{}, Techniques: techniques}}
	return BuildAttackNavigatorLayer(doc)
}

var _ = domain.APTCampaign{}
