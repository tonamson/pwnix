package cloud

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/toolexec"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// FindingsInput is the cloud parser-normalized output hook input.
type FindingsInput struct {
	EngagementID string
	RunID        string
	NodeID       string
	InvocationID string
	ArtifactID   string
	Tool         string
	TechniqueID  string
	Provider     string
	Account      string
	Region       string
	Parsed       *toolexec.CloudNormalizedOutput
	ParsedJSON   []byte
	Write        bool
	TrackCreated bool
	// ReservedCloudResources is the number of cloud_resources cap slots the
	// caller already charged before detonation (for example toolexec cloud
	// execution). The hook still enforces hosts/accounts and any remaining
	// cloud_resources delta without double-counting.
	ReservedCloudResources int
}

// FindingsResult summarizes canonical findings, evidence, tracked resources
// and ATT&CK steps created by the cloud findings hook.
type FindingsResult struct {
	Findings  []domain.Finding       `json:"findings"`
	Evidence  []domain.Evidence      `json:"evidence"`
	Resources []domain.CloudResource `json:"resources"`
	Steps     []domain.AttackStep    `json:"steps"`
}

// FindingsHook turns normalized cloud tool output into candidate canonical
// findings, untrusted evidence, cloud_resources rows and (for write actions)
// ATT&CK steps. It never auto-verifies findings.
type FindingsHook struct {
	Store    *store.Store
	Verify   *verify.Service
	Attack   *attack.Recorder
	Redactor *vault.Redactor
	Caps     *policy.CapTracker
	Now      func() time.Time
}

func (h *FindingsHook) now() time.Time {
	if h != nil && h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h *FindingsHook) redactor() *vault.Redactor {
	if h != nil && h.Redactor != nil {
		return h.Redactor.Clone()
	}
	return vault.NewRedactor()
}

// RecordCloudFindings implements toolexec.CloudFindingsRecorder for the
// production toolexec cloud execution path.
func (h *FindingsHook) RecordCloudFindings(ctx context.Context, in toolexec.CloudFindingsInput) error {
	if h == nil {
		return errors.New("cloud findings hook is not configured")
	}
	if in.Parsed == nil {
		return errors.New("cloud findings hook parsed output is required")
	}
	_, err := h.Record(ctx, FindingsInput{
		EngagementID:           in.EngagementID,
		RunID:                  in.RunID,
		NodeID:                 in.NodeID,
		InvocationID:           in.InvocationID,
		ArtifactID:             in.ArtifactID,
		Tool:                   in.Tool,
		TechniqueID:            in.TechniqueID,
		Provider:               in.Provider,
		Account:                in.Account,
		Region:                 in.Region,
		Parsed:                 in.Parsed,
		ParsedJSON:             in.ParsedJSON,
		Write:                  in.Write,
		TrackCreated:           in.TrackCreated,
		ReservedCloudResources: in.ReservedCloudResources,
	})
	return err
}

var _ toolexec.CloudFindingsRecorder = (*FindingsHook)(nil)

type cloudTechniqueRef struct {
	ID     string
	Tactic string
	Name   string
}

func cloudTechniquesFor(tool, techniqueID string) []cloudTechniqueRef {
	add := func(ids ...string) []cloudTechniqueRef {
		seen := map[string]bool{}
		out := []cloudTechniqueRef{}
		for _, id := range ids {
			if seen[id] {
				continue
			}
			seen[id] = true
			if tech, ok := playbooks.LookupTechnique(id); ok {
				out = append(out, cloudTechniqueRef{ID: tech.ID, Tactic: tech.Tactic, Name: tech.Name})
			}
		}
		return out
	}
	switch tool {
	case "prowler_scan", "scoutsuite_scan":
		return add("T1526")
	case "cloud_enum_scan":
		return add("T1526", "T1530")
	case "pacu_action":
		return add("T1078.004")
	case "stratus_run":
		if strings.Contains(strings.ToLower(techniqueID), "exfiltration") || strings.Contains(strings.ToLower(techniqueID), "transfer") {
			return add("T1537", "T1530")
		}
		return add("T1537", "T1530")
	default:
		return add("T1526")
	}
}

func cloudSeverity(raw string) domain.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return domain.SeverityCritical
	case "high":
		return domain.SeverityHigh
	case "medium":
		return domain.SeverityMedium
	case "low":
		return domain.SeverityLow
	case "informational", "info", "unknown":
		return domain.SeverityInfo
	case "":
		return domain.SeverityInfo
	default:
		return domain.SeverityInfo
	}
}

func truncateCloudText(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

func (h *FindingsHook) matchingAssetIDs(ctx context.Context, engagementID, provider, account string) []string {
	if h == nil || h.Store == nil {
		return nil
	}
	assets, err := h.Store.ListAssetsByEngagement(ctx, engagementID)
	if err != nil {
		return nil
	}
	out := []string{}
	for _, asset := range assets {
		if asset.Kind != domain.AssetCloudResource {
			continue
		}
		attrs := map[string]any{}
		_ = json.Unmarshal([]byte(asset.AttributesJSON), &attrs)
		ap, _ := attrs["provider"].(string)
		acct, _ := attrs["account_id"].(string)
		if acct == "" {
			acct = asset.Name
		}
		if (ap == "" || ap == provider) && (acct == "" || acct == account) {
			out = append(out, asset.ID)
		}
	}
	return out
}

// Record persists candidate findings/evidence, cloud_resources and (for write
// actions) ATT&CK steps. Created resource tracking/ write detonation checks and
// increments cloud_resources cap before any resource/finding side effect and
// fails closed on cap exceeded/counter errors.
func (h *FindingsHook) Record(ctx context.Context, in FindingsInput) (*FindingsResult, error) {
	if h == nil || h.Store == nil {
		return nil, errors.New("cloud findings hook store is not configured")
	}
	if strings.TrimSpace(in.EngagementID) == "" {
		return nil, errors.New("cloud findings hook engagement_id is required")
	}
	if in.Parsed == nil {
		return nil, errors.New("cloud findings hook parsed output is required")
	}
	now := h.now()
	redactor := h.redactor()
	verifySvc := h.Verify
	if verifySvc == nil {
		verifySvc = &verify.Service{Store: h.Store, Now: h.now}
	}
	parsed := in.Parsed
	provider := strings.ToLower(strings.TrimSpace(in.Provider))
	if provider == "" {
		provider = strings.ToLower(strings.TrimSpace(parsed.Provider))
	}
	account := strings.TrimSpace(in.Account)
	if account == "" {
		account = parsed.AccountRef
	}
	region := strings.TrimSpace(in.Region)
	techniques := cloudTechniquesFor(in.Tool, in.TechniqueID)
	techniqueIDs := make([]string, 0, len(techniques))
	for _, t := range techniques {
		techniqueIDs = append(techniqueIDs, t.ID)
	}
	techJSON, _ := json.Marshal(techniqueIDs)
	assetIDs := h.matchingAssetIDs(ctx, in.EngagementID, provider, account)
	assetJSON, _ := json.Marshal(assetIDs)

	// Compute new created resources and enforce caps before side effects.
	existing, err := h.Store.ListCloudResourcesByEngagement(ctx, in.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("cloud findings: load cloud resources: %w", err)
	}
	existingByResource := map[string]domain.CloudResource{}
	for _, row := range existing {
		key := row.Provider + "\x00" + row.Account + "\x00" + row.ResourceID
		existingByResource[key] = row
	}
	type preparedResource struct {
		row     domain.CloudResource
		created bool
	}
	preparedResources := make([]preparedResource, 0, len(parsed.Resources))
	newCreatedCount := 0
	newAccountLikeCount := 0
	for _, r := range parsed.Resources {
		rid := strings.TrimSpace(r.ID)
		if rid == "" {
			rid = strings.TrimSpace(r.Name)
		}
		if rid == "" {
			rid = strings.TrimSpace(r.URL)
		}
		if rid == "" {
			continue
		}
		rid = redactor.RedactString(rid)
		rp := provider
		if strings.TrimSpace(r.Provider) != "" {
			rp = strings.ToLower(strings.TrimSpace(r.Provider))
		}
		rr := redactor.RedactString(strings.TrimSpace(r.Region))
		if rr == "" {
			rr = region
		}
		kind := redactor.RedactString(strings.TrimSpace(r.Type))
		name := redactor.RedactString(firstNonEmpty(r.Name, rid))
		key := rp + "\x00" + account + "\x00" + rid
		row, exists := existingByResource[key]
		status := domain.CloudResourceStatusDiscovered
		if in.Write {
			status = domain.CloudResourceStatusCreated
		}
		if exists {
			row.RunID = firstNonEmpty(in.RunID, row.RunID)
			row.Region = firstNonEmpty(rr, row.Region)
			row.Kind = firstNonEmpty(kind, row.Kind)
			row.Name = firstNonEmpty(name, rid, row.Name)
			row.TagsJSON = mergeCloudResourceTags(row.TagsJSON, in.EngagementID, in.Write, redactor)
			if in.Write {
				row.Status = domain.CloudResourceStatusCreated
			}
			row.LastSeen = now
			row.UpdatedAt = now
		} else {
			tagsJSON := mergeCloudResourceTags("", in.EngagementID, in.Write, redactor)
			row = domain.CloudResource{
				ID: uuid.NewString(), EngagementID: in.EngagementID, RunID: in.RunID,
				Provider: rp, Account: account, Region: rr, ResourceID: rid,
				Kind: kind, Name: name, TagsJSON: tagsJSON,
				Status: status, FirstSeen: now, LastSeen: now, CreatedAt: now, UpdatedAt: now,
			}
			if in.Write {
				newCreatedCount++
				lt := strings.ToLower(kind)
				if strings.Contains(lt, "user") || strings.Contains(lt, "role") || strings.Contains(lt, "account") {
					newAccountLikeCount++
				}
			}
		}
		preparedResources = append(preparedResources, preparedResource{row: row, created: exists == false})
	}
	capDelta := 0
	if in.Write {
		if newCreatedCount > 0 {
			capDelta = newCreatedCount
		} else {
			capDelta = 1
		}
	} else if newCreatedCount > 0 && in.TrackCreated {
		capDelta = newCreatedCount
	}
	reserved := in.ReservedCloudResources
	if reserved < 0 {
		reserved = 0
	}
	if capDelta > 0 || reserved > 0 {
		if err := CheckCloudUsageCaps(ctx, h.Store, h.Caps, in.EngagementID, in.RunID, in.NodeID); err != nil {
			return nil, err
		}
		remaining := capDelta - reserved
		if remaining > 0 {
			if err := IncrementCloudResourcesCap(ctx, h.Store, h.Caps, in.EngagementID, in.RunID, in.NodeID, remaining); err != nil {
				return nil, err
			}
		}
		if in.Write && newCreatedCount > 0 {
			if err := IncrementCloudCapMetric(ctx, h.Store, h.Caps, in.EngagementID, in.RunID, in.NodeID, domain.CapMetricHosts, newCreatedCount); err != nil {
				return nil, err
			}
			if newAccountLikeCount > 0 {
				if err := IncrementCloudCapMetric(ctx, h.Store, h.Caps, in.EngagementID, in.RunID, in.NodeID, domain.CapMetricAccounts, newAccountLikeCount); err != nil {
					return nil, err
				}
			}
		}
	}
	result := &FindingsResult{Findings: []domain.Finding{}, Evidence: []domain.Evidence{}, Resources: []domain.CloudResource{}, Steps: []domain.AttackStep{}}
	for _, prep := range preparedResources {
		saved, uerr := h.Store.UpsertCloudResource(ctx, prep.row)
		if uerr != nil {
			return nil, fmt.Errorf("cloud findings: upsert cloud resource: %w", uerr)
		}
		result.Resources = append(result.Resources, *saved)
	}

	parsedDigest := sha256.Sum256(in.ParsedJSON)
	if len(in.ParsedJSON) == 0 {
		encoded, _ := json.Marshal(parsed)
		parsedDigest = sha256.Sum256(encoded)
	}
	digestHex := hex.EncodeToString(parsedDigest[:])
	for _, f := range parsed.Findings {
		title := redactor.RedactString(truncateCloudText(firstNonEmpty(f.Title, f.ID, in.Tool+" cloud finding"), 240))
		if title == "" {
			title = "cloud finding"
		}
		summary := redactor.RedactString(truncateCloudText(f.Description, 4000))
		metadata, _ := json.Marshal(map[string]any{
			"source":               "cloud_tool",
			"tool":                 in.Tool,
			"provider":             provider,
			"cloud_account_id":     account,
			"region":               redactor.RedactString(firstNonEmpty(f.Region, region)),
			"resource":             redactor.RedactString(f.Resource),
			"service":              redactor.RedactString(f.Service),
			"detection_guidance":   "Monitor provider audit logs (CloudTrail/Activity Log/Cloud Audit Logs) for anomalous cloud API activity from the engagement principal.",
			"remediation_guidance": "Review the provider finding and apply the least-privilege / configuration remediation for the affected cloud resource.",
			"status":               redactor.RedactString(f.Status),
			"trust":                "untrusted",
			"evidence_trust":       string(domain.EvidenceTrustUntrusted),
		})
		created, ferr := verifySvc.CreateFinding(ctx, domain.Finding{
			ID:                     uuid.NewString(),
			EngagementID:           in.EngagementID,
			RunID:                  in.RunID,
			NodeID:                 in.NodeID,
			Title:                  title,
			Severity:               cloudSeverity(f.Severity),
			VulnClass:              "cloud_misconfiguration",
			Status:                 domain.FindingStatusCandidate,
			AttackTechniqueIDsJSON: string(techJSON),
			AffectedAssetIDsJSON:   string(assetJSON),
			Summary:                summary,
			Impact:                 redactor.RedactString(truncateCloudText(summary, 2000)),
			Remediation:            redactor.RedactString("Review provider finding guidance and remediate " + redactor.RedactString(firstNonEmpty(f.Resource, f.Service, "the affected cloud resource")) + " per least privilege."),
			Confidence:             0.5,
			ProvenanceAgent:        "cloud:" + firstNonEmpty(in.Tool, "tool"),
			ProvenanceNode:         in.NodeID,
			VerificationPolicy:     domain.VerificationPolicyStandard,
			MetadataJSON:           string(metadata),
			CreatedAt:              now,
			UpdatedAt:              now,
		})
		if ferr != nil {
			return nil, fmt.Errorf("cloud findings: create finding: %w", ferr)
		}
		result.Findings = append(result.Findings, created)
		provJSON, _ := json.Marshal(map[string]any{
			"source": "cloud_parser", "tool": in.Tool, "provider": provider,
			"cloud_account_id": account, "region": firstNonEmpty(f.Region, region),
			"trust": string(domain.EvidenceTrustUntrusted),
		})
		evidenceTitle := redactor.RedactString(truncateCloudText("Cloud tool normalized output ("+firstNonEmpty(in.Tool, "cloud")+")", 200))
		ev, eerr := verifySvc.AddEvidence(ctx, domain.Evidence{
			ID:             uuid.NewString(),
			EngagementID:   in.EngagementID,
			RunID:          in.RunID,
			FindingID:      created.ID,
			Kind:           domain.EvidenceKindArtifact,
			Title:          evidenceTitle,
			ArtifactID:     in.ArtifactID,
			SHA256:         digestHex,
			ProvenanceJSON: string(provJSON),
			Trust:          domain.EvidenceTrustUntrusted,
			Citation:       redactor.RedactString(f.ID),
			CreatedAt:      now,
		})
		if eerr != nil {
			return nil, fmt.Errorf("cloud findings: create evidence: %w", eerr)
		}
		result.Evidence = append(result.Evidence, ev)
	}

	// Record attack_steps for write actions via the shared U2 Recorder.
	if in.Write {
		recorder := h.Attack
		if recorder == nil {
			recorder = attack.NewRecorder(h.Store, h.now)
		}
		evidenceRefs := []string{}
		if strings.TrimSpace(in.ArtifactID) != "" {
			evidenceRefs = append(evidenceRefs, in.ArtifactID)
		} else if strings.TrimSpace(in.InvocationID) != "" {
			evidenceRefs = append(evidenceRefs, in.InvocationID)
		}
		refsJSON, _ := json.Marshal(evidenceRefs)
		for _, tech := range techniques {
			step := domain.AttackStep{
				ID:              uuid.NewString(),
				EngagementID:    in.EngagementID,
				RunID:           in.RunID,
				NodeID:          in.NodeID,
				InvocationID:    in.InvocationID,
				Tactic:          tech.Tactic,
				TechniqueID:     tech.ID,
				TechniqueName:   tech.Name,
				Platform:        "cloud",
				Target:          strings.TrimSpace(provider + ":" + account),
				Outcome:         attack.OutcomeSuccess,
				Timestamp:       now,
				EvidenceRefJSON: string(refsJSON),
			}
			if err := recorder.RecordStep(ctx, step); err != nil {
				return nil, fmt.Errorf("cloud findings: record attack step: %w", err)
			}
			result.Steps = append(result.Steps, step)
		}
	}
	return result, nil
}

func mergeCloudResourceTags(existingJSON, engagementID string, write bool, redactor *vault.Redactor) string {
	tags := map[string]any{}
	if strings.TrimSpace(existingJSON) != "" {
		_ = json.Unmarshal([]byte(existingJSON), &tags)
	}
	if tags == nil {
		tags = map[string]any{}
	}
	for k, v := range tags {
		if s, ok := v.(string); ok && redactor != nil {
			tags[k] = redactor.RedactString(s)
		}
	}
	if write {
		tags[engagementTagKey] = engagementID
	}
	encoded, err := json.Marshal(tags)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
