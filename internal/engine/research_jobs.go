package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/research"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// V2 U5 Task 12 research queue job payloads. Every payload is strictly decoded
// with DisallowUnknownFields and trailing JSON rejected.
type ResearchSourceIngestPayload struct {
	EngagementID  string `json:"engagement_id"`
	SourceAssetID string `json:"source_asset_id"`
	RepoURL       string `json:"repo_url"`
	Ref           string `json:"ref,omitempty"`
	License       string `json:"license"`
}

type ResearchSourceIndexPayload struct {
	EngagementID  string `json:"engagement_id"`
	SourceAssetID string `json:"source_asset_id"`
}

type ResearchSourceBuildPayload struct {
	EngagementID  string `json:"engagement_id"`
	RunID         string `json:"run_id,omitempty"`
	NodeID        string `json:"node_id,omitempty"`
	SourceAssetID string `json:"source_asset_id"`
	Language      string `json:"language,omitempty"`
	Profile       string `json:"profile"`
	ApprovalID    string `json:"approval_id,omitempty"`
	ApprovalHash  string `json:"approval_hash,omitempty"`
	ApprovalRef   string `json:"approval_ref,omitempty"`
}

type ResearchStaticScanPayload struct {
	EngagementID     string `json:"engagement_id"`
	RunID            string `json:"run_id,omitempty"`
	NodeID           string `json:"node_id,omitempty"`
	SourceAssetID    string `json:"source_asset_id"`
	Analyzer         string `json:"analyzer"`
	CreateHypotheses bool   `json:"create_hypotheses,omitempty"`
	ApprovalID       string `json:"approval_id,omitempty"`
	ApprovalHash     string `json:"approval_hash,omitempty"`
	ApprovalRef      string `json:"approval_ref,omitempty"`
}

// FuzzCampaignJobPayload is the payload of a fuzz_campaign job.
type FuzzCampaignJobPayload struct {
	CampaignID   string `json:"campaign_id"`
	EngagementID string `json:"engagement_id,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	ApprovalID   string `json:"approval_id,omitempty"`
	ApprovalHash string `json:"approval_hash,omitempty"`
	ApprovalRef  string `json:"approval_ref,omitempty"`
}

// FuzzCampaignPayload is an additive alias for FuzzCampaignJobPayload.
type FuzzCampaignPayload = FuzzCampaignJobPayload

type ResearchExperimentRunPayload struct {
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	NodeID       string `json:"node_id,omitempty"`
	HypothesisID string `json:"hypothesis_id,omitempty"`
	ExperimentID string `json:"experiment_id"`
	Environment  string `json:"environment,omitempty"`
	// SetupHash binds the job to the approved experiment setup document. Raw
	// request headers/body are never placed in the job payload; the worker
	// loads and verifies them from the experiment row.
	SetupHash    string                          `json:"setup_hash"`
	ApprovalID   string                          `json:"approval_id,omitempty"`
	ApprovalHash string                          `json:"approval_hash,omitempty"`
	ApprovalRef  string                          `json:"approval_ref,omitempty"`
	Approvals    []research.DifferentialApproval `json:"approvals,omitempty"`
}

type ResearchReplicaProvisionPayload struct {
	EngagementID    string `json:"engagement_id"`
	RunID           string `json:"run_id"`
	NodeID          string `json:"node_id,omitempty"`
	ReplicaID       string `json:"replica_id"`
	SourceAssetID   string `json:"source_asset_id"`
	BuildArtifactID string `json:"build_artifact_id,omitempty"`
	Version         string `json:"version,omitempty"`
	TargetBindingID string `json:"target_binding_id,omitempty"`
	TTLMinutes      int    `json:"ttl_minutes,omitempty"`
	ApprovalID      string `json:"approval_id,omitempty"`
	ApprovalHash    string `json:"approval_hash,omitempty"`
	ApprovalRef     string `json:"approval_ref,omitempty"`
}

type ResearchReplicaStopPayload struct {
	SessionID    string `json:"session_id"`
	EngagementID string `json:"engagement_id,omitempty"`
	RunID        string `json:"run_id,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
}

type ResearchOASTStartPayload struct {
	SessionID    string `json:"session_id"`
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id,omitempty"`
	NodeID       string `json:"node_id,omitempty"`
	TTLSeconds   int    `json:"ttl_seconds,omitempty"`
	ApprovalID   string `json:"approval_id,omitempty"`
	ApprovalHash string `json:"approval_hash,omitempty"`
	ApprovalRef  string `json:"approval_ref,omitempty"`
}

type ResearchOASTPollPayload struct {
	SessionID string `json:"session_id"`
}

type ResearchOASTStopPayload struct {
	SessionID string `json:"session_id"`
}

type ResearchVerifyPayload struct {
	EngagementID     string `json:"engagement_id,omitempty"`
	RunID            string `json:"run_id,omitempty"`
	FindingID        string `json:"finding_id"`
	Mode             string `json:"mode,omitempty"`
	RequireMinimized bool   `json:"require_minimized,omitempty"`
	TargetRef        string `json:"target_ref,omitempty"`
	ApprovalID       string `json:"approval_id,omitempty"`
	ApprovalHash     string `json:"approval_hash,omitempty"`
	ApprovalRef      string `json:"approval_ref,omitempty"`
}

type ResearchCrashMinimizePayload struct {
	CrashID string `json:"crash_id"`
}

type ResearchCVECandidatePayload struct {
	EngagementID string `json:"engagement_id,omitempty"`
	FindingID    string `json:"finding_id"`
}

// ResearchPatchRefreshPayload is the strict payload of the patch refresh job.
// Pack directories come only from server config and are never supplied here.
type ResearchPatchRefreshPayload struct{}

func normalizeResearchJobToken(field, value string, required bool, maxLen int) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		if required {
			return "", fmt.Errorf("engine: research job payload missing %s", field)
		}
		return "", nil
	}
	if maxLen <= 0 {
		maxLen = 256
	}
	if len(v) > maxLen || !utf8.ValidString(v) {
		return "", fmt.Errorf("engine: research job payload %s is invalid", field)
	}
	for _, r := range v {
		if r == 0 || r == 0x7f || r < 0x20 || unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("engine: research job payload %s is invalid", field)
		}
	}
	return v, nil
}

func normalizeResearchJobApproval(p *string, field string) error {
	v := strings.TrimSpace(*p)
	if v == "" {
		*p = ""
		return nil
	}
	if len(v) > 512 || !utf8.ValidString(v) || strings.ContainsAny(v, "\x00\r\n\t") {
		return fmt.Errorf("engine: research job payload %s is invalid", field)
	}
	*p = v
	return nil
}

func validateResearchJobTokenFields(pairs ...struct {
	field    string
	value    *string
	required bool
	maxLen   int
}) error {
	for _, p := range pairs {
		v, err := normalizeResearchJobToken(p.field, *p.value, p.required, p.maxLen)
		if err != nil {
			return err
		}
		*p.value = v
	}
	return nil
}

func decodeStrictResearchJob(raw []byte, out any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	if len(trimmed) > 1<<20 {
		return errors.New("engine: research job payload exceeds size limit")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("engine: decode research job payload: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("engine: research job payload has trailing JSON")
		}
		return fmt.Errorf("engine: decode research job payload trailing data: %w", err)
	}
	return nil
}

func decodeAndValidateResearchJob(kind string, raw []byte) (any, error) {
	switch kind {
	case JobKindResearchSourceIngest:
		var p ResearchSourceIngestPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"source_asset_id", &p.SourceAssetID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"repo_url", &p.RepoURL, true, 2048},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"ref", &p.Ref, false, 256},
		); err != nil {
			return nil, err
		}
		p.License = strings.TrimSpace(p.License)
		if p.License == "" || utf8.RuneCountInString(p.License) > research.MaxLicenseRunes {
			return nil, errors.New("engine: research job payload license is invalid")
		}
		for _, r := range p.License {
			if r == 0 || r == 0x7f || unicode.IsControl(r) {
				return nil, errors.New("engine: research job payload license is invalid")
			}
		}
		return &p, nil
	case JobKindResearchSourceIndex:
		var p ResearchSourceIndexPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"source_asset_id", &p.SourceAssetID, true, 128},
		); err != nil {
			return nil, err
		}
		return &p, nil
	case JobKindResearchSourceBuild:
		var p ResearchSourceBuildPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"run_id", &p.RunID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"node_id", &p.NodeID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"source_asset_id", &p.SourceAssetID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"language", &p.Language, false, 64},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"profile", &p.Profile, true, 128},
		); err != nil {
			return nil, err
		}
		for _, f := range []struct {
			field string
			p     *string
		}{{"approval_id", &p.ApprovalID}, {"approval_hash", &p.ApprovalHash}, {"approval_ref", &p.ApprovalRef}} {
			if err := normalizeResearchJobApproval(f.p, f.field); err != nil {
				return nil, err
			}
		}
		if (p.ApprovalID == "") != (p.ApprovalHash == "") {
			return nil, errors.New("engine: research job approval_id and approval_hash must be provided together")
		}
		return &p, nil
	case JobKindResearchStaticScan:
		var p ResearchStaticScanPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"run_id", &p.RunID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"node_id", &p.NodeID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"source_asset_id", &p.SourceAssetID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"analyzer", &p.Analyzer, true, 64},
		); err != nil {
			return nil, err
		}
		for _, f := range []struct {
			field string
			p     *string
		}{{"approval_id", &p.ApprovalID}, {"approval_hash", &p.ApprovalHash}, {"approval_ref", &p.ApprovalRef}} {
			if err := normalizeResearchJobApproval(f.p, f.field); err != nil {
				return nil, err
			}
		}
		if (p.ApprovalID == "") != (p.ApprovalHash == "") {
			return nil, errors.New("engine: research job approval_id and approval_hash must be provided together")
		}
		return &p, nil
	case JobKindFuzzCampaign:
		var p FuzzCampaignJobPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"campaign_id", &p.CampaignID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"run_id", &p.RunID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"node_id", &p.NodeID, false, 128},
		); err != nil {
			return nil, err
		}
		for _, f := range []struct {
			field string
			p     *string
		}{{"approval_id", &p.ApprovalID}, {"approval_hash", &p.ApprovalHash}, {"approval_ref", &p.ApprovalRef}} {
			if err := normalizeResearchJobApproval(f.p, f.field); err != nil {
				return nil, err
			}
		}
		if (p.ApprovalID == "") != (p.ApprovalHash == "") {
			return nil, errors.New("engine: research job approval_id and approval_hash must be provided together")
		}
		return &p, nil
	case JobKindResearchExperimentRun:
		var p ResearchExperimentRunPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"run_id", &p.RunID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"node_id", &p.NodeID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"hypothesis_id", &p.HypothesisID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"experiment_id", &p.ExperimentID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"environment", &p.Environment, false, 64},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"setup_hash", &p.SetupHash, false, 128},
		); err != nil {
			return nil, err
		}
		if p.SetupHash != "" && len(p.SetupHash) != 64 {
			return nil, errors.New("engine: research job payload setup_hash is invalid")
		}
		for _, f := range []struct {
			field string
			p     *string
		}{{"approval_id", &p.ApprovalID}, {"approval_hash", &p.ApprovalHash}, {"approval_ref", &p.ApprovalRef}} {
			if err := normalizeResearchJobApproval(f.p, f.field); err != nil {
				return nil, err
			}
		}
		if (p.ApprovalID == "") != (p.ApprovalHash == "") {
			return nil, errors.New("engine: research job approval_id and approval_hash must be provided together")
		}
		if len(p.Approvals) > 8 {
			return nil, errors.New("engine: research job payload has too many approvals")
		}
		for i := range p.Approvals {
			if err := normalizeResearchJobApproval(&p.Approvals[i].ApprovalID, "approval_id"); err != nil {
				return nil, err
			}
			if err := normalizeResearchJobApproval(&p.Approvals[i].ApprovalHash, "approval_hash"); err != nil {
				return nil, err
			}
			if err := normalizeResearchJobApproval(&p.Approvals[i].ActionClass, "action_class"); err != nil {
				return nil, err
			}
			p.Approvals[i].ActionClass = strings.ToLower(p.Approvals[i].ActionClass)
			if p.Approvals[i].ApprovalID == "" || p.Approvals[i].ApprovalHash == "" {
				return nil, errors.New("engine: research job approval_id and approval_hash must be provided together")
			}
		}
		return &p, nil
	case JobKindResearchReplicaProvision:
		var p ResearchReplicaProvisionPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"run_id", &p.RunID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"node_id", &p.NodeID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"replica_id", &p.ReplicaID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"source_asset_id", &p.SourceAssetID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"build_artifact_id", &p.BuildArtifactID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"version", &p.Version, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"target_binding_id", &p.TargetBindingID, false, 128},
		); err != nil {
			return nil, err
		}
		for _, f := range []struct {
			field string
			p     *string
		}{{"approval_id", &p.ApprovalID}, {"approval_hash", &p.ApprovalHash}, {"approval_ref", &p.ApprovalRef}} {
			if err := normalizeResearchJobApproval(f.p, f.field); err != nil {
				return nil, err
			}
		}
		if (p.ApprovalID == "") != (p.ApprovalHash == "") {
			return nil, errors.New("engine: research job approval_id and approval_hash must be provided together")
		}
		if p.TTLMinutes < 0 || p.TTLMinutes > 1440 {
			return nil, errors.New("engine: research job ttl_minutes is out of range")
		}
		return &p, nil
	case JobKindResearchReplicaStop:
		var p ResearchReplicaStopPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"session_id", &p.SessionID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"run_id", &p.RunID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"node_id", &p.NodeID, false, 128},
		); err != nil {
			return nil, err
		}
		return &p, nil
	case JobKindResearchOASTStart:
		var p ResearchOASTStartPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"session_id", &p.SessionID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"run_id", &p.RunID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"node_id", &p.NodeID, false, 128},
		); err != nil {
			return nil, err
		}
		for _, f := range []struct {
			field string
			p     *string
		}{{"approval_id", &p.ApprovalID}, {"approval_hash", &p.ApprovalHash}, {"approval_ref", &p.ApprovalRef}} {
			if err := normalizeResearchJobApproval(f.p, f.field); err != nil {
				return nil, err
			}
		}
		if (p.ApprovalID == "") != (p.ApprovalHash == "") {
			return nil, errors.New("engine: research job approval_id and approval_hash must be provided together")
		}
		if p.TTLSeconds < 0 || p.TTLSeconds > int(research.MaxOASTTTL/time.Second) {
			return nil, errors.New("engine: research oast ttl_seconds is out of range")
		}
		return &p, nil
	case JobKindResearchOASTPoll:
		var p ResearchOASTPollPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(struct {
			field    string
			value    *string
			required bool
			maxLen   int
		}{"session_id", &p.SessionID, true, 128}); err != nil {
			return nil, err
		}
		return &p, nil
	case JobKindResearchOASTStop:
		var p ResearchOASTStopPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(struct {
			field    string
			value    *string
			required bool
			maxLen   int
		}{"session_id", &p.SessionID, true, 128}); err != nil {
			return nil, err
		}
		return &p, nil
	case JobKindResearchVerify:
		var p ResearchVerifyPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"run_id", &p.RunID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"finding_id", &p.FindingID, true, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"mode", &p.Mode, false, 32},
		); err != nil {
			return nil, err
		}
		p.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
		if p.Mode == "" {
			p.Mode = "lab_replica"
		}
		if p.Mode != "lab_replica" && p.Mode != "live_target" {
			return nil, fmt.Errorf("engine: research verify mode %q is invalid", p.Mode)
		}
		if p.TargetRef != "" {
			t := strings.TrimSpace(p.TargetRef)
			if len(t) > 2048 || !utf8.ValidString(t) || strings.ContainsAny(t, "\x00\r\n") {
				return nil, errors.New("engine: research verify target_ref is invalid")
			}
			p.TargetRef = t
		}
		for _, f := range []struct {
			field string
			p     *string
		}{{"approval_id", &p.ApprovalID}, {"approval_hash", &p.ApprovalHash}, {"approval_ref", &p.ApprovalRef}} {
			if err := normalizeResearchJobApproval(f.p, f.field); err != nil {
				return nil, err
			}
		}
		if (p.ApprovalID == "") != (p.ApprovalHash == "") {
			return nil, errors.New("engine: research job approval_id and approval_hash must be provided together")
		}
		return &p, nil
	case JobKindResearchCrashMinimize:
		var p ResearchCrashMinimizePayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(struct {
			field    string
			value    *string
			required bool
			maxLen   int
		}{"crash_id", &p.CrashID, true, 128}); err != nil {
			return nil, err
		}
		return &p, nil
	case JobKindResearchCVECandidate:
		var p ResearchCVECandidatePayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		if err := validateResearchJobTokenFields(
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"engagement_id", &p.EngagementID, false, 128},
			struct {
				field    string
				value    *string
				required bool
				maxLen   int
			}{"finding_id", &p.FindingID, true, 128},
		); err != nil {
			return nil, err
		}
		return &p, nil
	case JobKindResearchPatchRefresh:
		var p ResearchPatchRefreshPayload
		if err := decodeStrictResearchJob(raw, &p); err != nil {
			return nil, err
		}
		return &p, nil
	default:
		return nil, fmt.Errorf("engine: unknown research job kind %q", kind)
	}
}

func validateResearchJobPayload(kind string, raw []byte) ([]byte, error) {
	p, err := decodeAndValidateResearchJob(kind, raw)
	if err != nil {
		return nil, err
	}
	normalized, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("engine: encode research job payload: %w", err)
	}
	return normalized, nil
}

// EnqueueResearchJob validates a research job payload strictly and enqueues it
// on the shared SQLite queue. Unknown kinds/payload fields fail closed.
func (e *Engine) EnqueueResearchJob(ctx context.Context, kind string, payload json.RawMessage) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	if !IsResearchJobKind(kind) {
		return "", fmt.Errorf("engine: unknown research job kind %q", kind)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	normalized, err := validateResearchJobPayload(kind, payload)
	if err != nil {
		return "", err
	}
	id, err := e.Queue.Enqueue(ctx, kind, normalized, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue %s job: %w", kind, err)
	}
	return id, nil
}

// --- Dispatch ---------------------------------------------------------------

func (e *Engine) dispatchResearchJob(ctx context.Context, kind string, raw []byte) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if e.Research == nil {
		return errors.New("engine: research services are not configured")
	}
	payload, err := decodeAndValidateResearchJob(kind, raw)
	if err != nil {
		return err
	}
	switch p := payload.(type) {
	case *ResearchSourceIngestPayload:
		return e.executeResearchSourceIngest(ctx, *p)
	case *ResearchSourceIndexPayload:
		return e.executeResearchSourceIndex(ctx, *p)
	case *ResearchSourceBuildPayload:
		return e.executeResearchSourceBuild(ctx, *p)
	case *ResearchStaticScanPayload:
		return e.executeResearchStaticScan(ctx, *p)
	case *FuzzCampaignJobPayload:
		return e.executeFuzzCampaignJob(ctx, *p)
	case *ResearchExperimentRunPayload:
		return e.executeResearchExperimentRun(ctx, *p)
	case *ResearchReplicaProvisionPayload:
		return e.executeResearchReplicaProvision(ctx, *p)
	case *ResearchReplicaStopPayload:
		return e.executeResearchReplicaStop(ctx, *p)
	case *ResearchOASTStartPayload:
		return e.executeResearchOASTStart(ctx, *p)
	case *ResearchOASTPollPayload:
		return e.executeResearchOASTPoll(ctx, *p)
	case *ResearchOASTStopPayload:
		return e.executeResearchOASTStop(ctx, *p)
	case *ResearchVerifyPayload:
		return e.executeResearchVerify(ctx, *p)
	case *ResearchCrashMinimizePayload:
		return e.executeResearchCrashMinimize(ctx, *p)
	case *ResearchCVECandidatePayload:
		return e.executeResearchCVECandidate(ctx, *p)
	case *ResearchPatchRefreshPayload:
		return e.executeResearchPatchRefresh(ctx, *p)
	default:
		return fmt.Errorf("engine: unsupported research job payload %T", payload)
	}
}

// --- Shared helpers ---------------------------------------------------------

type sanitizedJobError struct {
	msg   string
	cause error
}

func (e *sanitizedJobError) Error() string { return e.msg }
func (e *sanitizedJobError) Unwrap() error { return e.cause }

func (e *Engine) researchRedactor() interface{ RedactString(string) string } {
	if e != nil && e.Redactor != nil {
		return e.Redactor
	}
	if e != nil && e.Vault != nil && e.Vault.Redactor != nil {
		return e.Vault.Redactor
	}
	return nil
}

func (e *Engine) sanitizeResearchJobError(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.Join(strings.Fields(err.Error()), " ")
	if msg == "" {
		msg = "research job failed"
	}
	if r := e.researchRedactor(); r != nil {
		msg = r.RedactString(msg)
	}
	runes := []rune(msg)
	if len(runes) > 300 {
		runes = runes[:300]
	}
	return &sanitizedJobError{msg: string(runes), cause: err}
}

func (e *Engine) researchJobCaps() (*research.Caps, error) {
	if e != nil && e.Research != nil && e.Research.Caps != nil {
		return e.Research.Caps, nil
	}
	if e != nil && e.Caps != nil && e.Store != nil {
		return &research.Caps{Tracker: e.Caps, Store: e.Store, Now: e.now}, nil
	}
	return nil, errors.New("engine: research caps tracker is not configured")
}

func (e *Engine) precheckResearchJobCaps(ctx context.Context, engagementID, runID, nodeID string) error {
	if strings.TrimSpace(engagementID) == "" {
		return errors.New("engine: research job caps require engagement_id")
	}
	caps, err := e.researchJobCaps()
	if err != nil {
		return err
	}
	if err := caps.CheckAtCap(ctx, engagementID, runID, nodeID); err != nil {
		return err
	}
	return caps.CheckUsageTokens(ctx, engagementID, runID, nodeID)
}

func (e *Engine) pauseRunForResearchCap(ctx context.Context, runID string) error {
	if e == nil || e.Store == nil || strings.TrimSpace(runID) == "" {
		return nil
	}
	run, err := e.Store.GetRun(ctx, strings.TrimSpace(runID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	if run == nil || run.Status == domain.RunPaused || isTerminalRun(run.Status) {
		return nil
	}
	if err := e.markPaused(ctx, run, "cap_reached"); err != nil {
		return err
	}
	return nil
}

func isResearchCapError(err error) bool {
	return errors.Is(err, research.ErrCapReached) || errors.Is(err, policy.ErrCapExceeded)
}

func (e *Engine) handleResearchCapBlocked(ctx context.Context, engagementID, runID, nodeID string, markBlocked func(), err error) error {
	if err != nil {
		// Caps.CheckAtCap/Consume already appended cap_reached; ensure pause.
	}
	if pauseErr := e.pauseRunForResearchCap(ctx, runID); pauseErr != nil {
		return e.sanitizeResearchJobError(pauseErr)
	}
	if markBlocked != nil {
		markBlocked()
	}
	return nil
}

func (e *Engine) appendResearchUnavailable(ctx context.Context, engagementID, runID, tool, reason string) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	return research.AppendToolUnavailableEvent(ctx, e.Store, engagementID, runID, tool, reason)
}

func researchToolReason(err error) string {
	switch {
	case errors.Is(err, research.ErrBuildDisabled):
		return "build_disabled"
	case errors.Is(err, research.ErrOASTNotConfigured):
		return "oast_not_configured"
	case errors.Is(err, research.ErrToolUnavailable):
		return "tool_unavailable"
	case errors.Is(err, research.ErrScopeOrPolicyDenied):
		return "scope_or_policy_denied"
	default:
		return "unavailable"
	}
}

func (e *Engine) accountResearchJobTime(ctx context.Context, engagementID, runID, nodeID string, started time.Time) {
	if e == nil || e.Research == nil || e.Research.Caps == nil || strings.TrimSpace(engagementID) == "" {
		return
	}
	_ = e.Research.Caps.RecordElapsedMinutes(ctx, engagementID, runID, nodeID, e.now().Sub(started))
}

func (e *Engine) checkResearchActionApproval(ctx context.Context, req research.ResearchActionRequest, approvalID, approvalHash, ref string) error {
	approvals := e.ApprovalWorkflow
	if approvals == nil && e.Research != nil {
		approvals = e.Research.Approvals
	}
	if approvals == nil {
		return errors.New("engine: research approvals wrapper is not configured")
	}
	decision, err := approvals.Evaluate(ctx, req.EngagementID, req.ActionClass, req.Risk, "")
	if err != nil {
		return err
	}
	switch decision.Decision {
	case policy.DecisionDeny:
		return fmt.Errorf("%w: %s", research.ErrScopeOrPolicyDenied, decision.Reason)
	case policy.DecisionStepUp:
		if strings.TrimSpace(approvalID) == "" || strings.TrimSpace(approvalHash) == "" || strings.TrimSpace(ref) == "" {
			return fmt.Errorf("%w: research action approval required", store.ErrApprovalInvalid)
		}
		_, err := research.ValidateConsumedActionApproval(ctx, e.Store, req, approvalID, approvalHash, ref)
		return err
	case policy.DecisionAutoAllow:
		if strings.TrimSpace(approvalID) != "" || strings.TrimSpace(approvalHash) != "" || strings.TrimSpace(ref) != "" {
			_, err := research.ValidateConsumedActionApproval(ctx, e.Store, req, approvalID, approvalHash, ref)
			return err
		}
		return nil
	default:
		return fmt.Errorf("%w: unexpected policy decision", research.ErrScopeOrPolicyDenied)
	}
}

func (e *Engine) loadResearchEngagementRun(ctx context.Context, engagementID, runID string) (*domain.Engagement, *domain.Run, error) {
	eng, err := e.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return nil, nil, err
	}
	if eng == nil {
		return nil, nil, store.ErrNotFound
	}
	var run *domain.Run
	if strings.TrimSpace(runID) != "" {
		run, err = e.Store.GetRun(ctx, runID)
		if err != nil {
			return nil, nil, err
		}
		if run.EngagementID != engagementID {
			return nil, nil, fmt.Errorf("%w: run outside engagement", research.ErrScopeDenied)
		}
	}
	return eng, run, nil
}

// --- Handlers ---------------------------------------------------------------

func (e *Engine) executeResearchSourceIngest(ctx context.Context, p ResearchSourceIngestPayload) error {
	started := e.now()
	if err := e.precheckResearchJobCaps(ctx, p.EngagementID, "", ""); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, "", "", nil, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if e.Research.Ingest == nil {
		_ = e.appendResearchUnavailable(ctx, p.EngagementID, "", "git_clone", "ingest_not_configured")
		return errors.New("engine: research ingest service is not configured")
	}
	if e.Research.Ingest.Cloner == nil {
		_ = e.appendResearchUnavailable(ctx, p.EngagementID, "", "git_clone", "cloner_unavailable")
		return e.sanitizeResearchJobError(fmt.Errorf("%w: cloner_unavailable", research.ErrClonerUnavailable))
	}
	asset, err := e.Store.GetSourceAsset(ctx, p.SourceAssetID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if asset == nil || asset.EngagementID != p.EngagementID || asset.Kind != domain.SourceKindRepo {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: source asset outside engagement", research.ErrScopeDenied))
	}
	if strings.TrimSpace(asset.AuthorizationNote) == "" {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: source authorization_note missing", research.ErrEngagementNotAuthorized))
	}
	asset, err = e.Research.Ingest.IngestRepo(ctx, research.RepoRequest{
		EngagementID: p.EngagementID, URL: p.RepoURL, Ref: p.Ref,
		License: p.License, AuthorizationNote: asset.AuthorizationNote,
		AssetID: p.SourceAssetID,
	})
	if err != nil {
		if errors.Is(err, research.ErrClonerUnavailable) || errors.Is(err, research.ErrToolUnavailable) {
			_ = e.appendResearchUnavailable(ctx, p.EngagementID, "", "git_clone", researchToolReason(err))
		}
		return e.sanitizeResearchJobError(err)
	}
	if asset == nil {
		return errors.New("engine: research source ingest returned no asset")
	}
	e.accountResearchJobTime(ctx, p.EngagementID, "", "", started)
	return nil
}

func (e *Engine) executeResearchSourceIndex(ctx context.Context, p ResearchSourceIndexPayload) error {
	started := e.now()
	if err := e.precheckResearchJobCaps(ctx, p.EngagementID, "", ""); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, "", "", nil, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if e.Research.Index == nil {
		return errors.New("engine: research index service is not configured")
	}
	asset, err := e.Store.GetSourceAsset(ctx, p.SourceAssetID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if asset == nil || asset.EngagementID != p.EngagementID {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: source asset outside engagement", research.ErrScopeDenied))
	}
	if _, err := e.Research.Index.IndexSource(ctx, p.SourceAssetID); err != nil {
		if errors.Is(err, research.ErrToolUnavailable) {
			_ = e.appendResearchUnavailable(ctx, p.EngagementID, "", "source_index", researchToolReason(err))
		}
		return e.sanitizeResearchJobError(err)
	}
	e.accountResearchJobTime(ctx, p.EngagementID, "", "", started)
	return nil
}

func (e *Engine) executeResearchSourceBuild(ctx context.Context, p ResearchSourceBuildPayload) error {
	started := e.now()
	if err := e.precheckResearchJobCaps(ctx, p.EngagementID, p.RunID, p.NodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, p.RunID, p.NodeID, nil, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if e.Research.Build == nil {
		return errors.New("engine: research build service is not configured")
	}
	asset, err := e.Store.GetSourceAsset(ctx, p.SourceAssetID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if asset == nil || asset.EngagementID != p.EngagementID {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: source asset outside engagement", research.ErrScopeDenied))
	}
	profiles := e.Research.Build.Profiles
	if len(profiles) == 0 {
		profiles = research.DefaultBuildProfiles()
	}
	profile, found := profiles[p.Profile]
	if !found {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: unknown build profile %q", research.ErrScopeOrPolicyDenied, p.Profile))
	}
	language := strings.ToLower(strings.TrimSpace(p.Language))
	profileLanguage := strings.ToLower(strings.TrimSpace(profile.Language))
	if language == "" {
		language = profileLanguage
	}
	if language != profileLanguage {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: build language does not match profile", research.ErrScopeOrPolicyDenied))
	}
	actionReq := research.SourceBuildApprovalRequest(p.EngagementID, p.RunID, p.NodeID, p.SourceAssetID, language, p.Profile)
	if err := e.checkResearchActionApproval(ctx, actionReq, p.ApprovalID, p.ApprovalHash, p.ApprovalRef); err != nil {
		return e.sanitizeResearchJobError(err)
	}
	res, err := e.Research.Build.Build(ctx, research.BuildRequest{
		EngagementID: p.EngagementID, RunID: p.RunID, NodeID: p.NodeID,
		SourceAssetID: p.SourceAssetID, Profile: p.Profile, NetworkMode: e.Research.Build.NetworkMode,
	})
	if err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, p.RunID, p.NodeID, nil, err)
		}
		if errors.Is(err, research.ErrBuildDisabled) || errors.Is(err, research.ErrToolUnavailable) {
			_ = e.Store.UpdateSourceAssetStatus(ctx, p.SourceAssetID, domain.SourceStatusBuildFailed)
			_ = e.appendResearchUnavailable(ctx, p.EngagementID, p.RunID, "source_build", researchToolReason(err))
		}
		return e.sanitizeResearchJobError(err)
	}
	if res == nil {
		return errors.New("engine: research build returned no result")
	}
	// BuildService updates asset status for build_ok/build_failed; reflect
	// explicit failed status if it returned an odd status.
	e.accountResearchJobTime(ctx, p.EngagementID, p.RunID, p.NodeID, started)
	return nil
}

func (e *Engine) executeResearchStaticScan(ctx context.Context, p ResearchStaticScanPayload) error {
	started := e.now()
	if err := e.precheckResearchJobCaps(ctx, p.EngagementID, p.RunID, p.NodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, p.RunID, p.NodeID, nil, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if e.Research.Static == nil {
		return errors.New("engine: research static service is not configured")
	}
	asset, err := e.Store.GetSourceAsset(ctx, p.SourceAssetID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if asset == nil || asset.EngagementID != p.EngagementID {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: source asset outside engagement", research.ErrScopeDenied))
	}
	p.Analyzer = strings.ToLower(strings.TrimSpace(p.Analyzer))
	switch p.Analyzer {
	case "builtin", "semgrep", "codeql", "all":
	default:
		return e.sanitizeResearchJobError(fmt.Errorf("%w: invalid static analyzer %q", research.ErrScopeOrPolicyDenied, p.Analyzer))
	}
	actionReq := research.StaticScanApprovalRequest(p.EngagementID, p.RunID, p.NodeID, p.SourceAssetID, p.Analyzer, p.CreateHypotheses)
	if err := e.checkResearchActionApproval(ctx, actionReq, p.ApprovalID, p.ApprovalHash, p.ApprovalRef); err != nil {
		return e.sanitizeResearchJobError(err)
	}
	res, err := e.Research.Static.RunStaticScan(ctx, research.StaticRequest{
		EngagementID: p.EngagementID, RunID: p.RunID, NodeID: p.NodeID,
		SourceAssetID: p.SourceAssetID, Analyzer: p.Analyzer, CreateHypotheses: p.CreateHypotheses,
	})
	if err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, p.RunID, p.NodeID, nil, err)
		}
		if errors.Is(err, research.ErrToolUnavailable) {
			_ = e.appendResearchUnavailable(ctx, p.EngagementID, p.RunID, "static_scan", researchToolReason(err))
		}
		return e.sanitizeResearchJobError(err)
	}
	if res == nil {
		return errors.New("engine: research static scan returned no result")
	}
	e.accountResearchJobTime(ctx, p.EngagementID, p.RunID, p.NodeID, started)
	return nil
}

func (e *Engine) blockFuzzCampaign(ctx context.Context, campaign *domain.FuzzCampaign, reason string) {
	if campaign == nil || e.Store == nil {
		return
	}
	runID := research.CampaignRunID(ctx, e.Store, campaign)
	_ = research.BlockFuzzCampaignForCap(context.WithoutCancel(ctx), e.Store, campaign.ID, reason, runID, e.now())
}

func (e *Engine) executeFuzzCampaignJob(ctx context.Context, p FuzzCampaignJobPayload) error {
	started := e.now()
	if e.Research.Fuzz == nil {
		return errors.New("engine: research fuzz service is not configured")
	}
	campaign, err := e.Store.GetFuzzCampaign(ctx, p.CampaignID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	engID := campaign.EngagementID
	runID, err := research.ResolveCampaignRunScope(ctx, e.Store, campaign)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if strings.TrimSpace(p.RunID) != "" && strings.TrimSpace(p.RunID) != runID {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: fuzz campaign run does not match job payload", research.ErrScopeDenied))
	}
	nodeID := campaign.NodeID
	if err := e.precheckResearchJobCaps(ctx, engID, runID, nodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, engID, runID, nodeID, func() {
				e.blockFuzzCampaign(ctx, campaign, "cap_reached")
			}, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if err := research.ValidateFuzzCampaignApproval(ctx, e.Research.Fuzz, *campaign, p.ApprovalID, p.ApprovalHash, p.ApprovalRef); err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if campaign.Status == domain.FuzzCampaignStatusStopped {
		return nil
	}
	if campaign.Status != domain.FuzzCampaignStatusQueued {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: fuzz campaign %s is %s", store.ErrConflict, campaign.ID, campaign.Status))
	}
	err = e.Research.Fuzz.ExecuteCampaign(ctx, campaign.ID)
	if err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, engID, runID, nodeID, func() {
				e.blockFuzzCampaign(ctx, campaign, "cap_reached")
			}, err)
		}
		if errors.Is(err, research.ErrToolUnavailable) {
			_ = e.appendResearchUnavailable(ctx, engID, runID, "fuzz_campaign", researchToolReason(err))
		}
		return e.sanitizeResearchJobError(err)
	}
	e.accountResearchJobTime(ctx, engID, runID, nodeID, started)
	return nil
}

func (e *Engine) executeResearchExperimentRun(ctx context.Context, p ResearchExperimentRunPayload) error {
	started := e.now()
	if e.Research.Differential == nil || e.Research.Hypothesis == nil {
		return errors.New("engine: research experiment services are not configured")
	}
	if _, err := research.ValidateEngagementRunScope(ctx, e.Store, p.EngagementID, p.RunID); err != nil {
		return e.sanitizeResearchJobError(err)
	}
	exp, err := research.GetExperiment(ctx, e.Store, p.ExperimentID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if exp == nil || exp.RunID != p.RunID {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: experiment outside run", research.ErrScopeDenied))
	}
	if p.HypothesisID != "" && exp.HypothesisID != p.HypothesisID {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: experiment hypothesis mismatch", research.ErrScopeDenied))
	}
	expectedSetupHash, err := research.ExperimentSetupHash(exp.SetupJSON)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if strings.TrimSpace(p.SetupHash) == "" || strings.TrimSpace(p.SetupHash) != expectedSetupHash {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: experiment job setup hash mismatch", store.ErrApprovalHashMismatch))
	}
	setupDoc, err := research.ParseExperimentSetupDocument(exp.SetupJSON)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	var researchRedactor *vault.Redactor
	if e.Research != nil {
		researchRedactor = e.Research.Redactor
	}
	if err := research.ValidateExperimentSetupSpecSecrets(exp.SetupJSON, researchRedactor); err != nil {
		return e.sanitizeResearchJobError(err)
	}
	env := strings.ToLower(strings.TrimSpace(setupDoc.Environment))
	if env == "" {
		env = strings.ToLower(strings.TrimSpace(p.Environment))
	} else if strings.TrimSpace(p.Environment) != "" && env != strings.ToLower(strings.TrimSpace(p.Environment)) {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: experiment job environment mismatch", store.ErrApprovalHashMismatch))
	}
	if env == "" {
		env = string(domain.EnvironmentLab)
		if eng, gerr := e.Store.GetEngagement(ctx, p.EngagementID); gerr == nil && eng != nil {
			env = string(eng.Environment.Effective())
		}
	}
	if err := e.precheckResearchJobCaps(ctx, p.EngagementID, p.RunID, p.NodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, p.RunID, p.NodeID, nil, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	consumedApprovals := append([]research.DifferentialApproval(nil), p.Approvals...)
	if len(consumedApprovals) == 0 && strings.TrimSpace(p.ApprovalID) != "" && strings.TrimSpace(p.ApprovalHash) != "" {
		consumedApprovals = append(consumedApprovals, research.DifferentialApproval{
			ApprovalID: p.ApprovalID, ApprovalHash: p.ApprovalHash,
		})
	}
	res, compareErr := e.Research.Differential.Compare(ctx, research.DifferentialRequest{
		EngagementID: p.EngagementID, RunID: p.RunID, NodeID: exp.NodeID,
		ExperimentID: exp.ID, Baseline: setupDoc.Baseline, Test: setupDoc.Test, Compare: setupDoc.Compare,
		Environment: env, NonDestructive: setupDoc.NonDestructive,
		ExperimentApprovalRef: p.ApprovalRef, ConsumedApprovals: consumedApprovals,
	})
	if compareErr != nil {
		if isResearchCapError(compareErr) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, p.RunID, p.NodeID, nil, compareErr)
		}
		reason := "differential_failed"
		if errors.Is(compareErr, research.ErrScopeOrPolicyDenied) {
			reason = "scope_or_policy_denied"
		} else if errors.Is(compareErr, research.ErrToolUnavailable) {
			reason = "tool_unavailable"
		}
		resultJSON, _ := json.Marshal(map[string]any{"status": "failed", "reason": reason})
		_ = e.Research.Hypothesis.RecordExperiment(ctx, exp.ID, research.ExperimentResult{
			Status: "failed", ResultJSON: string(resultJSON),
		}, nil, "experiment failed")
		return e.sanitizeResearchJobError(compareErr)
	}
	resultDoc := map[string]any{"status": "completed"}
	evidenceIDs := []string{}
	if res != nil {
		resultDoc["same"] = res.Same
		resultDoc["status_diff"] = res.StatusDiff
		resultDoc["length_diff"] = res.LengthDiff
		resultDoc["structure_diff"] = res.StructureDiff
		resultDoc["hash_equal"] = res.HashEqual
		resultDoc["findings_count"] = len(res.Findings)
		if res.EvidenceArtifactID != "" {
			resultDoc["evidence_artifact_id"] = res.EvidenceArtifactID
		}
		if res.EvidenceID != "" {
			resultDoc["evidence_id"] = res.EvidenceID
			evidenceIDs = append(evidenceIDs, res.EvidenceID)
		}
		if res.BaselineArtifactID != "" {
			resultDoc["baseline_artifact_id"] = res.BaselineArtifactID
		}
		if res.TestArtifactID != "" {
			resultDoc["test_artifact_id"] = res.TestArtifactID
		}
	}
	resultJSON, err := json.Marshal(resultDoc)
	if err != nil {
		return errors.New("engine: encode experiment result failed")
	}
	if err := e.Research.Hypothesis.RecordExperiment(ctx, exp.ID, research.ExperimentResult{
		Status: "completed", ResultJSON: string(resultJSON),
	}, evidenceIDs, "differential comparison completed"); err != nil {
		return e.sanitizeResearchJobError(err)
	}
	e.accountResearchJobTime(ctx, p.EngagementID, p.RunID, p.NodeID, started)
	return nil
}

func (e *Engine) markSessionFailed(ctx context.Context, sessionID string) {
	if e == nil || e.Store == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	if sess, err := e.Store.GetSession(ctx, sessionID); err == nil && sess != nil {
		if sess.Status == domain.SessionStatusCreating || sess.Status == domain.SessionStatusRunning {
			_ = e.Store.UpdateSessionStatus(context.WithoutCancel(ctx), sessionID, domain.SessionStatusFailed, "", "")
		}
	}
}

func (e *Engine) markOASTFailed(ctx context.Context, sessionID string) {
	if e == nil || e.Store == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	if sess, err := e.Store.GetOASTSession(ctx, sessionID); err == nil && sess != nil {
		if sess.Status == domain.OASTStatusStarting || sess.Status == domain.OASTStatusRunning {
			_ = e.Store.UpdateOASTSession(context.WithoutCancel(ctx), domain.OASTSession{
				ID: sessionID, Status: domain.OASTStatusFailed, UpdatedAt: e.now(),
			})
		}
	}
}

func (e *Engine) executeResearchReplicaProvision(ctx context.Context, p ResearchReplicaProvisionPayload) error {
	started := e.now()
	if err := e.precheckResearchJobCaps(ctx, p.EngagementID, p.RunID, p.NodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, p.RunID, p.NodeID, func() {
				e.markSessionFailed(ctx, p.ReplicaID)
			}, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if e.Research.Replica == nil {
		e.markSessionFailed(ctx, p.ReplicaID)
		_ = e.appendResearchUnavailable(ctx, p.EngagementID, p.RunID, "replica", "replica_service_unavailable")
		return errors.New("engine: research replica service is not configured")
	}
	ttl := time.Duration(p.TTLMinutes) * time.Minute
	rep, err := e.Research.Replica.Provision(ctx, research.ReplicaRequest{
		EngagementID: p.EngagementID, RunID: p.RunID, NodeID: p.NodeID,
		SourceAssetID: p.SourceAssetID, BuildArtifactID: p.BuildArtifactID,
		Version: p.Version, TargetBindingID: p.TargetBindingID, TTL: ttl,
		ApprovalID: p.ApprovalID, ApprovalHash: p.ApprovalHash,
		SessionID: p.ReplicaID, ApprovalRef: p.ApprovalRef,
	})
	if err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, p.RunID, p.NodeID, func() {
				e.markSessionFailed(ctx, p.ReplicaID)
			}, err)
		}
		if errors.Is(err, research.ErrToolUnavailable) || errors.Is(err, research.ErrReplicaUnavailable) ||
			errors.Is(err, research.ErrScopeOrPolicyDenied) || errors.Is(err, research.ErrEngagementNotAuthorized) {
			e.markSessionFailed(ctx, p.ReplicaID)
			_ = e.appendResearchUnavailable(ctx, p.EngagementID, p.RunID, "replica", researchToolReason(err))
		}
		return e.sanitizeResearchJobError(err)
	}
	if rep == nil {
		e.markSessionFailed(ctx, p.ReplicaID)
		return errors.New("engine: research replica provision returned no replica")
	}
	e.accountResearchJobTime(ctx, p.EngagementID, p.RunID, p.NodeID, started)
	return nil
}

func (e *Engine) executeResearchReplicaStop(ctx context.Context, p ResearchReplicaStopPayload) error {
	if e.Research.Replica == nil {
		return errors.New("engine: research replica service is not configured")
	}
	sess, err := e.Store.GetSession(ctx, p.SessionID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	engID := p.EngagementID
	if engID == "" && sess != nil {
		engID = sess.EngagementID
	}
	runID := p.RunID
	if runID == "" && sess != nil {
		runID = sess.RunID
	}
	nodeID := p.NodeID
	if nodeID == "" && sess != nil {
		nodeID = sess.NodeID
	}
	if err := e.precheckResearchJobCaps(ctx, engID, runID, nodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, engID, runID, nodeID, nil, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if err := e.Research.Replica.Stop(ctx, p.SessionID); err != nil {
		if errors.Is(err, research.ErrReplicaUnavailable) || errors.Is(err, research.ErrToolUnavailable) {
			_ = e.appendResearchUnavailable(ctx, engID, runID, "replica_stop", researchToolReason(err))
		}
		return e.sanitizeResearchJobError(err)
	}
	return nil
}

func (e *Engine) executeResearchOASTStart(ctx context.Context, p ResearchOASTStartPayload) error {
	started := e.now()
	if err := e.precheckResearchJobCaps(ctx, p.EngagementID, p.RunID, p.NodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, p.RunID, p.NodeID, func() {
				e.markOASTFailed(ctx, p.SessionID)
			}, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if e.Research.OAST == nil {
		e.markOASTFailed(ctx, p.SessionID)
		_ = e.appendResearchUnavailable(ctx, p.EngagementID, p.RunID, "oast_listener", "oast_service_unavailable")
		return errors.New("engine: research oast service is not configured")
	}
	ref := p.ApprovalRef
	if ref == "" {
		ref = "oast_session:" + p.SessionID
	}
	_, _, err := e.Research.OAST.StartPreparedSession(ctx, p.SessionID, p.ApprovalID, p.ApprovalHash, ref)
	if err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, p.EngagementID, p.RunID, p.NodeID, func() {
				e.markOASTFailed(ctx, p.SessionID)
			}, err)
		}
		e.markOASTFailed(ctx, p.SessionID)
		_ = e.appendResearchUnavailable(ctx, p.EngagementID, p.RunID, "oast_listener", researchToolReason(err))
		return e.sanitizeResearchJobError(err)
	}
	e.accountResearchJobTime(ctx, p.EngagementID, p.RunID, p.NodeID, started)
	return nil
}

func (e *Engine) executeResearchOASTPoll(ctx context.Context, p ResearchOASTPollPayload) error {
	if e.Research.OAST == nil {
		return errors.New("engine: research oast service is not configured")
	}
	sess, err := e.Store.GetOASTSession(ctx, p.SessionID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if err := e.precheckResearchJobCaps(ctx, sess.EngagementID, sess.RunID, sess.NodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, sess.EngagementID, sess.RunID, sess.NodeID, nil, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if sess.Status == domain.OASTStatusStopped || sess.Status == domain.OASTStatusFailed {
		return nil
	}
	if !sess.ExpiresAt.IsZero() && !e.now().Before(sess.ExpiresAt) {
		// Expired session: stop and verify cleanup; fall back to failed when
		// cleanup is unavailable.
		if err := e.Research.OAST.Stop(ctx, sess.ID); err != nil {
			e.markOASTFailed(ctx, sess.ID)
			_ = e.appendResearchUnavailable(ctx, sess.EngagementID, sess.RunID, "oast_listener", researchToolReason(err))
			return e.sanitizeResearchJobError(fmt.Errorf("%w: %w", research.ErrOASTSessionExpired, err))
		}
		return nil
	}
	if _, err := e.Research.OAST.Poll(ctx, sess.ID); err != nil {
		if errors.Is(err, research.ErrOASTSessionExpired) {
			if stopErr := e.Research.OAST.Stop(ctx, sess.ID); stopErr != nil {
				e.markOASTFailed(ctx, sess.ID)
				_ = e.appendResearchUnavailable(ctx, sess.EngagementID, sess.RunID, "oast_listener", researchToolReason(stopErr))
			}
			return nil
		}
		if errors.Is(err, research.ErrToolUnavailable) || errors.Is(err, research.ErrOASTNotConfigured) {
			_ = e.appendResearchUnavailable(ctx, sess.EngagementID, sess.RunID, "oast_listener", researchToolReason(err))
		}
		return e.sanitizeResearchJobError(err)
	}
	return nil
}

func (e *Engine) executeResearchOASTStop(ctx context.Context, p ResearchOASTStopPayload) error {
	if e.Research.OAST == nil {
		return errors.New("engine: research oast service is not configured")
	}
	sess, err := e.Store.GetOASTSession(ctx, p.SessionID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if err := e.precheckResearchJobCaps(ctx, sess.EngagementID, sess.RunID, sess.NodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, sess.EngagementID, sess.RunID, sess.NodeID, nil, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if err := e.Research.OAST.Stop(ctx, p.SessionID); err != nil {
		if errors.Is(err, research.ErrToolUnavailable) || errors.Is(err, research.ErrOASTNotConfigured) {
			_ = e.appendResearchUnavailable(ctx, sess.EngagementID, sess.RunID, "oast_listener", researchToolReason(err))
		}
		return e.sanitizeResearchJobError(err)
	}
	return nil
}

func (e *Engine) executeResearchVerify(ctx context.Context, p ResearchVerifyPayload) error {
	started := e.now()
	finding, err := e.Store.GetFinding(ctx, p.FindingID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	engID := p.EngagementID
	if engID == "" {
		engID = finding.EngagementID
	}
	if finding.EngagementID != engID {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: finding outside engagement", research.ErrScopeDenied))
	}
	runID := p.RunID
	if runID == "" {
		runID = finding.RunID
	}
	if err := e.precheckResearchJobCaps(ctx, engID, runID, ""); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, engID, runID, "", nil, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if e.Research.Verify == nil {
		return errors.New("engine: research verifier is not configured")
	}
	if strings.TrimSpace(p.ApprovalRef) != "" {
		req, berr := research.VerifyApprovalRequestForFinding(ctx, e.Store, *finding, runID, p.Mode, p.RequireMinimized, p.TargetRef)
		if berr != nil {
			return e.sanitizeResearchJobError(berr)
		}
		if _, verr := research.ValidateConsumedActionApproval(ctx, e.Store, req, p.ApprovalID, p.ApprovalHash, p.ApprovalRef); verr != nil {
			return e.sanitizeResearchJobError(verr)
		}
	}
	rec, err := e.Research.Verify.VerifyResearchFinding(ctx, research.VerifyRequest{
		EngagementID: engID, RunID: runID, FindingID: p.FindingID,
		Mode: p.Mode, RequireMinimized: p.RequireMinimized,
		ApprovalID: p.ApprovalID, ApprovalHash: p.ApprovalHash,
		TargetRef: p.TargetRef, PreapprovedLiveApprovalRef: p.ApprovalRef,
	})
	if err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, engID, runID, "", nil, err)
		}
		if errors.Is(err, research.ErrToolUnavailable) || errors.Is(err, research.ErrToolUnavailable) {
			_ = e.appendResearchUnavailable(ctx, engID, runID, "research_verify", researchToolReason(err))
		}
		// Verifier persists failure records/events before returning errors;
		// rejected verification is a real failure result, not a false success.
		if rec != nil {
			return e.sanitizeResearchJobError(err)
		}
		return e.sanitizeResearchJobError(err)
	}
	e.accountResearchJobTime(ctx, engID, runID, "", started)
	return nil
}

func (e *Engine) executeResearchCrashMinimize(ctx context.Context, p ResearchCrashMinimizePayload) error {
	started := e.now()
	if e.Research.Crash == nil {
		return errors.New("engine: research crash service is not configured")
	}
	crash, err := e.Store.GetFuzzCrash(ctx, p.CrashID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	campaign, err := e.Store.GetFuzzCampaign(ctx, crash.CampaignID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	runID, err := research.ResolveCrashRunScope(ctx, e.Store, crash, campaign, "")
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	nodeID := campaignsNodeID(campaign)
	if err := e.precheckResearchJobCaps(ctx, crash.EngagementID, runID, nodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, crash.EngagementID, runID, nodeID, func() {
				e.blockFuzzCampaign(ctx, campaign, "cap_reached")
			}, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if _, err := e.Research.Crash.Minimize(ctx, p.CrashID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, crash.EngagementID, runID, nodeID, func() {
				e.blockFuzzCampaign(ctx, campaign, "cap_reached")
			}, err)
		}
		if errors.Is(err, research.ErrToolUnavailable) || errors.Is(err, research.ErrMinimizerFailed) {
			_ = e.appendResearchUnavailable(ctx, crash.EngagementID, runID, "crash_minimize", researchToolReason(err))
		}
		return e.sanitizeResearchJobError(err)
	}
	e.accountResearchJobTime(ctx, crash.EngagementID, runID, nodeID, started)
	return nil
}

func campaignsNodeID(c *domain.FuzzCampaign) string {
	if c == nil {
		return ""
	}
	return c.NodeID
}

func (e *Engine) executeResearchCVECandidate(ctx context.Context, p ResearchCVECandidatePayload) error {
	started := e.now()
	finding, err := e.Store.GetFinding(ctx, p.FindingID)
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	engID := p.EngagementID
	if engID == "" {
		engID = finding.EngagementID
	}
	if finding.EngagementID != engID {
		return e.sanitizeResearchJobError(fmt.Errorf("%w: finding outside engagement", research.ErrScopeDenied))
	}
	if err := e.precheckResearchJobCaps(ctx, engID, finding.RunID, finding.NodeID); err != nil {
		if isResearchCapError(err) {
			return e.handleResearchCapBlocked(ctx, engID, finding.RunID, finding.NodeID, nil, err)
		}
		return e.sanitizeResearchJobError(err)
	}
	if e.Research.Verify == nil {
		return errors.New("engine: research verifier is not configured")
	}
	if _, err := e.Research.Verify.BuildCVECandidateReport(ctx, engID, p.FindingID); err != nil {
		return e.sanitizeResearchJobError(err)
	}
	e.accountResearchJobTime(ctx, engID, finding.RunID, finding.NodeID, started)
	return nil
}

func (e *Engine) executeResearchPatchRefresh(ctx context.Context, _ ResearchPatchRefreshPayload) error {
	if e.PatchCurator == nil {
		return errors.New("engine: patch curator is not configured")
	}
	res, err := e.PatchCurator.Refresh(ctx)
	payload := map[string]any{
		"imported": res.Imported,
		"existing": res.Existing,
		"failed":   res.Failed,
		"cves":     len(res.CVEs),
		"dirs":     len(res.Dirs),
	}
	status := "completed"
	if err != nil {
		status = "failed"
	}
	payload["status"] = status
	encoded, _ := json.Marshal(payload)
	_, evErr := e.Store.AppendEvent(ctx, domain.Event{
		Ts: e.now(), Kind: "research_kb_patch_refresh",
		ActorType: domain.EventActorCurator, ActorID: "curator",
		PayloadJSON: string(encoded),
	})
	if err != nil {
		return e.sanitizeResearchJobError(err)
	}
	if evErr != nil {
		return e.sanitizeResearchJobError(evErr)
	}
	return nil
}

// --- Reconcile --------------------------------------------------------------

// ReconcileResearch reconciles stale research state on startup/periodic ticks:
// running/queued fuzz campaigns without active jobs, stale/expired OAST
// sessions, stale/expired replica sessions, and upload temp files older than
// one hour. It only emits sanitized IDs/counts events.
func (e *Engine) ReconcileResearch(ctx context.Context) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := e.now()
	var errs []error
	if e.Research != nil {
		dir := strings.TrimSpace(e.Research.UploadTmpDir)
		if dir == "" && e.Research.Ingest != nil {
			dir = strings.TrimSpace(e.Research.Ingest.UploadTmpDir)
		}
		if dir != "" {
			if removed, err := research.CleanupStaleUploadTemps(ctx, dir, now, time.Hour); err != nil {
				errs = append(errs, err)
			} else if removed > 0 {
				encoded, _ := json.Marshal(map[string]any{"status": "cleaned", "removed": removed})
				_, _ = e.Store.AppendEvent(ctx, domain.Event{
					Ts: now, Kind: "research_upload_tmp_cleaned",
					ActorType: domain.EventActorSystem, ActorID: "reconcile",
					PayloadJSON: string(encoded),
				})
			}
		}
	}
	activeCampaigns := map[string]bool{}
	if jobs, err := e.Store.ListActiveJobsByKind(ctx, JobKindFuzzCampaign); err == nil {
		for _, j := range jobs {
			if p, derr := decodeAndValidateResearchJob(JobKindFuzzCampaign, j.Payload); derr == nil {
				if cp, ok := p.(*FuzzCampaignJobPayload); ok {
					activeCampaigns[cp.CampaignID] = true
				}
			}
		}
	} else {
		errs = append(errs, err)
	}
	activeOASTStarts := map[string]bool{}
	if jobs, err := e.Store.ListActiveJobsByKind(ctx, JobKindResearchOASTStart); err == nil {
		for _, j := range jobs {
			if p, derr := decodeAndValidateResearchJob(JobKindResearchOASTStart, j.Payload); derr == nil {
				if sp, ok := p.(*ResearchOASTStartPayload); ok {
					activeOASTStarts[sp.SessionID] = true
				}
			}
		}
	} else {
		errs = append(errs, err)
	}
	activeReplicaProvision := map[string]bool{}
	if jobs, err := e.Store.ListActiveJobsByKind(ctx, JobKindResearchReplicaProvision); err == nil {
		for _, j := range jobs {
			if p, derr := decodeAndValidateResearchJob(JobKindResearchReplicaProvision, j.Payload); derr == nil {
				if rp, ok := p.(*ResearchReplicaProvisionPayload); ok {
					activeReplicaProvision[rp.ReplicaID] = true
				}
			}
		}
	} else {
		errs = append(errs, err)
	}
	engagements, err := e.Store.ListEngagements(ctx)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	appendReconcileEvent := func(kind, engagementID string, payload map[string]any) {
		b, _ := json.Marshal(payload)
		_, _ = e.Store.AppendEvent(ctx, domain.Event{
			Ts: now, Kind: kind, ActorType: domain.EventActorSystem,
			ActorID: "reconcile", PayloadJSON: string(b),
		})
	}
	for _, eng := range engagements {
		if rerr := ctx.Err(); rerr != nil {
			errs = append(errs, rerr)
			break
		}
		campaigns, cerr := e.Store.ListFuzzCampaignsByEngagement(ctx, eng.ID)
		if cerr != nil {
			errs = append(errs, cerr)
		} else {
			for i := range campaigns {
				c := campaigns[i]
				if c.Status != domain.FuzzCampaignStatusQueued && c.Status != domain.FuzzCampaignStatusRunning {
					continue
				}
				if activeCampaigns[c.ID] {
					continue
				}
				c.Status = domain.FuzzCampaignStatusFailed
				c.Error = "stale_campaign_reconciled"
				c.UpdatedAt = now
				c.EndedAt = &now
				if uerr := e.Store.UpdateFuzzCampaign(ctx, c); uerr != nil {
					errs = append(errs, uerr)
					continue
				}
				appendReconcileEvent("research_campaign_reconciled", eng.ID, map[string]any{
					"campaign_id": c.ID, "engagement_id": eng.ID, "status": "failed",
					"reason": "stale_campaign_reconciled",
				})
			}
		}
		oastSessions, oerr := e.Store.ListOASTSessionsByEngagement(ctx, eng.ID)
		if oerr != nil {
			errs = append(errs, oerr)
		} else {
			for i := range oastSessions {
				s := oastSessions[i]
				if s.Status != domain.OASTStatusStarting && s.Status != domain.OASTStatusRunning {
					continue
				}
				expired := !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt)
				staleStarting := s.Status == domain.OASTStatusStarting && !activeOASTStarts[s.ID]
				if !expired && !staleStarting {
					continue
				}
				marked := "stopped"
				cleanupOK := false
				if e.Research != nil && e.Research.OAST != nil {
					// Always attempt provider Stop on stale sessions, including a
					// crash between container Start and UpdateOASTSession where
					// TokenEncrypted is still empty. Stop never requires the token.
					if serr := e.Research.OAST.Stop(ctx, s.ID); serr != nil {
						e.markOASTFailed(ctx, s.ID)
						marked = "failed"
						_ = e.appendResearchUnavailable(ctx, eng.ID, s.RunID, "oast_listener", researchToolReason(serr))
					} else {
						cleanupOK = true
					}
				} else {
					e.markOASTFailed(ctx, s.ID)
					marked = "failed"
				}
				appendReconcileEvent("research_oast_reconciled", eng.ID, map[string]any{
					"session_id": s.ID, "engagement_id": eng.ID, "status": marked,
					"cleanup_verified": cleanupOK,
				})
			}
		}
		// Replicas: when a runtime is available use ReplicaService.Reconcile
		// (TTL/stale runtime refs cleanup with verified Stop). Otherwise mark
		// stale creating/expired replica sessions failed with an audit event.
		if e.Research != nil && e.Research.Replica != nil && e.Research.Replica.Runtime != nil {
			if _, rerr := e.Research.Replica.Reconcile(ctx, eng.ID); rerr != nil {
				errs = append(errs, rerr)
			}
		}
		sessions, serr := e.Store.ListSessionsByEngagement(ctx, eng.ID)
		if serr != nil {
			errs = append(errs, serr)
			continue
		}
		for i := range sessions {
			sess := sessions[i]
			meta := map[string]any{}
			if strings.TrimSpace(sess.MetadataJSON) != "" {
				_ = json.Unmarshal([]byte(sess.MetadataJSON), &meta)
			}
			isReplica := false
			if v, ok := meta["replica"].(bool); ok && v {
				isReplica = true
			}
			if v, ok := meta["replica_pending"].(bool); ok && v {
				isReplica = true
			}
			if !isReplica {
				continue
			}
			if sess.Status != domain.SessionStatusCreating && sess.Status != domain.SessionStatusRunning {
				continue
			}
			expired := !sess.ExpiresAt.IsZero() && !now.Before(sess.ExpiresAt)
			staleCreating := sess.Status == domain.SessionStatusCreating && !activeReplicaProvision[sess.ID]
			if !expired && !staleCreating {
				continue
			}
			if e.Research != nil && e.Research.Replica != nil && e.Research.Replica.Runtime != nil {
				// Reconcile above already handled runtime-backed replicas.
				if cur, gerr := e.Store.GetSession(ctx, sess.ID); gerr == nil && cur != nil {
					if cur.Status != domain.SessionStatusCreating && cur.Status != domain.SessionStatusRunning {
						continue
					}
				}
			}
			if uerr := e.Store.UpdateSessionStatus(ctx, sess.ID, domain.SessionStatusFailed, "", ""); uerr != nil {
				if !errors.Is(uerr, store.ErrConflict) {
					errs = append(errs, uerr)
				}
				continue
			}
			appendReconcileEvent("research_replica_reconciled", eng.ID, map[string]any{
				"session_id": sess.ID, "engagement_id": eng.ID, "status": "failed",
				"reason": map[bool]string{true: "expired", false: "stale_creating"}[expired],
			})
		}
	}
	return errors.Join(errs...)
}

// RunResearchReconcileScheduler ticks ReconcileResearch until ctx is done.
func (e *Engine) RunResearchReconcileScheduler(ctx context.Context, interval time.Duration, logger interface{ Warn(string, ...any) }) {
	if e == nil || interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := e.ReconcileResearch(ctx); err != nil && ctx.Err() == nil && logger != nil {
				logger.Warn("research reconcile failed", "error", err)
			}
		}
	}
}

// EnqueueResearchPatchRefresh enqueues one offline patch refresh job.
func (e *Engine) EnqueueResearchPatchRefresh(ctx context.Context) (string, error) {
	raw, _ := json.Marshal(ResearchPatchRefreshPayload{})
	return e.EnqueueResearchJob(ctx, JobKindResearchPatchRefresh, raw)
}

// RunResearchPatchRefreshScheduler enqueues a patch refresh job each interval
// when the engine has a configured patch curator.
func (e *Engine) RunResearchPatchRefreshScheduler(ctx context.Context, interval time.Duration, logger interface{ Warn(string, ...any) }) {
	if e == nil || interval <= 0 || e.PatchCurator == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := e.EnqueueResearchPatchRefresh(ctx); err != nil && ctx.Err() == nil && logger != nil {
				logger.Warn("research patch refresh enqueue failed", "error", err)
			}
		}
	}
}
