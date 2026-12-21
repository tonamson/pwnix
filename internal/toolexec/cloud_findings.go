package toolexec

import (
	"context"
	"fmt"
	"strings"

	"pwnix/internal/cloudtools"
	"pwnix/internal/domain"
	"pwnix/internal/toolcatalog"
)

// CloudFindingsInput is the parser-normalized cloud tool output passed to the
// cloud findings recorder after redaction/artifact persistence. It mirrors the
// cloud package FindingsInput without importing internal/cloud (which imports
// toolexec for parsers and normalized output types).
type CloudFindingsInput struct {
	EngagementID           string
	RunID                  string
	NodeID                 string
	InvocationID           string
	ArtifactID             string
	Tool                   string
	TechniqueID            string
	Provider               string
	Account                string
	Region                 string
	Parsed                 *CloudNormalizedOutput
	ParsedJSON             []byte
	Write                  bool
	TrackCreated           bool
	ReservedCloudResources int
}

// CloudFindingsRecorder persists canonical findings, untrusted evidence,
// cloud_resources and ATT&CK steps from normalized cloud output. Production
// wires *cloud.FindingsHook; nil fails closed for successful cloud executions.
type CloudFindingsRecorder interface {
	RecordCloudFindings(ctx context.Context, input CloudFindingsInput) error
}

// cloudActionWriteIntent resolves mutating intent from the tool manifest,
// effective action policy AND curated per-action argument allowlists. It does
// not trust a single boolean: Pacu actions are classified from the curated
// cloudtools allowlist, Stratus is always mutating, and read-only scanners
// must not resolve a cloud_write policy.
func cloudActionWriteIntent(manifest toolcatalog.Manifest, effective toolcatalog.EffectiveActionPolicy, argsObj map[string]any) (bool, error) {
	policyWrite := effective.ApprovalClass == "cloud_write" || effective.ActionClass == "cloud_write"
	switch manifest.Name {
	case "pacu_action":
		action, _ := argsObj["action"].(string)
		spec, ok := cloudtools.LookupPacuAction(action)
		if !ok {
			return false, fmt.Errorf("pacu action %q is not in the curated allowlist", action)
		}
		if spec.Mutating != policyWrite {
			return false, fmt.Errorf("pacu action %q write classification does not match resolved policy", action)
		}
		return spec.Mutating, nil
	case "stratus_run":
		technique, _ := argsObj["technique_id"].(string)
		if _, ok := cloudtools.LookupStratusTechnique(technique); !ok {
			return false, fmt.Errorf("stratus technique %q is not in the curated allowlist", technique)
		}
		if effective.ApprovalClass != "cloud_write" || !policyWrite {
			return false, fmt.Errorf("stratus_run must resolve to cloud_write")
		}
		return true, nil
	case "prowler_scan", "scoutsuite_scan", "cloud_enum_scan":
		if policyWrite {
			return false, fmt.Errorf("%s is read-only and cannot resolve cloud_write", manifest.Name)
		}
		return false, nil
	default:
		return policyWrite, nil
	}
}

// cloudFindingArtifactID chooses the most relevant persisted artifact for
// evidence linkage: a collected /work/out artifact when the parser consumed
// one, otherwise the stdout artifact.
func cloudFindingArtifactID(created []domain.Artifact, stdoutArtifactID string) string {
	for _, art := range created {
		if strings.Contains(art.Provenance, ":out:") && art.ID != "" {
			return art.ID
		}
	}
	return stdoutArtifactID
}
