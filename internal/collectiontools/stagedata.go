package collectiontools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/collection"
	"pwnix/internal/domain"
	"pwnix/internal/intel"
	"pwnix/internal/policy"
)

// StageDataToolName is the canonical M9 staging internal tool name.
const StageDataToolName = "stage_data"

// StageDataSchemaJSON is the strict input schema for stage_data.
const StageDataSchemaJSON = `{"type":"object","additionalProperties":false,"properties":{"artifact_ids":{"type":"array","minItems":1,"maxItems":64,"uniqueItems":true,"items":{"type":"string","minLength":1,"maxLength":128}},"format":{"type":"string","enum":["tar.gz","zip"],"default":"tar.gz"},"max_total_bytes":{"type":"integer","minimum":1048576,"maximum":33554432,"default":8388608}},"required":["artifact_ids"]}`

// StageDataArgs are the validated stage_data arguments.
type StageDataArgs struct {
	ArtifactIDs   []string `json:"artifact_ids"`
	Format        string   `json:"format"`
	MaxTotalBytes int64    `json:"max_total_bytes"`
}

type rawStageDataArgs struct {
	ArtifactIDs   []string `json:"artifact_ids"`
	Format        *string  `json:"format"`
	MaxTotalBytes *int64   `json:"max_total_bytes"`
}

// DecodeStageDataArgs strictly decodes and validates stage_data args.
func DecodeStageDataArgs(raw json.RawMessage) (StageDataArgs, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return StageDataArgs{}, errors.New("stage_data args: required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in rawStageDataArgs
	if err := dec.Decode(&in); err != nil {
		return StageDataArgs{}, fmt.Errorf("stage_data args: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return StageDataArgs{}, errors.New("stage_data args: unexpected trailing content")
	}
	if len(in.ArtifactIDs) == 0 || len(in.ArtifactIDs) > collection.StageMaxArtifacts {
		return StageDataArgs{}, fmt.Errorf("stage_data args: artifact_ids must contain between 1 and %d entries", collection.StageMaxArtifacts)
	}
	seen := map[string]bool{}
	ids := make([]string, 0, len(in.ArtifactIDs))
	for _, rawID := range in.ArtifactIDs {
		id := strings.TrimSpace(rawID)
		if id == "" || id != rawID || len(id) > 128 || strings.ContainsAny(id, " \t\r\n\x00") {
			return StageDataArgs{}, errors.New("stage_data args: artifact_ids must be bounded non-empty ids")
		}
		if seen[id] {
			return StageDataArgs{}, fmt.Errorf("stage_data args: duplicate artifact id %q", id)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	format := "tar.gz"
	if in.Format != nil {
		format = strings.TrimSpace(*in.Format)
	}
	if format != "tar.gz" && format != "zip" {
		return StageDataArgs{}, fmt.Errorf("stage_data args: format must be tar.gz or zip, got %q", format)
	}
	maxTotal := collection.StageDefaultMaxTotalBytes
	if in.MaxTotalBytes != nil {
		maxTotal = *in.MaxTotalBytes
	}
	if maxTotal < collection.StageMinMaxTotalBytes || maxTotal > collection.StageMaxMaxTotalBytes {
		return StageDataArgs{}, fmt.Errorf("stage_data args: max_total_bytes must be between %d and %d", collection.StageMinMaxTotalBytes, collection.StageMaxMaxTotalBytes)
	}
	return StageDataArgs{ArtifactIDs: ids, Format: format, MaxTotalBytes: maxTotal}, nil
}

func canonicalStageDataArgs(args StageDataArgs) (json.RawMessage, error) {
	raw, err := json.Marshal(map[string]any{
		"artifact_ids":    args.ArtifactIDs,
		"format":          args.Format,
		"max_total_bytes": args.MaxTotalBytes,
	})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

// ValidateStageDataArgs strictly validates raw stage_data arguments.
func ValidateStageDataArgs(raw json.RawMessage) (json.RawMessage, error) {
	args, err := DecodeStageDataArgs(raw)
	if err != nil {
		return nil, err
	}
	return canonicalStageDataArgs(args)
}

// StageDataPolicyMeta returns the fixed local low-risk stage_data metadata.
func StageDataPolicyMeta(_ json.RawMessage) (policy.ToolMeta, error) {
	return policy.ToolMeta{
		Name:             StageDataToolName,
		Pack:             policy.PackCollection,
		Class:            policy.ClassCollection,
		Risk:             "low",
		NetworkMode:      "local",
		ApprovalClass:    policy.ApprovalClassCollection,
		ActionKey:        "_default",
		ActionClasses:    map[string]string{"_default": policy.ApprovalClassCollection},
		RequiresApproval: false,
	}, nil
}

// SanitizeStageDataArgs re-validates and checks engagement ownership.
func SanitizeStageDataArgs(canonical json.RawMessage, eng domain.Engagement, _ []domain.ScopeRule, _ intel.Redactor) (json.RawMessage, error) {
	args, err := DecodeStageDataArgs(canonical)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(eng.ID) == "" {
		return nil, errors.New("stage_data: engagement is required")
	}
	if eng.Status != "" && eng.Status != domain.EngagementActive {
		return nil, fmt.Errorf("stage_data: engagement %q is not active", eng.ID)
	}
	return canonicalStageDataArgs(args)
}

// StageDataRequest is one stage_data tool execution.
type StageDataRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	Args         json.RawMessage
}

// StageDataResult is the bounded sanitized output of one stage_data execution.
type StageDataResult struct {
	Output      string
	ArtifactIDs []string
}

// StageDataExecutor delegates stage_data to the collection service.
type StageDataExecutor struct {
	Service *collection.Service
}

// Execute validates args and runs the bounded local staging/archive path.
func (e *StageDataExecutor) Execute(ctx context.Context, req StageDataRequest) (StageDataResult, error) {
	if e == nil || e.Service == nil {
		return StageDataResult{}, errors.New("stage_data: staging service is not configured")
	}
	canonical, err := ValidateStageDataArgs(req.Args)
	if err != nil {
		return StageDataResult{}, err
	}
	args, err := DecodeStageDataArgs(canonical)
	if err != nil {
		return StageDataResult{}, err
	}
	res, err := e.Service.StageData(ctx, collection.StageRequest{
		EngagementID: req.EngagementID, RunID: req.RunID,
		ArtifactIDs: args.ArtifactIDs, Format: args.Format, MaxTotalBytes: args.MaxTotalBytes,
	})
	if err != nil {
		return StageDataResult{}, err
	}
	payload, err := json.Marshal(map[string]any{
		"artifact_id":          res.ArtifactID,
		"manifest_artifact_id": res.ManifestArtifactID,
		"entries":              res.Entries,
		"total_bytes":          res.TotalBytes,
		"sha256":               res.SHA256,
		"status":               "staged",
	})
	if err != nil {
		return StageDataResult{}, fmt.Errorf("stage_data: encode result: %w", err)
	}
	return StageDataResult{
		Output:      string(payload),
		ArtifactIDs: []string{res.ArtifactID, res.ManifestArtifactID},
	}, nil
}
