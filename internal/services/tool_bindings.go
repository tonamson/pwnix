package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

// ToolCreateBinding is the canonical, side-effect-free approval binding for a
// service session create request. The Hash and CanonicalJSON values are
// produced by the same code path Manager.Create uses to request/consume the
// shared service_action approval, so the engine approval bridge and the
// underlying service consume exactly one approval row.
type ToolCreateBinding struct {
	Profile       domain.ServiceProfile
	Hash          string
	CanonicalJSON json.RawMessage
}

// BindCreateForTool validates a service session create request and computes
// the canonical approval binding without creating a session, reserving caps,
// creating a cleanup action or requesting/consuming an approval.
func (m *Manager) BindCreateForTool(ctx context.Context, input CreateInput) (*ToolCreateBinding, error) {
	if err := m.requireStore(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(input.EngagementID) == "" || strings.TrimSpace(input.Profile) == "" {
		return nil, errors.New("services: engagement_id and profile are required")
	}
	profile, ok := m.registry().Get(input.Profile)
	if !ok {
		return nil, &DeniedError{Reason: fmt.Sprintf("unknown service profile %q", input.Profile)}
	}
	eng, err := m.Store.GetEngagement(ctx, input.EngagementID)
	if err != nil {
		return nil, err
	}
	polPtr, err := m.Store.GetEngagementPolicy(ctx, input.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("services: engagement policy is required: %w", err)
	}
	if strings.TrimSpace(input.SegmentID) == "" {
		return nil, &DeniedError{Reason: "segment_id is required"}
	}
	seg, err := m.Store.GetSegment(ctx, input.SegmentID)
	if err != nil || seg.EngagementID != input.EngagementID {
		return nil, &DeniedError{Reason: "segment_id is not in engagement"}
	}
	if _, err := m.evaluateServicePolicy(eng, *polPtr, profile, profile.StepUpClass, "high", input.SegmentID, ""); err != nil {
		return nil, err
	}
	hash, canonical, err := m.createApprovalHash(profile, input, profile.TTLMinutes)
	if err != nil {
		return nil, err
	}
	return &ToolCreateBinding{Profile: profile, Hash: hash, CanonicalJSON: json.RawMessage(canonical)}, nil
}

// ToolActionBinding is the canonical, side-effect-free approval binding for a
// service session action. SanitizedInputJSON is exactly the sanitized input
// Manager.Action hashes and persists; Hash/CanonicalJSON match
// Manager.actionApprovalHash (and therefore Manager.Action's pre-consumed
// approval check).
type ToolActionBinding struct {
	SessionID          string
	ProfileName        string
	Action             string
	SanitizedInputJSON string
	CredentialRef      string
	Hash               string
	CanonicalJSON      json.RawMessage
	Risk               string
	ApprovalClass      string
	Decision           policy.DecisionV2
	RequiresApproval   bool
}

// BindActionForTool validates a service session action exactly as
// Manager.Action does (schema, secret/credential rules, scope prevalidation,
// service policy and approval hash) without reserving caps, creating a
// session_action row, requesting or consuming an approval or performing any
// side effect.
func (m *Manager) BindActionForTool(ctx context.Context, sessionID, action, inputJSON, credentialRef string) (*ToolActionBinding, error) {
	if err := m.requireStore(); err != nil {
		return nil, err
	}
	s, err := m.Store.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	profileName := domain.ServiceProfileFromSessionMetadata(s.MetadataJSON)
	if profileName == "" || !IsManagedSessionMetadata(s.MetadataJSON) {
		return nil, &DeniedError{Reason: "session is not a service session"}
	}
	profile, ok := m.registry().Get(profileName)
	if !ok {
		return nil, &DeniedError{Reason: "session service profile is not registered"}
	}
	if s.Status != domain.SessionStatusRunning && action != "stop" {
		return nil, fmt.Errorf("%w: session %s is %s", store.ErrConflict, s.ID, s.Status)
	}
	if !profileAllowsAction(profile, action) {
		return nil, &DeniedError{Reason: fmt.Sprintf("action %q is not allowlisted for profile %q", action, profile.Name)}
	}
	spec, found := findActionSpec(profile, action)
	if !found {
		return nil, &DeniedError{Reason: fmt.Sprintf("action %q has no schema for profile %q", action, profile.Name)}
	}
	inputJSON = strings.TrimSpace(inputJSON)
	if inputJSON == "" {
		inputJSON = "{}"
	}
	if len(inputJSON) > 64*1024 {
		return nil, &InvalidInputError{Reason: "session input exceeds 64KiB"}
	}
	inputJSON, err = resolveServiceFileUploadInput(ctx, m, s, action, inputJSON)
	if err != nil {
		return nil, err
	}
	args, err := ValidateActionInput(spec.InputSchema, inputJSON)
	if err != nil {
		return nil, &InvalidInputError{Reason: err.Error()}
	}
	for k := range args {
		lk := strings.ToLower(k)
		if k == "credential_ref" || k == "token_ref" || k == "ticket_ref" {
			continue
		}
		for _, forbidden := range []string{"password", "passwd", "secret", "token", "nthash", "hash", "ticket", "ccache", "private_key", "api_key"} {
			if strings.Contains(lk, forbidden) {
				return nil, &DeniedError{Reason: fmt.Sprintf("argument %q is not allowed", k)}
			}
		}
	}
	if err := phase3.RejectSecretArgs(args); err != nil {
		return nil, &DeniedError{Reason: err.Error()}
	}
	credRef := strings.TrimSpace(credentialRef)
	if v, ok := args["credential_ref"].(string); ok && strings.TrimSpace(v) != "" {
		if credRef != "" && credRef != v {
			return nil, &DeniedError{Reason: "credential_ref mismatch between request and input"}
		}
		credRef = v
	}
	if credRef != "" {
		if !schemaHasCredentialRef(spec.InputSchema) {
			return nil, &DeniedError{Reason: fmt.Sprintf("credential_ref is not declared for action %q", action)}
		}
		if err := phase3.RejectSecretArgs(map[string]any{"credential_ref": credRef}); err != nil {
			return nil, &DeniedError{Reason: err.Error()}
		}
	}
	if err := preValidateServiceAction(m, s, profile, action, args); err != nil {
		return nil, err
	}
	sanitizedArgs, err := sanitizeActionArgs(args)
	if err != nil {
		return nil, &InvalidInputError{Reason: err.Error()}
	}
	sanitizedBytes, err := json.Marshal(sanitizedArgs)
	if err != nil {
		return nil, err
	}
	sanitizedInput := string(sanitizedBytes)

	class := effectiveApprovalClass(profile, spec)
	risk := spec.Risk
	if risk == "" {
		risk = "high"
	}
	policyClass := class
	policyRequiresApproval := true
	if !spec.RequiresApproval && strings.TrimSpace(spec.ApprovalClass) == "" && risk == "low" &&
		serviceActionIsReadOnly(profile.Name, action) {
		policyClass = ""
		policyRequiresApproval = false
	}
	eng, err := m.Store.GetEngagement(ctx, s.EngagementID)
	if err != nil {
		return nil, err
	}
	polPtr, err := m.Store.GetEngagementPolicy(ctx, s.EngagementID)
	if err != nil {
		return nil, fmt.Errorf("services: engagement policy required: %w", err)
	}
	decision, err := m.evaluateServicePolicyWithApproval(eng, *polPtr, profile, policyClass, risk, s.SegmentID, actionTargetHost(args), policyRequiresApproval)
	if err != nil {
		return nil, err
	}
	hash, canonical, err := m.actionApprovalHash(profile, s, action, sanitizedInput, credRef, spec)
	if err != nil {
		return nil, err
	}
	requiresApproval := decision.Decision == policy.DecisionStepUp || decision.Decision == "" || spec.RequiresApproval
	return &ToolActionBinding{
		SessionID:          s.ID,
		ProfileName:        profile.Name,
		Action:             action,
		SanitizedInputJSON: sanitizedInput,
		CredentialRef:      credRef,
		Hash:               hash,
		CanonicalJSON:      json.RawMessage(canonical),
		Risk:               risk,
		ApprovalClass:      class,
		Decision:           decision,
		RequiresApproval:   requiresApproval,
	}, nil
}

const maxToolFileUploadBytes = 1 << 20

var (
	toolArtifactIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	toolSHA256HexPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// resolveServiceFileUploadInput resolves the tool file_upload artifact-ref
// form ({path, artifact_id, artifact_sha256?}) into the concrete content input
// Manager handlers expect. It validates that the artifact is content-addressed,
// bounded and bound to a run in the session's engagement; raw file content is
// never accepted from the tool payload and never persisted in job payloads.
// Existing direct callers using {path, content} are returned unchanged.
func resolveServiceFileUploadInput(ctx context.Context, m *Manager, s *domain.Session, action, inputJSON string) (string, error) {
	if action != "file_upload" {
		return inputJSON, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(inputJSON), &raw); err != nil || raw == nil {
		return inputJSON, nil
	}
	rawArtifact, hasArtifact := raw["artifact_id"]
	if !hasArtifact {
		return inputJSON, nil
	}
	if _, hasContent := raw["content"]; hasContent {
		return "", &InvalidInputError{Reason: "file_upload requires exactly one of artifact_id or content"}
	}
	for key := range raw {
		switch key {
		case "path", "artifact_id", "artifact_sha256", "credential_ref":
		default:
			return "", &InvalidInputError{Reason: fmt.Sprintf("file_upload artifact input contains unknown field %q", key)}
		}
	}
	var artifactID string
	if err := json.Unmarshal(rawArtifact, &artifactID); err != nil || !toolArtifactIDPattern.MatchString(strings.TrimSpace(artifactID)) {
		return "", &InvalidInputError{Reason: "file_upload artifact_id is invalid"}
	}
	artifactID = strings.TrimSpace(artifactID)
	var path string
	if rawPath, ok := raw["path"]; !ok || json.Unmarshal(rawPath, &path) != nil || strings.TrimSpace(path) == "" {
		return "", &InvalidInputError{Reason: "file_upload artifact input requires path"}
	}
	expectedSHA := ""
	if rawSHA, ok := raw["artifact_sha256"]; ok && strings.TrimSpace(string(rawSHA)) != "null" {
		if err := json.Unmarshal(rawSHA, &expectedSHA); err != nil || !toolSHA256HexPattern.MatchString(strings.ToLower(strings.TrimSpace(expectedSHA))) {
			return "", &InvalidInputError{Reason: "file_upload artifact_sha256 is invalid"}
		}
		expectedSHA = strings.ToLower(strings.TrimSpace(expectedSHA))
	}
	var credentialRef string
	if rawCred, ok := raw["credential_ref"]; ok && strings.TrimSpace(string(rawCred)) != "null" {
		if err := json.Unmarshal(rawCred, &credentialRef); err != nil {
			return "", &InvalidInputError{Reason: "file_upload credential_ref is invalid"}
		}
	}
	if m == nil || m.Store == nil {
		return "", errors.New("services: store is not configured for artifact resolution")
	}
	if m.Artifacts == nil || m.Artifacts.Records == nil {
		return "", errors.New("services: artifact store is not configured for file_upload")
	}
	rec, err := m.Store.GetArtifact(ctx, artifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", &DeniedError{Reason: fmt.Sprintf("file_upload artifact %q not found", artifactID)}
		}
		return "", fmt.Errorf("services: load artifact %s: %w", artifactID, err)
	}
	if rec == nil {
		return "", &DeniedError{Reason: fmt.Sprintf("file_upload artifact %q not found", artifactID)}
	}
	if strings.TrimSpace(rec.RunID) == "" {
		return "", &DeniedError{Reason: fmt.Sprintf("file_upload artifact %q is not bound to an engagement run", artifactID)}
	}
	run, err := m.Store.GetRun(ctx, rec.RunID)
	if err != nil {
		return "", &DeniedError{Reason: fmt.Sprintf("file_upload artifact %q run is unavailable", artifactID)}
	}
	if run == nil || s == nil || run.EngagementID != s.EngagementID {
		return "", &DeniedError{Reason: fmt.Sprintf("file_upload artifact %q belongs to another engagement", artifactID)}
	}
	if rec.Size > maxToolFileUploadBytes {
		return "", &DeniedError{Reason: fmt.Sprintf("file_upload artifact %q exceeds %d bytes", artifactID, maxToolFileUploadBytes)}
	}
	data, recRead, err := m.Artifacts.Read(ctx, artifactID, maxToolFileUploadBytes+1)
	if err != nil {
		return "", fmt.Errorf("services: read file_upload artifact %s: %w", artifactID, err)
	}
	if len(data) > maxToolFileUploadBytes || (recRead != nil && recRead.Size > maxToolFileUploadBytes) {
		return "", &DeniedError{Reason: fmt.Sprintf("file_upload artifact %q exceeds %d bytes", artifactID, maxToolFileUploadBytes)}
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if strings.TrimSpace(rec.SHA256) == "" || !strings.EqualFold(rec.SHA256, actual) {
		return "", &DeniedError{Reason: fmt.Sprintf("file_upload artifact %q content hash verification failed", artifactID)}
	}
	if recRead != nil && strings.TrimSpace(recRead.SHA256) != "" && !strings.EqualFold(recRead.SHA256, actual) {
		return "", &DeniedError{Reason: fmt.Sprintf("file_upload artifact %q content hash verification failed", artifactID)}
	}
	if expectedSHA != "" && expectedSHA != actual {
		return "", &DeniedError{Reason: fmt.Sprintf("file_upload artifact %q hash does not match", artifactID)}
	}
	args := map[string]any{"path": path, "content": string(data)}
	if credentialRef != "" {
		args["credential_ref"] = credentialRef
	}
	b, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
