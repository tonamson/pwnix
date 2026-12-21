package attack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/inteltools"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// PersistenceInput is the U3 extension input for Recorder.RecordPersistence.
// It creates the persistence item and its mandatory cleanup action through the
// single RegisterCleanupForPersistence API. No secret plaintext is accepted:
// only non-secret targets, descriptions, detection guidance and rollback
// command specs (which are redacted before persistence) are stored.
type PersistenceInput struct {
	EngagementID      string
	RunID             string
	NodeID            string
	TechniqueID       string
	Target            string
	ScopeTarget       string
	ScopePort         int
	TargetPort        int
	Description       string
	ArtifactID        string
	DetectionGuidance string
	InstalledAt       time.Time
	CleanupKind       domain.CleanupKind
	TargetRef         string
	CommandJSON       string
	Command           map[string]any
	RollbackSpec      json.RawMessage
	CapMetric         string
	SessionID         string
	CleanupAction     *domain.CleanupAction
}

// EvasionInput records an ATT&CK defense-evasion step and detection guidance.
// StateChanged requires an explicit rollback spec and registers cleanup via the
// same RecordPersistence/RegisterCleanupForPersistence path.
type EvasionInput struct {
	EngagementID      string
	RunID             string
	NodeID            string
	SessionID         string
	InvocationID      string
	TechniqueID       string
	Target            string
	ScopeTarget       string
	ScopePort         int
	TargetPort        int
	Description       string
	Outcome           string
	Platform          string
	EvidenceRefs      []string
	EvidenceRefJSON   string
	ArtifactID        string
	DetectionGuidance string
	StateChanged      bool
	CleanupKind       domain.CleanupKind
	CleanupTargetRef  string
	CommandJSON       string
	Command           map[string]any
	RollbackSpec      json.RawMessage
	CapMetric         string
}

func (r *Recorder) redactor() *vault.Redactor {
	if r != nil && r.Redactor != nil {
		return r.Redactor.Clone()
	}
	return vault.NewRedactor()
}

// sanitizeCleanupText redacts exact/pattern secrets and bounds untrusted text
// before it enters persistence rows, events, artifacts or attestations.
func sanitizeCleanupText(red *vault.Redactor, text string, max int) string {
	if red == nil {
		red = vault.NewRedactor()
	}
	out := red.RedactString(text)
	out = inteltools.RedactText(out)
	if strings.ContainsRune(out, '\x00') {
		out = strings.ReplaceAll(out, "\x00", "")
	}
	if max > 0 && len(out) > max {
		out = truncateUTF8(out, max)
	}
	return out
}

// prepareCleanupCommandJSON validates that the rollback spec is present,
// bounded, a single JSON object, redacts secret-like values and enforces the
// kind-specific minimum contract. Unknown kinds and missing/empty specs fail
// closed.
func prepareCleanupCommandJSON(kind domain.CleanupKind, raw string, red *vault.Redactor) (string, error) {
	if !kind.Valid() {
		return "", fmt.Errorf("attack: unknown cleanup kind %q", kind)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("attack: rollback spec is required for %s cleanup", kind)
	}
	if len(trimmed) > 64*1024 {
		return "", errors.New("attack: rollback spec exceeds 64KiB")
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return "", fmt.Errorf("attack: rollback spec must be a JSON object: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return "", errors.New("attack: rollback spec has trailing data")
		}
		return "", fmt.Errorf("attack: rollback spec must contain a single JSON object: %w", err)
	}
	if obj == nil {
		return "", errors.New("attack: rollback spec must be a JSON object")
	}
	sanitized := redactCleanupJSON(obj, red)
	if !hasMeaningfulJSONValue(sanitized) {
		return "", fmt.Errorf("attack: rollback spec is empty for %s cleanup", kind)
	}
	switch kind {
	case domain.CleanupKindDNS:
		if specStringValue(sanitized, "record", "dns_name", "name", "fqdn") == "" {
			return "", errors.New("attack: dns rollback spec requires a record/dns_name/name field")
		}
	case domain.CleanupKindOther:
		if specStringValue(sanitized, "executor", "action", "op") == "" {
			return "", errors.New("attack: other rollback spec requires an explicit allowlisted executor")
		}
	}
	b, err := json.Marshal(sanitized)
	if err != nil {
		return "", fmt.Errorf("attack: encode rollback spec: %w", err)
	}
	// Defense in depth: reuse the domain validation contract that rejects
	// secret-like object keys and non-object JSON.
	probe := domain.CleanupAction{
		ID: "spec-probe", EngagementID: "spec-probe", Kind: kind, TargetRef: "spec-probe",
		CommandJSON: string(b), Status: domain.CleanupStatusPending, AttestationJSON: "{}",
	}
	if err := probe.Validate(); err != nil {
		return "", fmt.Errorf("attack: invalid rollback spec: %w", err)
	}
	return string(b), nil
}

// sanitizeCleanupAttestationJSON validates that an attestation is an object
// and redacts any secret-like values before it is persisted. Empty values
// normalize to "{}".
func sanitizeCleanupAttestationJSON(raw string, red *vault.Redactor) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}", nil
	}
	if len(trimmed) > 64*1024 {
		return "", errors.New("attack: cleanup attestation exceeds 64KiB")
	}
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return "", fmt.Errorf("attack: cleanup attestation must be a JSON object: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return "", errors.New("attack: cleanup attestation has trailing data")
	}
	if obj == nil {
		return "", errors.New("attack: cleanup attestation must be a JSON object")
	}
	b, err := json.Marshal(redactCleanupJSON(obj, red))
	if err != nil {
		return "", fmt.Errorf("attack: encode cleanup attestation: %w", err)
	}
	return string(b), nil
}

func hasMeaningfulJSONValue(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for _, item := range x {
			if hasMeaningfulJSONValue(item) {
				return true
			}
		}
	case []any:
		for _, item := range x {
			if hasMeaningfulJSONValue(item) {
				return true
			}
		}
	case string:
		return strings.TrimSpace(x) != ""
	case json.Number:
		return x.String() != ""
	case bool:
		return true
	case nil:
		return false
	default:
		return true
	}
	return false
}

func redactCleanupJSON(value any, red *vault.Redactor) map[string]any {
	out, _ := redactCleanupJSONAny(value, red).(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	return out
}

func redactCleanupJSONAny(value any, red *vault.Redactor) any {
	if red == nil {
		red = vault.NewRedactor()
	}
	switch x := value.(type) {
	case string:
		return sanitizeCleanupText(red, x, 8192)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = redactCleanupJSONAny(item, red)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactCleanupJSONAny(item, red)
		}
		return out
	default:
		return value
	}
}

func specStringValue(spec map[string]any, keys ...string) string {
	for _, key := range keys {
		if raw, ok := spec[key]; ok {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func specStringSlice(spec map[string]any, key string) []string {
	raw, ok := spec[key]
	if !ok || raw == nil {
		return nil
	}
	switch arr := raw.(type) {
	case []string:
		out := make([]string, 0, len(arr))
		for _, s := range arr {
			if strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		out := make([]string, 0, len(arr))
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	return nil
}

func stringFromAny(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

// resolvePersistenceCommandJSON picks the rollback spec from the explicit
// fields and returns its raw JSON string before validation/redaction.
func resolvePersistenceCommandJSON(commandJSON string, command map[string]any, spec json.RawMessage) (string, error) {
	switch {
	case strings.TrimSpace(commandJSON) != "":
		return commandJSON, nil
	case len(spec) > 0:
		return string(spec), nil
	case len(command) > 0:
		b, err := json.Marshal(command)
		if err != nil {
			return "", err
		}
		return string(b), nil
	default:
		return "", nil
	}
}

// RecordPersistence validates technique ID, target/scope, caps and rollback
// spec, then registers the persistence item and cleanup action via
// RegisterCleanupForPersistence. Cap counters are incremented before any row
// side effect and cap errors fail closed with a cap_reached/cap_counter_error
// event.
func (r *Recorder) RecordPersistence(ctx context.Context, input PersistenceInput) (string, error) {
	if r == nil || r.Store == nil {
		return "", errors.New("attack: store is not configured")
	}
	engID := strings.TrimSpace(input.EngagementID)
	if engID == "" {
		return "", errors.New("attack: engagement_id is required")
	}
	runID := strings.TrimSpace(input.RunID)
	nodeID := strings.TrimSpace(input.NodeID)
	red := r.redactor()

	techID := strings.ToUpper(strings.TrimSpace(input.TechniqueID))
	tech, ok := playbooks.LookupTechnique(techID)
	if !ok {
		return "", fmt.Errorf("attack: unknown ATT&CK technique %q", input.TechniqueID)
	}
	target := sanitizeCleanupText(red, strings.TrimSpace(input.Target), 2048)
	if target == "" {
		return "", errors.New("attack: persistence target is required")
	}
	if _, err := r.Store.GetEngagement(ctx, engID); err != nil {
		return "", fmt.Errorf("attack: load engagement %s: %w", engID, err)
	}
	if runID != "" {
		run, err := r.Store.GetRun(ctx, runID)
		if err != nil {
			return "", fmt.Errorf("attack: load run %s: %w", runID, err)
		}
		if run.EngagementID != engID {
			return "", fmt.Errorf("attack: run %s does not belong to engagement %s", runID, engID)
		}
	}
	if err := validatePersistenceScope(ctx, r.Store, engID, target, input.ScopeTarget, input.ScopePort, input.TargetPort); err != nil {
		return "", err
	}

	kind := input.CleanupKind
	if kind == "" {
		if input.CleanupAction != nil && input.CleanupAction.Kind != "" {
			kind = input.CleanupAction.Kind
		} else {
			kind = domain.CleanupKindPersistence
		}
	}
	if !kind.Valid() {
		return "", fmt.Errorf("attack: unknown cleanup kind %q", kind)
	}
	rawSpec, err := resolvePersistenceCommandJSON(input.CommandJSON, input.Command, input.RollbackSpec)
	if err != nil {
		return "", fmt.Errorf("attack: resolve rollback spec: %w", err)
	}
	if strings.TrimSpace(rawSpec) == "" && input.CleanupAction != nil {
		rawSpec = input.CleanupAction.CommandJSON
	}
	if strings.TrimSpace(rawSpec) == "" {
		return "", fmt.Errorf("attack: rollback spec is required for %s cleanup", kind)
	}
	commandJSON, err := prepareCleanupCommandJSON(kind, rawSpec, red)
	if err != nil {
		return "", err
	}
	if input.CleanupAction != nil {
		if input.CleanupAction.Kind != "" && input.CleanupAction.Kind != kind {
			return "", fmt.Errorf("attack: cleanup action kind %q does not match %q", input.CleanupAction.Kind, kind)
		}
		if strings.TrimSpace(input.CleanupAction.CommandJSON) != "" {
			commandJSON, err = prepareCleanupCommandJSON(kind, input.CleanupAction.CommandJSON, red)
			if err != nil {
				return "", err
			}
		}
	}

	metric := strings.TrimSpace(input.CapMetric)
	if metric == "" {
		switch kind {
		case domain.CleanupKindAccount:
			metric = domain.CapMetricAccounts
		case domain.CleanupKindCloudResource:
			metric = domain.CapMetricCloudResource
		default:
			metric = domain.CapMetricHosts
		}
	}
	if !domain.ValidCapMetric(metric) {
		return "", fmt.Errorf("attack: unknown cap metric %q", metric)
	}
	if input.CleanupAction != nil {
		if input.CleanupAction.EngagementID != "" && input.CleanupAction.EngagementID != engID {
			return "", fmt.Errorf("attack: cleanup action engagement %q does not match %q", input.CleanupAction.EngagementID, engID)
		}
		if input.CleanupAction.RunID != "" && runID != "" && input.CleanupAction.RunID != runID {
			return "", fmt.Errorf("attack: cleanup action run %q does not match %q", input.CleanupAction.RunID, runID)
		}
	}
	now := r.now()
	actionID := uuid.NewString()
	targetRef := sanitizeCleanupText(red, strings.TrimSpace(input.TargetRef), 2048)
	if targetRef == "" && input.CleanupAction != nil {
		targetRef = sanitizeCleanupText(red, strings.TrimSpace(input.CleanupAction.TargetRef), 2048)
	}
	if targetRef == "" {
		targetRef = target
	}
	item := domain.PersistenceItem{
		ID:                uuid.NewString(),
		EngagementID:      engID,
		RunID:             runID,
		TechniqueID:       techID,
		Target:            target,
		Description:       sanitizeCleanupText(red, strings.TrimSpace(input.Description), 4096),
		ArtifactID:        strings.TrimSpace(input.ArtifactID),
		InstalledAt:       input.InstalledAt,
		CleanupActionID:   actionID,
		RollbackStatus:    domain.RollbackStatusPending,
		DetectionGuidance: sanitizeCleanupText(red, strings.TrimSpace(input.DetectionGuidance), 4096),
	}
	if item.Description == "" {
		item.Description = fmt.Sprintf("%s persistence on %s", tech.ID, target)
	}
	if item.InstalledAt.IsZero() {
		item.InstalledAt = now
	}
	action := domain.CleanupAction{
		ID:              actionID,
		EngagementID:    engID,
		RunID:           runID,
		Kind:            kind,
		TargetRef:       targetRef,
		CommandJSON:     commandJSON,
		Status:          domain.CleanupStatusPending,
		AttestationJSON: "{}",
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := action.Validate(); err != nil {
		return "", fmt.Errorf("attack: invalid cleanup action: %w", err)
	}
	if err := item.Validate(); err != nil {
		return "", fmt.Errorf("attack: invalid persistence item: %w", err)
	}
	if err := r.reservePersistenceCap(ctx, engID, runID, nodeID, metric); err != nil {
		return "", err
	}
	if err := r.RegisterCleanupForPersistence(ctx, item, action); err != nil {
		if rerr := r.releasePersistenceCap(ctx, engID, runID, nodeID, metric); rerr != nil {
			return "", errors.Join(err, rerr)
		}
		return "", err
	}
	_ = tech
	return actionID, nil
}

func (r *Recorder) releasePersistenceCap(ctx context.Context, engagementID, runID, nodeID, metric string) error {
	if r == nil || r.Caps == nil || r.Caps.Store == nil {
		return errors.New("attack: cap tracker is not configured for release")
	}
	if err := r.Caps.Store.ReleaseCapCounter(ctx, engagementID, runID, metric, 1, r.now()); err != nil {
		safeErr := sanitizeCleanupText(r.redactor(), err.Error(), 512)
		_ = r.appendEvent(ctx, runID, nodeID, "cap_counter_error", map[string]any{
			"engagement_id": engagementID, "run_id": runID, "node_id": nodeID,
			"metric": metric, "error": safeErr,
		})
		return fmt.Errorf("attack: release persistence cap %s: %w", metric, err)
	}
	return nil
}

func (r *Recorder) reservePersistenceCap(ctx context.Context, engagementID, runID, nodeID, metric string) error {
	appendCapEvent := func(kind string, payload map[string]any) error {
		if r.Store == nil || strings.TrimSpace(engagementID) == "" {
			return nil
		}
		return r.appendEvent(ctx, runID, nodeID, kind, payload)
	}
	if r.Caps == nil {
		err := errors.New("attack: cap tracker is not configured")
		_ = appendCapEvent("cap_counter_error", map[string]any{
			"engagement_id": engagementID, "run_id": runID, "node_id": nodeID,
			"metric": metric, "error": err.Error(),
		})
		return err
	}
	err := r.Caps.IncrementAndCheck(ctx, engagementID, runID, metric, 1)
	if err == nil {
		return nil
	}
	if errors.Is(err, policy.ErrCapExceeded) {
		limit, value := 0, 0
		var ce *policy.CapExceededError
		if errors.As(err, &ce) && ce != nil {
			limit, value = ce.Limit, ce.Value
			if ce.Metric != "" {
				metric = ce.Metric
			}
		}
		_ = appendCapEvent("cap_reached", map[string]any{
			"engagement_id": engagementID, "run_id": runID, "node_id": nodeID,
			"metric": metric, "limit": limit, "value": value,
		})
		return fmt.Errorf("attack: persistence cap exceeded for %s: %w", metric, err)
	}
	safeErr := sanitizeCleanupText(r.redactor(), err.Error(), 512)
	_ = appendCapEvent("cap_counter_error", map[string]any{
		"engagement_id": engagementID, "run_id": runID, "node_id": nodeID,
		"metric": metric, "error": safeErr,
	})
	return fmt.Errorf("attack: cap check failed for %s: %w", metric, err)
}

// RecordEvasion records a defense-evasion ATT&CK step plus detection guidance.
// When state changed, an explicit rollback spec is mandatory and cleanup is
// registered via RecordPersistence/RegisterCleanupForPersistence.
func (r *Recorder) RecordEvasion(ctx context.Context, input EvasionInput) error {
	if r == nil || r.Store == nil {
		return errors.New("attack: store is not configured")
	}
	engID := strings.TrimSpace(input.EngagementID)
	if engID == "" {
		return errors.New("attack: engagement_id is required")
	}
	techID := strings.ToUpper(strings.TrimSpace(input.TechniqueID))
	tech, ok := playbooks.LookupTechnique(techID)
	if !ok {
		return fmt.Errorf("attack: unknown ATT&CK technique %q", input.TechniqueID)
	}
	if !strings.EqualFold(tech.Tactic, "defense-evasion") {
		return fmt.Errorf("attack: technique %s tactic %q is not defense-evasion", tech.ID, tech.Tactic)
	}
	red := r.redactor()
	target := sanitizeCleanupText(red, strings.TrimSpace(input.Target), 2048)
	if target == "" {
		return errors.New("attack: evasion target is required")
	}
	if _, err := r.Store.GetEngagement(ctx, engID); err != nil {
		return fmt.Errorf("attack: load engagement %s: %w", engID, err)
	}
	runID := strings.TrimSpace(input.RunID)
	if runID != "" {
		run, err := r.Store.GetRun(ctx, runID)
		if err != nil {
			return fmt.Errorf("attack: load run %s: %w", runID, err)
		}
		if run.EngagementID != engID {
			return fmt.Errorf("attack: run %s does not belong to engagement %s", runID, engID)
		}
	}
	outcome := strings.TrimSpace(input.Outcome)
	if outcome == "" {
		outcome = OutcomeUnknown
	}
	if !validOutcomes[outcome] {
		return fmt.Errorf("attack: invalid outcome %q", outcome)
	}
	refs := append([]string(nil), input.EvidenceRefs...)
	if strings.TrimSpace(input.ArtifactID) != "" {
		refs = append(refs, strings.TrimSpace(input.ArtifactID))
	}
	refJSON, err := normalizeEvasionEvidenceRefs(refs, input.EvidenceRefJSON, red)
	if err != nil {
		return err
	}
	platform := sanitizeCleanupText(red, strings.TrimSpace(input.Platform), 64)
	if platform == "" {
		platform = "host"
	}
	step := domain.AttackStep{
		ID:              uuid.NewString(),
		EngagementID:    engID,
		RunID:           runID,
		NodeID:          strings.TrimSpace(input.NodeID),
		InvocationID:    strings.TrimSpace(input.InvocationID),
		SessionID:       strings.TrimSpace(input.SessionID),
		Tactic:          tech.Tactic,
		TechniqueID:     tech.ID,
		TechniqueName:   tech.Name,
		Platform:        platform,
		Target:          target,
		Outcome:         outcome,
		Timestamp:       r.now(),
		EvidenceRefJSON: refJSON,
	}
	if err := step.Validate(); err != nil {
		return fmt.Errorf("attack: invalid evasion step: %w", err)
	}

	guidance := sanitizeCleanupText(red, strings.TrimSpace(input.DetectionGuidance), 4096)
	var cleanupActionID string
	if input.StateChanged {
		kind := input.CleanupKind
		if kind == "" {
			kind = domain.CleanupKindPersistence
		}
		if !kind.Valid() {
			return fmt.Errorf("attack: unknown cleanup kind %q", kind)
		}
		rawSpec, serr := resolvePersistenceCommandJSON(input.CommandJSON, input.Command, input.RollbackSpec)
		if serr != nil {
			return fmt.Errorf("attack: resolve rollback spec: %w", serr)
		}
		if strings.TrimSpace(rawSpec) == "" {
			return fmt.Errorf("attack: evasion state change requires a rollback spec for %s cleanup", kind)
		}
		if _, serr := prepareCleanupCommandJSON(kind, rawSpec, red); serr != nil {
			return serr
		}
		cleanupTarget := strings.TrimSpace(input.CleanupTargetRef)
		if cleanupTarget == "" {
			cleanupTarget = target
		}
		desc := strings.TrimSpace(input.Description)
		if desc == "" {
			desc = fmt.Sprintf("%s evasion state change on %s", tech.ID, target)
		}
		cleanupActionID, err = r.RecordPersistence(ctx, PersistenceInput{
			EngagementID:      engID,
			RunID:             runID,
			NodeID:            step.NodeID,
			TechniqueID:       tech.ID,
			Target:            target,
			ScopeTarget:       input.ScopeTarget,
			ScopePort:         input.ScopePort,
			TargetPort:        input.TargetPort,
			Description:       desc,
			ArtifactID:        strings.TrimSpace(input.ArtifactID),
			DetectionGuidance: guidance,
			CleanupKind:       kind,
			TargetRef:         cleanupTarget,
			CommandJSON:       input.CommandJSON,
			Command:           input.Command,
			RollbackSpec:      input.RollbackSpec,
			CapMetric:         input.CapMetric,
		})
		if err != nil {
			return fmt.Errorf("attack: register evasion cleanup: %w", err)
		}
	}
	if err := r.RecordStep(ctx, step); err != nil {
		return err
	}
	if guidance != "" {
		source := "attack:evasion"
		if runID != "" {
			source = "attack:evasion:" + truncateUTF8(runID, 80)
		}
		prov, _ := json.Marshal(map[string]string{
			"source": "attack_evasion", "run_id": runID, "technique_id": tech.ID,
			"target": target, "cleanup_action_id": cleanupActionID,
		})
		rule := domain.DetectionRule{
			TechniqueID:    tech.ID,
			Source:         source,
			Name:           truncateUTF8(tech.ID+" evasion detection", 500),
			Description:    guidance,
			Content:        guidance,
			SourceVersion:  "1",
			Trust:          domain.PlaybookTrustDerived,
			ProvenanceJSON: string(prov),
		}
		if err := r.RegisterDetection(ctx, rule); err != nil {
			return err
		}
	}
	return nil
}

func normalizeEvasionEvidenceRefs(refs []string, rawJSON string, red *vault.Redactor) (string, error) {
	flat := make([]string, 0, len(refs))
	if trimmed := strings.TrimSpace(rawJSON); trimmed != "" {
		normalized, err := normalizeEvidenceRefs(trimmed, red)
		if err != nil {
			return "", err
		}
		var parsed []string
		if err := json.Unmarshal([]byte(normalized), &parsed); err != nil {
			return "", fmt.Errorf("attack: decode evidence refs: %w", err)
		}
		flat = append(flat, parsed...)
	}
	for _, ref := range refs {
		trimmed := strings.TrimSpace(ref)
		if trimmed != "" {
			flat = append(flat, trimmed)
		}
	}
	b, err := json.Marshal(flat)
	if err != nil {
		return "", fmt.Errorf("attack: encode evidence refs: %w", err)
	}
	return normalizeEvidenceRefs(string(b), red)
}

// validatePersistenceScope enforces engagement scope for host-like targets.
// Targets that are explicitly non-host resources (account:, file:, cloud:,
// cloud_resource:, run:, session:) defer to their specific executor scope; all
// host/IP/URL/DNS targets must match an explicit allow scope rule.
func validatePersistenceScope(ctx context.Context, st *store.Store, engagementID, target, scopeTarget string, scopePort, targetPort int) error {
	if st == nil {
		return errors.New("attack: store is not configured for scope validation")
	}
	port := scopePort
	if port <= 0 {
		port = targetPort
	}
	host := strings.TrimSpace(scopeTarget)
	if host == "" {
		derived, derivedPort, isHost, err := deriveScopeHost(target)
		if err != nil {
			return err
		}
		if !isHost {
			return nil
		}
		host = derived
		if port <= 0 {
			port = derivedPort
		}
	} else if port <= 0 {
		if derivedPort := parsePortSuffix(host); derivedPort > 0 {
			port = derivedPort
		}
	}
	if host == "" {
		return errors.New("attack: scope target is required")
	}
	if port <= 0 {
		port = 445
	}
	return validateScopeHost(ctx, st, engagementID, host, port)
}

func validateScopeHost(ctx context.Context, st *store.Store, engagementID, host string, port int) error {
	rules, err := st.ListScopeRules(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("attack: load scope rules: %w", err)
	}
	matcher, err := scope.Compile(rules)
	if err != nil {
		return fmt.Errorf("attack: invalid scope rules: %w", err)
	}
	if strings.Contains(host, "://") {
		res := matcher.CheckURL(host)
		if !res.Allowed {
			return fmt.Errorf("attack: target %q is not allowed by engagement scope: %s", host, res.Reason)
		}
		return nil
	}
	hostOnly := host
	if h, p, err := net.SplitHostPort(host); err == nil {
		hostOnly = h
		if n, perr := parsePort(p); perr == nil {
			port = n
		}
	}
	if strings.HasPrefix(hostOnly, "[") && strings.HasSuffix(hostOnly, "]") {
		hostOnly = strings.Trim(hostOnly, "[]")
	}
	if prefix, err := netip.ParsePrefix(hostOnly); err == nil {
		hostOnly = prefix.Masked().Addr().String()
	}
	res := matcher.CheckHost(hostOnly, port)
	if !res.Allowed {
		return fmt.Errorf("attack: target %s:%d is not allowed by engagement scope: %s", hostOnly, port, res.Reason)
	}
	return nil
}

func parsePort(raw string) (int, error) {
	var n int
	if _, err := fmt.Sscanf(raw, "%d", &n); err != nil {
		return 0, err
	}
	if n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %d out of range", n)
	}
	return n, nil
}

func parsePortSuffix(host string) int {
	if h, p, err := net.SplitHostPort(host); err == nil && h != "" {
		if n, perr := parsePort(p); perr == nil {
			return n
		}
	}
	return 0
}

func deriveScopeHost(target string) (host string, port int, isHost bool, err error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", 0, false, errors.New("attack: target is required")
	}
	for _, prefix := range []string{"file:", "account:", "cloud_resource:", "cloud:", "run:", "session:"} {
		if strings.HasPrefix(trimmed, prefix) {
			return "", 0, false, nil
		}
	}
	if strings.Contains(trimmed, "://") {
		u, perr := url.Parse(trimmed)
		if perr != nil || u.Host == "" {
			return "", 0, false, fmt.Errorf("attack: invalid URL target %q", trimmed)
		}
		h := u.Hostname()
		p := 443
		if u.Scheme == "http" {
			p = 80
		}
		if rawPort := u.Port(); rawPort != "" {
			if n, perr := parsePort(rawPort); perr == nil {
				p = n
			}
		}
		return h, p, true, nil
	}
	for _, prefix := range []string{"host:", "ip:", "target:"} {
		if strings.HasPrefix(trimmed, prefix) {
			trimmed = strings.TrimPrefix(trimmed, prefix)
			break
		}
	}
	if strings.HasPrefix(trimmed, "dns:") {
		name := strings.TrimPrefix(trimmed, "dns:")
		if strings.TrimSpace(name) == "" {
			return "", 0, false, errors.New("attack: dns scope target is empty")
		}
		return name, 53, true, nil
	}
	if strings.HasPrefix(trimmed, "/") || strings.Contains(trimmed, "\\") {
		return "", 0, false, errors.New("attack: scope_target is required for file path target")
	}
	if h, p, serr := net.SplitHostPort(trimmed); serr == nil {
		n, perr := parsePort(p)
		if perr != nil {
			return "", 0, false, perr
		}
		return h, n, true, nil
	}
	if prefix, perr := netip.ParsePrefix(trimmed); perr == nil {
		return prefix.Masked().Addr().String(), 0, true, nil
	}
	if addr, aerr := netip.ParseAddr(strings.Trim(trimmed, "[]")); aerr == nil {
		return addr.String(), 0, true, nil
	}
	// Bare hostname (e.g. dc01.lab).
	if strings.ContainsAny(trimmed, " \t\r\n") || strings.ContainsAny(trimmed, "/\\") {
		return "", 0, false, errors.New("attack: cannot determine scope target")
	}
	return trimmed, 0, true, nil
}
