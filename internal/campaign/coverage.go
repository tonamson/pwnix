package campaign

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// Campaign coverage ledger service (V3 Task 3).
//
// Trust boundary: untrusted target/tool/model output enters only through the
// bounded extractor (extract.go) or AddCandidate, which always creates items
// in the untested state. Only verifier/trusted engine facts may move items to
// verified/not_vulnerable through UpdateStatus; skipped requires one of the
// fixed domain.CoverageSkipReason values and blocked requires a non-empty
// reason. Every status change is append-only audited through the store event
// chain with no titles, metadata or secret material in the payload.

const (
	// MaxCoverageItemsPerRun is the maximum number of new coverage items a
	// single run may introduce.
	MaxCoverageItemsPerRun = 500
	// MaxCoverageItemsPerCampaign is the maximum number of coverage items one
	// campaign/engagement may contain.
	MaxCoverageItemsPerCampaign = 5000
	// MaxCoverageMetadataBytes bounds the canonical redacted metadata JSON of
	// one coverage item.
	MaxCoverageMetadataBytes = 16 * 1024

	maxCoverageTitleBytes  = 255
	maxCoverageDedupeBytes = 512
	maxCoverageReasonBytes = 2048
	maxCoverageRefIDBytes  = 128
	maxCoverageRefs        = 200
	maxCoverageMetadataKey = 200
	maxSanitizeDepth       = 8
)

// Exported impact ladder values (spec §5.2). ImpactGoalLadder() in hash.go
// returns the same ten values in ascending order.
const (
	ImpactInfoExposure                = "info_exposure"
	ImpactAuthOrSessionAbuse          = "auth_or_session_abuse"
	ImpactAccountTakeoverUser         = "account_takeover_user"
	ImpactAccountTakeoverAdmin        = "account_takeover_admin"
	ImpactPrivilegeEscalation         = "privilege_escalation"
	ImpactRCECodeExecution            = "rce_code_execution"
	ImpactDataExfilDBSourceEnv        = "data_exfil_db_source_env"
	ImpactSecretPrivateKeyFlagExfil   = "secret_private_key_flag_exfil"
	ImpactCryptoWalletCompromiseSweep = "crypto_wallet_compromise_sweep"
	ImpactPersistenceControl          = "persistence_control"
)

// Coverage ledger sentinel errors.
var (
	ErrCoverageRedactorUnavailable = errors.New("campaign coverage: redactor is not configured")
	ErrCoverageCapExceeded         = errors.New("campaign coverage: cap exceeded")
	ErrCoverageTrustBoundary       = errors.New("campaign coverage: trust boundary violation")
)

// CoverageService owns campaign coverage ledger ingestion, trust-controlled
// status changes, Campaign Review and the deterministic convergence audit.
type CoverageService struct {
	Store    *store.Store
	Now      func() time.Time
	NewID    func() string
	Redactor *vault.Redactor
}

// NewCoverageService returns a CoverageService backed by st and redactor.
// redactor must be non-nil for write operations (AddCandidate, UpdateStatus,
// ExtractFromToolInvocation); nil fails closed with
// ErrCoverageRedactorUnavailable.
func NewCoverageService(st *store.Store, redactor *vault.Redactor) *CoverageService {
	if st != nil && redactor != nil {
		st.SetRedactor(redactor)
	}
	return &CoverageService{
		Store: st, Now: time.Now, NewID: uuid.NewString, Redactor: redactor,
	}
}

// CoverageCandidate is a proposed coverage ledger entry. Status must be empty
// or untested: creation never verifies, rejects or skips an item. Source is
// one of the canonical coverage sources (empty defaults to supervisor). Only
// one of Metadata / MetadataJSON may be set.
type CoverageCandidate struct {
	EngagementID string                `json:"engagement_id"`
	RunID        string                `json:"run_id,omitempty"`
	NodeID       string                `json:"node_id,omitempty"`
	Kind         domain.CoverageKind   `json:"kind"`
	DedupeKey    string                `json:"dedupe_key"`
	Title        string                `json:"title"`
	Source       string                `json:"source,omitempty"`
	Status       domain.CoverageStatus `json:"status,omitempty"`
	EvidenceRefs []string              `json:"evidence_refs,omitempty"`
	FindingIDs   []string              `json:"finding_ids,omitempty"`
	Metadata     map[string]any        `json:"metadata,omitempty"`
	MetadataJSON string                `json:"metadata_json,omitempty"`
}

func (s *CoverageService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *CoverageService) newID() string {
	if s != nil && s.NewID != nil {
		return strings.TrimSpace(s.NewID())
	}
	return uuid.NewString()
}

func (s *CoverageService) requireStore() (*store.Store, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("campaign coverage: store is not configured")
	}
	return s.Store, nil
}

func (s *CoverageService) requireRedactor() (*vault.Redactor, error) {
	if s == nil || s.Redactor == nil {
		return nil, ErrCoverageRedactorUnavailable
	}
	return s.Redactor, nil
}

// readRedactor returns the configured redactor or the default pattern-only
// redactor for read-side sanitization so Review/ConvergenceAudit remain usable
// even if the service was constructed without an exact-secret set.
func (s *CoverageService) readRedactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

// --- Redaction and metadata sanitization ---

var (
	embeddedURLPattern = regexp.MustCompile(`https?://[^\s"'<>\\]+`)
	extraAssignmentRE  = regexp.MustCompile(`(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|passphrase|authorization|cookie|session[_-]?id|bearer)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)
)

func isSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	k = strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(k)
	switch k {
	case "password", "passwd", "pwd", "secret", "token", "authorization", "cookie",
		"setcookie", "apikey", "privatekey", "passphrase", "credential", "credentials",
		"auth", "jwt", "bearer", "csrf", "xsrf", "sessionid", "sessionkey", "secretkey":
		return true
	}
	for _, suffix := range []string{
		"token", "secret", "password", "passwd", "passphrase", "privatekey",
		"apikey", "credential", "credentials", "cookie", "authorization",
	} {
		if strings.HasSuffix(k, suffix) {
			return true
		}
	}
	return false
}

func redactURLQuery(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.Contains(trimmed, "://") {
		return raw
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return raw
	}
	changed := false
	if u.User != nil {
		if _, ok := u.User.Password(); ok {
			u.User = url.UserPassword(u.User.Username(), vault.RedactionMarker)
			changed = true
		}
	}
	q := u.Query()
	for key, values := range q {
		if !isSensitiveKey(key) {
			continue
		}
		redacted := make([]string, len(values))
		for i := range values {
			redacted[i] = vault.RedactionMarker
		}
		q[key] = redacted
		changed = true
	}
	if changed {
		u.RawQuery = q.Encode()
		return u.String()
	}
	return raw
}

func redactText(raw string, red *vault.Redactor) string {
	if raw == "" {
		return raw
	}
	if red == nil {
		red = vault.NewRedactor()
	}
	out := embeddedURLPattern.ReplaceAllStringFunc(raw, func(match string) string {
		return redactURLQuery(match)
	})
	out = red.RedactString(out)
	out = extraAssignmentRE.ReplaceAllString(out, `${1}${2}`+vault.RedactionMarker)
	out = red.RedactString(out)
	return out
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	var b strings.Builder
	b.Grow(maxBytes)
	for _, r := range s {
		n := utf8.RuneLen(r)
		if n < 0 || b.Len()+n > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizeMetadataValue(red *vault.Redactor, v any, depth int) any {
	if depth > maxSanitizeDepth {
		return vault.RedactionMarker
	}
	switch val := v.(type) {
	case nil:
		return nil
	case string:
		return redactText(val, red)
	case bool:
		return val
	case json.Number:
		return val
	case float64, float32, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return val
	case []string:
		if len(val) > maxCoverageMetadataKey {
			val = val[:maxCoverageMetadataKey]
		}
		out := make([]any, 0, len(val))
		for _, item := range val {
			out = append(out, redactText(item, red))
		}
		return out
	case []any:
		limit := len(val)
		truncated := false
		if limit > maxCoverageMetadataKey {
			limit = maxCoverageMetadataKey
			truncated = true
		}
		out := make([]any, 0, limit+1)
		for _, item := range val[:limit] {
			out = append(out, sanitizeMetadataValue(red, item, depth+1))
		}
		if truncated {
			out = append(out, "[TRUNCATED]")
		}
		return out
	case map[string]string:
		m := make(map[string]any, len(val))
		for k, item := range val {
			m[k] = item
		}
		return sanitizeMetadataValue(red, m, depth)
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		limit := len(keys)
		truncated := false
		if limit > maxCoverageMetadataKey {
			limit = maxCoverageMetadataKey
			truncated = true
		}
		out := make(map[string]any, limit+1)
		for _, key := range keys[:limit] {
			safeKey := strings.TrimSpace(redactText(key, red))
			if safeKey == "" {
				safeKey = "_"
			}
			if isSensitiveKey(key) {
				out[safeKey] = vault.RedactionMarker
				continue
			}
			out[safeKey] = sanitizeMetadataValue(red, val[key], depth+1)
		}
		if truncated {
			out["_truncated"] = true
		}
		return out
	case json.RawMessage:
		if len(bytes.TrimSpace(val)) == 0 {
			return nil
		}
		dec := json.NewDecoder(bytes.NewReader(val))
		dec.UseNumber()
		var decoded any
		if err := dec.Decode(&decoded); err != nil {
			return vault.RedactionMarker
		}
		return sanitizeMetadataValue(red, decoded, depth+1)
	default:
		raw, err := json.Marshal(val)
		if err != nil {
			return vault.RedactionMarker
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var decoded any
		if err := dec.Decode(&decoded); err != nil {
			return vault.RedactionMarker
		}
		return sanitizeMetadataValue(red, decoded, depth+1)
	}
}

func decodeMetadataObject(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return map[string]any{}, nil
	}
	if len(trimmed) > 64*1024 {
		return nil, errors.New("metadata exceeds 65536 bytes")
	}
	if trimmed[0] != '{' {
		return nil, errors.New("metadata must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("metadata is not valid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing JSON content")
		}
		return nil, fmt.Errorf("metadata is not valid JSON: %w", err)
	}
	if obj == nil {
		obj = map[string]any{}
	}
	return obj, nil
}

func canonicalSanitizedMetadata(red *vault.Redactor, obj map[string]any) (string, error) {
	sanitized := sanitizeMetadataValue(red, obj, 0)
	m, ok := sanitized.(map[string]any)
	if !ok {
		return "{}", nil
	}
	canonical, err := policy.CanonicalApprovalJSON(m)
	if err != nil {
		return "", fmt.Errorf("coverage metadata canonical JSON: %w", err)
	}
	return string(canonical), nil
}

func (s *CoverageService) prepareCandidateMetadata(red *vault.Redactor, in CoverageCandidate) (string, error) {
	if len(bytes.TrimSpace([]byte(in.MetadataJSON))) > 0 && in.Metadata != nil {
		return "", errors.New("coverage candidate accepts either metadata or metadata_json, not both")
	}
	var obj map[string]any
	var err error
	if in.Metadata != nil {
		obj = in.Metadata
	} else if strings.TrimSpace(in.MetadataJSON) != "" {
		obj, err = decodeMetadataObject(json.RawMessage(in.MetadataJSON))
		if err != nil {
			return "", err
		}
	} else {
		obj = map[string]any{}
	}
	meta, err := canonicalSanitizedMetadata(red, obj)
	if err != nil {
		return "", err
	}
	if len(meta) > MaxCoverageMetadataBytes {
		return "", fmt.Errorf("coverage metadata exceeds %d bytes after redaction", MaxCoverageMetadataBytes)
	}
	return meta, nil
}

func truncateMetadataJSON(raw string) string {
	if len(raw) <= MaxCoverageMetadataBytes {
		return raw
	}
	return fmt.Sprintf(`{"original_bytes":%d,"truncated":true}`, len(raw))
}

func sanitizeCoverageRefs(red *vault.Redactor, refs []string, field string) (string, error) {
	if len(refs) > maxCoverageRefs {
		return "", fmt.Errorf("%s exceeds %d entries", field, maxCoverageRefs)
	}
	out := make([]string, 0, len(refs))
	seen := map[string]bool{}
	for _, raw := range refs {
		if strings.TrimSpace(raw) == "" {
			return "", fmt.Errorf("%s contains an empty reference", field)
		}
		value := strings.TrimSpace(redactText(raw, red))
		if value == "" {
			return "", fmt.Errorf("%s contains an empty reference after redaction", field)
		}
		if len(value) > maxCoverageRefIDBytes {
			return "", fmt.Errorf("%s reference exceeds %d bytes", field, maxCoverageRefIDBytes)
		}
		for _, r := range value {
			if (r < 0x20 && r != '\t') || r == 0x7f {
				return "", fmt.Errorf("%s reference contains a control character", field)
			}
		}
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	sort.Strings(out)
	b, err := json.Marshal(out)
	if err != nil {
		return "", fmt.Errorf("%s JSON: %w", field, err)
	}
	return string(b), nil
}

func normalizeCoverageSource(raw string) (string, bool) {
	source := strings.ToLower(strings.TrimSpace(raw))
	switch source {
	case "":
		return "supervisor", true
	case "operator":
		return "owner", true
	case "recon", "planner", "worker", "verifier", "supervisor", "owner", "engine":
		return source, true
	default:
		return "", false
	}
}

func coverageEventActor(source string) (actorType, actorID string) {
	switch source {
	case "owner":
		return domain.EventActorOperator, "operator"
	case "supervisor":
		return domain.EventActorSupervisor, "supervisor"
	case "verifier":
		return domain.EventActorSystem, "verifier"
	case "engine":
		return domain.EventActorSystem, "engine"
	case "planner":
		return domain.EventActorAgent, "planner"
	case "worker":
		return domain.EventActorWorker, "worker"
	case "recon":
		return domain.EventActorWorker, "recon"
	default:
		return domain.EventActorSystem, "campaign"
	}
}

func (s *CoverageService) appendCoverageEvent(ctx context.Context, st *store.Store, runID, source string, payload map[string]any) error {
	if payload == nil {
		payload = map[string]any{}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("coverage event payload: %w", err)
	}
	actorType, actorID := coverageEventActor(source)
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		rid := runID
		runPtr = &rid
	}
	_, err = st.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: s.now(), Kind: "campaign_coverage_updated",
		ActorType: actorType, ActorID: actorID, PayloadJSON: string(body),
	})
	return err
}

// --- Candidate creation ---

// AddCandidate validates, redacts and upserts one coverage candidate in the
// untested state. Dedupe is (engagement_id, kind, dedupe_key); existing rows
// keep their id/status/evidence while refreshing title/source/metadata.
// New rows are checked against the per-run (500) and per-campaign (5000)
// caps and return ErrCoverageCapExceeded when full.
func (s *CoverageService) AddCandidate(ctx context.Context, in CoverageCandidate) (domain.CampaignCoverageItem, error) {
	item, _, err := s.addCandidate(ctx, in, "", true, false)
	return item, err
}

func (s *CoverageService) addCandidate(ctx context.Context, in CoverageCandidate, explicitID string, emitEvent, trustedPlatformGoal bool) (domain.CampaignCoverageItem, bool, error) {
	st, err := s.requireStore()
	if err != nil {
		return domain.CampaignCoverageItem{}, false, err
	}
	red, err := s.requireRedactor()
	if err != nil {
		return domain.CampaignCoverageItem{}, false, err
	}
	if err := ctx.Err(); err != nil {
		return domain.CampaignCoverageItem{}, false, err
	}
	engagementID := strings.TrimSpace(in.EngagementID)
	if engagementID == "" {
		return domain.CampaignCoverageItem{}, false, errors.New("campaign coverage: engagement_id is required")
	}
	runID := strings.TrimSpace(in.RunID)
	nodeID := strings.TrimSpace(in.NodeID)
	if in.Status != "" && in.Status != domain.CoverageUntested {
		return domain.CampaignCoverageItem{}, false, fmt.Errorf("%w: candidates may only be created untested (got %s)", ErrCoverageTrustBoundary, in.Status)
	}
	if !in.Kind.Valid() {
		return domain.CampaignCoverageItem{}, false, fmt.Errorf("campaign coverage: unknown kind %q", in.Kind)
	}
	source, ok := normalizeCoverageSource(in.Source)
	if !ok {
		return domain.CampaignCoverageItem{}, false, fmt.Errorf("campaign coverage: unknown source %q", in.Source)
	}
	dedupeKey := strings.TrimSpace(redactText(in.DedupeKey, red))
	if len(dedupeKey) > maxCoverageDedupeBytes {
		return domain.CampaignCoverageItem{}, false, fmt.Errorf("campaign coverage: dedupe_key exceeds %d bytes", maxCoverageDedupeBytes)
	}
	if dedupeKey == "" {
		return domain.CampaignCoverageItem{}, false, errors.New("campaign coverage: dedupe_key is required")
	}
	if in.Kind == domain.CoverageImpactGoal && !ValidImpactGoal(dedupeKey) && !domain.ImpactGoalV4(dedupeKey).Valid() {
		return domain.CampaignCoverageItem{}, false, fmt.Errorf("campaign coverage: impact_goal dedupe_key must be one of the canonical impact ladder or V4 platform goal values (got %q)", dedupeKey)
	}
	title := strings.TrimSpace(redactText(in.Title, red))
	if title == "" {
		return domain.CampaignCoverageItem{}, false, errors.New("campaign coverage: title is required")
	}
	if len(title) > maxCoverageTitleBytes {
		return domain.CampaignCoverageItem{}, false, fmt.Errorf("campaign coverage: title exceeds %d bytes", maxCoverageTitleBytes)
	}
	metadataJSON, err := s.prepareCandidateMetadata(red, in)
	if err != nil {
		return domain.CampaignCoverageItem{}, false, err
	}
	evidenceJSON, err := sanitizeCoverageRefs(red, in.EvidenceRefs, "evidence_refs")
	if err != nil {
		return domain.CampaignCoverageItem{}, false, err
	}
	findingJSON, err := sanitizeCoverageRefs(red, in.FindingIDs, "finding_ids")
	if err != nil {
		return domain.CampaignCoverageItem{}, false, err
	}
	now := s.now()

	existing, err := st.GetCampaignCoverageItemByDedupe(ctx, engagementID, in.Kind, dedupeKey)
	created := false
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return domain.CampaignCoverageItem{}, false, err
	}
	missing := errors.Is(err, store.ErrNotFound)
	// Platform-goal provenance markers are server-managed: untrusted callers
	// can never forge them, and candidate refreshes can never strip them from
	// an existing platform goal item.
	existingMetadata := ""
	if existing != nil {
		existingMetadata = existing.MetadataJSON
	}
	metadataObj, err := decodeMetadataObject(json.RawMessage(metadataJSON))
	if err != nil {
		return domain.CampaignCoverageItem{}, false, err
	}
	mergePlatformGoalMarkerMetadata(metadataObj, existingMetadata, trustedPlatformGoal)
	metadataJSON, err = canonicalSanitizedMetadata(red, metadataObj)
	if err != nil {
		return domain.CampaignCoverageItem{}, false, err
	}
	if len(metadataJSON) > MaxCoverageMetadataBytes {
		return domain.CampaignCoverageItem{}, false, fmt.Errorf("coverage metadata exceeds %d bytes after redaction", MaxCoverageMetadataBytes)
	}
	if missing {
		campaignCount, err := st.CountCampaignCoverageItems(ctx, engagementID)
		if err != nil {
			return domain.CampaignCoverageItem{}, false, err
		}
		if campaignCount >= MaxCoverageItemsPerCampaign {
			return domain.CampaignCoverageItem{}, false, fmt.Errorf("%w: campaign limit %d reached", ErrCoverageCapExceeded, MaxCoverageItemsPerCampaign)
		}
		if runID != "" {
			runCount, err := st.CountCampaignCoverageItemsByRun(ctx, engagementID, runID)
			if err != nil {
				return domain.CampaignCoverageItem{}, false, err
			}
			if runCount >= MaxCoverageItemsPerRun {
				return domain.CampaignCoverageItem{}, false, fmt.Errorf("%w: per-run limit %d reached", ErrCoverageCapExceeded, MaxCoverageItemsPerRun)
			}
		}
		id := strings.TrimSpace(explicitID)
		if id == "" {
			id = s.newID()
		}
		if id == "" {
			return domain.CampaignCoverageItem{}, false, errors.New("campaign coverage: generated id is empty")
		}
		item := domain.CampaignCoverageItem{
			ID: id, EngagementID: engagementID, RunID: runID, NodeID: nodeID,
			Kind: in.Kind, DedupeKey: dedupeKey, Title: title,
			Status: domain.CoverageUntested, Source: source,
			EvidenceRefsJSON: evidenceJSON, FindingIDsJSON: findingJSON,
			Reason: "", MetadataJSON: metadataJSON, CreatedAt: now, UpdatedAt: now,
		}
		if err := item.Validate(); err != nil {
			return domain.CampaignCoverageItem{}, false, err
		}
		if err := st.UpsertCampaignCoverageItem(ctx, item); err != nil {
			return domain.CampaignCoverageItem{}, false, err
		}
		created = true
	} else {
		item := *existing
		item.RunID = runID
		if item.RunID == "" {
			item.RunID = existing.RunID
		}
		item.NodeID = nodeID
		if item.NodeID == "" {
			item.NodeID = existing.NodeID
		}
		item.Title = title
		item.Source = source
		item.EvidenceRefsJSON = existing.EvidenceRefsJSON
		item.FindingIDsJSON = existing.FindingIDsJSON
		item.MetadataJSON = metadataJSON
		item.UpdatedAt = now
		if err := item.Validate(); err != nil {
			return domain.CampaignCoverageItem{}, false, err
		}
		if err := st.UpsertCampaignCoverageItem(ctx, item); err != nil {
			return domain.CampaignCoverageItem{}, false, err
		}
	}

	stored, err := st.GetCampaignCoverageItemByDedupe(ctx, engagementID, in.Kind, dedupeKey)
	if err != nil {
		return domain.CampaignCoverageItem{}, false, err
	}
	if emitEvent {
		action := "candidate_refreshed"
		if created {
			action = "candidate_added"
		}
		payload := map[string]any{
			"action":        action,
			"engagement_id": engagementID,
			"item_id":       stored.ID,
			"kind":          string(stored.Kind),
			"dedupe_key":    stored.DedupeKey,
			"status":        string(stored.Status),
			"source":        stored.Source,
			"run_id":        stored.RunID,
			"node_id":       stored.NodeID,
		}
		if err := s.appendCoverageEvent(ctx, st, stored.RunID, stored.Source, payload); err != nil {
			return domain.CampaignCoverageItem{}, false, err
		}
	}
	return *stored, created, nil
}

// --- Status updates ---

func coverageStatusTransitionAllowed(from, to domain.CoverageStatus) bool {
	if from == to {
		return true
	}
	switch from {
	case domain.CoverageUntested, domain.CoverageInProgress, domain.CoverageBlocked:
		return true
	case domain.CoverageVerified, domain.CoverageNotVulnerable:
		return to == domain.CoverageVerified || to == domain.CoverageNotVulnerable
	case domain.CoverageSkipped:
		return to == domain.CoverageUntested || to == domain.CoverageInProgress || to == domain.CoverageSkipped
	}
	return false
}

func validateCoverageStatusSource(status domain.CoverageStatus, skipReason, source string) error {
	switch status {
	case domain.CoverageVerified, domain.CoverageNotVulnerable:
		if source != "verifier" && source != "engine" {
			return fmt.Errorf("%w: status %s requires trusted verifier or engine source (got %q)", ErrCoverageTrustBoundary, status, source)
		}
	case domain.CoverageSkipped:
		if skipReason == string(domain.SkipOwnerWaived) && source != "owner" {
			return fmt.Errorf("%w: owner_waived skip requires owner source (got %q)", ErrCoverageTrustBoundary, source)
		}
		if source != "owner" && source != "engine" {
			return fmt.Errorf("%w: skipped status requires owner or engine source (got %q)", ErrCoverageTrustBoundary, source)
		}
	}
	return nil
}

// UpdateStatus moves a coverage item through its trust-controlled lifecycle.
// Only verifier/engine sources may verify/not_vulnerable; only owner/engine
// sources may skip (owner required for owner_waived); blocked requires a
// non-empty reason; skipped requires a fixed skip reason enum. Status,
// evidence references, finding references and reason are persisted together
// and a redacted audit event is appended for every update.
func (s *CoverageService) UpdateStatus(ctx context.Context, engagementID, itemID string, status domain.CoverageStatus, skipReason string, reason, source string, evidenceRefs, findingIDs []string) error {
	st, err := s.requireStore()
	if err != nil {
		return err
	}
	red, err := s.requireRedactor()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	engagementID = strings.TrimSpace(engagementID)
	itemID = strings.TrimSpace(itemID)
	if engagementID == "" || itemID == "" {
		return errors.New("campaign coverage: engagement_id and item_id are required")
	}
	if !status.Valid() {
		return fmt.Errorf("campaign coverage: unknown status %q", status)
	}
	normalizedSource, ok := normalizeCoverageSource(source)
	if !ok || strings.TrimSpace(source) == "" {
		return fmt.Errorf("%w: unknown source %q", ErrCoverageTrustBoundary, source)
	}
	skipReason = strings.TrimSpace(skipReason)
	reason = strings.TrimSpace(redactText(reason, red))
	if status != domain.CoverageSkipped && skipReason != "" {
		return fmt.Errorf("campaign coverage: skip_reason is only valid for skipped status")
	}
	if status == domain.CoverageSkipped && skipReason == "" && domain.CoverageSkipReason(reason).Valid() {
		// Convenience: accept a literal skip enum passed as reason.
		skipReason = reason
		reason = ""
	}
	storedReason := reason
	switch status {
	case domain.CoverageSkipped:
		if !domain.CoverageSkipReason(skipReason).Valid() {
			return fmt.Errorf("campaign coverage: skipped requires a valid skip reason enum (got %q)", skipReason)
		}
		if err := validateCoverageStatusSource(status, skipReason, normalizedSource); err != nil {
			return err
		}
		storedReason = skipReason
	case domain.CoverageBlocked:
		if reason == "" {
			return errors.New("campaign coverage: blocked requires a non-empty reason")
		}
		if len(reason) > maxCoverageReasonBytes {
			return fmt.Errorf("campaign coverage: reason exceeds %d bytes", maxCoverageReasonBytes)
		}
	case domain.CoverageVerified, domain.CoverageNotVulnerable:
		if err := validateCoverageStatusSource(status, "", normalizedSource); err != nil {
			return err
		}
		if len(storedReason) > maxCoverageReasonBytes {
			return fmt.Errorf("campaign coverage: reason exceeds %d bytes", maxCoverageReasonBytes)
		}
	default:
		if len(storedReason) > maxCoverageReasonBytes {
			return fmt.Errorf("campaign coverage: reason exceeds %d bytes", maxCoverageReasonBytes)
		}
	}

	item, err := st.GetCampaignCoverageItem(ctx, itemID)
	if err != nil {
		return err
	}
	if item.EngagementID != engagementID {
		return fmt.Errorf("%w: coverage item %s belongs to another engagement", store.ErrConflict, itemID)
	}
	if !coverageStatusTransitionAllowed(item.Status, status) {
		return fmt.Errorf("%w: coverage item %s cannot transition from %s to %s", store.ErrConflict, itemID, item.Status, status)
	}
	evidenceJSON, err := sanitizeCoverageRefs(red, evidenceRefs, "evidence_refs")
	if err != nil {
		return err
	}
	findingJSON, err := sanitizeCoverageRefs(red, findingIDs, "finding_ids")
	if err != nil {
		return err
	}
	previous := item.Status
	now := s.now()
	item.Status = status
	item.Reason = storedReason
	item.Source = normalizedSource
	item.EvidenceRefsJSON = evidenceJSON
	item.FindingIDsJSON = findingJSON
	item.UpdatedAt = now
	if err := st.UpdateCampaignCoverageItem(ctx, *item); err != nil {
		return err
	}
	payload := map[string]any{
		"action":          "status_updated",
		"engagement_id":   engagementID,
		"item_id":         item.ID,
		"kind":            string(item.Kind),
		"dedupe_key":      item.DedupeKey,
		"previous_status": string(previous),
		"status":          string(status),
		"source":          normalizedSource,
		"reason":          storedReason,
		"skip_reason":     skipReason,
		"evidence_refs":   parseCoverageStringArray(evidenceJSON),
		"finding_ids":     parseCoverageStringArray(findingJSON),
	}
	if reason != "" && reason != storedReason {
		payload["detail"] = reason
	}
	return s.appendCoverageEvent(ctx, st, item.RunID, normalizedSource, payload)
}
