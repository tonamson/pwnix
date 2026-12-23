package research

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	// DefaultHypothesisMaxIterations is the bounded hypothesis/experiment loop
	// default (PWNIX_RESEARCH_MAX_ITERATIONS overrides it).
	DefaultHypothesisMaxIterations = 5
	// MaxHypothesisSetupBytes bounds canonical experiment setup JSON.
	MaxHypothesisSetupBytes = 64 << 10
	// MaxHypothesisContentBytes bounds canonical hypothesis content JSON.
	MaxHypothesisContentBytes = 64 << 10
	// MaxExperimentConclusionRunes bounds a stored experiment conclusion.
	MaxExperimentConclusionRunes = 4096

	hypothesisEventStarted   = "research_experiment_started"
	hypothesisEventCompleted = "research_experiment_completed"
)

var (
	// ErrHypothesisLoopBound reports that the bounded hypothesis/experiment
	// loop limit was reached for a hypothesis/run.
	ErrHypothesisLoopBound = errors.New("research: hypothesis loop bound exceeded")
	// ErrHypothesisCycle reports a hypothesis parent link that would create a
	// cycle (including self-parent links).
	ErrHypothesisCycle = errors.New("research: hypothesis parent cycle")
)

// HypothesisRequest creates a hypothesis case item (case_items.kind=hypothesis)
// scoped to an engagement/run with an optional parent hypothesis link.
type HypothesisRequest struct {
	ID               string `json:"id,omitempty"`
	EngagementID     string `json:"engagement_id"`
	RunID            string `json:"run_id"`
	NodeID           string `json:"node_id,omitempty"`
	ParentID         string `json:"parent_id,omitempty"`
	Title            string `json:"title"`
	ContentJSON      string `json:"content_json,omitempty"`
	Trust            string `json:"trust,omitempty"`
	ProvenanceAgent  string `json:"provenance_agent,omitempty"`
	ProvenanceSource string `json:"provenance_source,omitempty"`
	ArtifactRefsJSON string `json:"artifact_refs_json,omitempty"`
}

// ExperimentRequest starts one bounded hypothesis experiment.
type ExperimentRequest struct {
	EngagementID string                 `json:"engagement_id"`
	RunID        string                 `json:"run_id"`
	NodeID       string                 `json:"node_id,omitempty"`
	HypothesisID string                 `json:"hypothesis_id"`
	SetupJSON    string                 `json:"setup_json,omitempty"`
	Environment  string                 `json:"environment,omitempty"`
	ApprovalID   string                 `json:"approval_id,omitempty"`
	ApprovalHash string                 `json:"approval_hash,omitempty"`
	Approvals    []DifferentialApproval `json:"approvals,omitempty"`
}

// TokenUsage is optional per-call LLM token usage passed to
// RecordExperiment. TokensUsed on ExperimentResult is the simple shorthand.
type TokenUsage struct {
	PromptTokens     int `json:"prompt_tokens,omitempty"`
	CompletionTokens int `json:"completion_tokens,omitempty"`
	TotalTokens      int `json:"total_tokens,omitempty"`
}

// ExperimentResult is the typed outcome passed to RecordExperiment. Status
// must be completed, failed, or rejected.
type ExperimentResult struct {
	Status     string     `json:"status"`
	ResultJSON string     `json:"result_json,omitempty"`
	Conclusion string     `json:"conclusion,omitempty"`
	TokensUsed int        `json:"tokens_used,omitempty"`
	Tokens     int        `json:"tokens,omitempty"`
	Usage      TokenUsage `json:"usage,omitempty"`
}

// HypothesisService manages hypothesis case items and the bounded
// hypothesis/experiment loop using existing case_items, case_links,
// experiments, caps, approvals, and audit events.
type HypothesisService struct {
	Store                  *store.Store
	Caps                   *Caps
	Approvals              *ResearchApprovals
	Redactor               *vault.Redactor
	Now                    func() time.Time
	MaxIterations          int
	MaxTokensPerExperiment int
}

func (s *HypothesisService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func (s *HypothesisService) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *HypothesisService) maxIterations() int {
	if s != nil && s.MaxIterations > 0 {
		return s.MaxIterations
	}
	raw := strings.TrimSpace(os.Getenv("PWNIX_RESEARCH_MAX_ITERATIONS"))
	if raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			return n
		}
	}
	return DefaultHypothesisMaxIterations
}

func sanitizeHypothesisText(raw string, maxRunes int) string {
	s := strings.ToValidUTF8(raw, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\n' && r != '\t') {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	out = vault.NewRedactor().RedactString(out)
	if maxRunes <= 0 {
		maxRunes = 512
	}
	runes := []rune(out)
	if len(runes) > maxRunes {
		runes = runes[:maxRunes]
	}
	return string(runes)
}

func canonicalHypothesisJSON(raw string, maxBytes int, redact bool) (string, error) {
	return canonicalHypothesisJSONWithRedactor(raw, maxBytes, redact, nil)
}

func canonicalHypothesisJSONWithRedactor(raw string, maxBytes int, redact bool, redactor *vault.Redactor) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}", nil
	}
	if len(trimmed) > maxBytes {
		return "", errors.New("research: JSON field exceeds size limit")
	}
	if !utf8.ValidString(trimmed) {
		return "", errors.New("research: JSON field is not valid UTF-8")
	}
	if redact {
		if redactor == nil {
			redactor = vault.NewRedactor()
		}
		trimmed = redactor.RedactString(trimmed)
	}
	if !strings.HasPrefix(trimmed, "{") {
		return "", errors.New("research: JSON field must be an object")
	}
	canonical, err := policy.CanonicalApprovalJSON(json.RawMessage(trimmed))
	if err != nil {
		return "", fmt.Errorf("research: invalid JSON object: %w", err)
	}
	if len(canonical) == 0 || len(canonical) > maxBytes {
		return "", errors.New("research: JSON field exceeds size limit")
	}
	if !strings.HasPrefix(string(canonical), "{") {
		return "", errors.New("research: JSON field must be an object")
	}
	return string(canonical), nil
}

func validateHypothesisID(field, value string, required bool) error {
	if value == "" {
		if required {
			return fmt.Errorf("research: %s is required", field)
		}
		return nil
	}
	if value != strings.TrimSpace(value) || len(value) > 128 || !utf8.ValidString(value) || hasControlRune(value) || strings.ContainsAny(value, " \t\r\n/\\") {
		return fmt.Errorf("research: invalid %s", field)
	}
	return nil
}

func (s *HypothesisService) configured() error {
	if s == nil || s.Store == nil {
		return errors.New("research: hypothesis store is not configured")
	}
	return nil
}

func (s *HypothesisService) appendHypothesisEvent(ctx context.Context, kind, engagementID, runID, nodeID string, payload any) error {
	if s == nil || s.Store == nil {
		return errors.New("research: hypothesis store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	actorID := strings.TrimSpace(engagementID)
	if actorID == "" {
		actorID = "research"
	}
	var runPtr *string
	if run := strings.TrimSpace(runID); run != "" {
		runPtr = &run
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID: runPtr, Ts: s.nowUTC(), Kind: kind, ActorType: domain.EventActorSystem,
		ActorID: actorID, NodeID: nodeID, PayloadJSON: string(encoded),
	})
	if err != nil {
		return fmt.Errorf("research: append %s event: %w", kind, err)
	}
	return nil
}

func (s *HypothesisService) appendLoopCapReached(ctx context.Context, engagementID, runID, nodeID string, limit, value int) error {
	payload := capReachedPayload{
		EngagementID: strings.TrimSpace(engagementID),
		RunID:        strings.TrimSpace(runID),
		NodeID:       strings.TrimSpace(nodeID),
		Metric:       domain.CapMetricActions,
		Limit:        limit,
		Value:        value,
	}
	return s.appendHypothesisEvent(ctx, "cap_reached", engagementID, runID, nodeID, payload)
}

func loadHypothesisEngagement(ctx context.Context, st *store.Store, engagementID string, now time.Time) (*domain.Engagement, error) {
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, fmt.Errorf("%w: engagement id is required", ErrScopeDenied)
	}
	eng, err := st.GetEngagement(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: engagement not found", ErrScopeDenied)
		}
		return nil, err
	}
	if eng == nil {
		return nil, fmt.Errorf("%w: engagement not found", ErrScopeDenied)
	}
	if eng.Status != domain.EngagementActive || !eng.Authorized(now) {
		return nil, fmt.Errorf("%w: engagement is not active or outside its authorization window", ErrEngagementNotAuthorized)
	}
	return eng, nil
}

func loadHypothesisRun(ctx context.Context, st *store.Store, engagementID, runID string) (*domain.Run, error) {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil, fmt.Errorf("%w: run id is required", ErrScopeDenied)
	}
	run, err := st.GetRun(ctx, runID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: run not found", ErrScopeDenied)
		}
		return nil, err
	}
	if run == nil || run.EngagementID != strings.TrimSpace(engagementID) {
		return nil, fmt.Errorf("%w: run outside engagement", ErrScopeDenied)
	}
	return run, nil
}

func getHypothesisCaseItem(ctx context.Context, st *store.Store, engagementID, id string) (*domain.CaseItem, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: hypothesis id is required", ErrScopeDenied)
	}
	item, err := st.GetCaseItem(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: hypothesis not found", ErrScopeDenied)
		}
		return nil, err
	}
	if item == nil || item.Kind != domain.CaseHypothesis {
		return nil, fmt.Errorf("%w: case item is not a hypothesis", ErrScopeDenied)
	}
	if strings.TrimSpace(engagementID) != "" {
		if strings.TrimSpace(item.RunID) == "" {
			return nil, fmt.Errorf("%w: hypothesis has no run scope", ErrScopeDenied)
		}
		run, err := st.GetRun(ctx, item.RunID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, fmt.Errorf("%w: hypothesis run not found", ErrScopeDenied)
			}
			return nil, err
		}
		if run == nil || run.EngagementID != strings.TrimSpace(engagementID) {
			return nil, fmt.Errorf("%w: hypothesis outside engagement", ErrScopeDenied)
		}
	}
	return item, nil
}

func hypothesisAncestorWouldCycle(ctx context.Context, st *store.Store, startID, candidateChildID string) (bool, error) {
	seen := map[string]bool{}
	current := strings.TrimSpace(startID)
	for current != "" {
		if current == strings.TrimSpace(candidateChildID) {
			return true, nil
		}
		if seen[current] {
			return true, nil
		}
		seen[current] = true
		var parentID string
		err := st.DB().QueryRowContext(ctx,
			`SELECT from_case_id FROM case_links WHERE to_case_id=? AND kind=? ORDER BY created_at, id LIMIT 1`,
			current, string(domain.CaseLinkHypothesisParent)).Scan(&parentID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return false, nil
			}
			return false, err
		}
		current = strings.TrimSpace(parentID)
	}
	return false, nil
}

func (s *HypothesisService) validateParent(ctx context.Context, engagementID, runID, parentID, newID string) error {
	parent, err := getHypothesisCaseItem(ctx, s.Store, engagementID, parentID)
	if err != nil {
		return err
	}
	if parent == nil {
		return fmt.Errorf("%w: parent hypothesis not found", ErrScopeDenied)
	}
	if strings.TrimSpace(parent.RunID) != strings.TrimSpace(runID) {
		return fmt.Errorf("%w: parent hypothesis belongs to another run", ErrScopeDenied)
	}
	cycle, err := hypothesisAncestorWouldCycle(ctx, s.Store, parentID, newID)
	if err != nil {
		return err
	}
	if cycle {
		return ErrHypothesisCycle
	}
	return nil
}

// CreateHypothesis creates a hypothesis case item and optional parent link.
// Parent links are directed parent -> child; cycles and self-parent links are
// rejected before any row is written.
func (s *HypothesisService) CreateHypothesis(ctx context.Context, req HypothesisRequest) (*domain.CaseItem, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.configured(); err != nil {
		return nil, err
	}
	engID := strings.TrimSpace(req.EngagementID)
	runID := strings.TrimSpace(req.RunID)
	if err := validateHypothesisID("engagement id", engID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("run id", runID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("node id", strings.TrimSpace(req.NodeID), false); err != nil {
		return nil, err
	}
	now := s.nowUTC()
	eng, err := loadHypothesisEngagement(ctx, s.Store, engID, now)
	if err != nil {
		return nil, err
	}
	if _, err := loadHypothesisRun(ctx, s.Store, engID, runID); err != nil {
		return nil, err
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = "hyp_" + uuid.NewString()
	}
	if err := validateHypothesisID("hypothesis id", id, true); err != nil {
		return nil, err
	}
	parentID := strings.TrimSpace(req.ParentID)
	if parentID != "" {
		if parentID == id {
			return nil, ErrHypothesisCycle
		}
		if err := validateHypothesisID("parent hypothesis id", parentID, true); err != nil {
			return nil, err
		}
		if err := s.validateParent(ctx, engID, runID, parentID, id); err != nil {
			return nil, err
		}
		// Bound the number of child hypotheses per parent/run.
		var childCount int
		if err := s.Store.DB().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM case_links l JOIN case_items c ON c.id=l.to_case_id
			 WHERE l.from_case_id=? AND l.kind=? AND c.run_id=?`,
			parentID, string(domain.CaseLinkHypothesisParent), runID).Scan(&childCount); err != nil {
			return nil, err
		}
		limit := s.maxIterations()
		if childCount >= limit {
			eventErr := s.appendLoopCapReached(ctx, engID, runID, req.NodeID, limit, childCount+1)
			boundErr := fmt.Errorf("%w: hypothesis child bound reached", ErrHypothesisLoopBound)
			if eventErr != nil {
				return nil, errors.Join(boundErr, eventErr)
			}
			return nil, boundErr
		}
	}
	title := sanitizeHypothesisText(req.Title, 240)
	if title == "" {
		title = "Hypothesis"
	}
	contentJSON, err := canonicalHypothesisJSONWithRedactor(req.ContentJSON, MaxHypothesisContentBytes, true, s.redactor())
	if err != nil {
		return nil, err
	}
	trust := domain.CaseTrust(strings.TrimSpace(req.Trust))
	if trust == "" {
		trust = domain.CaseTrustDerived
	}
	if !trust.Valid() {
		return nil, fmt.Errorf("research: invalid hypothesis trust %q", req.Trust)
	}
	artifactRefs := strings.TrimSpace(req.ArtifactRefsJSON)
	if artifactRefs == "" {
		artifactRefs = "[]"
	}
	if !strings.HasPrefix(artifactRefs, "[") || !json.Valid([]byte(artifactRefs)) {
		return nil, errors.New("research: artifact_refs_json must be a JSON array")
	}
	agent := sanitizeHypothesisText(req.ProvenanceAgent, 128)
	if agent == "" {
		agent = "research:hypothesis"
	}
	source := sanitizeHypothesisText(req.ProvenanceSource, 256)
	if source == "" {
		source = "hypothesis"
	}
	item := domain.CaseItem{
		ID: id, RunID: runID, Kind: domain.CaseHypothesis, Trust: trust,
		Status: domain.CaseStatusOpen, Title: title, ContentJSON: contentJSON,
		ProvenanceAgent: agent, ProvenanceNode: strings.TrimSpace(req.NodeID),
		ProvenanceSource: source, ArtifactRefsJSON: artifactRefs,
		CreatedAt: now, UpdatedAt: now,
	}
	_ = eng
	if err := s.Store.CreateCaseItem(ctx, item); err != nil {
		return nil, err
	}
	if parentID != "" {
		link := domain.CaseLink{
			ID: "link_" + uuid.NewString(), FromCaseID: parentID, ToCaseID: id,
			Kind: domain.CaseLinkHypothesisParent, CreatedAt: now,
		}
		if err := s.Store.CreateCaseLink(ctx, link); err != nil {
			_, _ = s.Store.DB().ExecContext(context.WithoutCancel(ctx), `DELETE FROM case_items WHERE id=?`, id)
			return nil, err
		}
	}
	return &item, nil
}

// LinkHypothesisParent links childID under parentID, rejecting cycles, missing
// endpoints, and cross-engagement/cross-run parents. Links are directed
// parent -> child and are bounded by MaxIterations per parent/run.
func (s *HypothesisService) LinkHypothesisParent(ctx context.Context, childID, parentID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.configured(); err != nil {
		return err
	}
	childID = strings.TrimSpace(childID)
	parentID = strings.TrimSpace(parentID)
	if err := validateHypothesisID("child hypothesis id", childID, true); err != nil {
		return err
	}
	if err := validateHypothesisID("parent hypothesis id", parentID, true); err != nil {
		return err
	}
	if childID == parentID {
		return ErrHypothesisCycle
	}
	child, err := s.Store.GetCaseItem(ctx, childID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: child hypothesis not found", ErrScopeDenied)
		}
		return err
	}
	if child.Kind != domain.CaseHypothesis {
		return fmt.Errorf("%w: child case item is not a hypothesis", ErrScopeDenied)
	}
	parent, err := s.Store.GetCaseItem(ctx, parentID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: parent hypothesis not found", ErrScopeDenied)
		}
		return err
	}
	if parent.Kind != domain.CaseHypothesis {
		return fmt.Errorf("%w: parent case item is not a hypothesis", ErrScopeDenied)
	}
	if strings.TrimSpace(child.RunID) == "" || strings.TrimSpace(parent.RunID) == "" || child.RunID != parent.RunID {
		return fmt.Errorf("%w: parent and child hypotheses must share the same run", ErrScopeDenied)
	}
	childRun, err := s.Store.GetRun(ctx, child.RunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: child hypothesis run not found", ErrScopeDenied)
		}
		return err
	}
	parentRun, err := s.Store.GetRun(ctx, parent.RunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: parent hypothesis run not found", ErrScopeDenied)
		}
		return err
	}
	if childRun == nil || parentRun == nil || childRun.EngagementID != parentRun.EngagementID {
		return fmt.Errorf("%w: parent and child hypotheses must share the same engagement", ErrScopeDenied)
	}
	cycle, err := hypothesisAncestorWouldCycle(ctx, s.Store, parentID, childID)
	if err != nil {
		return err
	}
	if cycle {
		return ErrHypothesisCycle
	}
	var childCount int
	if err := s.Store.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM case_links l JOIN case_items c ON c.id=l.to_case_id
		 WHERE l.from_case_id=? AND l.kind=? AND c.run_id=?`,
		parentID, string(domain.CaseLinkHypothesisParent), child.RunID).Scan(&childCount); err != nil {
		return err
	}
	limit := s.maxIterations()
	if childCount >= limit {
		eventErr := s.appendLoopCapReached(ctx, childRun.EngagementID, child.RunID, child.ProvenanceNode, limit, childCount+1)
		boundErr := fmt.Errorf("%w: hypothesis child bound reached", ErrHypothesisLoopBound)
		if eventErr != nil {
			return errors.Join(boundErr, eventErr)
		}
		return boundErr
	}
	now := s.nowUTC()
	link := domain.CaseLink{
		ID: "link_" + uuid.NewString(), FromCaseID: parentID, ToCaseID: childID,
		Kind: domain.CaseLinkHypothesisParent, CreatedAt: now,
	}
	return s.Store.CreateCaseLink(ctx, link)
}

// ListHypotheses lists hypothesis case items for an engagement, optionally
// filtered by a single run ID (variadic for convenience).
func (s *HypothesisService) ListHypotheses(ctx context.Context, engagementID string, runIDs ...string) ([]domain.CaseItem, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.configured(); err != nil {
		return nil, err
	}
	engID := strings.TrimSpace(engagementID)
	if err := validateHypothesisID("engagement id", engID, true); err != nil {
		return nil, err
	}
	if _, err := s.Store.GetEngagement(ctx, engID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: engagement not found", ErrScopeDenied)
		}
		return nil, err
	}
	runID := ""
	if len(runIDs) > 0 {
		runID = strings.TrimSpace(runIDs[0])
	}
	var items []domain.CaseItem
	var err error
	if runID != "" {
		if _, err := loadHypothesisRun(ctx, s.Store, engID, runID); err != nil {
			return nil, err
		}
		items, err = s.Store.ListCaseItemsByRun(ctx, runID)
	} else {
		items, err = s.Store.ListCaseItemsByEngagement(ctx, engID)
	}
	if err != nil {
		return nil, err
	}
	out := make([]domain.CaseItem, 0, len(items))
	for _, item := range items {
		if item.Kind == domain.CaseHypothesis {
			out = append(out, item)
		}
	}
	return out, nil
}

type experimentApprovalPayload struct {
	HypothesisID string `json:"hypothesis_id"`
	SetupHash    string `json:"setup_hash"`
	Environment  string `json:"environment"`
}

type experimentStartedPayload struct {
	ExperimentID string `json:"experiment_id"`
	EngagementID string `json:"engagement_id"`
	RunID        string `json:"run_id"`
	NodeID       string `json:"node_id,omitempty"`
	HypothesisID string `json:"hypothesis_id"`
	Status       string `json:"status"`
}

type experimentCompletedPayload struct {
	ExperimentID string   `json:"experiment_id"`
	EngagementID string   `json:"engagement_id"`
	RunID        string   `json:"run_id"`
	NodeID       string   `json:"node_id,omitempty"`
	HypothesisID string   `json:"hypothesis_id"`
	Status       string   `json:"status"`
	EvidenceIDs  []string `json:"evidence_ids"`
	TokensUsed   int      `json:"tokens_used,omitempty"`
}

func (s *HypothesisService) effectiveCaps(ctx context.Context, engagementID string) (domain.Caps, error) {
	if s != nil && s.Caps != nil && s.Caps.Tracker != nil {
		return s.Caps.Tracker.EffectiveCaps(ctx, engagementID)
	}
	if s == nil || s.Store == nil {
		return domain.Caps{}, errors.New("research: cap tracker is not configured")
	}
	pol, err := s.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.DefaultCaps(), nil
		}
		return domain.Caps{}, err
	}
	return policy.EffectiveCaps(*pol)
}

// StartExperiment validates scope/hypothesis, evaluates experiment_run policy,
// consumes step-up approval when required, enforces loop/time-box caps,
// persists a pending experiment row plus hypothesis_experiment case link, and
// appends research_experiment_started IDs only.
func (s *HypothesisService) StartExperiment(ctx context.Context, req ExperimentRequest) (*domain.Experiment, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.configured(); err != nil {
		return nil, err
	}
	if s.Caps == nil {
		return nil, errors.New("research: hypothesis caps tracker is not configured")
	}
	if s.Approvals == nil {
		return nil, errors.New("research: hypothesis approvals wrapper is not configured")
	}
	engID := strings.TrimSpace(req.EngagementID)
	runID := strings.TrimSpace(req.RunID)
	hypID := strings.TrimSpace(req.HypothesisID)
	nodeID := strings.TrimSpace(req.NodeID)
	if err := validateHypothesisID("engagement id", engID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("run id", runID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("hypothesis id", hypID, true); err != nil {
		return nil, err
	}
	if err := validateHypothesisID("node id", nodeID, false); err != nil {
		return nil, err
	}
	now := s.nowUTC()
	eng, err := loadHypothesisEngagement(ctx, s.Store, engID, now)
	if err != nil {
		return nil, err
	}
	if _, err := loadHypothesisRun(ctx, s.Store, engID, runID); err != nil {
		return nil, err
	}
	hyp, err := getHypothesisCaseItem(ctx, s.Store, engID, hypID)
	if err != nil {
		return nil, err
	}
	if hyp == nil {
		return nil, fmt.Errorf("%w: hypothesis not found", ErrScopeDenied)
	}
	engEnv := string(eng.Environment.Effective())
	requestedEnv := strings.ToLower(strings.TrimSpace(req.Environment))
	if requestedEnv == "" {
		requestedEnv = engEnv
	}
	if requestedEnv != string(domain.EnvironmentLab) && requestedEnv != string(domain.EnvironmentProduction) {
		return nil, fmt.Errorf("research: unsupported experiment environment %q", req.Environment)
	}
	if requestedEnv != engEnv {
		return nil, fmt.Errorf("%w: experiment environment %q does not match engagement environment %q", ErrScopeOrPolicyDenied, requestedEnv, engEnv)
	}
	if err := ValidateExperimentSetupSpecSecrets(req.SetupJSON, s.redactor()); err != nil {
		return nil, err
	}
	setupJSON, err := canonicalHypothesisJSONWithRedactor(req.SetupJSON, MaxHypothesisSetupBytes, true, s.redactor())
	if err != nil {
		return nil, err
	}
	setupSum := sha256.Sum256([]byte(setupJSON))
	setupHash := hex.EncodeToString(setupSum[:])
	destructive := experimentSetupDestructive(setupJSON)
	decision, err := s.Approvals.Evaluate(ctx, engID, "experiment_run", "medium", "")
	if err != nil {
		return nil, err
	}
	if decision.Decision != policy.DecisionAutoAllow && decision.Decision != policy.DecisionStepUp {
		return nil, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, decision.Reason)
	}
	if destructive {
		dDecision, derr := s.Approvals.evaluateAuxiliaryHighRisk(ctx, engID, "destructive", "")
		if derr != nil {
			return nil, derr
		}
		if dDecision.Decision == policy.DecisionDeny {
			return nil, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, dDecision.Reason)
		}
	}
	if requestedEnv == string(domain.EnvironmentProduction) {
		lDecision, lerr := s.Approvals.Evaluate(ctx, engID, "live_verification", "high", "")
		if lerr != nil {
			return nil, lerr
		}
		if lDecision.Decision == policy.DecisionDeny {
			return nil, fmt.Errorf("%w: %s", ErrScopeOrPolicyDenied, lDecision.Reason)
		}
	}

	type experimentNeed struct {
		class string
		req   ResearchActionRequest
		hash  string
	}
	type providedApproval struct {
		class string
		id    string
		hash  string
	}
	needs := make([]experimentNeed, 0, 3)
	matched := make(map[int]providedApproval, 3)
	toolPreapproved := hasToolInvocationApproval(ctx, s.Store, engID, runID, nodeID)
	if !toolPreapproved && hasInvalidEngineApprovalMarker(ctx) {
		return nil, fmt.Errorf("%w: forged or stale engine approval marker", store.ErrApprovalInvalid)
	}
	if !toolPreapproved {
		addNeed := func(class string) error {
			req, aerr := ExperimentApprovalRequestForSetupClass(engID, runID, nodeID, hypID, setupJSON, requestedEnv, class)
			if aerr != nil {
				return aerr
			}
			_, hash, _, herr := buildResearchActionBinding(req)
			if herr != nil {
				return herr
			}
			needs = append(needs, experimentNeed{class: class, req: req, hash: hash})
			return nil
		}
		if decision.Decision == policy.DecisionStepUp {
			if err := addNeed("experiment_run"); err != nil {
				return nil, err
			}
		}
		if destructive {
			if err := addNeed("destructive"); err != nil {
				return nil, err
			}
		}
		if requestedEnv == string(domain.EnvironmentProduction) {
			if err := addNeed("live_verification"); err != nil {
				return nil, err
			}
		}

		provided := make([]providedApproval, 0, len(req.Approvals)+1)
		singularID := strings.TrimSpace(req.ApprovalID)
		singularHash := strings.TrimSpace(req.ApprovalHash)
		if (singularID == "") != (singularHash == "") {
			return nil, fmt.Errorf("%w: approval_id and approval_hash must be provided together", store.ErrApprovalInvalid)
		}
		if singularID != "" || singularHash != "" {
			provided = append(provided, providedApproval{id: singularID, hash: singularHash})
		}
		for _, ap := range req.Approvals {
			id := strings.TrimSpace(ap.ApprovalID)
			hash := strings.TrimSpace(ap.ApprovalHash)
			if id == "" || hash == "" {
				return nil, fmt.Errorf("%w: approval_id and approval_hash must be provided together", store.ErrApprovalInvalid)
			}
			provided = append(provided, providedApproval{class: strings.ToLower(strings.TrimSpace(ap.ActionClass)), id: id, hash: hash})
		}
		matched = make(map[int]providedApproval, len(needs))
		if len(provided) > 0 && len(needs) == 0 {
			return nil, fmt.Errorf("%w: approval is not required for this action", store.ErrApprovalInvalid)
		}
		for _, cred := range provided {
			idx := -1
			for i := range needs {
				if subtle.ConstantTimeCompare([]byte(cred.hash), []byte(needs[i].hash)) == 1 {
					idx = i
					break
				}
			}
			if idx < 0 {
				return nil, fmt.Errorf("%w: approval hash does not match any required experiment action", store.ErrApprovalHashMismatch)
			}
			if cred.class != "" && cred.class != needs[idx].class {
				return nil, fmt.Errorf("%w: approval action class mismatch", store.ErrApprovalHashMismatch)
			}
			if _, dup := matched[idx]; dup {
				return nil, fmt.Errorf("%w: duplicate approval for class %s", store.ErrApprovalInvalid, needs[idx].class)
			}
			matched[idx] = cred
		}
		for i, cred := range matched {
			if err := s.Approvals.Validate(ctx, needs[i].req, cred.id, cred.hash); err != nil {
				return nil, err
			}
		}
		missing := make([]int, 0, len(needs))
		for i := range needs {
			if _, ok := matched[i]; !ok {
				missing = append(missing, i)
			}
		}
		if len(missing) > 0 {
			requiredClasses := make([]string, 0, len(missing))
			requiredApprovals := make([]RequiredApproval, 0, len(missing))
			for _, idx := range missing {
				pending, perr := ensurePendingResearchApproval(ctx, s.Store, s.Approvals, needs[idx].req, needs[idx].hash, now)
				if perr != nil {
					return nil, perr
				}
				requiredClasses = append(requiredClasses, needs[idx].class)
				requiredApprovals = append(requiredApprovals, RequiredApproval{
					ActionClass: needs[idx].class, ApprovalID: pending.ID, ApprovalHash: pending.InvocationHash,
				})
			}
			return nil, &StepUpRequiredError{
				ApprovalID: requiredApprovals[0].ApprovalID, ApprovalHash: requiredApprovals[0].ApprovalHash,
				RequiredClasses: requiredClasses, RequiredApprovals: requiredApprovals,
			}
		}
	}

	// Loop bound: count experiment iterations for this hypothesis/run.
	var iterations int
	if err := s.Store.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM experiments WHERE hypothesis_id=? AND run_id=?`, hypID, runID).Scan(&iterations); err != nil {
		return nil, err
	}
	limit := s.maxIterations()
	if iterations >= limit {
		eventErr := s.appendLoopCapReached(ctx, engID, runID, nodeID, limit, iterations+1)
		boundErr := fmt.Errorf("%w: hypothesis %s reached max iterations %d", ErrHypothesisLoopBound, hypID, limit)
		if eventErr != nil {
			return nil, errors.Join(boundErr, eventErr)
		}
		return nil, boundErr
	}

	plannedID := "exp_" + uuid.NewString()
	effCaps, err := s.effectiveCaps(ctx, engID)
	if err != nil {
		return nil, err
	}
	workCtx, cancel, err := s.Caps.Deadline(ctx, engID, runID, effCaps.TimeBoxMinutes)
	if err != nil {
		return nil, err
	}
	defer cancel()
	actionConsumed := false
	if !capsAlreadyReserved(workCtx, runID, nodeID, domain.CapMetricActions) {
		if err := s.Caps.Consume(workCtx, engID, runID, nodeID, domain.CapMetricActions, 1); err != nil {
			return nil, err
		}
		actionConsumed = true
	}
	releaseAction := func() {
		if !actionConsumed {
			return
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_ = s.Store.ReleaseCapCounter(cleanupCtx, engID, runID, domain.CapMetricActions, 1, now)
		cleanupCancel()
		actionConsumed = false
	}
	// Revalidate every approval immediately before sequential consumption so a
	// concurrent consume/decision change fails before burning this request's
	// first approval or experiment row.
	for i := range needs {
		cred := matched[i]
		if err := s.Approvals.Validate(ctx, needs[i].req, cred.id, cred.hash); err != nil {
			releaseAction()
			return nil, err
		}
	}
	for i := range needs {
		cred := matched[i]
		if _, err := s.Approvals.RequireOrConsume(ctx, needs[i].req, cred.id, cred.hash, "operator", "experiment:"+plannedID); err != nil {
			releaseAction()
			return nil, err
		}
	}
	exp := domain.Experiment{
		ID: plannedID, RunID: runID, NodeID: nodeID, HypothesisID: hypID,
		SetupJSON: setupJSON, ResultJSON: "{}", EvidenceIDsJSON: "[]",
		Status: domain.ExperimentStatusPending, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreateExperiment(workCtx, exp); err != nil {
		releaseAction()
		return nil, err
	}
	markerContent, _ := json.Marshal(map[string]any{
		"experiment_id": plannedID, "hypothesis_id": hypID,
		"status": string(domain.ExperimentStatusPending), "setup_hash": setupHash,
	})
	marker := domain.CaseItem{
		ID: plannedID, RunID: runID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: truncateRunes("Experiment "+plannedID, 240),
		ContentJSON: string(markerContent), ProvenanceAgent: "research:hypothesis",
		ProvenanceNode: nodeID, ProvenanceSource: "experiment:" + hypID,
		ArtifactRefsJSON: "[]", CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreateCaseItem(workCtx, marker); err != nil {
		s.rollbackExperimentStart(ctx, plannedID, engID, runID, "", now, actionConsumed)
		return nil, err
	}
	link := domain.CaseLink{
		ID: "link_" + uuid.NewString(), FromCaseID: hypID, ToCaseID: plannedID,
		Kind: domain.CaseLinkHypothesisExperiment, CreatedAt: now,
	}
	if err := s.Store.CreateCaseLink(workCtx, link); err != nil {
		s.rollbackExperimentStart(ctx, plannedID, engID, runID, link.ID, now, actionConsumed)
		return nil, err
	}
	payload := experimentStartedPayload{
		ExperimentID: plannedID, EngagementID: engID, RunID: runID, NodeID: nodeID,
		HypothesisID: hypID, Status: string(domain.ExperimentStatusPending),
	}
	if err := s.appendHypothesisEvent(workCtx, hypothesisEventStarted, engID, runID, nodeID, payload); err != nil {
		s.rollbackExperimentStart(ctx, plannedID, engID, runID, link.ID, now, actionConsumed)
		return nil, err
	}
	return &exp, nil
}

func (s *HypothesisService) rollbackExperimentStart(ctx context.Context, expID, engID, runID, linkID string, now time.Time, releaseAction bool) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if linkID != "" {
		_, _ = s.Store.DB().ExecContext(cleanupCtx, `DELETE FROM case_links WHERE id=?`, linkID)
	}
	_, _ = s.Store.DB().ExecContext(cleanupCtx, `DELETE FROM case_items WHERE id=?`, expID)
	_, _ = s.Store.DB().ExecContext(cleanupCtx, `DELETE FROM experiments WHERE id=?`, expID)
	if releaseAction {
		_ = s.Store.ReleaseCapCounter(cleanupCtx, engID, runID, domain.CapMetricActions, 1, now)
	}
}

func getExperimentByID(ctx context.Context, st *store.Store, id string) (*domain.Experiment, error) {
	row := st.DB().QueryRowContext(ctx,
		`SELECT id, run_id, node_id, COALESCE(hypothesis_id,''), setup_json, result_json, evidence_ids_json, status, created_at, updated_at
		 FROM experiments WHERE id=?`, id)
	var exp domain.Experiment
	var hypID sqlNullString
	var status, createdAt, updatedAt string
	if err := row.Scan(&exp.ID, &exp.RunID, &exp.NodeID, &hypID, &exp.SetupJSON, &exp.ResultJSON,
		&exp.EvidenceIDsJSON, &status, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, store.ErrNotFound
		}
		return nil, err
	}
	exp.HypothesisID = hypID.value
	exp.Status = domain.ExperimentStatus(status)
	exp.CreatedAt = parseResearchTime(createdAt)
	exp.UpdatedAt = parseResearchTime(updatedAt)
	return &exp, nil
}

type sqlNullString struct {
	value string
}

func (n *sqlNullString) Scan(src any) error {
	if src == nil {
		n.value = ""
		return nil
	}
	switch v := src.(type) {
	case string:
		n.value = v
	case []byte:
		n.value = string(v)
	default:
		n.value = fmt.Sprint(v)
	}
	return nil
}

func parseResearchTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	for _, layout := range []string{"2006-01-02T15:04:05.000000000Z", time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func (s *HypothesisService) ensureEvidenceCaseItem(ctx context.Context, engagementID string, exp *domain.Experiment, evidenceID string, now time.Time) error {
	if existing, err := s.Store.GetCaseItem(ctx, evidenceID); err == nil {
		if strings.TrimSpace(existing.RunID) != strings.TrimSpace(exp.RunID) {
			return fmt.Errorf("%w: evidence case item belongs to another run", ErrScopeDenied)
		}
		run, rerr := s.Store.GetRun(ctx, existing.RunID)
		if rerr != nil {
			if errors.Is(rerr, store.ErrNotFound) {
				return fmt.Errorf("%w: evidence case item run not found", ErrScopeDenied)
			}
			return rerr
		}
		if run == nil || run.EngagementID != strings.TrimSpace(engagementID) {
			return fmt.Errorf("%w: evidence case item belongs to another engagement", ErrScopeDenied)
		}
		return nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	var evEngagement, evRun string
	err := s.Store.DB().QueryRowContext(ctx, `SELECT engagement_id, run_id FROM evidence WHERE id=?`, evidenceID).Scan(&evEngagement, &evRun)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: evidence %q not found", ErrScopeDenied, evidenceID)
		}
		return err
	}
	if strings.TrimSpace(evEngagement) != strings.TrimSpace(engagementID) || strings.TrimSpace(evRun) != strings.TrimSpace(exp.RunID) {
		return fmt.Errorf("%w: evidence %q belongs to another engagement or run", ErrScopeDenied, evidenceID)
	}
	content, _ := json.Marshal(map[string]any{"evidence_id": evidenceID, "experiment_id": exp.ID})
	item := domain.CaseItem{
		ID: evidenceID, RunID: exp.RunID, Kind: domain.CaseObservation, Trust: domain.CaseTrustDerived,
		Status: domain.CaseStatusOpen, Title: truncateRunes("Evidence "+evidenceID, 240),
		ContentJSON: string(content), ProvenanceAgent: "research:hypothesis",
		ProvenanceNode: exp.NodeID, ProvenanceSource: "evidence:" + evidenceID,
		ArtifactRefsJSON: "[]", CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreateCaseItem(ctx, item); err != nil && !errors.Is(err, store.ErrConflict) {
		return err
	}
	return nil
}

func (s *HypothesisService) ensureCaseLink(ctx context.Context, from, to string, kind domain.CaseLinkKind, now time.Time) error {
	links, err := s.Store.ListCaseLinks(ctx, from)
	if err == nil {
		for _, l := range links {
			if l.FromCaseID == from && l.ToCaseID == to && l.Kind == kind {
				return nil
			}
		}
	}
	link := domain.CaseLink{
		ID: "link_" + uuid.NewString(), FromCaseID: from, ToCaseID: to,
		Kind: kind, CreatedAt: now,
	}
	if err := s.Store.CreateCaseLink(ctx, link); err != nil && !errors.Is(err, store.ErrConflict) {
		return err
	}
	return nil
}

// RecordExperiment finalizes an experiment with status completed|failed|rejected,
// dedupes evidence IDs, links evidence_for to the hypothesis/experiment, tracks
// token usage caps after each call, and appends research_experiment_completed.
func (s *HypothesisService) RecordExperiment(ctx context.Context, experimentID string, result ExperimentResult, evidenceIDs []string, conclusion string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.configured(); err != nil {
		return err
	}
	if s.Caps == nil {
		return errors.New("research: hypothesis caps tracker is not configured")
	}
	experimentID = strings.TrimSpace(experimentID)
	if experimentID == "" {
		return errors.New("research: experiment id is required")
	}
	status := domain.ExperimentStatus(strings.ToLower(strings.TrimSpace(result.Status)))
	switch status {
	case domain.ExperimentStatusCompleted, domain.ExperimentStatusFailed, domain.ExperimentStatusRejected:
	default:
		return fmt.Errorf("research: invalid experiment result status %q", result.Status)
	}
	exp, err := getExperimentByID(ctx, s.Store, experimentID)
	if err != nil {
		return err
	}
	if exp == nil {
		return store.ErrNotFound
	}
	if strings.TrimSpace(exp.HypothesisID) == "" {
		return fmt.Errorf("%w: experiment has no hypothesis", ErrScopeDenied)
	}
	run, err := s.Store.GetRun(ctx, exp.RunID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: experiment run not found", ErrScopeDenied)
		}
		return err
	}
	engagementID := run.EngagementID
	hyp, err := getHypothesisCaseItem(ctx, s.Store, engagementID, exp.HypothesisID)
	if err != nil {
		return err
	}
	if hyp == nil {
		return fmt.Errorf("%w: hypothesis not found", ErrScopeDenied)
	}

	// Loop bound: never allow more recorded iterations than the bound.
	var iterations int
	if err := s.Store.DB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM experiments WHERE hypothesis_id=? AND run_id=?`, exp.HypothesisID, exp.RunID).Scan(&iterations); err != nil {
		return err
	}
	limit := s.maxIterations()
	if iterations > limit {
		eventErr := s.appendLoopCapReached(ctx, engagementID, exp.RunID, exp.NodeID, limit, iterations)
		boundErr := fmt.Errorf("%w: hypothesis %s exceeded max iterations %d", ErrHypothesisLoopBound, exp.HypothesisID, limit)
		if eventErr != nil {
			return errors.Join(boundErr, eventErr)
		}
		return boundErr
	}

	tokens := result.TokensUsed + result.Tokens + result.Usage.TotalTokens
	if tokens == 0 && (result.Usage.PromptTokens+result.Usage.CompletionTokens) > 0 {
		tokens = result.Usage.PromptTokens + result.Usage.CompletionTokens
	}
	if tokens < 0 {
		return errors.New("research: negative token usage")
	}
	if tokens > 0 {
		if s.MaxTokensPerExperiment > 0 && tokens > s.MaxTokensPerExperiment {
			eventErr := s.appendCapReachedTokens(ctx, engagementID, exp.RunID, exp.NodeID, s.MaxTokensPerExperiment, tokens)
			capErr := fmt.Errorf("%w: %w", ErrCapReached, &policy.CapExceededError{
				Metric: domain.CapMetricTokens, Limit: s.MaxTokensPerExperiment, Value: tokens,
			})
			if eventErr != nil {
				return errors.Join(capErr, eventErr)
			}
			return capErr
		}
		if err := s.Caps.Consume(ctx, engagementID, exp.RunID, exp.NodeID, domain.CapMetricTokens, tokens); err != nil {
			return err
		}
	}

	deduped := make([]string, 0, len(evidenceIDs))
	seen := map[string]bool{}
	for _, raw := range evidenceIDs {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		if err := validateHypothesisID("evidence id", id, true); err != nil {
			return err
		}
		seen[id] = true
		deduped = append(deduped, id)
	}
	now := s.nowUTC()
	for _, evID := range deduped {
		if err := s.ensureEvidenceCaseItem(ctx, engagementID, exp, evID, now); err != nil {
			return err
		}
		if err := s.ensureCaseLink(ctx, evID, exp.HypothesisID, domain.CaseLinkEvidenceFor, now); err != nil {
			return err
		}
		if exp.ID != "" {
			if _, err := s.Store.GetCaseItem(ctx, exp.ID); err == nil {
				if err := s.ensureCaseLink(ctx, evID, exp.ID, domain.CaseLinkEvidenceFor, now); err != nil {
					return err
				}
			}
		}
	}

	redactor := vault.NewRedactor()
	conclusion = sanitizeHypothesisText(conclusion, MaxExperimentConclusionRunes)
	resultDoc := map[string]any{}
	if trimmed := strings.TrimSpace(result.ResultJSON); trimmed != "" {
		trimmed = redactor.RedactString(trimmed)
		if !strings.HasPrefix(trimmed, "{") || !json.Valid([]byte(trimmed)) {
			return errors.New("research: experiment result_json must be a JSON object")
		}
		if err := json.Unmarshal([]byte(trimmed), &resultDoc); err != nil {
			return fmt.Errorf("research: invalid experiment result_json: %w", err)
		}
		if resultDoc == nil {
			resultDoc = map[string]any{}
		}
	}
	resultDoc["status"] = string(status)
	if conclusion != "" {
		resultDoc["conclusion"] = conclusion
	}
	if tokens > 0 {
		resultDoc["tokens_used"] = tokens
	}
	resultBytes, err := json.Marshal(resultDoc)
	if err != nil {
		return err
	}
	resultJSON := redactor.RedactString(string(resultBytes))
	evidenceBytes, err := json.Marshal(deduped)
	if err != nil {
		return err
	}
	exp.Status = status
	exp.ResultJSON = resultJSON
	exp.EvidenceIDsJSON = string(evidenceBytes)
	exp.UpdatedAt = now
	if err := s.Store.UpdateExperiment(ctx, *exp); err != nil {
		return err
	}
	if _, err := s.Store.GetCaseItem(ctx, exp.ID); err == nil {
		caseStatus := domain.CaseStatusClosed
		if status == domain.ExperimentStatusRejected {
			caseStatus = domain.CaseStatusRejected
		}
		_ = s.Store.UpdateCaseItemStatus(ctx, exp.ID, caseStatus, now)
	}
	payload := experimentCompletedPayload{
		ExperimentID: exp.ID, EngagementID: engagementID, RunID: exp.RunID, NodeID: exp.NodeID,
		HypothesisID: exp.HypothesisID, Status: string(status), EvidenceIDs: deduped, TokensUsed: tokens,
	}
	if err := s.appendHypothesisEvent(ctx, hypothesisEventCompleted, engagementID, exp.RunID, exp.NodeID, payload); err != nil {
		return err
	}
	return nil
}

func (s *HypothesisService) appendCapReachedTokens(ctx context.Context, engagementID, runID, nodeID string, limit, value int) error {
	payload := capReachedPayload{
		EngagementID: strings.TrimSpace(engagementID), RunID: strings.TrimSpace(runID),
		NodeID: strings.TrimSpace(nodeID), Metric: domain.CapMetricTokens, Limit: limit, Value: value,
	}
	return s.appendHypothesisEvent(ctx, "cap_reached", engagementID, runID, nodeID, payload)
}
