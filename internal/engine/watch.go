package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"rtresearch/internal/domain"
	"rtresearch/internal/intel"
	"rtresearch/internal/inteltools"
	"rtresearch/internal/store"
)

// CVE watch event kinds. Events are engagement-scoped (ActorID is the
// engagement ID) and intentionally carry counts/metadata only, never secrets.
const (
	EventCVEWatchRun          = "cve_watch_run"
	EventCVEWatchMatch        = "cve_watch_match"
	EventCVEWatchSkipped      = "cve_watch_skipped"
	EventCVEWatchFailed       = "cve_watch_failed"
	EventCVEWatchNotifyFailed = "cve_watch_notify_failed"
)

const (
	cveWatchStateKeyPrefix      = "cve_watch_state:"
	defaultFreshSinceDays       = 7
	defaultWatchIntervalHours   = 24
	cveWatchMaxSinceDays        = 30
	cveWatchFreshLimit          = 50
	maxObservedTechSpecs        = 20
	maxWatchDescriptionRunes    = 2000
	maxWatchWarnings            = 20
	maxWatchRunsScanned         = 20
	maxWatchEventsPerRunScanned = 200
)

// WatchIntel is the narrow intel dependency needed by the CVE watch job.
// *intel.Service satisfies it; tests inject fakes.
type WatchIntel interface {
	CVEFresh(ctx context.Context, req intel.FreshRequest) (intel.FreshResult, error)
}

var _ WatchIntel = (*intel.Service)(nil)

// WatchMatch summarizes one newly created watch match passed to notification
// hooks and stored in watch events/case items.
type WatchMatch struct {
	EngagementID string           `json:"engagement_id"`
	CVEID        string           `json:"cve_id"`
	Confidence   string           `json:"confidence"`
	MatchReason  string           `json:"match_reason,omitempty"`
	MatchedTech  []string         `json:"matched_tech,omitempty"`
	KBEntryID    string           `json:"kb_entry_id,omitempty"`
	Severity     string           `json:"severity,omitempty"`
	CVSSScore    float64          `json:"cvss_score,omitempty"`
	Sources      []string         `json:"sources,omitempty"`
	Status       string           `json:"status,omitempty"`
	CaseItemID   string           `json:"case_item_id,omitempty"`
	Citations    []intel.Citation `json:"citations,omitempty"`
	Published    time.Time        `json:"published,omitempty"`
	Updated      time.Time        `json:"updated,omitempty"`
}

type cveWatchState struct {
	LastRunAt     time.Time `json:"last_run_at"`
	LastSince     string    `json:"last_since,omitempty"`
	LastSinceDays int       `json:"last_since_days,omitempty"`
}

func cveWatchStateKey(engagementID string) string {
	return cveWatchStateKeyPrefix + engagementID
}

func redactWatchText(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return truncateRunes(inteltools.RedactText(s), maxEventTextRunes)
}

func formatWatchTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (e *Engine) appendWatchEvent(ctx context.Context, kind, engagementID string, payload any) error {
	return e.appendEvent(ctx, nil, "", kind, domain.EventActorSystem, engagementID, payload)
}

func (e *Engine) skipCVEWatch(ctx context.Context, engagementID, reason string, details map[string]any) error {
	payload := map[string]any{
		"engagement_id": engagementID,
		"status":        "skipped",
		"reason":        reason,
	}
	for k, v := range details {
		payload[k] = v
	}
	return e.appendWatchEvent(ctx, EventCVEWatchSkipped, engagementID, payload)
}

// computeWatchSinceDays maps the time since the last successful watch run to
// the CVEFresh since_days window, clamped to [1, maxDays]. On a first run
// (zero cursor) or a clock that moved backwards, the full maxDays window is
// used so no recent CVE is missed.
func computeWatchSinceDays(now time.Time, lastRun time.Time, maxDays int) int {
	if maxDays < 1 {
		maxDays = defaultFreshSinceDays
	}
	if maxDays > cveWatchMaxSinceDays {
		maxDays = cveWatchMaxSinceDays
	}
	if lastRun.IsZero() {
		return maxDays
	}
	delta := now.Sub(lastRun)
	if delta <= 0 {
		return 1
	}
	days := int(math.Ceil(delta.Hours() / 24.0))
	if days < 1 {
		days = 1
	}
	if days > maxDays {
		days = maxDays
	}
	return days
}

func (e *Engine) loadCVEWatchState(ctx context.Context, engagementID string) cveWatchState {
	raw, err := e.Store.GetSetting(ctx, cveWatchStateKey(engagementID))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return cveWatchState{}
	}
	if strings.TrimSpace(raw) == "" {
		return cveWatchState{}
	}
	var state cveWatchState
	if err := json.Unmarshal([]byte(raw), &state); err != nil {
		return cveWatchState{}
	}
	return state
}

func (e *Engine) saveCVEWatchState(ctx context.Context, engagementID string, state cveWatchState) error {
	b, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("engine: encode cve watch state: %w", err)
	}
	if err := e.Store.PutSetting(ctx, cveWatchStateKey(engagementID), string(b), e.now()); err != nil {
		return fmt.Errorf("engine: save cve watch state: %w", err)
	}
	return nil
}

// ExecuteCVEWatch runs one CVE watch pass for engagementID. It skips (returning
// nil and recording a cve_watch_skipped event) when the engagement is not
// authorized, its policy has CVEWatchEnabled=false, or no observed technology
// is available. A missing WatchIntel configuration or a CVEFresh failure
// returns an error so the queue job fails and can be retried; the watch cursor
// is only advanced after a successful pass.
func (e *Engine) ExecuteCVEWatch(ctx context.Context, engagementID string) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return errors.New("engine: engagement_id is required")
	}
	eng, err := e.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return err
	}
	policy, err := e.loadPolicy(ctx, engagementID)
	if err != nil {
		return err
	}
	now := e.now()
	if !policy.CVEWatchEnabled {
		return e.skipCVEWatch(ctx, engagementID, "policy_disabled", nil)
	}
	if !eng.Authorized(now) {
		return e.skipCVEWatch(ctx, engagementID, "engagement_not_authorized", map[string]any{
			"engagement_status": string(eng.Status),
			"valid_from":        formatWatchTime(eng.ValidFrom),
			"valid_to":          formatWatchTime(eng.ValidTo),
		})
	}
	if e.WatchIntel == nil {
		return errors.New("engine: cve watch intel is not configured")
	}

	specs, err := e.gatherObservedTech(ctx, engagementID)
	if err != nil {
		return err
	}
	if len(specs) == 0 {
		return e.skipCVEWatch(ctx, engagementID, "no_observed_tech", nil)
	}

	intelSettings, err := e.Store.GetIntelSettings(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("engine: load intel settings: %w", err)
	}
	freshDays := defaultFreshSinceDays
	if intelSettings != nil && intelSettings.FreshSinceDays > 0 {
		freshDays = intelSettings.FreshSinceDays
	}
	state := e.loadCVEWatchState(ctx, engagementID)
	sinceDays := computeWatchSinceDays(now, state.LastRunAt, freshDays)

	res, ferr := e.WatchIntel.CVEFresh(ctx, intel.FreshRequest{
		SinceDays:         sinceDays,
		MatchObservedTech: true,
		ObservedTech:      specs,
		Limit:             cveWatchFreshLimit,
	})
	if ferr != nil {
		redacted := redactWatchText(ferr.Error())
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = e.appendWatchEvent(ctx, EventCVEWatchFailed, engagementID, map[string]any{
			"engagement_id": engagementID,
			"status":        "failed",
			"since_days":    sinceDays,
			"error":         redacted,
		})
		if redacted == "" {
			redacted = "cve_fresh failed"
		}
		return fmt.Errorf("engine: cve watch: %s", redacted)
	}

	existing, err := e.existingWatchCVEIDs(ctx, engagementID)
	if err != nil {
		return err
	}
	latestRunID, err := e.latestEngagementRunID(ctx, engagementID)
	if err != nil {
		return err
	}

	matches := make([]WatchMatch, 0)
	for _, cand := range res.Candidates {
		cveID := strings.ToUpper(strings.TrimSpace(cand.CVEID))
		if cveID == "" {
			cveID = strings.ToUpper(strings.TrimSpace(cand.CVE.CVEID))
		}
		if cveID == "" || existing[cveID] {
			continue
		}
		existing[cveID] = true

		confidence := strings.TrimSpace(cand.Confidence)
		if confidence == "" {
			confidence = intel.ConfidenceLow
		}
		status := strings.TrimSpace(cand.Status)
		if status == "" {
			status = intel.CandidateStatus
		}
		matchedTech := append([]string{}, cand.MatchedTech...)
		if matchedTech == nil {
			matchedTech = []string{}
		}
		sources := append([]string{}, cand.Sources...)
		if sources == nil {
			sources = []string{}
		}
		citations := append([]intel.Citation{}, cand.Citations...)
		if citations == nil {
			citations = []intel.Citation{}
		}
		severity := strings.TrimSpace(cand.CVE.Severity)
		matchReason := truncateRunes(strings.TrimSpace(cand.MatchReason), maxEventTextRunes)

		itemID := uuid.NewString()
		itemContent := map[string]any{
			"cve_id":           cveID,
			"status":           status,
			"confidence":       confidence,
			"match_confidence": confidence,
			"match_reason":     matchReason,
			"kb_entry_id":      "",
			"source":           "cve_watch",
			"intel_sources":    sources,
			"matched_tech":     matchedTech,
			"severity":         severity,
			"cvss_score":       cand.CVE.CVSSScore,
			"cvss_vector":      cand.CVE.CVSSVector,
			"description":      truncateRunes(cand.CVE.Description, maxWatchDescriptionRunes),
			"published":        cand.CVE.Published,
			"updated":          cand.CVE.Updated,
			"sources":          sources,
			"citations":        citations,
			"license_note":     cand.CVE.LicenseNote,
			"candidate":        true,
			"auto_verified":    false,
			"verified":         false,
			"provenance": map[string]any{
				"source":        "cve_watch",
				"engagement_id": engagementID,
				"intel_sources": sources,
				"citations":     citations,
			},
		}
		contentJSON, jerr := json.Marshal(itemContent)
		if jerr != nil {
			return fmt.Errorf("engine: encode cve_watch case item: %w", jerr)
		}
		item := domain.CaseItem{
			ID:               itemID,
			RunID:            latestRunID,
			Kind:             domain.CaseHypothesis,
			Trust:            domain.CaseTrustDerived,
			Status:           domain.CaseStatusOpen,
			Title:            truncateRunes(fmt.Sprintf("CVE watch candidate %s (%s confidence)", cveID, confidence), 120),
			ContentJSON:      string(contentJSON),
			ProvenanceAgent:  "cve_watch",
			ProvenanceNode:   "",
			ProvenanceSource: "cve_watch",
			ArtifactRefsJSON: "[]",
			CreatedAt:        now,
			UpdatedAt:        now,
		}
		if err := e.Store.CreateCaseItem(ctx, item); err != nil {
			return fmt.Errorf("engine: create cve_watch case item: %w", err)
		}

		match := WatchMatch{
			EngagementID: engagementID,
			CVEID:        cveID,
			Confidence:   confidence,
			MatchReason:  matchReason,
			MatchedTech:  matchedTech,
			KBEntryID:    "",
			Severity:     severity,
			CVSSScore:    cand.CVE.CVSSScore,
			Sources:      sources,
			Status:       status,
			CaseItemID:   item.ID,
			Citations:    citations,
			Published:    cand.CVE.Published,
			Updated:      cand.CVE.Updated,
		}
		matchPayload := map[string]any{
			"engagement_id":    engagementID,
			"cve_id":           cveID,
			"status":           status,
			"confidence":       confidence,
			"match_confidence": confidence,
			"match_reason":     matchReason,
			"kb_entry_id":      "",
			"source":           "cve_watch",
			"intel_sources":    sources,
			"matched_tech":     matchedTech,
			"severity":         severity,
			"cvss_score":       cand.CVE.CVSSScore,
			"sources":          sources,
			"case_item_id":     item.ID,
			"candidate":        true,
			"verified":         false,
			"auto_verified":    false,
		}
		if err := e.appendWatchEvent(ctx, EventCVEWatchMatch, engagementID, matchPayload); err != nil {
			return err
		}
		matches = append(matches, match)
	}

	warnings := make([]string, 0, len(res.Warnings)+1)
	for _, w := range res.Warnings {
		if trimmed := redactWatchText(w); trimmed != "" {
			warnings = append(warnings, trimmed)
			if len(warnings) >= maxWatchWarnings {
				break
			}
		}
	}
	if len(matches) > 0 && e.NotifyCVEWatch != nil {
		if nerr := e.NotifyCVEWatch(ctx, engagementID, matches); nerr != nil {
			redacted := redactWatchText(nerr.Error())
			if redacted != "" {
				warnings = append(warnings, truncateRunes("notify failed: "+redacted, maxEventTextRunes))
			} else {
				warnings = append(warnings, "notify failed")
			}
			if err := e.appendWatchEvent(ctx, EventCVEWatchNotifyFailed, engagementID, map[string]any{
				"engagement_id": engagementID,
				"error":         redacted,
				"matches":       len(matches),
			}); err != nil {
				return err
			}
		}
	}

	sourcesQueried := append([]string{}, res.SourcesQueried...)
	if sourcesQueried == nil {
		sourcesQueried = []string{}
	}
	summary := map[string]any{
		"engagement_id":       engagementID,
		"status":              "completed",
		"scanned":             res.Total,
		"total":               res.Total,
		"matched":             len(res.Candidates),
		"new":                 len(matches),
		"new_matches":         len(matches),
		"since":               res.Since,
		"since_days":          sinceDays,
		"stale":               res.Stale,
		"sources_queried":     sourcesQueried,
		"observed_tech_count": len(specs),
		"warnings":            warnings,
	}
	if err := e.appendWatchEvent(ctx, EventCVEWatchRun, engagementID, summary); err != nil {
		return err
	}
	nextState := cveWatchState{
		LastRunAt:     now,
		LastSince:     res.Since,
		LastSinceDays: sinceDays,
	}
	if err := e.saveCVEWatchState(ctx, engagementID, nextState); err != nil {
		return err
	}
	return nil
}

// existingWatchCVEIDs collects CVE IDs already known for the engagement from
// prior cve_watch_match events and engagement case items so repeated watch
// runs never duplicate items or notifications.
func (e *Engine) existingWatchCVEIDs(ctx context.Context, engagementID string) (map[string]bool, error) {
	out := map[string]bool{}
	events, err := e.Store.ListEventsByKindAndActor(ctx, EventCVEWatchMatch, engagementID)
	if err != nil {
		return nil, fmt.Errorf("engine: list cve_watch match events: %w", err)
	}
	for _, ev := range events {
		var p struct {
			CVEID string `json:"cve_id"`
		}
		if json.Unmarshal([]byte(ev.PayloadJSON), &p) == nil {
			if id := strings.ToUpper(strings.TrimSpace(p.CVEID)); id != "" {
				out[id] = true
			}
		}
	}
	items, err := e.Store.ListCaseItemsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("engine: list engagement case items: %w", err)
	}
	for _, item := range items {
		var p struct {
			CVEID string `json:"cve_id"`
		}
		if json.Unmarshal([]byte(item.ContentJSON), &p) == nil {
			if id := strings.ToUpper(strings.TrimSpace(p.CVEID)); id != "" {
				out[id] = true
			}
		}
	}
	return out, nil
}

func (e *Engine) latestEngagementRunID(ctx context.Context, engagementID string) (string, error) {
	runs, err := e.Store.ListRunsByEngagement(ctx, engagementID)
	if err != nil {
		return "", fmt.Errorf("engine: list engagement runs: %w", err)
	}
	if len(runs) == 0 {
		return "", nil
	}
	latest := runs[0]
	for _, r := range runs[1:] {
		if r.CreatedAt.After(latest.CreatedAt) || (r.CreatedAt.Equal(latest.CreatedAt) && r.ID > latest.ID) {
			latest = r
		}
	}
	return latest.ID, nil
}

func isTechContainerKey(k string) bool {
	switch k {
	case "technologies", "observed_tech", "observed_technologies", "tech", "tech_stack",
		"technology", "technology_stack", "fingerprints":
		return true
	}
	return false
}

func techAddFunc(specs *[]intel.TechSpec, seen map[string]bool) func(intel.TechSpec) {
	return func(spec intel.TechSpec) {
		spec.Name = strings.TrimSpace(spec.Name)
		spec.Vendor = strings.TrimSpace(spec.Vendor)
		spec.Version = strings.TrimSpace(spec.Version)
		if spec.Name == "" {
			return
		}
		key := strings.ToLower(spec.Name) + "\x00" + strings.ToLower(spec.Vendor) + "\x00" + strings.ToLower(spec.Version)
		if seen[key] {
			return
		}
		seen[key] = true
		*specs = append(*specs, spec)
	}
}

func extractTechFromMap(m map[string]any, add func(intel.TechSpec)) bool {
	lower := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			lower[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(s)
		}
	}
	pick := func(keys ...string) string {
		for _, k := range keys {
			if v := lower[k]; v != "" {
				return v
			}
		}
		return ""
	}
	name := pick("name", "product", "technology", "tech", "software", "component")
	if name == "" {
		return false
	}
	add(intel.TechSpec{
		Name:    name,
		Vendor:  pick("vendor", "manufacturer", "publisher", "org"),
		Version: pick("version", "observed_version", "v"),
	})
	return true
}

func extractTechValue(v any, add func(intel.TechSpec), depth int) {
	if depth > 10 {
		return
	}
	switch tv := v.(type) {
	case string:
		add(intel.TechSpec{Name: tv})
	case []any:
		for _, el := range tv {
			extractTechValue(el, add, depth+1)
		}
	case map[string]any:
		if extractTechFromMap(tv, add) {
			return
		}
		// Handle a map keyed by technology name: {"apache": {"version":"2.4.49"}}.
		handled := false
		for k, val := range tv {
			sub, ok := val.(map[string]any)
			if !ok {
				continue
			}
			lower := make(map[string]string, len(sub))
			for sk, sv := range sub {
				if s, ok := sv.(string); ok {
					lower[strings.ToLower(strings.TrimSpace(sk))] = strings.TrimSpace(s)
				}
			}
			version := lower["version"]
			if version == "" {
				version = lower["observed_version"]
			}
			vendor := lower["vendor"]
			if version != "" || vendor != "" {
				add(intel.TechSpec{Name: k, Vendor: vendor, Version: version})
				handled = true
			}
		}
		if handled {
			return
		}
		walkTechNode(tv, add, depth+1)
	}
}

func walkTechNode(node any, add func(intel.TechSpec), depth int) {
	if depth > 10 {
		return
	}
	switch v := node.(type) {
	case map[string]any:
		for k, val := range v {
			lk := strings.ToLower(strings.TrimSpace(k))
			if isTechContainerKey(lk) {
				extractTechValue(val, add, depth+1)
				continue
			}
			switch val.(type) {
			case map[string]any, []any:
				walkTechNode(val, add, depth+1)
			}
		}
	case []any:
		for _, item := range v {
			walkTechNode(item, add, depth+1)
		}
	}
}

func extractStructuredTech(raw []byte, add func(intel.TechSpec)) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' && raw[0] != '[' {
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return
	}
	walkTechNode(root, add, 0)
}

func isReconEventKind(kind string) bool {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" || strings.HasPrefix(kind, "cve_watch") {
		return false
	}
	for _, marker := range []string{"recon", "topology", "asset", "technology", "tech", "observation", "fingerprint", "inventory", "scan"} {
		if strings.Contains(kind, marker) {
			return true
		}
	}
	return false
}

func (e *Engine) gatherObservedTech(ctx context.Context, engagementID string) ([]intel.TechSpec, error) {
	specs := []intel.TechSpec{}
	seen := map[string]bool{}
	add := techAddFunc(&specs, seen)

	items, err := e.Store.ListCaseItemsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("engine: list engagement case items: %w", err)
	}
	for _, item := range items {
		extractStructuredTech([]byte(item.ContentJSON), add)
	}

	runs, err := e.Store.ListRunsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("engine: list engagement runs: %w", err)
	}
	if len(runs) > maxWatchRunsScanned {
		runs = runs[len(runs)-maxWatchRunsScanned:]
	}
	for _, run := range runs {
		events, lerr := e.Store.ListEvents(ctx, &run.ID, 0, maxWatchEventsPerRunScanned)
		if lerr != nil {
			return nil, fmt.Errorf("engine: list engagement run events: %w", lerr)
		}
		for _, ev := range events {
			if !isReconEventKind(ev.Kind) {
				continue
			}
			extractStructuredTech([]byte(ev.PayloadJSON), add)
		}
	}

	sort.SliceStable(specs, func(i, j int) bool {
		ni, nj := strings.ToLower(specs[i].Name), strings.ToLower(specs[j].Name)
		if ni != nj {
			return ni < nj
		}
		vi, vj := strings.ToLower(specs[i].Vendor), strings.ToLower(specs[j].Vendor)
		if vi != vj {
			return vi < vj
		}
		return strings.ToLower(specs[i].Version) < strings.ToLower(specs[j].Version)
	})
	if len(specs) > maxObservedTechSpecs {
		specs = specs[:maxObservedTechSpecs]
	}
	return specs, nil
}

func (e *Engine) activeCVEWatchJobID(ctx context.Context, engagementID string) (string, error) {
	jobs, err := e.Store.ListActiveJobsByKind(ctx, JobKindCVEWatch)
	if err != nil {
		return "", fmt.Errorf("engine: list active cve_watch jobs: %w", err)
	}
	for _, job := range jobs {
		var p CVEWatchJobPayload
		if err := json.Unmarshal(job.Payload, &p); err != nil {
			continue
		}
		if strings.TrimSpace(p.EngagementID) == engagementID {
			return job.ID, nil
		}
	}
	return "", nil
}

func (e *Engine) enqueueCVEWatch(ctx context.Context, engagementID string) (string, bool, error) {
	if e == nil || e.Store == nil {
		return "", false, errors.New("engine: store is not configured")
	}
	if e.Queue == nil {
		return "", false, errors.New("engine: queue is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return "", false, errors.New("engine: engagement_id is required")
	}
	if _, err := e.Store.GetEngagement(ctx, engagementID); err != nil {
		return "", false, err
	}
	if existingID, err := e.activeCVEWatchJobID(ctx, engagementID); err != nil {
		return "", false, err
	} else if existingID != "" {
		return existingID, false, nil
	}
	payload, err := json.Marshal(CVEWatchJobPayload{EngagementID: engagementID})
	if err != nil {
		return "", false, fmt.Errorf("engine: encode cve_watch job payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindCVEWatch, payload, e.now())
	if err != nil {
		return "", false, fmt.Errorf("engine: enqueue cve_watch job: %w", err)
	}
	return id, true, nil
}

// EnqueueCVEWatch enqueues a cve_watch job for engagementID idempotently: if a
// queued or leased cve_watch job already targets the same engagement its ID is
// returned without enqueueing a duplicate. This is also the manual trigger
// used by the API.
func (e *Engine) EnqueueCVEWatch(ctx context.Context, engagementID string) (string, error) {
	id, _, err := e.enqueueCVEWatch(ctx, engagementID)
	return id, err
}

// ScheduleCVEWatch is an idempotent manual alias for EnqueueCVEWatch.
func (e *Engine) ScheduleCVEWatch(ctx context.Context, engagementID string) (string, error) {
	return e.EnqueueCVEWatch(ctx, engagementID)
}

// ScheduleCVEWatches scans engagements and enqueues cve_watch jobs for those
// that are authorized, have CVEWatchEnabled policy, and whose last successful
// watch cursor is older than the configured watch_interval_hours (default 24).
// Active queued/leased cve_watch jobs are never duplicated. It returns the
// number of newly enqueued jobs.
func (e *Engine) ScheduleCVEWatches(ctx context.Context) (int, error) {
	if e == nil || e.Store == nil {
		return 0, errors.New("engine: store is not configured")
	}
	if e.Queue == nil {
		return 0, errors.New("engine: queue is not configured")
	}
	now := e.now()
	engagements, err := e.Store.ListEngagements(ctx)
	if err != nil {
		return 0, fmt.Errorf("engine: list engagements for cve watch: %w", err)
	}
	intervalHours := defaultWatchIntervalHours
	settings, err := e.Store.GetIntelSettings(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return 0, fmt.Errorf("engine: load intel settings: %w", err)
	}
	if settings != nil && settings.WatchIntervalHours > 0 {
		intervalHours = settings.WatchIntervalHours
	}
	interval := time.Duration(intervalHours) * time.Hour
	enqueued := 0
	for _, eng := range engagements {
		if err := ctx.Err(); err != nil {
			return enqueued, err
		}
		if !eng.Authorized(now) {
			continue
		}
		policy, perr := e.loadPolicy(ctx, eng.ID)
		if perr != nil {
			return enqueued, perr
		}
		if !policy.CVEWatchEnabled {
			continue
		}
		state := e.loadCVEWatchState(ctx, eng.ID)
		if !state.LastRunAt.IsZero() && now.Before(state.LastRunAt.Add(interval)) {
			continue
		}
		_, created, qerr := e.enqueueCVEWatch(ctx, eng.ID)
		if qerr != nil {
			return enqueued, qerr
		}
		if created {
			enqueued++
		}
	}
	return enqueued, nil
}

// RunCVEWatchScheduler runs ScheduleCVEWatches immediately and then every
// interval until ctx is cancelled. Non-positive intervals disable scheduling.
func (e *Engine) RunCVEWatchScheduler(ctx context.Context, interval time.Duration, logger *slog.Logger) {
	if interval <= 0 || e == nil {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	tick := func() {
		if ctx.Err() != nil {
			return
		}
		n, err := e.ScheduleCVEWatches(ctx)
		if err != nil {
			if ctx.Err() == nil {
				logger.Warn("cve watch scheduler tick failed", "error", err)
			}
			return
		}
		if n > 0 {
			logger.Info("cve watch jobs enqueued", "count", n)
		}
	}
	tick()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick()
		}
	}
}
