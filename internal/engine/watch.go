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
	// EventObservedTech is emitted by real recon/analysis flows (worker
	// observed_tech report field and tech_to_cve/cve_fresh tool calls) so the
	// CVE watch can consume structured observed technology data instead of
	// parsing free text.
	EventObservedTech = "observed_tech"
)

const (
	cveWatchStateKeyPrefix      = "cve_watch_state:"
	defaultFreshSinceDays       = 7
	defaultWatchIntervalHours   = 24
	cveWatchMaxSinceDays        = 30
	cveWatchFreshLimit          = 50
	maxObservedTechSpecs        = 20
	maxCollectedTechSpecs       = 256
	maxWatchDescriptionRunes    = 2000
	maxWatchWarnings            = 20
	maxWatchRunsScanned         = 20
	maxWatchEventsPerRunScanned = 200
	maxWatchCaseItemsScanned    = 500
	maxWatchSnapshotsPerRun     = 3
	maxWatchInvocationsPerRun   = 200
	maxWatchJSONBytes           = 1 << 20
	maxWatchSnapshotJSONBytes   = 4 << 20
	maxWatchTechFieldRunes      = 256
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
	// LastRunAt is the last fresh successful watch completion and is used as
	// the CVEFresh since_days cursor. It is never advanced by stale results,
	// skips or failures.
	LastRunAt time.Time `json:"last_run_at,omitempty"`
	// LastAttemptAt/NextDueAt track every attempt (fresh, stale, skipped or
	// failed) separately so the scheduler honors watch_interval_hours even for
	// engagements that skip or fail.
	LastAttemptAt time.Time `json:"last_attempt_at,omitempty"`
	NextDueAt     time.Time `json:"next_due_at,omitempty"`
	LastStatus    string    `json:"last_status,omitempty"`
	Failures      int       `json:"consecutive_failures,omitempty"`
	LastSince     string    `json:"last_since,omitempty"`
	LastSinceDays int       `json:"last_since_days,omitempty"`
}

type redactedWatchError struct {
	msg   string
	cause error
}

func (e *redactedWatchError) Error() string {
	if e == nil {
		return ""
	}
	return e.msg
}

func (e *redactedWatchError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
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
		return maxDays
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

func (e *Engine) recordCVEWatchAttempt(ctx context.Context, engagementID string, state cveWatchState, now time.Time, interval time.Duration, status string, failed bool) error {
	if interval <= 0 {
		interval = time.Duration(defaultWatchIntervalHours) * time.Hour
	}
	state.LastAttemptAt = now
	state.NextDueAt = now.Add(interval)
	state.LastStatus = status
	if failed {
		state.Failures++
	} else {
		state.Failures = 0
	}
	return e.saveCVEWatchState(ctx, engagementID, state)
}

func (e *Engine) cveWatchSettings(ctx context.Context) (freshDays, intervalHours int, err error) {
	freshDays = defaultFreshSinceDays
	intervalHours = defaultWatchIntervalHours
	settings, err := e.Store.GetIntelSettings(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return 0, 0, fmt.Errorf("engine: load intel settings: %w", err)
	}
	if settings != nil {
		if settings.FreshSinceDays > 0 {
			freshDays = settings.FreshSinceDays
		}
		if settings.WatchIntervalHours > 0 {
			intervalHours = settings.WatchIntervalHours
		}
	}
	return freshDays, intervalHours, nil
}

func (e *Engine) acquireActiveWatch(engagementID string) bool {
	e.activeWatchMu.Lock()
	defer e.activeWatchMu.Unlock()
	if e.activeWatches == nil {
		e.activeWatches = map[string]struct{}{}
	}
	if _, ok := e.activeWatches[engagementID]; ok {
		return false
	}
	e.activeWatches[engagementID] = struct{}{}
	return true
}

func (e *Engine) releaseActiveWatch(engagementID string) {
	e.activeWatchMu.Lock()
	defer e.activeWatchMu.Unlock()
	delete(e.activeWatches, engagementID)
}

// ExecuteCVEWatch runs one CVE watch pass for engagementID. It skips (returning
// nil and recording a cve_watch_skipped event) when the engagement is not
// authorized, its policy has CVEWatchEnabled=false, or no observed technology
// is available. A missing WatchIntel configuration or a CVEFresh failure
// returns an error so the queue job fails and can be retried; the successful
// cursor is only advanced after a fresh (non-stale) successful pass. Every
// attempt still records LastAttemptAt/NextDueAt so the scheduler respects
// watch_interval_hours for skips, stale results and failures.
func (e *Engine) ExecuteCVEWatch(ctx context.Context, engagementID string) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return errors.New("engine: engagement_id is required")
	}
	if _, err := e.Store.GetEngagement(ctx, engagementID); err != nil {
		return err
	}
	if !e.acquireActiveWatch(engagementID) {
		return ErrCVEWatchBusy
	}
	defer e.releaseActiveWatch(engagementID)

	policy, err := e.loadPolicy(ctx, engagementID)
	if err != nil {
		return err
	}
	now := e.now()
	freshDays, intervalHours, err := e.cveWatchSettings(ctx)
	if err != nil {
		return err
	}
	interval := time.Duration(intervalHours) * time.Hour
	state := e.loadCVEWatchState(ctx, engagementID)
	skip := func(reason string, details map[string]any) error {
		if err := e.skipCVEWatch(ctx, engagementID, reason, details); err != nil {
			return err
		}
		return e.recordCVEWatchAttempt(ctx, engagementID, state, now, interval, "skipped:"+reason, false)
	}
	if !policy.CVEWatchEnabled {
		return skip("policy_disabled", nil)
	}
	eng, err := e.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return err
	}
	if !eng.Authorized(now) {
		return skip("engagement_not_authorized", map[string]any{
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
		return skip("no_observed_tech", nil)
	}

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
		watchErr := fmt.Errorf("engine: cve watch: %w", &redactedWatchError{
			msg:   redacted,
			cause: ferr,
		})
		if serr := e.recordCVEWatchAttempt(ctx, engagementID, state, now, interval, "failed", true); serr != nil {
			return errors.Join(watchErr, serr)
		}
		return watchErr
	}

	// Dedupe state is loaded inside this engagement's exclusive in-process
	// watch guard immediately before any case item/event is created, so a
	// racing duplicate job or reclaimed lease cannot duplicate matches.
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
		matchedTech := redactWatchStrings(cand.MatchedTech)
		sources := redactWatchStrings(cand.Sources)
		citations := redactWatchCitations(cand.Citations)
		severity := redactWatchText(cand.CVE.Severity)
		matchReason := redactWatchText(cand.MatchReason)
		description := truncateRunes(redactWatchText(cand.CVE.Description), maxWatchDescriptionRunes)
		licenseNote := truncateRunes(redactWatchText(cand.CVE.LicenseNote), maxWatchTechFieldRunes)
		cvssVector := truncateRunes(redactWatchText(cand.CVE.CVSSVector), maxWatchTechFieldRunes)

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
			"cvss_vector":      cvssVector,
			"description":      description,
			"published":        cand.CVE.Published,
			"updated":          cand.CVE.Updated,
			"sources":          sources,
			"citations":        citations,
			"license_note":     licenseNote,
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
		// Watch items attach to the latest engagement run when one exists;
		// if the engagement has no runs yet the run_id is left empty (the
		// schema allows this without a FK, but per-run case item listings will
		// not include it; the match event still records it for the engagement).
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

	sourcesQueried := redactWatchStrings(res.SourcesQueried)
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
		"cursor_advanced":     !res.Stale,
		"sources_queried":     sourcesQueried,
		"observed_tech_count": len(specs),
		"warnings":            warnings,
	}
	if err := e.appendWatchEvent(ctx, EventCVEWatchRun, engagementID, summary); err != nil {
		return err
	}
	nextState := state
	nextState.LastAttemptAt = now
	nextState.NextDueAt = now.Add(interval)
	nextState.Failures = 0
	if res.Stale {
		// Stale results are processed (candidates still stored), but the
		// successful cursor is retained so the next fresh run re-covers the
		// gap instead of permanently skipping CVEs updated during staleness.
		nextState.LastStatus = "stale"
	} else {
		nextState.LastStatus = "completed"
		nextState.LastRunAt = now
		nextState.LastSince = res.Since
		nextState.LastSinceDays = sinceDays
	}
	if err := e.saveCVEWatchState(ctx, engagementID, nextState); err != nil {
		return err
	}
	return nil
}

func redactWatchStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if r := redactWatchText(s); r != "" {
			out = append(out, r)
		}
	}
	return out
}

func redactWatchCitations(in []intel.Citation) []intel.Citation {
	out := make([]intel.Citation, 0, len(in))
	for _, c := range in {
		c.Source = redactWatchText(c.Source)
		c.URL = redactWatchText(c.URL)
		c.RefID = redactWatchText(c.RefID)
		c.LicenseNote = redactWatchText(c.LicenseNote)
		out = append(out, c)
	}
	return out
}

// sanitizeObservedTech trims, redacts and caps structured observed tech specs.
func sanitizeObservedTech(in []intel.TechSpec) []intel.TechSpec {
	out := []intel.TechSpec{}
	seen := map[string]bool{}
	add := techAddFunc(&out, seen)
	for _, spec := range in {
		add(spec)
	}
	return out
}

func (e *Engine) appendObservedTechFromInternalTool(ctx context.Context, runID, nodeID, toolName, canonicalArgs string) error {
	if toolName != inteltools.ToolTechToCVE && toolName != inteltools.ToolCVEFresh {
		return nil
	}
	var args struct {
		Technologies []intel.TechSpec `json:"technologies"`
		ObservedTech []intel.TechSpec `json:"observed_tech"`
	}
	if err := json.Unmarshal([]byte(canonicalArgs), &args); err != nil {
		return nil
	}
	specs := append(append([]intel.TechSpec{}, args.Technologies...), args.ObservedTech...)
	specs = sanitizeObservedTech(specs)
	if len(specs) == 0 {
		return nil
	}
	return e.appendEvent(ctx, &runID, nodeID, EventObservedTech, domain.EventActorSystem, "", map[string]any{
		"node_id":       nodeID,
		"tool_name":     toolName,
		"observed_tech": specs,
	})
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

func normalizeTechKey(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	k = strings.ReplaceAll(k, "_", "")
	k = strings.ReplaceAll(k, "-", "")
	return k
}

func isTechContainerKey(normalizedKey string) bool {
	switch normalizedKey {
	case "technologies", "observedtech", "observedtechnologies", "tech", "techstack",
		"technology", "technologystack", "fingerprints", "fingerprint",
		"components", "libraries":
		return true
	}
	return false
}

func isGenericTechContainerKey(normalizedKey string) bool {
	switch normalizedKey {
	case "services", "assets", "topology", "nodes", "hosts", "endpoints", "inventory":
		return true
	}
	return false
}

func isJSONPayloadKey(normalizedKey string) bool {
	switch normalizedKey {
	case "outputjson", "inputjson", "contentjson", "payloadjson", "argsjson":
		return true
	}
	return false
}

func techAddFunc(specs *[]intel.TechSpec, seen map[string]bool) func(intel.TechSpec) {
	return func(spec intel.TechSpec) {
		if len(*specs) >= maxCollectedTechSpecs {
			return
		}
		name := truncateRunes(redactWatchText(spec.Name), maxWatchTechFieldRunes)
		vendor := truncateRunes(redactWatchText(spec.Vendor), maxWatchTechFieldRunes)
		version := truncateRunes(redactWatchText(spec.Version), maxWatchTechFieldRunes)
		if name == "" {
			return
		}
		spec.Name = name
		spec.Vendor = vendor
		spec.Version = version
		key := strings.ToLower(spec.Name) + "\x00" + strings.ToLower(spec.Vendor) + "\x00" + strings.ToLower(spec.Version)
		if seen[key] {
			return
		}
		seen[key] = true
		*specs = append(*specs, spec)
	}
}

func stringField(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if v, ok := m[normalizeTechKey(key)]; ok {
			if s, ok := v.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func normalizedStringMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[normalizeTechKey(k)] = v
	}
	return out
}

func extractTechFromMap(m map[string]any, add func(intel.TechSpec), allowName bool) bool {
	norm := normalizedStringMap(m)
	pick := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := norm[normalizeTechKey(k)]; ok {
				if s, ok := v.(string); ok {
					if trimmed := strings.TrimSpace(s); trimmed != "" {
						return trimmed
					}
				}
			}
		}
		return ""
	}
	nameKeys := []string{"product", "technology", "tech", "software", "component", "library", "framework"}
	if allowName {
		nameKeys = append([]string{"name"}, nameKeys...)
	}
	name := pick(nameKeys...)
	if name == "" {
		return false
	}
	add(intel.TechSpec{
		Name:    name,
		Vendor:  pick("vendor", "manufacturer", "publisher", "org", "organization", "company"),
		Version: pick("version", "observed_version", "product_version", "v"),
	})
	return true
}

func extractTechValue(v any, add func(intel.TechSpec), depth int, allowName bool) {
	if depth > 10 {
		return
	}
	switch tv := v.(type) {
	case string:
		if allowName {
			add(intel.TechSpec{Name: tv})
		}
	case []any:
		for _, el := range tv {
			extractTechValue(el, add, depth+1, allowName)
		}
	case map[string]any:
		if extractTechFromMap(tv, add, allowName) {
			if !allowName {
				walkTechNode(tv, add, depth+1)
			}
			return
		}
		if allowName {
			// Handle a map keyed by technology name: {"apache": {"version":"2.4.49"}}.
			handled := false
			for k, val := range tv {
				sub, ok := val.(map[string]any)
				if !ok {
					continue
				}
				version := stringField(sub, "version", "observed_version", "v")
				vendor := stringField(sub, "vendor", "manufacturer", "publisher")
				if version != "" || vendor != "" {
					add(intel.TechSpec{Name: k, Vendor: vendor, Version: version})
					handled = true
				}
			}
			if handled {
				return
			}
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
		// Explicit technology fields on a service/asset/root object.
		extractTechFromMap(v, add, false)
		for k, val := range v {
			nk := normalizeTechKey(k)
			if isTechContainerKey(nk) {
				extractTechValue(val, add, depth+1, true)
				continue
			}
			if isGenericTechContainerKey(nk) {
				extractTechValue(val, add, depth+1, false)
				continue
			}
			if isJSONPayloadKey(nk) {
				if s, ok := val.(string); ok {
					extractStructuredTechLimited([]byte(s), maxWatchJSONBytes, add)
				}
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

func extractStructuredTechLimited(raw []byte, maxBytes int, add func(intel.TechSpec)) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > maxBytes || raw[0] != '{' && raw[0] != '[' {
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

func extractStructuredTech(raw []byte, add func(intel.TechSpec)) {
	extractStructuredTechLimited(raw, maxWatchJSONBytes, add)
}

func isCVEInternalEvent(kind string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(kind)), "cve_watch")
}

func isReportCaseItemContent(contentJSON string) bool {
	var header struct {
		ReportKind string `json:"report_kind"`
	}
	if err := json.Unmarshal([]byte(contentJSON), &header); err != nil {
		return false
	}
	return header.ReportKind == "report"
}

func (e *Engine) gatherObservedTech(ctx context.Context, engagementID string) ([]intel.TechSpec, error) {
	specs := []intel.TechSpec{}
	seen := map[string]bool{}
	add := techAddFunc(&specs, seen)

	items, err := e.Store.ListCaseItemsByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("engine: list engagement case items: %w", err)
	}
	if len(items) > maxWatchCaseItemsScanned {
		items = items[len(items)-maxWatchCaseItemsScanned:]
	}
	for _, item := range items {
		if item.ProvenanceSource == "cve_watch" {
			continue
		}
		if isReportCaseItemContent(item.ContentJSON) {
			// Report case items are derived artifacts containing the report
			// model; they are not independent observed-tech evidence.
			continue
		}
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
		events, lerr := e.Store.ListRecentEvents(ctx, &run.ID, maxWatchEventsPerRunScanned)
		if lerr != nil {
			return nil, fmt.Errorf("engine: list recent engagement run events: %w", lerr)
		}
		for _, ev := range events {
			if isCVEInternalEvent(ev.Kind) {
				continue
			}
			extractStructuredTech([]byte(ev.PayloadJSON), add)
		}

		snaps, serr := e.Store.ListGraphSnapshotsByRun(ctx, run.ID)
		if serr != nil {
			return nil, fmt.Errorf("engine: list run graph snapshots: %w", serr)
		}
		if len(snaps) > maxWatchSnapshotsPerRun {
			snaps = snaps[len(snaps)-maxWatchSnapshotsPerRun:]
		}
		for _, snap := range snaps {
			extractStructuredTechLimited([]byte(snap.NodesJSON), maxWatchSnapshotJSONBytes, add)
		}

		invs, ierr := e.Store.ListToolInvocationsByRun(ctx, run.ID)
		if ierr != nil {
			return nil, fmt.Errorf("engine: list run tool invocations: %w", ierr)
		}
		if len(invs) > maxWatchInvocationsPerRun {
			invs = invs[len(invs)-maxWatchInvocationsPerRun:]
		}
		for _, inv := range invs {
			if inv.Status != domain.InvocationDone {
				continue
			}
			if inv.ToolName != inteltools.ToolTechToCVE && inv.ToolName != inteltools.ToolCVEFresh {
				continue
			}
			extractStructuredTech([]byte(inv.ArgsJSON), add)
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

type watchAtomicEnqueuer interface {
	EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error)
}

func sameCVEWatchEngagement(engagementID string) func([]byte) bool {
	return func(raw []byte) bool {
		var p CVEWatchJobPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return false
		}
		return strings.TrimSpace(p.EngagementID) == engagementID
	}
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
	payload, err := json.Marshal(CVEWatchJobPayload{EngagementID: engagementID})
	if err != nil {
		return "", false, fmt.Errorf("engine: encode cve_watch job payload: %w", err)
	}
	same := sameCVEWatchEngagement(engagementID)

	e.watchEnqueueMu.Lock()
	defer e.watchEnqueueMu.Unlock()
	if atomicQ, ok := e.Queue.(watchAtomicEnqueuer); ok {
		id, created, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindCVEWatch, payload, e.now(), same)
		if qerr != nil {
			return "", false, fmt.Errorf("engine: enqueue cve_watch job: %w", qerr)
		}
		return id, created, nil
	}
	if existingID, err := e.activeCVEWatchJobID(ctx, engagementID); err != nil {
		return "", false, err
	} else if existingID != "" {
		return existingID, false, nil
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
// that are authorized, have CVEWatchEnabled policy, and whose last attempt
// (success, stale, skip or failure) is at least watch_interval_hours ago
// (default 24). Active queued/leased cve_watch jobs are never duplicated. It
// returns the number of newly enqueued jobs; per-engagement errors are joined
// after scanning the remaining engagements.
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
	_, intervalHours, err := e.cveWatchSettings(ctx)
	if err != nil {
		return 0, err
	}
	interval := time.Duration(intervalHours) * time.Hour
	enqueued := 0
	var errs []error
	for _, eng := range engagements {
		if err := ctx.Err(); err != nil {
			return enqueued, err
		}
		if !eng.Authorized(now) {
			continue
		}
		policy, perr := e.loadPolicy(ctx, eng.ID)
		if perr != nil {
			errs = append(errs, fmt.Errorf("engagement %s: %w", eng.ID, perr))
			continue
		}
		if !policy.CVEWatchEnabled {
			continue
		}
		state := e.loadCVEWatchState(ctx, eng.ID)
		last := state.LastAttemptAt
		if state.LastRunAt.After(last) {
			last = state.LastRunAt
		}
		if !last.IsZero() && now.Before(last.Add(interval)) {
			continue
		}
		_, created, qerr := e.enqueueCVEWatch(ctx, eng.ID)
		if qerr != nil {
			errs = append(errs, fmt.Errorf("engagement %s: %w", eng.ID, qerr))
			continue
		}
		if created {
			enqueued++
		}
	}
	return enqueued, errors.Join(errs...)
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
