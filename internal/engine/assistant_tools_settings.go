package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"rtresearch/internal/agents"
	"rtresearch/internal/domain"
	"rtresearch/internal/store"
)

const (
	assistantLogTailBytes  = 256 << 10
	assistantLogLineBytes  = 32 << 10
	assistantLogRawBytes   = 4 << 10
	assistantLogMaxEntries = 100
)

var (
	assistantLogFilePattern = regexp.MustCompile(`^(rtd|rtw)\.jsonl(\.[1-9])?$`)
	// errAssistantLogPolicy marks rejected file-name/path/symlink selections.
	// OS failures (permission, I/O) are reported as unavailable, not invalid.
	errAssistantLogPolicy = errors.New("invalid log file")
)

func (t *assistantTools) kbSearch(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		Query     *string  `json:"query"`
		CVEID     *string  `json:"cve_id"`
		Vendor    *string  `json:"vendor"`
		Product   *string  `json:"product"`
		VulnClass *string  `json:"vuln_class"`
		CVSSMin   *float64 `json:"cvss_min"`
		EPSSMin   *float64 `json:"epss_min"`
		KEVOnly   *bool    `json:"kev_only"`
		HasPOC    *bool    `json:"has_poc"`
		Status    *string  `json:"status"`
		Limit     *int     `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 20)
	if err != nil {
		return t.readError("invalid_argument")
	}
	query, cveID, vendor, product, vulnClass := "", "", "", "", ""
	if args.Query != nil {
		query = strings.TrimSpace(*args.Query)
		if query == "" || len(query) > 200 {
			return t.readError("invalid_argument")
		}
	}
	if args.CVEID != nil {
		cveID = strings.TrimSpace(*args.CVEID)
		if !validID(cveID) {
			return t.readError("invalid_argument")
		}
	}
	if args.Vendor != nil {
		vendor = strings.TrimSpace(*args.Vendor)
		if len(vendor) > 128 {
			return t.readError("invalid_argument")
		}
	}
	if args.Product != nil {
		product = strings.TrimSpace(*args.Product)
		if len(product) > 128 {
			return t.readError("invalid_argument")
		}
	}
	if args.VulnClass != nil {
		vulnClass = strings.TrimSpace(*args.VulnClass)
		if len(vulnClass) > 128 {
			return t.readError("invalid_argument")
		}
	}
	status := ""
	if args.Status != nil {
		status = strings.TrimSpace(*args.Status)
		if !domain.KBStatus(status).Valid() {
			return t.readError("invalid_argument")
		}
	}
	if args.CVSSMin != nil && (*args.CVSSMin < 0 || *args.CVSSMin > 10) {
		return t.readError("invalid_argument")
	}
	if args.EPSSMin != nil && (*args.EPSSMin < 0 || *args.EPSSMin > 1) {
		return t.readError("invalid_argument")
	}
	hasStructural := cveID != "" || vendor != "" || product != "" || vulnClass != "" ||
		(args.CVSSMin != nil && *args.CVSSMin > 0) ||
		(args.EPSSMin != nil && *args.EPSSMin > 0) ||
		(args.KEVOnly != nil && *args.KEVOnly) ||
		(args.HasPOC != nil && *args.HasPOC) || status != ""
	if query == "" && !hasStructural {
		return t.readError("invalid_argument")
	}

	matches := func(cve domain.KBCVE, products []domain.KBProduct) bool {
		if vendor != "" {
			ok := false
			for _, p := range products {
				if strings.Contains(strings.ToLower(p.Vendor), strings.ToLower(vendor)) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
		if product != "" {
			ok := false
			for _, p := range products {
				if strings.Contains(strings.ToLower(p.Product), strings.ToLower(product)) {
					ok = true
					break
				}
			}
			if !ok {
				return false
			}
		}
		if vulnClass != "" && !strings.EqualFold(strings.TrimSpace(cve.VulnClass), vulnClass) {
			return false
		}
		if args.CVSSMin != nil && cve.CVSSScore < *args.CVSSMin {
			return false
		}
		if args.EPSSMin != nil && cve.EPSSScore < *args.EPSSMin {
			return false
		}
		if args.KEVOnly != nil && *args.KEVOnly && !cve.CISAKEV {
			return false
		}
		if args.HasPOC != nil && *args.HasPOC && !cve.HasPOC {
			return false
		}
		if status != "" && string(cve.Status) != status {
			return false
		}
		return true
	}
	hit := func(cve domain.KBCVE) map[string]any {
		return map[string]any{
			"cve_id": cve.CVEID, "title": cve.Title, "severity": cve.Severity,
			"cvss_score": cve.CVSSScore, "epss_score": cve.EPSSScore, "cisa_kev": cve.CISAKEV,
			"status": cve.Status, "vuln_class": cve.VulnClass, "confidence": cve.Confidence,
			"has_poc": cve.HasPOC, "has_writeup": cve.HasWriteup,
			"tags": decodeStringList(cve.TagsJSON), "updated_at": cve.UpdatedAt.UTC(),
		}
	}
	if cveID != "" {
		cve, gerr := t.engine.Store.GetKBCVE(ctx, cveID)
		if errors.Is(gerr, store.ErrNotFound) {
			return t.readList([]any{}, nil)
		}
		if gerr != nil {
			return t.storeError(gerr)
		}
		products, perr := t.engine.Store.ListKBProducts(ctx, cve.CVEID)
		if perr != nil {
			return t.storeError(perr)
		}
		data := []any{}
		if matches(*cve, products) {
			data = append(data, hit(*cve))
		}
		return t.readList(data, nil)
	}
	result, serr := t.engine.Store.SearchKB(ctx, store.SearchQuery{
		Query: query, Vendor: vendor, Product: product,
		CVSSMin: floatValue(args.CVSSMin), EPSSMin: floatValue(args.EPSSMin),
		KEVOnly: boolValue(args.KEVOnly), HasPOC: boolValue(args.HasPOC),
		Status: domain.KBStatus(status), Limit: 100, Now: t.now(),
	})
	if serr != nil {
		return t.storeError(serr)
	}
	data := make([]any, 0, min(limit, len(result.Items)))
	for _, item := range result.Items {
		if vulnClass != "" && !strings.EqualFold(strings.TrimSpace(item.CVE.VulnClass), vulnClass) {
			continue
		}
		if len(data) >= limit {
			break
		}
		data = append(data, hit(item.CVE))
	}
	return t.readList(data, nil)
}

func floatValue(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}

func boolValue(p *bool) bool {
	return p != nil && *p
}

func (t *assistantTools) kbGet(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		CVEID string `json:"cve_id"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.CVEID) {
		return t.readError("invalid_argument")
	}
	entry, err := t.engine.Store.GetKBEntry(ctx, strings.TrimSpace(args.CVEID))
	if err != nil {
		return t.storeError(err)
	}
	cve := entry.CVE
	products := make([]any, 0, min(20, len(entry.Products)))
	for _, p := range entry.Products {
		if len(products) >= 20 {
			break
		}
		products = append(products, map[string]any{
			"vendor": p.Vendor, "product": p.Product,
			"versions_excerpt":    truncateBytes(p.VersionsJSON, 1000),
			"cpe_entries_excerpt": truncateBytes(p.CPEEntriesJSON, 1000),
		})
	}
	sources := make([]any, 0, min(20, len(entry.Sources)))
	for _, s := range entry.Sources {
		if len(sources) >= 20 {
			break
		}
		sources = append(sources, map[string]any{
			"kind": s.Kind, "title": s.Title, "trust": s.Trust,
			"fetched_at": optTime(s.FetchedAt),
		})
	}
	pocs := make([]any, 0, min(20, len(entry.POCs)))
	for _, p := range entry.POCs {
		if len(pocs) >= 20 {
			break
		}
		pocs = append(pocs, map[string]any{
			"language": p.Language, "summary_excerpt": truncateBytes(p.Summary, 1000),
		})
	}
	build := func(compact bool) map[string]any {
		result := map[string]any{
			"cve_id": cve.CVEID, "title": cve.Title,
			"summary_excerpt":     truncateBytes(cve.Summary, 4096),
			"description_excerpt": truncateBytes(cve.Description, 8192),
			"cvss_score":          cve.CVSSScore, "cvss_vector": cve.CVSSVector,
			"severity": cve.Severity, "cisa_kev": cve.CISAKEV,
			"epss_score": cve.EPSSScore, "vuln_class": cve.VulnClass,
			"poc_summary": truncateBytes(cve.POCSummary, 2000),
			"detection":   truncateBytes(cve.Detection, 2000),
			"remediation": truncateBytes(cve.Remediation, 2000),
			"tags":        decodeStringList(cve.TagsJSON),
			"confidence":  cve.Confidence, "source_primary": cve.SourcePrimary,
			"has_poc": cve.HasPOC, "has_writeup": cve.HasWriteup,
			"status": cve.Status, "published_at": optTime(cve.PublishedAt),
			"updated_at": cve.UpdatedAt.UTC(), "last_checked_at": optTime(cve.LastCheckedAt),
			"truncated": compact,
		}
		if compact {
			result["description_excerpt"] = truncateBytes(cve.Summary, 2000)
			return result
		}
		result["products"] = products
		result["sources"] = sources
		result["pocs"] = pocs
		result["references"] = decodeStringList(cve.ReferencesJSON)
		result["prerequisites_excerpt"] = truncateBytes(cve.PrerequisitesJSON, 4096)
		result["exploitation_steps_excerpt"] = truncateBytes(cve.ExploitationStepsJSON, 8192)
		return result
	}
	payload, err := t.boundedJSON(build(false), assistantToolTargetBytes)
	if err != nil {
		payload, err = t.boundedJSON(build(true), assistantToolTargetBytes)
		if err != nil {
			return t.readError("unavailable")
		}
	}
	redacted, rerr := t.redactPayload(payload)
	if rerr != nil || !json.Valid(redacted) {
		return t.readError("unavailable")
	}
	return agents.AssistantToolResult{Payload: redacted}
}

func (t *assistantTools) kbStats(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct{}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	stats, err := t.engine.Store.GetKBStats(ctx)
	if err != nil {
		return t.storeError(err)
	}
	return t.readResult(kbStatsSummary(stats))
}

func (t *assistantTools) cveCuratorStatus(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct{}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	settings, err := t.engine.Store.GetCuratorSettings(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return t.storeError(err)
	}
	if settings == nil {
		settings = &domain.CuratorSettings{}
	}
	kb, kerr := t.engine.Store.GetKBStats(ctx)
	if kerr != nil {
		return t.storeError(kerr)
	}
	counts := map[string]int{}
	for _, status := range []domain.KBCurationStatus{
		domain.KBCurationStatusRunning, domain.KBCurationStatusPaused,
		domain.KBCurationStatusCompleted, domain.KBCurationStatusFailed,
		domain.KBCurationStatusStopped,
	} {
		n, cerr := t.engine.Store.CountKBCurationRuns(ctx, status)
		if cerr != nil {
			return t.storeError(cerr)
		}
		counts[string(status)] = n
	}
	var active, last any
	if run, lerr := t.engine.Store.LatestKBCurationRunByStatuses(ctx,
		domain.KBCurationStatusRunning, domain.KBCurationStatusPaused); lerr == nil {
		active = curatorRunSummary(*run)
	}
	if run, lerr := t.engine.Store.LatestKBCurationRunByStatuses(ctx,
		domain.KBCurationStatusRunning, domain.KBCurationStatusPaused,
		domain.KBCurationStatusCompleted, domain.KBCurationStatusFailed,
		domain.KBCurationStatusStopped); lerr == nil {
		last = curatorRunSummary(*run)
	}
	return t.readResult(map[string]any{
		"settings": map[string]any{
			"enabled": settings.Enabled, "paused": settings.Paused,
			"interval_minutes":      settings.IntervalMinutes,
			"initial_backfill_days": settings.InitialBackfillDays,
			"pending_recheck_days":  settings.PendingRecheckDays,
			"max_items_per_run":     settings.MaxItemsPerRun,
			"token_budget_per_run":  settings.TokenBudgetPerRun,
			"enabled_sources":       decodeStringList(settings.EnabledSourcesJSON),
			"last_run_at":           optTime(settings.LastRunAt), "updated_at": optTime(settings.UpdatedAt),
		},
		"counts": counts, "active_run": active, "last_run": last,
		"kb_stats": kbStatsSummary(kb),
	})
}

func curatorRunSummary(run domain.KBCurationRun) map[string]any {
	return map[string]any{
		"id": run.ID, "trigger": run.Trigger, "status": run.Status,
		"counters_excerpt": truncateBytes(run.CountersJSON, 2048),
		"usage_excerpt":    truncateBytes(run.UsageJSON, 2048),
		"error_excerpt":    truncateBytes(run.Error, 500),
		"started_at":       run.StartedAt.UTC(), "ended_at": optTime(run.EndedAt),
	}
}

func (t *assistantTools) listCuratorRuns(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		Status       *string `json:"status"`
		Trigger      *string `json:"trigger"`
		CuratorRunID *string `json:"curator_run_id"`
		Limit        *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 20)
	if err != nil {
		return t.readError("invalid_argument")
	}
	status := domain.KBCurationStatus("")
	if args.Status != nil {
		status = domain.KBCurationStatus(strings.TrimSpace(*args.Status))
		if !status.Valid() {
			return t.readError("invalid_argument")
		}
	}
	trigger := ""
	if args.Trigger != nil {
		trigger = strings.TrimSpace(*args.Trigger)
		if !domain.KBCurationTrigger(trigger).Valid() {
			return t.readError("invalid_argument")
		}
	}
	runID := ""
	if args.CuratorRunID != nil {
		runID = strings.TrimSpace(*args.CuratorRunID)
		if !validID(runID) {
			return t.readError("invalid_argument")
		}
	}
	rows, err := t.engine.Store.ListKBCurationRuns(ctx, store.KBCurationRunFilter{Status: status, Limit: 200})
	if err != nil {
		return t.storeError(err)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].StartedAt.Equal(rows[j].StartedAt) {
			return rows[i].StartedAt.After(rows[j].StartedAt)
		}
		return rows[i].ID > rows[j].ID
	})
	data := make([]any, 0, len(rows))
	for _, run := range rows {
		if trigger != "" && string(run.Trigger) != trigger {
			continue
		}
		if runID != "" && run.ID != runID {
			continue
		}
		if len(data) >= limit {
			break
		}
		data = append(data, curatorRunSummary(run))
	}
	if runID != "" && len(data) == 0 {
		return t.readList([]any{}, nil)
	}
	return t.readList(data, nil)
}

func (t *assistantTools) cveResearchStatus(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct{}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	settings, err := t.engine.Store.GetIntelSettings(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return t.storeError(err)
	}
	if settings == nil {
		settings = &domain.IntelSettings{}
	}
	providers, perr := t.engine.Store.ListIntelProviders(ctx)
	if perr != nil {
		return t.storeError(perr)
	}
	masked := make([]any, 0, len(providers))
	for _, p := range providers {
		m := domain.MaskIntelProvider(p)
		masked = append(masked, map[string]any{
			"id": m.ID, "kind": m.Kind, "base_url": m.BaseURL,
			"api_key_set": m.APIKeySet, "api_key_masked": m.APIKeyMasked,
			"enabled": m.Enabled, "updated_at": optTime(m.UpdatedAt),
		})
	}
	return t.readResult(map[string]any{
		"settings": map[string]any{
			"enabled_sources": decodeStringList(settings.EnabledSourcesJSON),
			"cache_ttl_sec":   settings.CacheTTLSec, "fresh_since_days": settings.FreshSinceDays,
			"auto_web_research":          settings.AutoWebResearch,
			"watch_interval_hours":       settings.WatchIntervalHours,
			"research_allowlist_excerpt": truncateBytes(settings.ResearchAllowlistJSON, 4096),
			"default_quota_per_minute":   settings.DefaultQuotaPerMinute,
			"updated_at":                 optTime(settings.UpdatedAt),
		},
		"providers": masked,
	})
}

func (t *assistantTools) listAuditEvents(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		RunID     *string `json:"run_id"`
		Kind      *string `json:"kind"`
		ActorType *string `json:"actor_type"`
		AfterSeq  *int64  `json:"after_seq"`
		Limit     *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 100)
	if err != nil {
		return t.readError("invalid_argument")
	}
	filter := store.EventFilter{Limit: limit}
	if args.RunID != nil {
		filter.RunID = strings.TrimSpace(*args.RunID)
		if !validID(filter.RunID) {
			return t.readError("invalid_argument")
		}
	}
	if args.Kind != nil {
		filter.Kind = strings.TrimSpace(*args.Kind)
		if filter.Kind == "" || len(filter.Kind) > 64 {
			return t.readError("invalid_argument")
		}
	}
	if args.ActorType != nil {
		filter.ActorType = strings.TrimSpace(*args.ActorType)
		if filter.ActorType == "" || len(filter.ActorType) > 32 {
			return t.readError("invalid_argument")
		}
	}
	if args.AfterSeq != nil {
		if *args.AfterSeq < 0 {
			return t.readError("invalid_argument")
		}
		filter.AfterSeq = *args.AfterSeq
	}
	events, err := t.engine.Store.ListEventsFiltered(ctx, filter)
	if err != nil {
		if errors.Is(err, store.ErrInvalidEventQuery) {
			return t.readError("invalid_argument")
		}
		return t.readError("unavailable")
	}
	data := make([]any, 0, len(events))
	for _, ev := range events {
		var runID any
		if ev.RunID != nil {
			runID = *ev.RunID
		}
		data = append(data, map[string]any{
			"seq": ev.Seq, "id": strconv.FormatInt(ev.Seq, 10),
			"ts": ev.Ts.UTC(), "kind": ev.Kind, "actor_type": ev.ActorType,
			"actor_id": ev.ActorID, "run_id": runID,
			"payload_excerpt": truncateBytes(ev.PayloadJSON, 2048),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) listSystemLogs(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		File     *string `json:"file"`
		Rotation *int    `json:"rotation"`
		Level    *string `json:"level"`
		Limit    *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	logDir := strings.TrimSpace(t.engine.LogDir)
	if logDir == "" {
		return t.readError("unavailable")
	}
	limit, err := effectiveLimit(args.Limit, 20, 100)
	if err != nil {
		return t.readError("invalid_argument")
	}
	file := "rtd.jsonl"
	if args.File != nil {
		file = strings.TrimSpace(*args.File)
		if file != "rtd.jsonl" && file != "rtw.jsonl" {
			return t.readError("invalid_argument")
		}
	}
	rotation := 0
	if args.Rotation != nil {
		rotation = *args.Rotation
		if rotation < 0 || rotation > 9 {
			return t.readError("invalid_argument")
		}
	}
	if rotation > 0 {
		file = file + "." + strconv.Itoa(rotation)
	}
	if !assistantLogFilePattern.MatchString(file) {
		return t.readError("invalid_argument")
	}
	level := ""
	if args.Level != nil {
		level = strings.ToLower(strings.TrimSpace(*args.Level))
		switch level {
		case "debug", "info", "warn", "error":
		default:
			return t.readError("invalid_argument")
		}
	}
	path, pathErr := resolveAssistantLogPath(logDir, file)
	if pathErr != nil && args.File == nil && errors.Is(pathErr, os.ErrNotExist) {
		alt := "rtw.jsonl"
		if strings.HasPrefix(file, "rtw.jsonl") {
			alt = "rtd.jsonl"
		}
		if rotation > 0 {
			alt += "." + strconv.Itoa(rotation)
		}
		if altPath, altErr := resolveAssistantLogPath(logDir, alt); altErr == nil {
			file, path, pathErr = alt, altPath, nil
		}
	}
	if pathErr != nil {
		switch {
		case errors.Is(pathErr, errAssistantLogPolicy):
			return t.readError("invalid_argument")
		case errors.Is(pathErr, os.ErrNotExist):
			return t.readError("not_found")
		default:
			return t.readError("unavailable")
		}
	}
	entries, truncated, err := readAssistantLogTail(path, limit, level)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return t.readError("not_found")
		}
		return t.readError("unavailable")
	}
	data := make([]any, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		raw := entries[i]
		if len(raw) > assistantLogRawBytes {
			raw = wrapAssistantLogRaw(string(raw))
		}
		var obj any
		if err := json.Unmarshal(raw, &obj); err != nil {
			obj = wrapAssistantLogRaw(string(raw))
		}
		if t.redactor != nil {
			obj = redactJSONKeysAndValues(obj, t.redactor)
		}
		data = append(data, obj)
	}
	extra := map[string]any{"file": file, "rotation": rotation, "truncated_scan": truncated}
	if truncated {
		extra["truncated"] = true
	}
	return t.readList(data, extra)
}

func resolveAssistantLogPath(logDir, name string) (string, error) {
	if !assistantLogFilePattern.MatchString(name) {
		return "", errAssistantLogPolicy
	}
	absDir, err := filepath.Abs(logDir)
	if err != nil {
		return "", err
	}
	candidate := filepath.Join(absDir, name)
	if filepath.Dir(candidate) != absDir {
		return "", errAssistantLogPolicy
	}
	info, err := os.Lstat(candidate)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", errAssistantLogPolicy
	}
	resolvedDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return "", err
	}
	resolvedPath, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(resolvedDir, resolvedPath)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errAssistantLogPolicy
	}
	return resolvedPath, nil
}

func readAssistantLogTail(path string, limit int, level string) ([]json.RawMessage, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	size := info.Size()
	offset := int64(0)
	byteTruncated := false
	if size > assistantLogTailBytes {
		offset = size - assistantLogTailBytes
		byteTruncated = true
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, false, err
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, assistantLogTailBytes))
	if err != nil {
		return nil, false, err
	}
	if offset > 0 {
		idx := bytes.IndexByte(raw, '\n')
		if idx < 0 {
			raw = nil
		} else {
			raw = raw[idx+1:]
		}
	}
	entries := make([]json.RawMessage, 0)
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		entry, entryLevel, valid := parseAssistantLogLine(line)
		if level != "" && (!valid || !strings.EqualFold(entryLevel, level)) {
			continue
		}
		entries = append(entries, entry)
	}
	truncated := byteTruncated
	if len(entries) > limit {
		entries = entries[len(entries)-limit:]
		truncated = true
	}
	return entries, truncated, nil
}

func parseAssistantLogLine(line []byte) (json.RawMessage, string, bool) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || len(trimmed) > assistantLogLineBytes || trimmed[0] != '{' {
		return wrapAssistantLogRaw(string(line)), "", false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return wrapAssistantLogRaw(string(line)), "", false
	}
	var level string
	if raw, ok := obj["level"]; ok {
		_ = json.Unmarshal(raw, &level)
	}
	return append(json.RawMessage(nil), trimmed...), level, true
}

func wrapAssistantLogRaw(line string) json.RawMessage {
	var b strings.Builder
	b.Grow(len(line))
	for _, r := range line {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(out) > assistantLogRawBytes {
		cut := assistantLogRawBytes - 3
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut] + "..."
	}
	payload, _ := json.Marshal(map[string]string{"raw": out})
	return json.RawMessage(payload)
}

func (t *assistantTools) listVaultEntries(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID string `json:"engagement_id"`
		Limit        *int   `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	rows, err := t.engine.Store.ListCredentialsByEngagementLimited(ctx, strings.TrimSpace(args.EngagementID), limit)
	if err != nil {
		return t.storeError(err)
	}
	data := make([]any, 0, len(rows))
	for _, c := range rows {
		data = append(data, map[string]any{
			"id": c.ID, "engagement_id": c.EngagementID, "kind": c.Kind,
			"status": c.Status, "principal": c.Principal, "domain": c.Domain,
			"target": c.Target, "source_host": c.SourceHost,
			"confidence": c.Confidence, "valid_until": optTime(c.ValidUntil),
			"provenance_invocation_id": c.ProvenanceInvocationID,
			"provenance_artifact_id":   c.ProvenanceArtifactID,
			"has_secret":               len(c.SecretEncrypted) > 0,
			"ui_path":                  t.uiPath("vault", c.EngagementID),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) listLoot(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID string  `json:"engagement_id"`
		LootID       *string `json:"loot_id"`
		Limit        *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	lootID := ""
	if args.LootID != nil {
		lootID = strings.TrimSpace(*args.LootID)
		if !validID(lootID) {
			return t.readError("invalid_argument")
		}
	}
	rows, err := t.engine.Store.ListLootItemsByEngagementLimited(ctx, strings.TrimSpace(args.EngagementID), lootID, limit)
	if err != nil {
		return t.storeError(err)
	}
	if lootID != "" && len(rows) == 0 {
		return t.readList([]any{}, nil)
	}
	data := make([]any, 0, len(rows))
	for _, l := range rows {
		masked := ""
		if l.HasSecret {
			masked = "****"
		}
		data = append(data, map[string]any{
			"id": l.ID, "engagement_id": l.EngagementID, "kind": l.Kind,
			"title": l.Title, "asset_id": l.AssetID, "artifact_id": l.ArtifactID,
			"secret_kind": l.SecretKind, "has_secret": l.HasSecret,
			"secret_masked": masked,
			"created_at":    l.CreatedAt.UTC(), "updated_at": l.UpdatedAt.UTC(),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) listProviders(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct{}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	rows, err := t.engine.Store.ListProviderProfiles(ctx)
	if err != nil {
		return t.storeError(err)
	}
	data := make([]any, 0, len(rows))
	for _, p := range rows {
		models := append([]string(nil), p.Models...)
		if len(models) > 50 {
			models = models[:50]
		}
		data = append(data, map[string]any{
			"id": p.ID, "name": p.Name, "protocol": p.Protocol,
			"base_url": p.BaseURL, "default_model": p.DefaultModel,
			"models": nonNilStrings(models), "status": p.Status,
			"created_at": p.CreatedAt.UTC(), "updated_at": p.UpdatedAt.UTC(),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) listLabServices(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID string  `json:"engagement_id"`
		RunID        *string `json:"run_id"`
		Limit        *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	engagementID := strings.TrimSpace(args.EngagementID)
	var rows []domain.LabService
	if args.RunID != nil {
		runID := strings.TrimSpace(*args.RunID)
		if !validID(runID) {
			return t.readError("invalid_argument")
		}
		rows, err = t.engine.Store.ListLabServicesByRun(ctx, runID)
	} else {
		rows, err = t.engine.Store.ListLabServicesByEngagement(ctx, engagementID)
	}
	if err != nil {
		return t.storeError(err)
	}
	data := make([]any, 0, min(limit, len(rows)))
	for _, svc := range rows {
		if svc.EngagementID != engagementID {
			continue
		}
		if len(data) >= limit {
			break
		}
		data = append(data, map[string]any{
			"id": svc.ID, "service_name": svc.ServiceName, "image_ref": svc.ImageRef,
			"status": svc.Status, "health": svc.Health, "lab_profile": svc.LabProfile,
			"run_id": svc.RunID, "node_id": svc.NodeID,
			"expires_at": optTime(svc.ExpiresAt), "error_excerpt": truncateBytes(svc.LastError, 500),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) listLabSettings(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct{}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	settings, err := t.engine.Store.GetLabSettings(ctx)
	if err != nil {
		return t.storeError(err)
	}
	return t.readResult(map[string]any{
		"allowed_lab_profiles": settings.AllowedLabProfiles,
		"enabled_services":     settings.EnabledServices,
		"updated_at":           optTime(settings.UpdatedAt),
	})
}

func (t *assistantTools) listCloudSettings(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct{}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	settings, err := t.engine.Store.GetCloudSettings(ctx)
	if err != nil {
		return t.storeError(err)
	}
	allowlist := string(settings.EndpointAllowlistJSON)
	return t.readResult(map[string]any{
		"endpoint_allowlist_excerpt":   truncateBytes(allowlist, 4096),
		"endpoint_allowlist_truncated": len(allowlist) > 4096,
		"lab_cloud_enabled":            settings.LabCloudEnabled,
		"allow_insecure_lab_endpoints": settings.AllowInsecureLabEndpoints,
		"credential_ttl_seconds":       settings.CredentialTTLSeconds,
		"rate_limit":                   settings.RateLimit,
		"updated_at":                   optTime(settings.UpdatedAt),
	})
}

func (t *assistantTools) listCloudAccounts(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID string `json:"engagement_id"`
		Limit        *int   `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	rows, err := t.engine.Store.ListCloudAccountsByEngagementLimited(ctx, strings.TrimSpace(args.EngagementID), limit)
	if err != nil {
		return t.storeError(err)
	}
	data := make([]any, 0, len(rows))
	for _, a := range rows {
		labels, _ := json.Marshal(a.Labels)
		data = append(data, map[string]any{
			"id": a.ID, "provider": a.Provider, "account_id": a.AccountID,
			"display_name": a.DisplayName, "regions": nonNilStrings(a.Regions),
			"labels_excerpt": truncateBytes(string(labels), 1024),
			"enabled":        a.Enabled, "created_at": a.CreatedAt.UTC(),
			"updated_at": a.UpdatedAt.UTC(),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) listCloudCredentials(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID string `json:"engagement_id"`
		Limit        *int   `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	rows, err := t.engine.Store.ListCloudCredentialsByEngagementLimited(ctx, strings.TrimSpace(args.EngagementID), limit)
	if err != nil {
		return t.storeError(err)
	}
	data := make([]any, 0, len(rows))
	for _, c := range rows {
		data = append(data, map[string]any{
			"id": c.ID, "cloud_account_id": c.CloudAccountID, "provider": c.Provider,
			"label": c.Label, "credential_type": c.CredentialType, "status": c.Status,
			"created_at": c.CreatedAt.UTC(), "updated_at": c.UpdatedAt.UTC(),
			"revoked_at": optTime(c.RevokedAt),
		})
	}
	return t.readList(data, nil)
}

func (t *assistantTools) listSessions(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID string  `json:"engagement_id"`
		RunID        *string `json:"run_id"`
		SessionID    *string `json:"session_id"`
		Limit        *int    `json:"limit"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.readError("invalid_argument")
	}
	limit, err := effectiveLimit(args.Limit, 20, 50)
	if err != nil {
		return t.readError("invalid_argument")
	}
	engagementID := strings.TrimSpace(args.EngagementID)
	runID := ""
	if args.RunID != nil {
		runID = strings.TrimSpace(*args.RunID)
		if !validID(runID) {
			return t.readError("invalid_argument")
		}
	}
	var rows []domain.Session
	if args.SessionID != nil {
		id := strings.TrimSpace(*args.SessionID)
		if !validID(id) {
			return t.readError("invalid_argument")
		}
		sess, gerr := t.engine.Store.GetSession(ctx, id)
		if errors.Is(gerr, store.ErrNotFound) {
			return t.readList([]any{}, nil)
		}
		if gerr != nil {
			return t.storeError(gerr)
		}
		rows = []domain.Session{*sess}
	} else {
		var lerr error
		rows, lerr = t.engine.Store.ListSessionsByEngagementLimited(ctx, engagementID, runID, limit)
		if lerr != nil {
			return t.storeError(lerr)
		}
	}
	data := make([]any, 0, len(rows))
	for _, s := range rows {
		if s.EngagementID != engagementID {
			continue
		}
		if runID != "" && s.RunID != runID {
			continue
		}
		data = append(data, map[string]any{
			"id": s.ID, "engagement_id": s.EngagementID, "run_id": s.RunID,
			"node_id": s.NodeID, "provider": s.Provider, "kind": s.Kind,
			"status": s.Status, "network_id": s.NetworkID, "segment_id": s.SegmentID,
			"image_ref": s.ImageRef, "expires_at": optTime(s.ExpiresAt),
			"created_at": s.CreatedAt.UTC(), "stopped_at": optTime(s.StoppedAt),
		})
	}
	if args.SessionID != nil && len(data) == 0 {
		return t.readList([]any{}, nil)
	}
	return t.readList(data, nil)
}

func (t *assistantTools) getPolicySummary(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct {
		EngagementID string `json:"engagement_id"`
	}
	if err := decodeArgs(raw, &args); err != nil || !validID(args.EngagementID) {
		return t.readError("invalid_argument")
	}
	summary, err := t.buildPolicySummary(ctx, strings.TrimSpace(args.EngagementID))
	if err != nil {
		return t.storeError(err)
	}
	return t.readResult(summary)
}

func (t *assistantTools) buildPolicySummary(ctx context.Context, engagementID string) (map[string]any, error) {
	if _, err := t.engine.Store.GetEngagement(ctx, engagementID); err != nil {
		return nil, err
	}
	policy, err := t.engine.Store.GetEngagementPolicy(ctx, engagementID)
	if errors.Is(err, store.ErrNotFound) {
		policy = &domain.EngagementPolicy{EngagementID: engagementID, ApprovalMode: domain.ApprovalModeRiskBased}
	} else if err != nil {
		return nil, err
	}
	passive := policy.PassiveSourcesEnabled
	if passive == nil {
		passive = []string{}
	}
	allowed := policy.AllowedPacksTools
	if allowed == nil {
		allowed = []string{}
	}
	lab := policy.LabProfiles
	if lab == nil {
		lab = []string{}
	}
	return map[string]any{
		"engagement_id":                 policy.EngagementID,
		"approval_mode":                 policy.ApprovalMode,
		"passive_sources_enabled":       passive,
		"allowed_packs_tools":           allowed,
		"max_rate_per_min":              policy.MaxRatePerMin,
		"auto_web_research":             policy.AutoWebResearch,
		"cve_watch_enabled":             policy.CVEWatchEnabled,
		"default_budget_tokens":         policy.DefaultBudgetTokens,
		"l3_gateway_enabled":            policy.L3GatewayEnabled,
		"l3_max_packets_per_second":     policy.L3MaxPacketsPerSecond,
		"l3_max_packet_burst":           policy.L3MaxPacketBurst,
		"l3_max_connections_per_minute": policy.L3MaxConnectionsPerMinute,
		"l3_max_connection_burst":       policy.L3MaxConnectionBurst,
		"l3_max_concurrent":             policy.L3MaxConcurrent,
		"l3_dns_queries_per_minute":     policy.L3DNSQueriesPerMinute,
		"l3_dns_burst":                  policy.L3DNSBurst,
		"cloud_enabled":                 policy.CloudEnabled,
		"phase3_enabled":                policy.Phase3Enabled,
		"lab_profiles":                  lab,
		"campaign_rules_excerpt":        truncateBytes(policy.CampaignRulesJSON, 4096),
		"caps_excerpt":                  truncateBytes(policy.CapsJSON, 4096),
		"step_up_classes_excerpt":       truncateBytes(policy.StepUpClassesJSON, 4096),
		"allowed_capabilities_excerpt":  truncateBytes(policy.AllowedCapabilitiesJSON, 4096),
		"updated_at":                    optTime(policy.UpdatedAt),
	}, nil
}

func (t *assistantTools) listRateLimits(ctx context.Context, raw json.RawMessage) agents.AssistantToolResult {
	var args struct{}
	if err := decodeArgs(raw, &args); err != nil {
		return t.readError("invalid_argument")
	}
	settings, err := t.engine.Store.GetRateLimitSettings(ctx)
	if err != nil {
		return t.storeError(err)
	}
	rules, err := t.engine.Store.ListRateLimitRules(ctx)
	if err != nil {
		return t.storeError(err)
	}
	if len(rules) > 50 {
		rules = rules[:50]
	}
	ruleData := make([]any, 0, len(rules))
	for _, r := range rules {
		ruleData = append(ruleData, map[string]any{
			"id": r.ID, "pattern": r.Pattern, "requests_per_minute": r.RequestsPerMinute,
			"burst": r.Burst, "max_concurrent": r.MaxConcurrent,
			"dns_queries_per_minute":          r.DNSQueriesPerMinute,
			"max_requests_per_run_per_domain": r.MaxRequestsPerRunPerDomain,
			"enabled":                         r.Enabled, "note": truncateBytes(r.Note, 500),
			"updated_at": optTime(r.UpdatedAt),
		})
	}
	defaults := map[string]any{
		"requests_per_minute": settings.DefaultRequestsPerMinute,
		"burst":               settings.DefaultBurst, "max_concurrent": settings.DefaultMaxConcurrent,
		"dns_queries_per_minute":          settings.DefaultDNSQueriesPerMinute,
		"max_requests_per_run_per_domain": settings.DefaultMaxRequestsPerRunPerDomain,
		"l3_packets_per_second":           settings.DefaultL3PacketsPerSecond,
		"l3_packet_burst":                 settings.DefaultL3PacketBurst,
		"l3_connections_per_minute":       settings.DefaultL3ConnectionsPerMinute,
		"l3_connection_burst":             settings.DefaultL3ConnectionBurst,
		"l3_max_concurrent":               settings.DefaultL3MaxConcurrent,
		"l3_dns_queries_per_minute":       settings.DefaultL3DNSQueriesPerMinute,
		"l3_dns_burst":                    settings.DefaultL3DNSBurst,
		"updated_at":                      optTime(settings.UpdatedAt),
	}
	for n := len(ruleData); n >= 0; n-- {
		result := map[string]any{"defaults": defaults, "rules": ruleData[:n]}
		if n < len(ruleData) {
			result["truncated"] = true
			result["omitted_count"] = len(ruleData) - n
		}
		payload, berr := t.boundedJSON(result, assistantToolTargetBytes)
		if berr != nil {
			continue
		}
		redacted, rerr := t.redactPayload(payload)
		if rerr == nil && json.Valid(redacted) {
			return agents.AssistantToolResult{Payload: redacted}
		}
	}
	return t.readError("unavailable")
}
