package campaign

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"rtresearch/internal/domain"
	"rtresearch/internal/store"
	"rtresearch/internal/vault"
)

// Coverage extractor (V3 Task 3).
//
// Geometry: untrusted normalized tool/recon output may only create untested
// candidates through this bounded extractor. Unknown keys (including
// status/status_override/source/evidence hints) are ignored; all titles,
// keys and metadata are redacted and bounded; candidate IDs and dedupe keys
// are deterministic; batch caps are enforced via the store counts and
// truncation is surfaced through an event plus item metadata.

type extractedCandidate struct {
	kind      domain.CoverageKind
	dedupeKey string
	title     string
	metadata  map[string]any
}

func normalizeExtractionMap(normalized any) (map[string]any, error) {
	if normalized == nil {
		return nil, nil
	}
	switch v := normalized.(type) {
	case map[string]any:
		return v, nil
	case map[string]json.RawMessage:
		out := make(map[string]any, len(v))
		for key, raw := range v {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			var value any
			if err := dec.Decode(&value); err != nil {
				return nil, fmt.Errorf("coverage extraction normalized[%q]: %w", key, err)
			}
			out[key] = value
		}
		return out, nil
	case json.RawMessage:
		return decodeExtractionMapBytes(v)
	case []byte:
		return decodeExtractionMapBytes(v)
	case string:
		return decodeExtractionMapBytes([]byte(v))
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("coverage extraction normalized output is not map-like: %w", err)
		}
		return decodeExtractionMapBytes(raw)
	}
}

func decodeExtractionMapBytes(raw []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] != '{' {
		return nil, errors.New("coverage extraction normalized output must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("coverage extraction normalized output: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("unexpected trailing JSON")
		}
		return nil, fmt.Errorf("coverage extraction normalized output: %w", err)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

func rawMapValue(m map[string]any, keys ...string) (any, bool) {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			return value, true
		}
	}
	return nil, false
}

func stringValue(v any) string {
	switch s := v.(type) {
	case string:
		return s
	case json.Number:
		return s.String()
	default:
		return ""
	}
}

func firstStringValue(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key]; ok {
			if s := strings.TrimSpace(stringValue(value)); s != "" {
				return s
			}
		}
	}
	return ""
}

func anyStringList(v any) []string {
	switch list := v.(type) {
	case []string:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s := strings.TrimSpace(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s := strings.TrimSpace(stringValue(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		if s := strings.TrimSpace(stringValue(v)); s != "" {
			return []string{s}
		}
		return nil
	}
}

func paramNameList(v any) []string {
	if m, ok := v.(map[string]any); ok {
		keys := make([]string, 0, len(m))
		for key := range m {
			if strings.TrimSpace(key) != "" {
				keys = append(keys, strings.TrimSpace(key))
			}
		}
		sort.Strings(keys)
		return keys
	}
	if m, ok := v.(map[string]string); ok {
		keys := make([]string, 0, len(m))
		for key := range m {
			if strings.TrimSpace(key) != "" {
				keys = append(keys, strings.TrimSpace(key))
			}
		}
		sort.Strings(keys)
		return keys
	}
	return anyStringList(v)
}

func anyItemSlice(v any) []any {
	switch list := v.(type) {
	case []any:
		return list
	case []string:
		out := make([]any, len(list))
		for i, item := range list {
			out[i] = item
		}
		return out
	case nil:
		return nil
	default:
		return []any{v}
	}
}

func sanitizeExtractedURL(raw string, red *vault.Redactor) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) {
			u.Scheme = strings.ToLower(u.Scheme)
			u.Host = strings.ToLower(u.Host)
			if u.User != nil {
				if _, ok := u.User.Password(); ok {
					u.User = url.UserPassword(u.User.Username(), vault.RedactionMarker)
				}
			}
			q := u.Query()
			changed := false
			for key, values := range q {
				if !isSensitiveKey(key) {
					continue
				}
				for i := range values {
					values[i] = vault.RedactionMarker
				}
				q[key] = values
				changed = true
			}
			if changed {
				u.RawQuery = q.Encode()
			}
			return truncateUTF8(redactText(u.String(), red), 1024)
		}
	}
	return truncateUTF8(redactText(trimmed, red), 1024)
}

func canonicalEndpointKey(safeURL string) string {
	if u, err := url.Parse(safeURL); err == nil && u.Scheme != "" && u.Host != "" {
		u.Scheme = strings.ToLower(u.Scheme)
		u.Host = strings.ToLower(u.Host)
		return u.String()
	}
	return strings.ToLower(strings.TrimSpace(safeURL))
}

func extractionHashIdentity(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:32]
}

func deterministicCoverageID(engagementID string, kind domain.CoverageKind, dedupeKey string) string {
	sum := sha256.Sum256([]byte(engagementID + "\x00" + string(kind) + "\x00" + dedupeKey))
	return "cov-" + hex.EncodeToString(sum[:])[:32]
}

type extractionCollector struct {
	red        *vault.Redactor
	candidates []extractedCandidate
	seen       map[string]bool
}

func (c *extractionCollector) add(kind domain.CoverageKind, dedupeKey, title string, metadata map[string]any) {
	key := strings.TrimSpace(redactText(dedupeKey, c.red))
	key = strings.TrimSpace(truncateUTF8(key, maxCoverageDedupeBytes))
	if key == "" || !utf8ValidString(key) {
		return
	}
	title = strings.TrimSpace(redactText(title, c.red))
	title = strings.TrimSpace(truncateUTF8(title, maxCoverageTitleBytes))
	if title == "" || !utf8ValidString(title) {
		return
	}
	if metadata == nil {
		metadata = map[string]any{}
	}
	seenKey := string(kind) + "\x00" + key
	if c.seen[seenKey] {
		return
	}
	c.seen[seenKey] = true
	c.candidates = append(c.candidates, extractedCandidate{
		kind: kind, dedupeKey: key, title: title, metadata: metadata,
	})
}

func utf8ValidString(s string) bool {
	return strings.ToValidUTF8(s, "") == s
}

func safeFieldName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return strings.TrimSpace(truncateUTF8(s, 128))
}

func (c *extractionCollector) collectEndpoints(m map[string]any) {
	raw, ok := rawMapValue(m, "endpoints")
	if !ok {
		return
	}
	for _, item := range anyItemSlice(raw) {
		var (
			method = "GET"
			rawURL string
			fields []string
			params []string
		)
		switch e := item.(type) {
		case string:
			rawURL = e
		case map[string]any:
			rawURL = firstStringValue(e, "url", "uri", "endpoint", "path")
			if mv := firstStringValue(e, "method", "verb"); mv != "" {
				method = strings.ToUpper(mv)
			}
			fields = append(fields, anyStringList(e["fields"])...)
			fields = append(fields, anyStringList(e["inputs"])...)
			params = append(params, paramNameList(e["params"])...)
		default:
			continue
		}
		if strings.TrimSpace(rawURL) == "" {
			continue
		}
		safeURL := sanitizeExtractedURL(rawURL, c.red)
		if safeURL == "" {
			continue
		}
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		endpointDedupe := "endpoint:" + method + ":" + canonicalEndpointKey(safeURL)
		meta := map[string]any{"method": method, "url": safeURL}
		fieldNames := make([]string, 0, len(fields))
		seenFields := map[string]bool{}
		for _, rawField := range fields {
			field := safeFieldName(rawField)
			if field == "" {
				continue
			}
			lower := strings.ToLower(field)
			if seenFields[lower] {
				continue
			}
			seenFields[lower] = true
			fieldNames = append(fieldNames, field)
		}
		paramNames := make([]string, 0, len(params))
		seenParams := map[string]bool{}
		for _, rawParam := range params {
			param := safeFieldName(rawParam)
			if param == "" {
				continue
			}
			lower := strings.ToLower(param)
			if seenParams[lower] {
				continue
			}
			seenParams[lower] = true
			paramNames = append(paramNames, param)
		}
		if len(fieldNames) > 0 {
			meta["fields"] = fieldNames
		}
		if len(paramNames) > 0 {
			meta["params"] = paramNames
		}
		c.add(domain.CoverageEndpoint, endpointDedupe, method+" "+safeURL, meta)
		for _, field := range fieldNames {
			title := "input " + field + " on " + method + " " + safeURL
			c.add(domain.CoverageInput,
				"input:"+strings.ToLower(method)+" "+canonicalEndpointKey(safeURL)+":"+strings.ToLower(field),
				title, map[string]any{"endpoint": safeURL, "method": method, "field": field})
		}
		for _, param := range paramNames {
			title := "param " + param + " on " + method + " " + safeURL
			c.add(domain.CoverageParam,
				"param:"+strings.ToLower(method)+" "+canonicalEndpointKey(safeURL)+":"+strings.ToLower(param),
				title, map[string]any{"endpoint": safeURL, "method": method, "parameter": param})
		}
	}
}

func (c *extractionCollector) collectNamedInputs(m map[string]any, keys []string, kind domain.CoverageKind, prefix string) {
	var raw any
	var ok bool
	for _, key := range keys {
		if raw, ok = m[key]; ok {
			break
		}
	}
	if !ok {
		return
	}
	if obj, isMap := raw.(map[string]any); isMap && kind == domain.CoverageParam {
		for _, name := range paramNameList(obj) {
			field := safeFieldName(name)
			if field == "" {
				continue
			}
			label := strings.TrimSuffix(prefix, ":")
			c.add(kind, prefix+strings.ToLower(field), label+" "+field,
				map[string]any{"name": field})
		}
		return
	}
	for _, item := range anyItemSlice(raw) {
		var name, scope string
		var meta map[string]any
		switch v := item.(type) {
		case string:
			name = v
		case map[string]any:
			name = firstStringValue(v, "name", "field", "param", "key", "id")
			scope = firstStringValue(v, "endpoint", "url", "target", "scope")
			if scope != "" {
				scope = sanitizeExtractedURL(scope, c.red)
			}
		default:
			continue
		}
		field := safeFieldName(name)
		if field == "" {
			continue
		}
		label := strings.TrimSuffix(prefix, ":")
		dedupe := prefix + strings.ToLower(field)
		title := label + " " + field
		meta = map[string]any{"name": field}
		if scope != "" {
			dedupe = prefix + canonicalEndpointKey(scope) + ":" + strings.ToLower(field)
			title = label + " " + field + " on " + scope
			meta["endpoint"] = scope
		}
		c.add(kind, dedupe, title, meta)
	}
}

func (c *extractionCollector) collectAssets(m map[string]any) {
	raw, ok := rawMapValue(m, "assets")
	if !ok {
		return
	}
	for _, item := range anyItemSlice(raw) {
		var identifier string
		meta := map[string]any{}
		switch v := item.(type) {
		case string:
			identifier = v
		case map[string]any:
			identifier = firstStringValue(v, "value", "host", "hostname", "ip", "url", "name", "id", "asset")
			meta["asset"] = v
		default:
			continue
		}
		safeID := sanitizeExtractedURL(identifier, c.red)
		if safeID == "" {
			continue
		}
		if len(meta) == 0 {
			meta["identifier"] = safeID
		}
		c.add(domain.CoverageAsset, "asset:"+strings.ToLower(safeID), "asset "+safeID, meta)
	}
}

func (c *extractionCollector) collectContentList(m map[string]any, keys []string, kind domain.CoverageKind, prefix, metaKey, defaultTitle string) {
	raw, ok := rawMapValue(m, keys...)
	if !ok {
		return
	}
	for _, item := range anyItemSlice(raw) {
		var identity, title string
		meta := map[string]any{}
		switch v := item.(type) {
		case string:
			safe := strings.TrimSpace(redactText(v, c.red))
			safe = truncateUTF8(safe, 2048)
			if safe == "" {
				continue
			}
			identity = safe
			title = safe
			meta[metaKey] = truncateUTF8(safe, 1024)
		case map[string]any:
			if len(v) == 0 {
				continue
			}
			canonical, err := canonicalSanitizedMetadata(c.red, v)
			if err != nil {
				continue
			}
			identity = canonical
			title = firstStringValue(v, "title", "name", "summary", "description", "lead", "chain", "hypothesis", "url", "value")
			if strings.TrimSpace(title) == "" {
				title = defaultTitle
			}
			meta[metaKey] = v
		default:
			continue
		}
		dedupe := prefix + extractionHashIdentity(identity)
		c.add(kind, dedupe, title, meta)
	}
}

func (c *extractionCollector) collectImpactGoals(m map[string]any) {
	raw, ok := rawMapValue(m, "impact_goals", "impactGoals")
	if !ok {
		return
	}
	for _, item := range anyItemSlice(raw) {
		var goal, title string
		switch v := item.(type) {
		case string:
			goal = strings.TrimSpace(v)
		case map[string]any:
			goal = firstStringValue(v, "goal", "dedupe_key", "impact_goal", "name", "value")
			title = strings.TrimSpace(firstStringValue(v, "title"))
		default:
			continue
		}
		if !ValidImpactGoal(goal) {
			continue
		}
		if title == "" {
			title = goal
		}
		c.add(domain.CoverageImpactGoal, goal, title, map[string]any{"goal": goal})
	}
}

// ExtractFromToolInvocation ingests a normalized tool output map as untrusted
// input and creates/updates deduplicated untested coverage candidates. It
// ignores untrusted status/source overrides, redacts and bounds metadata,
// enforces the 500/run and 5000/campaign caps, records a truncation warning
// event + metadata marker when capped, and emits a redacted extraction event.
func (s *CoverageService) ExtractFromToolInvocation(ctx context.Context, engagementID, runID, nodeID string, inv domain.ToolInvocation, normalized any) ([]domain.CampaignCoverageItem, error) {
	st, err := s.requireStore()
	if err != nil {
		return nil, err
	}
	red, err := s.requireRedactor()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, errors.New("campaign coverage: engagement_id is required")
	}
	if strings.TrimSpace(runID) == "" {
		runID = strings.TrimSpace(inv.RunID)
	} else {
		runID = strings.TrimSpace(runID)
	}
	if strings.TrimSpace(nodeID) == "" {
		nodeID = strings.TrimSpace(inv.NodeID)
	} else {
		nodeID = strings.TrimSpace(nodeID)
	}
	m, err := normalizeExtractionMap(normalized)
	if err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return []domain.CampaignCoverageItem{}, nil
	}
	collector := &extractionCollector{red: red, seen: map[string]bool{}}
	collector.collectEndpoints(m)
	collector.collectNamedInputs(m, []string{"inputs"}, domain.CoverageInput, "input:")
	collector.collectNamedInputs(m, []string{"params"}, domain.CoverageParam, "param:")
	collector.collectAssets(m)
	collector.collectContentList(m, []string{"recon_leads", "reconLeads", "leads"}, domain.CoverageReconLead, "recon_lead:", "lead", "recon lead")
	collector.collectContentList(m, []string{"chain_candidates", "chainCandidates", "chains"}, domain.CoverageChainCandidate, "chain_candidate:", "chain", "chain candidate")
	collector.collectImpactGoals(m)
	if len(collector.candidates) == 0 {
		return []domain.CampaignCoverageItem{}, nil
	}

	items := make([]domain.CampaignCoverageItem, 0, len(collector.candidates))
	createdCount, dedupedCount, truncatedCount := 0, 0, 0
	truncationReason := ""
	metadataTruncatedCount := 0
	for _, cand := range collector.candidates {
		metaJSON, err := canonicalSanitizedMetadata(red, cand.metadata)
		if err != nil {
			return nil, err
		}
		if len(metaJSON) > MaxCoverageMetadataBytes {
			metaJSON = truncateMetadataJSON(metaJSON)
			metadataTruncatedCount++
		}
		in := CoverageCandidate{
			EngagementID: engagementID, RunID: runID, NodeID: nodeID,
			Kind: cand.kind, DedupeKey: cand.dedupeKey, Title: cand.title,
			Source: "worker", MetadataJSON: metaJSON,
		}
		id := deterministicCoverageID(engagementID, cand.kind, cand.dedupeKey)
		item, created, err := s.addCandidate(ctx, in, id, false)
		if err != nil {
			if errors.Is(err, ErrCoverageCapExceeded) {
				truncatedCount++
				if truncationReason == "" {
					if strings.Contains(err.Error(), "per-run") {
						truncationReason = "per_run_cap"
					} else {
						truncationReason = "campaign_cap"
					}
				}
				continue
			}
			return nil, err
		}
		items = append(items, item)
		if created {
			createdCount++
		} else {
			dedupedCount++
		}
	}

	if truncatedCount > 0 && len(items) > 0 {
		updated, err := s.markExtractionTruncated(ctx, st, red, items[len(items)-1], truncationReason)
		if err != nil {
			return nil, err
		}
		items[len(items)-1] = updated
	}

	payload := map[string]any{
		"action":                   "extraction",
		"engagement_id":            engagementID,
		"run_id":                   runID,
		"node_id":                  nodeID,
		"tool":                     truncateUTF8(redactText(inv.ToolName, red), 128),
		"candidates":               len(collector.candidates),
		"created_count":            createdCount,
		"deduped_count":            dedupedCount,
		"returned_count":           len(items),
		"truncated":                truncatedCount > 0,
		"truncated_count":          truncatedCount,
		"metadata_truncated_count": metadataTruncatedCount,
		"per_run_limit":            MaxCoverageItemsPerRun,
		"campaign_limit":           MaxCoverageItemsPerCampaign,
	}
	if truncationReason != "" {
		payload["truncation_reason"] = truncationReason
	}
	if err := s.appendCoverageEvent(ctx, st, runID, "worker", payload); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *CoverageService) markExtractionTruncated(ctx context.Context, st *store.Store, red *vault.Redactor, item domain.CampaignCoverageItem, reason string) (domain.CampaignCoverageItem, error) {
	meta, err := decodeMetadataObject(json.RawMessage(item.MetadataJSON))
	if err != nil {
		meta = map[string]any{}
	}
	meta["extraction_truncated"] = true
	if reason != "" {
		meta["truncation_reason"] = reason
	}
	canonical, err := canonicalSanitizedMetadata(red, meta)
	if err != nil {
		return item, err
	}
	item.MetadataJSON = truncateMetadataJSON(canonical)
	item.UpdatedAt = s.now()
	if err := st.UpdateCampaignCoverageItem(ctx, item); err != nil {
		return item, err
	}
	return item, nil
}
