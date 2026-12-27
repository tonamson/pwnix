package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"pwnix/internal/owasplab"
)

type EngagementEvidence struct {
	EngagementID       string   `json:"engagement_id"`
	CampaignID         string   `json:"campaign_id,omitempty"`
	RunID              string   `json:"run_id,omitempty"`
	ScopeHosts         []string `json:"scope_hosts"`
	ScopePorts         []string `json:"scope_ports,omitempty"`
	App                string   `json:"app,omitempty"`
	Category           string   `json:"category,omitempty"`
	TraceCaptureMode   string   `json:"trace_capture_mode"`
	Environment        string   `json:"environment"`
	ProviderConfigured bool     `json:"provider_configured"`
	FindingID          string   `json:"finding_id,omitempty"`
	POCID              string   `json:"poc_id,omitempty"`
}

func labScopeTargets(app string) ([]string, []string, error) {
	apps := owasplab.Apps()
	if strings.TrimSpace(app) != "" {
		a, ok := owasplab.FindApp(app)
		if !ok {
			return nil, nil, fmt.Errorf("rtaccept: unknown app")
		}
		apps = []owasplab.App{a}
	}
	hostSet := map[string]bool{}
	ports := []string{"3000", "8080", "3102"}
	hosts := []string{}
	for _, a := range apps {
		u, err := url.Parse(a.InternalURL)
		if err != nil || u.Hostname() == "" {
			continue
		}
		h := u.Hostname()
		if !hostSet[h] {
			hostSet[h] = true
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return nil, nil, fmt.Errorf("rtaccept: no lab scope hosts from map")
	}
	return hosts, ports, nil
}

func labScopeAppURLs(app string) []string {
	apps := owasplab.Apps()
	if strings.TrimSpace(app) != "" {
		if a, ok := owasplab.FindApp(app); ok {
			apps = []owasplab.App{a}
		} else {
			return nil
		}
	}
	out := make([]string, 0, len(apps))
	seen := map[string]bool{}
	for _, a := range apps {
		u := strings.TrimSpace(a.InternalURL)
		if u == "" || seen[u] {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	return out
}

func labSegmentCIDR(hosts []string) string {
	for _, host := range hosts {
		ip := net.ParseIP(host).To4()
		if ip != nil {
			return fmt.Sprintf("%d.%d.%d.0/24", ip[0], ip[1], ip[2])
		}
	}
	if len(hosts) > 0 {
		if net.ParseIP(hosts[0]).To16() != nil {
			return hosts[0] + "/128"
		}
	}
	return "172.31.240.0/24"
}

func decodeID(data []byte) string {
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return ""
	}
	if id, _ := obj["id"].(string); id != "" {
		return id
	}
	if dataObj, ok := obj["data"].(map[string]any); ok {
		if id, _ := dataObj["id"].(string); id != "" {
			return id
		}
	}
	if engID, _ := obj["engagement_id"].(string); engID != "" {
		return engID
	}
	return ""
}

// RunEngagement creates a lab engagement with explicit lab scope/policy and a
// bounded run. It never uses direct DB writes, never logs provider secrets, and
// records trace_capture_mode=full for Task 7 checks.
func (r *Runner) RunEngagement(ctx context.Context, app, category string) (EngagementEvidence, error) {
	var ev EngagementEvidence
	if r == nil || r.Client == nil {
		return ev, fmt.Errorf("rtaccept: api client is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	hosts, ports, err := labScopeTargets(app)
	if err != nil {
		return ev, err
	}
	now := r.now()
	appURLs := labScopeAppURLs(app)
	scopeNote := "local OWASP validation lab only; synthetic data; tear down after test"
	if len(appURLs) > 0 {
		scopeNote += "; in-scope lab URLs: " + strings.Join(appURLs, ", ") + " (never use 127.0.0.1)"
	}
	createBody := map[string]any{
		"name": "OWASP Phase 2 acceptance lab", "client": "owasp-lab-validate",
		"contract_ref": "local-validation-lab", "authorized_by": "operator",
		"valid_from": now.Add(-time.Hour).Format(time.RFC3339),
		"valid_to":   now.Add(24 * time.Hour).Format(time.RFC3339),
		"notes":      scopeNote,
		"profile":    "web", "environment": "lab", "trace_capture_mode": "full",
	}
	var created map[string]any
	if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/engagements", createBody, &created); err != nil {
		return ev, fmt.Errorf("rtaccept: create lab engagement failed: %s", r.Client.sanitizeError(err.Error()))
	}
	rawCreated, _ := json.Marshal(created)
	engID := decodeID(rawCreated)
	if engID == "" {
		return ev, fmt.Errorf("rtaccept: engagement response missing id")
	}
	ev.EngagementID = engID
	r.engagementID = engID
	if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/engagements/"+url.PathEscape(engID)+"/activate", nil, nil); err != nil {
		return ev, fmt.Errorf("rtaccept: activate lab engagement failed: %s", r.Client.sanitizeError(err.Error()))
	}
	ev.ScopeHosts = append([]string(nil), hosts...)
	ev.ScopePorts = append([]string(nil), ports...)
	ev.App = strings.TrimSpace(app)
	ev.Category = strings.ToUpper(strings.TrimSpace(category))
	ev.TraceCaptureMode = "full"
	ev.Environment = "lab"

	portCSV := strings.Join(ports, ",")
	for _, host := range hosts {
		if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/engagements/"+url.PathEscape(engID)+"/scope-rules", map[string]any{
			"type": "ip", "value": host, "ports": portCSV, "note": "OWASP lab local validation scope",
		}, nil); err != nil {
			return ev, fmt.Errorf("rtaccept: add lab scope rule failed: %s", r.Client.sanitizeError(err.Error()))
		}
	}
	// Register the lab hosts as verified topology assets so worker tool calls
	// target the in-scope lab IPs instead of failing topology verification.
	var segResp map[string]any
	if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/engagements/"+url.PathEscape(engID)+"/segments", map[string]any{
		"name": "owasp-lab-local-validation", "zone": "lab", "cidr": labSegmentCIDR(hosts), "profile": "l3",
	}, &segResp); err != nil {
		return ev, fmt.Errorf("rtaccept: add lab topology segment failed: %s", r.Client.sanitizeError(err.Error()))
	}
	rawSeg, _ := json.Marshal(segResp)
	segID := decodeID(rawSeg)
	if segID == "" {
		return ev, fmt.Errorf("rtaccept: lab segment response missing id")
	}
	for _, host := range hosts {
		assetName := "owasp-lab-" + strings.ReplaceAll(host, ".", "-")
		if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/engagements/"+url.PathEscape(engID)+"/assets", map[string]any{
			"kind": "host", "name": assetName, "ip": host, "segment_id": segID,
			"status": "observed", "source": "rtaccept-lab",
			"attributes_json": map[string]any{"lab": "owasp-top10", "app": strings.TrimSpace(app)},
		}, nil); err != nil {
			return ev, fmt.Errorf("rtaccept: add lab topology asset failed: %s", r.Client.sanitizeError(err.Error()))
		}
	}
	policyBody := map[string]any{
		"approval_mode": "risk_based", "passive_sources_enabled": []string{},
		"allowed_packs_tools": []string{"web-mvp", "recon-ext", "web-phase2", "research"},
		"max_rate_per_min":    60, "auto_web_research": true, "cve_watch_enabled": false,
		"default_budget_tokens": 20000000, "l3_gateway_enabled": true,
		"cloud_enabled": false, "phase3_enabled": false, "lab_profiles": []string{},
	}
	if err := r.Client.Do(ctx, http.MethodPut, "/api/v1/engagements/"+url.PathEscape(engID)+"/policy", policyBody, nil); err != nil {
		return ev, fmt.Errorf("rtaccept: configure lab policy failed: %s", r.Client.sanitizeError(err.Error()))
	}
	// Optional provider configuration only when operator supplied a 0600 file;
	// secrets are read from the file and never logged.
	providerID := strings.TrimSpace(os.Getenv("PWNIX_OWASP_PROVIDER_ID"))
	if providerID == "" {
		providerFile := strings.TrimSpace(os.Getenv("PWNIX_OWASP_PROVIDER_FILE"))
		if providerFile != "" {
			if err := r.configureProviderFromFile(ctx, providerFile); err != nil {
				return ev, err
			}
			ev.ProviderConfigured = true
		}
	} else {
		ev.ProviderConfigured = true
	}
	goal := "Validate OWASP Top 10 Phase 2 workflow against the local lab"
	if len(appURLs) > 0 {
		goal += " using only the in-scope lab URLs " + strings.Join(appURLs, ", ")
	}
	goal += " (engagement_id=" + engID + ")"
	if ev.Category != "" {
		goal += " category " + ev.Category
	}
	runBody := map[string]any{"goal": goal}
	if providerID != "" {
		// Route every agent role to the explicitly requested provider profile;
		// otherwise the engine falls back to the first active profile in DB
		// order, which may be an unrelated/stale provider.
		runBody["model_routing"] = map[string]any{
			"default": map[string]any{"provider_profile_id": providerID},
		}
	}
	var runResp map[string]any
	if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/engagements/"+url.PathEscape(engID)+"/runs", runBody, &runResp); err != nil {
		return ev, fmt.Errorf("rtaccept: start lab run failed: %s", r.Client.sanitizeError(err.Error()))
	}
	rawRun, _ := json.Marshal(runResp)
	ev.RunID = decodeID(rawRun)
	r.runID = ev.RunID
	if ev.RunID == "" {
		return ev, fmt.Errorf("rtaccept: run response missing id")
	}
	return ev, nil
}

func (r *Runner) configureProviderFromFile(ctx context.Context, path string) error {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("rtaccept: provider file must exist and be 0600")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 || len(raw) > 64<<10 {
		return fmt.Errorf("rtaccept: provider file invalid")
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("rtaccept: provider file JSON invalid")
	}
	if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/providers", cfg, nil); err != nil {
		return fmt.Errorf("rtaccept: provider configuration failed: %s", r.Client.sanitizeError(err.Error()))
	}
	return nil
}

func hasCheck(checks []Check, name, status string) bool {
	for _, c := range checks {
		if c.Name == name && c.Status == status {
			return true
		}
	}
	return false
}

// resolveEngagement finds the latest lab acceptance engagement when a phase is
// invoked standalone (without a prior RunEngagement in the same process).
func (r *Runner) resolveEngagement(ctx context.Context, eng EngagementEvidence) (EngagementEvidence, error) {
	if r == nil || r.Client == nil {
		return eng, fmt.Errorf("rtaccept: api client is not configured")
	}
	var resp struct {
		Data []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Environment string `json:"environment"`
			RunID       string `json:"run_id"`
		} `json:"data"`
		Engagements []struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Environment string `json:"environment"`
		} `json:"engagements"`
	}
	if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/engagements", nil, &resp); err != nil {
		return eng, fmt.Errorf("rtaccept: list engagements failed: %s", r.Client.sanitizeError(err.Error()))
	}
	items := resp.Data
	if len(items) == 0 {
		for _, e := range resp.Engagements {
			items = append(items, struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				Environment string `json:"environment"`
				RunID       string `json:"run_id"`
			}{ID: e.ID, Name: e.Name, Environment: e.Environment})
		}
	}
	for i := len(items) - 1; i >= 0; i-- {
		e := items[i]
		if e.Environment == "lab" && strings.Contains(strings.ToLower(e.Name), "owasp phase 2") {
			eng.EngagementID = e.ID
			if eng.RunID == "" {
				eng.RunID = e.RunID
			}
			if eng.RunID == "" {
				var runs struct {
					Data []struct {
						ID string `json:"id"`
					} `json:"data"`
				}
				if rerr := r.Client.Do(ctx, http.MethodGet, "/api/v1/runs?engagement_id="+url.QueryEscape(e.ID), nil, &runs); rerr == nil && len(runs.Data) > 0 {
					eng.RunID = runs.Data[len(runs.Data)-1].ID
				}
			}
			r.engagementID = e.ID
			r.runID = eng.RunID
			return eng, nil
		}
	}
	return eng, fmt.Errorf("rtaccept: no lab acceptance engagement found; run -phase agent first")
}
