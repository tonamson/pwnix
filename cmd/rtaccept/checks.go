package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"pwnix/internal/owasplab"
)

type toolCatalogEntry struct {
	Name              string `json:"name"`
	Status            string `json:"status,omitempty"`
	Available         *bool  `json:"available,omitempty"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
}

// CheckHealth verifies /health, /readyz and /version. Readiness failures are
// failures, never skips.
func (r *Runner) CheckHealth(ctx context.Context) Check {
	c := Check{Name: "health"}
	if r == nil || r.Client == nil {
		c.Status = CheckFail
		c.Detail = "api client is not configured"
		return c
	}
	var health struct {
		Status string `json:"status"`
	}
	if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/health", nil, &health); err != nil || health.Status != "ok" {
		c.Status = CheckFail
		c.Detail = "health endpoint failed"
		if err != nil {
			c.Detail += ": " + r.Client.sanitizeError(err.Error())
		}
		return c
	}
	var ready struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/readyz", nil, &ready); err != nil || ready.Status != "ok" {
		c.Status = CheckFail
		c.Detail = "readiness endpoint failed"
		if err != nil {
			c.Detail += ": " + r.Client.sanitizeError(err.Error())
		} else if ready.Reason != "" {
			c.Detail += ": " + ready.Reason
		}
		return c
	}
	var version struct {
		Version string `json:"version"`
		Commit  string `json:"commit"`
	}
	if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/version", nil, &version); err != nil || strings.TrimSpace(version.Version) == "" {
		c.Status = CheckFail
		c.Detail = "version endpoint failed"
		if err != nil {
			c.Detail += ": " + r.Client.sanitizeError(err.Error())
		}
		return c
	}
	c.Status = CheckPass
	c.Detail = "health ok; readiness ok; version=" + version.Version
	return c
}

// CheckToolCatalog verifies the authenticated /api/v1/tools catalog contains
// every map-derived required tool for app with an available status.
func (r *Runner) CheckToolCatalog(ctx context.Context, app string) Check {
	name := "tools"
	if strings.TrimSpace(app) != "" {
		name = "tools_" + strings.ToLower(strings.TrimSpace(app))
	}
	c := Check{Name: name}
	if r == nil || r.Client == nil {
		c.Status = CheckFail
		c.Detail = "api client is not configured"
		return c
	}
	required, err := owasplab.RequiredToolsForApp(app)
	if err != nil {
		c.Status = CheckFail
		c.Detail = err.Error()
		return c
	}
	var envelope struct {
		Data  []toolCatalogEntry `json:"data"`
		Tools []toolCatalogEntry `json:"tools"`
	}
	if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/tools", nil, &envelope); err != nil {
		c.Status = CheckFail
		c.Detail = "tool catalog request failed: " + r.Client.sanitizeError(err.Error())
		return c
	}
	entries := envelope.Data
	if len(entries) == 0 {
		entries = envelope.Tools
	}
	if len(entries) == 0 {
		c.Status = CheckFail
		c.Detail = "tool catalog returned no entries"
		return c
	}
	byName := map[string]toolCatalogEntry{}
	for _, e := range entries {
		byName[strings.ToLower(strings.TrimSpace(e.Name))] = e
	}
	missing := []string{}
	unavailable := []string{}
	for _, req := range required {
		e, ok := byName[strings.ToLower(req)]
		if !ok {
			missing = append(missing, req)
			continue
		}
		if e.Available != nil {
			if !*e.Available {
				unavailable = append(unavailable, req)
			}
			continue
		}
		if e.Status != "" && e.Status != "available" && e.Status != "ok" && e.Status != "existing" {
			unavailable = append(unavailable, req)
		}
	}
	if len(missing) > 0 || len(unavailable) > 0 {
		c.Status = CheckFail
		parts := []string{}
		if len(missing) > 0 {
			parts = append(parts, "missing required tools: "+strings.Join(missing, ","))
		}
		if len(unavailable) > 0 {
			parts = append(parts, "unavailable required tools: "+strings.Join(unavailable, ","))
		}
		c.Detail = strings.Join(parts, "; ")
		return c
	}
	c.Status = CheckPass
	c.Detail = fmt.Sprintf("catalog entries=%d required=%d available", len(byName), len(required))
	return c
}

// CheckHarness verifies the runtime harness boundary: no host Docker socket,
// no host-network escape, and dind readiness when a probe is configured.
func (r *Runner) CheckHarness(ctx context.Context) Check {
	c := Check{Name: "harness"}
	if ctx == nil {
		ctx = context.Background()
	}
	hostSocket := "/var/run/docker.sock"
	if info, err := os.Stat(hostSocket); err == nil && !info.IsDir() {
		c.Status = CheckFail
		c.Detail = "host docker socket is present inside the acceptance container"
		return c
	}
	if dh := strings.TrimSpace(os.Getenv("DOCKER_HOST")); strings.HasPrefix(dh, "unix:///var/run/docker.sock") || strings.HasPrefix(dh, "tcp://") {
		c.Status = CheckFail
		c.Detail = "DOCKER_HOST exposes a host Docker socket/daemon"
		return c
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("PWNIX_ACCEPTANCE_HOST_NETWORK")), "1") {
		c.Status = CheckFail
		c.Detail = "host network is forbidden for acceptance"
		return c
	}
	if strings.TrimSpace(os.Getenv("PWNIX_DIND_REACHABLE")) != "1" {
		c.Status = CheckSkip
		c.Detail = "dind_unavailable: no dind/rtguard/L3 probe configured (set PWNIX_DIND_REACHABLE=1 after harness smoke)"
		return c
	}
	c.Status = CheckPass
	c.Detail = "no host socket; dind reachability and harness smoke confirmed by operator probe"
	return c
}

// CheckLabLifecycle probes the local pinned lab apps from the map using
// bounded HTTP requests. Unreachable lab apps are reported as skip with an
// exact reason unless live acceptance is required.
func (r *Runner) CheckLabLifecycle(ctx context.Context) Check {
	c := Check{Name: "lab_lifecycle"}
	if ctx == nil {
		ctx = context.Background()
	}
	apps := owasplab.Apps()
	client := &http.Client{Timeout: 5 * time.Second}
	checked, failed := 0, 0
	var details []string
	for _, app := range apps {
		if strings.TrimSpace(r.App) != "" {
			a, ok := owasplab.FindApp(r.App)
			if !ok || !strings.EqualFold(a.Name, app.Name) {
				continue
			}
		}
		checked++
		url := strings.TrimRight(app.LocalhostURL, "/") + app.HealthPath
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			failed++
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			failed++
			details = append(details, app.Name+":unreachable")
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), app.HealthExpect) {
			failed++
			details = append(details, app.Name+":health_failed")
			continue
		}
		details = append(details, app.Name+":ok")
	}
	if checked == 0 {
		c.Status = CheckFail
		c.Detail = "no matching lab app"
		return c
	}
	if failed > 0 {
		if r != nil && r.RequireLive {
			c.Status = CheckFail
		} else {
			c.Status = CheckSkip
		}
		c.Detail = "lab_unavailable: " + strings.Join(details, ",")
		return c
	}
	c.Status = CheckPass
	c.Detail = "lab apps healthy: " + strings.Join(details, ",")
	return c
}
