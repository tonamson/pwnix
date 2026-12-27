package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func (r *Runner) cloneClient(token string) *Client {
	if r == nil || r.Client == nil {
		return nil
	}
	return &Client{BaseURL: r.Client.BaseURL, Token: token, HTTP: r.Client.HTTP}
}

func statusOf(err error) int {
	if apiErr, ok := err.(*APIError); ok {
		return apiErr.Status
	}
	return 0
}

// CheckNegatives performs safe, bounded negative API probes and asserts
// fail-closed behavior without creating any tool invocation or side effect.
func (r *Runner) CheckNegatives(ctx context.Context, eng EngagementEvidence) []Check {
	checks := []Check{}
	if ctx == nil {
		ctx = context.Background()
	}
	client := r.Client
	if client == nil {
		return []Check{{Name: "negatives", Status: CheckFail, Detail: "api client is not configured"}}
	}
	if strings.TrimSpace(eng.EngagementID) == "" {
		return []Check{{Name: "negatives", Status: CheckFail, Detail: "engagement_id is required"}}
	}
	engPath := "/api/v1/engagements/" + url.PathEscape(eng.EngagementID)

	// Missing token must be rejected with 401.
	noToken := *client
	noToken.Token = ""
	err := noToken.Do(ctx, http.MethodGet, engPath, nil, nil)
	checks = append(checks, Check{
		Name: "auth_missing_token", Status: checkExpectStatus(err, http.StatusUnauthorized),
		Detail: fmt.Sprintf("GET engagement without token -> HTTP %d", statusOf(err)),
	})
	// Wrong token must be rejected with 401 and never appear in details.
	wrong := *client
	wrong.Token = "rtaccept-wrong-token-sentinel"
	err = wrong.Do(ctx, http.MethodGet, engPath, nil, nil)
	detail := fmt.Sprintf("GET engagement with wrong token -> HTTP %d", statusOf(err))
	if strings.Contains(detail, "rtaccept-wrong-token-sentinel") {
		detail = "token redaction failure"
	}
	checks = append(checks, Check{
		Name: "auth_wrong_token", Status: checkExpectStatus(err, http.StatusUnauthorized), Detail: detail,
	})

	// Unknown IDs fail closed with 404.
	for _, tc := range []struct{ name, path string }{
		{"unknown_engagement", "/api/v1/engagements/__rtaccept_missing__"},
		{"unknown_run", "/api/v1/runs/__rtaccept_missing__"},
		{"unknown_finding", "/api/v1/findings/__rtaccept_missing__"},
	} {
		err := client.Do(ctx, http.MethodGet, tc.path, nil, nil)
		checks = append(checks, Check{
			Name: tc.name, Status: checkExpectStatus(err, http.StatusNotFound),
			Detail: fmt.Sprintf("GET %s -> HTTP %d (expected 404)", tc.path, statusOf(err)),
		})
	}

	// Scope isolation: only lab scope rules may exist; an out-of-scope host is
	// never sent to any invocation endpoint.
	var scopeResp struct {
		Data []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"data"`
		Rules []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"rules"`
	}
	err = client.Do(ctx, http.MethodGet, engPath+"/scope-rules", nil, &scopeResp)
	if err != nil {
		checks = append(checks, Check{Name: "scope_denied", Status: CheckFail,
			Detail: "scope-rules request failed: " + client.sanitizeError(err.Error())})
	} else {
		rules := scopeResp.Data
		if len(rules) == 0 {
			rules = scopeResp.Rules
		}
		allowed := map[string]bool{}
		for _, h := range eng.ScopeHosts {
			allowed[h] = true
		}
		bad := []string{}
		inScope := 0
		for _, rule := range rules {
			v := strings.TrimSpace(rule.Value)
			if rule.Type == "ip" || rule.Type == "cidr" || rule.Type == "domain" || rule.Type == "url" {
				if allowed[v] {
					inScope++
				} else {
					bad = append(bad, v)
				}
			}
		}
		if len(eng.ScopeHosts) > 0 && inScope == 0 {
			checks = append(checks, Check{Name: "scope_denied", Status: CheckFail,
				Detail: "engagement has no in-scope lab target rule"})
		} else if len(bad) > 0 {
			checks = append(checks, Check{Name: "scope_denied", Status: CheckFail,
				Detail: "out-of-scope rules found: " + strings.Join(bad, ",")})
		} else {
			checks = append(checks, Check{Name: "scope_denied", Status: CheckPass,
				Detail: "only in-scope lab rules present; out-of-scope probe was not invoked"})
		}
	}

	// Wrong approval hash on a missing PoC must fail closed before execution.
	replayBody := map[string]any{
		"finding_id": "rtaccept-missing", "approval_id": "rtaccept-missing",
		"approval_hash": "sha256:" + strings.Repeat("0", 64), "mode": "lab_replica",
	}
	err = client.Do(ctx, http.MethodPost, "/api/v1/pocs/__rtaccept_missing__/replays", replayBody, nil)
	status := statusOf(err)
	ok := status == http.StatusBadRequest || status == http.StatusNotFound || status == http.StatusConflict || status == http.StatusForbidden
	checks = append(checks, Check{
		Name: "approval_wrong_hash", Status: checkBool(ok),
		Detail: fmt.Sprintf("wrong approval hash / missing PoC replay -> HTTP %d (fail closed, no execution)", status),
	})

	// Unknown approval decision must fail closed.
	err = client.Do(ctx, http.MethodPost, "/api/v1/approvals/__rtaccept_missing__/approve", map[string]any{"reason": "rtaccept negative probe"}, nil)
	status = statusOf(err)
	ok = status == http.StatusNotFound || status == http.StatusConflict || status == http.StatusBadRequest
	checks = append(checks, Check{
		Name: "unknown_approval", Status: checkBool(ok),
		Detail: fmt.Sprintf("unknown approval decision -> HTTP %d (fail closed)", status),
	})
	return checks
}

func checkExpectStatus(err error, want int) string {
	if statusOf(err) == want {
		return CheckPass
	}
	if err == nil {
		return CheckFail
	}
	return CheckFail
}

func checkBool(ok bool) string {
	if ok {
		return CheckPass
	}
	return CheckFail
}
