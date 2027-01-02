package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"pwnix/internal/owasplab"
)

// CheckChainMapTool verifies the read-only labmap_query adapter matches the
// embedded map for A01-A10, all apps and all chains, and that the running
// stack registers labmap_query in the authenticated tool catalog.
func (r *Runner) CheckChainMapTool(ctx context.Context, eng EngagementEvidence) Check {
	c := Check{Name: "chain_map_tool"}
	if ctx == nil {
		ctx = context.Background()
	}
	categories, apps, chains := 0, 0, 0
	for _, cat := range owasplab.Categories() {
		got, err := owasplab.QueryMap(owasplab.Query{Mode: "category", Value: cat.ID, JSON: true})
		if err != nil {
			c.Status = CheckFail
			c.Detail = fmt.Sprintf("category %s: %v", cat.ID, err)
			return c
		}
		want, _ := json.Marshal(cat)
		raw, _ := json.Marshal(got)
		if string(raw) != string(want) {
			c.Status = CheckFail
			c.Detail = "category " + cat.ID + " does not match embedded map"
			return c
		}
		categories++
	}
	for _, app := range owasplab.Apps() {
		for _, name := range []string{app.Name, app.Service} {
			got, err := owasplab.QueryMap(owasplab.Query{Mode: "app", Value: name, JSON: true})
			if err != nil || !reflect.DeepEqual(got, app) {
				c.Status = CheckFail
				c.Detail = "app " + name + " does not match embedded map"
				return c
			}
		}
		apps++
	}
	for _, ch := range owasplab.Chains() {
		got, err := owasplab.QueryMap(owasplab.Query{Mode: "chain", Value: ch.ID, JSON: true})
		if err != nil {
			c.Status = CheckFail
			c.Detail = fmt.Sprintf("chain %s: %v", ch.ID, err)
			return c
		}
		want, _ := json.Marshal(ch)
		raw, _ := json.Marshal(got)
		if string(raw) != string(want) {
			c.Status = CheckFail
			c.Detail = "chain " + ch.ID + " does not match embedded map"
			return c
		}
		chains++
	}
	if _, err := owasplab.QueryMap(owasplab.Query{Mode: "category", Value: "A11"}); err == nil {
		c.Status = CheckFail
		c.Detail = "invalid category A11 was accepted"
		return c
	}
	// list summary must be bounded and cover all IDs.
	summaryAny, err := owasplab.QueryMap(owasplab.Query{Mode: "list", JSON: true})
	if err != nil {
		c.Status = CheckFail
		c.Detail = err.Error()
		return c
	}
	summary, ok := summaryAny.(owasplab.ListSummary)
	// The embedded map carries every benchmarked lab (the three OWASP labs plus
	// the opt-in lab-bench targets), so compare against the map itself rather
	// than a hardcoded trio.
	if !ok || len(summary.Top10) != len(owasplab.Categories()) || len(summary.Apps) != len(owasplab.Apps()) || len(summary.Chains) != len(owasplab.Chains()) {
		c.Status = CheckFail
		c.Detail = "list summary is incomplete"
		return c
	}
	// Tool catalog must expose labmap_query as an internal read-only tool.
	if r == nil || r.Client == nil {
		c.Status = CheckFail
		c.Detail = "api client is not configured"
		return c
	}
	var catalog struct {
		Data []struct {
			Name     string `json:"name"`
			Internal bool   `json:"internal"`
			Risk     string `json:"risk"`
			Network  string `json:"network_mode"`
			Approval bool   `json:"requires_approval"`
			Class    string `json:"class"`
		} `json:"data"`
	}
	if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/tools", nil, &catalog); err != nil {
		c.Status = CheckFail
		c.Detail = "tool catalog request failed: " + r.Client.sanitizeError(err.Error())
		return c
	}
	found := false
	for _, t := range catalog.Data {
		if strings.EqualFold(strings.TrimSpace(t.Name), "labmap_query") {
			found = true
			if t.Approval {
				c.Status = CheckFail
				c.Detail = "labmap_query must not require approval for read-only query"
				return c
			}
			if t.Network != "" && t.Network != "local" {
				c.Status = CheckFail
				c.Detail = "labmap_query network_mode must be local, got " + t.Network
				return c
			}
		}
	}
	if !found {
		c.Status = CheckFail
		c.Detail = "labmap_query is not registered in /api/v1/tools"
		return c
	}
	c.Status = CheckPass
	c.Detail = fmt.Sprintf("QueryMap matched CLI JSON: categories=%d apps=%d chains=%d; labmap_query registered in catalog", categories, apps, chains)
	return c
}
