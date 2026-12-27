package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

type pocRunEntry struct {
	ID               string `json:"id"`
	POCID            string `json:"poc_id"`
	FindingID        string `json:"finding_id"`
	Mode             string `json:"mode"`
	Result           string `json:"result"`
	EvidenceID       string `json:"evidence_id"`
	VerificationHash string `json:"verification_hash"`
}

// CheckPoC validates the approval-gated PoC package + independent replay
// verification path through the U4 API. It never executes host commands and
// refuses to claim verification unless a sandbox replay recorded result=pass
// with evidence and verification hash.
func (r *Runner) CheckPoC(ctx context.Context, eng EngagementEvidence) Check {
	c := Check{Name: "poc"}
	if r == nil || r.Client == nil {
		c.Status = CheckFail
		c.Detail = "api client is not configured"
		return c
	}
	if strings.TrimSpace(eng.EngagementID) == "" {
		var err error
		eng, err = r.resolveEngagement(ctx, eng)
		if err != nil {
			c.Status = CheckFail
			c.Detail = err.Error()
			return c
		}
	}
	if strings.TrimSpace(eng.RunID) != "" {
		if _, err := r.waitRunTerminal(ctx, eng.RunID); err != nil {
			c.Status = CheckFail
			c.Detail = err.Error()
			return c
		}
	}
	findingIDs := []string{}
	if strings.TrimSpace(eng.FindingID) != "" {
		findingIDs = append(findingIDs, strings.TrimSpace(eng.FindingID))
	} else if strings.TrimSpace(eng.RunID) != "" {
		var findings struct {
			Data []struct {
				ID     string `json:"id"`
				Status string `json:"status"`
			} `json:"data"`
		}
		if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/runs/"+url.PathEscape(eng.RunID)+"/findings", nil, &findings); err != nil {
			c.Status = CheckFail
			c.Detail = "list run findings failed: " + r.Client.sanitizeError(err.Error())
			return c
		}
		for _, f := range findings.Data {
			if f.ID != "" {
				findingIDs = append(findingIDs, f.ID)
			}
		}
	}
	pocIDs := []string{}
	if strings.TrimSpace(eng.POCID) != "" {
		pocIDs = append(pocIDs, strings.TrimSpace(eng.POCID))
	}
	for _, fid := range findingIDs {
		var list struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/pocs?finding_id="+url.QueryEscape(fid), nil, &list); err != nil {
			c.Status = CheckFail
			c.Detail = "list pocs failed: " + r.Client.sanitizeError(err.Error())
			return c
		}
		for _, p := range list.Data {
			if p.ID != "" {
				pocIDs = append(pocIDs, p.ID)
			}
		}
	}
	if len(pocIDs) == 0 {
		c.Status = CheckSkip
		c.Detail = "poc_not_available: no POC recorded for engagement/run yet"
		if r.RequireLive {
			c.Status = CheckFail
		}
		return c
	}
	verified := 0
	runsChecked := 0
	packagesChecked := 0
	for _, pocID := range pocIDs {
		// Package must exist or be buildable without executing the PoC.
		var pkg struct {
			PackageID      string `json:"package_id"`
			ManifestSHA256 string `json:"manifest_sha256,omitempty"`
			ManifestMeta   *struct {
				ManifestSHA256 string `json:"manifest_sha256"`
				Entrypoint     string `json:"entrypoint"`
				Language       string `json:"language"`
			} `json:"manifest_metadata,omitempty"`
		}
		err := r.Client.Do(ctx, http.MethodGet, "/api/v1/pocs/"+url.PathEscape(pocID)+"/package", nil, &pkg)
		if err != nil {
			status := statusOf(err)
			if status != http.StatusNotFound {
				c.Status = CheckFail
				c.Detail = "poc package lookup failed: " + r.Client.sanitizeError(err.Error())
				return c
			}
			var created struct {
				ManifestMeta struct {
					ManifestSHA256 string `json:"manifest_sha256"`
					Entrypoint     string `json:"entrypoint"`
					Language       string `json:"language"`
				} `json:"manifest_metadata"`
			}
			if err := r.Client.Do(ctx, http.MethodPost, "/api/v1/pocs/"+url.PathEscape(pocID)+"/package", map[string]any{"redact_pii": true}, &created); err != nil {
				c.Status = CheckFail
				c.Detail = "poc package build failed: " + r.Client.sanitizeError(err.Error())
				return c
			}
			if strings.TrimSpace(created.ManifestMeta.ManifestSHA256) == "" || strings.TrimSpace(created.ManifestMeta.Entrypoint) == "" {
				c.Status = CheckFail
				c.Detail = "poc package build missing manifest metadata"
				return c
			}
			packagesChecked++
		} else if strings.TrimSpace(pkg.PackageID) == "" {
			c.Status = CheckFail
			c.Detail = "poc package response missing package id"
			return c
		} else {
			packagesChecked++
		}
		var runs struct {
			Data []pocRunEntry `json:"data"`
		}
		if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/poc-runs?poc_id="+url.QueryEscape(pocID), nil, &runs); err != nil {
			c.Status = CheckFail
			c.Detail = "list poc runs failed: " + r.Client.sanitizeError(err.Error())
			return c
		}
		runsChecked += len(runs.Data)
		for _, run := range runs.Data {
			if strings.EqualFold(run.Result, "pass") && strings.TrimSpace(run.EvidenceID) != "" && strings.TrimSpace(run.VerificationHash) != "" {
				verified++
			}
		}
	}
	if verified == 0 {
		// Replay exists but none passed: fail closed (false-positive rejected).
		if runsChecked > 0 {
			c.Status = CheckFail
			c.Detail = fmt.Sprintf("poc packages=%d replay_runs=%d but no verified pass with evidence/verification_hash", packagesChecked, runsChecked)
			return c
		}
		c.Status = CheckSkip
		c.Detail = fmt.Sprintf("poc_not_executed: poc packages=%d but no sandbox replay recorded", packagesChecked)
		if r.RequireLive {
			c.Status = CheckFail
		}
		return c
	}
	c.Status = CheckPass
	c.Detail = fmt.Sprintf("poc packages=%d replay_runs=%d verified=%d", packagesChecked, runsChecked, verified)
	return c
}
