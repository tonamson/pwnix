package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/domain"
	"pwnix/internal/report"
	"pwnix/internal/store"
)

// ReporterNarrator adapts agents.Set.Report to report.NarrativeFunc. Only rtw
// wires this (with an LLM gateway); rtd keeps report.Service.Narrator nil.
type ReporterNarrator struct {
	Agents *agents.Set
	Router Router
	Store  *store.Store
	Now    func() time.Time
}

func (n *ReporterNarrator) Narrate(ctx context.Context, req report.NarrativeRequest) (report.NarrativeResult, error) {
	if n == nil || n.Agents == nil || n.Agents.Gateway == nil {
		return report.NarrativeResult{}, errors.New("report: narrator agents gateway is unavailable")
	}
	if n.Router == nil {
		return report.NarrativeResult{}, errors.New("report: narrator router is unavailable")
	}
	var run domain.Run
	if strings.TrimSpace(req.RunID) != "" {
		if n.Store != nil {
			loaded, err := n.Store.GetRun(ctx, req.RunID)
			if err != nil {
				return report.NarrativeResult{}, errors.New("report: narrator run unavailable")
			}
			run = *loaded
		} else {
			run = domain.Run{ID: req.RunID, EngagementID: req.EngagementID}
		}
	} else {
		run = domain.Run{ID: "report-" + req.EngagementID, EngagementID: req.EngagementID, Goal: "report"}
	}
	route, err := n.Router.Route(ctx, run, agents.RoleReporter)
	if err != nil {
		return report.NarrativeResult{}, errors.New("report: narrator route failed")
	}
	nonce := ""
	if n.Agents.Nonce != nil {
		nonce = n.Agents.Nonce()
	}
	if nonce == "" {
		buf := make([]byte, 16)
		if _, rerr := rand.Read(buf); rerr == nil {
			nonce = hex.EncodeToString(buf)
		}
	}
	call := agents.CallContext{
		Profile: route.Profile, Creds: route.Creds, RunID: run.ID,
		AgentRole: agents.RoleReporter, Model: route.Model,
		EngagementID: req.EngagementID,
	}
	if req.RunID == "" {
		call.ThreadSource = domain.TrajectorySourceSupervisor
	}
	res, err := n.Agents.Report(ctx, agents.ReporterRequest{
		Call: call, RunID: run.ID, Goal: run.Goal,
		EngagementSummary: "Engagement report " + req.EngagementID,
		StructuredDigest:  req.Digest, SectionDigest: req.Digest,
		Profile: req.Profile, ValidationErrors: req.ValidationErrors,
		Language: req.Language, Nonce: nonce,
	})
	if err != nil {
		return report.NarrativeResult{}, fmt.Errorf("report: narrator request failed")
	}
	return report.NarrativeResult{Narrative: res.Narrative, Summary: res.Summary}, nil
}

var _ = time.Now
