package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

// ScopeCaptureBinder is the production evidence.CaptureBinder used by the API
// and engine before target evidence capture. It validates that the capture is
// bound to real, owned rows: the engagement, a validated app artifact in that
// engagement, an optional run belonging to the engagement, a scope rule or
// campaign brief in that engagement, and an approved unexpired approval that
// targets the offline rea_static analysis class (and the artifact/run when the
// approval binds them). Any missing, malformed or mismatched binding fails
// closed with target_evidence_scope_denied.
type ScopeCaptureBinder struct {
	Store *store.Store
	Now   func() time.Time
}

// NewScopeCaptureBinder returns a production binder backed by st.
func NewScopeCaptureBinder(st *store.Store) *ScopeCaptureBinder {
	return &ScopeCaptureBinder{Store: st, Now: time.Now}
}

func (b *ScopeCaptureBinder) now() time.Time {
	if b != nil && b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

func scopeBindErr(format string, args ...any) error {
	return platform.Errorf(platform.CodeTargetEvidenceScopeDenied, format, args...)
}

// ValidateCaptureBinding implements CaptureBinder.
func (b *ScopeCaptureBinder) ValidateCaptureBinding(ctx context.Context, c Capture) error {
	if b == nil || b.Store == nil {
		return scopeBindErr("evidence capture binder is not configured")
	}
	if err := validateBinding(c.EngagementID, c.ScopeRef, c.ApprovalID); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := b.Store.GetEngagement(ctx, c.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return scopeBindErr("engagement %q is not authorized for evidence capture", c.EngagementID)
		}
		return err
	}
	if strings.TrimSpace(c.ArtifactID) == "" {
		return scopeBindErr("target evidence requires an artifact binding")
	}
	app, err := b.Store.GetAppArtifact(ctx, c.ArtifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return scopeBindErr("app artifact %q is not bound to engagement %q", c.ArtifactID, c.EngagementID)
		}
		return err
	}
	if app.EngagementID != c.EngagementID {
		return scopeBindErr("app artifact %q belongs to another engagement", c.ArtifactID)
	}
	if app.Status != domain.AppArtifactValidated {
		return scopeBindErr("app artifact %q is not validated", c.ArtifactID)
	}
	var run *domain.Run
	if strings.TrimSpace(c.RunID) != "" {
		run, err = b.Store.GetRun(ctx, c.RunID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return scopeBindErr("run %q is not bound to engagement %q", c.RunID, c.EngagementID)
			}
			return err
		}
		if run.EngagementID != c.EngagementID {
			return scopeBindErr("run %q belongs to another engagement", c.RunID)
		}
	}
	scopeOK, err := b.scopeRefBelongsToEngagement(ctx, c.EngagementID, c.ScopeRef)
	if err != nil {
		return err
	}
	if !scopeOK {
		return scopeBindErr("scope_ref %q is not a scope rule or campaign brief in engagement %q", c.ScopeRef, c.EngagementID)
	}
	apr, err := b.Store.GetApproval(ctx, c.ApprovalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return scopeBindErr("approval %q is not registered", c.ApprovalID)
		}
		return err
	}
	if apr.EngagementID != c.EngagementID {
		return scopeBindErr("approval %q belongs to another engagement", c.ApprovalID)
	}
	if apr.Status != domain.ApprovalApproved {
		return scopeBindErr("approval %q is %s (approved required)", c.ApprovalID, apr.Status)
	}
	if !apr.ExpiresAt.IsZero() && !b.now().Before(apr.ExpiresAt.UTC()) {
		return scopeBindErr("approval %q is expired", c.ApprovalID)
	}
	if strings.TrimSpace(apr.RunID) != "" {
		if strings.TrimSpace(c.RunID) == "" || apr.RunID != c.RunID {
			return scopeBindErr("approval %q is bound to run %q", c.ApprovalID, apr.RunID)
		}
	}
	if strings.TrimSpace(apr.NodeID) != "" && strings.TrimSpace(c.NodeID) != "" && apr.NodeID != c.NodeID {
		return scopeBindErr("approval %q is bound to node %q", c.ApprovalID, apr.NodeID)
	}
	if !approvalTargetsREAStatic(apr, c) {
		return scopeBindErr("approval %q is not a rea_static approval for artifact %q", c.ApprovalID, c.ArtifactID)
	}
	_ = run
	return nil
}

var _ CaptureBinder = (*ScopeCaptureBinder)(nil)

func (b *ScopeCaptureBinder) scopeRefBelongsToEngagement(ctx context.Context, engagementID, scopeRef string) (bool, error) {
	rules, err := b.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return false, err
	}
	for _, rule := range rules {
		if rule.ID == scopeRef {
			return true, nil
		}
	}
	brief, err := b.Store.GetCampaignBrief(ctx, scopeRef)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if brief.EngagementID != engagementID {
		return false, nil
	}
	switch brief.Status {
	case domain.CampaignBriefProposed, domain.CampaignBriefApproved:
		return true, nil
	default:
		return false, nil
	}
}

func approvalTargetsREAStatic(apr *domain.Approval, c Capture) bool {
	if apr == nil {
		return false
	}
	kind := apr.ApprovalKind
	if kind != domain.ApprovalKindToolInvocation {
		return false
	}
	proposedRaw := strings.TrimSpace(apr.ProposedActionJSON)
	if proposedRaw == "" || proposedRaw == "{}" || proposedRaw == "null" {
		desc := strings.ToLower(apr.Description)
		return strings.Contains(desc, "rea_static") || strings.Contains(desc, "rea_analyze_artifact") || strings.Contains(desc, "rea analysis")
	}
	var proposed map[string]any
	dec := json.NewDecoder(strings.NewReader(proposedRaw))
	dec.UseNumber()
	if err := dec.Decode(&proposed); err != nil || proposed == nil {
		return false
	}
	identifying := false
	for _, field := range []string{"tool", "action", "approval_class", "approvalClass", "action_class", "actionClass"} {
		raw, ok := proposed[field].(string)
		if !ok || strings.TrimSpace(raw) == "" {
			continue
		}
		identifying = true
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "rea_static", "rea_analyze_artifact", "rea_analysis":
		default:
			return false
		}
	}
	for _, field := range []string{"scope_ref", "scopeRef"} {
		if raw, ok := proposed[field].(string); ok && strings.TrimSpace(raw) != "" && raw != c.ScopeRef {
			return false
		}
	}
	if !approvalArtifactMatches(proposed, c.ArtifactID) {
		return false
	}
	if args, ok := proposed["args"].(map[string]any); ok {
		if !approvalArtifactMatches(args, c.ArtifactID) {
			return false
		}
	}
	if !identifying {
		desc := strings.ToLower(apr.Description)
		return strings.Contains(desc, "rea_static") || strings.Contains(desc, "rea_analyze_artifact") || strings.Contains(desc, "rea analysis")
	}
	return true
}

func approvalArtifactMatches(m map[string]any, artifactID string) bool {
	for _, field := range []string{"artifact_id", "artifactID", "app_artifact_id", "appArtifactID"} {
		if raw, ok := m[field].(string); ok && strings.TrimSpace(raw) != "" && raw != artifactID {
			return false
		}
	}
	return true
}
