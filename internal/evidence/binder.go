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
	if strings.TrimSpace(apr.NodeID) != "" {
		if strings.TrimSpace(c.NodeID) == "" || apr.NodeID != c.NodeID {
			return scopeBindErr("approval %q is bound to node %q", c.ApprovalID, apr.NodeID)
		}
	}
	if !approvalTargetsCapture(apr, c) {
		return scopeBindErr("approval %q is not a bound rea_static/iap_replay approval for artifact %q scope %q", c.ApprovalID, c.ArtifactID, c.ScopeRef)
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
	// Only an approved campaign brief is a valid scope binding; proposed or
	// superseded briefs must fail closed.
	if brief.Status != domain.CampaignBriefApproved {
		return false, nil
	}
	return true, nil
}

// approvalCaptureClass maps an approval proposal identifier to the capture
// workflow class it authorizes: rea_static offline analysis or the V4 lab-only
// iap_replay fixture replay.
func approvalCaptureClass(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "rea_static", "rea_analyze_artifact", "rea_analysis":
		return "rea_static"
	case "iap_replay", "iap_server_replay":
		return "iap_replay"
	default:
		return ""
	}
}

func approvalActionAllowedForWorkflow(workflow, value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	switch workflow {
	case "iap_replay":
		switch v {
		case "purchase", "receipt_verify", "grant", "iap_replay", "iap_server_replay":
			return true
		}
	case "rea_static":
		switch v {
		case "rea_static", "rea_analyze_artifact", "rea_analysis":
			return true
		}
	}
	return false
}

func approvalTargetsCapture(apr *domain.Approval, c Capture) bool {
	if apr == nil || apr.ApprovalKind != domain.ApprovalKindToolInvocation {
		return false
	}
	proposedRaw := strings.TrimSpace(apr.ProposedActionJSON)
	if proposedRaw == "" || proposedRaw == "{}" || proposedRaw == "null" {
		return false
	}
	var proposed map[string]any
	dec := json.NewDecoder(strings.NewReader(proposedRaw))
	dec.UseNumber()
	if err := dec.Decode(&proposed); err != nil || proposed == nil {
		return false
	}
	identifying := false
	workflow := ""
	for _, field := range []string{"tool", "approval_class", "approvalClass", "action_class", "actionClass"} {
		raw, exists := proposed[field]
		if !exists {
			continue
		}
		value, ok := raw.(string)
		if !ok || strings.TrimSpace(value) == "" {
			return false
		}
		identifying = true
		class := approvalCaptureClass(value)
		if class == "" {
			return false
		}
		if workflow == "" {
			workflow = class
		} else if workflow != class {
			return false
		}
	}
	if rawAction, exists := proposed["action"]; exists {
		value, ok := rawAction.(string)
		if !ok || strings.TrimSpace(value) == "" {
			return false
		}
		if workflow == "" {
			class := approvalCaptureClass(value)
			if class == "" {
				return false
			}
			workflow = class
			identifying = true
		} else if !approvalActionAllowedForWorkflow(workflow, value) {
			return false
		} else {
			identifying = true
		}
	}
	if !identifying || (workflow != "rea_static" && workflow != "iap_replay") {
		return false
	}
	if workflow == "iap_replay" && !strings.HasPrefix(strings.TrimSpace(c.CaptureSource), "iap_fixture") {
		return false
	}
	if workflow == "rea_static" && strings.HasPrefix(strings.TrimSpace(c.CaptureSource), "iap_fixture") {
		return false
	}
	var args map[string]any
	if rawArgs, exists := proposed["args"]; exists {
		parsed, ok := rawArgs.(map[string]any)
		if !ok || parsed == nil {
			return false
		}
		args = parsed
	}
	artifactFields := []string{"artifact_id", "artifactID", "app_artifact_id", "appArtifactID"}
	artifactFound, artifactOK := approvalFieldsMatch(proposed, artifactFields, c.ArtifactID)
	if args != nil {
		found, ok := approvalFieldsMatch(args, artifactFields, c.ArtifactID)
		artifactFound = artifactFound || found
		artifactOK = artifactOK && ok
	}
	if !artifactFound || !artifactOK {
		return false
	}
	scopeFields := []string{"scope_ref", "scopeRef"}
	scopeFound, scopeOK := approvalFieldsMatch(proposed, scopeFields, c.ScopeRef)
	if args != nil {
		found, ok := approvalFieldsMatch(args, scopeFields, c.ScopeRef)
		scopeFound = scopeFound || found
		scopeOK = scopeOK && ok
	}
	return scopeFound && scopeOK
}

func approvalFieldsMatch(m map[string]any, fields []string, want string) (found bool, ok bool) {
	ok = true
	for _, field := range fields {
		raw, exists := m[field]
		if !exists {
			continue
		}
		value, isString := raw.(string)
		if !isString || strings.TrimSpace(value) == "" {
			return true, false
		}
		found = true
		if value != want {
			return true, false
		}
	}
	return found, ok
}
