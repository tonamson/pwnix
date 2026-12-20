package evidence

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

// ScopeCaptureBinder is the production evidence.CaptureBinder used by the API,
// engine and lab harnesses before target evidence capture. It validates that
// the capture is bound to real, owned rows: the engagement, a validated app
// artifact in that engagement, an optional run belonging to the engagement, a
// scope rule or campaign brief in that engagement, and an approved unexpired
// approval whose proposal tool/class is bound to the capture source (offline
// rea_static, mitm_capture, or the mobile_dynamic lab-xenforo profile) and
// whose artifact/scope match the capture. Any missing, malformed or mismatched
// binding fails closed with target_evidence_scope_denied.
type ScopeCaptureBinder struct {
	Store *store.Store
	Now   func() time.Time
}

// captureApprovalPolicy binds a capture source to the approval class, tool
// allowlist and (for lab sources) lab profile that an approval must carry.
// Unknown capture sources fail closed rather than inheriting rea_static.
type captureApprovalPolicy struct {
	class                    string
	allowedClasses           map[string]bool
	tools                    map[string]bool
	labProfile               string
	requireExplicitClass     bool
	requireSourceBinding     bool
	requireLabProfileBinding bool
}

func (p captureApprovalPolicy) matchesClass(value string) bool {
	if len(p.allowedClasses) > 0 {
		return p.allowedClasses[strings.ToLower(strings.TrimSpace(value))]
	}
	return strings.TrimSpace(value) == p.class
}

func (p captureApprovalPolicy) classLabel() string {
	if p.class != "" {
		return p.class
	}
	if len(p.allowedClasses) > 0 {
		classes := make([]string, 0, len(p.allowedClasses))
		for class, allowed := range p.allowedClasses {
			if allowed {
				classes = append(classes, class)
			}
		}
		sort.Strings(classes)
		return strings.Join(classes, "|")
	}
	return ""
}

var captureApprovalPolicies = map[string]captureApprovalPolicy{
	"rea_static": {
		class: "rea_static",
		tools: map[string]bool{
			"rea_analyze_artifact": true,
			"rea_analysis":         true,
		},
		// Engine-generated rea_analyze_artifact proposals carry the tool name
		// and args without a separate approval_class field; the allowlisted
		// tool itself is uniquely rea_static. Dynamic/lab sources below still
		// require an explicit matching class.
	},
	"mitm_capture": {
		class: "mitm_capture",
		tools: map[string]bool{
			"mitm_capture":              true,
			"platform_evidence_capture": true,
		},
		requireExplicitClass: true,
	},
	"platform_evidence_capture": {
		allowedClasses: map[string]bool{
			"mobile_dynamic":  true,
			"desktop_dynamic": true,
		},
		tools: map[string]bool{
			"platform_evidence_capture": true,
		},
		requireExplicitClass: true,
	},
	"lab-xenforo": {
		class: "mobile_dynamic",
		tools: map[string]bool{
			"platform_evidence_capture": true,
			"lab_xenforo_capture":       true,
		},
		labProfile:               "lab-xenforo",
		requireExplicitClass:     true,
		requireSourceBinding:     true,
		requireLabProfileBinding: true,
	},
	"iap_fixture": {
		class: "iap_replay",
		tools: map[string]bool{
			"iap_server_replay":         true,
			"platform_evidence_capture": true,
			"iap_replay":                true,
		},
		labProfile: "lab-game-iap",
		// Lab IAP proposals carry the lab-game-iap profile; when present it
		// must match, while engine-generated/manual proposals may omit it.
		requireExplicitClass: true,
	},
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
	policy, sourceKey, ok := approvalPolicyForCaptureSource(c.CaptureSource)
	if !ok {
		return scopeBindErr("capture_source %q is not supported for target evidence capture", c.CaptureSource)
	}
	if !approvalTargetsCapture(apr, c, policy, sourceKey) {
		return scopeBindErr("approval %q is not a bound %s approval (class %s) for capture_source %q artifact %q scope %q",
			c.ApprovalID, policy.classLabel(), policy.classLabel(), sourceKey, c.ArtifactID, c.ScopeRef)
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

func approvalPolicyForCaptureSource(source string) (captureApprovalPolicy, string, bool) {
	key := strings.ToLower(strings.TrimSpace(source))
	if key == "" {
		return captureApprovalPolicy{}, "", false
	}
	if policy, ok := captureApprovalPolicies[key]; ok {
		return policy, key, true
	}
	// iap_fixture captures carry a stage suffix (for example
	// "iap_fixture:ledger_after"); all stages share the iap_replay policy.
	if strings.HasPrefix(key, "iap_fixture") {
		return captureApprovalPolicies["iap_fixture"], key, true
	}
	return captureApprovalPolicy{}, "", false
}

func approvalTargetsCapture(apr *domain.Approval, c Capture, policy captureApprovalPolicy, sourceKey string) bool {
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
	objects := []map[string]any{proposed}
	if rawArgs, exists := proposed["args"]; exists {
		parsed, ok := rawArgs.(map[string]any)
		if !ok || parsed == nil {
			return false
		}
		objects = append(objects, parsed)
	}

	// The approval must name a tool allowlisted for this capture source and,
	// for dynamic/lab capture sources, explicitly carry the matching approval
	// class; an offline rea_static approval can never authorize dynamic/lab
	// evidence capture.
	classFound, classOK := approvalClassFieldsMatchObjects(objects,
		[]string{"approval_class", "approvalClass", "action_class", "actionClass"}, policy)
	if policy.requireExplicitClass && !classFound {
		return false
	}
	if classFound && !classOK {
		return false
	}
	toolFound, toolOK := approvalToolAllowed(objects, policy.tools)
	if !toolFound || !toolOK {
		return false
	}
	if !approvalCaptureSourceMatches(objects, []string{"capture_source", "captureSource"}, sourceKey, policy) {
		return false
	}
	if !approvalOptionalFieldMatches(objects, []string{"lab_profile", "labProfile"}, policy.labProfile, policy.requireLabProfileBinding) {
		return false
	}
	artifactFound, artifactOK := approvalFieldsMatchObjects(objects,
		[]string{"artifact_id", "artifactID", "app_artifact_id", "appArtifactID"}, c.ArtifactID)
	if !artifactFound || !artifactOK {
		return false
	}
	scopeFound, scopeOK := approvalFieldsMatchObjects(objects, []string{"scope_ref", "scopeRef"}, c.ScopeRef)
	return scopeFound && scopeOK
}

func approvalToolAllowed(objects []map[string]any, allowed map[string]bool) (found bool, ok bool) {
	ok = true
	for _, object := range objects {
		for _, field := range []string{"tool"} {
			raw, exists := object[field]
			if !exists {
				continue
			}
			value, isString := raw.(string)
			if !isString || strings.TrimSpace(value) == "" {
				return true, false
			}
			found = true
			if !allowed[strings.ToLower(strings.TrimSpace(value))] {
				ok = false
			}
		}
	}
	return found, ok
}

func approvalClassFieldsMatchObjects(objects []map[string]any, fields []string, policy captureApprovalPolicy) (found bool, ok bool) {
	ok = true
	for _, obj := range objects {
		for _, field := range fields {
			raw, exists := obj[field]
			if !exists {
				continue
			}
			value, isString := raw.(string)
			if !isString || strings.TrimSpace(value) == "" {
				return true, false
			}
			found = true
			if !policy.matchesClass(value) {
				ok = false
			}
		}
	}
	return found, ok
}

func approvalCaptureSourceMatches(objects []map[string]any, fields []string, sourceKey string, policy captureApprovalPolicy) bool {
	found := false
	lowerSource := strings.ToLower(strings.TrimSpace(sourceKey))
	for _, obj := range objects {
		for _, field := range fields {
			raw, exists := obj[field]
			if !exists {
				continue
			}
			value, isString := raw.(string)
			if !isString || strings.TrimSpace(value) == "" {
				return false
			}
			found = true
			lowerValue := strings.ToLower(strings.TrimSpace(value))
			if lowerValue == lowerSource {
				continue
			}
			// IAP fixture capture stages share one approval policy family
			// (for example approval preview "iap_fixture" authorizes the
			// deterministic chain capture source "iap_fixture:platform_chain").
			if strings.HasPrefix(lowerSource, "iap_fixture") && strings.HasPrefix(lowerValue, "iap_fixture") {
				continue
			}
			return false
		}
	}
	if policy.requireSourceBinding && !found {
		return false
	}
	return true
}

func approvalOptionalFieldMatches(objects []map[string]any, fields []string, want string, required bool) bool {
	found := false
	ok := true
	for _, object := range objects {
		for _, field := range fields {
			raw, exists := object[field]
			if !exists {
				continue
			}
			value, isString := raw.(string)
			if !isString || strings.TrimSpace(value) == "" {
				return false
			}
			found = true
			if value != want {
				ok = false
			}
		}
	}
	if required && !found {
		return false
	}
	return ok
}

func approvalFieldsMatchObjects(objects []map[string]any, fields []string, want string) (found bool, ok bool) {
	ok = true
	for _, object := range objects {
		objectFound, objectOK := approvalFieldsMatchObject(object, fields, want)
		found = found || objectFound
		ok = ok && objectOK
	}
	return found, ok
}

func approvalFieldsMatchObject(object map[string]any, fields []string, want string) (found bool, ok bool) {
	ok = true
	for _, field := range fields {
		raw, exists := object[field]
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
