package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/gateway"
	"pwnix/internal/phase3"
	"pwnix/internal/rtnet"
	"pwnix/internal/scope"
)

func newChiselProfile() domain.ServiceProfile {
	return domain.ServiceProfile{
		Name:               "chisel",
		Kind:               domain.ServiceKindPivot,
		Provider:           domain.SessionProviderDind,
		ImageRef:           phase3.ImagePivot,
		Cmd:                []string{"/usr/local/bin/chisel", "server", "--host", "segment"},
		Env:                map[string]string{"PWNIX_SERVICE": "chisel"},
		HealthCheckJSON:    `{"kind":"process","command":"/usr/local/bin/chisel"}`,
		TTLMinutes:         60,
		LabOnly:            false,
		RequiresLabDefault: true,
		StepUpClass:        "pivot_tunnel",
		LabProfile:         "lab-isolated",
		AllowedActions:     []string{"start", "stop", "status", "rotate", "route"},
		Actions: []domain.ServiceActionSpec{
			{Name: "start", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "stop", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "status", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "rotate", Risk: "medium", RequiresApproval: true, ApprovalClass: "pivot_tunnel", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "route", Risk: "high", RequiresApproval: true, ApprovalClass: "pivot_tunnel", InputSchema: json.RawMessage(routeSchema)},
		},
		RotationJSON: `{"kind":"token","rotate_seconds":3600}`,
		LicenseNote:  "chisel upstream jpillora/chisel LICENSE (MIT); internal-only, not redistributed",
	}
}

func newLigoloProfile() domain.ServiceProfile {
	return domain.ServiceProfile{
		Name:                 "ligolo-ng",
		Kind:                 domain.ServiceKindPivot,
		Provider:             domain.SessionProviderDind,
		ImageRef:             phase3.ImagePivot,
		Cmd:                  []string{"/usr/local/bin/ligolo-proxy", "-selfcert", "-laddr", "segment:11601"},
		Env:                  map[string]string{"PWNIX_SERVICE": "ligolo-ng"},
		HealthCheckJSON:      `{"kind":"process","command":"/usr/local/bin/ligolo-proxy"}`,
		TTLMinutes:           60,
		LabOnly:              true,
		RequiresLabDefault:   true,
		RequiresCapabilities: []string{"NET_ADMIN"},
		StepUpClass:          "pivot_tunnel",
		LabProfile:           "lab-isolated",
		AllowedActions:       []string{"start", "stop", "status", "rotate", "route"},
		Actions: []domain.ServiceActionSpec{
			{Name: "start", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "stop", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "status", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "rotate", Risk: "medium", RequiresApproval: true, ApprovalClass: "pivot_tunnel", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "route", Risk: "high", RequiresApproval: true, ApprovalClass: "pivot_tunnel", InputSchema: json.RawMessage(routeSchema)},
		},
		RotationJSON: `{"kind":"token","rotate_seconds":3600}`,
		LicenseNote:  "ligolo-ng upstream nicocha30/ligolo-ng LICENSE (GPL-3.0); internal-only, not redistributed",
	}
}

const routeSchema = `{
  "type":"object","additionalProperties":false,
  "properties":{
    "op":{"type":"string","enum":["add","remove"]},
    "from_segment_id":{"type":"string","minLength":1,"maxLength":128},
    "to_segment_id":{"type":"string","minLength":1,"maxLength":128},
    "cidr":{"type":"string","minLength":1,"maxLength":64},
    "port":{"type":"integer","minimum":1,"maximum":65535},
    "protocol":{"type":"string","enum":["tcp","udp","any"]}
  },"required":["op","from_segment_id","to_segment_id","cidr","port","protocol"]}`

type pivotRoute struct {
	FromSegmentID string `json:"from_segment_id"`
	ToSegmentID   string `json:"to_segment_id"`
	CIDR          string `json:"cidr"`
	Port          int    `json:"port"`
	Protocol      string `json:"protocol"`
}

func handlePivotAction(ctx context.Context, ac *actionContext) (map[string]any, error) {
	switch ac.action {
	case "start":
		return map[string]any{"status": "running"}, nil
	case "stop":
		ac.stopAfter = true
		return map[string]any{"status": "stopping"}, nil
	case "status":
		return map[string]any{"status": "running", "routes": ac.routes()}, nil
	case "rotate":
		ref, err := ac.m.rotateSessionToken(ctx, ac.session, ac.profile, ac.actionID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"rotated": true, "token_ref": ref}, nil
	case "route":
		return handlePivotRoute(ctx, ac)
	default:
		return nil, fmt.Errorf("services: unsupported pivot action %q", ac.action)
	}
}

func routeFromArgs(args map[string]any) (pivotRoute, error) {
	var r pivotRoute
	r.FromSegmentID, _ = args["from_segment_id"].(string)
	r.ToSegmentID, _ = args["to_segment_id"].(string)
	r.CIDR, _ = args["cidr"].(string)
	r.Protocol, _ = args["protocol"].(string)
	port, err := verifyIntArg(args, "port", 1, 65535)
	if err != nil {
		return r, err
	}
	r.Port = port
	if strings.TrimSpace(r.FromSegmentID) == "" || strings.TrimSpace(r.ToSegmentID) == "" {
		return r, fmt.Errorf("services: route requires from_segment_id and to_segment_id")
	}
	if r.CIDR == "0.0.0.0/0" || r.CIDR == "::/0" || strings.TrimSpace(r.CIDR) == "" {
		return r, fmt.Errorf("services: route cidr must not be a default route")
	}
	prefix, err := netip.ParsePrefix(r.CIDR)
	if err != nil || prefix.Bits() == 0 || prefix.Addr().IsUnspecified() {
		return r, fmt.Errorf("services: route cidr %q is invalid", r.CIDR)
	}
	if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "any" {
		return r, fmt.Errorf("services: route protocol %q is invalid", r.Protocol)
	}
	r.CIDR = prefix.Masked().String()
	return r, nil
}

func handlePivotRoute(ctx context.Context, ac *actionContext) (map[string]any, error) {
	op, _ := ac.args["op"].(string)
	if op != "add" && op != "remove" {
		return nil, fmt.Errorf("services: route op must be add or remove")
	}
	route, err := routeFromArgs(ac.args)
	if err != nil {
		return nil, err
	}
	if route.FromSegmentID != ac.session.SegmentID {
		return nil, fmt.Errorf("services: route from_segment_id %q does not match session segment %q", route.FromSegmentID, ac.session.SegmentID)
	}
	fromSeg, err := ac.m.Store.GetSegment(ctx, route.FromSegmentID)
	if err != nil || fromSeg.EngagementID != ac.session.EngagementID {
		return nil, fmt.Errorf("services: route from segment is not in engagement")
	}
	toSeg, err := ac.m.Store.GetSegment(ctx, route.ToSegmentID)
	if err != nil || toSeg.EngagementID != ac.session.EngagementID {
		return nil, fmt.Errorf("services: route to segment is not in engagement")
	}
	toPrefix, err := netip.ParsePrefix(toSeg.CIDR)
	if err != nil {
		return nil, fmt.Errorf("services: to segment cidr is invalid")
	}
	routePrefix, err := netip.ParsePrefix(route.CIDR)
	if err != nil {
		return nil, fmt.Errorf("services: route cidr is invalid")
	}
	if routePrefix.Bits() < toPrefix.Bits() || !toPrefix.Contains(routePrefix.Addr()) || !routePrefix.Masked().IsValid() {
		return nil, fmt.Errorf("services: route cidr %s is outside to-segment cidr %s", routePrefix, toPrefix)
	}
	if err := validatePivotScope(ctx, ac.m, ac.session.EngagementID, routePrefix, route.Port); err != nil {
		return nil, err
	}
	if ac.m.Gateway == nil {
		return nil, fmt.Errorf("services: pivot gateway controller is not configured")
	}
	// Build explicit gateway allow rules. "any" protocol lowers to explicit
	// tcp and udp allow rules (never the legacy Port:"any" form).
	protocols := []string{route.Protocol}
	if route.Protocol == "any" {
		protocols = []string{"tcp", "udp"}
	}
	var newRules []rtnet.AllowRule
	for _, proto := range protocols {
		newRules = append(newRules, rtnet.AllowRule{CIDR: routePrefix.String(), Port: fmt.Sprint(route.Port), Protocol: proto})
	}
	segPol := gateway.SegmentPolicy{
		EngagementID: ac.session.EngagementID,
		SegmentID:    toSeg.ID,
		SegmentName:  toSeg.Name,
		SegmentCIDR:  toSeg.CIDR,
	}
	if existing, gerr := ac.m.Store.GetRTNetSegmentPolicy(ctx, ac.session.EngagementID, toSeg.ID); gerr == nil && existing != nil {
		if err := json.Unmarshal([]byte(existing.PolicyJSON), &segPol); err != nil {
			return nil, fmt.Errorf("services: existing segment policy is invalid")
		}
	}
	if op == "add" {
		for _, rule := range newRules {
			if !hasAllowRule(segPol.Allow, rule) {
				segPol.Allow = append(segPol.Allow, rule)
			}
		}
		if sc, _ := ac.m.Store.GetSegment(ctx, route.FromSegmentID); sc != nil {
			// Preserve existing exclusions and DNS policy.
		}
		version, err := ac.m.Gateway.PushSegment(ctx, segPol)
		if err != nil {
			return nil, fmt.Errorf("services: push pivot route snapshot failed: %w", err)
		}
		ac.appendRoute(route)
		ac.recordTechnique("T1572", "Protocol Tunneling", "success")
		return map[string]any{"op": "add", "route": route, "snapshot_version": version}, nil
	}
	filtered := segPol.Allow[:0]
	for _, rule := range segPol.Allow {
		if !hasAllowRule(newRules, rule) {
			filtered = append(filtered, rule)
		}
	}
	segPol.Allow = filtered
	version, err := ac.m.Gateway.PushSegment(ctx, segPol)
	if err != nil {
		return nil, fmt.Errorf("services: push pivot route removal failed: %w", err)
	}
	ac.removeRoute(route)
	ac.recordTechnique("T1572", "Protocol Tunneling", "success")
	return map[string]any{"op": "remove", "route": route, "snapshot_version": version}, nil
}

func hasAllowRule(rules []rtnet.AllowRule, want rtnet.AllowRule) bool {
	for _, r := range rules {
		if r.CIDR == want.CIDR && r.Port == want.Port && r.Protocol == want.Protocol {
			return true
		}
	}
	return false
}

func validatePivotScope(ctx context.Context, m *Manager, engagementID string, prefix netip.Prefix, port int) error {
	if m == nil || m.Store == nil {
		return fmt.Errorf("services: store is not configured for scope validation")
	}
	rules, err := m.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("services: load scope rules: %w", err)
	}
	matcher, err := scope.Compile(rules)
	if err != nil {
		return fmt.Errorf("services: invalid scope rules: %w", err)
	}
	// Exclude rules always win if they overlap the requested prefix.
	for _, r := range rules {
		if r.Type != domain.ScopeExclude {
			continue
		}
		if p, perr := netip.ParsePrefix(r.Value); perr == nil && p.Overlaps(prefix) {
			return fmt.Errorf("services: pivot cidr %s is excluded by scope rule %s", prefix, r.ID)
		}
		if addr, aerr := netip.ParseAddr(r.Value); aerr == nil && prefix.Contains(addr) {
			return fmt.Errorf("services: pivot cidr %s is excluded by scope rule %s", prefix, r.ID)
		}
	}
	base := prefix.Addr().String()
	res := matcher.CheckHost(base, port)
	if !res.Allowed {
		return fmt.Errorf("services: pivot cidr %s:%d is not allowed by engagement scope", prefix, port)
	}
	covered := false
	for _, r := range rules {
		if r.Type == domain.ScopeExclude {
			continue
		}
		if r.Type == domain.ScopeCIDR {
			allowed, perr := netip.ParsePrefix(r.Value)
			if perr != nil {
				continue
			}
			if allowed.Bits() <= prefix.Bits() && allowed.Contains(prefix.Addr()) {
				covered = true
				break
			}
		}
		if r.Type == domain.ScopeIP {
			addr, aerr := netip.ParseAddr(r.Value)
			if aerr == nil && prefix.Contains(addr) {
				covered = true
				break
			}
		}
	}
	if !covered {
		return fmt.Errorf("services: pivot cidr %s is not covered by an explicit allow cidr/ip scope rule", prefix)
	}
	return nil
}
