package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/l3policy"
	"pwnix/internal/rtnet"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

// PreparedGateway is the validated, compiled per-segment policy for one
// gateway invocation. It is built before approval (so the canonical approval
// hash can bind the exact policy summary) and pushed only after approval and
// credential/image resolution succeed.
type PreparedGateway struct {
	Info                sandbox.L3NetworkInfo
	Segment             domain.Segment
	Policy              rtnet.SegmentPolicy
	EffectiveCaps       l3policy.RateCaps
	ResolvedIPs         []string
	Ports               []int
	EffectivePorts      []int
	Protocols           []string
	MatchedScopeRuleIDs []string
	TargetHost          string
	// TargetHosts holds every validated target for multi-target gateway plans
	// (for example dnsx multiple domains); single-target plans carry one entry.
	TargetHosts []string
}

// GatewayController prepares and releases the per-segment L3 gateway state
// used by gateway-mode tool invocations. PrepareGateway must fail closed on
// missing capability, segment, scope, or rtnet state before any tool container
// is created; it must not mutate the live rtnet policy. PushGateway publishes
// the prepared policy after approval.
type GatewayController interface {
	PrepareGateway(ctx context.Context, engagementID, segmentID, targetHost string, argPorts []int, protocols []string) (PreparedGateway, error)
	PushGateway(ctx context.Context, engagementID, segmentID string, prepared PreparedGateway) (int64, error)
	ReleaseGateway(ctx context.Context, engagementID, segmentID string) error
}

// GatewayPortProtocolController is implemented by gateway controllers that
// can apply exact per-port protocol grants. Executor callers prefer it when a
// manifest declares gateway_port_protocols and fall back to the legacy
// cross-product preview for older controllers.
type GatewayPortProtocolController interface {
	PrepareGatewayWithPortProtocols(ctx context.Context, engagementID, segmentID, targetHost string, argPorts []int, protocols []string, portProtocols map[int][]string) (PreparedGateway, error)
}

// GatewayTargetsController is implemented by gateway controllers that can
// compile one combined per-segment policy for multiple targets (M8 dnsx).
// Controllers that lack it fail closed multi_target_gateway_unsupported for
// multi-target plans while single-target plans keep using PrepareGateway.
type GatewayTargetsController interface {
	PrepareGatewayTargets(ctx context.Context, engagementID, segmentID string, targetHosts []string, argPorts []int, protocols []string) (PreparedGateway, error)
}

// maxMultiTargetGatewayAllowRules bounds the combined allow rules of a
// multi-target gateway plan (single-target plans keep the 64 rule cap in
// compileGatewayPlan; 50 dnsx domains x resolved IPs x two protocols fit here).
const maxMultiTargetGatewayAllowRules = 512

// RateResolver returns the effective global L3 caps for an engagement. The
// engagement policy override is applied by EffectiveL3Rate.
type RateResolver interface {
	EffectiveL3Rate(ctx context.Context, engagementID string) (l3policy.RateCaps, error)
}

// StoreRateResolver computes effective L3 caps from the store's global rate
// settings and the engagement policy override.
type StoreRateResolver struct {
	Store *store.Store
}

// EffectiveL3Rate implements RateResolver.
func (r StoreRateResolver) EffectiveL3Rate(ctx context.Context, engagementID string) (l3policy.RateCaps, error) {
	if r.Store == nil {
		return l3policy.RateCaps{}, errors.New("toolexec: store is required for L3 rate resolution")
	}
	settings, err := r.Store.GetRateLimitSettings(ctx)
	if err != nil {
		return l3policy.RateCaps{}, fmt.Errorf("toolexec: load global L3 rate settings: %w", err)
	}
	policy, err := r.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil {
		return l3policy.RateCaps{}, fmt.Errorf("toolexec: load engagement policy for L3 rates: %w", err)
	}
	return l3policy.EffectiveL3Rate(domainRateSettingsToCaps(*settings), policyToL3Override(*policy))
}

// EventAppender appends one audit event. *store.Store implements it.
type EventAppender interface {
	AppendEvent(ctx context.Context, event domain.Event) (domain.Event, error)
}

// L3NetworkProvisioner provisions or reuses one per-segment L3 network.
// *sandbox.Manager implements it; tests may inject a fake.
type L3NetworkProvisioner interface {
	EnsureL3Network(ctx context.Context, st *store.Store, engagementID, segmentID string) (sandbox.L3NetworkInfo, error)
}

// L3Gateway is the U2 per-segment gateway controller. It uses the shared M6
// rtnet AdminClient for health, segment policy push, and the caller's audit
// reads (the executor drains /admin/audit through the same client).
type L3Gateway struct {
	Store   *store.Store
	Sandbox *sandbox.Manager
	Client  *rtnet.AdminClient
	Rates   RateResolver
	Now     func() time.Time
	Events  EventAppender
	// Provisioner is an additive test seam; when nil, Sandbox is used.
	Provisioner L3NetworkProvisioner
	// Resolver optionally overrides topology/DNS resolution for tests.
	Resolver HostResolver
}

func (g *L3Gateway) now() time.Time {
	if g.Now != nil {
		return g.Now().UTC()
	}
	return time.Now().UTC()
}

// gatewaySegmentLock serializes gateway pushes, tool runs, and audit drains
// for one (engagement, segment). The admin handler serializes snapshot merges;
// this executor lock prevents a second run on the same segment from replacing
// the first run's allow rules while it is still executing.
func (e *Executor) gatewaySegmentLock(engagementID, segmentID string) *sync.Mutex {
	key := engagementID + "\x00" + segmentID
	value, _ := e.gatewayLocks.LoadOrStore(key, &sync.Mutex{})
	return value.(*sync.Mutex)
}

func (g *L3Gateway) resolver(engagementID string) HostResolver {
	if g.Resolver != nil {
		return g.Resolver
	}
	return &topologyResolver{store: g.Store, engagementID: engagementID}
}

type topologyResolver struct {
	store        *store.Store
	engagementID string
}

// LookupIPAddr resolves a hostname from stored topology assets first, then
// falls back to the system DNS resolver. Callers still enforce scope on every
// returned address.
func (r *topologyResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if r.store != nil && host != "" && strings.TrimSpace(r.engagementID) != "" {
		assets, err := r.store.ListAssetsByEngagement(ctx, r.engagementID)
		if err == nil {
			var out []net.IPAddr
			for _, asset := range assets {
				name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(asset.Hostname), "."))
				assetName := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(asset.Name), "."))
				if name != host && assetName != host {
					continue
				}
				addr, parseErr := netip.ParseAddr(strings.TrimSpace(asset.IP))
				if parseErr != nil || !addr.IsValid() {
					continue
				}
				out = append(out, net.IPAddr{IP: net.IP(addr.AsSlice())})
			}
			if len(out) > 0 {
				return out, nil
			}
		}
	}
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// PrepareGateway loads the engagement, policy, scope rules, and segment,
// builds a fail-closed per-segment policy from explicit ports/protocols, and
// provisions the segment network. It deliberately does not mutate the live
// rtnet policy; PushGateway publishes the prepared policy only after approval
// and credential/image resolution succeed.
func (g *L3Gateway) PrepareGateway(ctx context.Context, engagementID, segmentID, targetHost string, argPorts []int, protocols []string) (PreparedGateway, error) {
	return g.prepareGatewayTargets(ctx, engagementID, segmentID, []string{targetHost}, argPorts, protocols, nil)
}

// PrepareGatewayWithPortProtocols applies exact per-port protocol grants
// declared by a manifest's gateway_port_protocols metadata.
func (g *L3Gateway) PrepareGatewayWithPortProtocols(ctx context.Context, engagementID, segmentID, targetHost string, argPorts []int, protocols []string, portProtocols map[int][]string) (PreparedGateway, error) {
	return g.prepareGatewayTargets(ctx, engagementID, segmentID, []string{targetHost}, argPorts, protocols, portProtocols)
}

// PrepareGatewayTargets compiles ONE combined per-segment policy covering all
// target hosts in a single PreparedGateway (for example dnsx multiple
// domains). A single-target call is identical to PrepareGateway.
func (g *L3Gateway) PrepareGatewayTargets(ctx context.Context, engagementID, segmentID string, targetHosts []string, argPorts []int, protocols []string) (PreparedGateway, error) {
	return g.prepareGatewayTargets(ctx, engagementID, segmentID, targetHosts, argPorts, protocols, nil)
}

func (g *L3Gateway) prepareGatewayTargets(ctx context.Context, engagementID, segmentID string, targetHosts []string, argPorts []int, protocols []string, portProtocols map[int][]string) (PreparedGateway, error) {
	if g == nil {
		return PreparedGateway{}, errors.New("toolexec: L3 gateway is not configured")
	}
	if g.Store == nil {
		return PreparedGateway{}, errors.New("toolexec: L3 gateway store is not configured")
	}
	provisioner := g.Provisioner
	if provisioner == nil {
		if g.Sandbox == nil {
			return PreparedGateway{}, errors.New("toolexec: L3 gateway sandbox is not configured")
		}
		provisioner = g.Sandbox
	}
	if g.Client == nil {
		return PreparedGateway{}, errors.New("toolexec: L3 gateway admin client is not configured")
	}
	if strings.TrimSpace(engagementID) == "" || strings.TrimSpace(segmentID) == "" {
		return PreparedGateway{}, errors.New("toolexec: gateway requires engagement and segment ids")
	}
	hostByKey := map[string]string{}
	for _, raw := range targetHosts {
		host := strings.TrimSpace(raw)
		if host == "" {
			return PreparedGateway{}, errors.New("toolexec: gateway requires a target host")
		}
		key := normalizeGatewayHost(host)
		if _, exists := hostByKey[key]; !exists {
			hostByKey[key] = host
		}
	}
	if len(hostByKey) == 0 {
		return PreparedGateway{}, errors.New("toolexec: gateway requires a target host")
	}
	hosts := make([]string, 0, len(hostByKey))
	for _, host := range hostByKey {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	engagement, err := g.Store.GetEngagement(ctx, engagementID)
	if err != nil {
		return PreparedGateway{}, fmt.Errorf("toolexec: load engagement %q: %w", engagementID, err)
	}
	policy, err := g.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil {
		return PreparedGateway{}, fmt.Errorf("toolexec: load engagement policy %q: %w", engagementID, err)
	}
	if policy == nil || !policy.L3GatewayEnabled {
		return PreparedGateway{}, errors.New("toolexec: l3_gateway capability is disabled for this engagement")
	}
	scopeRules, err := g.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return PreparedGateway{}, fmt.Errorf("toolexec: load scope rules: %w", err)
	}
	segment, err := g.Store.GetSegment(ctx, segmentID)
	if err != nil {
		return PreparedGateway{}, fmt.Errorf("toolexec: load segment %q: %w", segmentID, err)
	}
	if segment.EngagementID != engagementID {
		return PreparedGateway{}, fmt.Errorf("toolexec: segment %q belongs to engagement %q, not %q", segmentID, segment.EngagementID, engagementID)
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(segment.CIDR))
	if err != nil || !prefix.IsValid() || prefix.Addr().Is4In6() || prefix.Bits() <= 0 {
		return PreparedGateway{}, fmt.Errorf("toolexec: segment %q has invalid CIDR %q", segmentID, segment.CIDR)
	}
	normalizedProtocols, err := normalizeGatewayProtocols(protocols)
	if err != nil {
		if len(protocols) == 0 {
			normalizedProtocols, err = normalizeGatewayProtocols([]string{"tcp"})
		}
		if err != nil {
			return PreparedGateway{}, err
		}
	}
	normalizedPorts, err := normalizeGatewayPorts(argPorts)
	if err != nil {
		return PreparedGateway{}, err
	}
	if len(portProtocols) > 0 {
		if len(normalizedPorts) == 0 {
			return PreparedGateway{}, errors.New("toolexec: per-port protocols require explicit gateway ports")
		}
		allowedProtocols := map[string]bool{}
		for _, proto := range normalizedProtocols {
			allowedProtocols[proto] = true
		}
		for port, values := range portProtocols {
			if port < 1 || port > 65535 {
				return PreparedGateway{}, fmt.Errorf("toolexec: invalid per-port protocol port %d", port)
			}
			if len(values) == 0 {
				return PreparedGateway{}, fmt.Errorf("toolexec: per-port protocols for %d are empty", port)
			}
			for _, proto := range values {
				if !allowedProtocols[proto] {
					return PreparedGateway{}, fmt.Errorf("toolexec: per-port protocol %q for %d is outside gateway protocols", proto, port)
				}
			}
		}
	}
	info, err := provisioner.EnsureL3Network(ctx, g.Store, engagementID, segmentID)
	if err != nil {
		return PreparedGateway{}, fmt.Errorf("toolexec: ensure L3 segment network: %w", err)
	}
	if strings.TrimSpace(info.SegmentCIDR) == "" {
		info.SegmentCIDR = prefix.Masked().String()
	}
	if info.EngagementID != "" && info.EngagementID != engagementID {
		return PreparedGateway{}, fmt.Errorf("toolexec: L3 provisioner returned engagement %q for %q", info.EngagementID, engagementID)
	}
	if info.SegmentID != "" && info.SegmentID != segmentID {
		return PreparedGateway{}, fmt.Errorf("toolexec: L3 provisioner returned segment %q for %q", info.SegmentID, segmentID)
	}
	if info.SegmentCIDR != "" {
		provisionedPrefix, parseErr := netip.ParsePrefix(strings.TrimSpace(info.SegmentCIDR))
		if parseErr != nil || provisionedPrefix.Masked() != prefix.Masked() {
			return PreparedGateway{}, fmt.Errorf("toolexec: L3 provisioner returned segment cidr %q for stored %q", info.SegmentCIDR, prefix.Masked().String())
		}
	}
	if strings.TrimSpace(info.Name) == "" {
		return PreparedGateway{}, errors.New("toolexec: L3 provisioner returned an empty network name")
	}
	if info.SegmentName == "" {
		info.SegmentName = segment.Name
	}
	if info.SegmentID == "" {
		info.SegmentID = segmentID
	}

	baseReq := ExecuteRequest{
		Engagement: *engagement,
		Policy:     *policy,
		ScopeRules: scopeRules,
		SegmentID:  segmentID,
	}
	if g.Rates != nil {
		caps, err := g.Rates.EffectiveL3Rate(ctx, engagementID)
		if err != nil {
			return PreparedGateway{}, err
		}
		baseReq.RateSettings = rateSettingsFromCaps(caps)
	}
	compiler := &Executor{Store: g.Store, Resolver: g.resolver(engagementID)}
	allowSet := map[string]rtnet.AllowRule{}
	excludeSet := map[string]bool{}
	dnsSet := map[string]bool{}
	resolvedSet := map[string]bool{}
	matchedSet := map[string]bool{}
	var effectiveCaps l3policy.RateCaps
	for _, targetHost := range hosts {
		req := baseReq
		req.TargetHost = targetHost
		manifest := toolcatalog.Manifest{Name: "l3_gateway", GatewayProtocols: normalizedProtocols}
		argsObj := map[string]any{"target": targetHost}
		if len(normalizedPorts) > 0 {
			if len(portProtocols) > 0 {
				if len(portProtocols) != len(normalizedPorts) {
					return PreparedGateway{}, errors.New("toolexec: per-port protocols do not cover the exact prepared ports")
				}
				encodedProtocols := make(map[string][]string, len(portProtocols))
				for _, port := range normalizedPorts {
					values, ok := portProtocols[port]
					if !ok || len(values) == 0 {
						return PreparedGateway{}, fmt.Errorf("toolexec: missing protocols for prepared port %d", port)
					}
					encodedProtocols[strconv.Itoa(port)] = append([]string(nil), values...)
				}
				manifest.GatewayPorts = append([]int(nil), normalizedPorts...)
				manifest.GatewayPortProtocols = encodedProtocols
			} else {
				manifest.InputSchema = json.RawMessage(`{"type":"object","properties":{"ports":{"type":"string"}}}`)
				argsObj["ports"] = gatewayPortsSpec(normalizedPorts)
			}
		}
		plan, err := compiler.compileGatewayPlan(ctx, req, manifest, argsObj, info)
		if err != nil {
			return PreparedGateway{}, fmt.Errorf("toolexec: compile gateway policy: %w", err)
		}
		if err := validateResolvedInScope(scopeRules, targetHost, plan.ResolvedIPs); err != nil {
			return PreparedGateway{}, err
		}
		for _, rule := range plan.Policy.Allow {
			allowSet[allowRuleKey(rule)] = rule
		}
		for _, ex := range plan.Policy.Exclude {
			excludeSet[ex] = true
		}
		for _, d := range plan.Policy.DNSAllow {
			dnsSet[d] = true
		}
		for _, ip := range plan.ResolvedIPs {
			resolvedSet[ip] = true
		}
		for _, id := range plan.MatchedScopeRuleIDs {
			matchedSet[id] = true
		}
		effectiveCaps = plan.EffectiveCaps
	}
	if len(allowSet) == 0 {
		return PreparedGateway{}, errors.New("toolexec: gateway policy has no allow rules")
	}
	allowCap := maxGatewayAllowRules
	if len(hosts) > 1 {
		allowCap = maxMultiTargetGatewayAllowRules
	}
	if len(allowSet) > allowCap {
		return PreparedGateway{}, fmt.Errorf("toolexec: gateway allow rules (%d) exceed cap %d", len(allowSet), allowCap)
	}
	allow := make([]rtnet.AllowRule, 0, len(allowSet))
	for _, rule := range allowSet {
		allow = append(allow, rule)
	}
	sort.Slice(allow, func(i, j int) bool { return allowRuleLess(allow[i], allow[j]) })
	sortedKeys := func(set map[string]bool) []string {
		out := make([]string, 0, len(set))
		for key := range set {
			out = append(out, key)
		}
		sort.Strings(out)
		return out
	}
	excludes := sortedKeys(excludeSet)
	dnsAllow := sortedKeys(dnsSet)
	if len(dnsAllow) > allowCap {
		return PreparedGateway{}, fmt.Errorf("toolexec: gateway DNS allow entries (%d) exceed cap %d", len(dnsAllow), allowCap)
	}
	resolved := sortedKeys(resolvedSet)
	matched := sortedKeys(matchedSet)
	segmentPolicy := rtnet.SegmentPolicy{
		SegmentID:   info.SegmentID,
		SegmentName: info.SegmentName,
		SegmentCIDR: info.SegmentCIDR,
		Allow:       allow,
		Exclude:     excludes,
		DNSAllow:    dnsAllow,
		Rate:        rtnetRateFromCaps(effectiveCaps),
	}
	if err := rtnet.ValidateSegmentPolicy(segmentPolicy); err != nil {
		return PreparedGateway{}, fmt.Errorf("toolexec: invalid gateway segment policy: %w", err)
	}
	if err := g.Client.Health(ctx); err != nil {
		return PreparedGateway{}, fmt.Errorf("toolexec: rtnet health check: %w", err)
	}
	return PreparedGateway{
		Info:                info,
		Segment:             *segment,
		Policy:              segmentPolicy,
		EffectiveCaps:       effectiveCaps,
		ResolvedIPs:         resolved,
		Ports:               append([]int(nil), normalizedPorts...),
		EffectivePorts:      effectiveGatewayPorts(segmentPolicy, normalizedPorts),
		Protocols:           append([]string(nil), normalizedProtocols...),
		MatchedScopeRuleIDs: matched,
		TargetHost:          hosts[0],
		TargetHosts:         hosts,
	}, nil
}

// PushGateway publishes a prepared segment policy to the shared rtnet
// container, verifies a positive version, and appends the
// policy_snapshot_pushed audit event. Callers must hold the per-segment
// execution lock across this call, the tool run, and the audit drain.
func (g *L3Gateway) PushGateway(ctx context.Context, engagementID, segmentID string, prepared PreparedGateway) (int64, error) {
	if g == nil || g.Client == nil {
		return 0, errors.New("toolexec: L3 gateway admin client is not configured")
	}
	if prepared.Policy.SegmentID != segmentID {
		return 0, fmt.Errorf("toolexec: prepared policy segment %q does not match %q", prepared.Policy.SegmentID, segmentID)
	}
	if err := rtnet.ValidateSegmentPolicy(prepared.Policy); err != nil {
		return 0, fmt.Errorf("toolexec: invalid prepared gateway segment policy: %w", err)
	}
	if err := g.Client.Health(ctx); err != nil {
		return 0, fmt.Errorf("toolexec: rtnet health check: %w", err)
	}
	version, err := g.Client.PushSegmentPolicy(ctx, engagementID, prepared.Policy)
	if err != nil {
		return 0, fmt.Errorf("toolexec: push rtnet segment policy: %w", err)
	}
	if version <= 0 {
		return 0, fmt.Errorf("toolexec: invalid rtnet segment policy version %d", version)
	}
	if err := g.appendPolicySnapshotEvent(ctx, engagementID, segmentID, prepared.TargetHost, prepared.TargetHosts, prepared.Ports, prepared.Protocols, prepared.Policy, version); err != nil {
		return 0, err
	}
	return version, nil
}

// ReleaseGateway is intentionally a no-op: segment networks are deterministic
// and reused across invocations, and cleanup is owned by the engine cleanup
// orchestrator (which also removes stale L3 networks). It exists so callers can
// express lifecycle intent without releasing shared gateway state.
func (g *L3Gateway) ReleaseGateway(ctx context.Context, engagementID, segmentID string) error {
	return nil
}

func (g *L3Gateway) appendPolicySnapshotEvent(ctx context.Context, engagementID, segmentID, targetHost string, targetHosts []string, ports []int, protocols []string, policy rtnet.SegmentPolicy, version int64) error {
	targetHostsSorted := append([]string(nil), targetHosts...)
	if len(targetHostsSorted) == 0 && strings.TrimSpace(targetHost) != "" {
		targetHostsSorted = []string{targetHost}
	}
	sort.Strings(targetHostsSorted)
	payload := map[string]any{
		"engagement_id": engagementID,
		"segment_id":    segmentID,
		"version":       version,
		"target_host":   targetHost,
		"target_hosts":  targetHostsSorted,
		"ports":         ports,
		"protocols":     protocols,
		"rate": map[string]int{
			"packets_per_second":     policy.Rate.PacketsPerSecond,
			"packet_burst":           policy.Rate.PacketBurst,
			"connections_per_minute": policy.Rate.ConnectionsPerMinute,
			"connection_burst":       policy.Rate.ConnectionBurst,
			"max_concurrent":         policy.Rate.MaxConcurrent,
			"dns_queries_per_minute": policy.Rate.DNSQueriesPerMinute,
			"dns_burst":              policy.Rate.DNSBurst,
		},
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("toolexec: encode policy_snapshot_pushed event: %w", err)
	}
	appender := g.Events
	if appender == nil {
		if g.Store == nil {
			return errors.New("toolexec: event appender is not configured")
		}
		appender = g.Store
	}
	ctx = context.WithoutCancel(ctx)
	if _, err := appender.AppendEvent(ctx, domain.Event{
		Ts:          g.now(),
		Kind:        "policy_snapshot_pushed",
		ActorType:   domain.EventActorSystem,
		ActorID:     engagementID,
		PayloadJSON: string(encoded),
	}); err != nil {
		return fmt.Errorf("toolexec: append policy_snapshot_pushed event: %w", err)
	}
	return nil
}

func normalizeGatewayPorts(ports []int) ([]int, error) {
	if len(ports) == 0 {
		return nil, nil
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(ports))
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("toolexec: gateway port %d is out of range", port)
		}
		if seen[port] {
			continue
		}
		seen[port] = true
		out = append(out, port)
	}
	sort.Ints(out)
	return out, nil
}

func gatewayPortsSpec(ports []int) string {
	parts := make([]string, 0, len(ports))
	for _, port := range ports {
		parts = append(parts, strconv.Itoa(port))
	}
	return strings.Join(parts, ",")
}

func gatewayArgPorts(manifest toolcatalog.Manifest, argsObj map[string]any) ([]int, error) {
	if required := toolcatalog.APTRequiredGatewayPorts(manifest.Name); len(required) > 0 {
		return required, nil
	}
	if manifestSchemaHasProperty(manifest.InputSchema, "ports") {
		raw, ok := argsObj["ports"].(string)
		if !ok || strings.TrimSpace(raw) == "" {
			return nil, errors.New("gateway manifest requires explicit non-empty ports argument")
		}
		if _, err := toolcatalog.ValidatePortSpec(raw); err != nil {
			return nil, fmt.Errorf("invalid ports argument: %w", err)
		}
		ports, err := parsePortSet(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid ports argument: %w", err)
		}
		if len(ports) == 0 {
			return nil, errors.New("gateway manifest requires non-empty ports argument")
		}
		return ports, nil
	}
	ports, ok, err := toolcatalog.GatewayPortsForArgs(manifest, argsObj)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	return ports, nil
}
func gatewayPortProtocolsForArgs(manifest toolcatalog.Manifest, argsObj map[string]any) (map[int][]string, error) {
	ports, ok, err := toolcatalog.GatewayPortsForArgs(manifest, argsObj)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	return toolcatalog.GatewayPortProtocolsForPorts(manifest, ports)
}

// gatewayArgsTargetHost ensures the validated host-bearing gateway arguments
// resolve to the same single target host selected by the worker/segment
// resolution. Logical domain/domains arguments are intentionally excluded:
// manifests such as kerbrute take {domain,dc}, where dc is the network target.
// Multiple distinct host targets are not supported by the single-target
// controller and fail closed explicitly.
func gatewayArgsTargetHost(manifest toolcatalog.Manifest, argsObj map[string]any, targetHost string) error {
	targetHost = strings.TrimSpace(targetHost)
	if targetHost == "" {
		return errors.New("gateway requires a target host")
	}
	hosts, err := gatewayHostArgValues(argsObj, gatewayTargetArgKeysForManifest(manifest))
	if err != nil {
		return err
	}
	if len(hosts) == 0 {
		return nil
	}
	distinct := map[string]string{}
	for _, host := range hosts {
		key := normalizeGatewayHost(host)
		distinct[key] = host
	}
	if len(distinct) > 1 {
		values := make([]string, 0, len(distinct))
		for _, value := range distinct {
			values = append(values, value)
		}
		sort.Strings(values)
		return fmt.Errorf("multi_target_gateway_unsupported: gateway policy supports one host target, got %s", strings.Join(values, ", "))
	}
	for _, host := range distinct {
		if normalizeGatewayHost(host) == normalizeGatewayHost(targetHost) {
			continue
		}
		return fmt.Errorf("gateway arguments target %q does not match resolved target %q", host, targetHost)
	}
	return nil
}

// gatewayArrayTargetArgError rejects multiple distinct values in array-valued
// target fields before the legacy gateway path compiles a policy. Scalar
// companion targets (for example target+dc) remain allowed for Task 9.
func gatewayArrayTargetArgError(argsObj map[string]any, keys []string) error {
	for _, key := range keys {
		raw, ok := argsObj[key]
		if !ok || raw == nil {
			continue
		}
		values, ok := raw.([]any)
		if !ok {
			continue
		}
		distinct := map[string]bool{}
		for _, item := range values {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				distinct[normalizeGatewayHost(s)] = true
			}
		}
		if len(distinct) > 1 {
			list := make([]string, 0, len(distinct))
			for value := range distinct {
				list = append(list, value)
			}
			sort.Strings(list)
			return fmt.Errorf("multi_target_gateway_unsupported: gateway policy supports one array target, got %s", strings.Join(list, ", "))
		}
	}
	return nil
}

func gatewayHostArgValues(argsObj map[string]any, keys []string) ([]string, error) {
	var out []string
	for _, key := range keys {
		if key == "domain" || key == "domains" {
			continue // logical domain names are not network destinations
		}
		raw, ok := argsObj[key]
		if !ok || raw == nil {
			continue
		}
		switch typed := raw.(type) {
		case string:
			if value := strings.TrimSpace(typed); value != "" {
				out = append(out, value)
			}
		case []string:
			for _, value := range typed {
				if value = strings.TrimSpace(value); value != "" {
					out = append(out, value)
				}
			}
		case []any:
			for _, item := range typed {
				value, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("gateway target list contains a non-string value")
				}
				if value = strings.TrimSpace(value); value != "" {
					out = append(out, value)
				}
			}
		default:
			return nil, fmt.Errorf("gateway target argument %q has unsupported type", key)
		}
	}
	return out, nil
}

func normalizeGatewayHost(raw string) string {
	value := strings.ToLower(strings.TrimSpace(strings.Trim(raw, "[]")))
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr.Unmap().String()
	}
	return strings.TrimSuffix(value, ".")
}

func rateSettingsFromCaps(caps l3policy.RateCaps) domain.RateLimitSettings {
	return domain.RateLimitSettings{
		DefaultL3PacketsPerSecond:     caps.PacketsPerSecond,
		DefaultL3PacketBurst:          caps.PacketBurst,
		DefaultL3ConnectionsPerMinute: caps.ConnectionsPerMinute,
		DefaultL3ConnectionBurst:      caps.ConnectionBurst,
		DefaultL3MaxConcurrent:        caps.MaxConcurrent,
		DefaultL3DNSQueriesPerMinute:  caps.DNSQueriesPerMinute,
		DefaultL3DNSBurst:             caps.DNSBurst,
	}
}

// validateResolvedInScope enforces that every resolved gateway address is
// authorized by a matching scope include rule (IP/CIDR containment or an
// explicit domain/wildcard rule for the target). Topology asset IPs and DNS
// answers outside scope fail the invocation closed.
func validateResolvedInScope(scopeRules []domain.ScopeRule, targetHost string, resolved []string) error {
	target, err := parseGatewayTarget(targetHost)
	if err != nil {
		return err
	}
	for _, raw := range resolved {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return fmt.Errorf("toolexec: invalid resolved gateway address %q", raw)
		}
		addr = addr.Unmap()
		allowed := false
		for _, rule := range scopeRules {
			switch rule.Type {
			case domain.ScopeIP:
				ruleAddr, parseErr := netip.ParseAddr(strings.Trim(strings.TrimSpace(rule.Value), "[]"))
				if parseErr == nil && ruleAddr.Unmap() == addr {
					allowed = true
				}
			case domain.ScopeCIDR:
				prefix, parseErr := netip.ParsePrefix(strings.TrimSpace(rule.Value))
				if parseErr == nil && prefix.Masked().Contains(addr) {
					allowed = true
				}
			case domain.ScopeDomain, domain.ScopeWildcard:
				if target.kind != "domain" {
					continue
				}
				matches, matchErr := scopeIncludeMatchesRule(rule, nil, target)
				if matchErr == nil && matches {
					allowed = true
				}
			}
			if allowed {
				break
			}
		}
		if !allowed {
			return fmt.Errorf("toolexec: resolved gateway address %s is not in scope", addr)
		}
	}
	return nil
}

func gatewayPlanFromPrepared(prepared PreparedGateway) (*gatewayPlan, error) {
	if strings.TrimSpace(prepared.TargetHost) == "" {
		return nil, errors.New("gateway requires a target host")
	}
	policy := rtnet.EngagementNetPolicy{
		SegmentName: prepared.Info.SegmentName,
		SegmentID:   prepared.Info.SegmentID,
		SegmentCIDR: prepared.Info.SegmentCIDR,
		Allow:       append([]rtnet.AllowRule(nil), prepared.Policy.Allow...),
		Exclude:     append([]string(nil), prepared.Policy.Exclude...),
		DNSAllow:    append([]string(nil), prepared.Policy.DNSAllow...),
		Rate:        prepared.Policy.Rate,
	}
	targets := append([]string(nil), prepared.TargetHosts...)
	if len(targets) == 0 {
		targets = []string{prepared.TargetHost}
	}
	summary := approvalL3Policy{
		Gateway:        true,
		NetworkMode:    "gateway",
		SegmentName:    policy.SegmentName,
		SegmentID:      policy.SegmentID,
		SegmentCIDR:    policy.SegmentCIDR,
		Allow:          policy.Allow,
		Exclude:        policy.Exclude,
		DNSAllow:       policy.DNSAllow,
		Rate:           policy.Rate,
		EffectiveCaps:  prepared.EffectiveCaps,
		ResolvedIPs:    append([]string(nil), prepared.ResolvedIPs...),
		Ports:          append([]int(nil), prepared.Ports...),
		EffectivePorts: append([]int(nil), prepared.EffectivePorts...),
		Protocols:      append([]string(nil), prepared.Protocols...),
		Targets:        targets,
	}
	encoded, err := json.Marshal(summary)
	if err != nil {
		return nil, fmt.Errorf("encode canonical L3 policy: %w", err)
	}
	return &gatewayPlan{
		Info:                prepared.Info,
		Policy:              policy,
		EffectiveCaps:       prepared.EffectiveCaps,
		ResolvedIPs:         append([]string(nil), prepared.ResolvedIPs...),
		MatchedScopeRuleIDs: append([]string(nil), prepared.MatchedScopeRuleIDs...),
		Targets:             targets,
		Protocols:           append([]string(nil), prepared.Protocols...),
		L3PolicyJSON:        encoded,
		Controller:          true,
	}, nil
}

func effectiveGatewayPorts(policy rtnet.SegmentPolicy, input []int) []int {
	if len(input) > 0 {
		return append([]int(nil), input...)
	}
	seen := map[int]bool{}
	for _, rule := range policy.Allow {
		if rule.Port == "any" {
			continue
		}
		ports, err := parsePortSet(rule.Port)
		if err != nil {
			continue
		}
		for _, port := range ports {
			seen[port] = true
		}
	}
	out := make([]int, 0, len(seen))
	for port := range seen {
		out = append(out, port)
	}
	sort.Ints(out)
	return out
}
