package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/runtime"
	"pwnix/internal/sandbox"
	"pwnix/internal/store"
)

// WindowsNetworkProvider provisions the isolated per-engagement lab-windows
// internal dind network (sandbox.Manager implements it).
type WindowsNetworkProvider interface {
	EnsureLabWindowsNetwork(ctx context.Context, engagementID string) (sandbox.LabWindowsNetwork, error)
}

// WindowsVMInfo carries the VM session/network metadata written into the U1
// topology store for the isolated QEMU Windows VM.
type WindowsVMInfo struct {
	Store        *store.Store
	EngagementID string
	RunID        string
	NodeID       string
	SessionID    string
	NetworkName  string
	Subnet       string
	// CIDR and Address are accepted aliases for Subnet and RunnerIP.
	CIDR      string
	RunnerIP  string
	Address   string
	VMID      string
	WinRMPort int
}

// WindowsVMTopology is the registered lab-windows segment + VM asset.
type WindowsVMTopology struct {
	Segment domain.Segment
	Asset   domain.Asset
}

func windowsTopologyID(prefix, seed string) string {
	sum := sha256.Sum256([]byte("rt-labwin-topology-v1\x00" + seed))
	return prefix + hex.EncodeToString(sum[:8])
}

// EnsureWindowsVMTopology writes or verifies the lab-windows segment record
// and qemu-windows VM asset for an engagement and ensures an explicit scope
// rule permits only the VM WinRM endpoint (RunnerIP:5985). It is idempotent
// and fails closed on mismatched existing records or non-lab engagements.
func EnsureWindowsVMTopology(ctx context.Context, info WindowsVMInfo, stores ...*store.Store) (*WindowsVMTopology, error) {
	st := info.Store
	if len(stores) > 0 && stores[0] != nil {
		st = stores[0]
	}
	if st == nil {
		return nil, fmt.Errorf("services: store is required for lab-windows topology")
	}
	engID := strings.TrimSpace(info.EngagementID)
	if engID == "" {
		return nil, fmt.Errorf("services: engagement_id is required for lab-windows topology")
	}
	eng, err := st.GetEngagement(ctx, engID)
	if err != nil {
		return nil, fmt.Errorf("services: load engagement: %w", err)
	}
	if eng.Environment.Effective() != domain.EnvironmentLab {
		return nil, fmt.Errorf("services: lab-windows topology requires environment=lab")
	}
	expectedNetwork := runtime.WindowsNetworkPrefix + engID
	if info.NetworkName != "" && info.NetworkName != expectedNetwork {
		return nil, fmt.Errorf("services: lab-windows network must be %q", expectedNetwork)
	}
	if strings.TrimSpace(info.Subnet) == "" {
		info.Subnet = info.CIDR
	}
	if strings.TrimSpace(info.RunnerIP) == "" {
		info.RunnerIP = info.Address
	}
	if strings.TrimSpace(info.SessionID) == "" {
		info.SessionID = info.VMID
	}
	if info.WinRMPort == 0 {
		info.WinRMPort = runtime.WindowsWinRMPort
	}
	if info.WinRMPort != runtime.WindowsWinRMPort {
		return nil, fmt.Errorf("services: lab-windows WinRM port must be %d", runtime.WindowsWinRMPort)
	}
	prefix, err := netip.ParsePrefix(strings.TrimSpace(info.Subnet))
	if err != nil || !prefix.Addr().Is4() {
		return nil, fmt.Errorf("services: invalid lab-windows subnet %q", info.Subnet)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(info.RunnerIP))
	if err != nil || !prefix.Contains(addr) || addr.IsUnspecified() {
		return nil, fmt.Errorf("services: invalid lab-windows runner IP %q", info.RunnerIP)
	}
	now := time.Now().UTC()
	segID := windowsTopologyID("seg-labwin-", engID)
	segName := runtime.LabWindowsSegmentPrefix + engID
	segAttrs := map[string]any{
		"lab_profile": string(domain.LabProfileWindows),
		"provider":    "qemu",
		"network":     expectedNetwork,
		"subnet":      prefix.String(),
		"runner_ip":   info.RunnerIP,
		"winrm_port":  info.WinRMPort,
	}
	segAttrsJSON, _ := json.Marshal(segAttrs)
	seg := domain.Segment{
		ID: segID, EngagementID: engID, Name: segName, Zone: domain.ZoneLab,
		CIDR: prefix.String(), Profile: domain.SegmentProfileL3,
		AttributesJSON: string(segAttrsJSON), CreatedAt: now, UpdatedAt: now,
	}
	if existing, gerr := st.GetSegment(ctx, segID); gerr == nil && existing != nil {
		if existing.EngagementID != engID || existing.Name != segName || existing.CIDR != prefix.String() {
			return nil, fmt.Errorf("services: existing lab-windows segment %q conflicts with topology", segID)
		}
		seg = *existing
	} else {
		if err := st.CreateSegment(ctx, seg); err != nil {
			return nil, fmt.Errorf("services: create lab-windows segment: %w", err)
		}
	}

	assetID := windowsTopologyID("asset-winvm-", engID+"\x00"+info.RunnerIP)
	assetAttrs := map[string]any{
		"kind":          "vm",
		"provider":      "qemu",
		"profile":       "qemu-windows",
		"address":       info.RunnerIP,
		"port":          runtime.WindowsWinRMPort,
		"winrm_port":    runtime.WindowsWinRMPort,
		"vm_session_id": info.SessionID,
		"network_name":  expectedNetwork,
		"run_id":        info.RunID,
		"node_id":       info.NodeID,
	}
	assetAttrsJSON, _ := json.Marshal(assetAttrs)
	// The applied v2_topology migration constrains assets.kind to the
	// existing host/domain/url/ip/cidr/cloud_resource/repo set; a VM asset is
	// persisted as kind=host with explicit qemu-windows VM attributes
	// (kind=vm, provider=qemu, profile=qemu-windows, winrm_port=5985).
	asset := domain.Asset{
		ID: assetID, EngagementID: engID, Kind: domain.AssetHost,
		Name: segName, IP: info.RunnerIP, Hostname: segName,
		PortsServicesJSON: `[{"port":5985,"service":"winrm","protocol":"tcp"}]`,
		TechJSON:          `[]`, OS: "windows", SegmentID: seg.ID,
		Status: domain.AssetStatusObserved, Source: "qemu",
		FirstSeen: now, LastSeen: now, AttributesJSON: string(assetAttrsJSON),
		CreatedAt: now, UpdatedAt: now,
	}
	if existing, gerr := st.GetAsset(ctx, assetID); gerr == nil && existing != nil {
		asset.CreatedAt = existing.CreatedAt
		asset.FirstSeen = existing.FirstSeen
		asset.UpdatedAt = now
		asset.LastSeen = now
		if err := st.UpdateAsset(ctx, asset); err != nil {
			return nil, fmt.Errorf("services: update lab-windows asset: %w", err)
		}
	} else {
		if err := st.CreateAsset(ctx, asset); err != nil {
			return nil, fmt.Errorf("services: create lab-windows asset: %w", err)
		}
	}

	// Require an explicit operator-defined scope rule for the registered WinRM
	// endpoint only. The topology registration never widens engagement scope
	// silently; the operator must allow RunnerIP:5985 (or a tightly bounded
	// equivalent rule) before the VM is usable.
	rules, err := st.ListScopeRules(ctx, engID)
	if err != nil {
		return nil, fmt.Errorf("services: list scope rules: %w", err)
	}
	foundScope := false
	for _, r := range rules {
		if r.Type == domain.ScopeIP && r.Value == info.RunnerIP && scopeRuleAllowsWinRMPort(r.Ports, info.WinRMPort) {
			foundScope = true
			break
		}
	}
	if !foundScope {
		return nil, fmt.Errorf("services: explicit scope rule for lab-windows WinRM endpoint %s:%d is required before topology registration", info.RunnerIP, info.WinRMPort)
	}
	return &WindowsVMTopology{Segment: seg, Asset: asset}, nil
}

func scopeRuleAllowsWinRMPort(ports string, winrmPort int) bool {
	for _, part := range strings.Split(ports, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == fmt.Sprint(winrmPort) {
			return true
		}
		if strings.Contains(part, "-") {
			fields := strings.SplitN(part, "-", 2)
			var lo, hi int
			if _, err := fmt.Sscanf(fields[0], "%d", &lo); err == nil {
				if _, err := fmt.Sscanf(fields[1], "%d", &hi); err == nil && lo <= winrmPort && winrmPort <= hi {
					return true
				}
			}
		}
	}
	return false
}

// RemoveWindowsVMTopology removes the deterministic lab-windows segment and
// registered qemu-windows VM assets for an engagement. Missing records are
// idempotent. Operator-defined scope rules are preserved; only the legacy
// auto-generated labwin rule id is removed if present.
func RemoveWindowsVMTopology(ctx context.Context, st *store.Store, engagementID string) error {
	if st == nil {
		return fmt.Errorf("services: store is required for lab-windows topology cleanup")
	}
	engID := strings.TrimSpace(engagementID)
	if engID == "" {
		return fmt.Errorf("services: engagement_id is required for lab-windows topology cleanup")
	}
	segID := windowsTopologyID("seg-labwin-", engID)
	var errs []error
	assets, aerr := st.ListAssetsByEngagement(ctx, engID)
	if aerr != nil {
		errs = append(errs, fmt.Errorf("list lab-windows assets: %w", aerr))
	} else {
		for _, a := range assets {
			if a.SegmentID != segID || a.Source != "qemu" {
				continue
			}
			var attrs map[string]any
			if err := json.Unmarshal([]byte(a.AttributesJSON), &attrs); err != nil {
				continue
			}
			if fmt.Sprint(attrs["provider"]) != "qemu" || fmt.Sprint(attrs["profile"]) != "qemu-windows" {
				continue
			}
			if err := st.DeleteAsset(ctx, a.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				errs = append(errs, fmt.Errorf("delete lab-windows asset %s: %w", a.ID, err))
			}
			if addr := strings.TrimSpace(a.IP); addr != "" {
				ruleID := windowsTopologyID("rule-labwin-", engID+"\x00"+addr)
				if err := st.DeleteScopeRule(ctx, ruleID); err != nil && !errors.Is(err, store.ErrNotFound) {
					errs = append(errs, fmt.Errorf("delete legacy lab-windows scope rule %s: %w", ruleID, err))
				}
			}
		}
	}
	if err := st.DeleteSegment(ctx, segID); err != nil && !errors.Is(err, store.ErrNotFound) {
		errs = append(errs, fmt.Errorf("delete lab-windows segment %s: %w", segID, err))
	}
	return errors.Join(errs...)
}

func (m *Manager) EnsureWindowsVMTopology(ctx context.Context, info WindowsVMInfo) (*WindowsVMTopology, error) {
	if m != nil && info.Store == nil {
		info.Store = m.Store
	}
	return EnsureWindowsVMTopology(ctx, info)
}

func isStoreConflict(err error) bool {
	return errors.Is(err, store.ErrConflict)
}

func newWindowsProfile() domain.ServiceProfile {
	empty := `{"type":"object","additionalProperties":false,"properties":{}}`
	return domain.ServiceProfile{
		Name:               "windows",
		Kind:               domain.ServiceKindService,
		Provider:           domain.SessionProviderQemu,
		ImageRef:           runtime.WindowsBaseImage,
		Cmd:                nil,
		Env:                map[string]string{"PWNIX_SERVICE": "windows"},
		HealthCheckJSON:    `{"kind":"winrm","port":5985}`,
		TTLMinutes:         60,
		LabOnly:            false,
		RequiresLabDefault: true,
		StepUpClass:        "credential_dump",
		LabProfile:         "lab-windows",
		AllowedActions:     []string{"start", "health", "rotate", "stop", "status"},
		Actions: []domain.ServiceActionSpec{
			{Name: "start", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(empty)},
			{Name: "health", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(empty)},
			{Name: "rotate", Risk: "medium", RequiresApproval: true, ApprovalClass: "credential_dump", InputSchema: json.RawMessage(empty)},
			{Name: "stop", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"reason":{"type":"string","maxLength":256}}}`)},
			{Name: "status", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(empty)},
		},
		RotationJSON: `{"kind":"token","rotate_seconds":3600}`,
		LicenseNote:  "Windows-native lab VM profile (operator-supplied windows.qcow2; Rubeus BSD-3-Clause, Mimikatz CC BY 4.0, SharpHound GPL-3.0; internal-only, not redistributed)",
	}
}
