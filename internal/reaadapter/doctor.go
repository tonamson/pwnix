package reaadapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"pwnix/internal/platform"
)

type versionProbe struct {
	Version          string          `json:"version"`
	Name             string          `json:"name"`
	Runtime          json.RawMessage `json:"runtime"`
	NodeVersion      string          `json:"node_version"`
	NodeVersionCamel string          `json:"nodeVersion"`
	Node             string          `json:"node"`
	SupportedRuntime json.RawMessage `json:"supported_runtime"`
	Supported        *bool           `json:"supported"`
}

type runtimeProbe struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

type supportedRuntimeProbe struct {
	Range     string `json:"range"`
	Satisfied *bool  `json:"satisfied"`
}

type doctorCheck struct {
	Name           string `json:"name"`
	OK             bool   `json:"ok"`
	Detail         string `json:"detail"`
	Classification string `json:"classification"`
}

type providerInspection struct {
	ID              string        `json:"id"`
	Configured      bool          `json:"configured"`
	Available       bool          `json:"available"`
	ProviderVersion string        `json:"providerVersion"`
	Checks          []doctorCheck `json:"checks"`
}

type doctorProbe struct {
	Version             string                `json:"version"`
	NodeVersion         string                `json:"node_version"`
	Runtime             json.RawMessage       `json:"runtime"`
	SupportedRuntime    json.RawMessage       `json:"supported_runtime"`
	Supported           *bool                 `json:"supported"`
	Healthy             *bool                 `json:"healthy"`
	Checks              []doctorCheck         `json:"checks"`
	ProviderInspections *[]providerInspection `json:"providerInspections"`
	Providers           []ProviderStatus      `json:"providers"`
}

type providerSpec struct {
	Name         string
	Kind         string
	License      string
	Commercial   bool
	Capabilities []string
}

// Canonical provider matrix from V4 addendum section 5.3. Commercial
// providers are always license_gated and never bundled.
var providerMatrix = []providerSpec{
	{Name: "rea", Kind: "cli/mcp", License: "MIT", Capabilities: []string{"static_artifact_analysis"}},
	{Name: "ghidra", Kind: "native_decompiler", License: "Apache-2.0", Capabilities: []string{"native_decompiler"}},
	{Name: "jadx", Kind: "android_decompiler", License: "Apache-2.0/GPL-2.0 with Classpath Exception", Capabilities: []string{"android_decompiler"}},
	{Name: "objdump", Kind: "native_disassembly", License: "GPL-3.0", Capabilities: []string{"native_disassembly"}},
	{Name: "rizin", Kind: "native_analysis", License: "LGPL-3.0", Capabilities: []string{"native_analysis"}},
	{Name: "adb", Kind: "android_dynamic", License: "Apache-2.0", Capabilities: []string{"android_device"}},
	{Name: "frida", Kind: "instrumentation", License: "wxWindows/LGPL-2.1", Capabilities: []string{"frida_instrument"}},
	{Name: "tshark", Kind: "pcap", License: "GPL-2.0", Capabilities: []string{"pcap_inspection"}},
	{Name: "chromium", Kind: "desktop_webview_cdp", License: "BSD-3-Clause", Capabilities: []string{"desktop_webview_cdp"}},
	{Name: "hopper", Kind: "commercial_disassembler", License: "commercial", Commercial: true},
	{Name: "ida", Kind: "commercial_disassembler", License: "commercial", Commercial: true},
	{Name: "jeb", Kind: "commercial_android_decompiler", License: "commercial", Commercial: true},
}

func probeDoctor(ctx context.Context, exec Executor, pins Pins) (DoctorReport, error) {
	if err := ValidatePins(pins); err != nil {
		return DoctorReport{}, err
	}
	if exec == nil {
		return DoctorReport{}, platform.NewError(platform.CodeREAProviderUnavailable, "REA executor is unavailable")
	}

	stdout, stderr, err := exec.Run(ctx, []string{"rea", "--version", "--json"}, nil)
	if err != nil && len(strings.TrimSpace(string(stdout))) == 0 {
		detail := "REA provider is unavailable: version probe failed"
		if strings.Contains(strings.ToLower(string(stderr)), "unsupported") ||
			strings.Contains(strings.ToLower(string(stderr)), "node.js") {
			return DoctorReport{}, platform.NewError(platform.CodeREANodeUnsupported, detail)
		}
		return DoctorReport{}, platform.NewError(platform.CodeREAProviderUnavailable, detail)
	}
	version, nodeVersion, err := validateVersionReport(stdout)
	if err != nil {
		return DoctorReport{}, err
	}

	doctorStdout, _, doctorErr := exec.Run(ctx, []string{"rea", "doctor", "--json"}, nil)
	if doctorErr != nil && len(strings.TrimSpace(string(doctorStdout))) == 0 {
		return DoctorReport{}, platform.NewError(platform.CodeCapabilityProbeFailed, "REA doctor probe failed without output")
	}
	var doc doctorProbe
	if err := json.Unmarshal(doctorStdout, &doc); err != nil {
		return DoctorReport{}, platform.NewError(platform.CodeCapabilityProbeFailed, "REA doctor probe returned invalid JSON")
	}
	if strings.TrimSpace(doc.Version) != "" {
		v := strings.TrimSpace(doc.Version)
		if v == "" || strings.EqualFold(v, "latest") || v != PinnedREAVersion {
			return DoctorReport{}, platform.Errorf(platform.CodeREAVersionUnverified,
				"REA doctor reported version %q, expected %s", doc.Version, PinnedREAVersion)
		}
	}
	if len(doc.Runtime) > 0 {
		var rt runtimeProbe
		if json.Unmarshal(doc.Runtime, &rt) == nil && rt.Version != "" && rt.Version != PinnedNodeVersion {
			return DoctorReport{}, platform.Errorf(platform.CodeREANodeUnsupported,
				"REA doctor reported Node %q, expected %s", rt.Version, PinnedNodeVersion)
		}
	}
	if strings.TrimSpace(doc.NodeVersion) != "" && strings.TrimSpace(doc.NodeVersion) != PinnedNodeVersion {
		return DoctorReport{}, platform.Errorf(platform.CodeREANodeUnsupported,
			"REA doctor reported Node %q, expected %s", doc.NodeVersion, PinnedNodeVersion)
	}
	if satisfied, present := parseSupportedRuntime(doc.SupportedRuntime, doc.Supported); present && !satisfied {
		return DoctorReport{}, platform.NewError(platform.CodeREANodeUnsupported, "REA doctor reported supported_runtime.satisfied=false")
	}

	inspections := map[string]providerInspection{}
	if doc.ProviderInspections != nil {
		for _, inspection := range *doc.ProviderInspections {
			id := strings.ToLower(strings.TrimSpace(inspection.ID))
			if id != "" {
				inspections[id] = inspection
			}
		}
	}
	overrides := map[string]ProviderStatus{}
	for _, provider := range doc.Providers {
		id := strings.ToLower(strings.TrimSpace(provider.Name))
		if id != "" {
			overrides[id] = provider
		}
	}
	providers := buildProviderStatuses(inspections, doc.ProviderInspections != nil, overrides)
	return DoctorReport{
		Version:          version,
		NodeVersion:      nodeVersion,
		SupportedRuntime: true,
		Providers:        providers,
	}, nil
}

func validateVersionReport(raw []byte) (string, string, error) {
	var report versionProbe
	if err := json.Unmarshal(raw, &report); err != nil {
		return "", "", platform.NewError(platform.CodeREAVersionUnverified, "REA version probe returned invalid JSON")
	}
	version := strings.TrimSpace(report.Version)
	if version == "" || strings.EqualFold(version, "latest") || version != PinnedREAVersion {
		return "", "", platform.Errorf(platform.CodeREAVersionUnverified,
			"REA version %q is not the pinned %s", report.Version, PinnedREAVersion)
	}
	nodeVersion := ""
	if len(report.Runtime) > 0 {
		var rt runtimeProbe
		if err := json.Unmarshal(report.Runtime, &rt); err == nil {
			if rt.ID != "" && rt.ID != "node" {
				return "", "", platform.Errorf(platform.CodeREANodeUnsupported,
					"REA runtime %q is not supported Node %s", rt.ID, PinnedNodeVersion)
			}
			nodeVersion = strings.TrimSpace(rt.Version)
		} else {
			var rtString string
			if json.Unmarshal(report.Runtime, &rtString) == nil {
				nodeVersion = strings.TrimSpace(rtString)
			}
		}
	}
	if nodeVersion == "" {
		nodeVersion = strings.TrimSpace(report.NodeVersion)
	}
	if nodeVersion == "" {
		nodeVersion = strings.TrimSpace(report.NodeVersionCamel)
	}
	if nodeVersion == "" {
		nodeVersion = strings.TrimSpace(report.Node)
	}
	if nodeVersion == "" || strings.EqualFold(nodeVersion, "latest") || nodeVersion != PinnedNodeVersion {
		return "", "", platform.Errorf(platform.CodeREANodeUnsupported,
			"Node version %q is not the pinned %s", nodeVersion, PinnedNodeVersion)
	}
	satisfied, present := parseSupportedRuntime(report.SupportedRuntime, report.Supported)
	if !present {
		return "", "", platform.NewError(platform.CodeREANodeUnsupported, "REA version probe did not report supported_runtime.satisfied")
	}
	if !satisfied {
		return "", "", platform.NewError(platform.CodeREANodeUnsupported, "REA version probe reported supported_runtime.satisfied=false")
	}
	return version, nodeVersion, nil
}

func parseSupportedRuntime(raw json.RawMessage, fallback *bool) (bool, bool) {
	if len(raw) > 0 && string(raw) != "null" {
		var obj supportedRuntimeProbe
		if json.Unmarshal(raw, &obj) == nil && obj.Satisfied != nil {
			return *obj.Satisfied, true
		}
		var boolVal bool
		if json.Unmarshal(raw, &boolVal) == nil {
			return boolVal, true
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return false, false
}

func buildProviderStatuses(inspections map[string]providerInspection, reported bool, overrides map[string]ProviderStatus) []ProviderStatus {
	out := make([]ProviderStatus, 0, len(providerMatrix))
	for _, spec := range providerMatrix {
		status := ProviderStatus{
			Name:         spec.Name,
			Kind:         spec.Kind,
			License:      spec.License,
			Capabilities: append([]string(nil), spec.Capabilities...),
		}
		inspection, hasInspection := inspections[spec.Name]
		override, hasOverride := overrides[spec.Name]
		if spec.Name == "rea" {
			status.Version = PinnedREAVersion
			status.Status = string(platform.CapabilityAvailable)
			status.Bundled = true
			if hasOverride {
				applyProviderOverride(&status, override)
			}
			out = append(out, status)
			continue
		}
		if spec.Commercial {
			status.Status = string(platform.CapabilityLicenseGated)
			status.Reason = "commercial provider is license-gated and never bundled; explicit operator license and provider verification required"
			if hasInspection {
				status.Version = strings.TrimSpace(inspection.ProviderVersion)
			}
			if hasOverride {
				applyProviderOverride(&status, override)
				// Commercial providers are never bundled regardless of a probe
				// that claims availability in a fake/edge environment.
				status.Bundled = false
				if status.Status == string(platform.CapabilityAvailable) {
					status.Status = string(platform.CapabilityLicenseGated)
					status.Reason = "commercial provider is license-gated and never bundled; explicit operator license and provider verification required"
				}
			}
			out = append(out, status)
			continue
		}
		status.Bundled = false
		switch {
		case hasOverride:
			applyProviderOverride(&status, override)
		case hasInspection:
			status.Version = strings.TrimSpace(inspection.ProviderVersion)
			if inspection.Available {
				status.Status = string(platform.CapabilityAvailable)
			} else {
				status.Status = string(platform.CapabilityUnavailable)
				status.Reason = providerFailureReason(inspection)
			}
		case !reported:
			status.Status = string(platform.CapabilityUnverified)
			status.Reason = "provider readiness was not reported by rea doctor"
		default:
			status.Status = string(platform.CapabilityUnavailable)
			status.Reason = "optional provider is not bundled in pwnix-tools-rea:local; dedicated capability probe required"
		}
		out = append(out, status)
	}
	return out
}

func applyProviderOverride(status *ProviderStatus, override ProviderStatus) {
	if strings.TrimSpace(override.Status) != "" {
		status.Status = strings.TrimSpace(override.Status)
	}
	if strings.TrimSpace(override.Reason) != "" {
		status.Reason = strings.TrimSpace(override.Reason)
	}
	if strings.TrimSpace(override.Version) != "" {
		status.Version = strings.TrimSpace(override.Version)
	}
	if strings.TrimSpace(override.Kind) != "" {
		status.Kind = strings.TrimSpace(override.Kind)
	}
	if strings.TrimSpace(override.License) != "" {
		status.License = strings.TrimSpace(override.License)
	}
	if len(override.Capabilities) > 0 {
		status.Capabilities = append([]string(nil), override.Capabilities...)
	}
}

func providerFailureReason(inspection providerInspection) string {
	for _, check := range inspection.Checks {
		if !check.OK && strings.TrimSpace(check.Detail) != "" {
			detail := strings.TrimSpace(check.Detail)
			if len(detail) > 512 {
				detail = detail[:512]
			}
			return "provider unavailable: " + detail
		}
	}
	return "provider is not available in the isolated REA runtime"
}

func capabilitiesFromReport(report DoctorReport) ([]platform.Capability, error) {
	encoded, err := json.Marshal(report)
	if err != nil {
		return nil, platform.Wrap(platform.CodeCapabilityProbeFailed, err, "encode REA doctor report")
	}
	sum := sha256.Sum256(encoded)
	probeHash := "sha256:" + hex.EncodeToString(sum[:])
	now := time.Now().UTC()
	detail, err := json.Marshal(map[string]any{"providers": report.Providers})
	if err != nil {
		return nil, platform.Wrap(platform.CodeCapabilityProbeFailed, err, "encode REA capability detail")
	}
	providerByName := map[string]ProviderStatus{}
	for _, provider := range report.Providers {
		providerByName[strings.ToLower(provider.Name)] = provider
	}
	names := platform.CapabilityNames()
	out := make([]platform.Capability, 0, len(names))
	for _, name := range names {
		capability := platform.Capability{
			Name:       name,
			Status:     platform.CapabilityUnavailable,
			Reason:     "not provided by the REA static adapter; dedicated capability probe required",
			DetailJSON: string(detail),
			UpdatedAt:  now,
		}
		switch name {
		case platform.CapREAProvider:
			capability.Status = platform.CapabilityAvailable
			capability.Reason = ""
			capability.ProbeHash = probeHash
			capability.VerifiedAt = now
		case platform.CapFridaInstrument:
			if provider, ok := providerByName["frida"]; ok {
				switch provider.Status {
				case string(platform.CapabilityAvailable):
					capability.Status = platform.CapabilityAvailable
					capability.Reason = ""
					capability.ProbeHash = probeHash
					capability.VerifiedAt = now
				case string(platform.CapabilityLicenseGated):
					capability.Status = platform.CapabilityLicenseGated
					capability.Reason = provider.Reason
					if capability.Reason == "" {
						capability.Reason = "frida provider is license gated"
					}
				default:
					capability.Status = platform.CapabilityUnavailable
					capability.Reason = provider.Reason
					if capability.Reason == "" {
						capability.Reason = "frida provider is unavailable"
					}
				}
			}
		}
		if err := capability.Validate(); err != nil {
			return nil, platform.Wrap(platform.CodeCapabilityProbeFailed, err, "invalid REA capability probe result")
		}
		out = append(out, capability)
	}
	return out, nil
}
