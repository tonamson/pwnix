package toolexec

import (
	"context"
	"fmt"
	"strings"

	"pwnix/internal/platform"
	"pwnix/internal/policy"
	"pwnix/internal/toolcatalog"
)

// DesktopCapabilitySkipEventKind is the identifiable event kind emitted when a
// desktop manifest capability/lab-namespace preflight fails closed. Payloads
// carry tool, capability, canonical code, reason, stage and hook only.
const DesktopCapabilitySkipEventKind = "capability_skip"

// DesktopLabNamespaceRequest binds a desktop CDP probe preflight to its
// engagement/run context and loopback endpoint. The verifier must confirm an
// approved lab-launched Electron/CEF namespace is reachable from the lab
// runtime; no host browser launch is permitted.
type DesktopLabNamespaceRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	ToolName     string
	Endpoint     string
	TargetID     string
}

// DesktopLabNamespaceVerifier is the configurable toolexec hook for the
// electron_cdp_probe lab namespace requirement. A nil hook fails closed with
// capability_skip; wiring to the production lab runtime belongs to the platform
// lab/API task.
type DesktopLabNamespaceVerifier interface {
	VerifyDesktopLabNamespace(ctx context.Context, req DesktopLabNamespaceRequest) error
}

func (e *Executor) desktopCapabilitySource() platform.CapabilitySource {
	if e.CapabilitySource != nil {
		return e.CapabilitySource
	}
	if e.Store != nil {
		return e.Store
	}
	return nil
}

func (e *Executor) appendDesktopCapabilitySkipEvent(
	ctx context.Context,
	req ExecuteRequest,
	manifest toolcatalog.Manifest,
	capability string,
	code string,
	reason string,
	hook string,
) {
	payload := map[string]any{
		"tool":       manifest.Name,
		"pack":       manifest.Pack,
		"capability": capability,
		"code":       code,
		"reason":     boundedSummaryString(reason),
		"stage":      "desktop_preflight",
	}
	if hook != "" {
		payload["hook"] = hook
	}
	if strings.TrimSpace(req.RunID) != "" {
		payload["run_id"] = strings.TrimSpace(req.RunID)
	}
	_ = e.appendGatewayEvent(ctx, req, nil, DesktopCapabilitySkipEventKind, payload)
}

// preflightDesktopCapabilities enforces declared desktop manifest capabilities
// from a persisted/capability source and requires a verified lab namespace hook
// for electron_cdp_probe before any approval, image ensure or sandbox run.
func (e *Executor) preflightDesktopCapabilities(
	ctx context.Context,
	req ExecuteRequest,
	manifest toolcatalog.Manifest,
	argsObj map[string]any,
) error {
	if manifest.Pack != policy.PackDesktop {
		return nil
	}
	source := e.desktopCapabilitySource()
	for _, raw := range manifest.RequiresCapabilities {
		capability := platform.CapabilityName(strings.TrimSpace(raw))
		if !platform.KnownCapability(capability) {
			err := platform.Errorf(platform.CodeCapabilitySkip,
				"desktop tool %s declares unknown capability %q", manifest.Name, raw)
			e.appendDesktopCapabilitySkipEvent(ctx, req, manifest, raw,
				platform.CodeCapabilitySkip, err.Error(), "capability_name")
			return err
		}
		if source == nil {
			err := platform.Errorf(platform.CodeCapabilitySkip,
				"desktop tool %s requires %s but no capability source is configured", manifest.Name, capability)
			e.appendDesktopCapabilitySkipEvent(ctx, req, manifest, string(capability),
				platform.CodeCapabilitySkip, err.Error(), "capability_source")
			return err
		}
		if _, err := platform.RequireCapability(ctx, source, capability); err != nil {
			code := platform.Code(err)
			if code == "" {
				code = platform.CodeCapabilitySkip
				err = platform.Wrap(code, err,
					fmt.Sprintf("desktop tool %s capability %s check failed", manifest.Name, capability))
			}
			e.appendDesktopCapabilitySkipEvent(ctx, req, manifest, string(capability),
				code, err.Error(), "capability_registry")
			return err
		}
	}
	if manifest.Name != "electron_cdp_probe" {
		return nil
	}
	endpoint, _ := argsObj["endpoint"].(string)
	targetID, _ := argsObj["target_id"].(string)
	if e.DesktopLab == nil {
		err := platform.NewError(platform.CodeCapabilitySkip,
			"electron_cdp_probe requires a verified lab-launched Electron/CEF namespace hook; no desktop lab namespace verifier is configured")
		e.appendDesktopCapabilitySkipEvent(ctx, req, manifest, string(platform.CapDesktopLab),
			platform.CodeCapabilitySkip, err.Error(), "desktop_lab_namespace")
		return err
	}
	request := DesktopLabNamespaceRequest{
		EngagementID: req.Engagement.ID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		ToolName:     manifest.Name,
		Endpoint:     endpoint,
		TargetID:     targetID,
	}
	if err := e.DesktopLab.VerifyDesktopLabNamespace(ctx, request); err != nil {
		reason := boundedSummaryString(err.Error())
		wrapped := platform.Wrap(platform.CodeCapabilitySkip, err,
			"electron_cdp_probe desktop lab namespace unavailable: "+reason)
		e.appendDesktopCapabilitySkipEvent(ctx, req, manifest, string(platform.CapDesktopLab),
			platform.CodeCapabilitySkip, wrapped.Error(), "desktop_lab_namespace")
		return wrapped
	}
	return nil
}
