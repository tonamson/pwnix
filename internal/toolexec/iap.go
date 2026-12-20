package toolexec

import (
	"context"
	"fmt"
	"strings"

	"pwnix/internal/platform"
	"pwnix/internal/policy"
	"pwnix/internal/toolcatalog"
)

const (
	IAPCapabilitySkipEventKind = "capability_skip"
	iapReplayApprovalClass     = "iap_replay"
	iapFixtureCapability       = string(platform.CapIAPFixture)
	iapLabProfile              = "lab-game-iap"
)

func (e *Executor) iapCapabilitySource() platform.CapabilitySource {
	if e.CapabilitySource != nil {
		return e.CapabilitySource
	}
	if e.Store != nil {
		return e.Store
	}
	return nil
}

func (e *Executor) appendIAPCapabilitySkipEvent(
	ctx context.Context,
	req ExecuteRequest,
	manifest toolcatalog.Manifest,
	capability string,
	code string,
	reason string,
	stage string,
) {
	payload := map[string]any{
		"tool":       manifest.Name,
		"pack":       manifest.Pack,
		"capability": capability,
		"code":       code,
		"reason":     boundedSummaryString(reason),
		"stage":      stage,
	}
	if strings.TrimSpace(req.RunID) != "" {
		payload["run_id"] = strings.TrimSpace(req.RunID)
	}
	_ = e.appendGatewayEvent(ctx, req, nil, IAPCapabilitySkipEventKind, payload)
}

func isIAPManifest(manifest toolcatalog.Manifest) bool {
	return manifest.Pack == policy.PackGameIAP || manifest.Name == "iap_server_replay" ||
		manifest.LabProfile == iapLabProfile
}

// preflightIAPManifest enforces the fail-closed V4 game/IAP gates before any
// approval creation, image ensure or sandbox run: the manifest must declare
// and pass the iap_fixture capability probe, and its resolved action policy
// must require the lab-only lab-game-iap profile with the iap_replay approval
// class. Capability failures emit a capability_skip event.
func (e *Executor) preflightIAPManifest(ctx context.Context, req ExecuteRequest, manifest toolcatalog.Manifest, argsObj map[string]any) (map[string]string, error) {
	if !isIAPManifest(manifest) {
		return nil, nil
	}
	hasFixtureCapability := false
	for _, raw := range manifest.RequiresCapabilities {
		if strings.TrimSpace(raw) == iapFixtureCapability {
			hasFixtureCapability = true
			break
		}
	}
	if !hasFixtureCapability {
		err := platform.Errorf(platform.CodeCapabilitySkip,
			"game/IAP tool %s must declare required capability %s", manifest.Name, iapFixtureCapability)
		e.appendIAPCapabilitySkipEvent(ctx, req, manifest, iapFixtureCapability,
			platform.CodeCapabilitySkip, err.Error(), "iap_preflight")
		return nil, platform.Wrap(platform.CodeCapabilitySkip, ErrDenied, err.Error())
	}

	source := e.iapCapabilitySource()
	for _, rawCapability := range manifest.RequiresCapabilities {
		name := platform.CapabilityName(strings.TrimSpace(rawCapability))
		if !platform.KnownCapability(name) {
			err := platform.Errorf(platform.CodeCapabilitySkip,
				"game/IAP tool %s declares unknown capability %q", manifest.Name, rawCapability)
			e.appendIAPCapabilitySkipEvent(ctx, req, manifest, rawCapability,
				platform.CodeCapabilitySkip, err.Error(), "iap_preflight")
			return nil, platform.Wrap(platform.CodeCapabilitySkip, ErrDenied, err.Error())
		}
		if name != platform.CapIAPFixture {
			continue
		}
		if source == nil {
			err := platform.Errorf(platform.CodeCapabilitySkip,
				"game/IAP tool %s requires %s but no capability source is configured", manifest.Name, name)
			e.appendIAPCapabilitySkipEvent(ctx, req, manifest, string(name),
				platform.CodeCapabilitySkip, err.Error(), "iap_preflight")
			return nil, platform.Wrap(platform.CodeCapabilitySkip, ErrDenied, err.Error())
		}
		if _, err := platform.RequireCapability(ctx, source, name); err != nil {
			code := platform.Code(err)
			if code == "" {
				code = platform.CodeCapabilitySkip
				err = platform.Wrap(code, err,
					fmt.Sprintf("game/IAP tool %s capability %s check failed", manifest.Name, name))
			}
			e.appendIAPCapabilitySkipEvent(ctx, req, manifest, string(name),
				code, err.Error(), "iap_preflight")
			return nil, platform.Wrap(code, ErrDenied, err.Error())
		}
	}

	effective, err := toolcatalog.ActionPolicyForManifest(manifest, argsObj)
	if err != nil {
		return nil, platform.Wrap(platform.CodeApprovalRequired, ErrDenied,
			fmt.Sprintf("game/IAP tool %s policy resolution failed: %v", manifest.Name, err))
	}
	if effective.ApprovalClass != iapReplayApprovalClass {
		return nil, platform.Wrap(platform.CodeApprovalRequired, ErrDenied,
			fmt.Sprintf("game/IAP tool %s requires approval class %s; got %q", manifest.Name, iapReplayApprovalClass, effective.ApprovalClass))
	}
	if !effective.LabOnly || effective.LabProfile != iapLabProfile {
		return nil, platform.Wrap(platform.CodeApprovalRequired, ErrDenied,
			fmt.Sprintf("game/IAP tool %s must be lab-only on profile %s", manifest.Name, iapLabProfile))
	}
	if !effective.RequiresApproval {
		return nil, platform.Wrap(platform.CodeApprovalRequired, ErrDenied,
			fmt.Sprintf("game/IAP tool %s must require explicit approval", manifest.Name))
	}
	if effective.NetworkMode != "lab_isolated" {
		return nil, platform.Wrap(platform.CodeApprovalRequired, ErrDenied,
			fmt.Sprintf("game/IAP tool %s must use the isolated lab network", manifest.Name))
	}
	endpoint := strings.TrimSpace(e.IAPEndpoint)
	if endpoint == "" {
		endpoint = toolcatalog.IAPLabEndpoint
	}
	env := map[string]string{
		"PWNIX_IAP_ENDPOINT":               endpoint,
		"PWNIX_V4_IAP_URL":                 endpoint,
		"PWNIX_IAP_ENGAGEMENT_ID":          req.Engagement.ID,
		"PWNIX_IAP_DATA_DIR":               "/work/out/iap-evidence",
		"PWNIX_IAP_PROVISION_LAB_DEFAULTS": "1",
	}
	if strings.TrimSpace(req.RunID) != "" {
		env["PWNIX_IAP_RUN_ID"] = strings.TrimSpace(req.RunID)
	}
	if strings.TrimSpace(req.NodeID) != "" {
		env["PWNIX_IAP_NODE_ID"] = strings.TrimSpace(req.NodeID)
	}
	return env, nil
}
