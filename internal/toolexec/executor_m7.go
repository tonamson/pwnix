package toolexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/approvalhash"
	"pwnix/internal/artifacts"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/labrunner"
	"pwnix/internal/labservice"
	"pwnix/internal/phase3"
	"pwnix/internal/policy"
	"pwnix/internal/ratelimit"
	"pwnix/internal/rtguard"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/toolcatalog"
)

// CloudBroker resolves non-secret cloud scope previews and runtime credential
// leases. ResolveLease is called only after single-use approval consumption.
type CloudBroker interface {
	PreviewScope(ctx context.Context, input cloudbroker.PreviewInput) (*cloudbroker.ScopePreview, error)
	ResolveLease(ctx context.Context, input cloudbroker.ResolveInput) (*cloudbroker.Lease, error)
}

// CloudRunner runs cloud tool containers over the dedicated cloud network.
type CloudRunner interface {
	EnsureCloudNetwork(ctx context.Context, engagementID, proxySecret string) (sandbox.NetworkInfo, error)
	RunCloudTool(ctx context.Context, spec sandbox.CloudToolRunSpec) (sandbox.ToolRunResult, error)
}

// CloudSettingsReader reads global cloud settings.
type CloudSettingsReader interface {
	GetCloudSettings(ctx context.Context) (*domain.CloudSettings, error)
}

type cloudGuardKind int

const (
	cloudGuardProvider cloudGuardKind = iota
	cloudGuardOSINT
)

func isCloudToolManifest(manifest toolcatalog.Manifest) bool {
	return manifest.Pack == policy.PackCloud ||
		manifest.Class == string(policy.ClassCloud) ||
		manifest.Class == string(policy.ClassCloudOSINT)
}

// cloudCredentialMetadataReader is implemented by the cloud broker to expose
// non-secret credential metadata for both vault-backed and legacy paths.
type cloudCredentialMetadataReader interface {
	CredentialMetadataFor(ctx context.Context, engagementID, credentialID string) (*cloudbroker.CredentialMetadata, error)
}

// cloudProviderForCredential resolves the provider and non-secret cloud
// account reference from broker metadata first (vault-backed path) and falls
// back to the legacy cloud_accounts row for existing M7 tests/callers.
func (e *Executor) cloudProviderForCredential(ctx context.Context, engagementID, accountID, credentialRef string) (domain.CloudProvider, string, error) {
	if reader, ok := e.CloudBroker.(cloudCredentialMetadataReader); ok {
		meta, err := reader.CredentialMetadataFor(ctx, engagementID, credentialRef)
		if err == nil && meta != nil && meta.Provider.Valid() &&
			(meta.CloudAccountID == "" || meta.CloudAccountID == accountID) {
			return meta.Provider, meta.CloudAccountID, nil
		}
		if err == nil && meta != nil && meta.CloudAccountID != "" && meta.CloudAccountID != accountID {
			return "", "", ErrCredentialUnavailable
		}
	}
	account, err := e.Store.GetCloudAccount(ctx, accountID)
	if err != nil || account == nil || account.EngagementID != engagementID {
		return "", "", ErrCredentialUnavailable
	}
	return account.Provider, account.ID, nil
}

func (e *Executor) resolveCloudRunner() CloudRunner {
	if e.CloudRunner != nil {
		return e.CloudRunner
	}
	if runner, ok := e.Sandbox.(CloudRunner); ok {
		return runner
	}
	return nil
}

func (e *Executor) cloudSettingsReader() CloudSettingsReader {
	if e.CloudSettings != nil {
		return e.CloudSettings
	}
	if e.Store != nil {
		return e.Store
	}
	return nil
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func (e *Executor) appendCloudEvent(ctx context.Context, req ExecuteRequest, inv *domain.ToolInvocation, kind string, payload map[string]any) {
	if payload == nil {
		payload = map[string]any{}
	}
	if _, ok := payload["tool"]; !ok {
		payload["tool"] = req.ToolName
	}
	if inv != nil {
		payload["invocation_id"] = inv.ID
		payload["run_id"] = inv.RunID
	}
	_ = e.appendGatewayEventRedacted(ctx, req, inv, kind, payload, nil)
}

func (e *Executor) failCloudInvocation(ctx context.Context, inv domain.ToolInvocation, cause error) (ExecuteResult, error) {
	failed, err := e.markFailed(ctx, inv)
	if err != nil {
		cause = errors.Join(cause, err)
	}
	return ExecuteResult{Invocation: failed}, cause
}

func deriveCloudProxySecret(engagementID, targetSecret string) string {
	sum := sha256.Sum256([]byte("rtguard-cloud-v1\n" + engagementID + "\n" + targetSecret))
	return hex.EncodeToString(sum[:])
}

func deriveCloudOSINTProxySecret(engagementID, targetSecret string) string {
	sum := sha256.Sum256([]byte("rtguard-cloud-osint-v1\n" + engagementID + "\n" + targetSecret))
	return hex.EncodeToString(sum[:])
}

type cloudApprovalBindingInput struct {
	EngagementID        string
	RunID               string
	NodeID              string
	Manifest            toolcatalog.Manifest
	Effective           toolcatalog.EffectiveActionPolicy
	CanonicalArgs       string
	ArgsObj             map[string]any
	Argv                []string
	ImageRef            string
	ImageDigest         string
	Preview             *cloudbroker.ScopePreview
	CredentialVersion   string
	CredentialUpdatedAt string
	CredentialType      string
	Purpose             string
	RatePolicy          domain.CloudRatePolicy
	ProxyHosts          []string
}

func canonicalCloudArgRefs(argsObj map[string]any) []string {
	for _, key := range []string{"action", "technique_id"} {
		if v, ok := argsObj[key].(string); ok && strings.TrimSpace(v) != "" {
			return []string{v}
		}
	}
	return nil
}

func computeCloudApprovalHash(in cloudApprovalBindingInput) (string, error) {
	rateJSON, err := marshalJSONNoEscape(in.RatePolicy)
	if err != nil {
		return "", err
	}
	extra := map[string]string{
		"run_id":                in.RunID,
		"node_id":               in.NodeID,
		"argv":                  strings.Join(in.Argv, "\x00"),
		"credential_version":    in.CredentialVersion,
		"credential_updated_at": in.CredentialUpdatedAt,
		"credential_type":       in.CredentialType,
		"cloud_rate_policy":     string(rateJSON),
		"proxy_hosts":           strings.Join(in.ProxyHosts, ","),
		"purpose":               in.Purpose,
	}
	credentialScope := ""
	accountScope := ""
	if in.Preview != nil {
		credentialScope = in.Preview.CredentialID
		accountScope = in.Preview.CloudAccountID
		extra["provider"] = string(in.Preview.Provider)
		extra["provider_account_id"] = in.Preview.ProviderAccountID
		extra["cloud_account_id"] = in.Preview.CloudAccountID
		extra["region"] = in.Preview.Region
		extra["regions"] = strings.Join(in.Preview.Regions, ",")
		extra["endpoint"] = in.Preview.Endpoint
		extra["credential_ref"] = in.Preview.CredentialID
		extra["lab_cloud_required"] = strconv.FormatBool(in.Preview.LabCloudRequired)
		extra["read_only"] = strconv.FormatBool(in.Preview.ReadOnly)
		extra["allowed_actions"] = strings.Join(in.Preview.AllowedActions, ",")
		extra["projects"] = strings.Join(in.Preview.Projects, ",")
		extra["scopes"] = strings.Join(in.Preview.Scopes, ",")
	} else {
		if v, ok := in.ArgsObj["credential_ref"].(string); ok {
			credentialScope = v
		}
		if v, ok := in.ArgsObj["cloud_account_id"].(string); ok {
			accountScope = v
		}
	}
	return approvalhash.Compute(approvalhash.Binding{
		EngagementID:    in.EngagementID,
		ToolName:        in.Manifest.Name,
		ValidatedArgs:   json.RawMessage(in.CanonicalArgs),
		EffectivePolicy: in.Effective,
		ImageRef:        in.ImageRef,
		ImageDigest:     in.ImageDigest,
		NetworkMode:     in.Effective.NetworkMode,
		CredentialScope: credentialScope,
		AccountScope:    accountScope,
		ActionRefs:      canonicalCloudArgRefs(in.ArgsObj),
		Extra:           extra,
	})
}

// executeCloud implements the full M7 cloud tool invocation flow. It is
// fail-closed at every boundary: no decrypt and no cloud_credential_uses write
// happens before a valid single-use approval is atomically consumed.
func (e *Executor) executeCloud(ctx context.Context, req ExecuteRequest, manifest toolcatalog.Manifest, now time.Time) (ExecuteResult, error) {
	if err := toolcatalog.Validate(manifest); err != nil {
		return ExecuteResult{}, fmt.Errorf("%w: invalid cloud manifest %q: %v", ErrDenied, manifest.Name, err)
	}
	canonicalArgs, argsObj, err := canonicalizeArgs(req.Args)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
	}
	if _, err := manifest.ValidateArgs(req.Args); err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
	}
	effective, err := toolcatalog.ActionPolicyForManifest(manifest, argsObj)
	if err != nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "invalid_action_policy"})
		return ExecuteResult{}, fmt.Errorf("%w: invalid action policy for %s: %v", ErrDenied, manifest.Name, err)
	}
	writeIntent, err := cloudActionWriteIntent(manifest, effective, argsObj)
	if err != nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "invalid_action_write_policy"})
		return ExecuteResult{}, fmt.Errorf("%w: invalid action write intent for %s: %v", ErrDenied, manifest.Name, err)
	}
	limits, err := effectiveLimitsForManifest(manifest)
	if err != nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "invalid_sandbox_limits"})
		return ExecuteResult{}, fmt.Errorf("%w: invalid sandbox limits for %s: %v", ErrDenied, manifest.Name, err)
	}
	meta := policy.ToolMeta{
		Name:             manifest.Name,
		Risk:             effective.Risk,
		Pack:             manifest.Pack,
		RequiresApproval: effective.RequiresApproval,
		Class:            policy.ToolClass(effective.Class),
		NetworkMode:      effective.NetworkMode,
		ApprovalClass:    effective.ApprovalClass,
		ActionKey:        effective.ActionKey,
		LabProfile:       effective.LabProfile,
		LabOnly:          effective.LabOnly,
	}
	decision := policy.Evaluate(req.Engagement, req.Policy, meta, now)
	switch decision.Kind {
	case policy.DecisionDeny:
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "policy_denied"})
		return ExecuteResult{}, fmt.Errorf("%w: %s", ErrDenied, decision.Reason)
	case policy.DecisionAllow, policy.DecisionRequireApproval:
	default:
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "unknown_policy_decision"})
		return ExecuteResult{}, fmt.Errorf("%w: unknown policy decision %q", ErrDenied, decision.Kind)
	}

	settingsReader := e.cloudSettingsReader()
	if settingsReader == nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "cloud_settings_not_configured"})
		return ExecuteResult{}, fmt.Errorf("%w: cloud settings are not configured", ErrDenied)
	}
	settings, err := settingsReader.GetCloudSettings(ctx)
	if err != nil || settings == nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "cloud_settings_unavailable"})
		return ExecuteResult{}, fmt.Errorf("%w: cloud settings are unavailable", ErrDenied)
	}
	ratePolicy, err := policy.EffectiveCloudRate(*settings)
	if err != nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "invalid_cloud_rate_policy"})
		return ExecuteResult{}, fmt.Errorf("%w: invalid cloud rate policy", ErrDenied)
	}
	if effective.NetworkMode == "cloud_lab" && effective.LabProfile != string(domain.LabProfileCloud) {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "lab_cloud_profile_required"})
		return ExecuteResult{}, fmt.Errorf("%w: cloud_lab network mode requires lab-cloud profile", ErrDenied)
	}
	if effective.LabProfile != "" {
		labSettings, err := e.Store.GetLabSettings(ctx)
		if err != nil || labSettings == nil {
			e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "lab_settings_unavailable"})
			return ExecuteResult{}, fmt.Errorf("%w: global lab settings are unavailable", ErrDenied)
		}
		if !containsString(labSettings.AllowedLabProfiles, effective.LabProfile) {
			e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "lab_profile_not_enabled_globally"})
			return ExecuteResult{}, fmt.Errorf("%w: lab profile %q is not enabled globally", ErrDenied, effective.LabProfile)
		}
		if effective.LabProfile == string(domain.LabProfileCloud) && !settings.LabCloudEnabled {
			e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "lab_cloud_disabled"})
			return ExecuteResult{}, fmt.Errorf("%w: lab-cloud is disabled", ErrDenied)
		}
	}

	runner := e.resolveCloudRunner()
	if runner == nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "cloud_runner_not_configured"})
		return ExecuteResult{}, fmt.Errorf("%w: cloud runner is not configured", ErrDenied)
	}
	if e.Guard == nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "guard_not_configured"})
		return ExecuteResult{}, fmt.Errorf("%w: guard is not configured", ErrDenied)
	}
	if e.ProxySecret == nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "proxy_secret_provider_not_configured"})
		return ExecuteResult{}, fmt.Errorf("%w: proxy secret provider is not configured", ErrDenied)
	}
	baseSecret := e.ProxySecret(req.Engagement.ID)
	if strings.TrimSpace(baseSecret) == "" {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "proxy_secret_unavailable"})
		return ExecuteResult{}, fmt.Errorf("%w: proxy secret is unavailable", ErrDenied)
	}

	isOSINT := manifest.Class == string(policy.ClassCloudOSINT) ||
		effective.NetworkMode == "research" || len(manifest.ResearchHosts) > 0
	needsCredential := manifest.UsesCredentials
	if needsCredential && e.CloudBroker == nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_credential_denied", map[string]any{"reason": "cloud_broker_not_configured"})
		return ExecuteResult{}, fmt.Errorf("%w: %w: cloud broker is not configured", ErrDenied, ErrCredentialUnavailable)
	}

	purpose := "cloud_tool:" + manifest.Name
	var (
		preview             *cloudbroker.ScopePreview
		buildCtx            toolcatalog.ArgBuildContext
		credentialRef       string
		credentialType      string
		credentialVersion   string
		credentialUpdatedAt string
	)
	if needsCredential {
		accountID, _ := argsObj["cloud_account_id"].(string)
		credentialRef, _ = argsObj["credential_ref"].(string)
		if strings.TrimSpace(accountID) == "" || strings.TrimSpace(credentialRef) == "" {
			e.appendCloudEvent(ctx, req, nil, "cloud_credential_denied", map[string]any{"reason": "credential_ref_missing"})
			return ExecuteResult{}, fmt.Errorf("%w: %w: cloud_account_id and credential_ref are required", ErrDenied, ErrCredentialUnavailable)
		}
		provider, metaAccountID, metaErr := e.cloudProviderForCredential(ctx, req.Engagement.ID, accountID, credentialRef)
		if metaErr != nil || !provider.Valid() {
			e.appendCloudEvent(ctx, req, nil, "cloud_credential_denied", map[string]any{
				"reason": "cloud_account_unavailable", "cloud_account_id": accountID,
			})
			return ExecuteResult{}, fmt.Errorf("%w: %w: cloud account is unavailable for this engagement", ErrDenied, ErrCredentialUnavailable)
		}
		_ = metaAccountID
		requestedRegion, _ := argsObj["region"].(string)
		preview, err = e.CloudBroker.PreviewScope(ctx, cloudbroker.PreviewInput{
			EngagementID:    req.Engagement.ID,
			CloudAccountID:  accountID,
			CredentialID:    credentialRef,
			Provider:        provider,
			RequestedRegion: requestedRegion,
			Purpose:         purpose,
			Tool:            manifest.Name,
			Write:           writeIntent,
		})
		if err != nil {
			kind := "cloud_credential_denied"
			reason := "cloud_credential_preview_failed"
			switch {
			case errors.Is(err, cloudbroker.ErrCloudScopeDenied):
				kind, reason = "cloud_scope_denied", "cloud_scope_read_only"
			case errors.Is(err, cloudbroker.ErrEndpointDenied):
				kind, reason = "cloud_scope_denied", "cloud_endpoint_denied"
			case errors.Is(err, cloudbroker.ErrScopePreviewInvalid):
				kind, reason = "cloud_scope_denied", "cloud_scope_preview_invalid"
			case errors.Is(err, cloudbroker.ErrAccountDenied):
				reason = "cloud_account_denied"
			case errors.Is(err, cloudbroker.ErrCredentialUnavailable):
				reason = "cloud_credential_unavailable"
			}
			e.appendCloudEvent(ctx, req, nil, kind, map[string]any{
				"reason": reason, "cloud_account_id": accountID, "credential_id": credentialRef,
			})
			if errors.Is(err, cloudbroker.ErrCloudScopeDenied) {
				return ExecuteResult{}, fmt.Errorf("%w: %w: cloud scope preview denied", ErrDenied, err)
			}
			return ExecuteResult{}, fmt.Errorf("%w: %w: cloud scope preview denied", ErrDenied, ErrCredentialUnavailable)
		}
		if preview == nil || preview.CloudAccountID != accountID || preview.CredentialID != credentialRef ||
			!preview.Provider.Valid() || strings.TrimSpace(preview.ProviderAccountID) == "" ||
			strings.TrimSpace(preview.Region) == "" || strings.TrimSpace(preview.Endpoint) == "" ||
			!preview.SecretSet || preview.RatePolicy != ratePolicy {
			e.appendCloudEvent(ctx, req, nil, "cloud_credential_denied", map[string]any{
				"reason": "cloud_preview_mismatch", "cloud_account_id": accountID, "credential_id": credentialRef,
			})
			return ExecuteResult{}, fmt.Errorf("%w: %w: cloud preview context mismatch", ErrDenied, ErrCredentialUnavailable)
		}
		if writeIntent {
			if preview.ReadOnly || !containsString(preview.AllowedActions, "cloud_write") {
				e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{
					"reason": "cloud_scope_read_only", "cloud_account_id": accountID, "credential_id": credentialRef,
				})
				return ExecuteResult{}, fmt.Errorf("%w: %w: cloud credential scope is read-only or disallows cloud_write", ErrDenied, cloudbroker.ErrCloudScopeDenied)
			}
		} else if len(preview.AllowedActions) > 0 && !containsString(preview.AllowedActions, "cloud_read") {
			e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{
				"reason": "cloud_scope_action_denied", "cloud_account_id": accountID, "credential_id": credentialRef,
			})
			return ExecuteResult{}, fmt.Errorf("%w: %w: cloud credential scope disallows cloud_read", ErrDenied, cloudbroker.ErrCloudScopeDenied)
		}
		credentialType = preview.CredentialType
		if strings.TrimSpace(preview.CredentialVersion) != "" {
			credentialVersion = preview.CredentialVersion
		}
		if !preview.CredentialUpdatedAt.IsZero() {
			credentialUpdatedAt = preview.CredentialUpdatedAt.UTC().Format(time.RFC3339Nano)
		}
		if credentialType == "" || credentialVersion == "" {
			// Legacy M7 compatibility path when the preview did not carry
			// vault metadata fields (legacy sealed broker only).
			cred, credErr := e.Store.GetCloudCredential(ctx, credentialRef)
			if credErr != nil || cred == nil || cred.EngagementID != req.Engagement.ID ||
				cred.Provider != preview.Provider {
				e.appendCloudEvent(ctx, req, nil, "cloud_credential_denied", map[string]any{
					"reason": "credential_metadata_unavailable", "cloud_account_id": accountID, "credential_id": credentialRef,
				})
				return ExecuteResult{}, fmt.Errorf("%w: %w: cloud credential metadata is unavailable", ErrDenied, ErrCredentialUnavailable)
			}
			if credentialType == "" {
				credentialType = cred.CredentialType
			}
			if credentialVersion == "" {
				credentialVersion = strconv.FormatInt(cred.UpdatedAt.UTC().UnixNano(), 10)
				credentialUpdatedAt = cred.UpdatedAt.UTC().Format(time.RFC3339Nano)
			}
		}
		buildCtx = toolcatalog.ArgBuildContext{
			CloudProvider:          string(preview.Provider),
			CloudProviderAccountID: preview.ProviderAccountID,
			CloudAccountID:         preview.CloudAccountID,
			Region:                 preview.Region,
			Endpoint:               preview.Endpoint,
			CredentialRef:          preview.CredentialID,
		}
	}

	var finalArgv []string
	if needsCredential {
		finalArgv, err = toolcatalog.BuildArgs(manifest, argsObj, buildCtx)
	} else {
		finalArgv, err = toolcatalog.BuildArgs(manifest, argsObj)
	}
	if err != nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "cloud_context_build_failed"})
		return ExecuteResult{}, fmt.Errorf("%w: build cloud wrapper argv: %v", ErrDenied, err)
	}
	scopeRules, proxyHosts, err := cloudGuardScopeRules(isOSINT, manifest, preview)
	if err != nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "cloud_scope_rules_invalid"})
		return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
	}
	collectFiles, err := cloudCollectFiles(manifest, argsObj)
	if err != nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "cloud_collect_files_invalid"})
		return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
	}

	imageRef := manifest.Image
	if effective.ImageRef != "" {
		imageRef = effective.ImageRef
	}
	if ensurer, ok := e.Sandbox.(ToolImageEnsurer); ok {
		if err := ensurer.EnsureToolImage(ctx, imageRef); err != nil {
			e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "cloud_image_unavailable"})
			return ExecuteResult{}, fmt.Errorf("%w: ensure cloud tool image: %v", ErrDenied, err)
		}
	}
	imageID, err := e.Sandbox.ImageID(ctx, imageRef)
	if err != nil {
		e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "cloud_image_unavailable"})
		return ExecuteResult{}, fmt.Errorf("%w: resolve cloud tool image id: %v", ErrDenied, err)
	}

	scopeCheckJSON := `{"allowed":true,"reason":"scope enforced by rtguard cloud profile","delegated_to_guard":true}`
	storedArgv := sanitizeStoredArgv(finalArgv)
	argvJSON, err := marshalJSONNoEscape(storedArgv)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode argv: %w", err)
	}
	invocationHash, err := computeCloudApprovalHash(cloudApprovalBindingInput{
		EngagementID:        req.Engagement.ID,
		RunID:               req.RunID,
		NodeID:              req.NodeID,
		Manifest:            manifest,
		Effective:           effective,
		CanonicalArgs:       canonicalArgs,
		ArgsObj:             argsObj,
		Argv:                finalArgv,
		ImageRef:            imageRef,
		ImageDigest:         imageID,
		Preview:             preview,
		CredentialVersion:   credentialVersion,
		CredentialUpdatedAt: credentialUpdatedAt,
		CredentialType:      credentialType,
		Purpose:             purpose,
		RatePolicy:          ratePolicy,
		ProxyHosts:          proxyHosts,
	})
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: compute cloud approval hash: %w", err)
	}

	var inv domain.ToolInvocation
	approvalID := strings.TrimSpace(req.ApprovalID)
	if decision.Kind == policy.DecisionRequireApproval && approvalID == "" {
		return e.requestCloudApproval(ctx, req, manifest, effective, now, cloudRequestPreview{
			canonicalArgs:       canonicalArgs,
			argvJSON:            string(argvJSON),
			argv:                storedArgv,
			scopeCheckJSON:      scopeCheckJSON,
			invocationHash:      invocationHash,
			imageRef:            imageRef,
			imageID:             imageID,
			limits:              limits,
			preview:             preview,
			credentialRef:       credentialRef,
			credentialType:      credentialType,
			credentialVersion:   credentialVersion,
			credentialUpdatedAt: credentialUpdatedAt,
			ratePolicy:          ratePolicy,
			proxyHosts:          proxyHosts,
			purpose:             purpose,
		})
	}
	if decision.Kind == policy.DecisionRequireApproval {
		inv, err = e.resolveApprovedInvocation(ctx, req, manifest, effective, approvalID, now, canonicalArgs, string(argvJSON), scopeCheckJSON, invocationHash)
		if err != nil {
			e.appendCloudEvent(ctx, req, nil, "cloud_scope_denied", map[string]any{"reason": "approval_invalid"})
			return ExecuteResult{}, err
		}
	} else {
		inv = domain.ToolInvocation{
			ID:                    uuid.NewString(),
			RunID:                 req.RunID,
			NodeID:                req.NodeID,
			ToolName:              manifest.Name,
			ArgsJSON:              canonicalArgs,
			NormalizedArgvJSON:    string(argvJSON),
			Status:                domain.InvocationApproved,
			Risk:                  effective.Risk,
			ScopeCheckJSON:        scopeCheckJSON,
			RateLimitSnapshotJSON: rateSnapshotJSON(ratePolicy),
			CreatedAt:             now,
			UpdatedAt:             now,
		}
		if err := e.Store.CreateToolInvocation(ctx, inv); err != nil {
			return ExecuteResult{}, fmt.Errorf("toolexec: create invocation: %w", err)
		}
	}

	if e.Caps != nil {
		checkCap := func(metric string, delta int) error {
			var cerr error
			if metric == "" {
				cerr = e.Caps.Check(ctx, req.Engagement.ID, req.RunID)
				if cerr == nil {
					return nil
				}
			} else {
				cerr = e.Caps.IncrementAndCheck(ctx, req.Engagement.ID, req.RunID, metric, delta)
				if cerr == nil {
					return nil
				}
			}
			eventMetric := metric
			limit := 0
			var capErr *policy.CapExceededError
			if errors.As(cerr, &capErr) {
				if eventMetric == "" {
					eventMetric = capErr.Metric
				}
				limit = capErr.Limit
			}
			_ = e.appendGatewayEventRedacted(ctx, req, &inv, "cap_reached", map[string]any{
				"engagement_id": req.Engagement.ID,
				"run_id":        req.RunID,
				"node_id":       req.NodeID,
				"metric":        eventMetric,
				"limit":         limit,
			}, nil)
			return cerr
		}
		if cerr := checkCap("", 0); cerr != nil {
			return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: cloud cap check failed: %v", ErrDenied, cerr))
		}
		if writeIntent {
			if cerr := checkCap(domain.CapMetricCloudResource, 1); cerr != nil {
				return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: cloud resource cap failed: %v", ErrDenied, cerr))
			}
		}
		if !req.CapsActionsReserved {
			if cerr := checkCap(domain.CapMetricActions, 1); cerr != nil {
				return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: cloud actions cap failed: %v", ErrDenied, cerr))
			}
		}
	}

	cloudSecret := deriveCloudProxySecret(req.Engagement.ID, baseSecret)
	osintSecret := deriveCloudOSINTProxySecret(req.Engagement.ID, baseSecret)
	proxySecret := cloudSecret
	guardKind := cloudGuardProvider
	if isOSINT {
		proxySecret = osintSecret
		guardKind = cloudGuardOSINT
	}
	network, err := runner.EnsureCloudNetwork(ctx, req.Engagement.ID, proxySecret)
	if err != nil {
		e.appendCloudEvent(ctx, req, &inv, "cloud_scope_denied", map[string]any{"reason": "cloud_network_unavailable"})
		return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: cloud network unavailable", ErrDenied))
	}
	proxyURL := network.ProxyURL
	if isOSINT {
		// EnsureCloudNetwork always returns the provider-principal URL; the
		// OSINT profile uses its own principal on the same guard endpoint.
		proxyURL = sandbox.GuardProxyURL(rtguard.CloudOSINTPrincipal(req.Engagement.ID), proxySecret)
	}
	rateSettings := ratelimit.Settings{
		DefaultRequestsPerMinute: ratePolicy.RequestsPerMinute,
		DefaultBurst:             ratePolicy.Burst,
		DefaultMaxConcurrent:     ratePolicy.MaxConcurrent,
	}
	guard := rtguard.EngagementGuard{
		ScopeRules:   scopeRules,
		ProxySecret:  proxySecret,
		RateSettings: rateSettings,
	}
	if err := e.pushCloudSnapshot(ctx, req.Engagement.ID, guardKind, guard); err != nil {
		e.appendCloudEvent(ctx, req, &inv, "cloud_scope_denied", map[string]any{"reason": "guard_policy_push_failed"})
		return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: push cloud guard policy failed", ErrDenied))
	}

	var (
		lease        *cloudbroker.Lease
		secretFiles  []sandbox.CloudSecretFile
		cloudEnv     map[string]string
		redactTokens []string
	)
	redactTokens = append(redactTokens, proxyURL, proxySecret, cloudSecret, osintSecret, baseSecret)
	if needsCredential {
		lease, err = e.CloudBroker.ResolveLease(ctx, cloudbroker.ResolveInput{
			EngagementID:     req.Engagement.ID,
			CloudAccountID:   preview.CloudAccountID,
			CredentialID:     preview.CredentialID,
			RunID:            inv.RunID,
			ToolInvocationID: inv.ID,
			Purpose:          purpose,
			Provider:         preview.Provider,
			Region:           preview.Region,
			Endpoint:         preview.Endpoint,
			Write:            writeIntent,
		})
		if err != nil || lease == nil {
			e.appendCloudEvent(ctx, req, &inv, "cloud_credential_denied", map[string]any{"reason": "lease_resolution_failed"})
			return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: %w: cloud credential lease denied", ErrDenied, ErrCredentialUnavailable))
		}
		if lease.Expired(e.now()) || lease.AccountID != preview.CloudAccountID ||
			lease.CredentialID != preview.CredentialID || lease.Provider != preview.Provider ||
			lease.ProviderAccountID != preview.ProviderAccountID || lease.Region != preview.Region ||
			lease.Endpoint != preview.Endpoint {
			e.appendCloudEvent(ctx, req, &inv, "cloud_credential_denied", map[string]any{"reason": "lease_context_mismatch"})
			return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: %w: cloud credential lease mismatch", ErrDenied, ErrCredentialUnavailable))
		}
		converted, convErr := convertLeaseSecretFiles(lease.SecretFiles)
		if convErr != nil {
			e.appendCloudEvent(ctx, req, &inv, "cloud_credential_denied", map[string]any{"reason": "lease_files_invalid"})
			return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: %w: cloud credential lease files invalid", ErrDenied, ErrCredentialUnavailable))
		}
		secretFiles = converted
		cloudEnv = make(map[string]string, len(lease.Env))
		for k, v := range lease.Env {
			cloudEnv[k] = v
		}
		if err := validateCloudLeaseEnv(cloudEnv); err != nil {
			e.appendCloudEvent(ctx, req, &inv, "cloud_credential_denied", map[string]any{"reason": "lease_env_invalid"})
			return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: %w: cloud credential lease env invalid", ErrDenied, ErrCredentialUnavailable))
		}
		for _, token := range lease.RedactTokens {
			if token != "" {
				redactTokens = append(redactTokens, token)
			}
		}
		for _, f := range lease.SecretFiles {
			if len(f.Data) > 0 {
				redactTokens = append(redactTokens, string(f.Data))
			}
		}
	}
	proxyFile := sandbox.CloudSecretFile{
		Path: sandbox.CloudProxyURLFile,
		Data: []byte(proxyURL),
		Mode: sandbox.CredentialFileMode,
		UID:  sandbox.SandboxFileUID,
		GID:  sandbox.SandboxFileGID,
	}
	for _, existing := range secretFiles {
		if existing.Path == proxyFile.Path {
			e.appendCloudEvent(ctx, req, &inv, "cloud_credential_denied", map[string]any{"reason": "lease_proxy_path_collision"})
			return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: %w: cloud proxy path collision", ErrDenied, ErrCredentialUnavailable))
		}
	}
	secretFiles = append(secretFiles, proxyFile)
	redactTokens = append(redactTokens, string(proxyFile.Data))

	redactor := newCloudRedactor(redactTokens...)
	inv.ArgsJSON = redactString(redactor, inv.ArgsJSON)
	inv.NormalizedArgvJSON = redactString(redactor, inv.NormalizedArgvJSON)
	inv.ScopeCheckJSON = redactString(redactor, inv.ScopeCheckJSON)

	timeout := time.Duration(manifest.TimeoutMaxS) * time.Second
	if timeout <= 0 {
		timeout = defaultToolTimeout
	}
	if raw, ok := argsObj["timeout_s"]; ok {
		secs, tErr := toolcatalog.JSONIntValue(raw)
		if tErr != nil {
			e.appendCloudEvent(ctx, req, &inv, "cloud_scope_denied", map[string]any{"reason": "invalid_timeout"})
			return e.failCloudInvocation(ctx, inv, fmt.Errorf("%w: invalid timeout_s", ErrDenied))
		}
		if secs > 0 {
			t := time.Duration(secs) * time.Second
			if t > timeout {
				t = timeout
			}
			timeout = t
		}
	}

	inv.Status = domain.InvocationRunning
	inv.UpdatedAt = e.now()
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		wrapped := fmt.Errorf("toolexec: mark cloud invocation running: %w", err)
		return e.failCloudInvocation(ctx, inv, wrapped)
	}
	_ = e.appendGatewayEventRedacted(ctx, req, &inv, "sandbox_limits", map[string]any{
		"tool":                 manifest.Name,
		"invocation_id":        inv.ID,
		"run_id":               inv.RunID,
		"memory_bytes":         limits.MemoryBytes,
		"nano_cpus":            limits.NanoCPUs,
		"pids_limit":           limits.PidsLimit,
		"pids_limit_requested": limits.PidsLimitRequested,
		"clamped":              limits.Clamped,
	}, redactor)

	spec := sandbox.CloudToolRunSpec{
		EngagementID:     req.Engagement.ID,
		RunID:            inv.RunID,
		NodeID:           req.NodeID,
		ToolInvocationID: inv.ID,
		ContainerName:    "pwnix-cloud-" + shortID(inv.ID),
		Image:            imageRef,
		CloudNetwork:     network.Name,
		ProxyHosts:       proxyHosts,
		Cmd:              append([]string(nil), finalArgv...),
		SecretFiles:      secretFiles,
		Env:              cloudEnv,
		CollectFiles:     append([]string(nil), collectFiles...),
		MaxOutputBytes:   int64(manifest.MaxOutputBytes),
		Timeout:          timeout,
		Limits: &sandbox.EffectiveLimits{
			MemoryBytes:        limits.MemoryBytes,
			NanoCPUs:           limits.NanoCPUs,
			PidsLimit:          limits.PidsLimit,
			PidsLimitRequested: limits.PidsLimitRequested,
			Clamped:            limits.Clamped,
		},
	}
	started := e.now()
	result, runErr := runner.RunCloudTool(ctx, spec)
	duration := result.Duration
	if duration <= 0 {
		duration = e.now().Sub(started)
	}
	// The lease was consumed and recorded before the run: emit the use event
	// after the container attempt so it reflects actual use, including failures.
	if needsCredential {
		_ = e.appendGatewayEventRedacted(ctx, req, &inv, "cloud_credential_used", map[string]any{
			"credential_id":    preview.CredentialID,
			"cloud_account_id": preview.CloudAccountID,
			"tool":             manifest.Name,
			"invocation_id":    inv.ID,
			"purpose":          purpose,
		}, redactor)
	}
	durationMS := int(duration / time.Millisecond)
	if durationMS < 0 {
		durationMS = 0
	}
	inv.ContainerID = result.ContainerID
	inv.ExitCode = result.ExitCode
	inv.DurationMS = durationMS
	redactedResult := redactToolRunResult(result, redactor)

	if runErr != nil {
		inv.Status = domain.InvocationFailed
		inv.UpdatedAt = e.now()
		created, artErr := e.attachRunArtifacts(ctx, &inv, manifest.Name, redactedResult, redactor)
		if artErr != nil {
			runErr = errors.Join(runErr, artErr)
		}
		if updErr := e.Store.UpdateToolInvocation(ctx, inv); updErr != nil {
			runErr = errors.Join(runErr, fmt.Errorf("toolexec: update failed cloud invocation: %w", updErr))
		}
		runErr = redactError(runErr, redactor)
		output := artifacts.SanitizeSnippet([]byte(runErr.Error()), snippetMaxChars)
		output = redactString(redactor, output)
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, runErr
	}

	if result.ExitCode == 0 {
		inv.Status = domain.InvocationDone
	} else {
		inv.Status = domain.InvocationFailed
	}
	created, artErr := e.attachRunArtifacts(ctx, &inv, manifest.Name, redactedResult, redactor)
	var output string
	var extra []domain.Artifact
	var formatErr error
	if artErr == nil {
		output, extra, formatErr = e.formatOutputWithRedactor(ctx, inv.RunID, manifest.Name, argsObj, redactedResult, &inv, redactor)
		created = append(created, extra...)
	}
	postErr := errors.Join(artErr, formatErr)
	if postErr == nil && result.ExitCode == 0 {
		if hookErr := e.recordCloudFindings(ctx, req, &inv, manifest, argsObj, output, created, preview, writeIntent); hookErr != nil {
			postErr = hookErr
		}
	}
	if postErr != nil {
		inv.Status = domain.InvocationFailed
		inv.UpdatedAt = e.now()
		if artErr != nil && output == "" {
			output = artifacts.SanitizeSnippet([]byte(postErr.Error()), snippetMaxChars)
		}
		if updErr := e.Store.UpdateToolInvocation(ctx, inv); updErr != nil {
			postErr = errors.Join(postErr, fmt.Errorf("toolexec: update failed cloud invocation: %w", updErr))
		}
		postErr = redactError(postErr, redactor)
		output = redactString(redactor, output)
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, postErr
	}
	output = redactString(redactor, output)
	inv.UpdatedAt = e.now()
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, redactError(fmt.Errorf("toolexec: update cloud invocation: %w", err), redactor)
	}
	return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, nil
}

func (e *Executor) recordCloudFindings(
	ctx context.Context,
	req ExecuteRequest,
	inv *domain.ToolInvocation,
	manifest toolcatalog.Manifest,
	argsObj map[string]any,
	output string,
	created []domain.Artifact,
	preview *cloudbroker.ScopePreview,
	writeIntent bool,
) error {
	if e.CloudFindings == nil {
		e.appendCloudEvent(ctx, req, inv, "cloud_findings_failed", map[string]any{"reason": "cloud_findings_hook_not_configured"})
		return fmt.Errorf("toolexec: cloud findings recorder is not configured")
	}
	var parsed CloudNormalizedOutput
	if err := json.Unmarshal([]byte(output), &parsed); err != nil {
		e.appendCloudEvent(ctx, req, inv, "cloud_findings_failed", map[string]any{"reason": "cloud_normalized_output_invalid"})
		return fmt.Errorf("toolexec: cloud normalized output is invalid: %w", err)
	}
	techniqueID, _ := argsObj["technique_id"].(string)
	if techniqueID == "" {
		techniqueID, _ = argsObj["action"].(string)
	}
	provider, account, region := "", "", ""
	if preview != nil {
		provider = string(preview.Provider)
		account = preview.ProviderAccountID
		region = preview.Region
	}
	if account == "" {
		account, _ = argsObj["account_id"].(string)
	}
	reserved := 0
	if writeIntent && e.Caps != nil {
		reserved = 1
	}
	in := CloudFindingsInput{
		EngagementID:           req.Engagement.ID,
		RunID:                  inv.RunID,
		NodeID:                 inv.NodeID,
		InvocationID:           inv.ID,
		ArtifactID:             cloudFindingArtifactID(created, inv.StdoutArtifactID),
		Tool:                   manifest.Name,
		TechniqueID:            techniqueID,
		Provider:               provider,
		Account:                account,
		Region:                 region,
		Parsed:                 &parsed,
		ParsedJSON:             []byte(output),
		Write:                  writeIntent,
		TrackCreated:           writeIntent,
		ReservedCloudResources: reserved,
	}
	if err := e.CloudFindings.RecordCloudFindings(ctx, in); err != nil {
		e.appendCloudEvent(ctx, req, inv, "cloud_findings_failed", map[string]any{"reason": "cloud_findings_record_failed"})
		return fmt.Errorf("toolexec: record cloud findings: %w", err)
	}
	return nil
}

type cloudRequestPreview struct {
	canonicalArgs       string
	argvJSON            string
	argv                []string
	scopeCheckJSON      string
	invocationHash      string
	imageRef            string
	imageID             string
	limits              effectiveSandboxLimits
	preview             *cloudbroker.ScopePreview
	credentialRef       string
	credentialType      string
	credentialVersion   string
	credentialUpdatedAt string
	ratePolicy          domain.CloudRatePolicy
	proxyHosts          []string
	purpose             string
}

func rateSnapshotJSON(rate domain.CloudRatePolicy) string {
	encoded, err := marshalJSONNoEscape(rate)
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

func (e *Executor) requestCloudApproval(
	ctx context.Context,
	req ExecuteRequest,
	manifest toolcatalog.Manifest,
	effective toolcatalog.EffectivePolicy,
	now time.Time,
	info cloudRequestPreview,
) (ExecuteResult, error) {
	approvalID := uuid.NewString()
	invocationID := uuid.NewString()
	proposed := proposedAction{
		Tool:             manifest.Name,
		Args:             json.RawMessage(info.canonicalArgs),
		NormalizedArgv:   append([]string(nil), info.argv...),
		Argv:             append([]string(nil), info.argv...),
		Image:            info.imageRef,
		ImageID:          info.imageID,
		ScopeRuleCount:   len(req.ScopeRules),
		NetworkMode:      effective.NetworkMode,
		Risk:             effective.Risk,
		Class:            effective.Class,
		ApprovalClass:    effective.ApprovalClass,
		ActionKey:        effective.ActionKey,
		LabProfile:       effective.LabProfile,
		LabOnly:          effective.LabOnly,
		RequiresApproval: effective.RequiresApproval,
		SandboxLimits:    &info.limits,
		CloudRatePolicy:  &info.ratePolicy,
		ProxyHosts:       append([]string(nil), info.proxyHosts...),
	}
	if info.preview != nil {
		proposed.CloudProvider = string(info.preview.Provider)
		proposed.CloudProviderAccountID = info.preview.ProviderAccountID
		proposed.CloudAccountID = info.preview.CloudAccountID
		proposed.Region = info.preview.Region
		proposed.Regions = append([]string(nil), info.preview.Regions...)
		proposed.Endpoint = info.preview.Endpoint
		proposed.CredentialRef = info.credentialRef
		proposed.CredentialType = info.credentialType
		proposed.CredentialVersion = info.credentialVersion
		proposed.CredentialUpdatedAt = info.credentialUpdatedAt
		proposed.CredentialMasked = cloudbroker.SecretMasked
		proposed.CredentialSecretSet = info.preview.SecretSet
		proposed.SecretMasked = cloudbroker.SecretMasked
		proposed.SecretSet = info.preview.SecretSet
	} else if v, ok := argsObjFromCanonical(info.canonicalArgs)["cloud_account_id"].(string); ok {
		proposed.CloudAccountID = v
	}
	proposedJSON, err := marshalJSONNoEscape(proposed)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode proposed cloud action: %w", err)
	}
	inv := domain.ToolInvocation{
		ID:                    invocationID,
		RunID:                 req.RunID,
		NodeID:                req.NodeID,
		ToolName:              manifest.Name,
		ArgsJSON:              info.canonicalArgs,
		NormalizedArgvJSON:    info.argvJSON,
		Status:                domain.InvocationNeedsApproval,
		Risk:                  effective.Risk,
		ScopeCheckJSON:        info.scopeCheckJSON,
		ApprovalID:            approvalID,
		RateLimitSnapshotJSON: rateSnapshotJSON(info.ratePolicy),
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	if err := e.Store.CreateToolInvocation(ctx, inv); err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: create cloud invocation: %w", err)
	}
	approval := domain.Approval{
		ID:                 approvalID,
		EngagementID:       req.Engagement.ID,
		RunID:              req.RunID,
		NodeID:             req.NodeID,
		ToolInvocationID:   invocationID,
		Description:        fmt.Sprintf("%s cloud tool %s: %s", effective.Risk, manifest.Name, manifest.Description),
		Risk:               effective.Risk,
		ProposedActionJSON: string(proposedJSON),
		InvocationHash:     info.invocationHash,
		Status:             domain.ApprovalPending,
		RequestedAt:        now,
		ExpiresAt:          now.Add(ApprovalTTL),
	}
	if err := e.Store.CreateApproval(ctx, approval); err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: create cloud approval: %w", err)
	}
	return ExecuteResult{}, &ApprovalRequiredError{ApprovalID: approvalID, Approval: approval}
}

func argsObjFromCanonical(canonical string) map[string]any {
	var obj map[string]any
	_ = json.Unmarshal([]byte(canonical), &obj)
	if obj == nil {
		return map[string]any{}
	}
	return obj
}

func cloudGuardScopeRules(isOSINT bool, manifest toolcatalog.Manifest, preview *cloudbroker.ScopePreview) ([]rtguard.ScopeRule, []string, error) {
	if isOSINT {
		rules := researchScopeRules(manifest.ResearchHosts)
		if len(rules) == 0 {
			return nil, nil, errors.New("cloud osint profile has no allowlisted hosts")
		}
		hosts := append([]string(nil), manifest.ResearchHosts...)
		return rules, hosts, nil
	}
	if preview == nil || strings.TrimSpace(preview.Endpoint) == "" {
		return nil, nil, errors.New("cloud profile has no resolved endpoint")
	}
	parsed, err := url.Parse(preview.Endpoint)
	if err != nil || parsed.Hostname() == "" {
		return nil, nil, errors.New("cloud resolved endpoint is invalid")
	}
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if port == "" {
		if strings.EqualFold(parsed.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	rule := rtguard.ScopeRule{Type: string(domain.ScopeDomain), Value: host, Ports: port}
	if net.ParseIP(host) != nil {
		rule.Type = string(domain.ScopeIP)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return nil, nil, errors.New("cloud resolved endpoint port is invalid")
	}
	return []rtguard.ScopeRule{rule}, []string{host}, nil
}

// cloudCollectFiles resolves the /work/out paths registered for a cloud tool.
// Unregistered tools collect nothing (stdout parsing still applies).
func cloudCollectFiles(manifest toolcatalog.Manifest, argsObj map[string]any) ([]string, error) {
	fn, ok := lookupCollectFiles(manifest.Name)
	if !ok {
		return nil, nil
	}
	return fn(manifest, argsObj)
}

func (e *Executor) pushCloudSnapshot(ctx context.Context, engagementID string, kind cloudGuardKind, guard rtguard.EngagementGuard) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.known == nil {
		e.known = map[string]rtguard.EngagementGuard{}
	}
	if e.knownResearch == nil {
		e.knownResearch = map[string]rtguard.EngagementGuard{}
	}
	if e.knownCloud == nil {
		e.knownCloud = map[string]rtguard.EngagementGuard{}
	}
	if e.knownCloudOSINT == nil {
		e.knownCloudOSINT = map[string]rtguard.EngagementGuard{}
	}
	nextVersion := e.version + 1
	copyMap := func(in map[string]rtguard.EngagementGuard) map[string]rtguard.EngagementGuard {
		out := make(map[string]rtguard.EngagementGuard, len(in))
		for id, g := range in {
			out[id] = g
		}
		return out
	}
	engagements := copyMap(e.known)
	research := copyMap(e.knownResearch)
	cloud := copyMap(e.knownCloud)
	cloudOSINT := copyMap(e.knownCloudOSINT)
	switch kind {
	case cloudGuardOSINT:
		cloudOSINT[engagementID] = guard
	default:
		cloud[engagementID] = guard
	}
	snapshot := rtguard.PolicySnapshot{
		Version: nextVersion, Engagements: engagements, Research: research,
		Cloud: cloud, CloudOSINT: cloudOSINT,
	}
	returnedVersion, err := e.Guard.PushPolicy(ctx, snapshot)
	if err != nil {
		return fmt.Errorf("toolexec: push cloud guard policy snapshot: %w", err)
	}
	switch kind {
	case cloudGuardOSINT:
		e.knownCloudOSINT[engagementID] = guard
	default:
		e.knownCloud[engagementID] = guard
	}
	e.version = nextVersion
	if returnedVersion > e.version {
		e.version = returnedVersion
	}
	return nil
}

func convertLeaseSecretFiles(files []cloudbroker.SecretFile) ([]sandbox.CloudSecretFile, error) {
	if len(files) == 0 {
		return nil, nil
	}
	if len(files) > 16 {
		return nil, errors.New("too many lease secret files")
	}
	seen := map[string]bool{}
	out := make([]sandbox.CloudSecretFile, 0, len(files)+1)
	for _, f := range files {
		if !strings.HasPrefix(f.Path, sandbox.CloudRunDir+"/") || strings.Contains(f.Path, "\\") ||
			strings.ContainsRune(f.Path, '\x00') || strings.Contains(f.Path, "..") {
			return nil, errors.New("lease secret file path is invalid")
		}
		if seen[f.Path] || f.Path == sandbox.CloudProxyURLFile || f.Path == sandbox.CloudReadyFile {
			return nil, errors.New("duplicate or reserved lease secret file path")
		}
		seen[f.Path] = true
		mode := f.Mode
		if mode == 0 {
			mode = sandbox.CredentialFileMode
		}
		if mode != sandbox.CredentialFileMode && mode != sandbox.ReadOnlyFileMode {
			return nil, errors.New("lease secret file mode is invalid")
		}
		if len(f.Data) > 256<<10 {
			return nil, errors.New("lease secret file is too large")
		}
		out = append(out, sandbox.CloudSecretFile{
			Path: f.Path,
			Data: append([]byte(nil), f.Data...),
			Mode: mode,
			UID:  sandbox.SandboxFileUID,
			GID:  sandbox.SandboxFileGID,
		})
	}
	return out, nil
}

var cloudLeaseRegionRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

func validCloudLeaseRegion(v string) bool {
	return cloudLeaseRegionRe.MatchString(v)
}

func validateCloudLeaseEnv(env map[string]string) error {
	allowed := map[string]func(string) bool{
		"AWS_SHARED_CREDENTIALS_FILE":    func(v string) bool { return v == sandbox.CloudRunDir+"/credentials" },
		"AWS_CONFIG_FILE":                func(v string) bool { return v == sandbox.CloudRunDir+"/config" },
		"AWS_PROFILE":                    func(v string) bool { return v == "pwnix-cloud" || v == "rt" },
		"AWS_DEFAULT_REGION":             validCloudLeaseRegion,
		"AWS_EC2_METADATA_DISABLED":      func(v string) bool { return v == "true" },
		"AZURE_CONFIG_DIR":               func(v string) bool { return v == sandbox.CloudRunDir },
		"GOOGLE_APPLICATION_CREDENTIALS": func(v string) bool { return v == sandbox.CloudRunDir+"/gcp.json" },
		"GOOGLE_CLOUD_PROJECT":           sandbox.ValidCloudProjectID,
	}
	for k, v := range env {
		check, ok := allowed[k]
		if !ok || !check(v) || strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("cloud env %q is not an allowed path/meta value", k)
		}
	}
	return nil
}

type cloudRedactor struct {
	broker *cloudbroker.Redactor
	base   *runRedactor
}

func newCloudRedactor(secrets ...string) *cloudRedactor {
	return &cloudRedactor{
		broker: cloudbroker.NewRedactor(secrets),
		base:   newRunRedactor(secrets...),
	}
}

func (r *cloudRedactor) RedactString(s string) string {
	if r == nil || s == "" {
		return s
	}
	if r.broker != nil {
		s = r.broker.RedactString(s)
	}
	if r.base != nil {
		s = r.base.RedactString(s)
	}
	return s
}

func (r *cloudRedactor) RedactBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	return []byte(r.RedactString(string(b)))
}

var _ intelRedactor = (*cloudRedactor)(nil)

// intelRedactor mirrors intel.Redactor without importing intel in this file;
// *cloudRedactor satisfies it structurally.
type intelRedactor interface {
	RedactString(string) string
	RedactBytes([]byte) []byte
}

// --- Phase 3 ephemeral lab tooling ---------------------------------------

// Phase3ToolRunner runs hardened ephemeral Phase 3 lab containers on internal
// lab-only networks.
type Phase3ToolRunner interface {
	EnsureLabNetwork(ctx context.Context, engagementID, profile string) (sandbox.NetworkInfo, error)
	RunLabTool(ctx context.Context, spec sandbox.LabToolRunSpec) (sandbox.ToolRunResult, error)
}

func isPhase3ToolManifest(manifest toolcatalog.Manifest) bool {
	if manifest.Pack == policy.PackGameIAP || manifest.Name == "iap_server_replay" {
		return false
	}
	return manifest.Pack == policy.PackPhase3 ||
		manifest.Class == string(policy.ClassPhase3) ||
		manifest.Class == string(policy.ClassWindowsNative) ||
		manifest.NetworkMode == "lab_isolated" ||
		manifest.NetworkMode == "lab_windows"
}

func (e *Executor) resolveLabRunner() Phase3ToolRunner {
	if e.LabRunner != nil {
		return e.LabRunner
	}
	if runner, ok := e.Sandbox.(Phase3ToolRunner); ok {
		return runner
	}
	return nil
}

func (e *Executor) resolveQEMURunner() labrunner.Runner {
	if e.QEMURunner != nil {
		return e.QEMURunner
	}
	return labrunner.NewQEMURunnerAdapter()
}

func (e *Executor) appendPhase3Event(ctx context.Context, req ExecuteRequest, inv *domain.ToolInvocation, kind, reason string, extra map[string]any) {
	payload := map[string]any{
		"tool": req.ToolName,
	}
	if strings.TrimSpace(reason) != "" {
		payload["reason"] = reason
	}
	for k, v := range extra {
		payload[k] = v
	}
	_ = e.appendGatewayEventRedacted(ctx, req, inv, kind, payload, nil)
}

func phase3UnavailableError(reason string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "phase3 lab tool runtime unavailable"
	}
	return fmt.Errorf("%w: %w: %w: %s",
		ErrDenied,
		labservice.ErrServiceUnavailable{Reason: reason},
		labrunner.ErrRunnerUnavailable{Reason: reason},
		reason,
	)
}

type phase3ScopeTarget struct {
	Host string
	Port int
	URL  string
}

func phase3DefaultPort(manifest toolcatalog.Manifest, argsObj map[string]any) int {
	switch manifest.Name {
	case "metasploit_run":
		if raw, ok := argsObj["options"].(map[string]any); ok {
			if rport, ok := raw["RPORT"]; ok {
				if n, err := toolcatalog.JSONIntValue(rport); err == nil && n >= 1 && n <= 65535 {
					return int(n)
				}
			}
			if ssl, ok := raw["SSL"].(bool); ok && ssl {
				return 443
			}
			if ports, ok := raw["PORTS"].(string); ok && ports != "" {
				first := strings.Split(ports, ",")[0]
				first = strings.Split(first, "-")[0]
				if n, err := strconv.Atoi(first); err == nil && n >= 1 && n <= 65535 {
					return n
				}
			}
		}
		moduleID, _ := argsObj["module_id"].(string)
		switch moduleID {
		case "auxiliary/scanner/http/http_version":
			return 80
		case "auxiliary/scanner/smb/smb_version":
			return 445
		case "auxiliary/scanner/ssh/ssh_version":
			return 22
		case "auxiliary/scanner/ftp/ftp_version":
			return 21
		}
		return 80
	case "rubeus_action":
		return 88
	default:
		return 80
	}
}

func parsePhase3HostPort(raw string, defaultPort int) (host string, port int, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", 0, errors.New("target is empty or has surrounding whitespace")
	}
	if strings.ContainsAny(raw, " \t\r\n\x00") {
		return "", 0, errors.New("target contains whitespace or control characters")
	}
	if h, p, splitErr := net.SplitHostPort(raw); splitErr == nil {
		n, convErr := strconv.Atoi(p)
		if convErr != nil || n < 1 || n > 65535 {
			return "", 0, errors.New("target port is invalid")
		}
		if h == "" {
			return "", 0, errors.New("target host is empty")
		}
		return h, n, nil
	}
	// Bare host or IP (optionally bracketed IPv6).
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		raw = raw[1 : len(raw)-1]
	}
	if raw == "" || strings.ContainsAny(raw, "/?#@:") {
		return "", 0, errors.New("target must be host[:port] or an http(s) URL")
	}
	if defaultPort < 1 || defaultPort > 65535 {
		defaultPort = 80
	}
	return raw, defaultPort, nil
}

// buildPhase3ScopeCheck enforces the engagement scope allow/exclude rules for
// explicit target/dc/domain arguments before approval. Exclude rules win via
// scope.Matcher.CheckHost/CheckURL. Tools without an external target argument
// run only on the internal lab network.
func buildPhase3ScopeCheck(manifest toolcatalog.Manifest, matcher *scope.Matcher, argsObj map[string]any) (string, error) {
	record := scopeCheckRecord{Allowed: true}
	type rawTarget struct {
		field string
		value string
	}
	var targets []rawTarget
	switch manifest.Name {
	case "metasploit_run":
		if v, ok := argsObj["target"].(string); ok && strings.TrimSpace(v) != "" {
			targets = append(targets, rawTarget{field: "target", value: v})
		} else {
			return "", fmt.Errorf("%w: target is required", ErrScopeDenied)
		}
	case "rubeus_action":
		for _, field := range []string{"dc", "domain"} {
			if v, ok := argsObj[field].(string); ok && strings.TrimSpace(v) != "" {
				targets = append(targets, rawTarget{field: field, value: v})
			}
		}
		if len(targets) == 0 {
			return "", fmt.Errorf("%w: dc/domain target is required", ErrScopeDenied)
		}
	case "atomic_run", "mimikatz_action", "hashcat_crack":
		// Lab-internal execution with no external target argument.
	default:
		for _, field := range []string{"target", "dc", "domain", "host"} {
			if v, ok := argsObj[field].(string); ok && strings.TrimSpace(v) != "" {
				targets = append(targets, rawTarget{field: field, value: v})
			}
		}
	}
	if len(targets) == 0 {
		record.Reason = "scope enforced by internal lab network (no external target argument)"
		encoded, err := json.Marshal(record)
		if err != nil {
			return "", fmt.Errorf("toolexec: encode scope check: %w", err)
		}
		return string(encoded), nil
	}
	defaultPort := phase3DefaultPort(manifest, argsObj)
	for _, target := range targets {
		var (
			allowed    bool
			reason     string
			ruleID     string
			ruleKind   string
			excluded   bool
			portDenied bool
			matchedURL string
		)
		if strings.Contains(target.value, "://") {
			res := matcher.CheckURL(target.value)
			allowed, reason, ruleID, ruleKind, excluded, portDenied = res.Allowed, res.Reason, res.MatchedRuleID, res.MatchedRuleKind, res.Excluded, res.PortDenied
			matchedURL = target.value
		} else {
			host, port, err := parsePhase3HostPort(target.value, defaultPort)
			if err != nil {
				return "", fmt.Errorf("%w: %s: %v", ErrScopeDenied, target.field, err)
			}
			res := matcher.CheckHost(host, port)
			allowed, reason, ruleID, ruleKind, excluded, portDenied = res.Allowed, res.Reason, res.MatchedRuleID, res.MatchedRuleKind, res.Excluded, res.PortDenied
			matchedURL = host + ":" + strconv.Itoa(port)
		}
		if excluded || portDenied || !allowed {
			if strings.TrimSpace(reason) == "" {
				reason = "target is not allowed by engagement scope"
			}
			return "", fmt.Errorf("%w: %s: %s", ErrScopeDenied, target.field, reason)
		}
		record.Allowed = true
		record.Reason = reason
		record.MatchedRuleID = ruleID
		record.MatchedRuleKind = ruleKind
		record.TargetURL = matchedURL
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return "", fmt.Errorf("toolexec: encode scope check: %w", err)
	}
	return string(encoded), nil
}

func phase3TimeoutFor(manifest toolcatalog.Manifest, argsObj map[string]any) (time.Duration, error) {
	timeout := time.Duration(manifest.TimeoutMaxS) * time.Second
	if timeout <= 0 {
		timeout = defaultToolTimeout
	}
	if raw, ok := argsObj["timeout_s"]; ok {
		secs, err := toolcatalog.JSONIntValue(raw)
		if err != nil {
			return 0, fmt.Errorf("toolexec: invalid timeout_s")
		}
		if secs > 0 {
			t := time.Duration(secs) * time.Second
			if t > timeout {
				t = timeout
			}
			timeout = t
		}
	}
	return timeout, nil
}

func computePhase3ApprovalHash(
	engagementID string,
	manifest toolcatalog.Manifest,
	canonicalArgs string,
	argsObj map[string]any,
	effective toolcatalog.EffectivePolicy,
	imageRef, imageID, sortedScopeRulesJSON string,
) (string, error) {
	extra := map[string]string{}
	if sortedScopeRulesJSON != "" {
		extra["scope_rules"] = sortedScopeRulesJSON
	}
	credentialScope := ""
	if ref, ok := argsObj["credential_ref"].(string); ok {
		credentialScope = ref
	}
	return approvalhash.Compute(approvalhash.Binding{
		EngagementID:    engagementID,
		ToolName:        manifest.Name,
		ValidatedArgs:   json.RawMessage(canonicalArgs),
		EffectivePolicy: effective,
		ImageRef:        imageRef,
		ImageDigest:     imageID,
		NetworkMode:     effective.NetworkMode,
		CredentialScope: credentialScope,
		ActionRefs:      canonicalCloudArgRefs(argsObj),
		Extra:           extra,
	})
}

type phase3RequestPreview struct {
	canonicalArgs  string
	argvJSON       string
	argv           []string
	scopeCheckJSON string
	invocationHash string
	imageRef       string
	imageID        string
	limits         effectiveSandboxLimits
}

func (e *Executor) requestPhase3Approval(
	ctx context.Context,
	req ExecuteRequest,
	manifest toolcatalog.Manifest,
	effective toolcatalog.EffectivePolicy,
	now time.Time,
	info phase3RequestPreview,
) (ExecuteResult, error) {
	approvalID := uuid.NewString()
	invocationID := uuid.NewString()
	proposed := proposedAction{
		Tool:             manifest.Name,
		Args:             json.RawMessage(info.canonicalArgs),
		NormalizedArgv:   append([]string(nil), info.argv...),
		Argv:             append([]string(nil), info.argv...),
		Image:            info.imageRef,
		ImageID:          info.imageID,
		ScopeRuleCount:   len(req.ScopeRules),
		NetworkMode:      effective.NetworkMode,
		Risk:             effective.Risk,
		Class:            effective.Class,
		ApprovalClass:    effective.ApprovalClass,
		ActionKey:        effective.ActionKey,
		LabProfile:       effective.LabProfile,
		LabOnly:          effective.LabOnly,
		RequiresApproval: effective.RequiresApproval,
		SandboxLimits:    &info.limits,
	}
	proposedJSON, err := marshalJSONNoEscape(proposed)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode proposed phase3 action: %w", err)
	}
	inv := domain.ToolInvocation{
		ID:                    invocationID,
		RunID:                 req.RunID,
		NodeID:                req.NodeID,
		ToolName:              manifest.Name,
		ArgsJSON:              info.canonicalArgs,
		NormalizedArgvJSON:    info.argvJSON,
		Status:                domain.InvocationNeedsApproval,
		Risk:                  effective.Risk,
		ScopeCheckJSON:        info.scopeCheckJSON,
		ApprovalID:            approvalID,
		RateLimitSnapshotJSON: "{}",
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	if err := e.Store.CreateToolInvocation(ctx, inv); err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: create phase3 invocation: %w", err)
	}
	approval := domain.Approval{
		ID:                 approvalID,
		EngagementID:       req.Engagement.ID,
		RunID:              req.RunID,
		NodeID:             req.NodeID,
		ToolInvocationID:   invocationID,
		Description:        fmt.Sprintf("%s phase3 lab tool %s (%s): %s", effective.Risk, manifest.Name, effective.LabProfile, manifest.Description),
		Risk:               effective.Risk,
		ProposedActionJSON: string(proposedJSON),
		InvocationHash:     info.invocationHash,
		Status:             domain.ApprovalPending,
		RequestedAt:        now,
		ExpiresAt:          now.Add(ApprovalTTL),
	}
	if err := e.Store.CreateApproval(ctx, approval); err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: create phase3 approval: %w", err)
	}
	return ExecuteResult{}, &ApprovalRequiredError{ApprovalID: approvalID, Approval: approval}
}

func phase3LimitsForSandbox(limits effectiveSandboxLimits) *sandbox.EffectiveLimits {
	return &sandbox.EffectiveLimits{
		MemoryBytes:        limits.MemoryBytes,
		NanoCPUs:           limits.NanoCPUs,
		PidsLimit:          limits.PidsLimit,
		PidsLimitRequested: limits.PidsLimitRequested,
		Clamped:            limits.Clamped,
	}
}

// executePhase3 implements ephemeral Phase 3 lab tool execution with
// fail-closed policy/lab-settings/scope/image checks before approval, internal
// lab-only network execution, container hardening, effective limits, parser
// redaction and audit events.
func (e *Executor) executePhase3(ctx context.Context, req ExecuteRequest, manifest toolcatalog.Manifest, now time.Time) (ExecuteResult, error) {
	if err := toolcatalog.Validate(manifest); err != nil {
		return ExecuteResult{}, fmt.Errorf("%w: invalid phase3 manifest %q: %v", ErrDenied, manifest.Name, err)
	}
	canonicalArgs, argsObj, err := canonicalizeArgs(req.Args)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
	}
	if _, err := manifest.ValidateArgs(req.Args); err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
	}
	effective, err := toolcatalog.ActionPolicyForManifest(manifest, argsObj)
	if err != nil {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "invalid_action_policy", nil)
		return ExecuteResult{}, fmt.Errorf("%w: invalid action policy for %s: %v", ErrDenied, manifest.Name, err)
	}
	limits, err := effectiveLimitsForManifest(manifest)
	if err != nil {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "invalid_sandbox_limits", nil)
		return ExecuteResult{}, fmt.Errorf("%w: invalid sandbox limits for %s: %v", ErrDenied, manifest.Name, err)
	}
	meta := policy.ToolMeta{
		Name:             manifest.Name,
		Risk:             effective.Risk,
		Pack:             manifest.Pack,
		RequiresApproval: effective.RequiresApproval,
		Class:            policy.ToolClass(effective.Class),
		NetworkMode:      effective.NetworkMode,
		ApprovalClass:    effective.ApprovalClass,
		ActionKey:        effective.ActionKey,
		LabProfile:       effective.LabProfile,
		LabOnly:          effective.LabOnly,
	}
	decision := policy.Evaluate(req.Engagement, req.Policy, meta, now)
	switch decision.Kind {
	case policy.DecisionDeny:
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "policy_denied", nil)
		return ExecuteResult{}, fmt.Errorf("%w: %s", ErrDenied, decision.Reason)
	case policy.DecisionAllow, policy.DecisionRequireApproval:
	default:
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "unknown_policy_decision", nil)
		return ExecuteResult{}, fmt.Errorf("%w: unknown policy decision %q", ErrDenied, decision.Kind)
	}

	// Lab mode/profile contract: phase3 lab tools are lab-only, run only on
	// lab_isolated/lab_windows internal networks and require matching global +
	// engagement lab settings (fail closed before approval).
	if manifest.Pack != policy.PackPhase3 && manifest.Class != string(policy.ClassPhase3) && manifest.Class != string(policy.ClassWindowsNative) {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "not_phase3_manifest", nil)
		return ExecuteResult{}, fmt.Errorf("%w: manifest %q is not a phase3 lab tool", ErrDenied, manifest.Name)
	}
	if !effective.LabOnly || effective.LabProfile == "" {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "lab_only_profile_required", nil)
		return ExecuteResult{}, fmt.Errorf("%w: phase3 tool requires a resolved lab profile and lab_only=true", ErrDenied)
	}
	expectedProfile := ""
	switch effective.NetworkMode {
	case "lab_isolated":
		expectedProfile = string(domain.LabProfileIsolated)
	case "lab_windows":
		expectedProfile = string(domain.LabProfileWindows)
	default:
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "unsupported_lab_network_mode", nil)
		return ExecuteResult{}, fmt.Errorf("%w: phase3 tool network mode %q is not a lab network", ErrDenied, effective.NetworkMode)
	}
	if effective.LabProfile != expectedProfile {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "lab_profile_network_mismatch", nil)
		return ExecuteResult{}, fmt.Errorf("%w: lab profile %q does not match network mode %q", ErrDenied, effective.LabProfile, effective.NetworkMode)
	}
	if e.Store == nil {
		return ExecuteResult{}, errors.New("toolexec: store is not configured")
	}
	labSettings, settingsErr := e.Store.GetLabSettings(ctx)
	if settingsErr != nil || labSettings == nil {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "lab_settings_unavailable", nil)
		return ExecuteResult{}, fmt.Errorf("%w: global lab settings are unavailable", ErrDenied)
	}
	if !containsString(labSettings.AllowedLabProfiles, effective.LabProfile) {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "lab_profile_not_enabled_globally", map[string]any{"lab_profile": effective.LabProfile})
		return ExecuteResult{}, fmt.Errorf("%w: lab profile %q is not enabled globally", ErrDenied, effective.LabProfile)
	}
	if err := domain.ValidateLabProfiles(req.Policy.LabProfiles); err != nil {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "engagement_lab_profiles_invalid", nil)
		return ExecuteResult{}, fmt.Errorf("%w: engagement lab profile policy is invalid", ErrDenied)
	}
	if !req.Policy.Phase3Enabled || !containsString(req.Policy.LabProfiles, effective.LabProfile) {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "engagement_phase3_or_profile_disabled", map[string]any{"lab_profile": effective.LabProfile})
		return ExecuteResult{}, fmt.Errorf("%w: phase3 lab profile %q is not enabled for this engagement", ErrDenied, effective.LabProfile)
	}

	finalArgv, err := manifest.BuildArgs(req.Args)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: invalid args for %s: %w", manifest.Name, err)
	}
	credentialRef, _ := argsObj["credential_ref"].(string)
	credentialRequired := strings.TrimSpace(credentialRef) != "" || argvUsesCredentialPlaceholder(finalArgv) ||
		(manifest.UsesCredentials && !manifest.CredentialsOptional)
	if credentialRequired {
		if strings.TrimSpace(credentialRef) == "" {
			e.appendPhase3Event(ctx, req, nil, "phase3_credential_denied", "credential_ref_missing", nil)
			return ExecuteResult{}, fmt.Errorf("%w: %w: credential_ref is required", ErrDenied, phase3.ErrCredentialResolverUnavailable)
		}
		if e.effectiveCredentialResolver() == nil {
			e.appendPhase3Event(ctx, req, nil, "phase3_credential_denied", "credential_resolver_unavailable", nil)
			return ExecuteResult{}, fmt.Errorf("%w: %w: credentialed phase3 action requires a configured credential resolver", ErrDenied, phase3.ErrCredentialResolverUnavailable)
		}
	}

	matcher, err := scope.Compile(req.ScopeRules)
	if err != nil {
		e.appendPhase3Event(ctx, req, nil, "phase3_scope_denied", "invalid_scope_rules", nil)
		return ExecuteResult{}, fmt.Errorf("toolexec: compile scope rules: %w", err)
	}
	scopeCheckJSON, err := buildPhase3ScopeCheck(manifest, matcher, argsObj)
	if err != nil {
		e.appendPhase3Event(ctx, req, nil, "phase3_scope_denied", "scope_denied", nil)
		return ExecuteResult{}, err
	}
	collectFiles, err := phase3CollectFiles(manifest, argsObj)
	if err != nil {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "collect_files_invalid", nil)
		return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
	}
	timeout, err := phase3TimeoutFor(manifest, argsObj)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("%w: %v", ErrDenied, err)
	}

	imageRef := manifest.Image
	if effective.ImageRef != "" {
		imageRef = effective.ImageRef
	}
	windowsNative := manifest.Class == string(policy.ClassWindowsNative)
	// QEMU baseline seam: explicit notconfigured error, never host fallback.
	qemuRequested := strings.Contains(strings.ToLower(imageRef), "qemu")
	if !qemuRequested {
		switch effective.LabProfile {
		case string(domain.LabProfileIsolated):
			if imageRef != phase3.ImageLabTools {
				e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "image_profile_mismatch", map[string]any{"image_ref": imageRef})
				return ExecuteResult{}, fmt.Errorf("%w: lab-isolated image %q is not allowed", ErrDenied, imageRef)
			}
		case string(domain.LabProfileWindows):
			if imageRef != phase3.ImageLabWine {
				e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "image_profile_mismatch", map[string]any{"image_ref": imageRef})
				return ExecuteResult{}, fmt.Errorf("%w: lab-windows image %q is not allowed", ErrDenied, imageRef)
			}
		}
	}
	if qemuRequested {
		qemu := e.resolveQEMURunner()
		avail, availErr := qemu.Available(ctx)
		reason := "qemu runtime notconfigured: " + labrunner.QEMUNotConfiguredReason
		if availErr != nil {
			reason = "qemu runtime notconfigured: " + availErr.Error()
		} else if !avail.Available {
			reason = "qemu runtime notconfigured: " + avail.Reason
			if strings.TrimSpace(avail.Reason) == "" {
				reason = "qemu runtime notconfigured: " + labrunner.QEMUNotConfiguredReason
			}
		}
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "qemu_notconfigured", map[string]any{"image_ref": imageRef})
		return ExecuteResult{}, phase3UnavailableError(reason)
	}
	if skip, skipped := sandbox.LabImageSkipFor(imageRef); skipped {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "image_skipped_unavailable", map[string]any{"image_ref": imageRef})
		return ExecuteResult{}, phase3UnavailableError(fmt.Sprintf("phase3 image %q unavailable (skipped): %s", imageRef, skip.Reason))
	}
	if windowsNative {
		if e.WindowsRunner == nil {
			e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "windows_runner_unavailable", map[string]any{"image_ref": imageRef})
			return ExecuteResult{}, phase3UnavailableError(fmt.Sprintf("windows-native runner is not configured for image %q", imageRef))
		}
	} else if effective.LabProfile == string(domain.LabProfileWindows) {
		// The canonical pwnix-lab-wine image is now the U3 WinRM helper/tool
		// transfer image, not a Wine runtime. Keep the uncompiled Wine atomic
		// variant fail-closed with an explicit reason.
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "wine_runner_unavailable", map[string]any{"image_ref": imageRef})
		return ExecuteResult{}, phase3UnavailableError(fmt.Sprintf("phase3 image %q unavailable (skipped): atomic windows_wine requires a verified Wine runtime; pwnix-lab-wine is the Windows WinRM helper image without Wine", imageRef))
	}
	if ensurer, ok := e.Sandbox.(ToolImageEnsurer); ok {
		if err := ensurer.EnsureToolImage(ctx, imageRef); err != nil {
			e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "image_unavailable", map[string]any{"image_ref": imageRef})
			return ExecuteResult{}, phase3UnavailableError(fmt.Sprintf("ensure phase3 image %q: %v", imageRef, err))
		}
	}
	imageID, err := e.Sandbox.ImageID(ctx, imageRef)
	if err != nil {
		e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "image_unavailable", map[string]any{"image_ref": imageRef})
		return ExecuteResult{}, phase3UnavailableError(fmt.Sprintf("resolve phase3 image %q id: %v", imageRef, err))
	}
	if !windowsNative {
		if enabledRunner := e.resolveLabRunner(); enabledRunner == nil {
			e.appendPhase3Event(ctx, req, nil, "phase3_policy_denied", "lab_runner_not_configured", nil)
			return ExecuteResult{}, phase3UnavailableError("phase3 lab runner is not configured")
		}
	}
	scopeHashJSON, err := canonicalScopeRulesJSON(req.ScopeRules)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode scope rules: %w", err)
	}
	invocationHash, err := computePhase3ApprovalHash(req.Engagement.ID, manifest, canonicalArgs, argsObj, effective, imageRef, imageID, scopeHashJSON)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: compute phase3 approval hash: %w", err)
	}
	storedArgv := sanitizeStoredArgv(finalArgv)
	argvJSON, err := marshalJSONNoEscape(storedArgv)
	if err != nil {
		return ExecuteResult{}, fmt.Errorf("toolexec: encode argv: %w", err)
	}

	var inv domain.ToolInvocation
	approvalID := strings.TrimSpace(req.ApprovalID)
	if decision.Kind == policy.DecisionRequireApproval && approvalID == "" {
		return e.requestPhase3Approval(ctx, req, manifest, effective, now, phase3RequestPreview{
			canonicalArgs:  canonicalArgs,
			argvJSON:       string(argvJSON),
			argv:           storedArgv,
			scopeCheckJSON: scopeCheckJSON,
			invocationHash: invocationHash,
			imageRef:       imageRef,
			imageID:        imageID,
			limits:         limits,
		})
	}
	if decision.Kind == policy.DecisionRequireApproval {
		inv, err = e.resolveApprovedInvocation(ctx, req, manifest, effective, approvalID, now, canonicalArgs, string(argvJSON), scopeCheckJSON, invocationHash)
		if err != nil {
			e.appendPhase3Event(ctx, req, nil, "phase3_approval_denied", "approval_invalid", nil)
			return ExecuteResult{}, err
		}
	} else {
		inv = domain.ToolInvocation{
			ID:                    uuid.NewString(),
			RunID:                 req.RunID,
			NodeID:                req.NodeID,
			ToolName:              manifest.Name,
			ArgsJSON:              canonicalArgs,
			NormalizedArgvJSON:    string(argvJSON),
			Status:                domain.InvocationApproved,
			Risk:                  effective.Risk,
			ScopeCheckJSON:        scopeCheckJSON,
			RateLimitSnapshotJSON: "{}",
			CreatedAt:             now,
			UpdatedAt:             now,
		}
		if err := e.Store.CreateToolInvocation(ctx, inv); err != nil {
			return ExecuteResult{}, fmt.Errorf("toolexec: create invocation: %w", err)
		}
	}

	runtimeArgv := append([]string(nil), finalArgv...)
	var credentialRedactSecrets []string
	if manifest.UsesCredentials && !windowsNative {
		prep, prepErr := e.prepareRun(ctx, manifest, argsObj, finalArgv, credentialRef, req.Engagement.ID, inv, req.SessionID)
		if prepErr != nil {
			e.appendPhase3Event(ctx, req, &inv, "phase3_credential_denied", "credential_prepare_failed", nil)
			return e.failPhase3Invocation(ctx, inv, fmt.Errorf("%w: %w: %v", ErrDenied, phase3.ErrCredentialResolverUnavailable, prepErr))
		}
		if len(prep.credentialFiles) > 0 {
			e.appendPhase3Event(ctx, req, &inv, "phase3_credential_denied", "credential_files_unsupported", nil)
			return e.failPhase3Invocation(ctx, inv, fmt.Errorf("%w: %w: phase3 credential files are not supported", ErrDenied, phase3.ErrCredentialResolverUnavailable))
		}
		runtimeArgv, err = substituteRuntimeArgv(finalArgv, prep.credential, "")
		if err != nil {
			e.appendPhase3Event(ctx, req, &inv, "phase3_credential_denied", "credential_substitution_failed", nil)
			return e.failPhase3Invocation(ctx, inv, err)
		}
		// Resolved credential values are runtime-only secrets substituted into
		// argv; register them with the redactor so any echoed output/artifacts/
		// events can never persist the material.
		if prep.credential != nil {
			credentialRedactSecrets = append(credentialRedactSecrets, credentialSecretValues(*prep.credential)...)
		}
		for _, data := range prep.credentialFiles {
			if len(data) > 0 {
				credentialRedactSecrets = append(credentialRedactSecrets, string(data))
			}
		}
	}

	redactor := newCloudRedactor(credentialRedactSecrets...)
	inv.ArgsJSON = redactString(redactor, inv.ArgsJSON)
	inv.NormalizedArgvJSON = redactString(redactor, inv.NormalizedArgvJSON)
	inv.ScopeCheckJSON = redactString(redactor, inv.ScopeCheckJSON)
	inv.Status = domain.InvocationRunning
	inv.UpdatedAt = e.now()
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		return e.failPhase3Invocation(ctx, inv, fmt.Errorf("toolexec: mark phase3 invocation running: %w", err))
	}
	_ = e.appendGatewayEventRedacted(ctx, req, &inv, "sandbox_limits", map[string]any{
		"tool":                 manifest.Name,
		"invocation_id":        inv.ID,
		"run_id":               inv.RunID,
		"memory_bytes":         limits.MemoryBytes,
		"nano_cpus":            limits.NanoCPUs,
		"pids_limit":           limits.PidsLimit,
		"pids_limit_requested": limits.PidsLimitRequested,
		"clamped":              limits.Clamped,
	}, redactor)
	_ = e.appendGatewayEventRedacted(ctx, req, &inv, "phase3_tool_started", map[string]any{
		"tool":          manifest.Name,
		"invocation_id": inv.ID,
		"run_id":        inv.RunID,
		"lab_profile":   effective.LabProfile,
		"network_mode":  effective.NetworkMode,
		"image_ref":     imageRef,
		"argv_count":    len(runtimeArgv),
	}, redactor)

	var labRunner Phase3ToolRunner
	var network sandbox.NetworkInfo
	if !windowsNative {
		labRunner = e.resolveLabRunner()
		var netErr error
		network, netErr = labRunner.EnsureLabNetwork(ctx, req.Engagement.ID, effective.LabProfile)
		if netErr != nil {
			e.appendPhase3Event(ctx, req, &inv, "phase3_policy_denied", "lab_network_unavailable", nil)
			return e.failPhase3Invocation(ctx, inv, fmt.Errorf("%w: phase3 lab network unavailable: %v", ErrDenied, netErr))
		}
	}
	started := e.now()
	var (
		result sandbox.ToolRunResult
		runErr error
	)
	if windowsNative {
		tool, winInput, ierr := windowsNativeInputFromArgs(req, manifest.Name, argsObj, timeout)
		if ierr != nil {
			e.appendPhase3Event(ctx, req, &inv, "phase3_policy_denied", "windows_tool_mapping_failed", nil)
			return e.failPhase3Invocation(ctx, inv, fmt.Errorf("%w: %v", ErrDenied, ierr))
		}
		wres, werr := e.WindowsRunner.RunApproved(ctx, tool, winInput)
		runErr = werr
		if wres != nil {
			collected := make([]sandbox.CollectedFile, 0, len(wres.Files))
			for name, data := range wres.Files {
				collected = append(collected, sandbox.CollectedFile{Path: "/work/out/" + strings.TrimPrefix(name, "/"), Data: data})
			}
			result = sandbox.ToolRunResult{
				ExitCode:       wres.ExitCode,
				Stdout:         []byte(wres.Output),
				Stderr:         []byte(wres.Stderr),
				CollectedFiles: collected,
				Duration:       e.now().Sub(started),
			}
		}
	} else if effective.LabProfile == string(domain.LabProfileWindows) {
		execRes, execErr := e.WineRunner.RunEphemeral(ctx, labrunner.EphemeralSpec{
			EngagementID: req.Engagement.ID,
			RunID:        inv.RunID,
			NodeID:       inv.NodeID,
			ServiceName:  "phase3-tool",
			Image:        imageRef,
			Cmd:          runtimeArgv,
			NetworkName:  network.Name,
			Limits: labrunner.ResourceLimits{
				MemoryBytes: limits.MemoryBytes,
				NanoCPUs:    limits.NanoCPUs,
				PidsLimit:   limits.PidsLimit,
				Timeout:     timeout,
			},
			Timeout:        timeout,
			MaxOutputBytes: int64(manifest.MaxOutputBytes),
			CollectFiles:   append([]string(nil), collectFiles...),
		})
		result = sandbox.ToolRunResult{
			ContainerID:    execRes.ContainerID,
			ExitCode:       execRes.ExitCode,
			Stdout:         execRes.Stdout,
			Stderr:         execRes.Stderr,
			Truncated:      execRes.Truncated,
			CollectedFiles: execRes.CollectedFiles,
		}
		runErr = execErr
	} else {
		result, runErr = labRunner.RunLabTool(ctx, sandbox.LabToolRunSpec{
			EngagementID:     req.Engagement.ID,
			RunID:            inv.RunID,
			ToolInvocationID: inv.ID,
			ContainerName:    "pwnix-lab-" + shortID(inv.ID),
			Image:            imageRef,
			Profile:          effective.LabProfile,
			Cmd:              runtimeArgv,
			CollectFiles:     append([]string(nil), collectFiles...),
			MaxOutputBytes:   int64(manifest.MaxOutputBytes),
			Timeout:          timeout,
			Limits:           phase3LimitsForSandbox(limits),
		})
	}
	duration := result.Duration
	if duration <= 0 {
		duration = e.now().Sub(started)
	}
	durationMS := int(duration / time.Millisecond)
	if durationMS < 0 {
		durationMS = 0
	}
	inv.ContainerID = result.ContainerID
	inv.ExitCode = result.ExitCode
	inv.DurationMS = durationMS
	redactedResult := redactToolRunResult(result, redactor)

	if runErr != nil {
		inv.Status = domain.InvocationFailed
		inv.UpdatedAt = e.now()
		created, artErr := e.attachRunArtifacts(ctx, &inv, manifest.Name, redactedResult, redactor)
		if artErr != nil {
			runErr = errors.Join(runErr, artErr)
		}
		if updErr := e.Store.UpdateToolInvocation(ctx, inv); updErr != nil {
			runErr = errors.Join(runErr, fmt.Errorf("toolexec: update failed phase3 invocation: %w", updErr))
		}
		runErr = redactError(runErr, redactor)
		output := artifacts.SanitizeSnippet([]byte(runErr.Error()), snippetMaxChars)
		output = redactString(redactor, output)
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, runErr
	}
	if result.ExitCode == 0 {
		inv.Status = domain.InvocationDone
	} else {
		inv.Status = domain.InvocationFailed
	}
	created, artErr := e.attachRunArtifacts(ctx, &inv, manifest.Name, redactedResult, redactor)
	var output string
	var extra []domain.Artifact
	var formatErr error
	if artErr == nil {
		output, extra, formatErr = e.formatOutputWithRedactor(ctx, inv.RunID, manifest.Name, argsObj, redactedResult, &inv, redactor)
		created = append(created, extra...)
	}
	postErr := errors.Join(artErr, formatErr)
	if postErr != nil {
		inv.Status = domain.InvocationFailed
		inv.UpdatedAt = e.now()
		if artErr != nil && output == "" {
			output = artifacts.SanitizeSnippet([]byte(postErr.Error()), snippetMaxChars)
		}
		if updErr := e.Store.UpdateToolInvocation(ctx, inv); updErr != nil {
			postErr = errors.Join(postErr, fmt.Errorf("toolexec: update failed phase3 invocation: %w", updErr))
		}
		postErr = redactError(postErr, redactor)
		output = redactString(redactor, output)
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, postErr
	}
	output = redactString(redactor, output)
	inv.UpdatedAt = e.now()
	if err := e.Store.UpdateToolInvocation(ctx, inv); err != nil {
		return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, redactError(fmt.Errorf("toolexec: update phase3 invocation: %w", err), redactor)
	}
	return ExecuteResult{Invocation: inv, Output: output, Artifacts: nonNilArtifacts(created)}, nil
}

func (e *Executor) failPhase3Invocation(ctx context.Context, inv domain.ToolInvocation, cause error) (ExecuteResult, error) {
	failed, err := e.markFailed(ctx, inv)
	if err != nil {
		cause = errors.Join(cause, err)
	}
	return ExecuteResult{Invocation: failed}, cause
}

func phase3CollectFiles(manifest toolcatalog.Manifest, argsObj map[string]any) ([]string, error) {
	fn, ok := lookupCollectFiles(manifest.Name)
	if !ok {
		return nil, nil
	}
	return fn(manifest, argsObj)
}
