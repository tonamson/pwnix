package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
)

const (
	IAPCapabilitySkipEventKind = "capability_skip"
	iapReplayApprovalClass     = "iap_replay"
	iapFixtureCapability       = string(platform.CapIAPFixture)
	iapLabProfile              = "lab-game-iap"
	iapEndpointEnv             = "PWNIX_IAP_ENDPOINT"
	iapProofOnlyEnv            = "PWNIX_IAP_PROOF_ONLY"
)

var (
	iapBindingIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	iapProofSHA256Re    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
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

func validateIAPEndpointURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\x00\r\n\t ") {
		return "", errors.New("iap endpoint is not configured")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed == nil || parsed.User != nil {
		return "", errors.New("iap endpoint URL is invalid")
	}
	if parsed.Scheme != "http" {
		return "", errors.New("iap endpoint must use http on the isolated lab network")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("iap endpoint must not contain a path, query or fragment")
	}
	if parsed.Port() == "" {
		return "", errors.New("iap endpoint requires an explicit port")
	}
	host := strings.ToLower(parsed.Hostname())
	switch host {
	case "127.0.0.1", "localhost", "::1", "lab-iap":
		return strings.TrimRight(trimmed, "/"), nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil && (v4[0] == 10 ||
			(v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) ||
			(v4[0] == 192 && v4[1] == 168)) {
			return strings.TrimRight(trimmed, "/"), nil
		}
	}
	return "", fmt.Errorf("iap endpoint host %q is not loopback, lab-iap or RFC1918 lab-private", host)
}

func (e *Executor) iapEndpointExtraHosts(ctx context.Context, endpoint string) ([]string, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" || host == "localhost" || net.ParseIP(host) != nil {
		return nil, nil
	}
	var addrs []net.IP
	if e.Resolver != nil {
		resolved, err := e.Resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, addr := range resolved {
			addrs = append(addrs, addr.IP)
		}
	} else {
		addrs, err = net.LookupIP(host)
		if err != nil {
			return nil, err
		}
	}
	for _, ip := range addrs {
		v4 := ip.To4()
		if v4 != nil && (v4[0] == 10 ||
			(v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) ||
			(v4[0] == 192 && v4[1] == 168) || v4[0] == 127) {
			return []string{host + ":" + v4.String()}, nil
		}
	}
	return nil, fmt.Errorf("iap endpoint host %q did not resolve to a lab-private IPv4 address", host)
}

func (e *Executor) resolveIAPEndpoint() (string, error) {
	raw := strings.TrimSpace(e.IAPEndpoint)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv(iapEndpointEnv))
	}
	return validateIAPEndpointURL(raw)
}

func probeIAPEndpoint(ctx context.Context, endpoint, fixtureID string) error {
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("iap fixture endpoint unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return fmt.Errorf("iap fixture health read failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("iap fixture health status %d", resp.StatusCode)
	}
	var health struct {
		Status    string `json:"status"`
		FixtureID string `json:"fixture_id"`
	}
	if err := json.Unmarshal(raw, &health); err != nil || health.Status != "ok" {
		return errors.New("iap fixture health response is not ok")
	}
	if fixtureID != "" && health.FixtureID != fixtureID {
		return fmt.Errorf("iap fixture endpoint serves fixture %q, not %q", health.FixtureID, fixtureID)
	}
	return nil
}

func (e *Executor) validateIAPBindingRows(ctx context.Context, req ExecuteRequest, argsObj map[string]any) (fixtureID, artifactID, scopeRef string, err error) {
	fixtureID, _ = argsObj["fixture_id"].(string)
	artifactID, _ = argsObj["artifact_id"].(string)
	scopeRef, _ = argsObj["scope_ref"].(string)
	for field, value := range map[string]string{
		"fixture_id": fixtureID, "artifact_id": artifactID, "scope_ref": scopeRef,
	} {
		if !iapBindingIDPattern.MatchString(strings.TrimSpace(value)) {
			return "", "", "", platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied,
				fmt.Sprintf("iap_server_replay requires a validated %s binding", field))
		}
	}
	app, err := e.Store.GetAppArtifact(ctx, artifactID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", "", "", platform.Wrap(platform.CodeAppArtifactInvalid, ErrDenied,
				fmt.Sprintf("iap artifact %q does not exist", artifactID))
		}
		return "", "", "", err
	}
	if app.EngagementID != req.Engagement.ID {
		return "", "", "", platform.Wrap(platform.CodeAppArtifactInvalid, ErrDenied,
			fmt.Sprintf("iap artifact %q belongs to another engagement", artifactID))
	}
	if app.Status != domain.AppArtifactValidated {
		return "", "", "", platform.Wrap(platform.CodeAppArtifactInvalid, ErrDenied,
			fmt.Sprintf("iap artifact %q status %s is not validated", artifactID, app.Status))
	}
	if app.TargetKind != domain.AppTargetGameIAP {
		return "", "", "", platform.Wrap(platform.CodeAppArtifactInvalid, ErrDenied,
			fmt.Sprintf("iap artifact %q target_kind %s is not game_iap", artifactID, app.TargetKind))
	}
	scopeOK := false
	rules, err := e.Store.ListScopeRules(ctx, req.Engagement.ID)
	if err != nil {
		return "", "", "", err
	}
	for _, rule := range rules {
		if rule.ID == scopeRef {
			scopeOK = true
			break
		}
	}
	if !scopeOK {
		if brief, berr := e.Store.GetCampaignBrief(ctx, scopeRef); berr == nil && brief != nil &&
			brief.EngagementID == req.Engagement.ID && brief.Status == domain.CampaignBriefApproved {
			scopeOK = true
		}
	}
	if !scopeOK {
		return "", "", "", platform.Wrap(platform.CodeTargetEvidenceScopeDenied, ErrDenied,
			fmt.Sprintf("scope_ref %q is not an engagement scope rule or approved campaign brief", scopeRef))
	}
	return fixtureID, artifactID, scopeRef, nil
}

// preflightIAPManifest enforces the fail-closed V4 game/IAP gates before any
// approval creation, image ensure or sandbox run: iap_fixture capability,
// validated artifact/scope bindings, real Task 5 evidence store, resolved and
// reachable isolated fixture endpoint, and lab-only iap_replay policy. It never
// provisions approval/scope/artifact/capability defaults or exposes a hidden
// evidence data dir to the CLI.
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
	if e.EvidenceStore == nil {
		return nil, platform.Wrap(platform.CodeTargetEvidenceRedactionFailed, ErrDenied,
			"iap_server_replay requires a configured Task 5 evidence store")
	}
	fixtureID, artifactID, scopeRef, err := e.validateIAPBindingRows(ctx, req, argsObj)
	if err != nil {
		return nil, err
	}
	endpoint, err := e.resolveIAPEndpoint()
	if err != nil {
		e.appendIAPCapabilitySkipEvent(ctx, req, manifest, iapFixtureCapability,
			platform.CodeCapabilitySkip, err.Error(), "iap_endpoint_config")
		return nil, platform.Wrap(platform.CodeCapabilitySkip, ErrDenied, err.Error())
	}
	if err := probeIAPEndpoint(ctx, endpoint, fixtureID); err != nil {
		e.appendIAPCapabilitySkipEvent(ctx, req, manifest, iapFixtureCapability,
			platform.CodeCapabilitySkip, err.Error(), "iap_endpoint_probe")
		return nil, platform.Wrap(platform.CodeCapabilitySkip, ErrDenied, err.Error())
	}
	env := map[string]string{
		iapEndpointEnv:            endpoint,
		"PWNIX_V4_IAP_URL":        endpoint,
		"PWNIX_IAP_ENGAGEMENT_ID": req.Engagement.ID,
		"PWNIX_IAP_FIXTURE_ID":    fixtureID,
		"PWNIX_IAP_ARTIFACT_ID":   artifactID,
		"PWNIX_IAP_SCOPE_REF":     scopeRef,
		iapProofOnlyEnv:           "1",
	}
	if strings.TrimSpace(req.RunID) != "" {
		env["PWNIX_IAP_RUN_ID"] = strings.TrimSpace(req.RunID)
	}
	if strings.TrimSpace(req.NodeID) != "" {
		env["PWNIX_IAP_NODE_ID"] = strings.TrimSpace(req.NodeID)
	}
	return env, nil
}

type iapProofOutput struct {
	FixtureID   string          `json:"fixture_id"`
	AccountID   string          `json:"account_id"`
	SKU         string          `json:"sku"`
	Action      string          `json:"action"`
	Before      json.RawMessage `json:"before"`
	After       json.RawMessage `json:"after"`
	SHA256      string          `json:"sha256"`
	EvidenceIDs []string        `json:"evidence_ids"`
	OrderID     string          `json:"order_id"`
	ReceiptID   string          `json:"receipt_id"`
	Summary     string          `json:"summary"`
	Query       string          `json:"query"`
	ApprovalID  string          `json:"approval_id"`
	ScopeRef    string          `json:"scope_ref"`
	ArtifactID  string          `json:"artifact_id"`
}

func validJSONObject(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || !json.Valid([]byte(trimmed)) {
		return false
	}
	return strings.HasPrefix(trimmed, "{")
}

// captureIAPProofEvidence validates the CLI proof-only output binding against
// the approved invocation and real artifact/scope rows, persists the raw
// receipt/ledger proof into the host Task 5 encrypted evidence store, and
// rewrites stdout to the sanitized proof shape containing host evidence IDs.
func (e *Executor) captureIAPProofEvidence(
	ctx context.Context,
	req ExecuteRequest,
	argsObj map[string]any,
	inv domain.ToolInvocation,
	stdout []byte,
) ([]byte, error) {
	if e.EvidenceStore == nil {
		return nil, platform.Errorf(platform.CodeTargetEvidenceRedactionFailed, "iap evidence store is not configured")
	}
	var proof iapProofOutput
	if err := json.Unmarshal(stdout, &proof); err != nil {
		return nil, platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied, "iap replay proof JSON is invalid")
	}
	expectStr := func(field, got string) error {
		want, _ := argsObj[field].(string)
		if strings.TrimSpace(want) == "" || got != want {
			return platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied,
				fmt.Sprintf("iap replay proof %s %q does not match invocation %q", field, got, want))
		}
		return nil
	}
	if err := expectStr("fixture_id", proof.FixtureID); err != nil {
		return nil, err
	}
	if err := expectStr("account_id", proof.AccountID); err != nil {
		return nil, err
	}
	if err := expectStr("sku", proof.SKU); err != nil {
		return nil, err
	}
	if err := expectStr("action", proof.Action); err != nil {
		return nil, err
	}
	artifactID, _ := argsObj["artifact_id"].(string)
	if proof.ArtifactID != artifactID {
		return nil, platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied, "iap proof artifact_id binding mismatch")
	}
	scopeRef, _ := argsObj["scope_ref"].(string)
	if proof.ScopeRef != scopeRef {
		return nil, platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied, "iap proof scope_ref binding mismatch")
	}
	if strings.TrimSpace(inv.ApprovalID) == "" || proof.ApprovalID != inv.ApprovalID {
		return nil, platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied, "iap proof approval_id binding mismatch")
	}
	if !iapProofSHA256Re.MatchString(proof.SHA256) {
		return nil, platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied, "iap proof sha256 is invalid")
	}
	if strings.TrimSpace(proof.OrderID) == "" {
		return nil, platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied, "iap proof missing order_id")
	}
	if proof.Action == "receipt_verify" && strings.TrimSpace(proof.ReceiptID) == "" {
		return nil, platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied, "iap proof missing receipt_id")
	}
	if !validJSONObject(proof.Before) || !validJSONObject(proof.After) {
		return nil, platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied, "iap proof before/after ledger state is missing")
	}

	binder := evidence.NewScopeCaptureBinder(e.Store)
	binder.Now = e.now
	captureList := make([]struct {
		kind   domain.EvidenceKind
		source string
		raw    []byte
	}, 0, 4)
	if receiptRaw, _ := argsObj["receipt"].(string); receiptRaw != "" {
		captureList = append(captureList, struct {
			kind   domain.EvidenceKind
			source string
			raw    []byte
		}{domain.EvidenceKindReceipt, "iap_fixture:receipt", []byte(receiptRaw)})
	}
	captureList = append(captureList,
		struct {
			kind   domain.EvidenceKind
			source string
			raw    []byte
		}{domain.EvidenceKindLedgerState, "iap_fixture:ledger_before", append([]byte(nil), proof.Before...)},
		struct {
			kind   domain.EvidenceKind
			source string
			raw    []byte
		}{domain.EvidenceKindLedgerState, "iap_fixture:ledger_after", append([]byte(nil), proof.After...)},
	)
	proofRecord, err := json.Marshal(map[string]any{
		"fixture_id": proof.FixtureID, "account_id": proof.AccountID, "sku": proof.SKU,
		"action": proof.Action, "order_id": proof.OrderID, "receipt_id": proof.ReceiptID,
		"sha256": proof.SHA256, "query": proof.Query,
	})
	if err != nil {
		return nil, platform.Wrap(platform.CodeEvidenceProofRequired, ErrDenied, "iap proof record encoding failed")
	}
	captureList = append(captureList, struct {
		kind   domain.EvidenceKind
		source string
		raw    []byte
	}{domain.EvidenceKindLedgerState, "iap_fixture:proof_record", proofRecord})

	evidenceIDs := make([]string, 0, len(captureList))
	for _, item := range captureList {
		capture := evidence.Capture{
			EngagementID: req.Engagement.ID, RunID: req.RunID, NodeID: req.NodeID,
			ArtifactID: proof.ArtifactID, CaptureSource: item.source,
			ScopeRef: proof.ScopeRef, ApprovalID: proof.ApprovalID,
			Class: domain.SecretClassTargetEvidence, Kind: item.kind,
			Encoding: "utf-8", Raw: item.raw,
		}
		if err := binder.ValidateCaptureBinding(ctx, capture); err != nil {
			return nil, err
		}
		ev, err := e.EvidenceStore.Capture(ctx, capture)
		if err != nil {
			return nil, err
		}
		evidenceIDs = append(evidenceIDs, ev.ID)
	}
	sanitized := iapProofOutput{
		FixtureID: proof.FixtureID, AccountID: proof.AccountID, SKU: proof.SKU, Action: proof.Action,
		Before: json.RawMessage(`{}`), After: json.RawMessage(`{}`),
		SHA256: proof.SHA256, EvidenceIDs: evidenceIDs, OrderID: proof.OrderID,
		ReceiptID: proof.ReceiptID, Summary: proof.Summary, Query: proof.Query,
		ApprovalID: proof.ApprovalID, ScopeRef: proof.ScopeRef, ArtifactID: proof.ArtifactID,
	}
	encoded, err := json.Marshal(sanitized)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}
