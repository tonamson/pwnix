package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"pwnix/internal/identitytarget"
)

func init() {
	if err := RegisterInputPreparer("identity_action", identityInputPreparer{}); err != nil {
		panic(err)
	}
}

type identityInputPreparer struct{}

// PrepareToolInput resolves the active assigned identity target, validates
// tenant/credential ownership and returns non-secret preparer fields/env.
// Credential secret material is staged by the existing executor credential
// path; the preparer never decrypts secrets.
func (identityInputPreparer) PrepareToolInput(ctx context.Context, req PrepareRequest) (PrepareResult, error) {
	if strings.TrimSpace(req.ToolName) != "identity_action" {
		return PrepareResult{}, fmt.Errorf("identityinputs: unexpected tool %q", req.ToolName)
	}
	rawObj, err := req.Manifest.ValidateArgs(req.Args)
	if err != nil {
		return PrepareResult{}, err
	}
	args, err := json.Marshal(rawObj)
	if err != nil {
		return PrepareResult{}, err
	}
	var in struct {
		Action        string `json:"action"`
		TargetMode    string `json:"target_mode"`
		CredentialRef string `json:"credential_ref"`
		TenantID      string `json:"tenant_id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return PrepareResult{}, err
	}
	if in.TargetMode != "assigned_sandbox" {
		return PrepareResult{}, errors.New("identity_action requires target_mode assigned_sandbox")
	}
	if req.Deps.PlatformTargets == nil {
		return PrepareResult{}, errors.New("identity_action: platform target resolver is not configured")
	}
	target, err := req.Deps.PlatformTargets.RequireActive(ctx, req.EngagementID, "identity")
	if err != nil {
		return PrepareResult{}, fmt.Errorf("identity_action: resolve assigned identity target: %w", err)
	}
	if err := identitytarget.ValidateIdentityTarget(*target, req.Engagement); err != nil {
		return PrepareResult{}, err
	}
	if strings.TrimSpace(in.TenantID) != "" && in.TenantID != target.TenantID {
		return PrepareResult{}, errors.New("identity_action: tenant_id does not match assigned target")
	}
	if strings.TrimSpace(in.CredentialRef) != target.CredentialRef {
		return PrepareResult{}, errors.New("identity_action: credential_ref is not the assigned target credential")
	}
	if req.Deps.Vault == nil {
		return PrepareResult{}, errors.New("identity_action: vault is not configured for credential ownership check")
	}
	creds, err := req.Deps.Vault.ListMasked(ctx, req.EngagementID)
	if err != nil {
		return PrepareResult{}, fmt.Errorf("identity_action: list engagement credentials: %w", err)
	}
	owned := false
	for _, cred := range creds {
		if cred.ID == target.CredentialRef {
			owned = true
			break
		}
	}
	if !owned {
		return PrepareResult{}, errors.New("identity_action: credential_ref is not owned by the engagement")
	}
	base, err := identitytarget.ResolveBaseURL(*target)
	if err != nil {
		return PrepareResult{}, err
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		return PrepareResult{}, errors.New("identity_action: assigned endpoint has no host")
	}
	port := 443
	if p := u.Port(); p != "" {
		if _, err := fmt.Sscanf(p, "%d", &port); err != nil || port < 1 || port > 65535 {
			port = 443
		}
	}
	res := PrepareResult{
		Targets: []PreparedTarget{{Host: u.Hostname(), Port: port, Protocol: "tcp", Role: "identity"}},
		Env: map[string]string{
			"PWNIX_IDENTITY_BASE_URL":    base,
			"PWNIX_IDENTITY_TENANT":      target.TenantID,
			"PWNIX_IDENTITY_PROVIDER":    strings.ToLower(target.ProviderKind),
			"PWNIX_IDENTITY_RATE_RPM":    "60",
			"PWNIX_IDENTITY_RATE_BURST":  "5",
			"PWNIX_IDENTITY_MAX_RETRIES": "3",
		},
		PreparedFields: map[string]string{
			"target_id":      target.ID,
			"endpoint":       target.Endpoint,
			"tenant_id":      target.TenantID,
			"credential_ref": target.CredentialRef,
			"provider_kind":  strings.ToLower(target.ProviderKind),
		},
	}
	switch in.Action {
	case "token_devicecode", "token_client_credentials", "consent_grant", "prt_issue":
		res.CredentialOutFiles = []string{"/work/secret-out/token"}
	}
	return res, nil
}
