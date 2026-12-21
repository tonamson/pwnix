package cloudbroker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
)

const cloudMaterialApprovalTTL = 15 * time.Minute

// StepUpRequiredError reports that a cloud materialization/write action
// requires a shared U1 cloud_action approval. No credential was decrypted and
// no secret_uses row was recorded when this error is returned.
type StepUpRequiredError struct {
	Class           string   `json:"class"`
	ApprovalID      string   `json:"approval_id"`
	ApprovalHash    string   `json:"approval_hash"`
	RequiredClasses []string `json:"required_classes"`
	Reason          string   `json:"reason"`
}

func (e *StepUpRequiredError) Error() string {
	if e == nil {
		return "cloudbroker: step-up required"
	}
	if e.Reason != "" {
		return "cloudbroker: step-up required: " + e.Reason
	}
	return "cloudbroker: step-up required"
}

// MaterializeInput requests scoped, approved cloud credential materialization.
// It carries only credential_ref IDs and non-secret metadata; no secret field
// is ever accepted here.
type MaterializeInput struct {
	EngagementID   string
	RunID          string
	NodeID         string
	InvocationID   string
	CredentialRef  string
	CloudAccountID string
	Provider       domain.CloudProvider
	Write          bool
	Region         string
	Account        string
	Tool           string
	ActionKey      string
	ImageRef       string
	ImageDigest    string
	NetworkMode    string
	SegmentID      string
	// LabProfile/LabOnly carry the effective tool action policy bound into
	// the cloud_action approval payload hash.
	LabProfile   string
	LabOnly      bool
	ArgsJSON     []byte
	ApprovalID   string
	ApprovalHash string
}

// MaterializePreview is the non-secret preview returned by ValidateMaterialize
// before any credential decrypt or use is recorded.
type MaterializePreview struct {
	Scope           Scope                  `json:"scope"`
	ActionClass     string                 `json:"action_class"`
	Risk            string                 `json:"risk"`
	Write           bool                   `json:"write"`
	ApprovalID      string                 `json:"approval_id,omitempty"`
	ApprovalHash    string                 `json:"approval_hash,omitempty"`
	RequiredClasses []string               `json:"required_classes,omitempty"`
	StepUpRequired  bool                   `json:"step_up_required"`
	RatePolicy      domain.CloudRatePolicy `json:"rate_policy"`
}

// CloudMaterial is the decrypted runtime-only cloud credential material
// returned by Materialize. Files are mode 0400 byte slices intended for
// transient post-start injection; JSON marshaling never exposes file bytes.
type CloudMaterial struct {
	CredentialRef     string                 `json:"credential_ref"`
	CloudAccountID    string                 `json:"cloud_account_id"`
	AccountID         string                 `json:"account_id"`
	Provider          domain.CloudProvider   `json:"provider"`
	Region            string                 `json:"region"`
	Regions           []string               `json:"regions"`
	Endpoint          string                 `json:"endpoint"`
	ReadOnly          bool                   `json:"read_only"`
	CredentialType    string                 `json:"credential_type"`
	CredentialVersion string                 `json:"credential_version"`
	UpdatedAt         time.Time              `json:"updated_at"`
	ApprovalID        string                 `json:"approval_id,omitempty"`
	Files             []SecretFile           `json:"-"`
	Env               map[string]string      `json:"env"`
	RedactTokens      []string               `json:"-"`
	ExpiresAt         time.Time              `json:"expires_at"`
	RatePolicy        domain.CloudRatePolicy `json:"rate_policy"`
}

// Zero overwrites all materialized secret file bytes in place.
func (m *CloudMaterial) Zero() {
	if m == nil {
		return
	}
	zeroSecretFiles(m.Files)
}

// RotationResult reports the rotated metadata version/updated_at credentials
// are bound to in approval hashes.
type RotationResult struct {
	CredentialRef string    `json:"credential_ref"`
	Version       string    `json:"version"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (b *Broker) resolveMaterialScope(ctx context.Context, input MaterializeInput) (Scope, error) {
	if err := validateRequiredField("engagement_id", input.EngagementID, maxIDFieldLen); err != nil {
		return Scope{}, fmt.Errorf("%w: %v", ErrCloudScopeDenied, err)
	}
	if err := validateRequiredField("credential_ref", input.CredentialRef, maxIDFieldLen); err != nil {
		return Scope{}, fmt.Errorf("%w: %v", ErrCloudScopeDenied, err)
	}
	if err := validateOptionalText("run_id", input.RunID, maxIDFieldLen); err != nil {
		return Scope{}, fmt.Errorf("%w: %v", ErrCloudScopeDenied, err)
	}
	if err := validateOptionalText("node_id", input.NodeID, maxIDFieldLen); err != nil {
		return Scope{}, fmt.Errorf("%w: %v", ErrCloudScopeDenied, err)
	}
	if err := validateOptionalText("invocation_id", input.InvocationID, maxIDFieldLen); err != nil {
		return Scope{}, fmt.Errorf("%w: %v", ErrCloudScopeDenied, err)
	}
	provider := input.Provider
	if provider == "" {
		// Allow callers to omit provider only when the scope uniquely resolves;
		// the scope resolution below still requires a provider match.
		cred, err := b.Store.GetCredential(ctx, input.CredentialRef)
		if err != nil || cred == nil || cred.Kind != domain.CredentialCloud || cred.EngagementID != input.EngagementID {
			return Scope{}, fmt.Errorf("%w: cloud credential unavailable", ErrCloudScopeDenied)
		}
		meta, merr := parseVaultCredentialMetadata(cred.MetadataJSON)
		if merr != nil {
			return Scope{}, fmt.Errorf("%w: %v", ErrCloudScopeDenied, merr)
		}
		provider = meta.Provider
	}
	if !provider.Valid() {
		return Scope{}, fmt.Errorf("%w: unknown cloud provider", ErrCloudScopeDenied)
	}
	sc, _, err := b.resolveVaultScope(ctx, input.EngagementID, input.CredentialRef, string(provider))
	if err != nil {
		return Scope{}, err
	}
	if input.CloudAccountID != "" &&
		input.CloudAccountID != sc.CloudAccountID && input.CloudAccountID != sc.AccountID {
		return Scope{}, fmt.Errorf("%w: cloud_account_id does not match resolved cloud scope", ErrCloudScopeDenied)
	}
	if input.Account != "" && input.Account != sc.AccountID && input.Account != sc.CloudAccountID {
		return Scope{}, fmt.Errorf("%w: account does not match resolved cloud scope", ErrCloudScopeDenied)
	}
	region := input.Region
	if region == "" {
		region = sc.Regions[0]
	} else {
		allowed := false
		for _, r := range sc.Regions {
			if r == region {
				allowed = true
				break
			}
		}
		if !allowed {
			return Scope{}, fmt.Errorf("%w: region is not allowed by cloud scope", ErrCloudScopeDenied)
		}
	}
	sc.Regions = append([]string(nil), sc.Regions...)
	if input.Write {
		if sc.ReadOnly || !containsScopeAction(sc.AllowedActions, "cloud_write") {
			return Scope{}, fmt.Errorf("%w: cloud credential scope is read-only", ErrCloudScopeDenied)
		}
	} else if len(sc.AllowedActions) > 0 && !containsScopeAction(sc.AllowedActions, "cloud_read") {
		return Scope{}, fmt.Errorf("%w: cloud credential scope does not allow cloud_read", ErrCloudScopeDenied)
	}
	return sc, nil
}

func containsScopeAction(actions []string, want string) bool {
	for _, action := range actions {
		if action == want {
			return true
		}
	}
	return false
}

func materialApprovalPayload(input MaterializeInput, sc Scope, actionClass, risk, region string) (map[string]any, error) {
	var args any
	if len(strings.TrimSpace(string(input.ArgsJSON))) > 0 {
		decoded, err := decodeStrictJSONObject(input.ArgsJSON, 64*1024)
		if err != nil {
			return nil, fmt.Errorf("%w: args JSON is invalid", ErrScopePreviewInvalid)
		}
		args = decoded
	} else {
		args = map[string]any{}
	}
	return map[string]any{
		"engagement_id":         input.EngagementID,
		"run_id":                input.RunID,
		"node_id":               input.NodeID,
		"tool":                  input.Tool,
		"action_key":            input.ActionKey,
		"action_class":          actionClass,
		"risk":                  risk,
		"write":                 input.Write,
		"lab_profile":           input.LabProfile,
		"lab_only":              input.LabOnly,
		"credential_ref":        sc.CredentialRef,
		"cloud_account_id":      sc.CloudAccountID,
		"provider":              string(sc.Provider),
		"account_id":            sc.AccountID,
		"region":                region,
		"regions":               sc.Regions,
		"endpoint":              sc.Endpoint,
		"projects":              sc.Projects,
		"scopes":                sc.Scopes,
		"read_only":             sc.ReadOnly,
		"allowed_actions":       sc.AllowedActions,
		"credential_type":       sc.CredentialType,
		"credential_version":    sc.Version,
		"credential_updated_at": sc.UpdatedAt.UTC().Format(time.RFC3339Nano),
		"image_ref":             input.ImageRef,
		"image_digest":          input.ImageDigest,
		"network_mode":          input.NetworkMode,
		"segment_id":            input.SegmentID,
		"rate_policy":           sc.RatePolicy,
		"args":                  args,
	}, nil
}

func computeMaterialApprovalHash(input MaterializeInput, sc Scope, actionClass, risk, region string) (string, map[string]any, error) {
	payload, err := materialApprovalPayload(input, sc, actionClass, risk, region)
	if err != nil {
		return "", nil, err
	}
	hash, err := policy.CanonicalApprovalHash(string(domain.ApprovalKindCloudAction), payload)
	if err != nil {
		return "", nil, fmt.Errorf("%w: approval hash failed", ErrScopePreviewInvalid)
	}
	return hash, payload, nil
}

func policyDecisionForCloud(ctx context.Context, b *Broker, engagementID string, sc Scope, actionClass, risk string) (string, error) {
	engagement, err := b.Store.GetEngagement(ctx, engagementID)
	if err != nil || engagement == nil {
		return "", fmt.Errorf("%w: engagement unavailable", ErrCloudScopeDenied)
	}
	policyRec, err := b.Store.GetEngagementPolicy(ctx, engagementID)
	if err != nil || policyRec == nil {
		return "", fmt.Errorf("%w: engagement cloud policy is missing", ErrCloudScopeDenied)
	}
	dec := policy.EvaluateV2(policy.ActionContext{
		Tool:        "cloud",
		ActionClass: actionClass,
		Risk:        risk,
		Engagement:  *engagement,
		Policy:      *policyRec,
		TargetHost:  string(sc.Provider) + ":" + sc.AccountID,
		Now:         b.now(),
	})
	if dec.Decision == policy.DecisionDeny {
		return "", fmt.Errorf("%w: %s", ErrCloudScopeDenied, dec.Reason)
	}
	return dec.Decision, nil
}

func (b *Broker) prepareMaterialPreview(ctx context.Context, input MaterializeInput, requestApproval bool) (*MaterializePreview, error) {
	sc, err := b.resolveMaterialScope(ctx, input)
	if err != nil {
		return nil, err
	}
	region := input.Region
	if region == "" {
		region = sc.Regions[0]
	}
	actionClass := "cloud_read"
	risk := "medium"
	if input.Write {
		actionClass = "cloud_write"
		risk = "high"
		if sc.ReadOnly {
			return nil, fmt.Errorf("%w: cloud credential scope is read-only", ErrCloudScopeDenied)
		}
	}
	if !input.Write && sc.ReadOnly {
		// read-only scope still allows cloud_read
	}
	decision, err := policyDecisionForCloud(ctx, b, input.EngagementID, sc, actionClass, risk)
	if err != nil {
		return nil, err
	}
	stepUp := input.Write || decision == policy.DecisionStepUp || policy.IsDangerousApprovalClass(actionClass)
	hash, payload, err := computeMaterialApprovalHash(input, sc, actionClass, risk, region)
	if err != nil {
		return nil, err
	}
	preview := &MaterializePreview{
		Scope:        sc,
		ActionClass:  actionClass,
		Risk:         risk,
		Write:        input.Write,
		ApprovalHash: hash,
		RatePolicy:   sc.RatePolicy,
	}
	if stepUp {
		preview.StepUpRequired = true
		preview.RequiredClasses = []string{actionClass}
		if strings.TrimSpace(input.ApprovalID) == "" {
			if !requestApproval {
				return preview, nil
			}
			now := b.now()
			approvalID := uuid.NewString()
			proposedJSON, merr := json.Marshal(payload)
			if merr != nil {
				return nil, fmt.Errorf("%w: approval payload encode failed", ErrScopePreviewInvalid)
			}
			approval := domain.Approval{
				ID:                 approvalID,
				EngagementID:       input.EngagementID,
				ApprovalKind:       domain.ApprovalKindCloudAction,
				RunID:              input.RunID,
				NodeID:             input.NodeID,
				ToolInvocationID:   input.InvocationID,
				Description:        fmt.Sprintf("cloud %s for %s %s", actionClass, sc.Provider, sc.AccountID),
				Risk:               risk,
				ProposedActionJSON: string(proposedJSON),
				InvocationHash:     hash,
				Status:             domain.ApprovalPending,
				RequestedAt:        now,
				ExpiresAt:          now.Add(cloudMaterialApprovalTTL),
			}
			if rerr := b.Store.RequestApproval(ctx, approval); rerr != nil {
				return nil, fmt.Errorf("cloudbroker: request cloud approval failed")
			}
			preview.ApprovalID = approvalID
			return preview, &StepUpRequiredError{
				Class:           actionClass,
				ApprovalID:      approvalID,
				ApprovalHash:    hash,
				RequiredClasses: []string{actionClass},
				Reason:          fmt.Sprintf("cloud action class %q requires explicit approval", actionClass),
			}
		}
		preview.ApprovalID = strings.TrimSpace(input.ApprovalID)
		if strings.TrimSpace(input.ApprovalHash) == "" || strings.TrimSpace(input.ApprovalHash) != hash {
			return preview, fmt.Errorf("%w: cloud materialize approval hash mismatch", store.ErrApprovalHashMismatch)
		}
	}
	return preview, nil
}

// ValidateMaterialize validates scope/provider/args/endpoint and, when
// step-up is required, requests a pending shared U1 cloud_action approval and
// returns *StepUpRequiredError. It never decrypts the credential and never
// records secret_uses.
func (b *Broker) ValidateMaterialize(ctx context.Context, input MaterializeInput) (*MaterializePreview, error) {
	if b == nil || b.Store == nil || b.Vault == nil {
		return nil, fmt.Errorf("%w: vault-backed cloud broker is not configured", ErrCloudScopeDenied)
	}
	return b.prepareMaterialPreview(ctx, input, true)
}

// validateMaterialApproval performs all ownership/binding/lifecycle checks
// before ConsumeApproval so an invalid, wrong-run/node, expired, pending,
// consumed or kind-mismatched approval is rejected without burning the row.
func validateMaterialApproval(ctx context.Context, b *Broker, input MaterializeInput, expectedHash string) error {
	approvalID := strings.TrimSpace(input.ApprovalID)
	if approvalID == "" {
		return fmt.Errorf("%w: approval id is required", store.ErrApprovalInvalid)
	}
	approval, err := b.Store.GetApproval(ctx, approvalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("%w: approval %s not found", store.ErrApprovalInvalid, approvalID)
		}
		return fmt.Errorf("%w: load approval: %v", store.ErrApprovalInvalid, err)
	}
	if approval == nil {
		return fmt.Errorf("%w: approval %s not found", store.ErrApprovalInvalid, approvalID)
	}
	switch approval.Status {
	case domain.ApprovalApproved:
	case domain.ApprovalExpired:
		return fmt.Errorf("%w: approval %s is expired", store.ErrApprovalExpired, approvalID)
	default:
		return fmt.Errorf("%w: approval %s is %s", store.ErrApprovalInvalid, approvalID, approval.Status)
	}
	if !approval.ConsumedAt.IsZero() || strings.TrimSpace(approval.ConsumedRef) != "" {
		return fmt.Errorf("%w: approval %s", store.ErrApprovalConsumed, approvalID)
	}
	if !approval.ExpiresAt.IsZero() && !approval.ExpiresAt.After(b.now()) {
		return fmt.Errorf("%w: approval %s", store.ErrApprovalExpired, approvalID)
	}
	if approval.ApprovalKind != domain.ApprovalKindCloudAction {
		return fmt.Errorf("%w: approval kind mismatch", store.ErrApprovalInvalid)
	}
	if approval.EngagementID != input.EngagementID {
		return fmt.Errorf("%w: approval engagement mismatch", store.ErrApprovalInvalid)
	}
	if approval.RunID != input.RunID {
		return fmt.Errorf("%w: approval run mismatch", store.ErrApprovalInvalid)
	}
	if approval.NodeID != input.NodeID {
		return fmt.Errorf("%w: approval node mismatch", store.ErrApprovalInvalid)
	}
	expectedHash = strings.TrimSpace(expectedHash)
	if expectedHash == "" || approval.InvocationHash == "" || approval.InvocationHash != expectedHash {
		return fmt.Errorf("%w: approval hash mismatch", store.ErrApprovalHashMismatch)
	}
	if submitted := strings.TrimSpace(input.ApprovalHash); submitted == "" || submitted != expectedHash {
		return fmt.Errorf("%w: approval hash mismatch", store.ErrApprovalHashMismatch)
	}
	return nil
}

// Materialize consumes any required single-use approval atomically, resolves
// the credential from U1 vault at execution time, records secret_uses and an
// audit event, and returns transient runtime-only material. On every failure
// path secret bytes are zeroed and no material is returned.
func (b *Broker) Materialize(ctx context.Context, input MaterializeInput) (*CloudMaterial, error) {
	if b == nil || b.Store == nil || b.Vault == nil {
		return nil, fmt.Errorf("%w: vault-backed cloud broker is not configured", ErrCloudScopeDenied)
	}
	if err := validateRequiredField("engagement_id", input.EngagementID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCloudScopeDenied, err)
	}
	if err := validateRequiredField("credential_ref", input.CredentialRef, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCloudScopeDenied, err)
	}
	preview, err := b.prepareMaterialPreview(ctx, input, false)
	if err != nil {
		var step *StepUpRequiredError
		if errors.As(err, &step) {
			if strings.TrimSpace(input.ApprovalID) == "" {
				// Request pending approval exactly like ValidateMaterialize.
				if _, reqErr := b.prepareMaterialPreview(ctx, input, true); reqErr != nil {
					var pendingStep *StepUpRequiredError
					if errors.As(reqErr, &pendingStep) {
						return nil, pendingStep
					}
					return nil, reqErr
				}
			}
		}
		return nil, err
	}
	if preview.StepUpRequired {
		if strings.TrimSpace(input.ApprovalID) == "" {
			// Request pending approval without side effects.
			pending, perr := b.prepareMaterialPreview(ctx, input, true)
			var step *StepUpRequiredError
			if errors.As(perr, &step) {
				return nil, step
			}
			if perr != nil {
				return nil, perr
			}
			_ = pending
		}
		if strings.TrimSpace(input.ApprovalHash) == "" || strings.TrimSpace(input.ApprovalHash) != preview.ApprovalHash {
			return nil, fmt.Errorf("%w: cloud materialize approval hash mismatch", store.ErrApprovalHashMismatch)
		}
		if err := validateMaterialApproval(ctx, b, input, preview.ApprovalHash); err != nil {
			return nil, err
		}
		ref := strings.TrimSpace(input.InvocationID)
		if ref == "" {
			ref = "cloud_materialize:" + input.CredentialRef
		}
		approval, cerr := b.Store.ConsumeApproval(ctx, strings.TrimSpace(input.ApprovalID), strings.TrimSpace(input.ApprovalHash), "cloud", ref, b.now())
		if cerr != nil {
			return nil, cerr
		}
		if approval.EngagementID != "" && approval.EngagementID != input.EngagementID {
			return nil, fmt.Errorf("%w: approval engagement mismatch", store.ErrApprovalInvalid)
		}
		if approval.RunID != input.RunID || approval.NodeID != input.NodeID {
			return nil, fmt.Errorf("%w: approval run/node mismatch", store.ErrApprovalInvalid)
		}
		if approval.ApprovalKind != domain.ApprovalKindCloudAction {
			return nil, fmt.Errorf("%w: approval kind mismatch", store.ErrApprovalInvalid)
		}
	}
	sc := preview.Scope
	plaintext, err := b.Vault.Resolve(ctx, input.CredentialRef, input.EngagementID)
	if err != nil || len(plaintext) == 0 {
		zeroBytes(plaintext)
		return nil, fmt.Errorf("%w: cloud credential unavailable", ErrCredentialUnavailable)
	}
	values, err := parseCredentialSecret(sc.Provider, sc.CredentialType, plaintext)
	zeroBytes(plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: cloud credential material is invalid", ErrCredentialUnavailable)
	}
	files, env, redactTokens, err := buildVaultMaterial(sc.Provider, sc.CredentialType, values, input.Region, sc.Endpoint, sc.Regions[0])
	if err != nil {
		return nil, fmt.Errorf("%w: cloud credential material is invalid", ErrCredentialUnavailable)
	}
	now := b.now()
	ttl, err := leaseTTLFromRate(sc.RatePolicy, b, ctx)
	if err != nil {
		zeroSecretFiles(files)
		return nil, err
	}
	purpose := "cloud_tool"
	if strings.TrimSpace(input.Tool) != "" {
		purpose = "cloud_tool:" + strings.TrimSpace(input.Tool)
	}
	use := domain.SecretUse{
		ID:           uuid.NewString(),
		CredentialID: input.CredentialRef,
		EngagementID: input.EngagementID,
		RunID:        input.RunID,
		NodeID:       input.NodeID,
		InvocationID: input.InvocationID,
		Purpose:      purpose,
		UsedAt:       now,
	}
	if err := b.Vault.RecordUse(ctx, use); err != nil {
		zeroSecretFiles(files)
		return nil, fmt.Errorf("%w: cloud credential use recording failed", ErrCredentialUnavailable)
	}
	auditPayload := map[string]any{
		"credential_ref":   input.CredentialRef,
		"provider":         string(sc.Provider),
		"account":          sc.AccountID,
		"cloud_account_id": sc.CloudAccountID,
		"scopes":           sc.Scopes,
		"read_only":        sc.ReadOnly,
	}
	if err := b.appendCloudAuditEvent(ctx, input.RunID, input.NodeID, "cloud_credential_used", auditPayload); err != nil {
		zeroSecretFiles(files)
		return nil, fmt.Errorf("%w: cloud credential audit failed", ErrCredentialUnavailable)
	}
	region := input.Region
	if region == "" {
		region = sc.Regions[0]
	}
	return &CloudMaterial{
		CredentialRef:     input.CredentialRef,
		CloudAccountID:    sc.CloudAccountID,
		AccountID:         sc.AccountID,
		Provider:          sc.Provider,
		Region:            region,
		Regions:           append([]string(nil), sc.Regions...),
		Endpoint:          sc.Endpoint,
		ReadOnly:          sc.ReadOnly,
		CredentialType:    sc.CredentialType,
		CredentialVersion: sc.Version,
		UpdatedAt:         sc.UpdatedAt,
		ApprovalID:        strings.TrimSpace(input.ApprovalID),
		Files:             files,
		Env:               env,
		RedactTokens:      redactTokens,
		ExpiresAt:         now.Add(ttl),
		RatePolicy:        sc.RatePolicy,
	}, nil
}

// MaterializeForCleanup resolves scoped cloud material for mandatory cleanup
// actions. It requires a read-write cloud scope and engagement cloud policy;
// when ApprovalID is supplied it consumes that single-use cloud_write approval
// through Materialize, otherwise the registered cleanup obligation itself is
// the side-effect authority. It records secret_uses and the same audit event,
// and fails closed on read-only/revoked/out-of-scope credentials.
func (b *Broker) MaterializeForCleanup(ctx context.Context, input MaterializeInput) (*CloudMaterial, error) {
	if b == nil || b.Store == nil || b.Vault == nil {
		return nil, fmt.Errorf("%w: vault-backed cloud broker is not configured", ErrCloudScopeDenied)
	}
	input.Write = true
	if strings.TrimSpace(input.ApprovalID) != "" {
		return b.Materialize(ctx, input)
	}
	sc, err := b.resolveMaterialScope(ctx, input)
	if err != nil {
		return nil, err
	}
	if sc.ReadOnly {
		return nil, fmt.Errorf("%w: cloud credential scope is read-only", ErrCloudScopeDenied)
	}
	if _, derr := policyDecisionForCloud(ctx, b, input.EngagementID, sc, "cloud_write", "high"); derr != nil {
		return nil, derr
	}
	region := input.Region
	if region == "" {
		region = sc.Regions[0]
	}
	plaintext, err := b.Vault.Resolve(ctx, input.CredentialRef, input.EngagementID)
	if err != nil || len(plaintext) == 0 {
		zeroBytes(plaintext)
		return nil, fmt.Errorf("%w: cloud credential unavailable", ErrCredentialUnavailable)
	}
	values, err := parseCredentialSecret(sc.Provider, sc.CredentialType, plaintext)
	zeroBytes(plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: cloud credential material is invalid", ErrCredentialUnavailable)
	}
	files, env, redactTokens, err := buildVaultMaterial(sc.Provider, sc.CredentialType, values, region, sc.Endpoint, sc.Regions[0])
	if err != nil {
		return nil, fmt.Errorf("%w: cloud credential material is invalid", ErrCredentialUnavailable)
	}
	now := b.now()
	ttl, err := leaseTTLFromRate(sc.RatePolicy, b, ctx)
	if err != nil {
		zeroSecretFiles(files)
		return nil, err
	}
	purpose := "cloud_tool:cleanup"
	if err := b.Vault.RecordUse(ctx, domain.SecretUse{
		ID:           uuid.NewString(),
		CredentialID: input.CredentialRef,
		EngagementID: input.EngagementID,
		RunID:        input.RunID,
		NodeID:       input.NodeID,
		InvocationID: input.InvocationID,
		Purpose:      purpose,
		UsedAt:       now,
	}); err != nil {
		zeroSecretFiles(files)
		return nil, fmt.Errorf("%w: cloud credential use recording failed", ErrCredentialUnavailable)
	}
	if err := b.appendCloudAuditEvent(ctx, input.RunID, input.NodeID, "cloud_credential_used", map[string]any{
		"credential_ref":   input.CredentialRef,
		"provider":         string(sc.Provider),
		"account":          sc.AccountID,
		"cloud_account_id": sc.CloudAccountID,
		"scopes":           sc.Scopes,
		"read_only":        false,
	}); err != nil {
		zeroSecretFiles(files)
		return nil, fmt.Errorf("%w: cloud credential audit failed", ErrCredentialUnavailable)
	}
	return &CloudMaterial{
		CredentialRef:     input.CredentialRef,
		CloudAccountID:    sc.CloudAccountID,
		AccountID:         sc.AccountID,
		Provider:          sc.Provider,
		Region:            region,
		Regions:           append([]string(nil), sc.Regions...),
		Endpoint:          sc.Endpoint,
		ReadOnly:          false,
		CredentialType:    sc.CredentialType,
		CredentialVersion: sc.Version,
		UpdatedAt:         sc.UpdatedAt,
		Files:             files,
		Env:               env,
		RedactTokens:      redactTokens,
		ExpiresAt:         now.Add(ttl),
		RatePolicy:        sc.RatePolicy,
	}, nil
}

func leaseTTLFromRate(_ domain.CloudRatePolicy, b *Broker, ctx context.Context) (time.Duration, error) {
	settings, err := b.Store.GetCloudSettings(ctx)
	if err != nil || settings == nil {
		return 0, fmt.Errorf("%w: cloud settings unavailable", ErrScopePreviewInvalid)
	}
	return leaseTTL(*settings)
}

func (b *Broker) appendCloudAuditEvent(ctx context.Context, runID, nodeID, kind string, payload map[string]any) error {
	if b == nil || b.Store == nil {
		return errors.New("cloud broker store is not configured")
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	text := string(encoded)
	if b.Redactor != nil {
		text = b.Redactor.Clone().RedactString(text)
	} else if b.Vault != nil && b.Vault.Redactor != nil {
		text = b.Vault.Redactor.Clone().RedactString(text)
	}
	var runPtr *string
	if strings.TrimSpace(runID) != "" {
		id := strings.TrimSpace(runID)
		runPtr = &id
	}
	_, err = b.Store.AppendEvent(ctx, domain.Event{
		RunID:       runPtr,
		Ts:          b.now(),
		Kind:        kind,
		ActorType:   domain.EventActorSystem,
		ActorID:     "cloudbroker",
		NodeID:      nodeID,
		PayloadJSON: text,
	})
	return err
}

// Revoke revokes a vault-backed cloud credential and emits an audit event.
// Optional engagementID scopes the ownership check to the caller engagement.
func (b *Broker) Revoke(ctx context.Context, credentialRef string, engagementIDs ...string) error {
	if b == nil || b.Store == nil || b.Vault == nil {
		return errors.New("vault-backed cloud broker is not configured")
	}
	if err := validateRequiredField("credential_ref", credentialRef, maxIDFieldLen); err != nil {
		return fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	cred, err := b.Store.GetCredential(ctx, credentialRef)
	if err != nil || cred == nil || cred.Kind != domain.CredentialCloud {
		return fmt.Errorf("%w: cloud credential unavailable", ErrCredentialUnavailable)
	}
	if len(engagementIDs) > 0 && strings.TrimSpace(engagementIDs[0]) != cred.EngagementID {
		return fmt.Errorf("%w: cloud credential unavailable", ErrCredentialUnavailable)
	}
	scopeRow, serr := b.Store.GetCloudAccountScope(ctx, credentialRef)
	if serr != nil || scopeRow == nil || scopeRow.EngagementID != cred.EngagementID {
		return fmt.Errorf("%w: cloud account scope unavailable", ErrCredentialUnavailable)
	}
	if cred.Status != domain.CredentialStatusRevoked {
		if err := b.Vault.Revoke(ctx, credentialRef); err != nil {
			return fmt.Errorf("%w: cloud credential revoke failed", ErrCredentialUnavailable)
		}
	}
	meta, merr := parseVaultCredentialMetadata(cred.MetadataJSON)
	payload := map[string]any{"credential_ref": credentialRef}
	if merr == nil {
		payload["provider"] = string(meta.Provider)
		payload["account"] = meta.AccountID
	}
	if aerr := b.appendCloudAuditEvent(ctx, "", "", "cloud_credential_revoked", payload); aerr != nil {
		return fmt.Errorf("cloudbroker: cloud credential revoked but audit append failed")
	}
	return nil
}

// Rotate re-seals the existing secret and bumps metadata version/updated_at,
// invalidating prior approval hashes bound to the old version/timestamp.
// Optional engagementID scopes the ownership check to the caller engagement.
func (b *Broker) Rotate(ctx context.Context, credentialRef string, engagementIDs ...string) (*RotationResult, error) {
	return b.RotateWithSecret(ctx, credentialRef, nil, engagementIDs...)
}

// RotateWithSecret rotates with an optional replacement secret JSON. When
// newSecretJSON is nil the existing validated secret is re-sealed with a fresh
// nonce and a new version.
func (b *Broker) RotateWithSecret(ctx context.Context, credentialRef string, newSecretJSON []byte, engagementIDs ...string) (*RotationResult, error) {
	if b == nil || b.Store == nil || b.Vault == nil {
		return nil, errors.New("vault-backed cloud broker is not configured")
	}
	if err := validateRequiredField("credential_ref", credentialRef, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	cred, err := b.Store.GetCredential(ctx, credentialRef)
	if err != nil || cred == nil || cred.Kind != domain.CredentialCloud {
		return nil, fmt.Errorf("%w: cloud credential unavailable", ErrCredentialUnavailable)
	}
	if len(engagementIDs) > 0 && strings.TrimSpace(engagementIDs[0]) != cred.EngagementID {
		return nil, fmt.Errorf("%w: cloud credential unavailable", ErrCredentialUnavailable)
	}
	if cred.Status != domain.CredentialStatusActive {
		return nil, fmt.Errorf("%w: cloud credential is not active", ErrCredentialUnavailable)
	}
	scopeRow, err := b.Store.GetCloudAccountScope(ctx, credentialRef)
	if err != nil || scopeRow == nil || scopeRow.EngagementID != cred.EngagementID {
		return nil, fmt.Errorf("%w: cloud account scope unavailable", ErrCredentialUnavailable)
	}
	meta, err := parseVaultCredentialMetadata(cred.MetadataJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: cloud credential metadata is invalid", ErrCredentialUnavailable)
	}
	if meta.Provider != domain.CloudProvider(scopeRow.Provider) || meta.AccountID != scopeRow.AccountID {
		return nil, fmt.Errorf("%w: cloud credential metadata does not match scope", ErrCredentialUnavailable)
	}
	secret := newSecretJSON
	if secret == nil {
		resolved, rerr := b.Vault.Resolve(ctx, credentialRef, cred.EngagementID)
		if rerr != nil || len(resolved) == 0 {
			zeroBytes(resolved)
			return nil, fmt.Errorf("%w: cloud credential unavailable", ErrCredentialUnavailable)
		}
		secret = resolved
	}
	if _, perr := parseCredentialSecret(meta.Provider, meta.CredentialType, secret); perr != nil {
		zeroBytes(secret)
		return nil, fmt.Errorf("%w: cloud credential material is invalid", ErrCredentialUnavailable)
	}
	metaMap := map[string]any{}
	if err := json.Unmarshal([]byte(cred.MetadataJSON), &metaMap); err != nil {
		zeroBytes(secret)
		return nil, fmt.Errorf("%w: cloud credential metadata is invalid", ErrCredentialUnavailable)
	}
	nextVersion := 1
	if v, convErr := strconv.Atoi(strings.TrimSpace(meta.Version)); convErr == nil && v >= 1 {
		nextVersion = v + 1
	} else if meta.Version != "" {
		nextVersion = 2
	}
	metaMap["version"] = strconv.Itoa(nextVersion)
	encodedMeta, err := json.Marshal(metaMap)
	if err != nil {
		zeroBytes(secret)
		return nil, fmt.Errorf("%w: cloud credential metadata encode failed", ErrCredentialUnavailable)
	}
	updated, err := b.Vault.RotateCredential(ctx, credentialRef, secret, string(encodedMeta))
	zeroBytes(secret)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, fmt.Errorf("%w: cloud credential is not active", ErrCredentialUnavailable)
		}
		return nil, fmt.Errorf("%w: cloud credential rotate failed", ErrCredentialUnavailable)
	}
	scopeCopy := *scopeRow
	scopeCopy.UpdatedAt = updated.UpdatedAt
	if err := b.Store.UpsertCloudAccountScope(ctx, scopeCopy); err != nil {
		return nil, fmt.Errorf("cloudbroker: update cloud scope after rotate failed")
	}
	payload := map[string]any{
		"credential_ref": credentialRef,
		"provider":       string(meta.Provider),
		"account":        meta.AccountID,
		"version":        strconv.Itoa(nextVersion),
	}
	if aerr := b.appendCloudAuditEvent(ctx, "", "", "cloud_credential_rotated", payload); aerr != nil {
		return nil, fmt.Errorf("cloudbroker: cloud credential rotated but audit append failed")
	}
	return &RotationResult{
		CredentialRef: credentialRef,
		Version:       strconv.Itoa(nextVersion),
		UpdatedAt:     updated.UpdatedAt,
	}, nil
}

// buildVaultMaterial builds provider-specific transient files for the
// vault-backed materialization path. The AWS credentials file carries both the
// canonical "rt" profile (AWS_PROFILE=rt) and the M7 wrapper profile
// ("pwnix-cloud") so existing fixed wrappers remain compatible without secret
// values ever appearing in argv or env.
func buildVaultMaterial(provider domain.CloudProvider, credentialType string, values map[string]string, region, endpoint, defaultRegion string) ([]SecretFile, map[string]string, []string, error) {
	if region == "" {
		region = defaultRegion
	}
	if provider == domain.CloudProviderAWS {
		files, env, redact, err := buildLeaseMaterial(provider, credentialType, values, region, endpoint)
		if err != nil {
			return nil, nil, nil, err
		}
		// Rewrite AWS credentials/config with both profiles and set canonical
		// Task 8 env values.
		var creds, cfg strings.Builder
		switch credentialType {
		case CredentialTypeAWSAccessKey, CredentialTypeAWSSessionToken:
			accessKeyID := values["access_key_id"]
			secretKey := values["secret_access_key"]
			for _, profile := range []string{"rt", "pwnix-cloud"} {
				fmt.Fprintf(&creds, "[%s]\n", profile)
				fmt.Fprintf(&creds, "aws_access_key_id = %s\n", accessKeyID)
				fmt.Fprintf(&creds, "aws_secret_access_key = %s\n", secretKey)
				if token := values["session_token"]; token != "" {
					fmt.Fprintf(&creds, "aws_session_token = %s\n", token)
				}
				creds.WriteString("\n")
			}
		case CredentialTypeAWSRoleARN:
			roleARN := values["role_arn"]
			for _, profile := range []string{"rt", "pwnix-cloud"} {
				fmt.Fprintf(&creds, "[%s]\n", profile)
				fmt.Fprintf(&creds, "role_arn = %s\n", roleARN)
				if externalID := values["external_id"]; externalID != "" {
					fmt.Fprintf(&creds, "external_id = %s\n", externalID)
				}
				fmt.Fprintf(&creds, "region = %s\n", region)
				creds.WriteString("\n")
			}
		default:
			return nil, nil, nil, fmt.Errorf("cloud credential type is not supported")
		}
		cfg.WriteString("[profile rt]\n")
		fmt.Fprintf(&cfg, "region = %s\n", region)
		cfg.WriteString("output = json\n\n")
		cfg.WriteString("[profile pwnix-cloud]\n")
		fmt.Fprintf(&cfg, "region = %s\n", region)
		cfg.WriteString("output = json\n")
		for i := range files {
			switch files[i].Path {
			case credentialsPath:
				files[i].Data = []byte(creds.String())
			case configPath:
				files[i].Data = []byte(cfg.String())
			}
		}
		env["AWS_PROFILE"] = "rt"
		env["AWS_DEFAULT_REGION"] = region
		return files, env, redact, nil
	}
	return buildLeaseMaterial(provider, credentialType, values, region, endpoint)
}

// vaultBackend adapts the U1 vault service + cloud_account_scopes to the
// narrow CredentialBackend interface for callers that still use PreviewScope/
// ResolveLease through the backend seam.
type vaultBackend struct {
	broker *Broker
}

func newVaultBackend(b *Broker) *vaultBackend { return &vaultBackend{broker: b} }

func (v *vaultBackend) PreviewCredentialMetadata(ctx context.Context, engagementID, credentialID string) (*CredentialMetadata, error) {
	if v == nil || v.broker == nil {
		return nil, errors.New("vault credential backend is not configured")
	}
	cred, err := v.broker.Store.GetCredential(ctx, credentialID)
	if err != nil {
		return nil, err
	}
	if cred.EngagementID != engagementID || cred.Kind != domain.CredentialCloud {
		return nil, store.ErrNotFound
	}
	scopeRow, err := v.broker.Store.GetCloudAccountScope(ctx, credentialID)
	if err != nil {
		return nil, err
	}
	if scopeRow.EngagementID != engagementID {
		return nil, store.ErrNotFound
	}
	meta, err := parseVaultCredentialMetadata(cred.MetadataJSON)
	if err != nil {
		return nil, err
	}
	status := domain.CloudCredentialStatusActive
	if cred.Status != domain.CredentialStatusActive {
		status = domain.CloudCredentialStatusRevoked
	}
	cloudAccountID := scopeRow.LegacyCloudAccountID
	if strings.TrimSpace(cloudAccountID) == "" {
		cloudAccountID = scopeRow.AccountID
	}
	return &CredentialMetadata{
		ID:             cred.ID,
		EngagementID:   cred.EngagementID,
		CloudAccountID: cloudAccountID,
		Provider:       meta.Provider,
		Label:          meta.Label,
		CredentialType: meta.CredentialType,
		Status:         status,
		HasSecret:      len(cred.SecretEncrypted) > 0,
		MetadataJSON:   json.RawMessage(cred.MetadataJSON),
		UpdatedAt:      cred.UpdatedAt,
	}, nil
}

func (v *vaultBackend) CheckCredentialActive(ctx context.Context, engagementID, credentialID string) error {
	if v == nil || v.broker == nil || v.broker.Vault == nil {
		return errors.New("vault credential backend is not configured")
	}
	cred, err := v.broker.Store.GetCredential(ctx, credentialID)
	if err != nil || cred.EngagementID != engagementID || cred.Kind != domain.CredentialCloud {
		return store.ErrNotFound
	}
	if cred.Status != domain.CredentialStatusActive {
		return errors.New("cloud credential is not active")
	}
	if !cred.ValidUntil.IsZero() && v.broker.now().After(cred.ValidUntil) {
		return errors.New("cloud credential is expired")
	}
	return nil
}

func (v *vaultBackend) DecryptCredential(ctx context.Context, engagementID, credentialID string) ([]byte, error) {
	if v == nil || v.broker == nil || v.broker.Vault == nil {
		return nil, errors.New("vault credential backend is not configured")
	}
	if err := v.CheckCredentialActive(ctx, engagementID, credentialID); err != nil {
		return nil, err
	}
	return v.broker.Vault.Resolve(ctx, credentialID, engagementID)
}

func (v *vaultBackend) RecordUse(ctx context.Context, use domain.CloudCredentialUse) error {
	if v == nil || v.broker == nil || v.broker.Vault == nil {
		return errors.New("vault credential backend is not configured")
	}
	return v.broker.Vault.RecordUse(ctx, domain.SecretUse{
		ID:           uuid.NewString(),
		CredentialID: use.CredentialID,
		EngagementID: use.EngagementID,
		RunID:        use.RunID,
		InvocationID: use.ToolInvocationID,
		Purpose:      use.Purpose,
		UsedAt:       use.UsedAt,
	})
}

func (b *Broker) nowMaterial() time.Time { return b.now() }
