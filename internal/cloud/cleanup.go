package cloud

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/cloudbroker"
	"pwnix/internal/domain"
	"pwnix/internal/policy"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	engagementTagKey = "rt-engagement"
	cleanupMaxList   = 1000
)

type cleanupCommand struct {
	Provider       string `json:"provider"`
	Account        string `json:"account"`
	Region         string `json:"region"`
	CredentialRef  string `json:"credential_ref"`
	CloudAccountID string `json:"cloud_account_id"`
	ApprovalID     string `json:"approval_id"`
	ApprovalHash   string `json:"approval_hash"`
}

func parseCleanupCommand(raw string) (cleanupCommand, error) {
	var cmd cleanupCommand
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "{}" {
		return cmd, errors.New("cloud cleanup action requires command_json metadata")
	}
	if len(trimmed) > 16*1024 {
		return cmd, errors.New("cloud cleanup command_json exceeds bounds")
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cmd); err != nil {
		return cmd, errors.New("cloud cleanup command_json is invalid")
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return cmd, errors.New("cloud cleanup command_json has trailing data")
	}
	if !domain.CloudProvider(cmd.Provider).Valid() {
		return cmd, errors.New("cloud cleanup provider is invalid")
	}
	if strings.TrimSpace(cmd.CredentialRef) == "" {
		return cmd, errors.New("cloud cleanup credential_ref is required")
	}
	return cmd, nil
}

// CleanupExecutor implements the U1 engine cleanup executor contract for
// CleanupKindCloudResource. It deletes only resources tagged
// rt-engagement=<engagement> (or recorded as created/tracked for the
// engagement), verifies absence, updates cloud_resources.status=deleted, and
// returns a redacted attestation + result artifact.
type CleanupExecutor struct {
	Store    *store.Store
	Broker   *cloudbroker.Broker
	Provider ProviderClient
	Redactor *vault.Redactor
	Caps     *policy.CapTracker
	Now      func() time.Time
}

func (e *CleanupExecutor) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *CleanupExecutor) providerClient() (ProviderClient, error) {
	if e != nil && e.Provider != nil {
		return e.Provider, nil
	}
	return nil, errors.New("cloud cleanup provider backend is not configured: real cloud provider cleanup API is unsupported; wire an explicit ProviderClient (loopback fake provider in tests)")
}

func (e *CleanupExecutor) redactor() *vault.Redactor {
	if e != nil && e.Redactor != nil {
		return e.Redactor.Clone()
	}
	return vault.NewRedactor()
}

func (e *CleanupExecutor) resolveCleanupScope(ctx context.Context, action domain.CleanupAction) (cleanupCommand, cloudbroker.Scope, *cloudbroker.CloudMaterial, error) {
	if e == nil || e.Store == nil || e.Broker == nil {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, errors.New("cloud cleanup executor is not configured")
	}
	if action.Kind != domain.CleanupKindCloudResource {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, fmt.Errorf("cloud cleanup executor does not support kind %q", action.Kind)
	}
	cmd, err := parseCleanupCommand(action.CommandJSON)
	if err != nil {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, err
	}
	if strings.TrimSpace(action.EngagementID) == "" {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, errors.New("cloud cleanup action requires engagement_id")
	}
	scope, err := e.Broker.ResolveScope(ctx, action.EngagementID, cmd.CredentialRef, cmd.Provider)
	if err != nil {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, err
	}
	if scope.ReadOnly {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, fmt.Errorf("%w: cloud cleanup requires a read-write scope", cloudbroker.ErrCloudScopeDenied)
	}
	if cmd.Account != "" && cmd.Account != scope.AccountID && cmd.Account != scope.CloudAccountID {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, fmt.Errorf("%w: cloud cleanup account is out of scope", cloudbroker.ErrCloudScopeDenied)
	}
	if cmd.Region != "" {
		found := false
		for _, r := range scope.Regions {
			if r == cmd.Region {
				found = true
				break
			}
		}
		if !found {
			return cleanupCommand{}, cloudbroker.Scope{}, nil, fmt.Errorf("%w: cloud cleanup region is out of scope", cloudbroker.ErrCloudScopeDenied)
		}
	}
	region := cmd.Region
	if region == "" {
		region = scope.Regions[0]
	}
	cloudAccountID := cmd.CloudAccountID
	if cloudAccountID == "" {
		cloudAccountID = scope.CloudAccountID
	}
	// Validate the resolved target scope rules/topology BEFORE materializing
	// any credential so a denied target causes no decrypt/secret_uses.
	rules, rerr := e.Store.ListScopeRules(ctx, action.EngagementID)
	if rerr != nil {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, fmt.Errorf("%w: engagement scope rules unavailable", cloudbroker.ErrCloudScopeDenied)
	}
	assets, aerr := e.Store.ListAssetsByEngagement(ctx, action.EngagementID)
	if aerr != nil {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, fmt.Errorf("%w: cloud topology unavailable", cloudbroker.ErrCloudScopeDenied)
	}
	if verr := cloudbroker.ValidateTargets(rules, assets, []cloudbroker.MaterializeTarget{{
		Provider: cmd.Provider, Account: scope.AccountID, Region: region, Endpoint: scope.Endpoint,
	}}); verr != nil {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, verr
	}
	mat, err := e.Broker.MaterializeForCleanup(ctx, cloudbroker.MaterializeInput{
		EngagementID:   action.EngagementID,
		RunID:          action.RunID,
		InvocationID:   "cleanup:" + action.ID,
		CredentialRef:  cmd.CredentialRef,
		CloudAccountID: cloudAccountID,
		Provider:       domain.CloudProvider(cmd.Provider),
		Write:          true,
		Region:         region,
		Account:        scope.AccountID,
		Tool:           "cleanup",
		ApprovalID:     cmd.ApprovalID,
		ApprovalHash:   cmd.ApprovalHash,
	})
	if err != nil {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, err
	}
	if mat == nil {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, errors.New("cloud cleanup materialization returned no material")
	}
	defer mat.Zero()
	// Validate the materialized endpoint/account against the resolved scope.
	if !strings.EqualFold(mat.AccountID, scope.AccountID) || strings.TrimSpace(mat.Endpoint) == "" ||
		strings.TrimSpace(mat.Endpoint) != strings.TrimSpace(scope.Endpoint) {
		return cleanupCommand{}, cloudbroker.Scope{}, nil, fmt.Errorf("%w: cleanup material scope mismatch", cloudbroker.ErrCloudScopeDenied)
	}
	return cmd, scope, mat, nil
}

// Execute runs cleanup for one cloud_resource cleanup action.
func (e *CleanupExecutor) Execute(ctx context.Context, action domain.CleanupAction) (string, string, error) {
	cmd, scope, mat, err := e.resolveCleanupScope(ctx, action)
	if err != nil {
		return "", "", err
	}
	region := cmd.Region
	if region == "" {
		region = scope.Regions[0]
	}
	q := ProviderQuery{
		EngagementID: action.EngagementID,
		Provider:     cmd.Provider,
		Account:      scope.AccountID,
		Region:       region,
		Endpoint:     mat.Endpoint,
	}
	client, cerr := e.providerClient()
	if cerr != nil {
		return "", "", cerr
	}
	resources, err := client.ListByTag(ctx, q, engagementTagKey, action.EngagementID)
	if err != nil {
		return "", "", fmt.Errorf("cloud cleanup list tagged resources: %w", err)
	}
	if len(resources) > cleanupMaxList {
		return "", "", fmt.Errorf("cloud cleanup list exceeds %d resources", cleanupMaxList)
	}
	// Build the tracked/recorded resource set from cloud_resources. A resource
	// is eligible when tagged with rt-engagement=<engagement> OR recorded in
	// cloud_resources with status created/orphaned for this engagement,
	// provider and account.
	trackedRows, err := e.Store.ListCloudResourcesByEngagement(ctx, action.EngagementID)
	if err != nil {
		return "", "", fmt.Errorf("cloud cleanup load tracked resources: %w", err)
	}
	recordedCreated := map[string]bool{}
	for _, r := range trackedRows {
		if r.Provider != cmd.Provider || r.Account != scope.AccountID {
			continue
		}
		if r.Status == domain.CloudResourceStatusCreated || r.Status == domain.CloudResourceStatusOrphaned {
			recordedCreated[r.ResourceID] = true
			if r.ARN != "" {
				recordedCreated[r.ARN] = true
			}
		}
	}
	// Validate every returned resource before deleting anything: untagged or
	// out-of-scope resources fail closed and no unrelated resource is touched.
	for _, res := range resources {
		if res.Provider != "" && res.Provider != cmd.Provider {
			return "", "", fmt.Errorf("cloud cleanup resource %q provider out of scope", res.ID)
		}
		if res.Account != "" && res.Account != scope.AccountID {
			return "", "", fmt.Errorf("cloud cleanup resource %q account out of scope", res.ID)
		}
		if res.Region != "" && res.Region != region {
			allowed := false
			for _, r := range scope.Regions {
				if r == res.Region {
					allowed = true
					break
				}
			}
			if !allowed {
				return "", "", fmt.Errorf("cloud cleanup resource %q region out of scope", res.ID)
			}
		}
		tag := res.Tags[engagementTagKey]
		if tag == "" || tag != action.EngagementID {
			if tag != "" && tag != action.EngagementID {
				return "", "", fmt.Errorf("cloud cleanup resource %q belongs to another engagement", res.ID)
			}
			id := res.ID
			if id == "" {
				id = res.ARN
			}
			if !recordedCreated[id] && !recordedCreated[res.ARN] {
				return "", "", fmt.Errorf("cloud cleanup refused untagged/untracked resource %q", res.ID)
			}
		}
	}
	checked := len(resources)
	deleted := 0
	failed := 0
	var errs []error
	for _, res := range resources {
		if derr := client.Delete(ctx, q, res); derr != nil {
			failed++
			errs = append(errs, fmt.Errorf("delete %s: %w", res.ID, derr))
			continue
		}
		exists, verr := client.Exists(ctx, q, res)
		if verr != nil {
			failed++
			errs = append(errs, fmt.Errorf("verify %s: %w", res.ID, verr))
			continue
		}
		if exists {
			failed++
			errs = append(errs, fmt.Errorf("resource %s still exists after delete", res.ID))
			continue
		}
		deleted++
		if uerr := e.markDeleted(ctx, action, cmd, scope, region, mat.Endpoint, res); uerr != nil {
			errs = append(errs, uerr)
		}
	}
	if len(errs) > 0 {
		return "", "", errors.Join(errs...)
	}
	verifiedAt := e.now()
	att := map[string]any{
		"provider":    cmd.Provider,
		"account":     scope.AccountID,
		"checked":     checked,
		"deleted":     deleted,
		"failed":      failed,
		"verified_at": verifiedAt.Format(time.RFC3339Nano),
	}
	attJSON, err := json.Marshal(att)
	if err != nil {
		return "", "", errors.New("cloud cleanup encode attestation failed")
	}
	artifactID, err := e.createResultArtifact(ctx, action, attJSON, verifiedAt)
	if err != nil {
		return "", "", err
	}
	return artifactID, string(attJSON), nil
}

func (e *CleanupExecutor) markDeleted(ctx context.Context, action domain.CleanupAction, cmd cleanupCommand, scope cloudbroker.Scope, region, endpoint string, res ProviderResource) error {
	rows, err := e.Store.ListCloudResourcesByEngagement(ctx, action.EngagementID)
	if err != nil {
		return fmt.Errorf("cloud cleanup load resources for status update: %w", err)
	}
	id := res.ID
	if id == "" {
		id = res.ARN
	}
	matched := false
	for _, row := range rows {
		if row.Provider != cmd.Provider || row.Account != scope.AccountID {
			continue
		}
		if row.ResourceID == id || (res.ARN != "" && (row.ARN == res.ARN || row.ResourceID == res.ARN)) {
			if uerr := e.Store.UpdateCloudResourceStatus(ctx, row.ID, domain.CloudResourceStatusDeleted); uerr != nil {
				return fmt.Errorf("cloud cleanup update resource %s deleted: %w", row.ID, uerr)
			}
			if lerr := e.Store.LinkCloudResourceCleanup(ctx, row.ID, action.ID); lerr != nil && !errors.Is(lerr, store.ErrNotFound) {
				return fmt.Errorf("cloud cleanup link cleanup action for %s: %w", row.ID, lerr)
			}
			matched = true
		}
	}
	if matched {
		return nil
	}
	redactor := e.redactor()
	tags := map[string]any{}
	if res.Tags != nil {
		for k, v := range res.Tags {
			tags[k] = redactor.RedactString(v)
		}
	}
	// The engagement tag is authoritative and cannot be overwritten by provider data.
	tags[engagementTagKey] = action.EngagementID
	tagsJSON, _ := json.Marshal(tags)
	now := e.now()
	_, err = e.Store.UpsertCloudResource(ctx, domain.CloudResource{
		ID:              uuid.NewString(),
		EngagementID:    action.EngagementID,
		RunID:           action.RunID,
		Provider:        cmd.Provider,
		Account:         scope.AccountID,
		Region:          region,
		ResourceID:      redactor.RedactString(id),
		ARN:             redactor.RedactString(res.ARN),
		Kind:            redactor.RedactString(res.Type),
		Name:            redactor.RedactString(res.Name),
		TagsJSON:        string(tagsJSON),
		Status:          domain.CloudResourceStatusDeleted,
		CleanupActionID: action.ID,
		FirstSeen:       now,
		LastSeen:        now,
		CreatedAt:       now,
		UpdatedAt:       now,
	})
	if err != nil {
		return fmt.Errorf("cloud cleanup record deleted resource: %w", err)
	}
	return nil
}

// ARNTarget is a small helper method avoided on domain.CloudResource; kept
// here as a free function wrapper via method expression replacement below.
func (e *CleanupExecutor) createResultArtifact(ctx context.Context, action domain.CleanupAction, attJSON []byte, now time.Time) (string, error) {
	sum := sha256.Sum256(attJSON)
	artifactID := uuid.NewString()
	err := e.Store.CreateArtifact(ctx, domain.Artifact{
		ID:         artifactID,
		RunID:      action.RunID,
		Path:       "cloud-cleanup/" + action.ID + ".json",
		MediaType:  "application/json",
		Size:       int64(len(attJSON)),
		SHA256:     hex.EncodeToString(sum[:]),
		Provenance: "cloud:cleanup_executor",
		Trust:      string(domain.EvidenceTrustDerived),
		CreatedAt:  now,
	})
	if err != nil {
		return "", fmt.Errorf("cloud cleanup create result artifact: %w", err)
	}
	return artifactID, nil
}

// ListTaggedOrphan lists provider resources tagged for the engagement that are
// still tracked as non-deleted/orphaned in cloud_resources. It is read/metadata
// only: it resolves the non-secret scope and never decrypts credentials or
// records secret_uses. Used by reconcile sweeps and tests.
func (e *CleanupExecutor) ListTaggedOrphan(ctx context.Context, action domain.CleanupAction) ([]domain.CloudResource, error) {
	if e == nil || e.Store == nil || e.Broker == nil {
		return nil, errors.New("cloud cleanup executor is not configured")
	}
	if action.Kind != domain.CleanupKindCloudResource {
		return nil, fmt.Errorf("cloud cleanup executor does not support kind %q", action.Kind)
	}
	cmd, err := parseCleanupCommand(action.CommandJSON)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(action.EngagementID) == "" {
		return nil, errors.New("cloud cleanup action requires engagement_id")
	}
	scope, err := e.Broker.ResolveScope(ctx, action.EngagementID, cmd.CredentialRef, cmd.Provider)
	if err != nil {
		return nil, err
	}
	if cmd.Account != "" && cmd.Account != scope.AccountID && cmd.Account != scope.CloudAccountID {
		return nil, fmt.Errorf("%w: cloud cleanup account is out of scope", cloudbroker.ErrCloudScopeDenied)
	}
	if cmd.CloudAccountID != "" && cmd.CloudAccountID != scope.CloudAccountID && cmd.CloudAccountID != scope.AccountID {
		return nil, fmt.Errorf("%w: cloud cleanup cloud_account_id is out of scope", cloudbroker.ErrCloudScopeDenied)
	}
	region := cmd.Region
	if region == "" {
		region = scope.Regions[0]
	} else {
		found := false
		for _, r := range scope.Regions {
			if r == region {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("%w: cloud cleanup region is out of scope", cloudbroker.ErrCloudScopeDenied)
		}
	}
	rules, rerr := e.Store.ListScopeRules(ctx, action.EngagementID)
	if rerr != nil {
		return nil, fmt.Errorf("%w: engagement scope rules unavailable", cloudbroker.ErrCloudScopeDenied)
	}
	assets, aerr := e.Store.ListAssetsByEngagement(ctx, action.EngagementID)
	if aerr != nil {
		return nil, fmt.Errorf("%w: cloud topology unavailable", cloudbroker.ErrCloudScopeDenied)
	}
	if verr := cloudbroker.ValidateTargets(rules, assets, []cloudbroker.MaterializeTarget{{
		Provider: cmd.Provider, Account: scope.AccountID, Region: region, Endpoint: scope.Endpoint,
	}}); verr != nil {
		return nil, verr
	}
	client, cerr := e.providerClient()
	if cerr != nil {
		return nil, cerr
	}
	resources, err := client.ListByTag(ctx, ProviderQuery{
		EngagementID: action.EngagementID,
		Provider:     cmd.Provider,
		Account:      scope.AccountID,
		Region:       region,
		Endpoint:     scope.Endpoint,
	}, engagementTagKey, action.EngagementID)
	if err != nil {
		return nil, err
	}
	if len(resources) > cleanupMaxList {
		return nil, fmt.Errorf("cloud cleanup list exceeds %d resources", cleanupMaxList)
	}
	redactor := e.redactor()
	out := make([]domain.CloudResource, 0, len(resources))
	now := e.now()
	for _, res := range resources {
		if res.Provider != "" && res.Provider != cmd.Provider {
			return nil, fmt.Errorf("cloud cleanup resource %q provider out of scope", redactor.RedactString(res.ID))
		}
		if res.Account != "" && res.Account != scope.AccountID {
			return nil, fmt.Errorf("cloud cleanup resource %q account out of scope", redactor.RedactString(res.ID))
		}
		if res.Tags[engagementTagKey] != action.EngagementID {
			continue
		}
		id := res.ID
		if id == "" {
			id = res.ARN
		}
		if id == "" {
			continue
		}
		tags := map[string]any{}
		for k, v := range res.Tags {
			tags[k] = redactor.RedactString(v)
		}
		tags[engagementTagKey] = action.EngagementID
		tagsJSON, _ := json.Marshal(tags)
		out = append(out, domain.CloudResource{
			ID: uuid.NewString(), EngagementID: action.EngagementID, RunID: action.RunID,
			Provider: cmd.Provider, Account: scope.AccountID, Region: region,
			ResourceID: redactor.RedactString(id), ARN: redactor.RedactString(res.ARN),
			Kind: redactor.RedactString(res.Type), Name: redactor.RedactString(res.Name),
			TagsJSON: string(tagsJSON), Status: domain.CloudResourceStatusOrphaned,
			FirstSeen: now, LastSeen: now, CreatedAt: now, UpdatedAt: now,
		})
	}
	return out, nil
}

var _ = cleanupCommand{}
