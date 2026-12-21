package cloudbroker

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
)

const (
	leaseDir        = "/run/pwnix-cloud"
	credentialsPath = leaseDir + "/credentials"
	configPath      = leaseDir + "/config"
	gcpJSONPath     = leaseDir + "/gcp.json"
	leaseFileMode   = int64(0o400)
)

// ResolveInput requests runtime credential material. Callers MUST invoke
// ResolveLease only after the single-use approval has been verified and
// consumed; the broker records a cloud_credential_uses row for every resolve.
type ResolveInput struct {
	EngagementID     string
	CloudAccountID   string
	CredentialID     string
	RunID            string
	ToolInvocationID string
	Purpose          string
	Provider         domain.CloudProvider
	Region           string
	Endpoint         string
	// Write requests materialization for a mutating cloud action. Read-only
	// vault scopes fail closed before decryption or secret_uses recording.
	Write bool
}

// SecretFile is one ephemeral runtime credential/config file to be injected
// into a cloud tool container under /run/pwnix-cloud with mode 0400 and the
// unprivileged 65532:65532 owner used by post-start archive uploads.
type SecretFile struct {
	Path string `json:"path"`
	Data []byte `json:"-"`
	Mode int64  `json:"mode"`
	UID  int    `json:"-"`
	GID  int    `json:"-"`
}

// Lease is the decrypted, runtime-only cloud credential material returned to
// the executor. It is never persisted and must be redacted from logs/errors.
type Lease struct {
	AccountID         string               `json:"account_id"`
	ProviderAccountID string               `json:"provider_account_id,omitempty"`
	Provider          domain.CloudProvider `json:"provider"`
	Endpoint          string               `json:"endpoint"`
	Region            string               `json:"region"`
	Regions           []string             `json:"regions"`
	CredentialID      string               `json:"credential_id"`
	CredentialType    string               `json:"credential_type"`
	SecretFiles       []SecretFile         `json:"-"`
	Env               map[string]string    `json:"env"`
	RedactTokens      []string             `json:"-"`
	ExpiresAt         time.Time            `json:"expires_at"`
}

// Expired reports whether the lease is nil or at/after its expiry time.
func (l *Lease) Expired(now time.Time) bool {
	return l == nil || !now.Before(l.ExpiresAt)
}

// ValidateLease rejects nil/expired leases at the broker's current clock.
func (b *Broker) ValidateLease(lease *Lease) error {
	if lease == nil || lease.Expired(b.now()) {
		return ErrLeaseExpired
	}
	return nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func zeroSecretFiles(files []SecretFile) {
	for i := range files {
		zeroBytes(files[i].Data)
	}
}

func uniqueNonEmpty(values ...string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func buildLeaseMaterial(provider domain.CloudProvider, credentialType string, values map[string]string, region, endpoint string) ([]SecretFile, map[string]string, []string, error) {
	files := []SecretFile{}
	env := map[string]string{}
	redact := []string{}
	mode := leaseFileMode

	addFile := func(path string, data []byte) {
		files = append(files, SecretFile{Path: path, Data: data, Mode: mode, UID: 65532, GID: 65532})
	}

	config := map[string]string{
		"provider": string(provider),
		"region":   region,
		"endpoint": endpoint,
	}

	switch provider {
	case domain.CloudProviderAWS:
		var creds strings.Builder
		creds.WriteString("[pwnix-cloud]\n")
		switch credentialType {
		case CredentialTypeAWSAccessKey, CredentialTypeAWSSessionToken:
			accessKeyID := values["access_key_id"]
			secretKey := values["secret_access_key"]
			if accessKeyID == "" || secretKey == "" {
				return nil, nil, nil, fmt.Errorf("cloud credential material is incomplete")
			}
			fmt.Fprintf(&creds, "aws_access_key_id = %s\n", accessKeyID)
			fmt.Fprintf(&creds, "aws_secret_access_key = %s\n", secretKey)
			if token := values["session_token"]; token != "" {
				fmt.Fprintf(&creds, "aws_session_token = %s\n", token)
			}
			redact = append(redact, accessKeyID, secretKey, values["session_token"])
		case CredentialTypeAWSRoleARN:
			roleARN := values["role_arn"]
			if roleARN == "" {
				return nil, nil, nil, fmt.Errorf("cloud credential material is incomplete")
			}
			fmt.Fprintf(&creds, "role_arn = %s\n", roleARN)
			if externalID := values["external_id"]; externalID != "" {
				fmt.Fprintf(&creds, "external_id = %s\n", externalID)
			}
			redact = append(redact, roleARN, values["external_id"])
		default:
			return nil, nil, nil, fmt.Errorf("cloud credential type is not supported")
		}
		fmt.Fprintf(&creds, "region = %s\n", region)
		addFile(credentialsPath, []byte(creds.String()))

		var cfg strings.Builder
		cfg.WriteString("[profile pwnix-cloud]\n")
		fmt.Fprintf(&cfg, "region = %s\n", region)
		cfg.WriteString("output = json\n")
		addFile(configPath, []byte(cfg.String()))

		env["AWS_SHARED_CREDENTIALS_FILE"] = credentialsPath
		env["AWS_CONFIG_FILE"] = configPath
		env["AWS_PROFILE"] = "pwnix-cloud"
		env["AWS_EC2_METADATA_DISABLED"] = "true"

	case domain.CloudProviderAzure:
		creds := map[string]string{}
		for _, key := range []string{"tenant_id", "client_id"} {
			if values[key] == "" {
				return nil, nil, nil, fmt.Errorf("cloud credential material is incomplete")
			}
			creds[key] = values[key]
		}
		switch credentialType {
		case CredentialTypeAzureClientSecret:
			if values["client_secret"] == "" {
				return nil, nil, nil, fmt.Errorf("cloud credential material is incomplete")
			}
			creds["client_secret"] = values["client_secret"]
			redact = append(redact, values["client_secret"])
		case CredentialTypeAzureFederatedToken:
			if values["federated_token"] == "" {
				return nil, nil, nil, fmt.Errorf("cloud credential material is incomplete")
			}
			creds["federated_token"] = values["federated_token"]
			redact = append(redact, values["federated_token"])
		default:
			return nil, nil, nil, fmt.Errorf("cloud credential type is not supported")
		}
		credBytes, err := json.Marshal(creds)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("cloud credential material is invalid")
		}
		addFile(credentialsPath, credBytes)
		cfgBytes, err := json.Marshal(config)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("cloud credential material is invalid")
		}
		addFile(configPath, cfgBytes)
		env["AZURE_CONFIG_DIR"] = leaseDir

	case domain.CloudProviderGCP:
		if credentialType != CredentialTypeGCPServiceAccount {
			return nil, nil, nil, fmt.Errorf("cloud credential type is not supported")
		}
		if values["type"] != "service_account" || values["project_id"] == "" || values["private_key"] == "" {
			return nil, nil, nil, fmt.Errorf("cloud credential material is incomplete")
		}
		gcpBytes, err := json.Marshal(values)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("cloud credential material is invalid")
		}
		addFile(gcpJSONPath, gcpBytes)
		config["project_id"] = values["project_id"]
		cfgBytes, err := json.Marshal(config)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("cloud credential material is invalid")
		}
		addFile(configPath, cfgBytes)
		env["GOOGLE_APPLICATION_CREDENTIALS"] = gcpJSONPath
		env["GOOGLE_CLOUD_PROJECT"] = values["project_id"]
		redact = append(redact, values["private_key"], values["private_key_id"])

	default:
		return nil, nil, nil, fmt.Errorf("unknown cloud provider")
	}

	return files, env, uniqueNonEmpty(redact...), nil
}

// ResolveLease re-validates the full scope, decrypts the credential via the
// backend's Sealer, records exactly one cloud_credential_uses row with
// used_at=Now(), and returns a short-lived runtime Lease.
func (b *Broker) ResolveLease(ctx context.Context, input ResolveInput) (*Lease, error) {
	if b == nil || b.Store == nil {
		return nil, fmt.Errorf("%w: cloud broker store is not configured", ErrCredentialUnavailable)
	}
	if b.vaultMode() {
		return b.resolveVaultLease(ctx, input)
	}
	if err := validateOptionalText("run_id", input.RunID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	if err := validateOptionalText("tool_invocation_id", input.ToolInvocationID, maxIDFieldLen); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrScopePreviewInvalid, err)
	}
	scope, err := resolveScope(ctx, b, scopeRequest{
		engagementID:    input.EngagementID,
		cloudAccountID:  input.CloudAccountID,
		credentialID:    input.CredentialID,
		provider:        input.Provider,
		requestedRegion: input.Region,
		purpose:         input.Purpose,
		endpoint:        input.Endpoint,
		requireActive:   true,
		write:           input.Write,
	})
	if err != nil {
		return nil, err
	}
	now := b.now()
	ttl, err := leaseTTL(*scope.settings)
	if err != nil {
		return nil, fmt.Errorf("%w: cloud credential TTL is invalid", ErrScopePreviewInvalid)
	}
	backend, err := b.credentialBackend()
	if err != nil {
		return nil, fmt.Errorf("%w: credential backend unavailable", ErrCredentialUnavailable)
	}
	plaintext, err := backend.DecryptCredential(ctx, input.EngagementID, input.CredentialID)
	if err != nil || len(plaintext) == 0 {
		return nil, fmt.Errorf("%w: credential decryption failed", ErrCredentialUnavailable)
	}
	values, err := parseCredentialSecret(scope.account.Provider, scope.meta.CredentialType, plaintext)
	zeroBytes(plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: credential material is invalid", ErrCredentialUnavailable)
	}
	files, env, redactTokens, err := buildLeaseMaterial(
		scope.account.Provider, scope.meta.CredentialType, values,
		scope.preview.Region, scope.preview.Endpoint,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: credential material is invalid", ErrCredentialUnavailable)
	}

	use := domain.CloudCredentialUse{
		ID:               uuid.NewString(),
		CredentialID:     input.CredentialID,
		EngagementID:     input.EngagementID,
		CloudAccountID:   input.CloudAccountID,
		RunID:            input.RunID,
		ToolInvocationID: input.ToolInvocationID,
		Purpose:          input.Purpose,
		UsedAt:           now,
	}
	if err := backend.RecordUse(ctx, use); err != nil {
		zeroSecretFiles(files)
		return nil, fmt.Errorf("%w: credential use recording failed", ErrCredentialUnavailable)
	}

	lease := &Lease{
		AccountID:         scope.account.ID,
		ProviderAccountID: scope.account.AccountID,
		Provider:          scope.account.Provider,
		Endpoint:          scope.preview.Endpoint,
		Region:            scope.preview.Region,
		Regions:           append([]string(nil), scope.preview.Regions...),
		CredentialID:      input.CredentialID,
		CredentialType:    scope.meta.CredentialType,
		SecretFiles:       files,
		Env:               env,
		RedactTokens:      redactTokens,
		ExpiresAt:         now.Add(ttl),
	}
	return lease, nil
}
