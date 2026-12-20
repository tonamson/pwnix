package domain

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

const (
	maxCleanupSpecBytes     = 16 * 1024
	maxLimitsBytes          = 4 * 1024
	maxActionInputBytes     = 64 * 1024
	maxMetadataBytes        = 16 * 1024
	maxEndpointAllowlistLen = 16 * 1024
	maxMetadataStringLen    = 1024
	maxMetadataDepth        = 4
	maxEndpointHosts        = 64
	maxEndpointHostLen      = 253
	minCloudTTLSeconds      = 30
	maxCloudTTLSeconds      = 3600
	minCleanupTimeout       = 1
	maxCleanupTimeout       = 3600
	minLabTTLSeconds        = 60
	maxLabTTLSeconds        = 7200
)

type CloudProvider string

const (
	CloudProviderAWS   CloudProvider = "aws"
	CloudProviderAzure CloudProvider = "azure"
	CloudProviderGCP   CloudProvider = "gcp"
)

func (p CloudProvider) Valid() bool {
	switch p {
	case CloudProviderAWS, CloudProviderAzure, CloudProviderGCP:
		return true
	}
	return false
}

func ValidCloudProvider(p string) bool { return CloudProvider(p).Valid() }

type CloudCredentialStatus string

const (
	CloudCredentialStatusActive  CloudCredentialStatus = "active"
	CloudCredentialStatusRevoked CloudCredentialStatus = "revoked"
)

func (s CloudCredentialStatus) Valid() bool {
	switch s {
	case CloudCredentialStatusActive, CloudCredentialStatusRevoked:
		return true
	}
	return false
}

type CloudAccount struct {
	ID           string            `json:"id"`
	EngagementID string            `json:"engagement_id"`
	Provider     CloudProvider     `json:"provider"`
	AccountID    string            `json:"account_id"`
	DisplayName  string            `json:"display_name"`
	Regions      []string          `json:"regions"`
	Labels       map[string]string `json:"labels"`
	Enabled      bool              `json:"enabled"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

// CloudCredential stores only ciphertext in SecretEncrypted. The JSON tag
// omits the encrypted blob so accidental JSON serialization never exposes it.
type CloudCredential struct {
	ID              string                `json:"id"`
	EngagementID    string                `json:"engagement_id"`
	CloudAccountID  string                `json:"cloud_account_id"`
	Provider        CloudProvider         `json:"provider"`
	Label           string                `json:"label"`
	CredentialType  string                `json:"credential_type"`
	SecretEncrypted []byte                `json:"-"`
	MetadataJSON    json.RawMessage       `json:"metadata_json,omitempty"`
	Status          CloudCredentialStatus `json:"status"`
	CreatedAt       time.Time             `json:"created_at"`
	UpdatedAt       time.Time             `json:"updated_at"`
	RevokedAt       time.Time             `json:"revoked_at,omitempty"`
}

type CloudCredentialUse struct {
	ID               string    `json:"id"`
	CredentialID     string    `json:"credential_id"`
	EngagementID     string    `json:"engagement_id"`
	CloudAccountID   string    `json:"cloud_account_id"`
	RunID            string    `json:"run_id"`
	ToolInvocationID string    `json:"tool_invocation_id"`
	Purpose          string    `json:"purpose"`
	UsedAt           time.Time `json:"used_at"`
}

type CloudRatePolicy struct {
	RequestsPerMinute int `json:"requests_per_minute"`
	Burst             int `json:"burst"`
	MaxConcurrent     int `json:"max_concurrent"`
}

func DefaultCloudRatePolicy() CloudRatePolicy {
	return CloudRatePolicy{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 2}
}

func (p CloudRatePolicy) IsZero() bool {
	return p.RequestsPerMinute == 0 && p.Burst == 0 && p.MaxConcurrent == 0
}

func (p CloudRatePolicy) Validate() error {
	if p.RequestsPerMinute < 1 || p.RequestsPerMinute > 600 {
		return fmt.Errorf("requests_per_minute must be between 1 and 600; got %d", p.RequestsPerMinute)
	}
	if p.Burst < 1 || p.Burst > 100 {
		return fmt.Errorf("burst must be between 1 and 100; got %d", p.Burst)
	}
	if p.MaxConcurrent < 1 || p.MaxConcurrent > 16 {
		return fmt.Errorf("max_concurrent must be between 1 and 16; got %d", p.MaxConcurrent)
	}
	return nil
}

func CloudRatePolicyFromJSON(raw []byte) (CloudRatePolicy, error) {
	var out CloudRatePolicy
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return out, fmt.Errorf("cloud rate policy JSON is empty")
	}
	if len(trimmed) > maxLimitsBytes {
		return out, fmt.Errorf("cloud rate policy JSON exceeds %d bytes", maxLimitsBytes)
	}
	value, err := decodeStrictJSONValue(trimmed)
	if err != nil {
		return out, fmt.Errorf("cloud rate policy JSON: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return out, fmt.Errorf("cloud rate policy must be a JSON object")
	}
	allowed := map[string]bool{"requests_per_minute": true, "burst": true, "max_concurrent": true}
	for key := range obj {
		if !allowed[key] {
			return out, fmt.Errorf("cloud rate policy has unknown key %q", key)
		}
	}
	for key := range allowed {
		if _, ok := obj[key]; !ok {
			return out, fmt.Errorf("cloud rate policy missing required key %q", key)
		}
	}
	if out.RequestsPerMinute, err = jsonInt(obj["requests_per_minute"]); err != nil {
		return CloudRatePolicy{}, fmt.Errorf("requests_per_minute: %w", err)
	}
	if out.Burst, err = jsonInt(obj["burst"]); err != nil {
		return CloudRatePolicy{}, fmt.Errorf("burst: %w", err)
	}
	if out.MaxConcurrent, err = jsonInt(obj["max_concurrent"]); err != nil {
		return CloudRatePolicy{}, fmt.Errorf("max_concurrent: %w", err)
	}
	if err := out.Validate(); err != nil {
		return CloudRatePolicy{}, err
	}
	return out, nil
}

func ValidateCredentialTTLSeconds(ttl int) error {
	if ttl < minCloudTTLSeconds || ttl > maxCloudTTLSeconds {
		return fmt.Errorf("credential_ttl_seconds must be between %d and %d; got %d", minCloudTTLSeconds, maxCloudTTLSeconds, ttl)
	}
	return nil
}

type CloudSettings struct {
	EndpointAllowlistJSON     json.RawMessage `json:"endpoint_allowlist_json"`
	LabCloudEnabled           bool            `json:"lab_cloud_enabled"`
	AllowInsecureLabEndpoints bool            `json:"allow_insecure_lab_endpoints"`
	CredentialTTLSeconds      int             `json:"credential_ttl_seconds"`
	RateLimit                 CloudRatePolicy `json:"rate_limit"`
	UpdatedAt                 time.Time       `json:"updated_at"`
}

func DefaultCloudSettings() CloudSettings {
	return CloudSettings{
		EndpointAllowlistJSON: json.RawMessage(`{}`),
		CredentialTTLSeconds:  300,
		RateLimit:             DefaultCloudRatePolicy(),
	}
}

type LabProfile string

const (
	LabProfileCloud    LabProfile = "lab-cloud"
	LabProfileIsolated LabProfile = "lab-isolated"
	LabProfileWindows  LabProfile = "lab-windows"
	// LabProfileGameIAP is the V4 game/IAP fixture lab profile used by the
	// lab-only iap_server_replay tool and the lab-v4-iap compose profile.
	LabProfileGameIAP LabProfile = "lab-game-iap"
)

func (p LabProfile) Valid() bool {
	switch p {
	case LabProfileCloud, LabProfileIsolated, LabProfileWindows, LabProfileGameIAP:
		return true
	}
	return false
}

func ValidLabProfile(raw string) bool { return LabProfile(raw).Valid() }

func ValidateLabProfiles(profiles []string) error {
	seen := make(map[string]bool, len(profiles))
	for _, profile := range profiles {
		if !ValidLabProfile(profile) {
			return fmt.Errorf("unknown lab profile %q", profile)
		}
		if seen[profile] {
			return fmt.Errorf("duplicate lab profile %q", profile)
		}
		seen[profile] = true
	}
	return nil
}

func LabProfilesFromJSON(raw []byte) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("lab profiles JSON is empty")
	}
	if len(trimmed) > maxCleanupSpecBytes {
		return nil, fmt.Errorf("lab profiles JSON exceeds %d bytes", maxCleanupSpecBytes)
	}
	value, err := decodeStrictJSONValue(trimmed)
	if err != nil {
		return nil, fmt.Errorf("lab profiles JSON: %w", err)
	}
	arr, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("lab profiles must be a JSON array")
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("lab profiles must contain only strings")
		}
		out = append(out, s)
	}
	if err := ValidateLabProfiles(out); err != nil {
		return nil, err
	}
	return out, nil
}

type LabSettings struct {
	AllowedLabProfiles []string  `json:"allowed_lab_profiles"`
	EnabledServices    []string  `json:"enabled_services"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type LabServiceStatus string

const (
	LabServiceStatusCreating LabServiceStatus = "creating"
	LabServiceStatusRunning  LabServiceStatus = "running"
	LabServiceStatusStopping LabServiceStatus = "stopping"
	LabServiceStatusStopped  LabServiceStatus = "stopped"
	LabServiceStatusFailed   LabServiceStatus = "failed"
	LabServiceStatusCleaned  LabServiceStatus = "cleaned"
)

func (s LabServiceStatus) Valid() bool {
	switch s {
	case LabServiceStatusCreating, LabServiceStatusRunning, LabServiceStatusStopping,
		LabServiceStatusStopped, LabServiceStatusFailed, LabServiceStatusCleaned:
		return true
	}
	return false
}

type LabServiceHealth string

const (
	LabServiceHealthUnknown   LabServiceHealth = "unknown"
	LabServiceHealthHealthy   LabServiceHealth = "healthy"
	LabServiceHealthUnhealthy LabServiceHealth = "unhealthy"
)

func (h LabServiceHealth) Valid() bool {
	switch h {
	case LabServiceHealthUnknown, LabServiceHealthHealthy, LabServiceHealthUnhealthy:
		return true
	}
	return false
}

type LabServiceCleanupState string

const (
	LabServiceCleanupStateNone      LabServiceCleanupState = "none"
	LabServiceCleanupStateRequested LabServiceCleanupState = "requested"
	LabServiceCleanupStateDone      LabServiceCleanupState = "done"
	LabServiceCleanupStateFailed    LabServiceCleanupState = "failed"
)

func (c LabServiceCleanupState) Valid() bool {
	switch c {
	case LabServiceCleanupStateNone, LabServiceCleanupStateRequested, LabServiceCleanupStateDone, LabServiceCleanupStateFailed:
		return true
	}
	return false
}

type LabService struct {
	ID              string                 `json:"id"`
	EngagementID    string                 `json:"engagement_id"`
	RunID           string                 `json:"run_id"`
	NodeID          string                 `json:"node_id"`
	ServiceName     string                 `json:"service_name"`
	ImageRef        string                 `json:"image_ref"`
	Status          LabServiceStatus       `json:"status"`
	Health          LabServiceHealth       `json:"health"`
	CleanupState    LabServiceCleanupState `json:"cleanup_state"`
	LastError       string                 `json:"last_error"`
	LabProfile      LabProfile             `json:"lab_profile"`
	NetworkName     string                 `json:"network_name"`
	ContainerID     string                 `json:"container_id"`
	ApprovalID      string                 `json:"approval_id"`
	LimitsJSON      json.RawMessage        `json:"limits_json"`
	CleanupSpecJSON json.RawMessage        `json:"cleanup_spec_json"`
	MetadataJSON    json.RawMessage        `json:"metadata_json"`
	ExpiresAt       time.Time              `json:"expires_at"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
	StoppedAt       time.Time              `json:"stopped_at"`
}

type LabServiceActionStatus string

const (
	LabServiceActionStatusPending LabServiceActionStatus = "pending"
	LabServiceActionStatusRunning LabServiceActionStatus = "running"
	LabServiceActionStatusDone    LabServiceActionStatus = "done"
	LabServiceActionStatusFailed  LabServiceActionStatus = "failed"
	LabServiceActionStatusDenied  LabServiceActionStatus = "denied"
)

func (s LabServiceActionStatus) Valid() bool {
	switch s {
	case LabServiceActionStatusPending, LabServiceActionStatusRunning,
		LabServiceActionStatusDone, LabServiceActionStatusFailed, LabServiceActionStatusDenied:
		return true
	}
	return false
}

type LabServiceAction struct {
	ID               string                 `json:"id"`
	ServiceID        string                 `json:"service_id"`
	EngagementID     string                 `json:"engagement_id"`
	RunID            string                 `json:"run_id"`
	NodeID           string                 `json:"node_id"`
	Action           string                 `json:"action"`
	InputJSON        json.RawMessage        `json:"input_json"`
	Status           LabServiceActionStatus `json:"status"`
	ApprovalID       string                 `json:"approval_id"`
	OutputArtifactID string                 `json:"output_artifact_id"`
	Error            string                 `json:"error"`
	CreatedAt        time.Time              `json:"created_at"`
	EndedAt          time.Time              `json:"ended_at"`
}

type LabAvailabilityKind string

const (
	LabAvailabilityKindRunner LabAvailabilityKind = "runner"
	LabAvailabilityKindImage  LabAvailabilityKind = "image"
)

func (k LabAvailabilityKind) Valid() bool {
	switch k {
	case LabAvailabilityKindRunner, LabAvailabilityKindImage:
		return true
	}
	return false
}

type LabAvailability struct {
	ID        string              `json:"id"`
	Kind      LabAvailabilityKind `json:"kind"`
	Name      string              `json:"name"`
	Available bool                `json:"available"`
	Reason    string              `json:"reason"`
	UpdatedAt time.Time           `json:"updated_at"`
}

// ValidateCleanupSpecJSON validates lab cleanup specifications: a strict JSON
// object <=16KiB with only the allowlisted keys and bounded values.
func ValidateCleanupSpecJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("cleanup_spec_json is empty")
	}
	if len(trimmed) > maxCleanupSpecBytes {
		return fmt.Errorf("cleanup_spec_json exceeds %d bytes", maxCleanupSpecBytes)
	}
	value, err := decodeStrictJSONValue(trimmed)
	if err != nil {
		return fmt.Errorf("cleanup_spec_json: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("cleanup_spec_json must be a JSON object")
	}
	allowed := map[string]bool{
		"containers": true, "volumes": true, "networks": true,
		"labels": true, "timeout_seconds": true,
	}
	for key := range obj {
		if !allowed[key] {
			return fmt.Errorf("cleanup_spec_json has unknown key %q", key)
		}
	}
	for _, key := range []string{"containers", "volumes", "networks"} {
		v, exists := obj[key]
		if !exists {
			continue
		}
		if err := validateBoundedStringArray(v, key, 64, 256); err != nil {
			return err
		}
	}
	if v, exists := obj["labels"]; exists {
		labels, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("cleanup_spec_json.labels must be an object")
		}
		if len(labels) > 64 {
			return fmt.Errorf("cleanup_spec_json.labels exceeds 64 entries")
		}
		for key, val := range labels {
			if key == "" || len(key) > 128 || hasControlOrInvalidKey(key) {
				return fmt.Errorf("cleanup_spec_json.labels has invalid key")
			}
			s, ok := val.(string)
			if !ok {
				return fmt.Errorf("cleanup_spec_json.labels[%q] must be a string", key)
			}
			if len(s) > 256 || hasControlChars(s) {
				return fmt.Errorf("cleanup_spec_json.labels[%q] exceeds bounds or contains control characters", key)
			}
		}
	}
	if v, exists := obj["timeout_seconds"]; exists {
		n, err := jsonInt(v)
		if err != nil {
			return fmt.Errorf("cleanup_spec_json.timeout_seconds: %w", err)
		}
		if n < minCleanupTimeout || n > maxCleanupTimeout {
			return fmt.Errorf("cleanup_spec_json.timeout_seconds must be between %d and %d", minCleanupTimeout, maxCleanupTimeout)
		}
	}
	return nil
}

// ValidateLimitsJSON validates lab service resource/limit JSON: a strict JSON
// object <=4KiB with bounded numeric fields and no unknown keys.
func ValidateLimitsJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("limits_json is empty")
	}
	if len(trimmed) > maxLimitsBytes {
		return fmt.Errorf("limits_json exceeds %d bytes", maxLimitsBytes)
	}
	value, err := decodeStrictJSONValue(trimmed)
	if err != nil {
		return fmt.Errorf("limits_json: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("limits_json must be a JSON object")
	}
	allowed := map[string]bool{
		"memory_bytes": true, "nano_cpus": true, "pids_limit": true,
		"ttl_seconds": true, "timeout_seconds": true,
	}
	for key := range obj {
		if !allowed[key] {
			return fmt.Errorf("limits_json has unknown key %q", key)
		}
	}
	if v, exists := obj["memory_bytes"]; exists {
		n, err := jsonInt64(v)
		if err != nil {
			return fmt.Errorf("limits_json.memory_bytes: %w", err)
		}
		if n < 64*1024*1024 || n > 4*1024*1024*1024 {
			return fmt.Errorf("limits_json.memory_bytes must be between 64MiB and 4GiB")
		}
	}
	if v, exists := obj["nano_cpus"]; exists {
		num, ok := v.(json.Number)
		if !ok {
			return fmt.Errorf("limits_json.nano_cpus must be a number")
		}
		f, err := strconv.ParseFloat(num.String(), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("limits_json.nano_cpus must be a finite number")
		}
		if f < 0.05 || f > 2.0 {
			return fmt.Errorf("limits_json.nano_cpus must be between 0.05 and 2.0")
		}
	}
	if v, exists := obj["pids_limit"]; exists {
		n, err := jsonInt(v)
		if err != nil {
			return fmt.Errorf("limits_json.pids_limit: %w", err)
		}
		if n < 32 || n > 2048 {
			return fmt.Errorf("limits_json.pids_limit must be between 32 and 2048")
		}
	}
	if v, exists := obj["ttl_seconds"]; exists {
		n, err := jsonInt(v)
		if err != nil {
			return fmt.Errorf("limits_json.ttl_seconds: %w", err)
		}
		if n < minLabTTLSeconds || n > maxLabTTLSeconds {
			return fmt.Errorf("limits_json.ttl_seconds must be between %d and %d", minLabTTLSeconds, maxLabTTLSeconds)
		}
	}
	if v, exists := obj["timeout_seconds"]; exists {
		n, err := jsonInt(v)
		if err != nil {
			return fmt.Errorf("limits_json.timeout_seconds: %w", err)
		}
		if n < minCleanupTimeout || n > maxCleanupTimeout {
			return fmt.Errorf("limits_json.timeout_seconds must be between %d and %d", minCleanupTimeout, maxCleanupTimeout)
		}
	}
	return nil
}

// ValidateMetadataJSON rejects plaintext-secret-like metadata. It enforces a
// strict JSON object <=16KiB, depth <=4, strings <=1024 chars, and rejects
// secret-like keys/values.
func ValidateMetadataJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("metadata_json is empty")
	}
	if len(trimmed) > maxMetadataBytes {
		return fmt.Errorf("metadata_json exceeds %d bytes", maxMetadataBytes)
	}
	value, err := decodeStrictJSONValue(trimmed)
	if err != nil {
		return fmt.Errorf("metadata_json: %w", err)
	}
	if _, ok := value.(map[string]any); !ok {
		return fmt.Errorf("metadata_json must be a JSON object")
	}
	return validateMetadataValue(value, 1)
}

func validateMetadataValue(value any, depth int) error {
	switch v := value.(type) {
	case map[string]any:
		if depth > maxMetadataDepth {
			return fmt.Errorf("metadata_json depth exceeds %d", maxMetadataDepth)
		}
		for key, val := range v {
			if key == "" || hasControlOrInvalidKey(key) {
				return fmt.Errorf("metadata_json contains invalid key")
			}
			if utf8.RuneCountInString(key) > maxMetadataStringLen {
				return fmt.Errorf("metadata_json key exceeds %d characters", maxMetadataStringLen)
			}
			if containsSecretPattern(key) {
				return fmt.Errorf("metadata_json key rejects secret-like material")
			}
			if err := validateMetadataValue(val, depth+1); err != nil {
				return err
			}
		}
	case []any:
		if depth > maxMetadataDepth {
			return fmt.Errorf("metadata_json depth exceeds %d", maxMetadataDepth)
		}
		for _, item := range v {
			if err := validateMetadataValue(item, depth+1); err != nil {
				return err
			}
		}
	case string:
		if utf8.RuneCountInString(v) > maxMetadataStringLen {
			return fmt.Errorf("metadata_json string exceeds %d characters", maxMetadataStringLen)
		}
		if hasControlChars(v) {
			return fmt.Errorf("metadata_json string contains control characters")
		}
		if containsSecretPattern(v) {
			return fmt.Errorf("metadata_json value rejects secret-like material")
		}
	case json.Number:
		if _, err := strconv.ParseFloat(v.String(), 64); err != nil {
			return fmt.Errorf("metadata_json number is invalid")
		}
	case bool, nil:
	default:
		return fmt.Errorf("metadata_json contains unsupported value")
	}
	return nil
}

// ValidateActionInputJSONSyntax checks action input JSON without a schema:
// strict JSON object <=64KiB with no control characters or traversal segments.
func ValidateActionInputJSONSyntax(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("action input JSON is empty")
	}
	if len(trimmed) > maxActionInputBytes {
		return fmt.Errorf("action input exceeds %d bytes", maxActionInputBytes)
	}
	value, err := decodeStrictJSONValue(trimmed)
	if err != nil {
		return fmt.Errorf("action input JSON: %w", err)
	}
	if _, ok := value.(map[string]any); !ok {
		return fmt.Errorf("action input must be a JSON object")
	}
	if err := validateActionInputSafety(value); err != nil {
		return err
	}
	return nil
}

// ValidateActionInputJSON validates raw action input against the descriptor
// action's InputSchema using strict JSON schema validation, in addition to
// size, control-character, traversal, and unknown-key rejection.
func ValidateActionInputJSON(actionSchema []byte, raw []byte) error {
	schemaTrimmed := bytes.TrimSpace(actionSchema)
	if len(schemaTrimmed) == 0 {
		return fmt.Errorf("action input schema is required")
	}
	schemaValue, err := decodeStrictJSONValue(schemaTrimmed)
	if err != nil {
		return fmt.Errorf("action input schema: %w", err)
	}
	schemaObj, ok := schemaValue.(map[string]any)
	if !ok {
		return fmt.Errorf("action input schema must be a JSON object")
	}
	if typ, _ := schemaObj["type"].(string); typ != "object" {
		return fmt.Errorf("action input schema top-level type must be object")
	}
	if addl, ok := schemaObj["additionalProperties"].(bool); !ok || addl {
		return fmt.Errorf("action input schema must set additionalProperties:false")
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat = true
	if err := compiler.AddResource("action-input.schema.json", bytes.NewReader(schemaTrimmed)); err != nil {
		return fmt.Errorf("action input schema: %w", err)
	}
	schema, err := compiler.Compile("action-input.schema.json")
	if err != nil {
		return fmt.Errorf("action input schema does not compile: %w", err)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("action input JSON is empty")
	}
	if len(trimmed) > maxActionInputBytes {
		return fmt.Errorf("action input exceeds %d bytes", maxActionInputBytes)
	}
	value, err := decodeStrictJSONValue(trimmed)
	if err != nil {
		return fmt.Errorf("action input JSON: %w", err)
	}
	if _, ok := value.(map[string]any); !ok {
		return fmt.Errorf("action input must be a JSON object")
	}
	if err := validateActionInputSafety(value); err != nil {
		return err
	}
	if err := schema.Validate(value); err != nil {
		return fmt.Errorf("action input schema validation failed: %w", err)
	}
	return nil
}

// ValidateEndpointAllowlistJSON validates the cloud endpoint allowlist JSON
// object (provider -> []host).
func ValidateEndpointAllowlistJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("endpoint_allowlist_json is empty")
	}
	if len(trimmed) > maxEndpointAllowlistLen {
		return fmt.Errorf("endpoint_allowlist_json exceeds %d bytes", maxEndpointAllowlistLen)
	}
	value, err := decodeStrictJSONValue(trimmed)
	if err != nil {
		return fmt.Errorf("endpoint_allowlist_json: %w", err)
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("endpoint_allowlist_json must be a JSON object")
	}
	for provider, hostsRaw := range obj {
		if !ValidCloudProvider(provider) {
			return fmt.Errorf("endpoint_allowlist_json has unknown provider %q", provider)
		}
		hosts, ok := hostsRaw.([]any)
		if !ok {
			return fmt.Errorf("endpoint_allowlist_json[%q] must be an array of hosts", provider)
		}
		if len(hosts) > maxEndpointHosts {
			return fmt.Errorf("endpoint_allowlist_json[%q] exceeds %d hosts", provider, maxEndpointHosts)
		}
		seen := map[string]bool{}
		for _, item := range hosts {
			host, ok := item.(string)
			if !ok {
				return fmt.Errorf("endpoint_allowlist_json[%q] hosts must be strings", provider)
			}
			if host == "" || len(host) > maxEndpointHostLen || hasControlChars(host) || strings.ContainsAny(host, " \t\r\n") {
				return fmt.Errorf("endpoint_allowlist_json[%q] has invalid host", provider)
			}
			if strings.HasPrefix(host, "-") || strings.Contains(host, "..") {
				return fmt.Errorf("endpoint_allowlist_json[%q] has invalid host", provider)
			}
			if seen[host] {
				return fmt.Errorf("endpoint_allowlist_json[%q] has duplicate host", provider)
			}
			seen[host] = true
		}
	}
	return nil
}

func validateActionInputSafety(value any) error {
	switch v := value.(type) {
	case map[string]any:
		for key, val := range v {
			if key == "" || hasControlChars(key) || hasPathTraversalSegment(key) {
				return fmt.Errorf("action input key is invalid")
			}
			if err := validateActionInputSafety(val); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := validateActionInputSafety(item); err != nil {
				return err
			}
		}
	case string:
		if hasControlChars(v) {
			return fmt.Errorf("action input contains control characters")
		}
		if hasPathTraversalSegment(v) {
			return fmt.Errorf("action input contains path traversal")
		}
	case json.Number:
		if _, err := strconv.ParseFloat(v.String(), 64); err != nil {
			return fmt.Errorf("action input number is invalid")
		}
	case bool, nil:
	default:
		return fmt.Errorf("action input contains unsupported value")
	}
	return nil
}

func validateBoundedStringArray(v any, field string, maxItems, maxLen int) error {
	arr, ok := v.([]any)
	if !ok {
		return fmt.Errorf("cleanup_spec_json.%s must be an array of strings", field)
	}
	if len(arr) > maxItems {
		return fmt.Errorf("cleanup_spec_json.%s exceeds %d entries", field, maxItems)
	}
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return fmt.Errorf("cleanup_spec_json.%s must contain only strings", field)
		}
		if s == "" || len(s) > maxLen || hasControlChars(s) {
			return fmt.Errorf("cleanup_spec_json.%s contains an invalid entry", field)
		}
	}
	return nil
}

func containsSecretPattern(s string) bool {
	lower := strings.ToLower(s)
	for _, pattern := range []string{"secret", "password", "token", "private_key", "aws_secret_access_key"} {
		if strings.Contains(lower, pattern) {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func hasControlOrInvalidKey(s string) bool {
	return hasControlChars(s) || !utf8.ValidString(s)
}

func hasPathTraversalSegment(s string) bool {
	if s == ".." {
		return true
	}
	if !strings.ContainsAny(s, `/\`) {
		return false
	}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

func decodeStrictJSONValue(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(raw)))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("unexpected trailing content")
		}
		return nil, fmt.Errorf("must be a single JSON value: %w", err)
	}
	return value, nil
}

func jsonInt(v any) (int, error) {
	n, err := jsonInt64(v)
	if err != nil {
		return 0, err
	}
	if n < int64(math.MinInt32) || n > int64(math.MaxInt32) {
		return 0, fmt.Errorf("integer out of range")
	}
	return int(n), nil
}

func jsonInt64(v any) (int64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("must be an integer")
	}
	s := num.String()
	if s == "" || strings.ContainsAny(s, ".eE") {
		return 0, fmt.Errorf("must be an integer")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("integer out of range")
	}
	return n, nil
}
