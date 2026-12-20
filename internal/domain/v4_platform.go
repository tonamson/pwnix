package domain

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"pwnix/internal/platform"
)

// V4 mobile/desktop/game-IAP platform domain model. Every validator is
// fail-closed: unknown enums, invalid JSON columns, malformed hashes, missing
// authorization bindings and non-UTC timestamps are rejected before storage.

const (
	v4MaxIDLen     = 128
	v4MaxNameLen   = 255
	v4MaxTextLen   = 4096
	v4MaxReasonLen = 2048
	v4MaxJSONLen   = 256 * 1024
	v4MaxPathLen   = 1024
)

var (
	v4SHA256RefPattern    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	v4HexSHA256Pattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	v4NPMIntegrityPattern = regexp.MustCompile(`^sha512-[A-Za-z0-9+/]{86}==$`)
	v4CapabilityNameRe    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	v4ToolProfileNameRe   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	v4CurrencyPattern     = regexp.MustCompile(`^[A-Z]{3}$`)
	v4SKUPattern          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

func v4ValidateRequiredID(field, v string) error {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return fmt.Errorf("%s is required", field)
	}
	if len(trimmed) > v4MaxIDLen || trimmed != v || !utf8.ValidString(v) {
		return fmt.Errorf("%s is invalid", field)
	}
	for _, r := range v {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("%s contains invalid characters", field)
		}
	}
	return nil
}

func v4ValidateOptionalID(field, v string) error {
	if v == "" {
		return nil
	}
	return v4ValidateRequiredID(field, v)
}

func v4ValidateText(field, v string, max int, allowNewlines bool) error {
	if len(v) > max {
		return fmt.Errorf("%s exceeds %d bytes", field, max)
	}
	if !utf8.ValidString(v) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}
	for _, r := range v {
		if r == '\n' || r == '\r' || r == '\t' {
			if allowNewlines {
				continue
			}
			return fmt.Errorf("%s contains a control character", field)
		}
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func v4ValidateRequiredText(field, v string, max int, allowNewlines bool) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return v4ValidateText(field, v, max, allowNewlines)
}

func v4ValidateJSON(field, raw, kind string, required bool) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if len(trimmed) > v4MaxJSONLen {
		return fmt.Errorf("%s exceeds %d bytes", field, v4MaxJSONLen)
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return fmt.Errorf("%s is not valid JSON: %w", field, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("%s has trailing JSON data", field)
	}
	switch kind {
	case "object":
		if _, ok := value.(map[string]any); !ok {
			return fmt.Errorf("%s must be a JSON object", field)
		}
	case "array":
		if _, ok := value.([]any); !ok {
			return fmt.Errorf("%s must be a JSON array", field)
		}
	}
	return nil
}

func v4ValidateSHA256Ref(field, v string) error {
	if !v4SHA256RefPattern.MatchString(v) {
		return fmt.Errorf("%s must be sha256:<64 lowercase hex>", field)
	}
	return nil
}

func v4ValidateHexSHA256(field, v string) error {
	if !v4HexSHA256Pattern.MatchString(v) {
		return fmt.Errorf("%s must be 64 lowercase hex characters", field)
	}
	return nil
}

func v4ValidateUTC(field string, t time.Time) error {
	if t.IsZero() {
		return nil
	}
	if _, offset := t.Zone(); offset != 0 {
		return fmt.Errorf("%s must be UTC", field)
	}
	return nil
}

func v4ValidateStringList(field string, items []string, maxItems int) error {
	if len(items) > maxItems {
		return fmt.Errorf("%s exceeds %d entries", field, maxItems)
	}
	for _, item := range items {
		if err := v4ValidateRequiredText(field, item, v4MaxTextLen, false); err != nil {
			return err
		}
	}
	return nil
}

// --- Secret and target kind enums ---

type AppTargetKind string

const (
	AppTargetMobileAndroid   AppTargetKind = "mobile_android"
	AppTargetMobileIOS       AppTargetKind = "mobile_ios"
	AppTargetDesktopElectron AppTargetKind = "desktop_electron"
	AppTargetDesktopNative   AppTargetKind = "desktop_native"
	AppTargetGameIAP         AppTargetKind = "game_iap"
)

func (k AppTargetKind) Valid() bool {
	switch k {
	case AppTargetMobileAndroid, AppTargetMobileIOS, AppTargetDesktopElectron,
		AppTargetDesktopNative, AppTargetGameIAP:
		return true
	}
	return false
}

func v4ValidateTargetKind(field string, k AppTargetKind, required bool) error {
	if k == "" && !required {
		return nil
	}
	if !k.Valid() {
		return platform.Errorf(platform.CodeUnsupportedTargetKind, "%s %q is not supported", field, k)
	}
	return nil
}

type CapabilityStatus string

const (
	CapabilityAvailable    CapabilityStatus = "available"
	CapabilityUnavailable  CapabilityStatus = "unavailable"
	CapabilityLicenseGated CapabilityStatus = "license_gated"
	CapabilityUnverified   CapabilityStatus = "unverified"
	CapabilitySkipped      CapabilityStatus = "skipped"
)

func (s CapabilityStatus) Valid() bool {
	switch s {
	case CapabilityAvailable, CapabilityUnavailable, CapabilityLicenseGated,
		CapabilityUnverified, CapabilitySkipped:
		return true
	}
	return false
}

// --- REA provider and analysis ---

type REAProviderStatus string

const (
	REAProviderUnverified   REAProviderStatus = "unverified"
	REAProviderVerified     REAProviderStatus = "verified"
	REAProviderAvailable    REAProviderStatus = "available"
	REAProviderUnavailable  REAProviderStatus = "unavailable"
	REAProviderLicenseGated REAProviderStatus = "license_gated"
	REAProviderSkipped      REAProviderStatus = "skipped"
	REAProviderDisabled     REAProviderStatus = "disabled"
)

func (s REAProviderStatus) Valid() bool {
	switch s {
	case REAProviderUnverified, REAProviderVerified, REAProviderAvailable,
		REAProviderUnavailable, REAProviderLicenseGated, REAProviderSkipped,
		REAProviderDisabled:
		return true
	}
	return false
}

type REAProvider struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Kind             string            `json:"kind"`
	Version          string            `json:"version"`
	NodeVersion      string            `json:"node_version"`
	ImageRef         string            `json:"image_ref"`
	ImageDigest      string            `json:"image_digest"`
	NPMIntegrity     string            `json:"npm_integrity"`
	Status           REAProviderStatus `json:"status"`
	CapabilitiesJSON string            `json:"capabilities_json"`
	LicenseJSON      string            `json:"license_json"`
	VerifiedAt       time.Time         `json:"verified_at"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

func (p REAProvider) Validate() error {
	if err := v4ValidateRequiredID("rea provider id", p.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("rea provider name", p.Name, v4MaxNameLen, false); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("rea provider kind", p.Kind, 64, false); err != nil {
		return err
	}
	if err := v4ValidateText("rea provider version", p.Version, 128, false); err != nil {
		return err
	}
	if err := v4ValidateText("rea provider node_version", p.NodeVersion, 128, false); err != nil {
		return err
	}
	if err := v4ValidateText("rea provider image_ref", p.ImageRef, v4MaxTextLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("rea provider image_digest", p.ImageDigest, 256, false); err != nil {
		return err
	}
	if err := v4ValidateText("rea provider npm_integrity", p.NPMIntegrity, v4MaxTextLen, false); err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(p.Version), "latest") {
		return fmt.Errorf("rea provider version cannot be latest")
	}
	if strings.EqualFold(strings.TrimSpace(p.NodeVersion), "latest") {
		return fmt.Errorf("rea provider node_version cannot be latest")
	}
	imageRef := strings.TrimSpace(p.ImageRef)
	if strings.EqualFold(imageRef, "latest") || strings.HasSuffix(strings.ToLower(imageRef), ":latest") {
		return fmt.Errorf("rea provider image_ref cannot use latest")
	}
	if p.ImageDigest != "" {
		if err := v4ValidateSHA256Ref("rea provider image_digest", p.ImageDigest); err != nil {
			return err
		}
	}
	if p.NPMIntegrity != "" && !v4NPMIntegrityPattern.MatchString(p.NPMIntegrity) {
		return fmt.Errorf("rea provider npm_integrity must be a sha512 SRI value")
	}
	if !p.Status.Valid() {
		return fmt.Errorf("unknown rea provider status %q", p.Status)
	}
	if p.Status == REAProviderVerified || p.Status == REAProviderAvailable {
		for field, value := range map[string]string{
			"version":       p.Version,
			"node_version":  p.NodeVersion,
			"image_ref":     p.ImageRef,
			"image_digest":  p.ImageDigest,
			"npm_integrity": p.NPMIntegrity,
		} {
			if strings.TrimSpace(value) == "" {
				return fmt.Errorf("rea provider status %s requires %s", p.Status, field)
			}
		}
		if p.VerifiedAt.IsZero() {
			return fmt.Errorf("rea provider status %s requires verified_at", p.Status)
		}
	}
	if err := v4ValidateJSON("rea provider capabilities_json", p.CapabilitiesJSON, "array", false); err != nil {
		return err
	}
	if err := v4ValidateJSON("rea provider license_json", p.LicenseJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateUTC("rea provider verified_at", p.VerifiedAt); err != nil {
		return err
	}
	if err := v4ValidateUTC("rea provider created_at", p.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("rea provider updated_at", p.UpdatedAt)
}

type REAAnalysisStatus string

const (
	REAAnalysisQueued    REAAnalysisStatus = "queued"
	REAAnalysisRunning   REAAnalysisStatus = "running"
	REAAnalysisCompleted REAAnalysisStatus = "completed"
	REAAnalysisFailed    REAAnalysisStatus = "failed"
	REAAnalysisSkipped   REAAnalysisStatus = "skipped"
)

func (s REAAnalysisStatus) Valid() bool {
	switch s {
	case REAAnalysisQueued, REAAnalysisRunning, REAAnalysisCompleted,
		REAAnalysisFailed, REAAnalysisSkipped:
		return true
	}
	return false
}

// CanTransitionTo enforces queued -> running -> completed|failed|skipped.
// Terminal states are immutable.
func (s REAAnalysisStatus) CanTransitionTo(next REAAnalysisStatus) bool {
	if !s.Valid() || !next.Valid() || s == next {
		return false
	}
	switch s {
	case REAAnalysisQueued:
		return next == REAAnalysisRunning
	case REAAnalysisRunning:
		return next == REAAnalysisCompleted || next == REAAnalysisFailed || next == REAAnalysisSkipped
	default:
		return false
	}
}

type REAAnalysis struct {
	ID                 string            `json:"id"`
	EngagementID       string            `json:"engagement_id"`
	ArtifactID         string            `json:"artifact_id"`
	ProviderID         string            `json:"provider_id"`
	TargetKind         AppTargetKind     `json:"target_kind"`
	Status             REAAnalysisStatus `json:"status"`
	RequestJSON        string            `json:"request_json"`
	EvidenceArtifactID string            `json:"evidence_artifact_id"`
	CoverageJSON       string            `json:"coverage_json"`
	EvidenceIDs        []string          `json:"evidence_ids"`
	Limitations        []string          `json:"limitations"`
	ErrorCode          string            `json:"error_code"`
	ErrorDetail        string            `json:"error_detail"`
	StartedAt          time.Time         `json:"started_at"`
	CompletedAt        time.Time         `json:"completed_at"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

func (a REAAnalysis) Validate() error {
	if err := v4ValidateRequiredID("rea analysis id", a.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("rea analysis engagement_id", a.EngagementID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("rea analysis artifact_id", a.ArtifactID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("rea analysis provider_id", a.ProviderID); err != nil {
		return err
	}
	if err := v4ValidateTargetKind("rea analysis target_kind", a.TargetKind, true); err != nil {
		return err
	}
	if !a.Status.Valid() {
		return fmt.Errorf("unknown rea analysis status %q", a.Status)
	}
	if err := v4ValidateJSON("rea analysis request_json", a.RequestJSON, "object", true); err != nil {
		return err
	}
	if err := v4ValidateText("rea analysis evidence_artifact_id", a.EvidenceArtifactID, v4MaxIDLen, false); err != nil {
		return err
	}
	if err := v4ValidateJSON("rea analysis coverage_json", a.CoverageJSON, "object", true); err != nil {
		return err
	}
	if err := v4ValidateStringList("rea analysis evidence_ids", a.EvidenceIDs, 256); err != nil {
		return err
	}
	if err := v4ValidateStringList("rea analysis limitations", a.Limitations, 1024); err != nil {
		return err
	}
	if err := v4ValidateText("rea analysis error_code", a.ErrorCode, 128, false); err != nil {
		return err
	}
	if err := v4ValidateText("rea analysis error_detail", a.ErrorDetail, v4MaxReasonLen, true); err != nil {
		return err
	}
	for field, t := range map[string]time.Time{
		"rea analysis started_at":   a.StartedAt,
		"rea analysis completed_at": a.CompletedAt,
		"rea analysis created_at":   a.CreatedAt,
		"rea analysis updated_at":   a.UpdatedAt,
	} {
		if err := v4ValidateUTC(field, t); err != nil {
			return err
		}
	}
	return nil
}

// --- App artifacts ---

type AppArtifactStatus string

const (
	AppArtifactUploaded    AppArtifactStatus = "uploaded"
	AppArtifactValidated   AppArtifactStatus = "validated"
	AppArtifactRejected    AppArtifactStatus = "rejected"
	AppArtifactQuarantined AppArtifactStatus = "quarantined"
)

func (s AppArtifactStatus) Valid() bool {
	switch s {
	case AppArtifactUploaded, AppArtifactValidated, AppArtifactRejected, AppArtifactQuarantined:
		return true
	}
	return false
}

// CanTransitionTo enforces uploaded -> validated|rejected|quarantined. Only
// validated artifacts can bind to a target or analysis.
func (s AppArtifactStatus) CanTransitionTo(next AppArtifactStatus) bool {
	if !s.Valid() || !next.Valid() || s == next {
		return false
	}
	return s == AppArtifactUploaded && (next == AppArtifactValidated || next == AppArtifactRejected || next == AppArtifactQuarantined)
}

type AppArtifact struct {
	ID           string            `json:"id"`
	EngagementID string            `json:"engagement_id"`
	ArtifactID   string            `json:"artifact_id"`
	Kind         string            `json:"kind"`
	TargetKind   AppTargetKind     `json:"target_kind"`
	Filename     string            `json:"filename"`
	SHA256       string            `json:"sha256"`
	SizeBytes    int64             `json:"size_bytes"`
	PackageID    string            `json:"package_id"`
	BundleID     string            `json:"bundle_id"`
	Version      string            `json:"version"`
	Trust        string            `json:"trust"`
	Status       AppArtifactStatus `json:"status"`
	MetadataJSON string            `json:"metadata_json"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

func (a AppArtifact) Validate() error {
	if err := v4ValidateRequiredID("app artifact id", a.ID); err != nil {
		return platform.Wrap(platform.CodeAppArtifactInvalid, err, "")
	}
	if err := v4ValidateRequiredID("app artifact engagement_id", a.EngagementID); err != nil {
		return platform.Wrap(platform.CodeAppArtifactInvalid, err, "")
	}
	if err := v4ValidateRequiredID("app artifact artifact_id", a.ArtifactID); err != nil {
		return platform.Wrap(platform.CodeAppArtifactInvalid, err, "")
	}
	if err := v4ValidateRequiredText("app artifact kind", a.Kind, 64, false); err != nil {
		return platform.Wrap(platform.CodeAppArtifactInvalid, err, "")
	}
	if err := v4ValidateTargetKind("app artifact target_kind", a.TargetKind, true); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("app artifact filename", a.Filename, v4MaxNameLen, false); err != nil {
		return platform.Wrap(platform.CodeAppArtifactInvalid, err, "")
	}
	if err := v4ValidateHexSHA256("app artifact sha256", a.SHA256); err != nil {
		return platform.Wrap(platform.CodeAppArtifactInvalid, err, "")
	}
	if a.SizeBytes < 0 {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "app artifact size_bytes must be >= 0")
	}
	for field, v := range map[string]string{
		"app artifact package_id": a.PackageID,
		"app artifact bundle_id":  a.BundleID,
		"app artifact version":    a.Version,
	} {
		if err := v4ValidateText(field, v, v4MaxNameLen, false); err != nil {
			return platform.Wrap(platform.CodeAppArtifactInvalid, err, "")
		}
	}
	if !ArtifactTrust(a.Trust).Valid() {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "unknown app artifact trust %q", a.Trust)
	}
	if !a.Status.Valid() {
		return platform.Errorf(platform.CodeAppArtifactInvalid, "unknown app artifact status %q", a.Status)
	}
	if err := v4ValidateJSON("app artifact metadata_json", a.MetadataJSON, "object", true); err != nil {
		return platform.Wrap(platform.CodeAppArtifactInvalid, err, "")
	}
	if err := v4ValidateUTC("app artifact created_at", a.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("app artifact updated_at", a.UpdatedAt)
}

// --- Targets, devices and authorizations ---

type PlatformTargetStatus string

const (
	PlatformTargetPending    PlatformTargetStatus = "pending"
	PlatformTargetAuthorized PlatformTargetStatus = "authorized"
	PlatformTargetActive     PlatformTargetStatus = "active"
	PlatformTargetDisabled   PlatformTargetStatus = "disabled"
	PlatformTargetArchived   PlatformTargetStatus = "archived"
)

func (s PlatformTargetStatus) Valid() bool {
	switch s {
	case PlatformTargetPending, PlatformTargetAuthorized, PlatformTargetActive,
		PlatformTargetDisabled, PlatformTargetArchived:
		return true
	}
	return false
}

type PlatformTarget struct {
	ID                string               `json:"id"`
	EngagementID      string               `json:"engagement_id"`
	TargetKind        AppTargetKind        `json:"target_kind"`
	Name              string               `json:"name"`
	Platform          string               `json:"platform"`
	Endpoint          string               `json:"endpoint"`
	PackageID         string               `json:"package_id"`
	ArtifactID        string               `json:"artifact_id"`
	DeviceID          string               `json:"device_id"`
	AuthorizationNote string               `json:"authorization_note"`
	AuthorizedBy      string               `json:"authorized_by"`
	Status            PlatformTargetStatus `json:"status"`
	MetadataJSON      string               `json:"metadata_json"`
	CreatedAt         time.Time            `json:"created_at"`
	UpdatedAt         time.Time            `json:"updated_at"`
}

func (t PlatformTarget) Validate() error {
	if err := v4ValidateRequiredID("platform target id", t.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("platform target engagement_id", t.EngagementID); err != nil {
		return err
	}
	if err := v4ValidateTargetKind("platform target target_kind", t.TargetKind, true); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("platform target name", t.Name, v4MaxNameLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("platform target platform", t.Platform, 128, false); err != nil {
		return err
	}
	if err := v4ValidateText("platform target endpoint", t.Endpoint, v4MaxPathLen, false); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"platform target package_id":  t.PackageID,
		"platform target artifact_id": t.ArtifactID,
		"platform target device_id":   t.DeviceID,
	} {
		if err := v4ValidateText(field, v, v4MaxIDLen, false); err != nil {
			return err
		}
	}
	if strings.TrimSpace(t.AuthorizationNote) == "" || strings.TrimSpace(t.AuthorizedBy) == "" {
		return platform.Errorf(platform.CodeDeviceNotAuthorized, "platform target requires authorization_note and authorized_by")
	}
	if err := v4ValidateText("platform target authorization_note", t.AuthorizationNote, v4MaxReasonLen, true); err != nil {
		return err
	}
	if err := v4ValidateText("platform target authorized_by", t.AuthorizedBy, v4MaxNameLen, false); err != nil {
		return err
	}
	if !t.Status.Valid() {
		return fmt.Errorf("unknown platform target status %q", t.Status)
	}
	if err := v4ValidateJSON("platform target metadata_json", t.MetadataJSON, "object", true); err != nil {
		return err
	}
	if err := v4ValidateUTC("platform target created_at", t.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("platform target updated_at", t.UpdatedAt)
}

type MobileDeviceStatus string

const (
	MobileDevicePending     MobileDeviceStatus = "pending"
	MobileDeviceAuthorized  MobileDeviceStatus = "authorized"
	MobileDeviceActive      MobileDeviceStatus = "active"
	MobileDeviceOffline     MobileDeviceStatus = "offline"
	MobileDeviceRevoked     MobileDeviceStatus = "revoked"
	MobileDeviceUnavailable MobileDeviceStatus = "unavailable"
)

func (s MobileDeviceStatus) Valid() bool {
	switch s {
	case MobileDevicePending, MobileDeviceAuthorized, MobileDeviceActive,
		MobileDeviceOffline, MobileDeviceRevoked, MobileDeviceUnavailable:
		return true
	}
	return false
}

type MobileDevice struct {
	ID                string             `json:"id"`
	EngagementID      string             `json:"engagement_id"`
	Platform          string             `json:"platform"`
	Profile           string             `json:"profile"`
	Endpoint          string             `json:"endpoint"`
	ADBSerial         string             `json:"adb_serial"`
	DeviceUDID        string             `json:"device_udid"`
	Status            MobileDeviceStatus `json:"status"`
	AuthorizedBy      string             `json:"authorized_by"`
	AuthorizationNote string             `json:"authorization_note"`
	MetadataJSON      string             `json:"metadata_json"`
	CreatedAt         time.Time          `json:"created_at"`
	UpdatedAt         time.Time          `json:"updated_at"`
}

func (d MobileDevice) Validate() error {
	if err := v4ValidateRequiredID("mobile device id", d.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("mobile device engagement_id", d.EngagementID); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("mobile device platform", d.Platform, 128, false); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"mobile device profile":     d.Profile,
		"mobile device endpoint":    d.Endpoint,
		"mobile device adb_serial":  d.ADBSerial,
		"mobile device device_udid": d.DeviceUDID,
	} {
		if err := v4ValidateText(field, v, v4MaxPathLen, false); err != nil {
			return err
		}
	}
	if strings.TrimSpace(d.AuthorizationNote) == "" || strings.TrimSpace(d.AuthorizedBy) == "" {
		return platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile device requires authorization_note and authorized_by")
	}
	if err := v4ValidateText("mobile device authorization_note", d.AuthorizationNote, v4MaxReasonLen, true); err != nil {
		return err
	}
	if err := v4ValidateText("mobile device authorized_by", d.AuthorizedBy, v4MaxNameLen, false); err != nil {
		return err
	}
	if !d.Status.Valid() {
		return fmt.Errorf("unknown mobile device status %q", d.Status)
	}
	if err := v4ValidateJSON("mobile device metadata_json", d.MetadataJSON, "object", true); err != nil {
		return err
	}
	if err := v4ValidateUTC("mobile device created_at", d.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("mobile device updated_at", d.UpdatedAt)
}

type MobileAppAuthorizationStatus string

const (
	MobileAppAuthorizationActive  MobileAppAuthorizationStatus = "active"
	MobileAppAuthorizationRevoked MobileAppAuthorizationStatus = "revoked"
	MobileAppAuthorizationExpired MobileAppAuthorizationStatus = "expired"
)

func (s MobileAppAuthorizationStatus) Valid() bool {
	switch s {
	case MobileAppAuthorizationActive, MobileAppAuthorizationRevoked,
		MobileAppAuthorizationExpired:
		return true
	}
	return false
}

type MobileAppAuthorization struct {
	ID                string                       `json:"id"`
	EngagementID      string                       `json:"engagement_id"`
	ArtifactID        string                       `json:"artifact_id"`
	Platform          string                       `json:"platform"`
	PackageID         string                       `json:"package_id"`
	BundleID          string                       `json:"bundle_id"`
	SHA256            string                       `json:"sha256"`
	Status            MobileAppAuthorizationStatus `json:"status"`
	AuthorizedBy      string                       `json:"authorized_by"`
	AuthorizationNote string                       `json:"authorization_note"`
	CreatedAt         time.Time                    `json:"created_at"`
	UpdatedAt         time.Time                    `json:"updated_at"`
}

func (a MobileAppAuthorization) Validate() error {
	if err := v4ValidateRequiredID("mobile app authorization id", a.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("mobile app authorization engagement_id", a.EngagementID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("mobile app authorization artifact_id", a.ArtifactID); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("mobile app authorization platform", a.Platform, 128, false); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"mobile app authorization package_id": a.PackageID,
		"mobile app authorization bundle_id":  a.BundleID,
	} {
		if err := v4ValidateText(field, v, v4MaxNameLen, false); err != nil {
			return err
		}
	}
	if strings.TrimSpace(a.PackageID) == "" && strings.TrimSpace(a.BundleID) == "" {
		return fmt.Errorf("mobile app authorization requires package_id or bundle_id")
	}
	if err := v4ValidateHexSHA256("mobile app authorization sha256", a.SHA256); err != nil {
		return err
	}
	if !a.Status.Valid() {
		return fmt.Errorf("unknown mobile app authorization status %q", a.Status)
	}
	if strings.TrimSpace(a.AuthorizationNote) == "" || strings.TrimSpace(a.AuthorizedBy) == "" {
		return platform.Errorf(platform.CodeDeviceNotAuthorized, "mobile app authorization requires authorization_note and authorized_by")
	}
	if err := v4ValidateText("mobile app authorization authorization_note", a.AuthorizationNote, v4MaxReasonLen, true); err != nil {
		return err
	}
	if err := v4ValidateText("mobile app authorization authorized_by", a.AuthorizedBy, v4MaxNameLen, false); err != nil {
		return err
	}
	if err := v4ValidateUTC("mobile app authorization created_at", a.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("mobile app authorization updated_at", a.UpdatedAt)
}

// --- Capability registry ---

type Capability struct {
	Name       string           `json:"name"`
	Status     CapabilityStatus `json:"status"`
	Reason     string           `json:"reason"`
	DetailJSON string           `json:"detail_json"`
	ProbeHash  string           `json:"probe_hash"`
	VerifiedAt time.Time        `json:"verified_at"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

func (c Capability) Validate() error {
	if !v4CapabilityNameRe.MatchString(c.Name) {
		return fmt.Errorf("capability name %q is invalid", c.Name)
	}
	if !c.Status.Valid() {
		return fmt.Errorf("unknown capability status %q", c.Status)
	}
	if err := v4ValidateText("capability reason", c.Reason, v4MaxReasonLen, true); err != nil {
		return err
	}
	if err := v4ValidateJSON("capability detail_json", c.DetailJSON, "object", false); err != nil {
		return err
	}
	if err := v4ValidateText("capability probe_hash", c.ProbeHash, 256, false); err != nil {
		return err
	}
	if err := v4ValidateUTC("capability verified_at", c.VerifiedAt); err != nil {
		return err
	}
	if err := v4ValidateUTC("capability updated_at", c.UpdatedAt); err != nil {
		return err
	}
	switch c.Status {
	case CapabilityAvailable:
		if c.VerifiedAt.IsZero() {
			return fmt.Errorf("capability %s cannot be available without verified_at", c.Name)
		}
		if strings.TrimSpace(c.ProbeHash) == "" {
			return fmt.Errorf("capability %s cannot be available without probe_hash", c.Name)
		}
	case CapabilityUnavailable, CapabilityLicenseGated, CapabilitySkipped:
		if strings.TrimSpace(c.Reason) == "" {
			return fmt.Errorf("capability %s status %s requires a reason", c.Name, c.Status)
		}
	}
	return nil
}

// --- Tool profiles ---

type ToolProfileStatus string

const (
	ToolProfileDeclared     ToolProfileStatus = "declared"
	ToolProfilePulling      ToolProfileStatus = "pulling"
	ToolProfileVerified     ToolProfileStatus = "verified"
	ToolProfileAvailable    ToolProfileStatus = "available"
	ToolProfileUnavailable  ToolProfileStatus = "unavailable"
	ToolProfileLicenseGated ToolProfileStatus = "license_gated"
	ToolProfileSkipped      ToolProfileStatus = "skipped"
)

func (s ToolProfileStatus) Valid() bool {
	switch s {
	case ToolProfileDeclared, ToolProfilePulling, ToolProfileVerified,
		ToolProfileAvailable, ToolProfileUnavailable, ToolProfileLicenseGated,
		ToolProfileSkipped:
		return true
	}
	return false
}

// CanTransitionTo enforces declared -> pulling -> verified ->
// available|unavailable|license_gated|skipped. No profile can become available
// without digest and version verification.
func (s ToolProfileStatus) CanTransitionTo(next ToolProfileStatus) bool {
	if !s.Valid() || !next.Valid() || s == next {
		return false
	}
	switch s {
	case ToolProfileDeclared:
		return next == ToolProfilePulling
	case ToolProfilePulling:
		return next == ToolProfileVerified
	case ToolProfileVerified:
		return next == ToolProfileAvailable || next == ToolProfileUnavailable || next == ToolProfileLicenseGated || next == ToolProfileSkipped
	default:
		return false
	}
}

type ToolProfile struct {
	Name             string            `json:"name"`
	TargetKind       AppTargetKind     `json:"target_kind"`
	Kind             string            `json:"kind"`
	ImageRef         string            `json:"image_ref"`
	ImageDigest      string            `json:"image_digest"`
	Status           ToolProfileStatus `json:"status"`
	RequirementsJSON string            `json:"requirements_json"`
	CapabilitiesJSON string            `json:"capabilities_json"`
	VerifiedAt       time.Time         `json:"verified_at"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

func (p ToolProfile) Validate() error {
	if !v4ToolProfileNameRe.MatchString(p.Name) {
		return fmt.Errorf("tool profile name %q is invalid", p.Name)
	}
	if err := v4ValidateTargetKind("tool profile target_kind", p.TargetKind, false); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("tool profile kind", p.Kind, 64, false); err != nil {
		return err
	}
	if err := v4ValidateText("tool profile image_ref", p.ImageRef, v4MaxTextLen, false); err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSpace(p.ImageRef), "latest") || strings.HasSuffix(strings.ToLower(strings.TrimSpace(p.ImageRef)), ":latest") {
		return fmt.Errorf("tool profile image_ref cannot use latest")
	}
	if err := v4ValidateText("tool profile image_digest", p.ImageDigest, 256, false); err != nil {
		return err
	}
	if p.ImageDigest != "" {
		if err := v4ValidateSHA256Ref("tool profile image_digest", p.ImageDigest); err != nil {
			return err
		}
	}
	if !p.Status.Valid() {
		return fmt.Errorf("unknown tool profile status %q", p.Status)
	}
	if err := v4ValidateJSON("tool profile requirements_json", p.RequirementsJSON, "object", true); err != nil {
		return err
	}
	if err := v4ValidateJSON("tool profile capabilities_json", p.CapabilitiesJSON, "array", true); err != nil {
		return err
	}
	if err := v4ValidateUTC("tool profile verified_at", p.VerifiedAt); err != nil {
		return err
	}
	if err := v4ValidateUTC("tool profile created_at", p.CreatedAt); err != nil {
		return err
	}
	if err := v4ValidateUTC("tool profile updated_at", p.UpdatedAt); err != nil {
		return err
	}
	switch p.Status {
	case ToolProfileVerified, ToolProfileAvailable:
		if strings.TrimSpace(p.ImageRef) == "" {
			return fmt.Errorf("tool profile %s status %s requires image_ref", p.Name, p.Status)
		}
		if strings.TrimSpace(p.ImageDigest) == "" {
			return fmt.Errorf("tool profile %s status %s requires image_digest", p.Name, p.Status)
		}
		if p.VerifiedAt.IsZero() {
			return fmt.Errorf("tool profile %s status %s requires verified_at", p.Name, p.Status)
		}
	}
	return nil
}

// --- MITM sessions ---

type MITMSessionStatus string

const (
	MITMSessionStarting MITMSessionStatus = "starting"
	MITMSessionRunning  MITMSessionStatus = "running"
	MITMSessionStopping MITMSessionStatus = "stopping"
	MITMSessionStopped  MITMSessionStatus = "stopped"
	MITMSessionFailed   MITMSessionStatus = "failed"
)

func (s MITMSessionStatus) Valid() bool {
	switch s {
	case MITMSessionStarting, MITMSessionRunning, MITMSessionStopping,
		MITMSessionStopped, MITMSessionFailed:
		return true
	}
	return false
}

func (s MITMSessionStatus) CanTransitionTo(next MITMSessionStatus) bool {
	if !s.Valid() || !next.Valid() || s == next {
		return false
	}
	switch s {
	case MITMSessionStarting:
		return next == MITMSessionRunning || next == MITMSessionFailed
	case MITMSessionRunning:
		return next == MITMSessionStopping || next == MITMSessionStopped || next == MITMSessionFailed
	case MITMSessionStopping:
		return next == MITMSessionStopped || next == MITMSessionFailed
	default:
		return false
	}
}

type MITMSession struct {
	ID                string            `json:"id"`
	EngagementID      string            `json:"engagement_id"`
	TargetID          string            `json:"target_id"`
	AppArtifactID     string            `json:"app_artifact_id"`
	Status            MITMSessionStatus `json:"status"`
	Profile           string            `json:"profile"`
	CARef             string            `json:"ca_ref"`
	CaptureArtifactID string            `json:"capture_artifact_id"`
	ErrorCode         string            `json:"error_code"`
	CreatedAt         time.Time         `json:"created_at"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

func (m MITMSession) Validate() error {
	if err := v4ValidateRequiredID("mitm session id", m.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("mitm session engagement_id", m.EngagementID); err != nil {
		return err
	}
	for field, v := range map[string]string{
		"mitm session target_id":           m.TargetID,
		"mitm session app_artifact_id":     m.AppArtifactID,
		"mitm session capture_artifact_id": m.CaptureArtifactID,
	} {
		if err := v4ValidateOptionalID(field, v); err != nil {
			return err
		}
	}
	if !m.Status.Valid() {
		return fmt.Errorf("unknown mitm session status %q", m.Status)
	}
	for field, v := range map[string]string{
		"mitm session profile":    m.Profile,
		"mitm session ca_ref":     m.CARef,
		"mitm session error_code": m.ErrorCode,
	} {
		if err := v4ValidateText(field, v, v4MaxPathLen, false); err != nil {
			return err
		}
	}
	if err := v4ValidateUTC("mitm session created_at", m.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("mitm session updated_at", m.UpdatedAt)
}

// --- IAP fixture domain ---

type IAPFixtureStatus string

const (
	IAPFixtureCreated IAPFixtureStatus = "created"
	IAPFixtureReady   IAPFixtureStatus = "ready"
	IAPFixtureRunning IAPFixtureStatus = "running"
	IAPFixtureReset   IAPFixtureStatus = "reset"
	IAPFixtureStopped IAPFixtureStatus = "stopped"
	IAPFixtureFailed  IAPFixtureStatus = "failed"
)

func (s IAPFixtureStatus) Valid() bool {
	switch s {
	case IAPFixtureCreated, IAPFixtureReady, IAPFixtureRunning, IAPFixtureReset,
		IAPFixtureStopped, IAPFixtureFailed:
		return true
	}
	return false
}

type IAPFixture struct {
	ID           string           `json:"id"`
	EngagementID string           `json:"engagement_id"`
	Name         string           `json:"name"`
	Status       IAPFixtureStatus `json:"status"`
	SeedJSON     string           `json:"seed_json"`
	CreatedAt    time.Time        `json:"created_at"`
	UpdatedAt    time.Time        `json:"updated_at"`
}

func (f IAPFixture) Validate() error {
	if err := v4ValidateRequiredID("iap fixture id", f.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("iap fixture engagement_id", f.EngagementID); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("iap fixture name", f.Name, v4MaxNameLen, false); err != nil {
		return err
	}
	if !f.Status.Valid() {
		return fmt.Errorf("unknown iap fixture status %q", f.Status)
	}
	if err := v4ValidateJSON("iap fixture seed_json", f.SeedJSON, "object", true); err != nil {
		return err
	}
	if err := v4ValidateUTC("iap fixture created_at", f.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("iap fixture updated_at", f.UpdatedAt)
}

type IAPSKUKind string

const (
	IAPSKUConsumable    IAPSKUKind = "consumable"
	IAPSKUNonConsumable IAPSKUKind = "non_consumable"
	IAPSKUSubscription  IAPSKUKind = "subscription"
)

func (k IAPSKUKind) Valid() bool {
	switch k {
	case IAPSKUConsumable, IAPSKUNonConsumable, IAPSKUSubscription:
		return true
	}
	return false
}

type IAPSKU struct {
	ID           string     `json:"id"`
	FixtureID    string     `json:"fixture_id"`
	SKU          string     `json:"sku"`
	Kind         IAPSKUKind `json:"kind"`
	PriceCents   int64      `json:"price_cents"`
	Currency     string     `json:"currency"`
	MetadataJSON string     `json:"metadata_json"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

func (s IAPSKU) Validate() error {
	if err := v4ValidateRequiredID("iap sku id", s.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("iap sku fixture_id", s.FixtureID); err != nil {
		return err
	}
	if !v4SKUPattern.MatchString(s.SKU) {
		return fmt.Errorf("iap sku %q is invalid", s.SKU)
	}
	if !s.Kind.Valid() {
		return fmt.Errorf("unknown iap sku kind %q", s.Kind)
	}
	if s.PriceCents < 0 {
		return fmt.Errorf("iap sku price_cents must be >= 0")
	}
	if !v4CurrencyPattern.MatchString(s.Currency) {
		return fmt.Errorf("iap sku currency %q is invalid", s.Currency)
	}
	if err := v4ValidateJSON("iap sku metadata_json", s.MetadataJSON, "object", true); err != nil {
		return err
	}
	if err := v4ValidateUTC("iap sku created_at", s.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("iap sku updated_at", s.UpdatedAt)
}

type IAPOrderStatus string

const (
	IAPOrderCreated   IAPOrderStatus = "created"
	IAPOrderPending   IAPOrderStatus = "pending"
	IAPOrderPaid      IAPOrderStatus = "paid"
	IAPOrderCompleted IAPOrderStatus = "completed"
	IAPOrderGranted   IAPOrderStatus = "granted"
	IAPOrderReplayed  IAPOrderStatus = "replayed"
	IAPOrderFailed    IAPOrderStatus = "failed"
	IAPOrderRefunded  IAPOrderStatus = "refunded"
	IAPOrderCancelled IAPOrderStatus = "cancelled"
)

func (s IAPOrderStatus) Valid() bool {
	switch s {
	case IAPOrderCreated, IAPOrderPending, IAPOrderPaid, IAPOrderCompleted,
		IAPOrderGranted, IAPOrderReplayed, IAPOrderFailed, IAPOrderRefunded,
		IAPOrderCancelled:
		return true
	}
	return false
}

type IAPOrder struct {
	ID         string         `json:"id"`
	FixtureID  string         `json:"fixture_id"`
	AccountID  string         `json:"account_id"`
	SKU        string         `json:"sku"`
	Quantity   int            `json:"quantity"`
	TotalCents int64          `json:"total_cents"`
	Status     IAPOrderStatus `json:"status"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
}

func (o IAPOrder) Validate() error {
	if err := v4ValidateRequiredID("iap order id", o.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("iap order fixture_id", o.FixtureID); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("iap order account_id", o.AccountID, v4MaxIDLen, false); err != nil {
		return err
	}
	if !v4SKUPattern.MatchString(o.SKU) {
		return fmt.Errorf("iap order sku %q is invalid", o.SKU)
	}
	if !o.Status.Valid() {
		return fmt.Errorf("unknown iap order status %q", o.Status)
	}
	if err := v4ValidateUTC("iap order created_at", o.CreatedAt); err != nil {
		return err
	}
	return v4ValidateUTC("iap order updated_at", o.UpdatedAt)
}

type IAPReceiptStatus string

const (
	IAPReceiptIssued   IAPReceiptStatus = "issued"
	IAPReceiptConsumed IAPReceiptStatus = "consumed"
	IAPReceiptReplayed IAPReceiptStatus = "replayed"
	IAPReceiptRejected IAPReceiptStatus = "rejected"
	IAPReceiptInvalid  IAPReceiptStatus = "invalid"
	IAPReceiptRevoked  IAPReceiptStatus = "revoked"
)

func (s IAPReceiptStatus) Valid() bool {
	switch s {
	case IAPReceiptIssued, IAPReceiptConsumed, IAPReceiptReplayed,
		IAPReceiptRejected, IAPReceiptInvalid, IAPReceiptRevoked:
		return true
	}
	return false
}

type IAPReceipt struct {
	ID          string           `json:"id"`
	FixtureID   string           `json:"fixture_id"`
	AccountID   string           `json:"account_id"`
	SKU         string           `json:"sku"`
	ReceiptHash string           `json:"receipt_hash"`
	Status      IAPReceiptStatus `json:"status"`
	IssuedAt    time.Time        `json:"issued_at"`
	ConsumedAt  time.Time        `json:"consumed_at"`
}

func (r IAPReceipt) Validate() error {
	if err := v4ValidateRequiredID("iap receipt id", r.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("iap receipt fixture_id", r.FixtureID); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("iap receipt account_id", r.AccountID, v4MaxIDLen, false); err != nil {
		return err
	}
	if !v4SKUPattern.MatchString(r.SKU) {
		return fmt.Errorf("iap receipt sku %q is invalid", r.SKU)
	}
	if err := v4ValidateRequiredText("iap receipt receipt_hash", r.ReceiptHash, 256, false); err != nil {
		return err
	}
	if !r.Status.Valid() {
		return fmt.Errorf("unknown iap receipt status %q", r.Status)
	}
	if err := v4ValidateUTC("iap receipt issued_at", r.IssuedAt); err != nil {
		return err
	}
	return v4ValidateUTC("iap receipt consumed_at", r.ConsumedAt)
}

type IAPLedgerEntry struct {
	ID           string    `json:"id"`
	FixtureID    string    `json:"fixture_id"`
	AccountID    string    `json:"account_id"`
	Currency     string    `json:"currency"`
	Delta        int64     `json:"delta"`
	BalanceAfter int64     `json:"balance_after"`
	Reason       string    `json:"reason"`
	CreatedAt    time.Time `json:"created_at"`
}

func (e IAPLedgerEntry) Validate() error {
	if err := v4ValidateRequiredID("iap ledger entry id", e.ID); err != nil {
		return err
	}
	if err := v4ValidateRequiredID("iap ledger entry fixture_id", e.FixtureID); err != nil {
		return err
	}
	if err := v4ValidateRequiredText("iap ledger entry account_id", e.AccountID, v4MaxIDLen, false); err != nil {
		return err
	}
	if !v4CurrencyPattern.MatchString(e.Currency) {
		return fmt.Errorf("iap ledger entry currency %q is invalid", e.Currency)
	}
	if err := v4ValidateRequiredText("iap ledger entry reason", e.Reason, v4MaxReasonLen, false); err != nil {
		return err
	}
	return v4ValidateUTC("iap ledger entry created_at", e.CreatedAt)
}

// --- Evidence access audit ---

type EvidenceAccessAction string

const (
	EvidenceAccessCapture       EvidenceAccessAction = "capture"
	EvidenceAccessRead          EvidenceAccessAction = "read"
	EvidenceAccessRawRead       EvidenceAccessAction = "raw_read"
	EvidenceAccessVerify        EvidenceAccessAction = "verify"
	EvidenceAccessReportInclude EvidenceAccessAction = "report_include"
	EvidenceAccessRetain        EvidenceAccessAction = "retain"
	EvidenceAccessExport        EvidenceAccessAction = "export"
	EvidenceAccessCopy          EvidenceAccessAction = "copy"
	EvidenceAccessDownload      EvidenceAccessAction = "download"
	EvidenceAccessPurge         EvidenceAccessAction = "purge"
	EvidenceAccessReveal        EvidenceAccessAction = "reveal"
)

func (a EvidenceAccessAction) Valid() bool {
	switch a {
	case EvidenceAccessCapture, EvidenceAccessRead, EvidenceAccessRawRead,
		EvidenceAccessVerify, EvidenceAccessReportInclude, EvidenceAccessRetain,
		EvidenceAccessExport, EvidenceAccessCopy, EvidenceAccessDownload,
		EvidenceAccessPurge, EvidenceAccessReveal:
		return true
	}
	return false
}

type EvidenceAccessLog struct {
	ID          string               `json:"id"`
	EvidenceID  string               `json:"evidence_id"`
	Actor       string               `json:"actor"`
	Action      EvidenceAccessAction `json:"action"`
	RequestHash string               `json:"request_hash"`
	CreatedAt   time.Time            `json:"created_at"`
	// Additive V5 audit fields. Zero values preserve V4 row semantics.
	CaptureID string `json:"capture_id,omitempty"`
	Purpose   string `json:"purpose,omitempty"`
	Allowed   bool   `json:"allowed"`
	Reason    string `json:"reason,omitempty"`
	V5Action  string `json:"v5_action,omitempty"`
}

func (l EvidenceAccessLog) Validate() error {
	if err := v4ValidateOptionalID("evidence access log id", l.ID); err != nil {
		return err
	}
	if strings.TrimSpace(l.EvidenceID) == "" && strings.TrimSpace(l.CaptureID) == "" {
		return v4ValidateRequiredID("evidence access log evidence_id", l.EvidenceID)
	}
	if err := v4ValidateOptionalID("evidence access log evidence_id", l.EvidenceID); err != nil {
		return err
	}
	if err := v4ValidateOptionalID("evidence access log capture_id", l.CaptureID); err != nil {
		return err
	}
	if l.EvidenceID != "" && l.CaptureID != "" && l.EvidenceID != l.CaptureID {
		return fmt.Errorf("evidence access log capture_id %q does not match evidence_id %q", l.CaptureID, l.EvidenceID)
	}
	if err := v4ValidateRequiredText("evidence access log actor", l.Actor, v4MaxNameLen, false); err != nil {
		return err
	}
	if !l.Action.Valid() {
		if strings.TrimSpace(l.V5Action) == "" {
			return fmt.Errorf("unknown evidence access action %q", l.Action)
		}
		if _, ok := MapV5EvidenceAccessAction(l.V5Action); !ok {
			return fmt.Errorf("unknown evidence access action %q", l.Action)
		}
	}
	if err := v4ValidateText("evidence access log request_hash", l.RequestHash, 256, false); err != nil {
		return err
	}
	if l.Purpose != "" && !ValidEvidencePurpose(l.Purpose) {
		return fmt.Errorf("unknown evidence access purpose %q", l.Purpose)
	}
	if err := v4ValidateText("evidence access log reason", l.Reason, v4MaxReasonLen, false); err != nil {
		return err
	}
	if err := v4ValidateText("evidence access log v5_action", l.V5Action, 64, false); err != nil {
		return err
	}
	return v4ValidateUTC("evidence access log created_at", l.CreatedAt)
}
