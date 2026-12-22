package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/platform"
	"pwnix/internal/platformapp"
	"pwnix/internal/reaadapter"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// V4 operator API shared contracts and helpers.

// REAEnqueuer enqueues static REA analysis jobs on the shared queue.
// *engine.Engine implements it.
type REAEnqueuer interface {
	EnqueueREAAnalysis(ctx context.Context, payload engine.REAAnalysisPayload) (string, error)
}

// CampaignLabEnqueuer enqueues V3 campaign_lab_replay jobs (start|replay|stop).
// *engine.Engine implements it.
type CampaignLabEnqueuer interface {
	EnqueueCampaignLab(ctx context.Context, payload engine.LabReplayPayload) (string, error)
}

// CapabilityProber performs a read-only capability probe. Nil fails closed
// with capability_probe_failed.
type CapabilityProber interface {
	ProbeCapability(ctx context.Context, name platform.CapabilityName, providerID string) (platform.Capability, error)
}

// ToolProfileVerifier pulls/builds and verifies one lazy tool profile.
type ToolProfileVerifier interface {
	VerifyToolProfile(ctx context.Context, profile domain.ToolProfile) (imageDigest string, status domain.ToolProfileStatus, reason string, err error)
}

// MITMSessionManager starts/stops a lab MITM proxy session. Nil fails closed
// with mitm_proxy_unavailable.
type MITMSessionManager interface {
	StartSession(ctx context.Context, req MITMSessionRequest) (domain.MITMSession, error)
	StopSession(ctx context.Context, engagementID, sessionID string) error
}

type MITMSessionRequest struct {
	EngagementID  string
	SessionID     string
	TargetID      string
	AppArtifactID string
	Profile       string
	TargetURL     string
	ApprovalID    string
}

const (
	v4PlatformSettingsKey    = "v4_platform_settings"
	v4DefaultMaxConcurrent   = 2
	v4DefaultMaxLabSeconds   = 3600
	v4DefaultMaxEvidenceItem = int64(512) << 20
	v4DefaultMaxEvidenceCamp = int64(8) << 30
	v4EvidenceRawPermission  = "evidence_raw:read"
)

var v4SHA256RefRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func (s *Server) v4Now() time.Time {
	if s != nil && s.deps.Now != nil {
		return s.deps.Now().UTC()
	}
	return time.Now().UTC()
}

// v4Redactor returns a clone of the configured operator redactor. Evidence
// store base redactor is used as a fallback so cached operator secrets are
// still redacted in single-operator deployments.
func (s *Server) v4Redactor() *vault.Redactor {
	if s != nil && s.deps.Vault != nil && s.deps.Vault.Redactor != nil {
		return s.deps.Vault.Redactor.Clone()
	}
	if s != nil && s.deps.EvidenceStore != nil && s.deps.EvidenceStore.Base != nil {
		return s.deps.EvidenceStore.Base.Clone()
	}
	if s != nil && s.deps.Evidence != nil && s.deps.Evidence.Redactor != nil {
		return s.deps.Evidence.Redactor.Clone()
	}
	return vault.NewRedactor()
}

func (s *Server) v4RedactString(v string) string {
	return s.v4Redactor().RedactString(v)
}

func v4RedactStringList(items []string, r *vault.Redactor) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, r.RedactString(item))
	}
	return out
}

func redactJSONRaw(raw string, r *vault.Redactor) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}"
	}
	if !json.Valid([]byte(trimmed)) {
		return r.RedactString(trimmed)
	}
	safe, err := vault.RedactJSON(trimmed, r)
	if err != nil {
		return r.RedactString(trimmed)
	}
	return safe
}

func redactJSONStrict(raw string, r *vault.Redactor) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "{}"
	}
	if !json.Valid([]byte(trimmed)) {
		return r.RedactString(trimmed)
	}
	safe, err := vault.RedactJSONStrict(trimmed, r)
	if err != nil {
		return r.RedactString(trimmed)
	}
	return safe
}

func redactJSONValueForResponse(raw string, r *vault.Redactor) any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}
	}
	safe := redactJSONRaw(trimmed, r)
	var out any
	if err := json.Unmarshal([]byte(safe), &out); err != nil {
		return r.RedactString(trimmed)
	}
	return out
}

func parseJSONStringList(raw string, r *vault.Redactor) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	var items []string
	if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
		return []string{}
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, r.RedactString(item))
	}
	return out
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func v4ErrorStatus(code string) int {
	switch code {
	case platform.CodeAppArtifactTooLarge, platform.CodeTargetEvidenceTooLarge, platform.CodeREAEvidenceTooLarge:
		return http.StatusRequestEntityTooLarge
	case platform.CodeAppArtifactUnsupported:
		return http.StatusUnsupportedMediaType
	case platform.CodeTargetEvidenceUnauthorized, platform.CodeScopeDenied:
		return http.StatusForbidden
	case platform.CodeTargetEvidenceMissing:
		return http.StatusNotFound
	case platform.CodeREAProviderUnavailable, platform.CodeREAVersionUnverified, platform.CodeREANodeUnsupported,
		platform.CodeREAIntegrityMismatch, platform.CodeProviderLicenseUnverified,
		platform.CodeApprovalRequired, platform.CodeDeviceNotAuthorized, platform.CodeCapabilitySkip,
		platform.CodeCapabilityProbeFailed, platform.CodeMITMProxyUnavailable, platform.CodeLabReplayUnavailable,
		platform.CodeIAPFixtureUnavailable, platform.CodeEvidenceProofRequired, platform.CodeTargetEvidencePurgeRefused,
		platform.CodeLivePromotionDenied:
		return http.StatusConflict
	case platform.CodeTargetEvidenceScopeDenied, platform.CodeOperatorSecretDetected:
		return http.StatusBadRequest
	case platform.CodeUnsupportedTargetKind, platform.CodeAppArtifactInvalid,
		platform.CodeFridaScriptDenied, platform.CodePromptInjectionBlocked,
		platform.CodeTargetEvidenceRedactionFailed:
		return http.StatusBadRequest
	default:
		return http.StatusBadRequest
	}
}

func v4ErrorMessage(code string) string {
	switch code {
	case platform.CodeAppArtifactTooLarge:
		return "app artifact exceeds the upload size limit"
	case platform.CodeAppArtifactUnsupported:
		return "app artifact type is not supported for the requested target kind"
	case platform.CodeAppArtifactInvalid:
		return "app artifact is invalid"
	case platform.CodeUnsupportedTargetKind:
		return "target kind is not supported"
	case platform.CodeTargetEvidenceUnauthorized:
		return "evidence access is not authorized"
	case platform.CodeTargetEvidenceMissing:
		return "target evidence was not found"
	case platform.CodeTargetEvidenceScopeDenied:
		return "target evidence is outside the authorized scope or binding"
	case platform.CodeTargetEvidenceTooLarge:
		return "target evidence exceeds the configured size limit"
	case platform.CodeTargetEvidenceRedactionFailed:
		return "target evidence redaction failed"
	case platform.CodeTargetEvidencePurgeRefused:
		return "target evidence purge is refused by custody state"
	case platform.CodeOperatorSecretDetected:
		return "operator secrets cannot be captured as target evidence"
	case platform.CodeREAProviderUnavailable:
		return "REA provider is unavailable"
	case platform.CodeREAVersionUnverified:
		return "REA provider version or image pin is unverified"
	case platform.CodeREANodeUnsupported:
		return "REA provider Node runtime is unsupported"
	case platform.CodeREAIntegrityMismatch:
		return "REA provider npm integrity does not match the pinned value"
	case platform.CodeREAEvidenceTooLarge:
		return "REA evidence exceeds the bounded size limit"
	case platform.CodeProviderLicenseUnverified:
		return "commercial provider license is unacknowledged or unverified"
	case platform.CodeCapabilitySkip:
		return "capability is skipped or unverified"
	case platform.CodeCapabilityProbeFailed:
		return "capability probe failed"
	case platform.CodeMITMProxyUnavailable:
		return "MITM lab proxy is unavailable"
	case platform.CodeLabReplayUnavailable:
		return "platform lab is unavailable or invalid"
	case platform.CodeIAPFixtureUnavailable:
		return "IAP lab fixture is unavailable"
	case platform.CodeApprovalRequired:
		return "an approved operator decision is required"
	case platform.CodeDeviceNotAuthorized:
		return "device or target authorization is required"
	case platform.CodeScopeDenied:
		return "operation is outside the authorized engagement scope"
	case platform.CodeEvidenceProofRequired:
		return "server-side evidence proof is required"
	case platform.CodeLivePromotionDenied:
		return "live promotion is denied"
	default:
		if platform.ValidErrorCode(code) {
			return "platform operation failed: " + strings.ReplaceAll(code, "_", " ")
		}
		return "request failed"
	}
}

// writeV4Err maps platform/store errors to typed HTTP envelopes without ever
// echoing raw error details that might contain user content or secrets.
func writeV4Err(w http.ResponseWriter, err error, notFoundMsg string) {
	if err == nil {
		return
	}
	var apiErr *httpStatusError
	if errors.As(err, &apiErr) {
		writeError(w, apiErr.status, apiErr.code, apiErr.message)
		return
	}
	if code := platform.Code(err); code != "" {
		writeError(w, v4ErrorStatus(code), code, v4ErrorMessage(code))
		return
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", notFoundMsg)
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "resource conflict")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
	}
}

func writeV4Code(w http.ResponseWriter, status int, code string) {
	writeError(w, status, code, v4ErrorMessage(code))
}

// writeV4RequestErr maps platform/store errors as writeV4Err, while treating
// uncoded validation errors from domain/store create calls as 400 without
// echoing their details.
func writeV4RequestErr(w http.ResponseWriter, err error, notFoundMsg string) {
	if err == nil {
		return
	}
	if platform.Code(err) != "" || errors.Is(err, store.ErrNotFound) ||
		errors.Is(err, store.ErrConflict) {
		writeV4Err(w, err, notFoundMsg)
		return
	}
	var apiErr *httpStatusError
	if errors.As(err, &apiErr) {
		writeV4Err(w, err, notFoundMsg)
		return
	}
	writeError(w, http.StatusBadRequest, "bad_request", "request validation failed")
}

// --- REA settings ---

type reaLabLimits struct {
	MaxConcurrentLabs        int   `json:"max_concurrent_labs"`
	MaxLabSeconds            int   `json:"max_lab_seconds"`
	MaxEvidenceItemBytes     int64 `json:"max_evidence_item_bytes"`
	MaxEvidenceCampaignBytes int64 `json:"max_evidence_campaign_bytes"`
}

func defaultREALabLimits() reaLabLimits {
	return reaLabLimits{
		MaxConcurrentLabs:        v4DefaultMaxConcurrent,
		MaxLabSeconds:            v4DefaultMaxLabSeconds,
		MaxEvidenceItemBytes:     v4DefaultMaxEvidenceItem,
		MaxEvidenceCampaignBytes: v4DefaultMaxEvidenceCamp,
	}
}

func mergeREALabLimits(base, in reaLabLimits) (reaLabLimits, error) {
	_ = base
	out := in
	if out.MaxConcurrentLabs < 1 || out.MaxConcurrentLabs > 16 {
		return out, errors.New("lab_limits.max_concurrent_labs must be between 1 and 16")
	}
	if out.MaxLabSeconds < 60 || out.MaxLabSeconds > 86400 {
		return out, errors.New("lab_limits.max_lab_seconds must be between 60 and 86400")
	}
	if out.MaxEvidenceItemBytes < 1 || out.MaxEvidenceItemBytes > int64(512)<<20 {
		return out, errors.New("lab_limits.max_evidence_item_bytes must be between 1 and 536870912")
	}
	if out.MaxEvidenceCampaignBytes < out.MaxEvidenceItemBytes || out.MaxEvidenceCampaignBytes > int64(8)<<30 {
		return out, errors.New("lab_limits.max_evidence_campaign_bytes must be >= max_evidence_item_bytes and <= 8589934592")
	}
	return out, nil
}

type storedV4PlatformSettings struct {
	AcknowledgedCommercial []string          `json:"acknowledged_commercial_providers"`
	ProviderPriorStatus    map[string]string `json:"provider_prior_status,omitempty"`
	LabLimits              *reaLabLimits     `json:"lab_limits,omitempty"`
	UpdatedAt              time.Time         `json:"updated_at,omitempty"`
}

func (s *Server) loadV4PlatformSettings(ctx context.Context) (storedV4PlatformSettings, error) {
	out := storedV4PlatformSettings{
		AcknowledgedCommercial: []string{},
		ProviderPriorStatus:    map[string]string{},
	}
	if s == nil || s.deps.Store == nil {
		return out, nil
	}
	raw, err := s.deps.Store.GetSetting(ctx, v4PlatformSettingsKey)
	if errors.Is(err, store.ErrNotFound) {
		def := defaultREALabLimits()
		out.LabLimits = &def
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return out, fmt.Errorf("stored platform settings are invalid: %w", err)
	}
	if out.AcknowledgedCommercial == nil {
		out.AcknowledgedCommercial = []string{}
	}
	if out.ProviderPriorStatus == nil {
		out.ProviderPriorStatus = map[string]string{}
	}
	limits := defaultREALabLimits()
	if out.LabLimits != nil {
		merged, merr := mergeREALabLimits(limits, *out.LabLimits)
		if merr != nil {
			return out, fmt.Errorf("stored platform lab limits are invalid: %w", merr)
		}
		limits = merged
	}
	out.LabLimits = &limits
	return out, nil
}

func (s *Server) saveV4PlatformSettings(ctx context.Context, settings storedV4PlatformSettings) error {
	if s == nil || s.deps.Store == nil {
		return errors.New("store is not configured")
	}
	sort.Strings(settings.AcknowledgedCommercial)
	settings.AcknowledgedCommercial = uniqueStrings(settings.AcknowledgedCommercial)
	raw, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	return s.deps.Store.PutSetting(ctx, v4PlatformSettingsKey, string(raw), s.v4Now())
}

func uniqueStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, item := range in {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func stringInList(items []string, want string) bool {
	for _, item := range items {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

var commercialProviderSpec = map[string]struct {
	Name string
	Kind string
}{
	"hopper": {Name: "hopper", Kind: "commercial_disassembler"},
	"ida":    {Name: "ida", Kind: "commercial_disassembler"},
	"jeb":    {Name: "jeb", Kind: "commercial_android_decompiler"},
}

func commercialSpecFor(idOrName string) (kind string, ok bool) {
	spec, found := commercialProviderSpec[strings.ToLower(strings.TrimSpace(idOrName))]
	if !found {
		return "", false
	}
	return spec.Kind, true
}

func isCommercialREAProvider(p domain.REAProvider) bool {
	if _, ok := commercialSpecFor(p.Name); ok {
		return true
	}
	if _, ok := commercialSpecFor(p.ID); ok {
		return true
	}
	if strings.Contains(strings.ToLower(p.Kind), "commercial") {
		return true
	}
	if strings.Contains(strings.ToLower(p.LicenseJSON), `"commercial"`) {
		return true
	}
	return false
}

func (s *Server) commercialAcknowledged(settings storedV4PlatformSettings, id, name string) bool {
	return stringInList(settings.AcknowledgedCommercial, id) || stringInList(settings.AcknowledgedCommercial, name)
}

type reaProviderView struct {
	ID                  string    `json:"id"`
	Name                string    `json:"name"`
	Kind                string    `json:"kind"`
	Version             string    `json:"version"`
	NodeVersion         string    `json:"node_version"`
	ImageRef            string    `json:"image_ref"`
	ImageDigest         string    `json:"image_digest"`
	NPMIntegrity        string    `json:"npm_integrity"`
	Status              string    `json:"status"`
	Reason              string    `json:"reason,omitempty"`
	Capabilities        []string  `json:"capabilities"`
	LicenseJSON         any       `json:"license"`
	Commercial          bool      `json:"commercial"`
	Bundled             bool      `json:"bundled"`
	LicenseAcknowledged bool      `json:"license_acknowledged"`
	VerifiedAt          time.Time `json:"verified_at,omitempty"`
	CreatedAt           time.Time `json:"created_at,omitempty"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

func (s *Server) reaProviderViewFrom(p domain.REAProvider, settings storedV4PlatformSettings) reaProviderView {
	r := s.v4Redactor()
	commercial := isCommercialREAProvider(p)
	acked := s.commercialAcknowledged(settings, p.ID, p.Name)
	status := string(p.Status)
	reason := ""
	if commercial && !acked {
		status = string(domain.REAProviderLicenseGated)
		reason = "commercial provider license is unacknowledged"
	} else if status == string(domain.REAProviderLicenseGated) {
		reason = "commercial provider license is gated until acknowledged and verified"
	}
	return reaProviderView{
		ID:                  p.ID,
		Name:                r.RedactString(p.Name),
		Kind:                r.RedactString(p.Kind),
		Version:             p.Version,
		NodeVersion:         p.NodeVersion,
		ImageRef:            p.ImageRef,
		ImageDigest:         p.ImageDigest,
		NPMIntegrity:        p.NPMIntegrity,
		Status:              status,
		Reason:              reason,
		Capabilities:        parseJSONStringList(p.CapabilitiesJSON, r),
		LicenseJSON:         redactJSONValueForResponse(p.LicenseJSON, r),
		Commercial:          commercial,
		Bundled:             strings.EqualFold(p.Name, "rea"),
		LicenseAcknowledged: acked,
		VerifiedAt:          p.VerifiedAt,
		CreatedAt:           p.CreatedAt,
		UpdatedAt:           p.UpdatedAt,
	}
}

type reaPinsView struct {
	REAVersion      string `json:"rea_version"`
	NodeVersion     string `json:"node_version"`
	ImageRef        string `json:"image_ref"`
	ImageDigest     string `json:"image_digest"`
	NPMIntegrity    string `json:"npm_integrity"`
	BaseImageRef    string `json:"base_image_ref"`
	BaseImageDigest string `json:"base_image_digest"`
}

func currentREAPinsView() reaPinsView {
	return reaPinsView{
		REAVersion:      reaadapter.PinnedREAVersion,
		NodeVersion:     reaadapter.PinnedNodeVersion,
		ImageRef:        reaadapter.PinnedImageRef,
		ImageDigest:     reaadapter.PinnedImageDigest,
		NPMIntegrity:    reaadapter.PinnedNPMIntegrity,
		BaseImageRef:    reaadapter.PinnedBaseImageRef,
		BaseImageDigest: reaadapter.PinnedBaseImageDigest,
	}
}

type capabilityView struct {
	Name       string    `json:"name"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason"`
	DetailJSON any       `json:"detail_json"`
	ProbeHash  string    `json:"probe_hash,omitempty"`
	VerifiedAt time.Time `json:"verified_at,omitempty"`
	UpdatedAt  time.Time `json:"updated_at,omitempty"`
}

func capabilityViewFromDomain(c domain.Capability, r *vault.Redactor) capabilityView {
	return capabilityView{
		Name:       c.Name,
		Status:     string(c.Status),
		Reason:     r.RedactString(c.Reason),
		DetailJSON: redactJSONValueForResponse(c.DetailJSON, r),
		ProbeHash:  c.ProbeHash,
		VerifiedAt: c.VerifiedAt,
		UpdatedAt:  c.UpdatedAt,
	}
}

func capabilityViewFromPlatform(c platform.Capability, r *vault.Redactor) capabilityView {
	return capabilityView{
		Name:       string(c.Name),
		Status:     string(c.Status),
		Reason:     r.RedactString(c.Reason),
		DetailJSON: redactJSONValueForResponse(c.DetailJSON, r),
		ProbeHash:  c.ProbeHash,
		VerifiedAt: c.VerifiedAt,
		UpdatedAt:  c.UpdatedAt,
	}
}

func (s *Server) buildCapabilityMatrix(ctx context.Context) ([]capabilityView, error) {
	rows, err := s.deps.Store.ListCapabilities(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]domain.Capability{}
	for _, row := range rows {
		byName[row.Name] = row
	}
	r := s.v4Redactor()
	out := make([]capabilityView, 0, len(platform.CapabilityNames())+len(rows))
	seen := map[string]bool{}
	for _, name := range platform.CapabilityNames() {
		n := string(name)
		seen[n] = true
		if row, ok := byName[n]; ok {
			out = append(out, capabilityViewFromDomain(row, r))
			continue
		}
		out = append(out, capabilityView{
			Name:       n,
			Status:     string(platform.CapabilityUnverified),
			Reason:     "no capability probe result has been recorded",
			DetailJSON: map[string]any{},
		})
	}
	extra := make([]string, 0)
	for name := range byName {
		if !seen[name] {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		out = append(out, capabilityViewFromDomain(byName[name], r))
	}
	return out, nil
}

type reaSettingsResponse struct {
	Providers                       []reaProviderView `json:"providers"`
	LicenseGated                    []reaProviderView `json:"license_gated"`
	Pins                            reaPinsView       `json:"pins"`
	Capabilities                    []capabilityView  `json:"capabilities"`
	LabLimits                       reaLabLimits      `json:"lab_limits"`
	AcknowledgedCommercialProviders []string          `json:"acknowledged_commercial_providers"`
	UpdatedAt                       time.Time         `json:"updated_at"`
}

func (s *Server) buildREASettingsResponse(ctx context.Context) (reaSettingsResponse, error) {
	settings, err := s.loadV4PlatformSettings(ctx)
	if err != nil {
		return reaSettingsResponse{}, err
	}
	providers, err := s.deps.Store.ListREAProviders(ctx)
	if err != nil {
		return reaSettingsResponse{}, err
	}
	caps, err := s.buildCapabilityMatrix(ctx)
	if err != nil {
		return reaSettingsResponse{}, err
	}
	resp := reaSettingsResponse{
		Providers:                       []reaProviderView{},
		LicenseGated:                    []reaProviderView{},
		Pins:                            currentREAPinsView(),
		Capabilities:                    caps,
		LabLimits:                       *settings.LabLimits,
		AcknowledgedCommercialProviders: append([]string(nil), settings.AcknowledgedCommercial...),
		UpdatedAt:                       settings.UpdatedAt,
	}
	seenCommercial := map[string]bool{}
	for _, p := range providers {
		view := s.reaProviderViewFrom(p, settings)
		resp.Providers = append(resp.Providers, view)
		if view.Status == string(domain.REAProviderLicenseGated) || view.Commercial {
			resp.LicenseGated = append(resp.LicenseGated, view)
			seenCommercial[strings.ToLower(p.Name)] = true
			seenCommercial[strings.ToLower(p.ID)] = true
		}
	}
	// Canonical commercial providers from the spec provider matrix are always
	// represented as license-gated unless a stored provider row exists.
	for _, name := range []string{"hopper", "ida", "jeb"} {
		if seenCommercial[name] {
			continue
		}
		spec := commercialProviderSpec[name]
		acked := stringInList(settings.AcknowledgedCommercial, spec.Name)
		reason := "commercial provider is license-gated and never bundled; explicit operator vendor license required"
		if acked {
			reason = "commercial provider license acknowledged; provider binary/verification is not registered"
		}
		resp.LicenseGated = append(resp.LicenseGated, reaProviderView{
			ID:                  spec.Name,
			Name:                spec.Name,
			Kind:                spec.Kind,
			Status:              string(domain.REAProviderLicenseGated),
			Reason:              reason,
			Capabilities:        []string{},
			LicenseJSON:         map[string]any{"commercial": true},
			Commercial:          true,
			LicenseAcknowledged: acked,
		})
	}
	return resp, nil
}

func (s *Server) getREASettings(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	resp, err := s.buildREASettingsResponse(r.Context())
	if err != nil {
		writeV4Err(w, err, "settings not found")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

type reaProviderUpdateRequest struct {
	ID                            string `json:"id"`
	Enabled                       *bool  `json:"enabled,omitempty"`
	AcknowledgeLicense            *bool  `json:"acknowledge_license,omitempty"`
	CommercialLicenseAcknowledged *bool  `json:"commercial_license_acknowledged,omitempty"`
}

type reaSettingsUpdateRequest struct {
	Providers                     []reaProviderUpdateRequest `json:"providers,omitempty"`
	ProviderID                    string                     `json:"provider_id,omitempty"`
	Enabled                       *bool                      `json:"enabled,omitempty"`
	AcknowledgeLicense            *bool                      `json:"acknowledge_license,omitempty"`
	CommercialLicenseAcknowledged *bool                      `json:"commercial_license_acknowledged,omitempty"`
	LabLimits                     *reaLabLimits              `json:"lab_limits,omitempty"`
}

func resolveAckUpdate(primary, alias *bool) (*bool, error) {
	if primary != nil && alias != nil && *primary != *alias {
		return nil, errors.New("conflicting license acknowledgment values")
	}
	if primary != nil {
		return primary, nil
	}
	return alias, nil
}

func (s *Server) updateREASettings(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	var req reaSettingsUpdateRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	settings, err := s.loadV4PlatformSettings(r.Context())
	if err != nil {
		writeV4Err(w, err, "settings not found")
		return
	}
	limits := *settings.LabLimits
	if req.LabLimits != nil {
		merged, merr := mergeREALabLimits(limits, *req.LabLimits)
		if merr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", merr.Error())
			return
		}
		limits = merged
	}
	updates := append([]reaProviderUpdateRequest(nil), req.Providers...)
	if strings.TrimSpace(req.ProviderID) != "" {
		updates = append(updates, reaProviderUpdateRequest{
			ID: req.ProviderID, Enabled: req.Enabled,
			AcknowledgeLicense:            req.AcknowledgeLicense,
			CommercialLicenseAcknowledged: req.CommercialLicenseAcknowledged,
		})
	} else if req.Enabled != nil || req.AcknowledgeLicense != nil || req.CommercialLicenseAcknowledged != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "provider_id is required for provider updates")
		return
	}
	now := s.v4Now()
	updatedProviderIDs := make([]string, 0, len(updates))
	for _, upd := range updates {
		id := strings.TrimSpace(upd.ID)
		if id == "" || id != upd.ID || len(id) > 128 {
			writeError(w, http.StatusBadRequest, "bad_request", "provider id is invalid")
			return
		}
		if strings.ContainsAny(id, "\x00\r\n\t") {
			writeError(w, http.StatusBadRequest, "bad_request", "provider id is invalid")
			return
		}
		ackPtr, aerr := resolveAckUpdate(upd.AcknowledgeLicense, upd.CommercialLicenseAcknowledged)
		if aerr != nil {
			writeError(w, http.StatusBadRequest, "bad_request", aerr.Error())
			return
		}
		provider, gerr := s.deps.Store.GetREAProvider(r.Context(), id)
		if errors.Is(gerr, store.ErrNotFound) {
			// Allow acknowledging a canonical commercial provider that has no
			// registered provider row yet; enable/disable requires a row.
			if _, commercial := commercialSpecFor(id); commercial && ackPtr != nil && upd.Enabled == nil {
				if *ackPtr {
					settings.AcknowledgedCommercial = uniqueStrings(append(settings.AcknowledgedCommercial, id))
				} else {
					filtered := settings.AcknowledgedCommercial[:0]
					for _, v := range settings.AcknowledgedCommercial {
						if !strings.EqualFold(v, id) {
							filtered = append(filtered, v)
						}
					}
					settings.AcknowledgedCommercial = filtered
				}
				updatedProviderIDs = append(updatedProviderIDs, id)
				continue
			}
			writeError(w, http.StatusNotFound, "not_found", "REA provider not found")
			return
		}
		if gerr != nil {
			writeV4Err(w, gerr, "REA provider not found")
			return
		}
		commercial := isCommercialREAProvider(*provider)
		if ackPtr != nil {
			if *ackPtr {
				settings.AcknowledgedCommercial = uniqueStrings(append(settings.AcknowledgedCommercial, id, provider.Name))
			} else {
				filtered := settings.AcknowledgedCommercial[:0]
				for _, v := range settings.AcknowledgedCommercial {
					if !strings.EqualFold(v, id) && !strings.EqualFold(v, provider.Name) {
						filtered = append(filtered, v)
					}
				}
				settings.AcknowledgedCommercial = filtered
			}
		}
		acked := s.commercialAcknowledged(settings, provider.ID, provider.Name)
		targetStatus := provider.Status
		if upd.Enabled != nil {
			if !*upd.Enabled {
				if targetStatus != domain.REAProviderDisabled {
					settings.ProviderPriorStatus[provider.ID] = string(targetStatus)
				}
				targetStatus = domain.REAProviderDisabled
			} else if targetStatus == domain.REAProviderDisabled {
				restored := domain.REAProviderStatus(settings.ProviderPriorStatus[provider.ID])
				if restored.Valid() && restored != domain.REAProviderDisabled {
					targetStatus = restored
				} else {
					targetStatus = domain.REAProviderUnverified
				}
				delete(settings.ProviderPriorStatus, provider.ID)
			}
		}
		if commercial {
			if !acked {
				targetStatus = domain.REAProviderLicenseGated
			} else if targetStatus == domain.REAProviderLicenseGated {
				targetStatus = domain.REAProviderUnverified
			}
		}
		if targetStatus != provider.Status {
			provider.Status = targetStatus
			provider.UpdatedAt = now
			if err := s.deps.Store.UpsertREAProvider(r.Context(), *provider); err != nil {
				writeV4Err(w, err, "REA provider not found")
				return
			}
		}
		updatedProviderIDs = append(updatedProviderIDs, provider.ID)
	}
	settings.LabLimits = &limits
	settings.UpdatedAt = now
	if err := s.saveV4PlatformSettings(r.Context(), settings); err != nil {
		writeV4Err(w, err, "settings not found")
		return
	}
	s.recordOperatorAuditEvent(r, "rea_settings_updated", map[string]any{
		"provider_ids":                  uniqueStrings(updatedProviderIDs),
		"provider_update_count":         len(updates),
		"acknowledged_commercial_count": len(settings.AcknowledgedCommercial),
		"lab_limits_updated":            req.LabLimits != nil,
		"max_concurrent_labs":           limits.MaxConcurrentLabs,
		"max_lab_seconds":               limits.MaxLabSeconds,
		"max_evidence_item_bytes":       limits.MaxEvidenceItemBytes,
		"max_evidence_campaign_bytes":   limits.MaxEvidenceCampaignBytes,
	}, now)
	resp, err := s.buildREASettingsResponse(r.Context())
	if err != nil {
		writeV4Err(w, err, "settings not found")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func validateREAProviderUsable(p *domain.REAProvider, acked bool) error {
	if p == nil {
		return platform.NewError(platform.CodeREAProviderUnavailable, "REA provider is not configured")
	}
	commercial := isCommercialREAProvider(*p)
	if commercial && !acked {
		return platform.NewError(platform.CodeProviderLicenseUnverified, "commercial provider license is not acknowledged")
	}
	switch p.Status {
	case domain.REAProviderDisabled, domain.REAProviderUnavailable, domain.REAProviderSkipped:
		return platform.Errorf(platform.CodeREAProviderUnavailable, "REA provider %q is %s", p.ID, p.Status)
	case domain.REAProviderLicenseGated:
		return platform.Errorf(platform.CodeProviderLicenseUnverified, "REA provider %q is license gated", p.ID)
	}
	if err := reaadapter.ValidatePins(reaadapter.Pins{
		Version: p.Version, NPMIntegrity: p.NPMIntegrity, NodeVersion: p.NodeVersion,
		ImageRef: p.ImageRef, ImageDigest: p.ImageDigest,
	}); err != nil {
		return err
	}
	if p.Status != domain.REAProviderVerified && p.Status != domain.REAProviderAvailable {
		return platform.Errorf(platform.CodeREAProviderUnavailable, "REA provider %q status %s is not verified", p.ID, p.Status)
	}
	return nil
}

func (s *Server) persistREAProbeFailure(ctx context.Context, code string) {
	status := platform.CapabilityUnavailable
	switch code {
	case platform.CodeProviderLicenseUnverified:
		status = platform.CapabilityLicenseGated
	case platform.CodeREAVersionUnverified, platform.CodeREANodeUnsupported, platform.CodeREAIntegrityMismatch:
		status = platform.CapabilityUnverified
	}
	detailRaw, _ := json.Marshal(map[string]any{"error_code": code})
	now := s.v4Now()
	_ = s.deps.Store.UpsertCapability(ctx, domain.Capability{
		Name: string(platform.CapREAProvider), Status: domain.CapabilityStatus(status),
		Reason: v4ErrorMessage(code), DetailJSON: string(detailRaw), UpdatedAt: now,
	})
}

func findREAProviderStatus(providers []reaadapter.ProviderStatus, name, id string) (reaadapter.ProviderStatus, bool) {
	for _, provider := range providers {
		if (name != "" && strings.EqualFold(strings.TrimSpace(provider.Name), strings.TrimSpace(name))) ||
			(id != "" && strings.EqualFold(strings.TrimSpace(provider.Name), strings.TrimSpace(id))) {
			return provider, true
		}
	}
	return reaadapter.ProviderStatus{}, false
}

func (s *Server) probeREAProvider(ctx context.Context, p *domain.REAProvider) (platform.Capability, error) {
	settings, err := s.loadV4PlatformSettings(ctx)
	if err != nil {
		return platform.Capability{}, err
	}
	acked := s.commercialAcknowledged(settings, p.ID, p.Name)
	if err := validateREAProviderUsable(p, acked); err != nil {
		code := platform.Code(err)
		if code != "" {
			s.persistREAProbeFailure(ctx, code)
		}
		return platform.Capability{}, err
	}
	if s.deps.REAAdapter == nil {
		probeErr := platform.NewError(platform.CodeREAProviderUnavailable, "REA adapter is not configured for provider probes")
		s.persistREAProbeFailure(ctx, platform.CodeREAProviderUnavailable)
		return platform.Capability{}, probeErr
	}
	report, derr := s.deps.REAAdapter.Doctor(ctx)
	if derr != nil {
		code := platform.Code(derr)
		if code == "" {
			code = platform.CodeCapabilityProbeFailed
			derr = platform.NewError(code, "REA doctor probe failed")
		}
		s.persistREAProbeFailure(ctx, code)
		return platform.Capability{}, derr
	}
	if strings.TrimSpace(report.Version) != reaadapter.PinnedREAVersion {
		probeErr := platform.Errorf(platform.CodeREAVersionUnverified,
			"REA doctor reported version %q, expected %s", report.Version, reaadapter.PinnedREAVersion)
		s.persistREAProbeFailure(ctx, platform.CodeREAVersionUnverified)
		return platform.Capability{}, probeErr
	}
	if strings.TrimSpace(report.NodeVersion) != reaadapter.PinnedNodeVersion || !report.SupportedRuntime {
		probeErr := platform.Errorf(platform.CodeREANodeUnsupported,
			"REA doctor reported unsupported Node runtime %q", report.NodeVersion)
		s.persistREAProbeFailure(ctx, platform.CodeREANodeUnsupported)
		return platform.Capability{}, probeErr
	}
	providerStatus, ok := findREAProviderStatus(report.Providers, p.Name, p.ID)
	if !ok {
		probeErr := platform.Errorf(platform.CodeREAProviderUnavailable,
			"provider %q was not reported by REA doctor", p.Name)
		s.persistREAProbeFailure(ctx, platform.CodeREAProviderUnavailable)
		return platform.Capability{}, probeErr
	}
	status := platform.CapabilityStatus(strings.TrimSpace(providerStatus.Status))
	if !status.Valid() {
		probeErr := platform.NewError(platform.CodeCapabilityProbeFailed, "REA provider probe returned an unknown status")
		s.persistREAProbeFailure(ctx, platform.CodeCapabilityProbeFailed)
		return platform.Capability{}, probeErr
	}
	if status != platform.CapabilityAvailable {
		probeErr := platform.CapabilityUnavailableError(platform.CapREAProvider, status, providerStatus.Reason)
		s.persistREAProbeFailure(ctx, platform.Code(probeErr))
		return platform.Capability{}, probeErr
	}
	if reportedVersion := strings.TrimSpace(providerStatus.Version); reportedVersion != "" && reportedVersion != p.Version {
		probeErr := platform.Errorf(platform.CodeREAVersionUnverified,
			"REA doctor reported provider version %q, expected %s", reportedVersion, p.Version)
		s.persistREAProbeFailure(ctx, platform.CodeREAVersionUnverified)
		return platform.Capability{}, probeErr
	}
	probeInput, _ := json.Marshal(map[string]any{
		"probe": "rea_provider", "id": p.ID, "version": p.Version,
		"node_version": p.NodeVersion, "image_ref": p.ImageRef,
		"image_digest": p.ImageDigest, "npm_integrity": p.NPMIntegrity,
		"status": p.Status, "license_acknowledged": acked,
		"doctor_version": report.Version, "doctor_node_version": report.NodeVersion,
		"provider_status": providerStatus.Status, "provider_version": providerStatus.Version,
	})
	sum := sha256.Sum256(probeInput)
	now := s.v4Now()
	probeHash := "sha256:" + hex.EncodeToString(sum[:])
	capability := platform.Capability{
		Name: platform.CapREAProvider, Status: platform.CapabilityAvailable,
		ProbeHash: probeHash, VerifiedAt: now, UpdatedAt: now, DetailJSON: "{}",
	}
	if err := s.deps.Store.UpsertCapability(ctx, domain.Capability{
		Name: string(capability.Name), Status: domain.CapabilityStatus(capability.Status),
		Reason: "", DetailJSON: capability.DetailJSON, ProbeHash: capability.ProbeHash,
		VerifiedAt: capability.VerifiedAt, UpdatedAt: now,
	}); err != nil {
		return platform.Capability{}, err
	}
	return capability, nil
}

func (s *Server) writeREAProbeResult(w http.ResponseWriter, r *http.Request, providerID string, capability platform.Capability) {
	r2 := s.v4Redactor()
	view := capabilityViewFromPlatform(capability, r2)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"provider_id": providerID,
		"capability":  view,
		"status":      view.Status,
		"probe_hash":  view.ProbeHash,
		"verified_at": view.VerifiedAt,
	})
}

func (s *Server) recordProbeAudit(r *http.Request, capability, providerID, status, code, probeHash string) {
	now := s.v4Now()
	payload := map[string]any{
		"capability":  capability,
		"provider_id": providerID,
		"status":      status,
	}
	if code != "" {
		payload["error_code"] = code
	}
	if probeHash != "" {
		payload["probe_hash"] = probeHash
	}
	s.recordOperatorAuditEvent(r, "capability_probe_completed", payload, now)
}

func (s *Server) postREAProviderProbe(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	providerID := strings.TrimSpace(chi.URLParam(r, "provider_id"))
	p, err := s.deps.Store.GetREAProvider(r.Context(), providerID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "REA provider not found")
		return
	}
	if err != nil {
		writeV4Err(w, err, "REA provider not found")
		return
	}
	s.recordOperatorAuditEvent(r, "capability_probe_started", map[string]any{
		"capability": string(platform.CapREAProvider), "provider_id": p.ID,
	}, s.v4Now())
	capability, perr := s.probeREAProvider(r.Context(), p)
	if perr != nil {
		code := platform.Code(perr)
		if code == "" {
			code = platform.CodeREAProviderUnavailable
		}
		s.recordProbeAudit(r, string(platform.CapREAProvider), p.ID, string(platform.CapabilityUnavailable), code, "")
		writeV4Err(w, perr, "REA provider not found")
		return
	}
	s.recordProbeAudit(r, string(capability.Name), p.ID, string(capability.Status), "", capability.ProbeHash)
	s.writeREAProbeResult(w, r, p.ID, capability)
}

type capabilityProbeRequest struct {
	ProviderID   string `json:"provider_id,omitempty"`
	EngagementID string `json:"engagement_id,omitempty"`
}

func (s *Server) postCapabilityProbe(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	name := strings.TrimSpace(chi.URLParam(r, "name"))
	if !platform.KnownCapability(platform.CapabilityName(name)) {
		writeError(w, http.StatusNotFound, "not_found", "capability not found")
		return
	}
	var req capabilityProbeRequest
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if strings.TrimSpace(req.EngagementID) != "" {
		if _, err := s.deps.Store.GetEngagement(r.Context(), req.EngagementID); err != nil {
			writeV4Err(w, err, "engagement not found")
			return
		}
	}
	s.recordOperatorAuditEvent(r, "capability_probe_started", map[string]any{
		"capability": name, "provider_id": strings.TrimSpace(req.ProviderID),
	}, s.v4Now())
	if platform.CapabilityName(name) == platform.CapREAProvider {
		var p *domain.REAProvider
		if pid := strings.TrimSpace(req.ProviderID); pid != "" {
			var err error
			p, err = s.deps.Store.GetREAProvider(r.Context(), pid)
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "not_found", "REA provider not found")
				return
			}
			if err != nil {
				writeV4Err(w, err, "REA provider not found")
				return
			}
		} else {
			list, err := s.deps.Store.ListREAProviders(r.Context())
			if err != nil {
				writeV4Err(w, err, "REA provider not found")
				return
			}
			if len(list) == 0 {
				s.recordProbeAudit(r, name, "", string(platform.CapabilityUnavailable), platform.CodeREAProviderUnavailable, "")
				writeV4Code(w, http.StatusConflict, platform.CodeREAProviderUnavailable)
				return
			}
			for i := range list {
				if list[i].Status == domain.REAProviderVerified || list[i].Status == domain.REAProviderAvailable {
					p = &list[i]
					break
				}
			}
			if p == nil {
				p = &list[0]
			}
		}
		capability, err := s.probeREAProvider(r.Context(), p)
		if err != nil {
			code := platform.Code(err)
			if code == "" {
				code = platform.CodeREAProviderUnavailable
			}
			s.recordProbeAudit(r, name, p.ID, string(platform.CapabilityUnavailable), code, "")
			writeV4Err(w, err, "REA provider not found")
			return
		}
		s.recordProbeAudit(r, name, p.ID, string(capability.Status), "", capability.ProbeHash)
		s.writeREAProbeResult(w, r, p.ID, capability)
		return
	}
	if s.deps.CapabilityProber == nil {
		code := platform.CodeCapabilityProbeFailed
		s.recordProbeAudit(r, name, strings.TrimSpace(req.ProviderID), string(platform.CapabilityUnverified), code, "")
		writeV4Code(w, http.StatusConflict, code)
		return
	}
	capability, err := s.deps.CapabilityProber.ProbeCapability(r.Context(), platform.CapabilityName(name), strings.TrimSpace(req.ProviderID))
	if err != nil {
		code := platform.Code(err)
		if code == "" {
			code = platform.CodeCapabilityProbeFailed
		}
		s.recordProbeAudit(r, name, strings.TrimSpace(req.ProviderID), string(platform.CapabilityUnavailable), code, "")
		writeV4Err(w, err, "capability probe failed")
		return
	}
	capability.Name = platform.CapabilityName(name)
	if err := capability.Validate(); err != nil {
		code := platform.CodeCapabilityProbeFailed
		s.recordProbeAudit(r, name, strings.TrimSpace(req.ProviderID), string(platform.CapabilityUnverified), code, "")
		writeV4Code(w, http.StatusConflict, code)
		return
	}
	now := s.v4Now()
	if capability.UpdatedAt.IsZero() {
		capability.UpdatedAt = now
	}
	detail := strings.TrimSpace(capability.DetailJSON)
	if detail == "" {
		detail = "{}"
	}
	if err := s.deps.Store.UpsertCapability(r.Context(), domain.Capability{
		Name: string(capability.Name), Status: domain.CapabilityStatus(capability.Status),
		Reason: capability.Reason, DetailJSON: detail, ProbeHash: capability.ProbeHash,
		VerifiedAt: capability.VerifiedAt, UpdatedAt: capability.UpdatedAt,
	}); err != nil {
		writeV4Err(w, err, "capability probe failed")
		return
	}
	s.recordProbeAudit(r, name, strings.TrimSpace(req.ProviderID), string(capability.Status), "", capability.ProbeHash)
	r2 := s.v4Redactor()
	view := capabilityViewFromPlatform(capability, r2)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"capability":  view,
		"status":      view.Status,
		"probe_hash":  view.ProbeHash,
		"verified_at": view.VerifiedAt,
	})
}

func (s *Server) listCapabilities(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	caps, err := s.buildCapabilityMatrix(r.Context())
	if err != nil {
		writeV4Err(w, err, "capabilities not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": caps})
}

// --- Tool profiles ---

type toolProfileView struct {
	Name             string    `json:"name"`
	TargetKind       string    `json:"target_kind"`
	Kind             string    `json:"kind"`
	ImageRef         string    `json:"image_ref"`
	ImageDigest      string    `json:"image_digest"`
	Status           string    `json:"status"`
	Reason           string    `json:"reason,omitempty"`
	RequirementsJSON any       `json:"requirements_json"`
	CapabilitiesJSON any       `json:"capabilities_json"`
	VerifiedAt       time.Time `json:"verified_at,omitempty"`
	CreatedAt        time.Time `json:"created_at,omitempty"`
	UpdatedAt        time.Time `json:"updated_at,omitempty"`
}

func toolProfileReason(p domain.ToolProfile) string {
	var obj map[string]any
	if err := json.Unmarshal([]byte(p.RequirementsJSON), &obj); err != nil {
		return ""
	}
	reason, _ := obj["reason"].(string)
	return strings.TrimSpace(reason)
}

func (s *Server) toolProfileViewFrom(p domain.ToolProfile) toolProfileView {
	r := s.v4Redactor()
	return toolProfileView{
		Name:             p.Name,
		TargetKind:       string(p.TargetKind),
		Kind:             r.RedactString(p.Kind),
		ImageRef:         r.RedactString(p.ImageRef),
		ImageDigest:      p.ImageDigest,
		Status:           string(p.Status),
		Reason:           r.RedactString(toolProfileReason(p)),
		RequirementsJSON: redactJSONValueForResponse(p.RequirementsJSON, r),
		CapabilitiesJSON: redactJSONValueForResponse(p.CapabilitiesJSON, r),
		VerifiedAt:       p.VerifiedAt,
		CreatedAt:        p.CreatedAt,
		UpdatedAt:        p.UpdatedAt,
	}
}

func (s *Server) declaredRegistryProfile(name string, now time.Time) (domain.ToolProfile, bool) {
	registry := s.deps.Profiles
	if registry == nil {
		registry = &platformapp.ProfileRegistry{}
	}
	profile, ok := registry.Get(name)
	if !ok {
		return domain.ToolProfile{}, false
	}
	reqs, _ := json.Marshal(map[string]any{
		"requires": profile.Requires, "approval": profile.Approval,
		"network": profile.Network, "cleanup": profile.Cleanup,
	})
	caps, _ := json.Marshal(profile.Requires)
	r := s.v4Redactor()
	return domain.ToolProfile{
		Name: name, TargetKind: domain.AppTargetKind(profile.TargetKind), Kind: "lab_profile",
		ImageRef: r.RedactString(profile.ImageRef), Status: domain.ToolProfileDeclared,
		RequirementsJSON: string(reqs), CapabilitiesJSON: string(caps),
		CreatedAt: now, UpdatedAt: now,
	}, true
}

var v4LabProfileNames = []string{
	platformapp.LabProfileAndroidEmulator,
	platformapp.LabProfileAndroidDevice,
	platformapp.LabProfileIOSStatic,
	platformapp.LabProfileElectron,
	platformapp.LabProfileWindowsQEMU,
	platformapp.LabProfileLinuxNative,
	platformapp.LabProfileGameIAP,
	platformapp.LabProfileXenForo,
}

func (s *Server) listToolProfiles(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	rows, err := s.deps.Store.ListToolProfiles(r.Context())
	if err != nil {
		writeV4Err(w, err, "tool profiles not found")
		return
	}
	byName := map[string]domain.ToolProfile{}
	for _, row := range rows {
		byName[row.Name] = row
	}
	views := make([]toolProfileView, 0, len(rows)+len(v4LabProfileNames))
	seen := map[string]bool{}
	now := s.v4Now()
	for _, name := range v4LabProfileNames {
		seen[name] = true
		if row, ok := byName[name]; ok {
			views = append(views, s.toolProfileViewFrom(row))
			continue
		}
		declared, ok := s.declaredRegistryProfile(name, now)
		if !ok {
			continue
		}
		views = append(views, s.toolProfileViewFrom(declared))
	}
	extra := make([]string, 0)
	for name := range byName {
		if !seen[name] {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	for _, name := range extra {
		views = append(views, s.toolProfileViewFrom(byName[name]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": views})
}

func mergeToolProfileReason(requirementsJSON, reason string, r *vault.Redactor) (string, error) {
	obj := map[string]any{}
	trimmed := strings.TrimSpace(requirementsJSON)
	if trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil {
			return "", errors.New("tool profile requirements_json is invalid")
		}
	}
	if reason != "" {
		obj["reason"] = r.RedactString(reason)
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// persistToolProfileFailureOutcome records an unavailable/license_gated/skipped
// outcome without fabricating an image digest. The reason is persisted inside
// requirements_json (tool_profiles has no reason column) and exposed by the
// API view. The profile must already be in pulling status.
func (s *Server) persistToolProfileFailureOutcome(ctx context.Context, profile domain.ToolProfile, status domain.ToolProfileStatus, digest, reason string, now time.Time) (domain.ToolProfile, error) {
	updated := profile
	updated.Status = status
	updated.ImageDigest = strings.TrimSpace(digest)
	updated.VerifiedAt = time.Time{}
	updated.UpdatedAt = now
	reqs, err := mergeToolProfileReason(profile.RequirementsJSON, reason, s.v4Redactor())
	if err != nil {
		return domain.ToolProfile{}, err
	}
	updated.RequirementsJSON = reqs
	if err := updated.Validate(); err != nil {
		return domain.ToolProfile{}, platform.Wrap(platform.CodeCapabilityProbeFailed, err, "invalid tool profile outcome")
	}
	_, err = s.deps.Store.DB().ExecContext(ctx,
		`UPDATE tool_profiles SET status=?, image_digest=?, verified_at=?, requirements_json=?, updated_at=? WHERE name=?`,
		string(updated.Status), updated.ImageDigest, "",
		updated.RequirementsJSON, updated.UpdatedAt.UTC().Format(v4APIStoreTimeLayout), updated.Name)
	if err != nil {
		return domain.ToolProfile{}, err
	}
	saved, err := s.deps.Store.GetToolProfile(ctx, updated.Name)
	if err != nil {
		return domain.ToolProfile{}, err
	}
	return *saved, nil
}

func (s *Server) postToolProfileVerify(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	name := strings.TrimSpace(chi.URLParam(r, "name"))
	profile, err := s.deps.Store.GetToolProfile(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		now := s.v4Now()
		declared, ok := s.declaredRegistryProfile(name, now)
		if !ok {
			writeError(w, http.StatusNotFound, "not_found", "tool profile not found")
			return
		}
		if err := s.deps.Store.UpsertToolProfile(r.Context(), declared); err != nil {
			writeV4RequestErr(w, err, "tool profile not found")
			return
		}
		profile, err = s.deps.Store.GetToolProfile(r.Context(), name)
		if err != nil {
			writeV4Err(w, err, "tool profile not found")
			return
		}
	} else if err != nil {
		writeV4Err(w, err, "tool profile not found")
		return
	}
	switch profile.Status {
	case domain.ToolProfileAvailable, domain.ToolProfileUnavailable,
		domain.ToolProfileLicenseGated, domain.ToolProfileSkipped:
		writeJSON(w, http.StatusOK, s.toolProfileViewFrom(*profile))
		return
	case domain.ToolProfileVerified:
		now := s.v4Now()
		if err := s.deps.Store.UpdateToolProfileStatus(r.Context(), profile.Name, domain.ToolProfileAvailable, profile.ImageDigest, now); err != nil {
			writeV4Err(w, err, "tool profile not found")
			return
		}
		updated, gerr := s.deps.Store.GetToolProfile(r.Context(), profile.Name)
		if gerr != nil {
			writeV4Err(w, gerr, "tool profile not found")
			return
		}
		s.recordOperatorAuditEvent(r, "tool_profile_verified", map[string]any{
			"name": updated.Name, "status": string(updated.Status), "image_digest": updated.ImageDigest,
		}, now)
		writeJSON(w, http.StatusOK, s.toolProfileViewFrom(*updated))
		return
	}
	if s.deps.ToolProfileVerifier == nil {
		writeV4Code(w, http.StatusConflict, platform.CodeCapabilityProbeFailed)
		return
	}
	if strings.TrimSpace(profile.ImageRef) == "" {
		writeV4Code(w, http.StatusConflict, platform.CodeCapabilityProbeFailed)
		return
	}
	digest, status, reason, verr := s.deps.ToolProfileVerifier.VerifyToolProfile(r.Context(), *profile)
	if verr != nil {
		code := platform.Code(verr)
		if code == "" {
			code = platform.CodeCapabilityProbeFailed
			verr = platform.NewError(code, "tool profile verification failed")
		}
		writeV4Err(w, verr, "tool profile not found")
		return
	}
	if status == "" {
		status = domain.ToolProfileAvailable
	}
	now := s.v4Now()
	red := s.v4Redactor()
	reason = strings.TrimSpace(red.RedactString(reason))
	switch status {
	case domain.ToolProfileAvailable, domain.ToolProfileVerified:
		if !v4SHA256RefRE.MatchString(strings.TrimSpace(digest)) {
			writeV4Code(w, http.StatusConflict, platform.CodeCapabilityProbeFailed)
			return
		}
		if profile.Status == domain.ToolProfileDeclared {
			if err := s.deps.Store.UpdateToolProfileStatus(r.Context(), profile.Name, domain.ToolProfilePulling, "", time.Time{}); err != nil {
				writeV4Err(w, err, "tool profile not found")
				return
			}
			profile.Status = domain.ToolProfilePulling
		}
		if err := s.deps.Store.UpdateToolProfileStatus(r.Context(), profile.Name, domain.ToolProfileVerified, digest, now); err != nil {
			writeV4Err(w, err, "tool profile not found")
			return
		}
		if status == domain.ToolProfileAvailable {
			if err := s.deps.Store.UpdateToolProfileStatus(r.Context(), profile.Name, domain.ToolProfileAvailable, digest, now); err != nil {
				writeV4Err(w, err, "tool profile not found")
				return
			}
		}
	case domain.ToolProfileUnavailable, domain.ToolProfileLicenseGated, domain.ToolProfileSkipped:
		digest = strings.TrimSpace(digest)
		if digest != "" && !v4SHA256RefRE.MatchString(digest) {
			writeV4Code(w, http.StatusConflict, platform.CodeCapabilityProbeFailed)
			return
		}
		if reason == "" {
			switch status {
			case domain.ToolProfileUnavailable:
				reason = "tool profile image is unavailable"
			case domain.ToolProfileLicenseGated:
				reason = "commercial license is gated; operator acknowledgment and verification required"
			case domain.ToolProfileSkipped:
				reason = "tool profile was skipped"
			}
		}
		if profile.Status == domain.ToolProfileDeclared {
			if err := s.deps.Store.UpdateToolProfileStatus(r.Context(), profile.Name, domain.ToolProfilePulling, "", time.Time{}); err != nil {
				writeV4Err(w, err, "tool profile not found")
				return
			}
			profile.Status = domain.ToolProfilePulling
		}
		updatedPtr, perr := s.persistToolProfileFailureOutcome(r.Context(), *profile, status, digest, reason, now)
		if perr != nil {
			writeV4Err(w, perr, "tool profile not found")
			return
		}
		s.recordOperatorAuditEvent(r, "tool_profile_verified", map[string]any{
			"name": updatedPtr.Name, "status": string(updatedPtr.Status), "reason": toolProfileReason(updatedPtr),
		}, now)
		writeJSON(w, http.StatusOK, s.toolProfileViewFrom(updatedPtr))
		return
	default:
		writeV4Code(w, http.StatusConflict, platform.CodeCapabilityProbeFailed)
		return
	}
	updated, gerr := s.deps.Store.GetToolProfile(r.Context(), profile.Name)
	if gerr != nil {
		writeV4Err(w, gerr, "tool profile not found")
		return
	}
	s.recordOperatorAuditEvent(r, "tool_profile_verified", map[string]any{
		"name": updated.Name, "status": string(updated.Status), "image_digest": updated.ImageDigest,
	}, now)
	writeJSON(w, http.StatusOK, s.toolProfileViewFrom(*updated))
}
