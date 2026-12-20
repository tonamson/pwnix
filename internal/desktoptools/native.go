package desktoptools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	stdpath "path"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/labrunner"
	"pwnix/internal/platform"
	"pwnix/internal/reaadapter"
	"pwnix/internal/vault"
)

const (
	// DefaultNativeMaxBytes bounds provider output imported into NativeReport.
	DefaultNativeMaxBytes int64 = 1 << 20
	maxNativeFacts              = 64
	maxNativeEvidenceIDs        = 64
	maxNativeFieldBytes         = 512
	maxNativeLimitations        = 32
	maxNativeReasonBytes        = 256
	defaultNativeTimeout        = 2 * time.Minute
)

// NativeAnalysisReport is the bounded, redacted native-analysis output from an
// allowlisted provider (rea, ghidra, objdump, rizin). It never contains fake
// facts: a missing or unavailable provider produces capability_skip instead.
// The exported function NativeReport returns this report type (Go does not
// permit a function and type to share the same package-scope identifier).
type NativeAnalysisReport struct {
	Provider     string   `json:"provider"`
	Format       string   `json:"format,omitempty"`
	Architecture string   `json:"architecture,omitempty"`
	Facts        []string `json:"facts,omitempty"`
	EvidenceIDs  []string `json:"evidence_ids,omitempty"`
	Limitations  []string `json:"limitations,omitempty"`
}

// NativeOptions injects the isolated provider backends. Zero values fail
// closed with capability_skip and never fall back to host execution.
type NativeOptions struct {
	REA      reaadapter.Adapter
	Exec     reaadapter.Executor
	MaxBytes int64
	Now      func() time.Time
}

// NativeAnalyzer dispatches native artifact analysis across allowlisted
// providers with explicit fallback and bounded output.
type NativeAnalyzer struct {
	opts NativeOptions
}

// NewNativeAnalyzer constructs a NativeAnalyzer with the supplied isolated
// backends.
func NewNativeAnalyzer(opts NativeOptions) *NativeAnalyzer {
	return &NativeAnalyzer{opts: opts}
}

// NativeReport runs the default fail-closed desktop native analysis adapter.
// Without an injected isolated backend it returns capability_skip.
func NativeReport(ctx context.Context, path string, provider string) (NativeAnalysisReport, error) {
	return NativeReportWith(ctx, path, provider, NativeOptions{})
}

// NativeReportWith runs desktop native analysis with explicit isolated
// backends (REA adapter and/or fixed-argv executor).
func NativeReportWith(ctx context.Context, path string, provider string, opts NativeOptions) (NativeAnalysisReport, error) {
	return NewNativeAnalyzer(opts).Report(ctx, path, provider)
}

// Report implements provider dispatch and fallback for NativeAnalyzer.
func (a *NativeAnalyzer) Report(ctx context.Context, artifactPath string, provider string) (NativeAnalysisReport, error) {
	normalized, err := normalizeNativeProvider(provider)
	if err != nil {
		limitations := []string{truncateUTF8Bytes(strings.TrimSpace(err.Error()), maxNativeReasonBytes)}
		return NativeAnalysisReport{Limitations: limitations}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cleanedPath, err := validateNativeArtifactPath(artifactPath)
	if err != nil {
		return NativeAnalysisReport{Limitations: []string{truncateUTF8Bytes(err.Error(), maxNativeReasonBytes)}}, err
	}
	order := nativeProviderOrder(normalized)
	limitations := make([]string, 0, len(order))
	for _, candidate := range order {
		var (
			report     NativeAnalysisReport
			attemptErr error
		)
		switch candidate {
		case "rea", "ghidra":
			report, attemptErr = a.runREAProvider(ctx, cleanedPath, candidate)
		case "objdump", "rizin":
			report, attemptErr = a.runExecProvider(ctx, cleanedPath, candidate)
		default:
			attemptErr = fmt.Errorf("provider %q is not executable", candidate)
		}
		if attemptErr == nil {
			report.Provider = candidate
			report.Limitations = appendNativeLimitations(report.Limitations, limitations...)
			return report, nil
		}
		reason := sanitizeNativeText(attemptErr.Error(), maxNativeReasonBytes)
		if reason == "" {
			reason = "unavailable"
		}
		limitations = appendNativeLimitation(limitations,
			fmt.Sprintf("provider %s unavailable: %s", candidate, reason))
		if ctx.Err() != nil {
			limitations = appendNativeLimitation(limitations, "analysis context canceled")
			break
		}
	}
	detail := "no desktop native analysis provider available"
	if len(limitations) > 0 {
		detail += ": " + strings.Join(limitations, "; ")
	}
	detail = truncateUTF8Bytes(detail, 2048)
	return NativeAnalysisReport{Limitations: limitations}, platform.NewError(platform.CodeCapabilitySkip, detail)
}

func normalizeNativeProvider(raw string) (string, error) {
	provider := strings.ToLower(strings.TrimSpace(raw))
	if provider == "" || provider == "auto" {
		return "auto", nil
	}
	switch provider {
	case "rea", "ghidra", "objdump", "rizin":
		return provider, nil
	case "hopper", "ida", "jeb":
		return "", platform.Errorf(platform.CodeCapabilitySkip,
			"native provider %q is a commercial license-gated provider; it is never bundled or executed without an explicit license acknowledgment", provider)
	default:
		return "", platform.Errorf(platform.CodeUnsupportedTargetKind,
			"native provider %q is not supported; allowed providers are rea, ghidra, objdump, rizin", raw)
	}
}

func nativeProviderOrder(normalized string) []string {
	canonical := []string{"rea", "ghidra", "objdump", "rizin"}
	if normalized == "" || normalized == "auto" {
		return canonical
	}
	order := make([]string, 0, len(canonical))
	order = append(order, normalized)
	for _, candidate := range canonical {
		if candidate != normalized {
			order = append(order, candidate)
		}
	}
	return order
}

func validateNativeArtifactPath(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" || value != raw || !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n") {
		return "", platform.NewError(platform.CodeAppArtifactInvalid, "native artifact path is invalid")
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", platform.NewError(platform.CodeAppArtifactInvalid, "native artifact path contains control characters")
		}
	}
	if strings.ContainsAny(value, ":\\") {
		return "", platform.NewError(platform.CodeAppArtifactInvalid, "native artifact path must not contain a drive marker or backslash")
	}
	lower := strings.ToLower(value)
	for _, blocked := range []string{"host.docker.internal", "gateway.docker.internal", "telegram_bot_token"} {
		if strings.Contains(lower, blocked) {
			return "", platform.NewError(platform.CodeAppArtifactInvalid, "native artifact path references a host or secret endpoint")
		}
	}
	if strings.Contains(value, "..") {
		return "", platform.NewError(platform.CodeAppArtifactInvalid, "native artifact path must not traverse outside the artifact mount")
	}
	mount := reaadapter.ArtifactMountPath
	cleaned := stdpath.Clean(value)
	if cleaned != value || !strings.HasPrefix(cleaned, mount+"/") || len(cleaned) <= len(mount)+1 {
		return "", platform.Errorf(platform.CodeAppArtifactInvalid,
			"native artifact path must be a clean path under %s", mount)
	}
	return cleaned, nil
}
func (a *NativeAnalyzer) maxBytes() int64 {
	if a == nil || a.opts.MaxBytes <= 0 {
		return DefaultNativeMaxBytes
	}
	if a.opts.MaxBytes > reaadapter.MaxEvidenceBytes {
		return reaadapter.MaxEvidenceBytes
	}
	return a.opts.MaxBytes
}

func (a *NativeAnalyzer) now() time.Time {
	if a != nil && a.opts.Now != nil {
		return a.opts.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *NativeAnalyzer) runREAProvider(ctx context.Context, path string, providerName string) (NativeAnalysisReport, error) {
	if a == nil || a.opts.REA == nil {
		return NativeAnalysisReport{}, errors.New("isolated REA adapter is not configured")
	}
	if providerName == "ghidra" {
		doctor, err := a.opts.REA.Doctor(ctx)
		if err != nil {
			return NativeAnalysisReport{}, fmt.Errorf("REA doctor failed: %s", sanitizeNativeText(err.Error(), maxNativeReasonBytes))
		}
		found := false
		available := false
		reason := ""
		for _, provider := range doctor.Providers {
			if strings.EqualFold(strings.TrimSpace(provider.Name), "ghidra") {
				found = true
				status := platform.CapabilityStatus(strings.TrimSpace(provider.Status))
				available = status == platform.CapabilityAvailable
				reason = sanitizeNativeText(provider.Reason, maxNativeReasonBytes)
				break
			}
		}
		if !found {
			return NativeAnalysisReport{}, errors.New("ghidra provider is missing from the REA doctor report")
		}
		if !available {
			if reason == "" {
				reason = "ghidra provider is not available"
			}
			return NativeAnalysisReport{}, fmt.Errorf("ghidra provider is unavailable: %s", reason)
		}
	}
	result, err := a.opts.REA.Analyze(ctx, reaadapter.Request{
		TargetKind:   "desktop_native",
		Command:      "inspect-artifact",
		ArtifactPath: path,
		MaxBytes:     a.maxBytes(),
		Timeout:      defaultNativeTimeout,
	})
	if err != nil {
		return NativeAnalysisReport{}, err
	}
	report := nativeReportFromREA(providerName, result, a.maxBytes())
	if providerName == "ghidra" {
		report.Limitations = appendNativeLimitation(report.Limitations,
			"ghidra provider reported available by REA doctor; analysis delegated to isolated REA inspect-artifact")
	}
	if len(report.Facts) == 0 && len(report.EvidenceIDs) == 0 {
		return NativeAnalysisReport{}, errors.New("REA provider returned no bounded facts or evidence IDs")
	}
	return report, nil
}

func nativeReportFromREA(providerName string, result reaadapter.Result, maxBytes int64) NativeAnalysisReport {
	redactor := vault.NewRedactor()
	report := NativeAnalysisReport{Provider: providerName}
	for _, fact := range result.Facts {
		if len(report.Facts) >= maxNativeFacts {
			report.Limitations = appendNativeLimitation(report.Limitations,
				fmt.Sprintf("facts truncated to %d entries", maxNativeFacts))
			break
		}
		summary := strings.TrimSpace(fact.Summary)
		if summary == "" {
			summary = strings.TrimSpace(fact.Value)
		}
		if summary == "" {
			continue
		}
		if fact.Kind != "" {
			summary = fact.Kind + ": " + summary
		} else if fact.Key != "" {
			summary = fact.Key + ": " + summary
		}
		summary = sanitizeNativeText(summary, maxNativeFieldBytes, redactor)
		if summary == "" {
			continue
		}
		report.Facts = append(report.Facts, summary)
		lowerKey := strings.ToLower(fact.Kind + " " + fact.Key)
		if report.Architecture == "" && strings.Contains(lowerKey, "arch") {
			report.Architecture = sanitizeNativeText(strings.TrimSpace(firstNonEmpty(fact.Summary, fact.Value)), 128, redactor)
		}
		if report.Format == "" && strings.Contains(lowerKey, "format") {
			report.Format = sanitizeNativeText(strings.TrimSpace(firstNonEmpty(fact.Summary, fact.Value)), 128, redactor)
		}
	}
	for _, id := range result.EvidenceIDs {
		if len(report.EvidenceIDs) >= maxNativeEvidenceIDs {
			report.Limitations = appendNativeLimitation(report.Limitations,
				fmt.Sprintf("evidence IDs truncated to %d entries", maxNativeEvidenceIDs))
			break
		}
		id = sanitizeNativeToken(id, 128)
		if id != "" {
			report.EvidenceIDs = append(report.EvidenceIDs, id)
		}
	}
	for _, limitation := range result.Limitations {
		report.Limitations = appendNativeLimitation(report.Limitations,
			sanitizeNativeText(limitation, maxNativeFieldBytes, redactor))
	}
	if int64(len(result.EvidenceJSON)) > maxBytes && maxBytes > 0 {
		report.Limitations = appendNativeLimitation(report.Limitations,
			fmt.Sprintf("REA evidence JSON truncated to %d byte report bound", maxBytes))
	}
	if report.Facts == nil {
		report.Facts = []string{}
	}
	if report.EvidenceIDs == nil {
		report.EvidenceIDs = []string{}
	}
	return report
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func (a *NativeAnalyzer) runExecProvider(ctx context.Context, path string, providerName string) (NativeAnalysisReport, error) {
	if a == nil || a.opts.Exec == nil {
		return NativeAnalysisReport{}, errors.New("isolated provider executor is not configured")
	}
	var (
		probe []string
		argv  []string
	)
	switch providerName {
	case "objdump":
		probe = []string{"objdump", "--version"}
		argv = []string{"objdump", "-f", path}
	case "rizin":
		probe = []string{"rizin", "-v"}
		argv = []string{"rizin", "-q", "-c", "iIj", path}
	default:
		return NativeAnalysisReport{}, fmt.Errorf("provider %q is not executable", providerName)
	}
	probeOut, probeErrOut, err := a.opts.Exec.Run(ctx, probe, nil)
	if err != nil || strings.TrimSpace(string(probeOut)+string(probeErrOut)) == "" {
		return NativeAnalysisReport{}, fmt.Errorf("%s availability probe failed", providerName)
	}
	stdout, _, err := a.opts.Exec.Run(ctx, argv, nil)
	if err != nil {
		return NativeAnalysisReport{}, fmt.Errorf("%s analysis command failed", providerName)
	}
	if len(strings.TrimSpace(string(stdout))) == 0 {
		return NativeAnalysisReport{}, fmt.Errorf("%s returned no analysis output", providerName)
	}
	report := parseNativeExecOutput(providerName, stdout, a.maxBytes())
	if len(report.Facts) == 0 && report.Format == "" && report.Architecture == "" && len(report.EvidenceIDs) == 0 {
		return NativeAnalysisReport{}, fmt.Errorf("%s returned no usable analysis output", providerName)
	}
	return report, nil
}

func parseNativeExecOutput(providerName string, stdout []byte, maxBytes int64) NativeAnalysisReport {
	limitations := make([]string, 0, 2)
	if maxBytes > 0 && int64(len(stdout)) > maxBytes {
		stdout = stdout[:maxBytes]
		limitations = appendNativeLimitation(limitations,
			fmt.Sprintf("provider output truncated to %d bytes", maxBytes))
	}
	redactor := vault.NewRedactor()
	report := NativeAnalysisReport{Provider: providerName, Limitations: limitations}

	if providerName == "rizin" {
		var doc map[string]any
		if json.Unmarshal(stdout, &doc) == nil {
			if value, ok := doc["arch"].(string); ok {
				report.Architecture = sanitizeNativeText(value, 128, redactor)
			}
			if value, ok := doc["format"].(string); ok {
				report.Format = sanitizeNativeText(value, 128, redactor)
			}
			if value, ok := doc["class"].(string); ok && report.Format == "" {
				report.Format = sanitizeNativeText(value, 128, redactor)
			}
		}
	}

	text := strings.ToValidUTF8(string(stdout), "\uFFFD")
	lines := strings.Split(text, "\n")
	const maxLines = 512
	for index, line := range lines {
		if index >= maxLines {
			report.Limitations = appendNativeLimitation(report.Limitations,
				fmt.Sprintf("provider output truncated to %d lines", maxLines))
			break
		}
		line = strings.TrimSpace(sanitizeNativeText(line, maxNativeFieldBytes, redactor))
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if providerName == "objdump" {
			if strings.HasPrefix(lower, "file format ") && report.Format == "" {
				report.Format = strings.TrimSpace(line[len("file format "):])
			}
			if strings.HasPrefix(lower, "architecture:") && report.Architecture == "" {
				report.Architecture = strings.TrimSpace(line[len("architecture:"):])
			}
		}
		if len(report.Facts) < maxNativeFacts {
			report.Facts = append(report.Facts, line)
		} else if !hasNativeLimitation(report.Limitations, "facts truncated") {
			report.Limitations = appendNativeLimitation(report.Limitations,
				fmt.Sprintf("facts truncated to %d entries", maxNativeFacts))
		}
	}
	if report.Facts == nil {
		report.Facts = []string{}
	}
	return report
}

func hasNativeLimitation(limitations []string, substring string) bool {
	for _, limitation := range limitations {
		if strings.Contains(limitation, substring) {
			return true
		}
	}
	return false
}

func sanitizeNativeText(raw string, maxBytes int, redactors ...*vault.Redactor) string {
	var redactor *vault.Redactor
	if len(redactors) > 0 {
		redactor = redactors[0]
	}
	if redactor == nil {
		redactor = vault.NewRedactor()
	}
	text := strings.ToValidUTF8(raw, "\uFFFD")
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r):
		default:
			b.WriteRune(r)
		}
	}
	sanitized := strings.TrimSpace(b.String())
	if redactor != nil {
		sanitized = redactor.RedactString(sanitized)
	}
	if maxBytes > 0 && len(sanitized) > maxBytes {
		sanitized = truncateUTF8Bytes(sanitized, maxBytes)
	}
	return sanitized
}

func sanitizeNativeToken(raw string, maxBytes int) string {
	value := strings.TrimSpace(raw)
	if value == "" || len(value) > maxBytes {
		if len(value) > maxBytes {
			value = value[:maxBytes]
		}
	}
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-', r == ':':
			b.WriteRune(r)
		}
	}
	return b.String()
}

func appendNativeLimitation(base []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" || len(base) >= maxNativeLimitations {
		return base
	}
	for _, existing := range base {
		if existing == value {
			return base
		}
	}
	return append(base, value)
}

func appendNativeLimitations(base []string, additions ...string) []string {
	for _, addition := range additions {
		base = appendNativeLimitation(base, addition)
	}
	return base
}

// --- Desktop capability probes (QEMU/Wine/macOS/platform limits) ---

const (
	// CapabilityWindowsQEMU and CapabilityWindowsWine are explicit Windows
	// lab capability rows; CapabilityMacOSNative is the explicit macOS limit.
	CapabilityWindowsQEMU platform.CapabilityName = "windows_qemu"
	CapabilityWindowsWine platform.CapabilityName = "windows_wine"
	CapabilityMacOSNative platform.CapabilityName = "macos_native"
)

// RunnerAvailability is the subset of labrunner.Runner used by capability
// probes. Both labrunner.QEMURunnerAdapter and labrunner.WineRunner implement
// it; tests inject fakes.
type RunnerAvailability interface {
	Available(ctx context.Context) (labrunner.Availability, error)
}

// DesktopCapability is one desktop capability probe row carrying a canonical
// fail-closed error code when the capability is not available.
type DesktopCapability struct {
	Name       platform.CapabilityName   `json:"name"`
	Status     platform.CapabilityStatus `json:"status"`
	Reason     string                    `json:"reason,omitempty"`
	Code       string                    `json:"code,omitempty"`
	VerifiedAt time.Time                 `json:"verified_at,omitempty"`
	ProbeHash  string                    `json:"probe_hash,omitempty"`
}

// Platform converts the row to the canonical platform capability shape.
func (c DesktopCapability) Platform() platform.Capability {
	return platform.Capability{
		Name:       c.Name,
		Status:     c.Status,
		Reason:     c.Reason,
		ProbeHash:  c.ProbeHash,
		VerifiedAt: c.VerifiedAt,
	}
}

// Validate enforces the canonical capability invariants plus a canonical error
// code for every unavailable/skipped/unverified/license-gated row.
func (c DesktopCapability) Validate() error {
	if err := c.Platform().Validate(); err != nil {
		return err
	}
	if c.Code != "" && !platform.ValidErrorCode(c.Code) {
		return fmt.Errorf("desktop capability %s has non-canonical code %q", c.Name, c.Code)
	}
	if c.Status == platform.CapabilityAvailable {
		if c.Code != "" {
			return fmt.Errorf("desktop capability %s is available but has error code %q", c.Name, c.Code)
		}
		return nil
	}
	if c.Code == "" {
		return fmt.Errorf("desktop capability %s status %s requires a canonical error code", c.Name, c.Status)
	}
	if strings.TrimSpace(c.Reason) == "" {
		return fmt.Errorf("desktop capability %s requires a truthful reason", c.Name)
	}
	return nil
}

// DesktopProbeOptions selects runners and host OS for capability rows.
type DesktopProbeOptions struct {
	QEMU   RunnerAvailability
	Wine   RunnerAvailability
	HostOS string
	Now    func() time.Time
}

// ProbeQEMU reports QEMU availability through the provided runner. A nil runner
// uses the baseline labrunner.QEMURunnerAdapter which honestly reports
// unavailable.
func ProbeQEMU(ctx context.Context, runner RunnerAvailability) DesktopCapability {
	return probeRunnerCapability(ctx, CapabilityWindowsQEMU, platform.CodeQEMUUnavailable,
		"QEMU runtime is not installed or not configured", runner, defaultQEMURunner(), time.Now().UTC())
}

// ProbeWine reports Wine availability through the provided runner. A nil runner
// uses a WineRunner without a configured dind engine, which honestly reports
// unavailable.
func ProbeWine(ctx context.Context, runner RunnerAvailability) DesktopCapability {
	return probeRunnerCapability(ctx, CapabilityWindowsWine, platform.CodeWineUnavailable,
		"Wine runtime is not installed or not configured", runner, defaultWineRunner(), time.Now().UTC())
}

// RequireQEMU fails closed with qemu_unavailable unless the probe reports
// available.
func RequireQEMU(ctx context.Context, runner RunnerAvailability) error {
	row := ProbeQEMU(ctx, runner)
	if row.Status == platform.CapabilityAvailable {
		return nil
	}
	code := row.Code
	if code == "" {
		code = platform.CodeQEMUUnavailable
	}
	return platform.NewError(code, row.Reason)
}

// RequireWine fails closed with wine_unavailable unless the probe reports
// available.
func RequireWine(ctx context.Context, runner RunnerAvailability) error {
	row := ProbeWine(ctx, runner)
	if row.Status == platform.CapabilityAvailable {
		return nil
	}
	code := row.Code
	if code == "" {
		code = platform.CodeWineUnavailable
	}
	return platform.NewError(code, row.Reason)
}

func defaultQEMURunner() RunnerAvailability {
	return labrunner.NewQEMURunnerAdapter()
}

func defaultWineRunner() RunnerAvailability {
	runner, err := labrunner.NewWineRunner(nil, nil, "")
	if err != nil {
		return nil
	}
	return runner
}

func probeRunnerCapability(ctx context.Context, name platform.CapabilityName, code string, defaultReason string, override RunnerAvailability, fallback RunnerAvailability, now time.Time) DesktopCapability {
	runner := override
	if runner == nil {
		runner = fallback
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if runner == nil {
		return DesktopCapability{
			Name:   name,
			Status: platform.CapabilitySkipped,
			Reason: defaultReason,
			Code:   code,
		}
	}
	availability, err := runner.Available(ctx)
	if err != nil {
		if availability.Reason == "" {
			availability.Reason = sanitizeNativeText(err.Error(), maxNativeReasonBytes)
		}
		if availability.Reason == "" {
			availability.Reason = defaultReason
		}
		return DesktopCapability{
			Name:   name,
			Status: platform.CapabilitySkipped,
			Reason: availability.Reason,
			Code:   code,
		}
	}
	if !availability.Available {
		reason := sanitizeNativeText(availability.Reason, maxNativeReasonBytes)
		if reason == "" {
			reason = defaultReason
		}
		return DesktopCapability{
			Name:   name,
			Status: platform.CapabilitySkipped,
			Reason: reason,
			Code:   code,
		}
	}
	reason := sanitizeNativeText(availability.Reason, maxNativeReasonBytes)
	if reason == "" {
		reason = "runner probe reported available"
	}
	sum := sha256.Sum256([]byte(string(name) + "|available|" + reason))
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return DesktopCapability{
		Name:       name,
		Status:     platform.CapabilityAvailable,
		Reason:     reason,
		VerifiedAt: now.UTC(),
		ProbeHash:  "sha256:" + hex.EncodeToString(sum[:]),
	}
}

// ProbeMacOSNative reports the explicit macOS native limit: macOS native
// dynamic analysis requires a macOS host with an approved host adapter. No
// approved host adapter is implemented, so the row is always capability_skip
// and no host execution of untrusted binaries is performed.
func ProbeMacOSNative(hostOS string) DesktopCapability {
	host := strings.ToLower(strings.TrimSpace(hostOS))
	if host == "" {
		host = runtime.GOOS
	}
	reason := "macOS native dynamic analysis requires a macOS host with an approved host adapter; no approved macOS host adapter is configured; static-only capability_skip; no host execution of untrusted binaries (host=" + host + ")"
	return DesktopCapability{
		Name:   CapabilityMacOSNative,
		Status: platform.CapabilitySkipped,
		Reason: reason,
		Code:   platform.CodeCapabilitySkip,
	}
}

// DesktopCapabilities returns the explicit desktop capability matrix rows:
// desktop_lab (Electron/CEF/CDP), windows_qemu, windows_wine and macos_native.
func DesktopCapabilities(ctx context.Context, opts DesktopProbeOptions) []DesktopCapability {
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	desktopLab := DesktopCapability{
		Name:   platform.CapDesktopLab,
		Status: platform.CapabilityUnverified,
		Reason: "Electron/CEF/CDP desktop lab is lazy: pwnix-desktop-tools:local is built on first authorized use and loopback CDP probing requires an approved lab endpoint (desktop_dynamic approval); no live desktop lab probe is reported available here",
		Code:   platform.CodeDesktopLabUnavailable,
	}
	qemu := probeRunnerCapability(ctx, CapabilityWindowsQEMU, platform.CodeQEMUUnavailable,
		"QEMU runtime is not installed or not configured", opts.QEMU, defaultQEMURunner(), now)
	wine := probeRunnerCapability(ctx, CapabilityWindowsWine, platform.CodeWineUnavailable,
		"Wine runtime is not installed or not configured", opts.Wine, defaultWineRunner(), now)
	macos := ProbeMacOSNative(opts.HostOS)
	return []DesktopCapability{desktopLab, qemu, wine, macos}
}
