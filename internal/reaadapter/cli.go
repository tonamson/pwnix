package reaadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pwnix/internal/platform"
)

// CLIAdapter runs fixed, allowlisted `rea` commands through an isolated
// executor. It never invokes a shell, host MCP server or host environment.
type CLIAdapter struct {
	exec Executor
	pins Pins
}

// NewCLI constructs the CLI adapter with the canonical REAPins.
func NewCLI(exec Executor) Adapter { return NewCLIAdapter(exec) }

// NewCLIAdapter constructs a concrete CLI adapter with REAPins.
func NewCLIAdapter(exec Executor) *CLIAdapter {
	return &CLIAdapter{exec: exec, pins: REAPins}
}

// NewCLIWithPins constructs a concrete CLI adapter with explicit pins for
// tests or fail-closed pin validation.
func NewCLIWithPins(exec Executor, pins Pins) *CLIAdapter {
	return &CLIAdapter{exec: exec, pins: pins}
}

// Pins returns a copy of the adapter pin record.
func (a *CLIAdapter) Pins() Pins { return a.pins }

type resolvedRequest struct {
	command      string
	artifactPath string
	table        string
	rowLimit     int
	endpoint     string
	targetID     string
}

var (
	sqliteTablePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	electronTargetRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	loopbackSchemes    = map[string]bool{"http": true, "https": true, "ws": true, "wss": true}
	diagnosticCodeRe   = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

// Argv validates req and returns the fixed argv for the allowlisted REA CLI
// command. No shell, network flags, host MCP configuration or secrets are
// ever included.
func (a *CLIAdapter) Argv(req Request) ([]string, error) {
	resolved, err := resolveRequest(req)
	if err != nil {
		return nil, err
	}
	artifact := resolved.artifactPath
	switch resolved.command {
	case "inspect-artifact":
		return []string{"rea", "inspect-artifact", artifact, "--detail", "complete", "--no-retain", "--json"}, nil
	case "analyze-javascript-application":
		return []string{"rea", "analyze-javascript-application", artifact, "--detail", "complete", "--no-retain", "--json"}, nil
	case "inspect-android-package":
		return []string{"rea", "inspect-android-package", artifact, "--json"}, nil
	case "inspect-il2cpp-metadata":
		return []string{"rea", "inspect-il2cpp-metadata", artifact, "--json"}, nil
	case "inspect-managed-artifact":
		return []string{"rea", "inspect-managed-artifact", artifact, "--json"}, nil
	case "inspect-sqlite-database":
		return []string{
			"rea", "inspect-sqlite-database", artifact,
			"--table", resolved.table,
			"--row-limit", strconv.Itoa(resolved.rowLimit),
			"--json",
		}, nil
	case "list-electron-targets":
		return []string{"rea", "list-electron-targets", resolved.endpoint, "--json"}, nil
	case "inspect-electron-page":
		return []string{"rea", "inspect-electron-page", resolved.endpoint, resolved.targetID, "--json"}, nil
	default:
		return nil, platform.Errorf(platform.CodeCapabilitySkip, "REA command %q is not allowlisted", req.Command)
	}
}

func resolveRequest(req Request) (resolvedRequest, error) {
	command, err := resolveCommand(req)
	if err != nil {
		return resolvedRequest{}, err
	}
	resolved := resolvedRequest{command: command, rowLimit: 100}
	switch command {
	case "list-electron-targets":
		endpoint := ""
		if len(req.Args) > 0 {
			endpoint = req.Args[0]
		} else if isLoopbackEndpoint(req.ArtifactPath) {
			endpoint = req.ArtifactPath
		}
		if len(req.Args) > 1 {
			return resolvedRequest{}, platform.Errorf(platform.CodeCapabilitySkip, "list-electron-targets accepts one loopback endpoint")
		}
		if err := validateLoopbackEndpoint(endpoint); err != nil {
			return resolvedRequest{}, err
		}
		resolved.endpoint = endpoint
		return resolved, nil
	case "inspect-electron-page":
		if len(req.Args) != 2 {
			return resolvedRequest{}, platform.Errorf(platform.CodeCapabilitySkip, "inspect-electron-page requires loopback endpoint and target ID")
		}
		if err := validateLoopbackEndpoint(req.Args[0]); err != nil {
			return resolvedRequest{}, err
		}
		if !electronTargetRe.MatchString(req.Args[1]) {
			return resolvedRequest{}, platform.Errorf(platform.CodeCapabilitySkip, "inspect-electron-page target ID is invalid")
		}
		resolved.endpoint = req.Args[0]
		resolved.targetID = req.Args[1]
		return resolved, nil
	}

	artifactPath, err := validateArtifactPath(req.ArtifactPath)
	if err != nil {
		return resolvedRequest{}, err
	}
	resolved.artifactPath = artifactPath
	if command == "inspect-sqlite-database" {
		table, limit, err := parseSQLiteArgs(req.Args)
		if err != nil {
			return resolvedRequest{}, err
		}
		resolved.table = table
		resolved.rowLimit = limit
	} else if len(req.Args) > 0 {
		return resolvedRequest{}, platform.Errorf(platform.CodeCapabilitySkip, "REA command %q does not accept extra args", command)
	}
	return resolved, nil
}

func resolveCommand(req Request) (string, error) {
	kind := strings.TrimSpace(req.TargetKind)
	if kind != "" {
		switch kind {
		case "mobile_android", "mobile_ios", "desktop_electron", "desktop_native", "game_iap":
		default:
			return "", platform.Errorf(platform.CodeUnsupportedTargetKind, "target kind %q is not supported", req.TargetKind)
		}
	}
	command := strings.TrimSpace(req.Command)
	if command == "" {
		switch kind {
		case "mobile_android":
			command = "inspect-android-package"
		case "mobile_ios", "desktop_native", "game_iap":
			command = "inspect-artifact"
		case "desktop_electron":
			command = "analyze-javascript-application"
		default:
			return "", platform.NewError(platform.CodeCapabilitySkip, "REA command is required")
		}
	}
	switch command {
	case "inspect-artifact", "analyze-javascript-application", "inspect-android-package",
		"inspect-il2cpp-metadata", "inspect-managed-artifact", "inspect-sqlite-database",
		"list-electron-targets", "inspect-electron-page":
		return command, nil
	default:
		return "", platform.Errorf(platform.CodeCapabilitySkip, "REA command %q is not allowlisted", req.Command)
	}
}

func validateArtifactPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || !utf8.ValidString(p) {
		return "", platform.Errorf(platform.CodeAppArtifactInvalid, "artifact path must be inside read-only %s mount", ArtifactMountPath)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) {
			return "", platform.Errorf(platform.CodeAppArtifactInvalid, "artifact path contains control characters")
		}
	}
	lower := strings.ToLower(p)
	if strings.Contains(lower, "host.docker.internal") ||
		strings.Contains(lower, "gateway.docker.internal") ||
		strings.Contains(lower, "telegram_bot_token") {
		return "", platform.Errorf(platform.CodeAppArtifactInvalid, "artifact path references a host or secret endpoint")
	}
	cleaned := path.Clean(p)
	if cleaned != p || !strings.HasPrefix(cleaned, ArtifactMountPath+"/") || len(cleaned) <= len(ArtifactMountPath)+1 {
		return "", platform.Errorf(platform.CodeAppArtifactInvalid, "artifact path must be a clean path under %s", ArtifactMountPath)
	}
	if strings.Contains(cleaned, "..") {
		return "", platform.Errorf(platform.CodeAppArtifactInvalid, "artifact path must not traverse outside %s", ArtifactMountPath)
	}
	return cleaned, nil
}

func parseSQLiteArgs(args []string) (string, int, error) {
	table := ""
	limit := 100
	switch len(args) {
	case 0:
		return "", 0, platform.NewError(platform.CodeCapabilitySkip, "inspect-sqlite-database requires a table name")
	case 1:
		table = args[0]
	case 2:
		table = args[0]
		parsed, err := strconv.Atoi(args[1])
		if err != nil {
			return "", 0, platform.NewError(platform.CodeCapabilitySkip, "inspect-sqlite-database row limit is invalid")
		}
		limit = parsed
	case 4:
		if args[0] != "--table" || args[2] != "--row-limit" {
			return "", 0, platform.NewError(platform.CodeCapabilitySkip, "inspect-sqlite-database args must be --table <name> --row-limit <n>")
		}
		table = args[1]
		parsed, err := strconv.Atoi(args[3])
		if err != nil {
			return "", 0, platform.NewError(platform.CodeCapabilitySkip, "inspect-sqlite-database row limit is invalid")
		}
		limit = parsed
	default:
		return "", 0, platform.NewError(platform.CodeCapabilitySkip, "inspect-sqlite-database args are invalid")
	}
	if !sqliteTablePattern.MatchString(table) {
		return "", 0, platform.NewError(platform.CodeCapabilitySkip, "inspect-sqlite-database table name is invalid")
	}
	if limit < 1 || limit > 1000 {
		return "", 0, platform.NewError(platform.CodeCapabilitySkip, "inspect-sqlite-database row limit must be between 1 and 1000")
	}
	return table, limit, nil
}

func isLoopbackEndpoint(raw string) bool {
	return validateLoopbackEndpoint(raw) == nil
}

func validateLoopbackEndpoint(raw string) error {
	endpoint := strings.TrimSpace(raw)
	if endpoint == "" {
		return platform.NewError(platform.CodeCapabilitySkip, "loopback CDP endpoint is required")
	}
	lower := strings.ToLower(endpoint)
	if strings.Contains(lower, "host.docker.internal") || strings.Contains(lower, "gateway.docker.internal") || strings.Contains(lower, "@") {
		return platform.NewError(platform.CodeCapabilitySkip, "CDP endpoint must be loopback-only without credentials")
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.User != nil || !loopbackSchemes[strings.ToLower(parsed.Scheme)] {
		return platform.NewError(platform.CodeCapabilitySkip, "CDP endpoint must use a loopback http/ws URL")
	}
	host := strings.ToLower(parsed.Hostname())
	switch host {
	case "127.0.0.1", "localhost", "::1":
	default:
		return platform.NewError(platform.CodeCapabilitySkip, "CDP endpoint host must be loopback-only")
	}
	portText := parsed.Port()
	if portText == "" {
		return platform.NewError(platform.CodeCapabilitySkip, "CDP endpoint must include an explicit loopback port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return platform.NewError(platform.CodeCapabilitySkip, "CDP endpoint port is invalid")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return platform.NewError(platform.CodeCapabilitySkip, "CDP endpoint must not contain query or fragment")
	}
	return nil
}

func timeoutFor(req Request) time.Duration {
	if req.Timeout <= 0 {
		return DefaultTimeout
	}
	if req.Timeout > MaxTimeout {
		return MaxTimeout
	}
	return req.Timeout
}

// Doctor probes and validates `rea --version --json` and `rea doctor --json`.
func (a *CLIAdapter) Doctor(ctx context.Context) (DoctorReport, error) {
	return probeDoctor(ctx, a.exec, a.pins)
}

// Analyze validates pins/runtime/provider readiness, runs one fixed REA CLI
// command through the executor and imports bounded, redacted evidence.
func (a *CLIAdapter) Analyze(ctx context.Context, req Request) (Result, error) {
	if err := ValidatePins(a.pins); err != nil {
		return Result{}, err
	}
	if a.exec == nil {
		return Result{}, platform.NewError(platform.CodeREAProviderUnavailable, "REA executor is unavailable")
	}
	argv, err := a.Argv(req)
	if err != nil {
		return Result{}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, timeoutFor(req))
	defer cancel()
	runCtx = WithRequest(runCtx, req)
	report, err := probeDoctor(runCtx, a.exec, a.pins)
	if err != nil {
		return Result{}, err
	}
	if err := requireREAProviderAvailable(report); err != nil {
		return Result{}, err
	}
	stdout, _, err := a.exec.Run(runCtx, argv, nil)
	if err != nil {
		return Result{}, platform.NewError(platform.CodeREAProviderUnavailable, cliFailureDetail(argv[1], stdout))
	}
	imported, err := ImportEvidence(stdout, ImportOptions{
		AnalysisID: req.AnalysisID,
		Command:    argv[1],
		TargetKind: req.TargetKind,
		Version:    a.pins.Version,
		MaxBytes:   req.MaxBytes,
	})
	if err != nil {
		return Result{}, err
	}
	return Result{
		Version:      a.pins.Version,
		EvidenceJSON: imported.EvidenceJSON,
		Facts:        imported.Facts,
		Limitations:  imported.Limitations,
		Redactions:   imported.Redactions,
		EvidenceIDs:  imported.EvidenceIDs,
		RawProofs:    imported.RawProofs,
	}, nil
}

// Capabilities returns canonical platform capabilities from a fresh probe.
func (a *CLIAdapter) Capabilities(ctx context.Context) ([]platform.Capability, error) {
	report, err := a.Doctor(ctx)
	if err != nil {
		return nil, err
	}
	return capabilitiesFromReport(report)
}

type cliErrorDiagnostic struct {
	Error    string `json:"error"`
	Code     string `json:"code"`
	Category string `json:"category"`
	Message  string `json:"message"`
}

func cliFailureDetail(command string, stdout []byte) string {
	base := fmt.Sprintf("REA %s command failed", command)
	if diagnostic := parseCLIDiagnostic(stdout); diagnostic != "" {
		return base + ": " + diagnostic
	}
	return base
}

// parseCLIDiagnostic extracts a bounded, redacted diagnostic from REA JSON
// error output. It never returns raw stderr or unredacted secret values.
func parseCLIDiagnostic(stdout []byte) string {
	if len(bytes.TrimSpace(stdout)) == 0 || len(stdout) > 1<<20 {
		return ""
	}
	var diagnostic cliErrorDiagnostic
	found := false
	if err := json.Unmarshal(stdout, &diagnostic); err == nil && diagnosticPresent(diagnostic) {
		found = true
	} else {
		diagnostic = cliErrorDiagnostic{}
		lines := bytes.Split(stdout, []byte("\n"))
		for i := len(lines) - 1; i >= 0; i-- {
			line := bytes.TrimSpace(lines[i])
			if len(line) == 0 || line[0] != '{' {
				continue
			}
			var candidate cliErrorDiagnostic
			if err := json.Unmarshal(line, &candidate); err == nil && diagnosticPresent(candidate) {
				diagnostic = candidate
				found = true
				break
			}
		}
	}
	if !found {
		return ""
	}
	parts := make([]string, 0, 2)
	if code := strings.TrimSpace(diagnostic.Code); diagnosticCodeRe.MatchString(code) {
		parts = append(parts, code)
	}
	message := strings.TrimSpace(diagnostic.Message)
	if message == "" {
		message = strings.TrimSpace(diagnostic.Error)
	}
	if message != "" {
		if sanitized := sanitizeDiagnosticText(message, 512); sanitized != "" {
			parts = append(parts, sanitized)
		}
	}
	return strings.Join(parts, ": ")
}

func diagnosticPresent(diag cliErrorDiagnostic) bool {
	return strings.TrimSpace(diag.Code) != "" || strings.TrimSpace(diag.Message) != "" ||
		strings.TrimSpace(diag.Error) != "" || strings.TrimSpace(diag.Category) != ""
}

func sanitizeDiagnosticText(text string, maxBytes int) string {
	text = strings.ToValidUTF8(text, "\uFFFD")
	var b strings.Builder
	for _, r := range text {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || unicode.Is(unicode.Cf, r):
			// Drop control/format characters.
		default:
			b.WriteRune(r)
		}
	}
	redacted, _ := redactStringPatterns(strings.TrimSpace(b.String()))
	redacted = strings.ReplaceAll(redacted, "host.docker.internal", "[redacted-host]")
	redacted = strings.ReplaceAll(redacted, "gateway.docker.internal", "[redacted-host]")
	redacted = regexp.MustCompile(`(?i)telegram_bot_token`).ReplaceAllString(redacted, "[redacted-env]")
	bounded, _ := truncateString(redacted, maxBytes)
	return bounded
}
