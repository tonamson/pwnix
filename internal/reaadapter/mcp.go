package reaadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"pwnix/internal/platform"
)

// MCPStdioArgv is the only argv used for MCP mode: REA's stdio MCP server
// inside the same isolated container. No --http, host config or host MCP
// server is ever used.
func MCPStdioArgv() []string { return []string{"rea", "mcp"} }

// MCPAdapter drives REA's in-container stdio MCP server. Version/doctor
// readiness uses the same isolated container CLI probes; analysis requests
// are sent over stdio JSON-RPC and stay inside the container.
type MCPAdapter struct {
	exec Executor
	pins Pins
	cli  *CLIAdapter
}

// NewMCP constructs the MCP adapter with canonical REAPins.
func NewMCP(exec Executor) Adapter { return NewMCPAdapter(exec) }

// NewMCPAdapter constructs a concrete MCP adapter.
func NewMCPAdapter(exec Executor) *MCPAdapter {
	return &MCPAdapter{exec: exec, pins: REAPins, cli: NewCLIWithPins(exec, REAPins)}
}

// NewMCPWithPins constructs an MCP adapter with explicit pins.
func NewMCPWithPins(exec Executor, pins Pins) *MCPAdapter {
	return &MCPAdapter{exec: exec, pins: pins, cli: NewCLIWithPins(exec, pins)}
}

// Pins returns a copy of the adapter pin record.
func (a *MCPAdapter) Pins() Pins { return a.pins }

// StdioArgv returns the fixed in-container stdio MCP argv.
func (a *MCPAdapter) StdioArgv() []string { return MCPStdioArgv() }

// Argv validates req and returns the fixed in-container stdio MCP argv. MCP
// mode never launches host MCP tooling or a CLI analysis command.
func (a *MCPAdapter) Argv(req Request) ([]string, error) {
	if _, err := resolveRequest(req); err != nil {
		return nil, err
	}
	return MCPStdioArgv(), nil
}

// Doctor validates the pinned runtime and provider matrix in-container.
func (a *MCPAdapter) Doctor(ctx context.Context) (DoctorReport, error) {
	return probeDoctor(ctx, a.exec, a.pins)
}

// Analyze performs the pinned readiness probe, then invokes the corresponding
// REA MCP tool over in-container stdio JSON-RPC and imports bounded evidence.
func (a *MCPAdapter) Analyze(ctx context.Context, req Request) (Result, error) {
	if err := ValidatePins(a.pins); err != nil {
		return Result{}, err
	}
	if a.exec == nil {
		return Result{}, platform.NewError(platform.CodeREAProviderUnavailable, "REA executor is unavailable")
	}
	resolved, err := resolveRequest(req)
	if err != nil {
		return Result{}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, timeoutFor(req))
	defer cancel()
	if _, err := probeDoctor(runCtx, a.exec, a.pins); err != nil {
		return Result{}, err
	}
	tool, args := mcpToolCall(resolved)
	payload, err := mcpStdioRequest(tool, args)
	if err != nil {
		return Result{}, platform.Wrap(platform.CodeCapabilityProbeFailed, err, "encode REA MCP request")
	}
	stdout, _, err := a.exec.Run(runCtx, MCPStdioArgv(), payload)
	if err != nil {
		return Result{}, platform.NewError(platform.CodeREAProviderUnavailable, "REA MCP stdio command failed")
	}
	evidence, err := parseMCPToolResult(stdout)
	if err != nil {
		return Result{}, err
	}
	imported, err := ImportEvidence(evidence, ImportOptions{
		AnalysisID: req.AnalysisID,
		Command:    resolved.command,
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
	}, nil
}

// Capabilities returns canonical platform capabilities from a fresh probe.
func (a *MCPAdapter) Capabilities(ctx context.Context) ([]platform.Capability, error) {
	report, err := a.Doctor(ctx)
	if err != nil {
		return nil, err
	}
	return capabilitiesFromReport(report)
}

func mcpToolCall(resolved resolvedRequest) (string, map[string]any) {
	switch resolved.command {
	case "inspect-artifact":
		return "inspect_artifact", map[string]any{"path": resolved.artifactPath, "detail": "summary"}
	case "analyze-javascript-application":
		return "analyze_javascript_application", map[string]any{"input_path": resolved.artifactPath, "detail": "summary"}
	case "inspect-android-package":
		return "inspect_android_package", map[string]any{"path": resolved.artifactPath}
	case "inspect-il2cpp-metadata":
		return "inspect_il2cpp_metadata", map[string]any{"path": resolved.artifactPath}
	case "inspect-managed-artifact":
		return "inspect_managed_artifact", map[string]any{"path": resolved.artifactPath}
	case "inspect-sqlite-database":
		return "inspect_sqlite_database", map[string]any{
			"path": resolved.artifactPath, "table": resolved.table, "row_limit": resolved.rowLimit,
		}
	case "list-electron-targets":
		return "list_electron_targets", map[string]any{"cdp_endpoint": resolved.endpoint}
	case "inspect-electron-page":
		return "inspect_electron_page", map[string]any{
			"cdp_endpoint": resolved.endpoint, "target_id": resolved.targetID,
		}
	default:
		return "", nil
	}
}

type jsonRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

func mcpStdioRequest(tool string, args map[string]any) ([]byte, error) {
	lines := []jsonRPCRequest{
		{
			JSONRPC: "2.0",
			ID:      1,
			Method:  "initialize",
			Params: map[string]any{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]any{},
				"clientInfo":      map[string]any{"name": "pwnix-reaadapter", "version": "v4"},
			},
		},
		{JSONRPC: "2.0", Method: "notifications/initialized"},
		{
			JSONRPC: "2.0",
			ID:      2,
			Method:  "tools/call",
			Params:  map[string]any{"name": tool, "arguments": args},
		},
	}
	var buf bytes.Buffer
	for _, line := range lines {
		encoded, err := json.Marshal(line)
		if err != nil {
			return nil, err
		}
		buf.Write(encoded)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *jsonRPCError   `json:"error"`
}

type mcpToolResult struct {
	StructuredContent json.RawMessage `json:"structuredContent"`
	Content           []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

func parseMCPToolResult(stdout []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP stdio returned no output")
	}
	var lastResponse *jsonRPCResponse
	for _, line := range bytes.Split(trimmed, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var response jsonRPCResponse
		if err := json.Unmarshal(line, &response); err != nil {
			continue
		}
		if response.JSONRPC == "2.0" && (len(response.Result) > 0 || response.Error != nil) {
			copied := response
			lastResponse = &copied
		}
	}
	if lastResponse == nil {
		var single jsonRPCResponse
		if err := json.Unmarshal(trimmed, &single); err == nil && single.JSONRPC == "2.0" &&
			(len(single.Result) > 0 || single.Error != nil) {
			lastResponse = &single
		}
	}
	if lastResponse == nil {
		// Tolerate a raw JSON evidence document returned by a fake in-container
		// executor; never treat non-JSON stdout as trusted evidence.
		if json.Valid(trimmed) && len(trimmed) > 0 && trimmed[0] == '{' {
			return append([]byte(nil), trimmed...), nil
		}
		return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP stdio returned no JSON-RPC result")
	}
	if lastResponse.Error != nil {
		return nil, platform.Errorf(platform.CodeCapabilityProbeFailed,
			"REA MCP tool failed with JSON-RPC error %d", lastResponse.Error.Code)
	}
	var result mcpToolResult
	if err := json.Unmarshal(lastResponse.Result, &result); err != nil {
		return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP result is invalid")
	}
	if len(result.StructuredContent) > 0 && string(result.StructuredContent) != "null" {
		return append([]byte(nil), result.StructuredContent...), nil
	}
	for _, content := range result.Content {
		if strings.EqualFold(content.Type, "text") && strings.TrimSpace(content.Text) != "" {
			text := strings.TrimSpace(content.Text)
			if json.Valid([]byte(text)) {
				return []byte(text), nil
			}
			return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP text content is not JSON evidence")
		}
	}
	if len(lastResponse.Result) > 0 && string(lastResponse.Result) != "null" {
		return append([]byte(nil), lastResponse.Result...), nil
	}
	return nil, platform.Errorf(platform.CodeCapabilityProbeFailed, "REA MCP result %s is empty", fmt.Sprintf("%q", string(lastResponse.Result)))
}
