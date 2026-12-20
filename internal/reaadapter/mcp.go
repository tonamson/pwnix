package reaadapter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"pwnix/internal/platform"
)

const (
	mcpInitializeRequestID = 1
	mcpToolsCallRequestID  = 2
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
	runCtx = WithRequest(runCtx, req)
	report, err := probeDoctor(runCtx, a.exec, a.pins)
	if err != nil {
		return Result{}, err
	}
	if err := requireREAProviderAvailable(report); err != nil {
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
		RawProofs:    imported.RawProofs,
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
			ID:      mcpInitializeRequestID,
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
			ID:      mcpToolsCallRequestID,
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
	IsError           bool            `json:"isError"`
	IsErrorSnake      bool            `json:"is_error"`
	Content           []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

func (r mcpToolResult) errorText() string {
	if len(r.StructuredContent) > 0 && string(r.StructuredContent) != "null" {
		if sanitized := sanitizeDiagnosticText(string(r.StructuredContent), 512); sanitized != "" {
			return sanitized
		}
	}
	for _, content := range r.Content {
		if strings.EqualFold(content.Type, "text") && strings.TrimSpace(content.Text) != "" {
			if sanitized := sanitizeDiagnosticText(content.Text, 512); sanitized != "" {
				return sanitized
			}
		}
	}
	return ""
}

func parseMCPToolResult(stdout []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP stdio returned no output")
	}
	var toolResponse *mcpToolResult
	seenInitialize := false
	for _, line := range bytes.Split(trimmed, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		response, notification, err := parseStrictJSONRPCResponse(line)
		if err != nil {
			return nil, platform.Wrap(platform.CodeCapabilityProbeFailed, err, "REA MCP stdio returned invalid JSON-RPC output")
		}
		if notification {
			continue
		}
		id, ok := jsonRPCResponseID(response.ID)
		if !ok {
			return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP response has an invalid JSON-RPC id")
		}
		switch id {
		case mcpInitializeRequestID:
			seenInitialize = true
			if response.Error != nil {
				return nil, platform.Errorf(platform.CodeCapabilityProbeFailed,
					"REA MCP initialize failed with JSON-RPC error %d", response.Error.Code)
			}
			continue
		case mcpToolsCallRequestID:
			if response.Error != nil {
				return nil, platform.Errorf(platform.CodeCapabilityProbeFailed,
					"REA MCP tool failed with JSON-RPC error %d", response.Error.Code)
			}
			var result mcpToolResult
			if err := json.Unmarshal(response.Result, &result); err != nil {
				return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP tool result is invalid")
			}
			if result.IsError || result.IsErrorSnake {
				detail := result.errorText()
				if detail == "" {
					return nil, platform.NewError(platform.CodeREAProviderUnavailable, "REA MCP tool reported isError:true")
				}
				return nil, platform.Errorf(platform.CodeREAProviderUnavailable, "REA MCP tool reported isError:true: %s", detail)
			}
			toolResponse = &result
		default:
			return nil, platform.Errorf(platform.CodeCapabilityProbeFailed,
				"REA MCP response id %d does not match a pending request", id)
		}
	}
	if toolResponse == nil {
		if seenInitialize {
			return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP stdio returned no tools/call response")
		}
		return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP stdio returned no JSON-RPC response")
	}
	if len(toolResponse.StructuredContent) > 0 && string(toolResponse.StructuredContent) != "null" {
		if !json.Valid(toolResponse.StructuredContent) {
			return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP structuredContent is not valid JSON")
		}
		return append([]byte(nil), toolResponse.StructuredContent...), nil
	}
	for _, content := range toolResponse.Content {
		if strings.EqualFold(content.Type, "text") && strings.TrimSpace(content.Text) != "" {
			text := strings.TrimSpace(content.Text)
			if json.Valid([]byte(text)) {
				return []byte(text), nil
			}
			return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP text content is not JSON evidence")
		}
	}
	return nil, platform.NewError(platform.CodeCapabilityProbeFailed, "REA MCP tool result is empty")
}

func parseStrictJSONRPCResponse(line []byte) (jsonRPCResponse, bool, error) {
	var fields map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(line))
	if err := dec.Decode(&fields); err != nil {
		return jsonRPCResponse{}, false, fmt.Errorf("decode response: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return jsonRPCResponse{}, false, fmt.Errorf("response has trailing JSON data")
		}
		return jsonRPCResponse{}, false, fmt.Errorf("response has invalid trailing data: %w", err)
	}
	rawVersion, ok := fields["jsonrpc"]
	if !ok {
		return jsonRPCResponse{}, false, fmt.Errorf("missing jsonrpc field")
	}
	var version string
	if err := json.Unmarshal(rawVersion, &version); err != nil || version != "2.0" {
		return jsonRPCResponse{}, false, fmt.Errorf("jsonrpc must be 2.0")
	}
	if _, hasMethod := fields["method"]; hasMethod {
		if _, hasID := fields["id"]; hasID {
			return jsonRPCResponse{}, false, fmt.Errorf("unexpected request-shaped JSON-RPC object")
		}
		if _, hasResult := fields["result"]; hasResult {
			return jsonRPCResponse{}, false, fmt.Errorf("JSON-RPC notification must not contain result")
		}
		if _, hasError := fields["error"]; hasError {
			return jsonRPCResponse{}, false, fmt.Errorf("JSON-RPC notification must not contain error")
		}
		for key := range fields {
			switch key {
			case "jsonrpc", "method", "params":
			default:
				return jsonRPCResponse{}, false, fmt.Errorf("unknown JSON-RPC notification field %q", key)
			}
		}
		return jsonRPCResponse{}, true, nil
	}
	for key := range fields {
		switch key {
		case "jsonrpc", "id", "result", "error":
		default:
			return jsonRPCResponse{}, false, fmt.Errorf("unknown JSON-RPC response field %q", key)
		}
	}
	rawID, ok := fields["id"]
	if !ok || len(bytes.TrimSpace(rawID)) == 0 || string(bytes.TrimSpace(rawID)) == "null" {
		return jsonRPCResponse{}, false, fmt.Errorf("missing JSON-RPC response id")
	}
	rawResult, hasResult := fields["result"]
	rawError, hasError := fields["error"]
	if hasResult == hasError {
		return jsonRPCResponse{}, false, fmt.Errorf("response must contain exactly one of result or error")
	}
	response := jsonRPCResponse{JSONRPC: version, ID: rawID}
	if hasResult {
		if len(bytes.TrimSpace(rawResult)) == 0 || string(bytes.TrimSpace(rawResult)) == "null" {
			return jsonRPCResponse{}, false, fmt.Errorf("result must not be null")
		}
		response.Result = rawResult
		return response, false, nil
	}
	var rpcErr jsonRPCError
	if err := json.Unmarshal(rawError, &rpcErr); err != nil || rpcErr.Code == 0 && strings.TrimSpace(rpcErr.Message) == "" {
		return jsonRPCResponse{}, false, fmt.Errorf("invalid JSON-RPC error object")
	}
	response.Error = &rpcErr
	return response, false, nil
}

func jsonRPCResponseID(raw json.RawMessage) (int, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || strings.HasPrefix(trimmed, `"`) {
		return 0, false
	}
	value, err := strconv.Atoi(trimmed)
	if err != nil {
		return 0, false
	}
	return value, true
}
