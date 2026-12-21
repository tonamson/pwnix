package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
	"pwnix/internal/runtime"
)

func newSliverProfile() domain.ServiceProfile {
	return domain.ServiceProfile{
		Name:               "sliver",
		Kind:               domain.ServiceKindC2,
		Provider:           domain.SessionProviderDind,
		ImageRef:           phase3.ImageSliver,
		Cmd:                []string{"/usr/local/bin/sliver-server", "daemon"},
		Env:                map[string]string{"PWNIX_SERVICE": "sliver"},
		HealthCheckJSON:    `{"kind":"process","command":"/usr/local/bin/sliver-server"}`,
		TTLMinutes:         60,
		LabOnly:            false,
		RequiresLabDefault: true,
		StepUpClass:        "c2_listener",
		LabProfile:         "lab-isolated",
		AllowedActions: []string{
			"start", "health", "rotate", "stop", "exec", "file_upload", "file_download",
			"listener", "list_sessions", "version",
		},
		Actions: []domain.ServiceActionSpec{
			{Name: "start", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "health", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "rotate", Risk: "medium", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "stop", Risk: "low", RequiresApproval: false, InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"reason":{"type":"string","maxLength":256}}}`)},
			{Name: "exec", Risk: "medium", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"cmd":{"type":"array","minItems":1,"maxItems":8,"items":{"type":"string","minLength":1,"maxLength":256}}},"required":["cmd"]}`)},
			{Name: "file_upload", Risk: "medium", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string","minLength":1,"maxLength":256},"content":{"type":"string","maxLength":65536},"credential_ref":{"type":"string","maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"}},"required":["path","content"]}`)},
			{Name: "file_download", Risk: "medium", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string","minLength":1,"maxLength":256}},"required":["path"]}`)},
			{Name: "listener", Risk: "high", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{
  "type":"object","additionalProperties":false,
  "properties":{
    "op":{"type":"string","enum":["start","stop"]},
    "protocol":{"type":"string","enum":["mtls","http","https","dns"]},
    "port":{"type":"integer","minimum":1024,"maximum":65535},
    "segment_id":{"type":"string","minLength":1,"maxLength":128},
    "credential_ref":{"type":"string","minLength":1,"maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"},
    "listener_id":{"type":"string","minLength":1,"maxLength":128}
  },"required":["op"]}`)},
			{Name: "list_sessions", Risk: "low", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "version", Risk: "low", RequiresApproval: true, ApprovalClass: "c2_listener", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
		},
		RotationJSON: `{"kind":"token","rotate_seconds":3600}`,
		LicenseNote:  "Sliver upstream BishopFox/sliver LICENSE (GPL-3.0); internal-only, not redistributed",
	}
}

func handleSliverAction(ctx context.Context, ac *actionContext) (map[string]any, error) {
	switch ac.action {
	case "start":
		return map[string]any{"status": "running"}, nil
	case "health":
		return map[string]any{"status": "healthy"}, nil
	case "rotate":
		token, err := ac.m.rotateSessionToken(ctx, ac.session, ac.profile, ac.actionID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"rotated": true, "token_ref": token}, nil
	case "stop":
		ac.stopAfter = true
		return map[string]any{"status": "stopping"}, nil
	case "listener":
		op, _ := ac.args["op"].(string)
		if op == "stop" {
			listenerID, _ := ac.args["listener_id"].(string)
			if listenerID == "" {
				if existing, ok := ac.sessionListener(); ok {
					listenerID, _ = existing["listener_id"].(string)
				}
			}
			ac.execArgv = []string{"/usr/local/bin/sliver-server", "operator", "--listener-stop", safeToken(listenerID)}
			res, err := ac.exec(ctx, ac.execArgv)
			if err != nil {
				return nil, err
			}
			if res.ExitCode != 0 {
				return nil, fmt.Errorf("services: sliver listener stop exited %d", res.ExitCode)
			}
			ac.setListener(nil)
			ac.recordTechnique("T1571", "Non-Standard Port", "success")
			return map[string]any{"op": "stop", "listener_id": listenerID, "exit_code": res.ExitCode}, nil
		}
		protocol, _ := ac.args["protocol"].(string)
		port, err := verifyIntArg(ac.args, "port", 1024, 65535)
		if err != nil {
			return nil, err
		}
		if err := ac.validateListenerSegment(); err != nil {
			return nil, err
		}
		if protocol == "" {
			return nil, errors.New("services: listener start requires protocol")
		}
		segmentID := ac.segmentID
		if explicit, _ := ac.args["segment_id"].(string); explicit != "" {
			segmentID = explicit
		}
		// Fixed allowlisted sliver operator command bound only on the engagement
		// segment alias; 0.0.0.0/host binds are structurally impossible.
		ac.execArgv = []string{"/usr/local/bin/sliver-server", "operator", "--lhost", "segment:" + segmentID, "--lport", fmt.Sprint(port)}
		res, err := ac.exec(ctx, ac.execArgv)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("services: sliver listener start exited %d", res.ExitCode)
		}
		listenerID := fmt.Sprintf("listener-%s-%d", safeToken(protocol), port)
		ac.setListener(map[string]any{
			"listener_id": listenerID, "protocol": protocol, "port": port,
			"segment_id": segmentID, "op": "start", "bind": "segment",
		})
		ac.recordTechnique("T1071", "Application Layer Protocol", "success")
		ac.recordTechnique("T1571", "Non-Standard Port", "success")
		return map[string]any{"op": "start", "listener_id": listenerID, "protocol": protocol, "port": port, "segment_id": segmentID, "exit_code": res.ExitCode}, nil
	case "list_sessions":
		ac.execArgv = []string{"/usr/local/bin/sliver-server", "operator", "--list-sessions"}
		res, err := ac.exec(ctx, ac.execArgv)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("services: sliver list_sessions exited %d", res.ExitCode)
		}
		return map[string]any{"sessions": parseSliverSessions(string(res.Stdout)), "exit_code": res.ExitCode}, nil
	case "version":
		ac.execArgv = []string{"/usr/local/bin/sliver-server", "version"}
		res, err := ac.exec(ctx, ac.execArgv)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("services: sliver version exited %d", res.ExitCode)
		}
		return map[string]any{"version_output": string(res.Stdout), "exit_code": res.ExitCode}, nil
	case "exec":
		cmd, err := cmdArg(ac.args)
		if err != nil {
			return nil, err
		}
		if err := validateSliverExecCommand(cmd); err != nil {
			return nil, err
		}
		ac.execArgv = append([]string(nil), cmd...)
		res, err := ac.exec(ctx, ac.execArgv)
		if err != nil {
			return nil, err
		}
		if len(res.Stdout) > 1<<20 {
			return nil, fmt.Errorf("services: sliver exec output exceeds limit")
		}
		out := map[string]any{"stdout": string(res.Stdout), "stderr": string(res.Stderr), "exit_code": res.ExitCode}
		if res.ExitCode != 0 {
			return out, fmt.Errorf("services: sliver exec exited %d", res.ExitCode)
		}
		return out, nil
	case "file_upload":
		rel, err := validateServiceRelPath(ac.args["path"])
		if err != nil {
			return nil, err
		}
		content, _ := ac.args["content"].(string)
		if len(content) > 64*1024 {
			return nil, errors.New("services: upload content exceeds 64KiB")
		}
		// Never put file content in argv: use PutFile injector instead.
		injector, ok := ac.runtime.(interface {
			PutFile(context.Context, runtime.WorkloadRef, string, string, []byte, int64) error
		})
		if !ok {
			return nil, fmt.Errorf("services: file_upload: %w", runtime.ErrUnsupported)
		}
		redactedContent := ac.redactor.RedactString(content)
		if err := injector.PutFile(ctx, ac.ref, "/work", rel, []byte(redactedContent), 0o400); err != nil {
			return nil, err
		}
		ac.execArgv = []string{"test", "-f", "/work/" + rel}
		ac.recordTechnique("T1570", "Lateral Tool Transfer", "success")
		return map[string]any{"uploaded": true, "path": rel, "size": len(content)}, nil
	case "file_download":
		rel, err := validateServiceRelPath(ac.args["path"])
		if err != nil {
			return nil, err
		}
		ac.execArgv = []string{"cat", "/work/" + rel}
		res, err := ac.exec(ctx, ac.execArgv)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("services: sliver file_download exited %d", res.ExitCode)
		}
		if len(res.Stdout) > 1<<20 {
			return nil, errors.New("services: download exceeds 1MiB")
		}
		ac.recordTechnique("T1570", "Lateral Tool Transfer", "success")
		return map[string]any{"path": rel, "content": string(res.Stdout)}, nil
	default:
		return nil, fmt.Errorf("services: unsupported sliver action %q", ac.action)
	}
}

func validateSliverExecCommand(cmd []string) error {
	if len(cmd) == 0 {
		return errors.New("services: empty command")
	}
	joined := strings.Join(cmd, " ")
	// Strict fixed allowlist of read-only argv forms. Arbitrary operator flags
	// (including --lhost/--lport/network bind options) are never accepted from
	// action input; listener setup uses the fixed internal handler argv. The
	// additional alias forms stay fixed read-only commands with no free args.
	allowed := map[string]bool{
		"list sessions":                        true,
		"list listeners":                       true,
		"version":                              true,
		"help":                                 true,
		"/usr/local/bin/sliver-server version": true,
		"/usr/local/bin/sliver-server help":    true,
		"/usr/local/bin/sliver-server list sessions":             true,
		"/usr/local/bin/sliver-server list listeners":            true,
		"/usr/local/bin/sliver-server operator --list-sessions":  true,
		"/usr/local/bin/sliver-server operator --list-listeners": true,
		"sliver-server version":                                  true,
		"sliver-server help":                                     true,
		"sliver-server list sessions":                            true,
		"sliver-server list listeners":                           true,
		"sliver-server operator --list-sessions":                 true,
		"sliver-server operator --list-listeners":                true,
	}
	if allowed[joined] {
		return nil
	}
	return fmt.Errorf("services: command %q is not in the fixed sliver allowlist", joined)
}

// parseSliverSessions normalizes `sliver-server operator --list-sessions`
// output into bounded JSON-friendly maps. It accepts JSON output when the CLI
// emits it and otherwise parses the simple whitespace/tab table emitted by
// Sliver, dropping headers and empty lines. Secrets are already redacted by
// the caller before this parser sees the output.
func parseSliverSessions(output string) []any {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return []any{}
	}
	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		var value any
		if err := json.Unmarshal([]byte(trimmed), &value); err == nil {
			switch v := value.(type) {
			case []any:
				if len(v) > 256 {
					return v[:256]
				}
				return v
			case map[string]any:
				if arr, ok := v["sessions"].([]any); ok {
					if len(arr) > 256 {
						return arr[:256]
					}
					return arr
				}
			}
		}
		return []any{}
	}
	lines := strings.Split(trimmed, "\n")
	var header []string
	headerDetected := false
	out := []any{}
	for _, line := range lines {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		if !headerDetected && len(header) == 0 {
			if keys, ok := sliverHeaderFields(fields); ok {
				header = keys
				headerDetected = true
				continue
			}
		}
		row := map[string]any{}
		if len(header) > 0 {
			for i, v := range fields {
				if i >= len(header) {
					break
				}
				if token := safeToken(v); token != "" {
					row[header[i]] = token
				}
			}
		} else if token := safeToken(fields[0]); token != "" {
			row["value"] = token
		}
		if len(row) > 0 {
			out = append(out, row)
		}
		if len(out) >= 256 {
			break
		}
	}
	return out
}

var sliverHeaderNames = map[string]bool{
	"id": true, "name": true, "session": true, "sessions": true,
	"transport": true, "hostname": true, "host": true, "username": true,
	"user": true, "pid": true, "os": true, "arch": true, "remote": true,
	"local": true, "last": true, "status": true, "active": true, "cwd": true,
}

func validSliverHeaderToken(token string) bool {
	if token == "" || len(token) > 32 {
		return false
	}
	for _, r := range token {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

// sliverHeaderFields recognizes a table header only when every field is a
// simple token and at least two fields are known Sliver column names (or the
// single field is a known column). This keeps a headerless first data row
// containing values like "session-1" from being dropped as a header.
func sliverHeaderFields(fields []string) ([]string, bool) {
	if len(fields) == 0 {
		return nil, false
	}
	keys := make([]string, 0, len(fields))
	hits := 0
	for _, field := range fields {
		token := strings.ToLower(strings.Trim(field, "|:"))
		if !validSliverHeaderToken(token) {
			return nil, false
		}
		if sliverHeaderNames[token] {
			hits++
		}
		keys = append(keys, token)
	}
	if len(fields) == 1 {
		if hits == 1 {
			return keys, true
		}
		return nil, false
	}
	if hits >= 2 {
		return keys, true
	}
	return nil, false
}

func safeToken(v string) string {
	var b strings.Builder
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == ':' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > 128 {
		out = out[:128]
	}
	return out
}
