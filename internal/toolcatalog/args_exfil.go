package toolcatalog

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	exfilDefaultMaxBytes = int64(65536)
	exfilMaxMaxBytes     = int64(1048576)
	exfilMaxTotalBytes   = int64(3 << 20)
	exfilMaxWallClockS   = int64(120)
	exfilDefaultTimeout  = int64(30)
	exfilDefaultRepeat   = int64(1)
	exfilDefaultInterval = int64(0)
)

func init() {
	if err := RegisterArgBuilder("exfil_send", buildExfilSendArgs); err != nil {
		panic(fmt.Sprintf("toolcatalog: register exfil_send arg builder: %v", err))
	}
}

func exfilIntArg(raw any) (int64, error) {
	switch v := raw.(type) {
	case int:
		return int64(v), nil
	case int64:
		return v, nil
	default:
		n, err := exfilIntArg(raw)
		return int64(n), err
	}
}

func exfilStringArg(args map[string]any, key string) string {
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

// buildExfilSendArgs builds the fixed rt-exfil argv for an exfil_send
// manifest. Destination host/port comes only from the resolved allowlisted
// destination context (never agent input); the staged canary path and labels
// are fixed.
func buildExfilSendArgs(m Manifest, args map[string]any, ctx ArgBuildContext) ([]string, error) {
	if m.Name != "exfil_send" {
		return nil, fmt.Errorf("exfil_send builder called for manifest %q", m.Name)
	}
	action := exfilStringArg(args, "action")
	destinationID := exfilStringArg(args, "destination_id")
	switch action {
	case "http", "dns", "smb":
	default:
		return nil, fmt.Errorf("exfil_send: unsupported action %q", action)
	}
	if action == "http" && destinationID != "oast-http" {
		return nil, fmt.Errorf("exfil_send: action http requires destination oast-http")
	}
	if action == "dns" && destinationID != "oast-dns" {
		return nil, fmt.Errorf("exfil_send: action dns requires destination oast-dns")
	}
	if action == "smb" && destinationID != "target-smb" {
		return nil, fmt.Errorf("exfil_send: action smb requires destination target-smb")
	}
	stagedID := exfilStringArg(args, "staged_artifact_id")
	if stagedID == "" || len(stagedID) > 128 {
		return nil, fmt.Errorf("exfil_send: staged_artifact_id is required")
	}
	targetID := exfilStringArg(args, "target_id")
	credentialRef := exfilStringArg(args, "credential_ref")
	oastSession := exfilStringArg(args, "oast_session_id")
	if destinationID == "target-smb" {
		if targetID == "" {
			return nil, fmt.Errorf("exfil_send: target_id is required for target-smb")
		}
		if credentialRef == "" {
			return nil, fmt.Errorf("exfil_send: credential_ref is required for target-smb")
		}
	} else {
		if targetID != "" {
			return nil, fmt.Errorf("exfil_send: target_id is rejected for OAST destinations")
		}
		if oastSession == "" {
			return nil, fmt.Errorf("exfil_send: oast_session_id is required for OAST destinations")
		}
		if credentialRef != "" {
			return nil, fmt.Errorf("exfil_send: credential_ref is rejected for HTTP/DNS destinations")
		}
	}

	maxBytes := exfilDefaultMaxBytes
	if raw, ok := args["max_bytes"]; ok {
		n, err := exfilIntArg(raw)
		if err != nil {
			return nil, fmt.Errorf("exfil_send: max_bytes: %w", err)
		}
		maxBytes = n
	}
	if maxBytes < 1024 || maxBytes > exfilMaxMaxBytes {
		return nil, fmt.Errorf("exfil_send: max_bytes must be between 1024 and %d", exfilMaxMaxBytes)
	}
	timeout := exfilDefaultTimeout
	if raw, ok := args["timeout_s"]; ok {
		n, err := exfilIntArg(raw)
		if err != nil {
			return nil, fmt.Errorf("exfil_send: timeout_s: %w", err)
		}
		timeout = n
	}
	if timeout < 5 || timeout > 120 {
		return nil, fmt.Errorf("exfil_send: timeout_s must be between 5 and 120")
	}
	repeat := exfilDefaultRepeat
	if raw, ok := args["repeat"]; ok {
		n, err := exfilIntArg(raw)
		if err != nil {
			return nil, fmt.Errorf("exfil_send: repeat: %w", err)
		}
		repeat = n
	}
	if repeat < 1 || repeat > 3 {
		return nil, fmt.Errorf("exfil_send: repeat must be between 1 and 3")
	}
	interval := exfilDefaultInterval
	if raw, ok := args["interval_s"]; ok {
		n, err := exfilIntArg(raw)
		if err != nil {
			return nil, fmt.Errorf("exfil_send: interval_s: %w", err)
		}
		interval = n
	}
	if interval < 0 || interval > 60 {
		return nil, fmt.Errorf("exfil_send: interval_s must be between 0 and 60")
	}
	if maxBytes*repeat > exfilMaxTotalBytes {
		return nil, fmt.Errorf("exfil_send: max_bytes*repeat exceeds %d bytes", exfilMaxTotalBytes)
	}
	if repeat*timeout+(repeat-1)*interval > exfilMaxWallClockS {
		return nil, fmt.Errorf("exfil_send: total wall clock exceeds %ds", exfilMaxWallClockS)
	}
	endpoint := strings.TrimSpace(ctx.Endpoint)
	if endpoint == "" {
		return nil, fmt.Errorf("exfil_send: resolved destination endpoint is required")
	}
	path := strings.TrimSpace(ctx.DestinationPath)
	if path == "" {
		switch destinationID {
		case "oast-http":
			path = "/rt-canary"
		case "target-smb":
			path = "rt-exfil/canary.bin"
		}
	}
	argv := []string{
		m.Binary,
		"--channel", action,
		"--input", "/work/input/staged.bin",
		"--destination", endpoint,
		"--path", path,
		"--max-bytes", strconv.FormatInt(maxBytes, 10),
		"--timeout", strconv.FormatInt(timeout, 10),
		"--destination-id", destinationID,
	}
	switch action {
	case "dns":
		argv = append(argv, "--dns-labels-file", "/work/input/dns-labels.txt")
	case "smb":
		argv = append(argv, "--credential-file", "/run/rt-cred/cred")
	}
	return argv, nil
}
