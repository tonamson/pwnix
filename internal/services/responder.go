package services

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
)

func newResponderProfile() domain.ServiceProfile {
	return domain.ServiceProfile{
		Name:                 "responder",
		Kind:                 domain.ServiceKindService,
		Provider:             domain.SessionProviderDind,
		ImageRef:             phase3.ImageLabTools,
		Cmd:                  []string{"/usr/local/bin/rt-responder", "-I", "eth0", "-w"},
		Env:                  map[string]string{"PWNIX_SERVICE": "responder"},
		HealthCheckJSON:      `{"kind":"process","command":"rt-responder"}`,
		TTLMinutes:           30,
		LabOnly:              true,
		RequiresLabDefault:   true,
		RequiresCapabilities: []string{"NET_RAW", "NET_ADMIN"},
		StepUpClass:          "l2_poisoning",
		LabProfile:           "lab-isolated",
		AllowedActions:       []string{"start", "stop", "status"},
		Actions: []domain.ServiceActionSpec{
			{Name: "start", Risk: "high", RequiresApproval: true, ApprovalClass: "l2_poisoning", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"analyze":{"type":"boolean"},"interface":{"type":"string","enum":["eth0","eth1"]}}}`)},
			{Name: "stop", Risk: "medium", RequiresApproval: true, ApprovalClass: "l2_poisoning", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
			{Name: "status", Risk: "low", RequiresApproval: true, ApprovalClass: "l2_poisoning", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
		},
		RotationJSON: `{"kind":"none"}`,
		LicenseNote:  "Responder upstream lgandx/Responder LICENSE (GPL-3.0-only); internal-only, not redistributed; pinned v3.2.2.0 source verified in image labels",
	}
}

type responderStatus struct {
	Status    string `json:"status"`
	Interface string `json:"interface"`
	Analyze   bool   `json:"analyze"`
	WriteLogs bool   `json:"write_logs"`
}

// parseResponderStatus enforces the wrapper's exact --status contract:
// exit 0 + {"status":"running",...} or exit 3 + {"status":"stopped"}.
// Malformed/unknown probe output fails closed instead of falling through to a
// second Responder bind.
func parseResponderStatus(exitCode int, rawOutput string) (responderStatus, error) {
	line := firstLine(rawOutput)
	switch exitCode {
	case 0:
		var st responderStatus
		if err := json.Unmarshal([]byte(line), &st); err != nil || st.Status != "running" {
			return responderStatus{}, fmt.Errorf("services: responder status probe returned invalid running status")
		}
		return st, nil
	case 3:
		var st responderStatus
		if err := json.Unmarshal([]byte(line), &st); err != nil || st.Status != "stopped" {
			return responderStatus{}, fmt.Errorf("services: responder status probe returned invalid stopped status")
		}
		return st, nil
	default:
		return responderStatus{}, fmt.Errorf("services: responder status probe exited %d", exitCode)
	}
}

func (ac *actionContext) responderListenerState(iface string, analyze bool) (bool, error) {
	doc, err := parseMeta(ac.session.MetadataJSON)
	if err != nil {
		return false, err
	}
	raw, ok := doc.raw["listener"].(map[string]any)
	if !ok || raw == nil {
		return false, nil
	}
	status, _ := raw["status"].(string)
	if status != "running" {
		return false, nil
	}
	runningIface, _ := raw["interface"].(string)
	runningAnalyze, _ := raw["analyze"].(bool)
	if runningIface != "" && runningIface != iface {
		return false, fmt.Errorf("services: responder already running on interface %q; stop before switching to %q", runningIface, iface)
	}
	if runningAnalyze != analyze {
		return false, fmt.Errorf("services: responder already running with analyze=%t; stop before changing mode", runningAnalyze)
	}
	return true, nil
}

func handleResponderAction(ctx context.Context, ac *actionContext) (map[string]any, error) {
	switch ac.action {
	case "start":
		iface := "eth0"
		if v, ok := ac.args["interface"].(string); ok && v != "" {
			if v != "eth0" && v != "eth1" {
				return nil, fmt.Errorf("services: responder interface %q is not allowlisted", v)
			}
			iface = v
		}
		analyze, _ := ac.args["analyze"].(bool)
		if already, err := ac.responderListenerState(iface, analyze); err != nil {
			return nil, err
		} else if already {
			return map[string]any{"status": "running", "interface": iface, "analyze": analyze, "already_running": true}, nil
		}
		// The session container starts rt-responder as its main process. Query
		// the wrapper's real process state first so a start action is
		// idempotent and never attempts a second bind in the same container.
		statusArgv := []string{"/usr/local/bin/rt-responder", "--status"}
		statusRes, statusErr := ac.exec(ctx, statusArgv)
		if statusErr != nil {
			return nil, statusErr
		}
		st, serr := parseResponderStatus(statusRes.ExitCode, ac.rawOutput)
		if serr != nil {
			return nil, serr
		}
		if st.Status == "running" {
			if st.Interface != "" && st.Interface != iface {
				return nil, fmt.Errorf("services: responder already running on interface %q; stop before switching to %q", st.Interface, iface)
			}
			if st.Interface != "" && st.Analyze != analyze {
				return nil, fmt.Errorf("services: responder already running with analyze=%t; stop before changing mode", st.Analyze)
			}
			ac.setServiceField("listener", map[string]any{"interface": iface, "status": "running", "l2": true, "analyze": analyze})
			return map[string]any{"status": "running", "interface": iface, "analyze": analyze, "already_running": true}, nil
		}
		argv := []string{"/usr/local/bin/rt-responder", "-I", iface, "-w"}
		if analyze {
			argv = append(argv, "-A")
		}
		ac.execArgv = argv
		res, err := ac.exec(ctx, argv)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, fmt.Errorf("services: responder start exited %d", res.ExitCode)
		}
		ac.setServiceField("listener", map[string]any{"interface": iface, "status": "running", "l2": true, "analyze": analyze})
		// Extract NTLM hashes from the raw (pre-redaction) upstream logs, seal
		// them in the vault and register every secret with the redactor before
		// any output/event/action persistence. Any extraction/vault failure
		// fails the action closed.
		hashes := phase3.ExtractResponderHashes(ac.rawOutput)
		vaultRefs := []string{}
		for _, h := range hashes {
			ref, verr := ac.storeExtractedHash(ctx, h)
			if verr != nil {
				return nil, verr
			}
			vaultRefs = append(vaultRefs, ref)
		}
		return map[string]any{"status": "running", "interface": iface, "analyze": analyze, "hashes_extracted": len(vaultRefs), "vault_refs": vaultRefs, "exit_code": res.ExitCode}, nil
	case "stop":
		ac.stopAfter = true
		ac.setServiceField("listener", nil)
		return map[string]any{"status": "stopped"}, nil
	case "status":
		return map[string]any{"status": "running"}, nil
	default:
		return nil, fmt.Errorf("services: unsupported responder action %q", ac.action)
	}
}

func (ac *actionContext) storeExtractedHash(ctx context.Context, h phase3.ResponderHash) (string, error) {
	if ac.m.Vault == nil {
		return "", fmt.Errorf("services: vault is not configured for captured hash extraction")
	}
	meta := fmt.Sprintf(`{"format":%q,"source":"responder","user":%q,"domain":%q,"provenance_session_id":%q}`,
		h.Format, h.User, h.Domain, ac.session.ID)
	cred, err := ac.m.Vault.AddCredential(ctx, vaultCredentialInputFromService(
		ac.session.EngagementID, domain.CredentialNTLMHash, h.User, h.Domain, h.RawHash, meta, ac.session.RunID))
	if err != nil {
		return "", fmt.Errorf("services: store captured hash in vault failed")
	}
	// Register the secret immediately so logs, events, action output and
	// artifacts redact every captured hash string.
	ac.redactor.AddSecret(h.RawHash)
	ac.vaultRecorded = append(ac.vaultRecorded, cred.ID)
	return cred.ID, nil
}

func vaultHashSecretForTest(h phase3.ResponderHash) string { return strings.TrimSpace(h.RawHash) }

func firstLine(raw string) string {
	if i := strings.IndexAny(raw, "\r\n"); i >= 0 {
		return raw[:i]
	}
	return raw
}
