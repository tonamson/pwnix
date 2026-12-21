package services

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/phase3"
)

var (
	ntlmv2HashRe = regexp.MustCompile(`(?m)^([A-Za-z0-9._-]+)::([^:\s]+):([0-9A-Fa-f]{16}):([0-9A-Fa-f]{32}):([0-9A-Fa-f]+)$`)
	ntlmv1HashRe = regexp.MustCompile(`(?m)^([A-Za-z0-9._-]+):::([0-9A-Fa-f]{16}):([0-9A-Fa-f]{32}):([0-9A-Fa-f]+)$`)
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
		LicenseNote:  "Responder upstream lgandx/Responder LICENSE (GPL-3.0-only); internal-only, not redistributed",
	}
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
		argv := []string{"/usr/local/bin/rt-responder", "-I", iface, "-w"}
		if analyze, _ := ac.args["analyze"].(bool); analyze {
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
		ac.setServiceField("listener", map[string]any{"interface": iface, "status": "running", "l2": true})
		hashes := extractResponderHashes(ac.redactedOutput)
		vaultRefs := []string{}
		for _, h := range hashes {
			ref, verr := ac.storeExtractedHash(ctx, h)
			if verr != nil {
				return nil, verr
			}
			vaultRefs = append(vaultRefs, ref)
		}
		return map[string]any{"status": "running", "interface": iface, "hashes_extracted": len(vaultRefs), "vault_refs": vaultRefs, "exit_code": res.ExitCode}, nil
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

type extractedHash struct {
	User    string
	Domain  string
	Format  string
	RawHash string
	Value   string
}

func extractResponderHashes(output string) []extractedHash {
	var out []extractedHash
	for _, m := range ntlmv2HashRe.FindAllStringSubmatch(output, 32) {
		raw := strings.Join([]string{m[1], m[2], m[3], m[4], m[5]}, ":")
		out = append(out, extractedHash{
			User: m[1], Domain: m[2], Format: "netntlmv2",
			RawHash: raw,
			Value:   strings.Join([]string{m[1], m[2], m[3], m[4], m[5]}, ":::"),
		})
	}
	for _, m := range ntlmv1HashRe.FindAllStringSubmatch(output, 32) {
		raw := strings.Join([]string{m[1], m[2], m[3], m[4]}, ":")
		out = append(out, extractedHash{User: m[1], Format: "netntlm", RawHash: raw, Value: raw})
	}
	return out
}

func (ac *actionContext) storeExtractedHash(ctx context.Context, h extractedHash) (string, error) {
	if ac.m.Vault == nil {
		return "", fmt.Errorf("services: vault is not configured for captured hash extraction")
	}
	meta := fmt.Sprintf(`{"format":%q,"source":"responder","user":%q,"domain":%q}`, h.Format, h.User, h.Domain)
	cred, err := ac.m.Vault.AddCredential(ctx, vaultCredentialInputFromService(ac.session.EngagementID, domain.CredentialNTLMHash, h.User, h.Domain, h.RawHash, meta, ac.session.RunID))
	if err != nil {
		return "", fmt.Errorf("services: store captured hash in vault failed")
	}
	ac.vaultRecorded = append(ac.vaultRecorded, cred.ID)
	return cred.ID, nil
}
