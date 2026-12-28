package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/endpointtarget"
)

func init() {
	for _, tool := range []string{"linux_enum", "pspy_capture", "lsof_enum", "host_antiforensics"} {
		if err := RegisterInputPreparer(tool, endpointInputPreparer{}); err != nil {
			panic(err)
		}
	}
}

type endpointInputPreparer struct{}

// PrepareToolInput resolves the active assigned endpoint target, validates it,
// stages the pinned known_hosts and SSH private key, and returns non-secret
// host/port/user env. No arbitrary host/command input exists.
func (endpointInputPreparer) PrepareToolInput(ctx context.Context, req PrepareRequest) (PrepareResult, error) {
	if req.ToolName != "linux_enum" && req.ToolName != "pspy_capture" && req.ToolName != "lsof_enum" && req.ToolName != "host_antiforensics" {
		return PrepareResult{}, fmt.Errorf("endpointinputs: unexpected tool %q", req.ToolName)
	}
	obj, err := req.Manifest.ValidateArgs(req.Args)
	if err != nil {
		return PrepareResult{}, err
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		return PrepareResult{}, err
	}
	var in struct {
		CredentialRef string `json:"credential_ref"`
		Action        string `json:"action"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return PrepareResult{}, err
	}
	if req.Deps.PlatformTargets == nil {
		return PrepareResult{}, errors.New("endpoint: platform target resolver is not configured")
	}
	target, err := req.Deps.PlatformTargets.RequireActive(ctx, req.EngagementID, "endpoint")
	if err != nil {
		return PrepareResult{}, fmt.Errorf("endpoint: resolve assigned endpoint target: %w", err)
	}
	if err := endpointtarget.ValidateEndpointTarget(*target, req.Engagement); err != nil {
		return PrepareResult{}, err
	}
	if strings.TrimSpace(in.CredentialRef) != target.CredentialRef {
		return PrepareResult{}, errors.New("endpoint: credential_ref is not the assigned target credential")
	}
	host, port, err := endpointtarget.SplitEndpoint(target.Endpoint)
	if err != nil {
		return PrepareResult{}, err
	}
	knownHosts, err := endpointtarget.HostKeyKnownHosts(target.Endpoint, target.HostKeyFingerprint)
	if err != nil {
		return PrepareResult{}, err
	}
	user := strings.TrimSpace(target.LabelAllowlist["ssh_user"])
	if user == "" {
		user = "rt"
	}
	for _, c := range user {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return PrepareResult{}, errors.New("endpoint: invalid ssh_user attribute")
		}
	}
	if req.Deps.Vault == nil {
		return PrepareResult{}, errors.New("endpoint: vault is not configured for SSH key resolution")
	}
	key, err := req.Deps.Vault.Resolve(ctx, target.CredentialRef, req.EngagementID)
	if err != nil {
		return PrepareResult{}, fmt.Errorf("endpoint: resolve SSH key: %w", err)
	}
	if len(key) == 0 || len(key) > 64*1024 {
		zeroBytes(key)
		return PrepareResult{}, errors.New("endpoint: invalid SSH key material size")
	}
	stagedKey := append([]byte(nil), key...)
	zeroBytes(key)
	return PrepareResult{
		CredentialFiles: map[string][]byte{"/work/creds/id_ed25519": stagedKey},
		ReadOnlyFiles:   map[string][]byte{"/work/input/known_hosts": knownHosts},
		Env: map[string]string{
			"PWNIX_ENDPOINT_HOST": host,
			"PWNIX_ENDPOINT_PORT": port,
			"PWNIX_ENDPOINT_USER": user,
		},
		Targets: []PreparedTarget{{Host: host, Port: mustPort(port), Protocol: "tcp", Role: "endpoint"}},
		PreparedFields: map[string]string{
			"target_id":            target.ID,
			"endpoint":             target.Endpoint,
			"host_key_fingerprint": target.HostKeyFingerprint,
			"credential_ref":       target.CredentialRef,
			"ssh_user":             user,
			"cleanup_plan":         "rm -f /tmp/pspy64",
		},
	}, nil
}

func mustPort(raw string) int {
	n := 0
	if _, err := fmt.Sscanf(raw, "%d", &n); err != nil {
		return 22
	}
	return n
}
