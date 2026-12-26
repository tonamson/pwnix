package toolcatalog

import (
	"fmt"
	"strings"
)

func init() {
	if err := RegisterArgBuilder("identity_action", buildIdentityActionArgs); err != nil {
		panic(fmt.Sprintf("toolcatalog: register identity_action arg builder: %v", err))
	}
}

// buildIdentityActionArgs builds the fixed rt-identity argv. Target endpoint,
// tenant and provider come only from preparer env, never agent args.
func buildIdentityActionArgs(m Manifest, args map[string]any, _ ArgBuildContext) ([]string, error) {
	if m.Name != "identity_action" {
		return nil, fmt.Errorf("identity_action builder called for manifest %q", m.Name)
	}
	action, _ := args["action"].(string)
	action = strings.TrimSpace(action)
	switch action {
	case "token_devicecode", "token_client_credentials", "graph_users", "graph_apps",
		"consent_grant", "prt_issue", "oauth_app_register", "okta_authn", "google_directory_users":
	default:
		return nil, fmt.Errorf("identity_action: unsupported action %q", action)
	}
	targetMode, _ := args["target_mode"].(string)
	if strings.TrimSpace(targetMode) != "assigned_sandbox" {
		return nil, fmt.Errorf("identity_action: target_mode must be assigned_sandbox")
	}
	argv := []string{m.Binary, "--action", action, "--target-mode", "assigned_sandbox", "--credential-file", "/work/.rt/cred.json"}
	if v, ok := args["max_items"]; ok && v != nil {
		n, err := JSONIntValue(v)
		if err != nil || n < 1 || n > 100 {
			return nil, fmt.Errorf("identity_action: max_items must be 1..100")
		}
		argv = append(argv, "--max-items", fmt.Sprintf("%d", n))
	}
	if username, _ := args["username"].(string); strings.TrimSpace(username) != "" {
		if len(username) > 255 || strings.ContainsAny(username, "\x00\r\n") {
			return nil, fmt.Errorf("identity_action: invalid username")
		}
		argv = append(argv, "--username", strings.TrimSpace(username))
	}
	return argv, nil
}
