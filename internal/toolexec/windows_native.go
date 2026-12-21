package toolexec

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/winrm"
)

// WindowsNativeInput is the toolexec-neutral request passed to an injected
// Windows-native runner (implemented by an adapter over services.WindowsRunner
// in cmd/pwnixw to avoid a package import cycle).
type WindowsNativeInput struct {
	EngagementID       string
	RunID              string
	NodeID             string
	SessionID          string
	Target             winrm.Target
	Action             string
	Domain             string
	DC                 string
	Service            string
	Username           string
	User               string
	TicketRef          string
	CredentialRef      string
	WinRMCredentialRef string
	Collection         string
	Zip                bool
	TimeoutS           int
	ImageDigest        string
}

// WindowsNativeResult is the bounded, already-redacted result from the
// WindowsRunner path.
type WindowsNativeResult struct {
	Tool        string
	Action      string
	ExitCode    int
	Output      string
	Stderr      string
	Files       map[string][]byte
	VaultRefs   []string
	CleanupDone bool
	VMReset     bool
}

// WindowsNativeRunner executes approved windows_native tool manifests through
// the WindowsRunner/WinRM/QEMU path (never the Wine container path).
type WindowsNativeRunner interface {
	RunApproved(ctx context.Context, tool string, input WindowsNativeInput) (*WindowsNativeResult, error)
}

func windowsNativeToolName(manifestName string) (string, error) {
	switch manifestName {
	case "rubeus_action":
		return "rubeus", nil
	case "mimikatz_action":
		return "mimikatz", nil
	case "sharphound_collect":
		return "sharphound", nil
	default:
		return "", fmt.Errorf("windows-native manifest %q has no WindowsRunner tool mapping", manifestName)
	}
}

func windowsNativeInputFromArgs(req ExecuteRequest, manifestName string, argsObj map[string]any, timeout time.Duration) (string, WindowsNativeInput, error) {
	tool, err := windowsNativeToolName(manifestName)
	if err != nil {
		return "", WindowsNativeInput{}, err
	}
	str := func(key string) string {
		v, _ := argsObj[key].(string)
		return strings.TrimSpace(v)
	}
	action := str("action")
	if tool == "sharphound" && action == "" {
		action = "collect"
	}
	dc := str("dc")
	if dc == "" && (tool == "rubeus" || tool == "mimikatz") {
		dc = str("target")
	}
	collection := str("collection")
	if tool == "sharphound" && collection == "" {
		collection = "Default"
	}
	zipFlag, _ := argsObj["zip"].(bool)
	timeoutS := int(timeout / time.Second)
	if timeoutS <= 0 {
		timeoutS = 120
	}
	if raw, ok := argsObj["timeout_s"]; ok && raw != nil {
		var n int
		if b, merr := json.Marshal(raw); merr == nil {
			_ = json.Unmarshal(b, &n)
			if n > 0 {
				timeoutS = n
			}
		}
	}
	input := WindowsNativeInput{
		EngagementID: req.Engagement.ID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		SessionID:    req.SessionID,
		Target: winrm.Target{
			EngagementID: req.Engagement.ID,
			RunID:        req.RunID,
			NodeID:       req.NodeID,
			SessionID:    req.SessionID,
			NetworkName:  "rt-labwin-" + req.Engagement.ID,
			Port:         5985,
		},
		Action:             action,
		Domain:             str("domain"),
		DC:                 dc,
		Service:            str("service"),
		Username:           str("username"),
		User:               str("user"),
		TicketRef:          str("ticket_ref"),
		CredentialRef:      str("credential_ref"),
		WinRMCredentialRef: str("winrm_credential_ref"),
		Collection:         collection,
		Zip:                zipFlag,
		TimeoutS:           timeoutS,
	}
	return tool, input, nil
}
