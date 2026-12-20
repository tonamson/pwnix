package toolcatalog

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	mitmCaptureTool = "mitm_capture"
	mitmBinary      = "/usr/local/bin/mitmdump"
	mitmListenPort  = "8080"
)

var mitmSessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func init() {
	if err := RegisterArgBuilder(mitmCaptureTool, buildMITMCaptureArgs); err != nil {
		panic(fmt.Sprintf("toolcatalog: register mitm arg builder: %v", err))
	}
}

// buildMITMCaptureArgs validates the strict manifest arguments and emits the
// fixed mitmdump argv shape (entrypoint mitmdump; no shell, no caller-supplied
// flags or script paths). The per-engagement CA/config and isolated network
// are provisioned by the managed runtime adapter.
func buildMITMCaptureArgs(m Manifest, obj map[string]any, _ ArgBuildContext) ([]string, error) {
	if m.Name != mitmCaptureTool {
		return nil, fmt.Errorf("mitm builder cannot build manifest %q", m.Name)
	}
	if m.Binary != mitmBinary {
		return nil, fmt.Errorf("mitm manifest binary must be %s; got %q", mitmBinary, m.Binary)
	}
	action, ok := obj["action"].(string)
	if !ok || (action != "start" && action != "stop") {
		return nil, fmt.Errorf("action must be start or stop")
	}
	engagementID, ok := obj["engagement_id"].(string)
	if !ok || !mitmSessionIDPattern.MatchString(engagementID) {
		return nil, fmt.Errorf("engagement_id is invalid")
	}
	if rawSession, exists := obj["session_id"]; exists {
		sessionID, ok := rawSession.(string)
		if !ok || !mitmSessionIDPattern.MatchString(sessionID) {
			return nil, fmt.Errorf("session_id is invalid")
		}
	}
	if rawTarget, exists := obj["target_url"]; exists {
		targetURL, ok := rawTarget.(string)
		if !ok || targetURL == "" || strings.TrimSpace(targetURL) != targetURL ||
			strings.ContainsAny(targetURL, "\x00\r\n") {
			return nil, fmt.Errorf("target_url is invalid")
		}
		parsed, err := url.Parse(targetURL)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil {
			return nil, fmt.Errorf("target_url is invalid")
		}
		scheme := strings.ToLower(parsed.Scheme)
		if scheme != "http" && scheme != "https" {
			return nil, fmt.Errorf("target_url must be http(s)")
		}
	}
	return []string{
		m.Binary,
		"--quiet",
		"--listen-host", "0.0.0.0",
		"--listen-port", mitmListenPort,
		"--set", "confdir=/work/pwnix-mitm/conf",
		"--set", "cadir=/work/pwnix-mitm/ca",
		"--set", "body_size_limit=32768",
		"--set", "stream_large_bodies=32768",
		"--scripts", "/opt/pwnix/mitm/addon.py",
	}, nil
}
