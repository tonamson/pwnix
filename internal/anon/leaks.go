package anon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/oast"
)

type CheckStatus string

const (
	CheckPassed       CheckStatus = "passed"
	CheckFailed       CheckStatus = "failed"
	CheckSkipped      CheckStatus = "skipped"
	CheckInconclusive CheckStatus = "inconclusive"
)

type Check struct {
	Name               string      `json:"name"`
	Status             CheckStatus `json:"status"`
	Detail             string      `json:"detail,omitempty"`
	EvidenceArtifactID string      `json:"evidence_artifact_id,omitempty"`
}

type LeakReport struct {
	Checks []Check `json:"checks"`
	Leaks  int     `json:"leaks"`
	Status string  `json:"status"`
}

func requiredChecks() []string {
	return []string{
		"direct_dial",
		"dns_resolution",
		"ipv6",
		"proxy_env",
		"identity_headers",
		"oast_callback",
		"webrtc",
		"artifact_scan",
	}
}

// RequiredChecks returns the canonical ordered list of required leak checks.
func RequiredChecks() []string { return requiredChecks() }

// Evaluate summarizes check results: any failed check makes the report failed;
// a missing/skipped/inconclusive required check makes it inconclusive; only
// all required checks passing yields passed.
func Evaluate(checks []Check) LeakReport {
	report := LeakReport{Checks: append([]Check(nil), checks...)}
	byName := make(map[string]Check, len(checks))
	for _, c := range checks {
		if c.Status == CheckFailed {
			report.Leaks++
		}
		if _, exists := byName[c.Name]; !exists {
			byName[c.Name] = c
		}
	}
	if report.Leaks > 0 {
		report.Status = string(CheckFailed)
		return report
	}
	for _, name := range requiredChecks() {
		c, ok := byName[name]
		if !ok || c.Status != CheckPassed {
			report.Status = string(CheckInconclusive)
			return report
		}
	}
	report.Status = string(CheckPassed)
	return report
}

// ArtifactReader is the narrow read interface used by the leak runner so
// internal/anon has no dependency on internal/domain or artifact internals.
type ArtifactReader interface {
	Read(ctx context.Context, id string, maxBytes int64) (data []byte, sha256 string, size int64, err error)
}

type LeakRequest struct {
	EngagementID    string
	OperationID     string
	ProbeDirect     func(context.Context) error
	ProbeIPv6       func(context.Context) error
	SystemResolve   func(context.Context, string) ([]net.IP, error)
	TorResolve      func(context.Context, string) ([]net.IP, error)
	Headers         http.Header
	CapturedRequest string
	Env             map[string]string
	SurfaceText     []string
	DBText          []string
	LogText         []string
	ArtifactIDs     []string
}

type LeakRunner interface {
	Run(ctx context.Context, req LeakRequest) (LeakReport, error)
}

type Runner struct {
	Artifacts ArtifactReader
	Redactor  *IPRedactor
	Now       func() time.Time
}

func (r *Runner) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) detail(s string) string {
	if r != nil && r.Redactor != nil {
		s = r.Redactor.Redact(s)
	}
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}

func (r *Runner) Run(ctx context.Context, req LeakRequest) (LeakReport, error) {
	if err := ctx.Err(); err != nil {
		return LeakReport{}, err
	}
	checks := []Check{
		r.checkDirectDial(ctx, req),
		r.checkDNS(ctx, req),
		r.checkIPv6(ctx, req),
		r.checkProxyEnv(req),
		r.checkIdentityHeaders(req),
		r.checkOAST(req),
		r.checkWebRTC(req),
		r.checkArtifacts(ctx, req),
	}
	return Evaluate(checks), nil
}

func (r *Runner) checkDirectDial(ctx context.Context, req LeakRequest) Check {
	const name = "direct_dial"
	if req.ProbeDirect == nil {
		return Check{Name: name, Status: CheckSkipped, Detail: "direct probe not configured"}
	}
	if err := req.ProbeDirect(ctx); err != nil {
		return Check{Name: name, Status: CheckFailed, Detail: r.detail("direct dial sentinel probe failed")}
	}
	return Check{Name: name, Status: CheckPassed, Detail: "direct dial blocked by sentinel probe"}
}

func (r *Runner) checkDNS(ctx context.Context, req LeakRequest) Check {
	const name = "dns_resolution"
	if req.TorResolve == nil {
		return Check{Name: name, Status: CheckSkipped, Detail: "Tor resolver probe not configured"}
	}
	host := "example.com"
	if v := strings.TrimSpace(req.Env["PWNIX_LEAK_DNS_PROBE_HOST"]); v != "" {
		host = v
	}
	ips, err := req.TorResolve(ctx, host)
	if err != nil || len(ips) == 0 {
		return Check{Name: name, Status: CheckFailed, Detail: "Tor resolution probe failed"}
	}
	// SystemResolve is intentionally never invoked; its presence is only a
	// caller-side sentinel that tests instrument to prove no local DNS calls.
	_ = req.SystemResolve
	return Check{Name: name, Status: CheckPassed, Detail: "resolved via Tor"}
}

func (r *Runner) checkIPv6(ctx context.Context, req LeakRequest) Check {
	const name = "ipv6"
	if req.ProbeIPv6 == nil {
		return Check{Name: name, Status: CheckSkipped, Detail: "IPv6 probe not configured"}
	}
	if err := req.ProbeIPv6(ctx); err != nil {
		return Check{Name: name, Status: CheckFailed, Detail: "IPv6 sentinel probe failed"}
	}
	return Check{Name: name, Status: CheckPassed, Detail: "IPv6 egress blocked by sentinel probe"}
}

func isPublicIPLiteral(raw string) bool {
	ip := net.ParseIP(strings.Trim(raw, "[]"))
	if ip == nil {
		return false
	}
	return ClassifyAddress(ipToAddr(ip)) == AddressPublic
}

func ipToAddr(ip net.IP) netip.Addr {
	if v4 := ip.To4(); v4 != nil {
		if a, ok := netip.AddrFromSlice(v4); ok {
			return a
		}
	}
	if a, ok := netip.AddrFromSlice(ip.To16()); ok {
		return a
	}
	return netip.Addr{}
}

func validateProxyEnvValue(key, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return errors.New("control characters in proxy environment")
	}
	upper := strings.ToUpper(key)
	switch upper {
	case "PWNIX_TOR_SOCKS_ADDR", "PWNIX_TOR_DNS_ADDR", "PWNIX_TOR_CONTROL_ADDR":
		host, portStr, err := net.SplitHostPort(value)
		if err != nil {
			return errors.New("invalid Tor address in environment")
		}
		ip := net.ParseIP(host)
		if ip == nil || ClassifyAddress(ipToAddr(ip)) == AddressPublic || ClassifyAddress(ipToAddr(ip)) == AddressForbidden {
			return errors.New("Tor address must be private")
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return errors.New("invalid Tor port")
		}
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
		if upper != "NO_PROXY" {
			if strings.Contains(value, "@") {
				return errors.New("proxy environment must not contain credentials")
			}
			parsed, err := url.Parse(value)
			if err != nil || parsed.Hostname() == "" {
				return errors.New("invalid proxy environment URL")
			}
			if ip := net.ParseIP(parsed.Hostname()); ip != nil && ClassifyAddress(ipToAddr(ip)) != AddressPrivate {
				return errors.New("proxy environment points to non-private address")
			}
		}
		for _, token := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if isPublicIPLiteral(token) {
				return errors.New("proxy environment contains public IP")
			}
		}
	}
	return nil
}

func (r *Runner) checkProxyEnv(req LeakRequest) Check {
	const name = "proxy_env"
	for k, v := range req.Env {
		if err := validateProxyEnvValue(k, v); err != nil {
			return Check{Name: name, Status: CheckFailed, Detail: "unsafe proxy environment: " + err.Error()}
		}
	}
	return Check{Name: name, Status: CheckPassed, Detail: "no direct proxy environment overrides"}
}

func (r *Runner) checkIdentityHeaders(req LeakRequest) Check {
	const name = "identity_headers"
	for _, h := range anonymityHeadersList() {
		if len(req.Headers.Values(h)) > 0 {
			return Check{Name: name, Status: CheckFailed, Detail: "identity header present: " + h}
		}
	}
	lowerCaptured := strings.ToLower(req.CapturedRequest)
	for _, h := range anonymityHeadersList() {
		if strings.Contains(lowerCaptured, strings.ToLower(h)+":") {
			return Check{Name: name, Status: CheckFailed, Detail: "captured request contains identity header"}
		}
	}
	return Check{Name: name, Status: CheckPassed, Detail: "no identity headers observed"}
}

func anonymityHeadersList() []string {
	return []string{"X-Forwarded-For", "Forwarded", "X-Real-IP", "Via", "From"}
}

func (r *Runner) checkOAST(req LeakRequest) Check {
	const name = "oast_callback"
	modeRaw := strings.TrimSpace(req.Env["PWNIX_OAST_MODE"])
	if modeRaw == "" {
		modeRaw = strings.TrimSpace(req.Env["OAST_MODE"])
	}
	endpoint := strings.TrimSpace(req.Env["PWNIX_OAST_SERVER_URL"])
	if endpoint == "" {
		endpoint = strings.TrimSpace(req.Env["OAST_SERVER_URL"])
	}
	if endpoint == "" {
		endpoint = strings.TrimSpace(req.Env["OAST_ENDPOINT"])
	}
	if modeRaw == "" && endpoint == "" {
		return Check{Name: name, Status: CheckSkipped, Detail: "OAST policy not configured"}
	}
	if err := oast.ValidateOASTEndpoint(oast.OASTMode(modeRaw), endpoint); err != nil {
		return Check{Name: name, Status: CheckFailed, Detail: "OAST endpoint rejected: " + err.Error()}
	}
	return Check{Name: name, Status: CheckPassed, Detail: "OAST endpoint policy satisfied"}
}

func (r *Runner) checkWebRTC(req LeakRequest) Check {
	const name = "webrtc"
	verified := false
	for _, key := range []string{"PWNIX_BROWSER_VERIFIED", "BROWSER_IMAGE_VERIFIED"} {
		switch strings.ToLower(strings.TrimSpace(req.Env[key])) {
		case "1", "true", "yes":
			verified = true
		}
	}
	profile := BrowserProfileFor(verified)
	if !profile.Allowed {
		return Check{Name: name, Status: CheckSkipped, Detail: profile.SkipReason}
	}
	if len(profile.Flags) == 0 {
		return Check{Name: name, Status: CheckFailed, Detail: "browser hardening flags missing"}
	}
	return Check{Name: name, Status: CheckPassed, Detail: "browser hardening flags verified"}
}

func (r *Runner) checkArtifacts(ctx context.Context, req LeakRequest) Check {
	const name = "artifact_scan"
	if r == nil || r.Redactor == nil {
		return Check{Name: name, Status: CheckSkipped, Detail: "IP redactor not configured"}
	}
	scan := func(label, text string) *Check {
		if r.Redactor.Redact(text) != text {
			c := Check{Name: name, Status: CheckFailed, Detail: "local IP leak detected in " + label}
			return &c
		}
		return nil
	}
	for _, s := range req.SurfaceText {
		if c := scan("surface text", s); c != nil {
			return *c
		}
	}
	for _, s := range req.DBText {
		if c := scan("database text", s); c != nil {
			return *c
		}
	}
	for _, s := range req.LogText {
		if c := scan("log text", s); c != nil {
			return *c
		}
	}
	for _, id := range req.ArtifactIDs {
		if r.Artifacts == nil {
			return Check{Name: name, Status: CheckFailed, Detail: "artifact reader not configured"}
		}
		data, _, _, err := r.Artifacts.Read(ctx, id, 1<<20)
		if err != nil {
			return Check{Name: name, Status: CheckFailed, Detail: "artifact read failed"}
		}
		if r.Redactor.Redact(string(data)) != string(data) {
			return Check{Name: name, Status: CheckFailed, Detail: "local IP leak detected in artifact", EvidenceArtifactID: id}
		}
	}
	return Check{Name: name, Status: CheckPassed, Detail: "no local IP leaks found"}
}

var errLeakScan = errors.New("anon: leak scan failed")

func checkNameList() string { return fmt.Sprintf("%s", strings.Join(RequiredChecks(), ",")) }
