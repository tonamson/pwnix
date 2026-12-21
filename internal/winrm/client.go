// Package winrm is the internal-only WinRM transport helper used by the U3
// Windows-native service runner to drive Rubeus/Mimikatz/SharpHound inside the
// QEMU Windows VM on the isolated lab-windows network. It is not an
// agent-facing tool and has no manifest.
package winrm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/scope"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	DefaultPort      = 5985
	MaxUploadBytes   = 64 << 20
	MaxDownloadBytes = 32 << 20
	MaxOutputBytes   = 1 << 20
	MaxFilesPerRun   = 16
	MaxPathLen       = 256
	LabWindowsPrefix = "lab-windows-"
	NetworkPrefix    = "rt-labwin-"
)

var (
	ErrUnavailable        = errors.New("winrm: transport unavailable")
	ErrTargetDenied       = errors.New("winrm: target denied")
	ErrScopeDenied        = errors.New("winrm: target outside scope")
	ErrPathInvalid        = errors.New("winrm: invalid path")
	ErrSizeLimit          = errors.New("winrm: size limit exceeded")
	ErrCleanupFailed      = errors.New("winrm: remote cleanup verification failed")
	ErrHashOnlyCredential = errors.New("winrm: hash-only credential material cannot be used")
	ErrCredentialInvalid  = errors.New("winrm: credential_ref invalid")
)

var (
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	actionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
)

// Target identifies the internal WinRM endpoint. It must resolve to a
// registered qemu-windows VM asset (RunnerIP:5985) on the engagement's
// isolated lab-windows segment in a lab environment.
type Target struct {
	EngagementID string
	RunID        string
	NodeID       string
	SessionID    string
	SegmentID    string
	NetworkName  string
	Host         string
	Port         int
}

// ResolvedTarget is the validated target with the registered asset/segment.
type ResolvedTarget struct {
	Target
	AssetID     string
	SegmentCIDR string
}

// RunRequest describes one bounded Windows-native tool run.
type RunRequest struct {
	Target         Target
	Action         string
	BinaryName     string
	BinarySHA256   string
	Command        []string
	Script         string
	InputFiles     map[string][]byte
	DownloadPaths  []string
	CredentialRef  string
	Timeout        time.Duration
	MaxOutputBytes int64
}

// RawOutput carries transient unredacted helper output for in-process secret
// extraction only. It must never be persisted, logged, emitted in events or
// returned by APIs.
type RawOutput struct {
	Stdout []byte
	Stderr []byte
	Files  map[string][]byte
}

// RunResult is the bounded, redacted result of a helper run.
type RunResult struct {
	ExitCode        int
	Stdout          []byte
	Stderr          []byte
	Files           map[string][]byte
	Truncated       bool
	CleanupVerified bool
	RemoteDir       string
	raw             RawOutput
}

// RawOutput returns the transient raw helper output for in-process vault
// secret extraction. Callers must redact before any persistence/emission.
func (r RunResult) RawOutput() RawOutput { return r.raw }

// Client validates qemu-windows targets/scope/policy, enforces credential and
// path/size bounds, drives the internal Transport and redacts outputs.
type Client struct {
	Store     *store.Store
	Transport Transport
	Vault     *vault.Service
	Redactor  *vault.Redactor
	Now       func() time.Time
}

// NewClient constructs a WinRM client with the shared store, transport, vault
// and redactor dependencies.
func NewClient(st *store.Store, transport Transport, v *vault.Service, redactor *vault.Redactor, now func() time.Time) *Client {
	return &Client{Store: st, Transport: transport, Vault: v, Redactor: redactor, Now: now}
}

func (c *Client) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *Client) redactor() *vault.Redactor {
	if c != nil {
		if c.Redactor != nil {
			return c.Redactor.Clone()
		}
		if c.Vault != nil && c.Vault.Redactor != nil {
			return c.Vault.Redactor.Clone()
		}
	}
	return vault.NewRedactor()
}

// ValidateTarget validates policy/lab-profile/topology/scope for an internal
// WinRM target and returns the normalized resolved target.
func (c *Client) ValidateTarget(ctx context.Context, target Target) (ResolvedTarget, error) {
	if c == nil || c.Store == nil {
		return ResolvedTarget{}, fmt.Errorf("%w: store is not configured", ErrUnavailable)
	}
	if strings.TrimSpace(target.EngagementID) == "" {
		return ResolvedTarget{}, fmt.Errorf("%w: engagement_id is required", ErrTargetDenied)
	}
	if target.Port == 0 {
		target.Port = DefaultPort
	}
	if target.Port != DefaultPort {
		return ResolvedTarget{}, fmt.Errorf("%w: WinRM target port must be %d", ErrTargetDenied, DefaultPort)
	}
	host := strings.TrimSpace(target.Host)
	if host != "" && (host != target.Host || strings.ContainsAny(host, " \t\r\n/\\:?#@")) {
		return ResolvedTarget{}, fmt.Errorf("%w: target host must be a plain registered VM IP", ErrTargetDenied)
	}
	eng, err := c.Store.GetEngagement(ctx, target.EngagementID)
	if err != nil {
		return ResolvedTarget{}, fmt.Errorf("%w: engagement unavailable", ErrTargetDenied)
	}
	if eng.Environment.Effective() != domain.EnvironmentLab {
		return ResolvedTarget{}, fmt.Errorf("%w: WinRM requires environment=lab", ErrTargetDenied)
	}
	pol, err := c.Store.GetEngagementPolicy(ctx, target.EngagementID)
	if err != nil || pol == nil {
		return ResolvedTarget{}, fmt.Errorf("%w: engagement policy is required", ErrTargetDenied)
	}
	if !pol.Phase3Enabled {
		return ResolvedTarget{}, fmt.Errorf("%w: phase3 lab capability is not enabled", ErrTargetDenied)
	}
	if !containsString(pol.LabProfiles, string(domain.LabProfileWindows)) {
		return ResolvedTarget{}, fmt.Errorf("%w: lab-windows profile is not enabled for engagement", ErrTargetDenied)
	}
	labSettings, lerr := c.Store.GetLabSettings(ctx)
	if lerr != nil || labSettings == nil {
		return ResolvedTarget{}, fmt.Errorf("%w: global lab settings are required", ErrTargetDenied)
	}
	if !containsString(labSettings.AllowedLabProfiles, string(domain.LabProfileWindows)) {
		return ResolvedTarget{}, fmt.Errorf("%w: lab-windows profile is not enabled by global lab settings", ErrTargetDenied)
	}
	expectedNetwork := NetworkPrefix + target.EngagementID
	if target.NetworkName == "" {
		target.NetworkName = expectedNetwork
	}
	if target.NetworkName != expectedNetwork {
		return ResolvedTarget{}, fmt.Errorf("%w: WinRM target must be on %s", ErrTargetDenied, expectedNetwork)
	}
	assets, err := c.Store.ListAssetsByEngagement(ctx, target.EngagementID)
	if err != nil {
		return ResolvedTarget{}, fmt.Errorf("%w: list topology assets failed", ErrUnavailable)
	}
	var matched *domain.Asset
	candidates := 0
	for i := range assets {
		a := assets[i]
		if (a.Kind != domain.AssetVM && a.Kind != domain.AssetHost) || a.Source != "qemu" {
			continue
		}
		if host != "" && a.IP != host {
			continue
		}
		var attrs map[string]any
		if err := json.Unmarshal([]byte(a.AttributesJSON), &attrs); err != nil {
			continue
		}
		if fmt.Sprint(attrs["provider"]) != "qemu" || fmt.Sprint(attrs["profile"]) != "qemu-windows" {
			continue
		}
		if fmt.Sprint(attrs["address"]) != a.IP || jsonInt(attrs["winrm_port"]) != DefaultPort {
			continue
		}
		candidates++
		matched = &assets[i]
		if host != "" {
			break
		}
	}
	if matched == nil {
		return ResolvedTarget{}, fmt.Errorf("%w: target is not a registered qemu-windows asset", ErrTargetDenied)
	}
	if host == "" {
		if candidates != 1 {
			return ResolvedTarget{}, fmt.Errorf("%w: target host is ambiguous; specify the registered qemu-windows VM IP", ErrTargetDenied)
		}
		host = matched.IP
		target.Host = matched.IP
	}
	if target.SegmentID != "" && target.SegmentID != matched.SegmentID {
		return ResolvedTarget{}, fmt.Errorf("%w: target segment does not match registered asset", ErrTargetDenied)
	}
	seg, err := c.Store.GetSegment(ctx, matched.SegmentID)
	if err != nil || seg.EngagementID != target.EngagementID {
		return ResolvedTarget{}, fmt.Errorf("%w: registered VM segment unavailable", ErrTargetDenied)
	}
	if seg.Name != LabWindowsPrefix+target.EngagementID {
		return ResolvedTarget{}, fmt.Errorf("%w: VM asset is not on the lab-windows segment", ErrTargetDenied)
	}
	var segAttrs map[string]any
	if err := json.Unmarshal([]byte(seg.AttributesJSON), &segAttrs); err == nil {
		if profile := fmt.Sprint(segAttrs["lab_profile"]); profile != "" && profile != string(domain.LabProfileWindows) {
			return ResolvedTarget{}, fmt.Errorf("%w: segment profile is not lab-windows", ErrTargetDenied)
		}
	}
	prefix, err := netip.ParsePrefix(seg.CIDR)
	if err != nil {
		return ResolvedTarget{}, fmt.Errorf("%w: segment CIDR is invalid", ErrTargetDenied)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !prefix.Contains(addr) {
		return ResolvedTarget{}, fmt.Errorf("%w: target IP is outside the lab-windows segment", ErrTargetDenied)
	}
	rules, err := c.Store.ListScopeRules(ctx, target.EngagementID)
	if err != nil {
		return ResolvedTarget{}, fmt.Errorf("%w: scope rules unavailable", ErrUnavailable)
	}
	matcher, err := scope.Compile(rules)
	if err != nil {
		return ResolvedTarget{}, fmt.Errorf("%w: invalid scope rules", ErrScopeDenied)
	}
	if res := matcher.CheckHost(host, DefaultPort); !res.Allowed {
		return ResolvedTarget{}, fmt.Errorf("%w: %s:%d is not allowed by engagement scope", ErrScopeDenied, host, DefaultPort)
	}
	target.SegmentID = matched.SegmentID
	return ResolvedTarget{Target: target, AssetID: matched.ID, SegmentCIDR: seg.CIDR}, nil
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func jsonInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	}
	return 0
}

// Run validates the request, resolves the credential transiently for helper
// binding/redaction/secret-use audit, invokes the internal transport and
// verifies cleanup.
func (c *Client) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	if c == nil {
		return RunResult{}, fmt.Errorf("%w: client is not configured", ErrUnavailable)
	}
	if c.Transport == nil {
		return RunResult{}, fmt.Errorf("%w: WinRM transport is not configured", ErrUnavailable)
	}
	resolved, err := c.ValidateTarget(ctx, req.Target)
	if err != nil {
		return RunResult{}, err
	}
	action := strings.TrimSpace(req.Action)
	if !actionPattern.MatchString(action) {
		return RunResult{}, fmt.Errorf("%w: invalid action", ErrTargetDenied)
	}
	if len(req.Command) > 32 {
		return RunResult{}, fmt.Errorf("%w: command exceeds argument limit", ErrTargetDenied)
	}
	for _, arg := range req.Command {
		if len(arg) > 4096 || strings.ContainsAny(arg, "\x00\r\n") {
			return RunResult{}, fmt.Errorf("%w: command argument is invalid", ErrTargetDenied)
		}
	}
	if len(req.Script) > 64*1024 {
		return RunResult{}, fmt.Errorf("%w: script exceeds limit", ErrSizeLimit)
	}
	if len(req.InputFiles) > MaxFilesPerRun || len(req.DownloadPaths) > MaxFilesPerRun {
		return RunResult{}, fmt.Errorf("%w: too many files", ErrSizeLimit)
	}
	var uploadTotal int64
	for path, data := range req.InputFiles {
		clean, cerr := sanitizeRelPath(path)
		if cerr != nil || clean != path {
			return RunResult{}, fmt.Errorf("%w: input path %q is invalid", ErrPathInvalid, path)
		}
		uploadTotal += int64(len(data))
		if len(data) > MaxUploadBytes || uploadTotal > MaxUploadBytes {
			return RunResult{}, ErrSizeLimit
		}
	}
	for _, path := range req.DownloadPaths {
		if _, cerr := sanitizeRelPath(path); cerr != nil {
			return RunResult{}, fmt.Errorf("%w: download path %q is invalid", ErrPathInvalid, path)
		}
	}
	if req.BinaryName != "" {
		if _, cerr := sanitizeRelPath(req.BinaryName); cerr != nil || strings.Contains(req.BinaryName, "/") {
			return RunResult{}, fmt.Errorf("%w: invalid binary name", ErrPathInvalid)
		}
		if !sha256Pattern.MatchString(req.BinarySHA256) {
			return RunResult{}, fmt.Errorf("%w: binary sha256 must be 64 lowercase hex characters", ErrTargetDenied)
		}
	}
	credRef := strings.TrimSpace(req.CredentialRef)
	if credRef == "" || len(credRef) > 128 || strings.ContainsAny(credRef, " \t\r\n\x00") {
		return RunResult{}, ErrCredentialInvalid
	}
	if c.Store == nil || c.Vault == nil || c.Vault.Store == nil || c.Vault.Sealer == nil {
		return RunResult{}, fmt.Errorf("%w: vault is not configured", ErrUnavailable)
	}
	cred, err := c.Store.GetCredential(ctx, credRef)
	if err != nil || cred.EngagementID != resolved.EngagementID || cred.Status != domain.CredentialStatusActive {
		return RunResult{}, fmt.Errorf("%w: credential_ref unavailable", ErrCredentialInvalid)
	}
	switch cred.Kind {
	case domain.CredentialPassword:
	case domain.CredentialNTLMHash, domain.CredentialKerberosTGT, domain.CredentialKerberosTGS,
		domain.CredentialCCache, domain.CredentialKeytab, domain.CredentialAESKey:
		return RunResult{}, ErrHashOnlyCredential
	default:
		return RunResult{}, fmt.Errorf("%w: unsupported credential kind", ErrCredentialInvalid)
	}
	secret, err := c.Vault.Resolve(ctx, credRef, resolved.EngagementID)
	if err != nil || len(secret) == 0 {
		return RunResult{}, fmt.Errorf("%w: credential resolution failed", ErrCredentialInvalid)
	}
	redactor := c.redactor()
	redactor.AddSecretBytes(secret)
	redactor.AddSecret(cred.Principal)
	if err := c.Vault.RecordUse(ctx, domain.SecretUse{
		CredentialID: credRef, EngagementID: resolved.EngagementID, RunID: resolved.RunID,
		NodeID: resolved.NodeID, SessionID: resolved.SessionID, Purpose: "winrm:" + action,
		UsedAt: c.now(),
	}); err != nil {
		return RunResult{}, fmt.Errorf("%w: record credential use failed", ErrUnavailable)
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	maxOutput := req.MaxOutputBytes
	if maxOutput <= 0 || maxOutput > MaxOutputBytes {
		maxOutput = MaxOutputBytes
	}
	helperReq := HelperRequest{
		EngagementID: resolved.EngagementID, RunID: resolved.RunID, NodeID: resolved.NodeID,
		SessionID: resolved.SessionID, CredentialRef: credRef, NetworkName: resolved.NetworkName,
		Host: resolved.Host, Port: resolved.Port, Action: action,
		BinaryName: req.BinaryName, BinarySHA256: req.BinarySHA256,
		Command: append([]string(nil), req.Command...), Script: req.Script,
		InputFiles: req.InputFiles, DownloadPaths: append([]string(nil), req.DownloadPaths...),
		Username: cred.Principal, Domain: cred.Domain, Timeout: timeout, MaxOutputBytes: maxOutput,
	}
	out, err := c.Transport.Run(ctx, helperReq)
	if err != nil {
		safe := redactor.RedactString(err.Error())
		if len(safe) > 500 {
			safe = safe[:500]
		}
		return RunResult{}, errors.New(safe)
	}
	for name, data := range out.Files {
		if _, cerr := sanitizeRelPath(name); cerr != nil {
			return RunResult{}, fmt.Errorf("%w: downloaded path %q is invalid", ErrPathInvalid, name)
		}
		if len(data) > MaxDownloadBytes {
			return RunResult{}, ErrSizeLimit
		}
		if len(req.DownloadPaths) == 0 || !containsString(req.DownloadPaths, name) {
			return RunResult{}, fmt.Errorf("%w: undeclared downloaded file %q", ErrPathInvalid, name)
		}
	}
	if len(out.Stdout) > int(maxOutput) || len(out.Stderr) > int(maxOutput) {
		return RunResult{}, ErrSizeLimit
	}
	files := make(map[string][]byte, len(out.Files))
	var downloadTotal int64
	for name, data := range out.Files {
		downloadTotal += int64(len(data))
		if downloadTotal > MaxDownloadBytes {
			return RunResult{}, ErrSizeLimit
		}
		files[name] = redactor.RedactBytes(data)
	}
	remoteDir := `C:\ProgramData\rt\<sha256>`
	if req.BinarySHA256 != "" {
		remoteDir = `C:\ProgramData\rt\` + req.BinarySHA256
	}
	rawFiles := make(map[string][]byte, len(out.Files))
	for name, data := range out.Files {
		rawFiles[name] = append([]byte(nil), data...)
	}
	raw := RawOutput{
		Stdout: append([]byte(nil), out.Stdout...), Stderr: append([]byte(nil), out.Stderr...),
		Files: rawFiles,
	}
	result := RunResult{
		ExitCode: out.ExitCode,
		Stdout:   redactor.RedactBytes(out.Stdout), Stderr: redactor.RedactBytes(out.Stderr),
		Files: files, Truncated: out.Truncated, CleanupVerified: out.CleanupVerified,
		RemoteDir: remoteDir, raw: raw,
	}
	if !out.CleanupVerified {
		return result, ErrCleanupFailed
	}
	return result, nil
}

// SanitizeRemoteRelPath validates/normalizes a relative Windows work path
// component list (no traversal, no absolute path, no control chars).
func SanitizeRemoteRelPath(raw string) (string, error) { return sanitizeRelPath(raw) }

func sanitizeRelPath(raw string) (string, error) {
	if raw == "" || len(raw) > MaxPathLen || raw != strings.TrimSpace(raw) {
		return "", ErrPathInvalid
	}
	if strings.ContainsAny(raw, "\\:\x00\r\n") || strings.HasPrefix(raw, "/") || strings.Contains(raw, "..") {
		return "", ErrPathInvalid
	}
	parts := strings.Split(raw, "/")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", ErrPathInvalid
		}
		clean = append(clean, p)
	}
	return strings.Join(clean, "/"), nil
}
