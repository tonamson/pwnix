package winrm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/runtime"
)

// HelperRequest is the internal request sent to the short-lived WinRM helper
// container. Credential plaintext never appears here: CredentialRef is
// resolved by the runtime SecretBindings into a transient 0400 file inside
// /work/.winrm/secret.
type HelperRequest struct {
	EngagementID   string
	RunID          string
	NodeID         string
	SessionID      string
	CredentialRef  string
	NetworkName    string
	Host           string
	Port           int
	Action         string
	BinaryName     string
	BinarySHA256   string
	Command        []string
	Script         string
	InputFiles     map[string][]byte
	DownloadPaths  []string
	Username       string
	Domain         string
	Timeout        time.Duration
	MaxOutputBytes int64
}

// HelperOutput is the bounded result envelope emitted by rt-winrm-helper.
type HelperOutput struct {
	ExitCode        int               `json:"exit_code"`
	Stdout          []byte            `json:"stdout"`
	Stderr          []byte            `json:"stderr"`
	Files           map[string][]byte `json:"files"`
	Truncated       bool              `json:"truncated"`
	CleanupVerified bool              `json:"cleanup_verified"`
}

// Transport runs the internal WinRM helper container. Implementations must
// never execute on the host; tests inject fakes.
type Transport interface {
	Run(ctx context.Context, req HelperRequest) (HelperOutput, error)
}

// RuntimeTransport runs rt-winrm-helper in a short-lived hardened container
// from pwnix-lab-wine:local attached to the isolated rt-labwin-<engagementID>
// network via the U1 runtime provider. No host fallback exists: a missing
// runtime/image/network fails closed with ErrUnavailable.
type RuntimeTransport struct {
	Runtime      runtime.RuntimeProvider
	ImageRef     string
	HelperBinary string
}

// NewRuntimeTransport creates the runtime-backed internal WinRM transport.
func NewRuntimeTransport(rt runtime.RuntimeProvider) *RuntimeTransport {
	return &RuntimeTransport{Runtime: rt}
}

func (t *RuntimeTransport) imageRef() string {
	if t != nil && strings.TrimSpace(t.ImageRef) != "" {
		return t.ImageRef
	}
	return "pwnix-lab-wine:local"
}

func (t *RuntimeTransport) helperBinary() string {
	if t != nil && strings.TrimSpace(t.HelperBinary) != "" {
		return t.HelperBinary
	}
	return "/usr/local/bin/rt-winrm-helper"
}

// Run creates, starts and always cleans up the short-lived helper container.
// Cleanup Stop/Cleanup errors are propagated and fail the run closed.
func (t *RuntimeTransport) Run(ctx context.Context, req HelperRequest) (out HelperOutput, runErr error) {
	if t == nil || t.Runtime == nil {
		return HelperOutput{}, fmt.Errorf("%w: runtime provider is not configured", ErrUnavailable)
	}
	if strings.TrimSpace(req.NetworkName) == "" || !strings.HasPrefix(req.NetworkName, NetworkPrefix) {
		return HelperOutput{}, fmt.Errorf("%w: isolated lab-windows network is required", ErrTargetDenied)
	}
	if strings.TrimSpace(req.CredentialRef) == "" {
		return HelperOutput{}, fmt.Errorf("%w: credential_ref is required", ErrUnavailable)
	}
	maxOutput := req.MaxOutputBytes
	if maxOutput <= 0 || maxOutput > MaxOutputBytes {
		maxOutput = MaxOutputBytes
	}
	req.MaxOutputBytes = maxOutput
	ttl := req.Timeout
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	req.Timeout = ttl
	payload, err := encodeHelperRequest(req)
	if err != nil {
		return HelperOutput{}, err
	}
	cmd := []string{
		t.helperBinary(),
		"--request-b64", base64.StdEncoding.EncodeToString(payload),
		"--credential-file", "/work/.winrm/secret",
	}
	spec := runtime.WorkloadSpec{
		EngagementID: req.EngagementID,
		RunID:        req.RunID,
		NodeID:       req.NodeID,
		SessionID:    req.SessionID,
		Kind:         runtime.KindTool,
		ImageRef:     t.imageRef(),
		Cmd:          cmd,
		Networks:     []runtime.NetworkAttachment{{SegmentID: req.NetworkName}},
		SecretBindings: []runtime.SecretBinding{{
			CredentialID: req.CredentialRef,
			FilePath:     "/work/.winrm/secret",
			FileMode:     0o400,
		}},
		Limits:      runtime.ResourceLimits{TTL: ttl, Timeout: ttl},
		Cleanup:     runtime.CleanupSpec{TTL: ttl, Remove: true},
		Environment: domain.EnvironmentLab,
		Labels:      map[string]string{"winrm_helper": "true"},
	}
	ref, err := t.Runtime.Create(ctx, spec)
	if err != nil {
		return HelperOutput{}, fmt.Errorf("%w: create winrm helper: %v", ErrUnavailable, err)
	}
	defer func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		stopErr := t.Runtime.Stop(cleanupCtx, ref, true)
		cleanupErr := t.Runtime.Cleanup(cleanupCtx, ref)
		if cleanupJoin := errors.Join(stopErr, cleanupErr); cleanupJoin != nil {
			runErr = errors.Join(runErr, fmt.Errorf("%w: cleanup winrm helper: %v", ErrUnavailable, cleanupJoin))
			out = HelperOutput{}
		}
	}()
	if err := t.Runtime.Start(ctx, ref); err != nil {
		return HelperOutput{}, fmt.Errorf("%w: start winrm helper: %v", ErrUnavailable, err)
	}
	res, err := t.Runtime.Exec(ctx, ref, cmd, runtime.ExecOptions{Timeout: ttl, MaxBytes: maxOutput})
	if err != nil {
		return HelperOutput{}, fmt.Errorf("%w: execute winrm helper: %v", ErrUnavailable, err)
	}
	out, perr := decodeHelperOutput(res.Stdout)
	if perr != nil {
		return HelperOutput{}, fmt.Errorf("%w: invalid winrm helper output", ErrUnavailable)
	}
	if res.Truncated {
		out.Truncated = true
	}
	if out.ExitCode == 0 && res.ExitCode != 0 {
		out.ExitCode = res.ExitCode
	}
	return out, nil
}

type wireHelperRequest struct {
	Host           string            `json:"host"`
	Port           int               `json:"port"`
	Action         string            `json:"action"`
	BinaryName     string            `json:"binary_name,omitempty"`
	BinarySHA256   string            `json:"binary_sha256,omitempty"`
	Command        []string          `json:"command,omitempty"`
	Script         string            `json:"script,omitempty"`
	InputFiles     map[string]string `json:"input_files,omitempty"`
	DownloadPaths  []string          `json:"download_paths,omitempty"`
	Username       string            `json:"username,omitempty"`
	Domain         string            `json:"domain,omitempty"`
	TimeoutMS      int64             `json:"timeout_ms"`
	MaxOutputBytes int64             `json:"max_output_bytes,omitempty"`
}

func encodeHelperRequest(req HelperRequest) ([]byte, error) {
	wire := wireHelperRequest{
		Host: req.Host, Port: req.Port, Action: req.Action,
		BinaryName: req.BinaryName, BinarySHA256: req.BinarySHA256,
		Command: append([]string(nil), req.Command...), Script: req.Script,
		DownloadPaths: append([]string(nil), req.DownloadPaths...),
		Username:      req.Username, Domain: req.Domain,
		TimeoutMS: req.Timeout.Milliseconds(), MaxOutputBytes: req.MaxOutputBytes,
	}
	if len(req.InputFiles) > 0 {
		wire.InputFiles = make(map[string]string, len(req.InputFiles))
		for name, data := range req.InputFiles {
			wire.InputFiles[name] = base64.StdEncoding.EncodeToString(data)
		}
	}
	payload, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("winrm: encode helper request: %w", err)
	}
	if len(payload) > MaxUploadBytes {
		return nil, ErrSizeLimit
	}
	return payload, nil
}

type wireHelperOutput struct {
	ExitCode        int               `json:"exit_code"`
	Stdout          string            `json:"stdout"`
	Stderr          string            `json:"stderr"`
	Files           map[string]string `json:"files"`
	Truncated       bool              `json:"truncated"`
	CleanupVerified bool              `json:"cleanup_verified"`
}

func decodeHelperOutput(raw []byte) (HelperOutput, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return HelperOutput{}, errors.New("empty helper output")
	}
	var wire wireHelperOutput
	if err := json.Unmarshal(trimmed, &wire); err != nil {
		return HelperOutput{}, err
	}
	out := HelperOutput{
		ExitCode: wire.ExitCode, Stdout: []byte(wire.Stdout), Stderr: []byte(wire.Stderr),
		Files: map[string][]byte{}, Truncated: wire.Truncated, CleanupVerified: wire.CleanupVerified,
	}
	var total int64
	for name, encoded := range wire.Files {
		data, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return HelperOutput{}, errors.New("invalid helper file encoding")
		}
		total += int64(len(data))
		if len(data) > MaxDownloadBytes || total > MaxDownloadBytes {
			return HelperOutput{}, ErrSizeLimit
		}
		out.Files[name] = data
	}
	return out, nil
}
