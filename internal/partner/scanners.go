package partner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pwnix/internal/anon"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
	"pwnix/internal/tor"
)

type ScannerMode string

const (
	ScannerModeOffline ScannerMode = "offline"
	ScannerModeTor     ScannerMode = "tor"
)

type ScannerImage struct {
	Name             string
	ImageRef         string
	Digest           string
	EmbeddedDB       string
	EmbeddedDBDigest string
	Argv             []string
	SupportsOffline  bool
}

type SourceFile struct {
	Path string
	Data []byte
}

type ScannerRequest struct {
	Name         string
	EngagementID string
	OperationID  string
	Image        ScannerImage
	Files        []SourceFile
	Mode         ScannerMode
	ProxyURL     string
}

type ScannerStatus struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	ImageDigest string `json:"image_digest,omitempty"`
}

type ScannerResult struct {
	Findings []domain.SourceFinding `json:"findings,omitempty"`
	Status   ScannerStatus          `json:"status"`
}

type ScannerRunner interface {
	Run(ctx context.Context, req ScannerRequest) (ScannerResult, error)
}

type SandboxScanner struct {
	Sandbox     SandboxRunner
	Network     NetworkEnsurer
	ProxySecret func(engagementID string) string
	Profiles    *tor.ProfileService
	Artifacts   *artifacts.Store
	Pins        map[string]string
	Now         func() time.Time
}

func NewSandboxScanner(sb SandboxRunner, network NetworkEnsurer, proxySecret func(engagementID string) string, profiles *tor.ProfileService, arts *artifacts.Store, pins map[string]string, now func() time.Time) *SandboxScanner {
	return &SandboxScanner{Sandbox: sb, Network: network, ProxySecret: proxySecret, Profiles: profiles, Artifacts: arts, Pins: pins, Now: now}
}

func (s *SandboxScanner) Run(ctx context.Context, req ScannerRequest) (ScannerResult, error) {
	if s == nil || s.Sandbox == nil || s.Network == nil || s.ProxySecret == nil || s.Profiles == nil || s.Artifacts == nil {
		return ScannerResult{}, errors.New("partner: sandbox scanner is not configured")
	}
	if strings.TrimSpace(req.Image.ImageRef) == "" || len(req.Image.Digest) != 71 || !strings.HasPrefix(req.Image.Digest, "sha256:") {
		return ScannerResult{Status: ScannerStatus{Name: req.Name, Status: "skipped", Reason: "unverified image digest"}}, nil
	}
	if s.Pins != nil {
		if pin, ok := s.Pins[req.Image.ImageRef]; !ok || pin != req.Image.Digest {
			return ScannerResult{Status: ScannerStatus{Name: req.Name, Status: "skipped", Reason: "image digest not pinned", ImageDigest: req.Image.Digest}}, nil
		}
	}
	if req.Mode != ScannerModeOffline && req.Mode != ScannerModeTor {
		return ScannerResult{Status: ScannerStatus{Name: req.Name, Status: "skipped", Reason: "unsupported scanner mode"}}, nil
	}
	if req.Mode == ScannerModeOffline && (!req.Image.SupportsOffline || len(req.Image.EmbeddedDBDigest) != 71) {
		return ScannerResult{Status: ScannerStatus{Name: req.Name, Status: "skipped", Reason: "offline embedded DB unavailable", ImageDigest: req.Image.Digest}}, nil
	}
	dir, err := os.MkdirTemp("", "pwnix-partner-scan-*")
	if err != nil {
		return ScannerResult{}, err
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)
	readOnly := map[string][]byte{}
	for i, f := range req.Files {
		name := filepath.Base(strings.TrimSpace(f.Path))
		if name == "" || name == "." || name == "/" {
			name = "file"
		}
		readOnly[filepath.Join("/work/input", filepath.Base(filepath.Dir(f.Path)), name)] = append([]byte(nil), f.Data...)
		_ = i
	}
	spec := sandbox.ToolRunSpec{
		EngagementID: req.EngagementID, RunID: req.OperationID, Image: req.Image.ImageRef,
		Cmd: append([]string(nil), req.Image.Argv...), ReadOnlyFiles: readOnly,
		MaxOutputBytes: 1 << 20,
	}
	switch req.Mode {
	case ScannerModeOffline:
		spec.Offline = true
		spec.Gateway = false
		spec.ProxyURL = ""
		spec.DNS = nil
	case ScannerModeTor:
		secret := strings.TrimSpace(s.ProxySecret(req.EngagementID))
		if secret == "" {
			return ScannerResult{Status: ScannerStatus{Name: req.Name, Status: "skipped", Reason: "tor proxy secret unavailable"}}, nil
		}
		info, nerr := s.Network.EnsureEngagementNetwork(ctx, req.EngagementID, secret)
		if nerr != nil || strings.TrimSpace(info.Name) == "" {
			return ScannerResult{Status: ScannerStatus{Name: req.Name, Status: "skipped", Reason: "tor network unavailable"}}, nil
		}
		spec.Offline = false
		spec.Gateway = false
		spec.NetworkName = info.Name
		spec.ProxyURL = info.ProxyURL
		spec.DNS = []string{"127.0.0.1"}
		spec.Env = map[string]string{"HTTP_PROXY": info.ProxyURL, "HTTPS_PROXY": info.ProxyURL, "ALL_PROXY": info.ProxyURL}
	}
	result, err := s.Sandbox.RunTool(ctx, spec)
	if err != nil {
		return ScannerResult{Status: ScannerStatus{Name: req.Name, Status: "failed", Reason: "sandbox run failed"}}, err
	}
	if result.ExitCode != 0 && result.ExitCode != 1 {
		return ScannerResult{Status: ScannerStatus{Name: req.Name, Status: "failed", Reason: "scanner exit code"}}, errors.New("partner: scanner failed")
	}
	// No fabricated findings; parsers are wired in later scanner-specific tasks.
	return ScannerResult{
		Findings: []domain.SourceFinding{},
		Status:   ScannerStatus{Name: req.Name, Status: "available", ImageDigest: req.Image.Digest},
	}, nil
}

var _ ScannerRunner = (*SandboxScanner)(nil)
var _ = anon.CapabilitySkipped
