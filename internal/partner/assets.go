package partner

import (
	"context"
	"errors"
	"strings"
	"time"

	"pwnix/internal/sandbox"
)

var (
	ErrUnsupportedChain  = errors.New("partner: unsupported chain")
	ErrSignerUnavailable = errors.New("partner: pinned signer unavailable or unverified")
)

type SandboxRunner interface {
	RunTool(ctx context.Context, spec sandbox.ToolRunSpec) (sandbox.ToolRunResult, error)
}

type SignerImage struct {
	ImageRef   string
	Digest     string
	ArgvPrefix []string
	Verified   bool
}

type PinnedCLISigner struct {
	Sandbox SandboxRunner
	Images  map[string]SignerImage
	Pins    map[string]string
	Now     func() time.Time
}

func NewPinnedCLISigner(sb SandboxRunner, images map[string]SignerImage, pins map[string]string, now func() time.Time) *PinnedCLISigner {
	return &PinnedCLISigner{Sandbox: sb, Images: images, Pins: pins, Now: now}
}

// SignTransfer runs a pinned CLI signer image inside the offline sandbox. The
// key is supplied only through CredentialFiles at 0400; argv/env never carry
// key material, no shell or network is used, and an unverified image/pin fails
// closed.
func (s *PinnedCLISigner) SignTransfer(ctx context.Context, imageKey string, keyMaterial []byte, argv []string) ([]byte, error) {
	if s == nil || s.Sandbox == nil || len(keyMaterial) == 0 {
		return nil, ErrSignerUnavailable
	}
	img, ok := s.Images[imageKey]
	if !ok || !img.Verified || strings.TrimSpace(img.ImageRef) == "" || strings.TrimSpace(img.Digest) == "" {
		return nil, ErrSignerUnavailable
	}
	if s.Pins != nil {
		if pin, has := s.Pins[img.ImageRef]; has && pin != img.Digest {
			return nil, ErrSignerUnavailable
		}
	}
	args := append([]string(nil), img.ArgvPrefix...)
	for _, a := range argv {
		if strings.TrimSpace(a) == "" || strings.ContainsAny(a, "\x00\r\n") {
			return nil, ErrSignerUnavailable
		}
		args = append(args, a)
	}
	spec := sandbox.ToolRunSpec{
		Image: img.ImageRef, Cmd: args, Offline: true, Gateway: false, ProxyURL: "",
		CredentialFiles: map[string][]byte{"/work/creds/key": append([]byte(nil), keyMaterial...)},
		ReadOnlyFiles:   map[string][]byte{},
	}
	result, err := s.Sandbox.RunTool(ctx, spec)
	if err != nil {
		return nil, ErrSignerUnavailable
	}
	if result.ExitCode != 0 {
		return nil, ErrSignerUnavailable
	}
	out := strings.TrimSpace(string(result.Stdout))
	if out == "" {
		return nil, ErrSignerUnavailable
	}
	return []byte(out), nil
}
