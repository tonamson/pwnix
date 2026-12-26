package toolexec

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/sandbox"
)

// SealCredentialInput carries bounded secret bytes read from a tool's
// /work/secret-out transport to the durable credential sink. Secret is zeroed
// by the caller after the sink returns.
type SealCredentialInput struct {
	EngagementID string
	RunID        string
	NodeID       string
	InvocationID string
	ToolName     string
	Kind         string
	Principal    string
	MetadataJSON string
	Secret       []byte
}

// CredentialSink seals tool-produced secret output. Only credential IDs are
// returned to callers; secret bytes never enter stdout/artifacts/events/logs.
type CredentialSink interface {
	SealToolCredential(ctx context.Context, in SealCredentialInput) (credentialID string, err error)
}

// mergeCredentialOutFiles merges declared /work/secret-out paths, failing
// closed on duplicates, outside-prefix paths, or exceeding the sandbox limits.
func mergeCredentialOutFiles(existing, prepared []string) ([]string, error) {
	seen := map[string]bool{}
	out := make([]string, 0, len(existing)+len(prepared))
	add := func(p string, label string) error {
		if err := validateSecretOutPath(p); err != nil {
			return fmt.Errorf("toolexec: %s: %w", label, err)
		}
		if seen[p] {
			return fmt.Errorf("toolexec: %s credential out path %q conflicts with existing declaration", label, p)
		}
		seen[p] = true
		out = append(out, p)
		return nil
	}
	for _, p := range existing {
		if err := add(p, "manifest"); err != nil {
			return nil, err
		}
	}
	for _, p := range prepared {
		if err := add(p, "prepared"); err != nil {
			return nil, err
		}
	}
	if len(out) > sandbox.MaxCredentialOutFiles {
		return nil, fmt.Errorf("toolexec: credential out files exceed limit %d", sandbox.MaxCredentialOutFiles)
	}
	return out, nil
}

func validateSecretOutPath(p string) error {
	if p == "" || strings.TrimSpace(p) != p || !strings.HasPrefix(p, "/work/secret-out/") {
		return fmt.Errorf("path %q must be under /work/secret-out/", p)
	}
	if strings.Contains(p, "..") || strings.Contains(p, "\\") || strings.ContainsAny(p, "\x00\r\n") || path.Clean(p) != p {
		return fmt.Errorf("invalid credential out path %q", p)
	}
	base := strings.TrimPrefix(p, "/work/secret-out/")
	if base == "" || strings.Contains(base, "/") {
		return fmt.Errorf("credential out path %q must name a file directly under /work/secret-out", p)
	}
	return nil
}

// sealCredentialOut seals every collected secret-out file through the sink and
// zeroes the byte slices. It returns the sealed credential IDs.
func sealCredentialOut(ctx context.Context, sink CredentialSink, req ExecuteRequest, inv domain.ToolInvocation, toolName string, files []sandbox.SecretOutFile) ([]string, error) {
	if len(files) == 0 {
		return nil, nil
	}
	if sink == nil {
		return nil, errors.New("toolexec: credential sink is not configured")
	}
	ids := make([]string, 0, len(files))
	for i := range files {
		f := &files[i]
		if err := validateSecretOutPath(f.Path); err != nil {
			zeroBytes(f.Data)
			return ids, err
		}
		principal := strings.TrimSpace(req.TargetHost)
		id, err := sink.SealToolCredential(ctx, SealCredentialInput{
			EngagementID: req.Engagement.ID,
			RunID:        req.RunID,
			NodeID:       req.NodeID,
			InvocationID: inv.ID,
			ToolName:     toolName,
			Kind:         "tool_secret_out",
			Principal:    principal,
			MetadataJSON: fmt.Sprintf(`{"path":%q,"tool":%q}`, f.Path, toolName),
			Secret:       f.Data,
		})
		zeroBytes(f.Data)
		if err != nil {
			return ids, fmt.Errorf("seal credential out %q: %w", f.Path, err)
		}
		if strings.TrimSpace(id) == "" {
			return ids, fmt.Errorf("seal credential out %q: sink returned empty credential id", f.Path)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
