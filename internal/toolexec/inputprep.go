package toolexec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/vault"
)

type PreparedTarget struct {
	Host     string
	Port     int
	Protocol string
	Role     string
}

type PlatformTargetResolver interface {
	RequireActive(ctx context.Context, engagementID, platform string) (*domain.AssignedPlatformTarget, error)
}

type MobileAuthorizationGate interface {
	RequireAuthorizedApp(ctx context.Context, engagementID, artifactID, sha256 string) (*domain.MobileAppAuthorization, error)
	RequireActiveDevice(ctx context.Context, engagementID, deviceID string) (*domain.MobileDevice, error)
}

type InputPrepDeps struct {
	Artifacts          *artifacts.Store
	Store              *store.Store
	Vault              *vault.Service
	CredentialResolver CredentialResolver
	PlatformTargets    PlatformTargetResolver
	MobileAuth         MobileAuthorizationGate
	Now                func() time.Time
}

type PrepareRequest struct {
	EngagementID string
	RunID        string
	NodeID       string
	ToolName     string
	Args         json.RawMessage
	Manifest     toolcatalog.Manifest
	Engagement   domain.Engagement
	ScopeRules   []domain.ScopeRule
	Deps         InputPrepDeps
}

type PrepareResult struct {
	ReadOnlyFiles      map[string][]byte
	CredentialFiles    map[string][]byte
	CollectFiles       []string
	CredentialOutFiles []string
	Env                map[string]string
	Targets            []PreparedTarget
	PreparedFields     map[string]string
}

type InputPreparer interface {
	PrepareToolInput(ctx context.Context, req PrepareRequest) (PrepareResult, error)
}

var (
	inputPreparersMu sync.RWMutex
	inputPreparers   = map[string]InputPreparer{}
)

func RegisterInputPreparer(tool string, p InputPreparer) error {
	tool = strings.TrimSpace(tool)
	if tool == "" || strings.ContainsAny(tool, " \t\r\n") {
		return errors.New("toolexec: input preparer tool name is required")
	}
	if p == nil {
		return fmt.Errorf("toolexec: input preparer %q is nil", tool)
	}
	inputPreparersMu.Lock()
	defer inputPreparersMu.Unlock()
	if _, exists := inputPreparers[tool]; exists {
		return fmt.Errorf("toolexec: duplicate input preparer %q", tool)
	}
	inputPreparers[tool] = p
	return nil
}

func lookupInputPreparer(tool string) (InputPreparer, bool) {
	inputPreparersMu.RLock()
	defer inputPreparersMu.RUnlock()
	p, ok := inputPreparers[strings.TrimSpace(tool)]
	return p, ok
}

func PrepareToolInput(ctx context.Context, req PrepareRequest) (PrepareResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if lookup, ok := lookupInputPreparer(req.ToolName); ok {
		return lookup.PrepareToolInput(ctx, req)
	}
	return PrepareResult{}, nil
}

// preparedBinding is the non-secret, deterministic binding of prepared input
// included in the approval hash and ProposedAction preview. Secret values are
// never part of it: Env contributes key names only.
type preparedBinding struct {
	Fields             map[string]string `json:"fields,omitempty"`
	Targets            []PreparedTarget  `json:"targets,omitempty"`
	CollectFiles       []string          `json:"collect_files,omitempty"`
	CredentialOutFiles []string          `json:"credential_out_files,omitempty"`
	EnvKeys            []string          `json:"env_keys,omitempty"`
}

func buildPreparedBinding(r PrepareResult) *preparedBinding {
	b := &preparedBinding{}
	empty := true
	if len(r.PreparedFields) > 0 {
		b.Fields = make(map[string]string, len(r.PreparedFields))
		for k, v := range r.PreparedFields {
			b.Fields[k] = v
		}
		empty = false
	}
	if len(r.Targets) > 0 {
		b.Targets = append([]PreparedTarget(nil), r.Targets...)
		empty = false
	}
	if len(r.CollectFiles) > 0 {
		b.CollectFiles = append([]string(nil), r.CollectFiles...)
		empty = false
	}
	if len(r.CredentialOutFiles) > 0 {
		b.CredentialOutFiles = append([]string(nil), r.CredentialOutFiles...)
		empty = false
	}
	if len(r.Env) > 0 {
		for k := range r.Env {
			b.EnvKeys = append(b.EnvKeys, k)
		}
		sort.Strings(b.EnvKeys)
		empty = false
	}
	if empty {
		return nil
	}
	return b
}

func preparedBindingHash(b *preparedBinding) (string, error) {
	if b == nil {
		return "", nil
	}
	encoded, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

// applyPreparedTargets feeds prepared endpoint targets into args before scope
// and gateway target resolution. Existing explicit targets are preserved.
func applyPreparedTargets(argsObj map[string]any, targets []PreparedTarget) {
	if len(targets) == 0 || argsObj == nil {
		return
	}
	hosts := make([]string, 0, len(targets))
	seen := map[string]bool{}
	for _, t := range targets {
		host := strings.TrimSpace(t.Host)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		hosts = append(hosts, host)
	}
	if len(hosts) == 0 {
		return
	}
	if _, exists := argsObj["target"]; !exists {
		argsObj["target"] = hosts[0]
	}
	if _, exists := argsObj["targets"]; !exists {
		argsObj["targets"] = hosts
	}
}

// mergePreparedIntoRun merges prepared files/collect lists into the prepared
// run, failing closed on any conflict with existing staged inputs.
func mergePreparedIntoRun(prep *runPreparation, res PrepareResult) error {
	if prep == nil {
		return nil
	}
	seenCollect := map[string]bool{}
	for _, f := range prep.collectFiles {
		seenCollect[f] = true
	}
	for _, f := range prep.optionalCollectFiles {
		seenCollect[f] = true
	}
	for _, f := range res.CollectFiles {
		f = strings.TrimSpace(f)
		if f == "" {
			return errors.New("toolexec: prepared collect file path is empty")
		}
		if seenCollect[f] {
			return fmt.Errorf("toolexec: prepared collect file %q conflicts with existing collect path", f)
		}
		seenCollect[f] = true
		prep.collectFiles = append(prep.collectFiles, f)
	}
	if len(res.ReadOnlyFiles) > 0 {
		if prep.readOnlyFiles == nil {
			prep.readOnlyFiles = map[string][]byte{}
		}
		for path, data := range res.ReadOnlyFiles {
			if _, exists := prep.readOnlyFiles[path]; exists {
				return fmt.Errorf("toolexec: prepared read-only input %q conflicts with staged input", path)
			}
			prep.readOnlyFiles[path] = append([]byte(nil), data...)
		}
	}
	if len(res.CredentialFiles) > 0 {
		if prep.credentialFiles == nil {
			prep.credentialFiles = map[string][]byte{}
		}
		for path, data := range res.CredentialFiles {
			if _, exists := prep.credentialFiles[path]; exists {
				return fmt.Errorf("toolexec: prepared credential file %q conflicts with staged credential input", path)
			}
			prep.credentialFiles[path] = append([]byte(nil), data...)
		}
	}
	return nil
}

// mergePreparedEnv merges prepared Env into runtime env, failing closed on any
// duplicate key.
func mergePreparedEnv(target map[string]string, prepared map[string]string) error {
	for key, value := range prepared {
		if _, exists := target[key]; exists {
			return fmt.Errorf("toolexec: prepared env %q conflicts with runtime env", key)
		}
		target[key] = value
	}
	return nil
}
