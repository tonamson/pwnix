package toolexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	RequireActive(ctx context.Context, engagementID, platform string) (*domain.PlatformTarget, error)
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
