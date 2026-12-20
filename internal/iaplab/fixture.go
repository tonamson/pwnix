package iaplab

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/platform"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

const (
	defaultRateLimit  = 300
	defaultRateWindow = time.Minute
)

// Fixture is one deterministic game/IAP lab fixture. The four exported fields
// are the V4 plan interface; all runtime state is owned internally.
type Fixture struct {
	ID           string
	EngagementID string
	Name         string
	Status       string

	statusMu sync.RWMutex
	opMu     sync.Mutex

	store            *store.Store
	ownStore         bool
	dbPath           string
	tempDir          string
	ownTemp          bool
	evidence         *evidence.Store
	ownEvidence      bool
	evidenceBinder   evidence.CaptureBinder
	capabilitySource platform.CapabilitySource
	paymentMode      string
	accounts         []resolvedAccount
	accountSet       map[string]resolvedAccount
	skus             []resolvedSKU
	skuSet           map[string]resolvedSKU
	receipts         []seedReceipt
	baseTime         time.Time

	seq atomic.Int64

	handler   http.Handler
	server    *httptest.Server
	baseURL   string
	remoteURL string

	artifactID string
	scopeRef   string
	approvalID string
	runID      string
	nodeID     string
	actor      string
	nowFn      func() time.Time

	rateMu     sync.Mutex
	rateLimit  int
	rateWindow time.Duration
	rateStart  time.Time
	rateCount  int

	closeOnce sync.Once
	closeErr  error
}

// Options configures NewFixtureWithOptions / NewRemoteFixtureWithOptions. Zero
// values select lab defaults (temp SQLite/evidence directories for local
// fixtures, persistent remote evidence defaults, loopback httptest listener).
//
// Evidence/EvidenceBinder/CapabilitySource/ArtifactID/ScopeRef/ApprovalID are
// additive injection seams for Task 5 platform stores and live/remote fixture
// verification. When an external Evidence store is supplied the fixture never
// closes or deletes it and never auto-provisions rows into that store; callers
// must provide real engagement/scope/approval/artifact/capability rows.
type Options struct {
	ID               string
	EngagementID     string
	Name             string
	Config           Config
	Evidence         *evidence.Store
	EvidenceBinder   evidence.CaptureBinder
	CapabilitySource platform.CapabilitySource
	ArtifactID       string
	ScopeRef         string
	ApprovalID       string
	RunID            string
	NodeID           string
	Actor            string
	Now              func() time.Time
	DataDir          string
	NoListener       bool
	// Store optionally shares an existing SQLite store so multiple fixtures
	// can coexist with fixture-scoped primary keys.
	Store *store.Store
}

// EvidenceBinding identifies the real scope/approval/artifact rows required by
// ScopeCaptureBinder for authorized target evidence capture.
type EvidenceBinding struct {
	ArtifactID string
	ScopeRef   string
	ApprovalID string
}

var fixtureRegistry = struct {
	sync.RWMutex
	byID map[string]*Fixture
}{byID: map[string]*Fixture{}}

// RegisterFixture registers a fixture for Replay lookup by fixture ID.
func RegisterFixture(f *Fixture) error {
	if f == nil || strings.TrimSpace(f.ID) == "" {
		return errors.New("iap fixture id is required")
	}
	fixtureRegistry.Lock()
	defer fixtureRegistry.Unlock()
	if existing, exists := fixtureRegistry.byID[f.ID]; exists {
		// A remote client fixture may shadow a same-process in-process server
		// fixture with the same fixture ID (live tests); local/local or
		// remote/remote duplicate IDs fail closed.
		if existing.remoteURL == f.remoteURL {
			return fmt.Errorf("iap fixture %q is already registered", f.ID)
		}
	}
	fixtureRegistry.byID[f.ID] = f
	return nil
}

// LookupFixture returns the registered fixture for id.
func LookupFixture(id string) (*Fixture, bool) {
	fixtureRegistry.RLock()
	defer fixtureRegistry.RUnlock()
	f, ok := fixtureRegistry.byID[id]
	return f, ok
}

// UnregisterFixture removes id from the fixture registry.
func UnregisterFixture(id string) {
	fixtureRegistry.Lock()
	defer fixtureRegistry.Unlock()
	delete(fixtureRegistry.byID, id)
}

func unregisterFixtureIfCurrent(f *Fixture) {
	if f == nil {
		return
	}
	fixtureRegistry.Lock()
	defer fixtureRegistry.Unlock()
	if current, ok := fixtureRegistry.byID[f.ID]; ok && current == f {
		delete(fixtureRegistry.byID, f.ID)
	}
}

func ensureEngagement(ctx context.Context, st *store.Store, engagementID string) error {
	existing, err := st.GetEngagement(ctx, engagementID)
	if err == nil && existing != nil {
		return nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	engagement := domain.Engagement{
		ID: engagementID, Name: "IAP lab engagement " + engagementID,
		Client: "lab-owner", AuthorizedBy: "operator", Status: domain.EngagementActive,
		CreatedAt: iapBaseTime, UpdatedAt: iapBaseTime,
	}
	return st.CreateEngagement(ctx, engagement)
}

func generatedBindingIDs(engagementID, fixtureID string) EvidenceBinding {
	seed := engagementID + "|" + fixtureID
	short := shortIAPHash(seed)
	return EvidenceBinding{
		ArtifactID: "app-iap-" + short,
		ScopeRef:   "scope-iap-" + short,
		ApprovalID: "apr-iap-" + short,
	}
}

// ProvisionEvidenceBinding creates (idempotently) the real validated
// game_iap app artifact, scope rule and approved iap_replay tool_invocation
// approval needed by evidence.ScopeCaptureBinder. Empty IDs use deterministic
// fixture-scoped defaults. Existing rows are reused and checked for ownership.
func ProvisionEvidenceBinding(ctx context.Context, st *store.Store, engagementID, fixtureID, artifactID, scopeRef, approvalID string) (EvidenceBinding, error) {
	if st == nil {
		return EvidenceBinding{}, errors.New("iap evidence binding store is required")
	}
	if !accountIDPattern.MatchString(engagementID) {
		return EvidenceBinding{}, fmt.Errorf("engagement_id %q is invalid", engagementID)
	}
	defaults := generatedBindingIDs(engagementID, fixtureID)
	if strings.TrimSpace(artifactID) == "" {
		artifactID = defaults.ArtifactID
	}
	if strings.TrimSpace(scopeRef) == "" {
		scopeRef = defaults.ScopeRef
	}
	if strings.TrimSpace(approvalID) == "" {
		approvalID = defaults.ApprovalID
	}
	for _, id := range []string{artifactID, scopeRef, approvalID} {
		if !accountIDPattern.MatchString(id) {
			return EvidenceBinding{}, fmt.Errorf("iap evidence binding id %q is invalid", id)
		}
	}
	if err := ensureEngagement(ctx, st, engagementID); err != nil {
		return EvidenceBinding{}, err
	}

	app, err := st.GetAppArtifact(ctx, artifactID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return EvidenceBinding{}, err
		}
		underlyingID := "artifact-iap-" + shortIAPHash(engagementID+"|"+fixtureID+"|"+artifactID)
		if _, err := st.GetArtifact(ctx, underlyingID); err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				return EvidenceBinding{}, err
			}
			sha := sha256.Sum256([]byte(underlyingID))
			artifact := domain.Artifact{
				ID: underlyingID, Path: "/tmp/" + underlyingID,
				MediaType: "application/json", Size: 16,
				SHA256: hex.EncodeToString(sha[:]), Provenance: "v4:iap-lab-fixture",
				Trust: "untrusted", CreatedAt: iapBaseTime,
			}
			if err := st.CreateArtifact(ctx, artifact); err != nil {
				return EvidenceBinding{}, err
			}
		}
		sha := sha256.Sum256([]byte(fixtureID + "|" + artifactID))
		appRow := domain.AppArtifact{
			ID: artifactID, EngagementID: engagementID, ArtifactID: underlyingID,
			Kind: "iap_fixture", TargetKind: domain.AppTargetGameIAP,
			Filename: "iap-fixture.json", SHA256: hex.EncodeToString(sha[:]),
			SizeBytes: 16, Version: "1", Trust: "untrusted",
			Status:       domain.AppArtifactValidated,
			MetadataJSON: fmt.Sprintf(`{"fixture_id":%q,"lab_only":true}`, fixtureID),
			CreatedAt:    iapBaseTime, UpdatedAt: iapBaseTime,
		}
		if err := st.CreateValidatedAppArtifact(ctx, appRow); err != nil {
			return EvidenceBinding{}, err
		}
	} else if app.EngagementID != engagementID || app.Status != domain.AppArtifactValidated {
		return EvidenceBinding{}, fmt.Errorf("iap artifact %q is not a validated artifact in engagement %q", artifactID, engagementID)
	}

	rules, err := st.ListScopeRules(ctx, engagementID)
	if err != nil {
		return EvidenceBinding{}, err
	}
	scopeFound := false
	for _, rule := range rules {
		if rule.ID == scopeRef {
			scopeFound = true
			break
		}
	}
	if !scopeFound {
		if err := st.AddScopeRule(ctx, domain.ScopeRule{
			ID: scopeRef, EngagementID: engagementID, Type: domain.ScopeIP,
			Value: "127.0.0.1", Note: "iap lab fixture scope", CreatedAt: iapBaseTime,
		}); err != nil {
			// Reuse only when an identical rule row already exists for this engagement.
			if existingRules, lerr := st.ListScopeRules(ctx, engagementID); lerr == nil {
				for _, rule := range existingRules {
					if rule.ID == scopeRef {
						scopeFound = true
						break
					}
				}
			}
			if !scopeFound {
				return EvidenceBinding{}, err
			}
		}
	}

	apr, err := st.GetApproval(ctx, approvalID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return EvidenceBinding{}, err
		}
		proposal := fmt.Sprintf(`{"tool":"iap_server_replay","approval_class":"iap_replay","artifact_id":%q,"scope_ref":%q,"fixture_id":%q}`,
			artifactID, scopeRef, fixtureID)
		approval := domain.Approval{
			ID: approvalID, EngagementID: engagementID,
			ApprovalKind: domain.ApprovalKindToolInvocation,
			Risk:         "high", Description: "iap_replay lab fixture replay",
			ProposedActionJSON: proposal,
			Status:             domain.ApprovalApproved,
			RequestedAt:        iapBaseTime,
			ExpiresAt:          iapBaseTime.AddDate(100, 0, 0),
			DecidedAt:          iapBaseTime,
		}
		if err := st.CreateApproval(ctx, approval); err != nil {
			return EvidenceBinding{}, err
		}
	} else if apr.EngagementID != engagementID {
		return EvidenceBinding{}, fmt.Errorf("iap approval %q belongs to another engagement", approvalID)
	}
	return EvidenceBinding{ArtifactID: artifactID, ScopeRef: scopeRef, ApprovalID: approvalID}, nil
}

// ProvisionIAPFixtureCapability records an available iap_fixture capability
// row after a fixture health/startup probe. The probe hash is derived from the
// fixture descriptor, never fabricated as available without a running fixture.
func ProvisionIAPFixtureCapability(ctx context.Context, st *store.Store, fixtureID string) error {
	if st == nil {
		return errors.New("iap capability store is required")
	}
	sum := sha256.Sum256([]byte("pwnix-lab-iap:" + fixtureID))
	now := time.Now().UTC()
	return st.UpsertCapability(ctx, domain.Capability{
		Name: "iap_fixture", Status: domain.CapabilityAvailable,
		Reason: "", DetailJSON: fmt.Sprintf(`{"fixture_id":%q,"mock_provider":"local-mock"}`, fixtureID),
		ProbeHash:  "sha256:" + hex.EncodeToString(sum[:]),
		VerifiedAt: iapBaseTime, UpdatedAt: now,
	})
}

func newEvidenceStore(st *store.Store, dir, keyPath string, persistent bool) (*evidence.Store, error) {
	var (
		sealer *secrets.Sealer
		err    error
	)
	if persistent {
		if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
			return nil, fmt.Errorf("iap evidence key dir: %w", err)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("iap evidence dir: %w", err)
		}
		sealer, err = secrets.LoadOrCreate(keyPath)
		if err != nil {
			return nil, fmt.Errorf("iap evidence sealer: %w", err)
		}
	} else {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("iap evidence sealer key: %w", err)
		}
		sealer, err = secrets.New(key)
		if err != nil {
			return nil, fmt.Errorf("iap evidence sealer: %w", err)
		}
	}
	return &evidence.Store{
		Records: st, Sealer: sealer, Dir: dir,
		MaxItemBytes: 8 << 20, MaxCampaignBytes: 64 << 20,
		OperatorSecrets: vault.NewRedactor(),
	}, nil
}

// OpenPersistentEvidenceStore opens (or creates) a durable platform evidence
// store directory with SQLite metadata, persistent master key and blob dir.
// Callers own the returned closer; evidence captured through it remains
// readable after the fixture/CLI process returns.
func OpenPersistentEvidenceStore(ctx context.Context, dataDir, engagementID string) (*evidence.Store, func() error, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return nil, nil, errors.New("iap persistent evidence data dir is required")
	}
	if !accountIDPattern.MatchString(engagementID) {
		return nil, nil, fmt.Errorf("engagement_id %q is invalid", engagementID)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("iap evidence data dir: %w", err)
	}
	dbPath := filepath.Join(dataDir, "evidence.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return nil, nil, err
	}
	if err := ensureEngagement(ctx, st, engagementID); err != nil {
		_ = st.Close()
		return nil, nil, err
	}
	evStore, err := newEvidenceStore(st, filepath.Join(dataDir, "evidence"), filepath.Join(dataDir, "master.key"), true)
	if err != nil {
		_ = st.Close()
		return nil, nil, err
	}
	return evStore, st.Close, nil
}

func validateFixtureBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\x00\r\n\t ") {
		return "", errors.New("iap fixture base URL is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed == nil || parsed.User != nil {
		return "", errors.New("iap fixture base URL is invalid")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("iap fixture base URL must be http(s)")
	}
	host := strings.ToLower(parsed.Hostname())
	switch host {
	case "127.0.0.1", "localhost", "::1", "lab-iap":
	default:
		if ip := net.ParseIP(host); ip != nil {
			if v4 := ip.To4(); v4 != nil && (v4[0] == 10 ||
				(v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) ||
				(v4[0] == 192 && v4[1] == 168)) {
				break
			}
		}
		return "", fmt.Errorf("iap fixture base URL host %q must be loopback, lab-iap or an RFC1918 lab-private address", host)
	}
	if parsed.Port() == "" {
		return "", errors.New("iap fixture base URL requires an explicit port")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("iap fixture base URL must not contain a path, query or fragment")
	}
	return strings.TrimRight(trimmed, "/"), nil
}

// NewFixture starts an in-process loopback httptest fixture backed by a real
// temporary SQLite store, provisioned scope/approval/artifact binding, and
// encrypted evidence store.
func NewFixture(ctx context.Context, cfg Config) (*Fixture, error) {
	return NewFixtureWithOptions(ctx, Options{Config: cfg})
}

// NewFixtureWithOptions creates, seeds and registers a fixture. It never
// performs external network egress and never reads payment-provider env vars.
func NewFixtureWithOptions(ctx context.Context, opts Options) (*Fixture, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mode, accounts, skus, receipts, err := resolveConfig(opts.Config)
	if err != nil {
		return nil, err
	}
	id := strings.TrimSpace(opts.ID)
	if id == "" {
		id = "iap-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	}
	if !accountIDPattern.MatchString(id) {
		return nil, fmt.Errorf("iap fixture id %q is invalid", id)
	}
	engagementID := strings.TrimSpace(opts.EngagementID)
	if engagementID == "" {
		engagementID = "eng-iap-" + strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	}
	if !accountIDPattern.MatchString(engagementID) {
		return nil, fmt.Errorf("iap fixture engagement_id %q is invalid", engagementID)
	}
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = "game-iap-lab"
	}

	var (
		st         *store.Store
		ownStore   bool
		dbPath     string
		workDir    string
		ownTemp    bool
		persistent bool
	)
	explicitDataDir := strings.TrimSpace(opts.DataDir)
	if opts.Store != nil {
		st = opts.Store
		ownStore = false
		if explicitDataDir == "" {
			if opts.Evidence == nil {
				return nil, errors.New("iap fixture shared Store requires DataDir for durable decryptable evidence")
			}
		} else {
			if err := os.MkdirAll(explicitDataDir, 0o700); err != nil {
				return nil, fmt.Errorf("iap fixture data dir: %w", err)
			}
			workDir = explicitDataDir
			persistent = true
		}
	} else if explicitDataDir != "" {
		if err := os.MkdirAll(explicitDataDir, 0o700); err != nil {
			return nil, fmt.Errorf("iap fixture data dir: %w", err)
		}
		workDir = explicitDataDir
		persistent = true
		ownTemp = false
		dbPath = filepath.Join(workDir, "iap.db")
		st, err = store.Open(ctx, dbPath)
		if err != nil {
			return nil, fmt.Errorf("iap fixture open store: %w", err)
		}
		ownStore = true
	} else {
		workDir, err = os.MkdirTemp("", "pwnix-lab-iap-*")
		if err != nil {
			return nil, fmt.Errorf("iap fixture temp dir: %w", err)
		}
		ownTemp = true
		dbPath = filepath.Join(workDir, "iap.db")
		st, err = store.Open(ctx, dbPath)
		if err != nil {
			_ = os.RemoveAll(workDir)
			return nil, fmt.Errorf("iap fixture open store: %w", err)
		}
		ownStore = true
	}
	cleanupStore := func() {
		if ownStore {
			_ = st.Close()
		}
		if ownTemp {
			_ = os.RemoveAll(workDir)
		}
	}
	if err := ensureEngagement(ctx, st, engagementID); err != nil {
		cleanupStore()
		return nil, fmt.Errorf("iap fixture engagement: %w", err)
	}

	f := &Fixture{
		ID: id, EngagementID: engagementID, Name: name, Status: string(domain.IAPFixtureReady),
		store: st, ownStore: ownStore, dbPath: dbPath, tempDir: workDir, ownTemp: ownTemp,
		paymentMode: mode, accounts: accounts, accountSet: map[string]resolvedAccount{},
		skus: skus, skuSet: map[string]resolvedSKU{}, receipts: receipts, baseTime: iapBaseTime,
		runID: opts.RunID, nodeID: opts.NodeID, actor: opts.Actor, nowFn: opts.Now,
		rateLimit: defaultRateLimit, rateWindow: defaultRateWindow,
	}
	for _, acct := range accounts {
		f.accountSet[acct.ID] = acct
	}
	for _, sku := range skus {
		f.skuSet[sku.Code] = sku
	}
	if opts.Evidence != nil {
		f.evidence = opts.Evidence
		f.ownEvidence = false
	} else {
		evDir := filepath.Join(workDir, "evidence")
		keyPath := filepath.Join(workDir, "master.key")
		evStore, err := newEvidenceStore(st, evDir, keyPath, persistent)
		if err != nil {
			cleanupStore()
			return nil, err
		}
		f.evidence = evStore
		f.ownEvidence = true
	}
	if f.evidence.Records == st && f.evidence.Sealer != nil {
		binding, err := ProvisionEvidenceBinding(ctx, st, engagementID, id, opts.ArtifactID, opts.ScopeRef, opts.ApprovalID)
		if err != nil {
			cleanupStore()
			return nil, err
		}
		f.artifactID, f.scopeRef, f.approvalID = binding.ArtifactID, binding.ScopeRef, binding.ApprovalID
		if opts.CapabilitySource == nil {
			if err := ProvisionIAPFixtureCapability(ctx, st, id); err != nil {
				cleanupStore()
				return nil, err
			}
		}
	} else {
		f.artifactID = opts.ArtifactID
		f.scopeRef = opts.ScopeRef
		f.approvalID = opts.ApprovalID
	}
	if opts.CapabilitySource != nil {
		f.capabilitySource = opts.CapabilitySource
	} else if f.evidence != nil && f.evidence.Records != nil {
		f.capabilitySource = f.evidence.Records
	} else {
		f.capabilitySource = st
	}
	if opts.EvidenceBinder != nil {
		f.evidenceBinder = opts.EvidenceBinder
	} else if f.evidence != nil && f.evidence.Records != nil {
		f.evidenceBinder = evidence.NewScopeCaptureBinder(f.evidence.Records)
	}
	if strings.TrimSpace(f.actor) == "" {
		f.actor = "iap-replay-client"
	}
	if err := f.resetLocal(ctx); err != nil {
		cleanupStore()
		return nil, fmt.Errorf("iap fixture seed: %w", err)
	}
	f.handler = f.buildHandler()
	if err := RegisterFixture(f); err != nil {
		cleanupStore()
		return nil, err
	}
	if !opts.NoListener {
		f.server = httptest.NewServer(f.handler)
		f.baseURL = f.server.URL
	}
	return f, nil
}

func newLoopbackClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Close stops the in-process server, closes owned SQLite stores and removes
// owned temporary directories. Injected external evidence stores are never
// closed or deleted. Persistent DataDir evidence remains readable on disk.
func (f *Fixture) Close() error {
	if f == nil {
		return nil
	}
	f.closeOnce.Do(func() {
		if f.server != nil {
			f.server.Close()
		}
		unregisterFixtureIfCurrent(f)
		if f.ownStore && f.store != nil {
			f.closeErr = f.store.Close()
		}
		if f.ownTemp && f.tempDir != "" {
			if err := os.RemoveAll(f.tempDir); err != nil && f.closeErr == nil {
				f.closeErr = err
			}
		}
	})
	return f.closeErr
}

// URL returns the loopback base URL for synthetic/remote fixtures.
func (f *Fixture) URL() string {
	if f == nil {
		return ""
	}
	return f.baseURL
}

// DataDir returns the fixture's SQLite/evidence working directory when one is
// configured (useful for persistent remote evidence verification).
func (f *Fixture) DataDir() string {
	if f == nil {
		return ""
	}
	return f.tempDir
}

// Handler returns the fixture HTTP handler (used by the docker entrypoint).
func (f *Fixture) Handler() http.Handler {
	if f == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeIAPError(w, http.StatusServiceUnavailable, platform.CodeIAPFixtureUnavailable, "fixture is not configured")
		})
	}
	return f.handler
}

// EvidenceStore exposes the encrypted evidence store used for replay proofs.
func (f *Fixture) EvidenceStore() *evidence.Store {
	if f == nil {
		return nil
	}
	return f.evidence
}

// Records exposes the fixture SQLite store (used for capability gates/tests).
func (f *Fixture) Records() *store.Store {
	if f == nil {
		return nil
	}
	if f.store != nil {
		return f.store
	}
	if f.evidence != nil {
		return f.evidence.Records
	}
	return nil
}

// Environment returns the non-secret lab-only environment metadata. It never
// contains payment-provider URLs or credentials.
func (f *Fixture) Environment() map[string]string {
	return map[string]string{
		"PWNIX_IAP_FIXTURE_ID":       f.ID,
		"PWNIX_IAP_ENGAGEMENT_ID":    f.EngagementID,
		"PWNIX_IAP_PAYMENT_MODE":     f.paymentMode,
		"PWNIX_IAP_MOCK_PROVIDER":    "local-mock",
		"PWNIX_IAP_LAB_ONLY":         "true",
		"PWNIX_IAP_EXTERNAL_NETWORK": "disabled",
	}
}

// SetRateLimit configures the bounded fixed-window API rate limit. Reset does
// not clear the rate window; callers cannot bypass the cap via /api/reset.
func (f *Fixture) SetRateLimit(max int, window time.Duration) {
	if max <= 0 {
		max = defaultRateLimit
	}
	if window <= 0 {
		window = defaultRateWindow
	}
	f.rateMu.Lock()
	defer f.rateMu.Unlock()
	f.rateLimit = max
	f.rateWindow = window
	f.rateStart = time.Time{}
	f.rateCount = 0
}

func (f *Fixture) allowRequest() bool {
	now := time.Now()
	f.rateMu.Lock()
	defer f.rateMu.Unlock()
	limit := f.rateLimit
	if limit <= 0 {
		limit = defaultRateLimit
	}
	window := f.rateWindow
	if window <= 0 {
		window = defaultRateWindow
	}
	if f.rateStart.IsZero() || now.Sub(f.rateStart) >= window {
		f.rateStart = now
		f.rateCount = 0
	}
	f.rateCount++
	return f.rateCount <= limit
}

func (f *Fixture) now() time.Time {
	if f != nil && f.nowFn != nil {
		return f.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (f *Fixture) setStatus(status string) {
	f.statusMu.Lock()
	defer f.statusMu.Unlock()
	f.Status = status
}

func (f *Fixture) statusValue() string {
	f.statusMu.RLock()
	defer f.statusMu.RUnlock()
	return f.Status
}

func (f *Fixture) readyForOperation() error {
	if f == nil {
		return platform.Errorf(platform.CodeIAPFixtureUnavailable, "iap fixture is not configured")
	}
	status := f.statusValue()
	if status != string(domain.IAPFixtureReady) && status != string(domain.IAPFixtureReset) && status != string(domain.IAPFixtureRunning) {
		return platform.Errorf(platform.CodeIAPFixtureUnavailable, "iap fixture status %s is not ready", status)
	}
	if f.remoteURL == "" && f.store == nil {
		return platform.Errorf(platform.CodeIAPFixtureUnavailable, "iap fixture store is not initialized")
	}
	return nil
}

func (f *Fixture) bindingStore() *store.Store {
	if f == nil {
		return nil
	}
	if f.evidence != nil && f.evidence.Records != nil {
		return f.evidence.Records
	}
	return f.store
}

// SignReceipt creates a mock HMAC-signed lab receipt token and persists its
// hash metadata (never the raw token). The signing key is lab-only.
func (f *Fixture) SignReceipt(ctx context.Context, accountID, sku, receiptID string) (string, error) {
	if f.remoteURL != "" || f.store == nil {
		return "", platform.Errorf(platform.CodeIAPFixtureUnavailable, "remote fixture receipts are signed by the running service")
	}
	f.opMu.Lock()
	defer f.opMu.Unlock()
	if err := f.readyForOperation(); err != nil {
		return "", err
	}
	receiptID = strings.TrimSpace(receiptID)
	if !receiptIDPattern.MatchString(receiptID) {
		return "", fmt.Errorf("receipt_id %q is invalid", receiptID)
	}
	if _, ok := f.accountSet[accountID]; !ok {
		return "", fmt.Errorf("account %q is not seeded in this fixture", accountID)
	}
	if _, ok := f.skuSet[sku]; !ok {
		return "", fmt.Errorf("sku %q is not in the fixture catalog", sku)
	}
	token, err := signReceiptTokenFor(f.ID, receiptID, accountID, sku)
	if err != nil {
		return "", err
	}
	receipt := domain.IAPReceipt{
		ID: f.scopedReceiptID(receiptID), FixtureID: f.ID, AccountID: accountID, SKU: sku,
		ReceiptHash: hashRef([]byte(token)), Status: domain.IAPReceiptIssued,
		IssuedAt: iapBaseTime,
	}
	if err := receipt.Validate(); err != nil {
		return "", err
	}
	err = withImmediateRetry(ctx, f.store, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `INSERT INTO iap_receipts
			(id, fixture_id, account_id, sku, receipt_hash, status, issued_at, consumed_at)
			VALUES (?,?,?,?,?,?,?,?)`,
			receipt.ID, receipt.FixtureID, receipt.AccountID, receipt.SKU,
			receipt.ReceiptHash, string(receipt.Status), formatIAPTime(receipt.IssuedAt), "")
		return mapIAPConstraintErr(err)
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// --- Public lifecycle methods with remote support ---

// Reset deterministically restores seeded accounts/SKUs/receipts and clears
// ledger/order state. It serializes with mutations and never clears the
// bounded rate window.
func (f *Fixture) Reset(ctx context.Context) error {
	if f == nil {
		return platform.Errorf(platform.CodeIAPFixtureUnavailable, "iap fixture is not configured")
	}
	if f.remoteURL != "" {
		var out map[string]any
		if err := f.remoteJSON(ctx, http.MethodPost, "/api/reset", map[string]any{}, &out); err != nil {
			return err
		}
		f.setStatus(string(domain.IAPFixtureReady))
		return nil
	}
	if err := f.resetLocal(ctx); err != nil {
		return err
	}
	return nil
}

// Ledger returns the server-side persisted ledger entries for accountID.
func (f *Fixture) Ledger(ctx context.Context, accountID string) ([]domain.IAPLedgerEntry, error) {
	if !accountIDPattern.MatchString(accountID) {
		return nil, fmt.Errorf("account_id %q is invalid", accountID)
	}
	if f.remoteURL != "" {
		var out ledgerResponse
		if err := f.remoteJSON(ctx, http.MethodGet, "/api/ledger?account_id="+url.QueryEscape(accountID), nil, &out); err != nil {
			return nil, err
		}
		if out.Ledger == nil {
			out.Ledger = []domain.IAPLedgerEntry{}
		}
		return out.Ledger, nil
	}
	if err := f.readyForOperation(); err != nil {
		return nil, err
	}
	if _, ok := f.accountSet[accountID]; !ok {
		return nil, fmt.Errorf("unknown iap account %q", accountID)
	}
	entries, err := f.store.ListIAPLedgerEntries(ctx, f.ID, accountID)
	if err != nil {
		return nil, err
	}
	if entries == nil {
		entries = []domain.IAPLedgerEntry{}
	}
	return entries, nil
}

// Catalog returns the persisted fixture SKU catalog.
func (f *Fixture) Catalog(ctx context.Context) ([]domain.IAPSKU, error) {
	if f.remoteURL != "" {
		var out catalogResponse
		if err := f.remoteJSON(ctx, http.MethodGet, "/api/catalog", nil, &out); err != nil {
			return nil, err
		}
		if out.SKUs == nil {
			out.SKUs = []domain.IAPSKU{}
		}
		return out.SKUs, nil
	}
	if err := f.readyForOperation(); err != nil {
		return nil, err
	}
	return f.localCatalog(ctx)
}

// Entitlements returns the derived persisted entitlement/balance state.
func (f *Fixture) Entitlements(ctx context.Context, accountID string) ([]Entitlement, error) {
	if !accountIDPattern.MatchString(accountID) {
		return nil, fmt.Errorf("account_id %q is invalid", accountID)
	}
	if f.remoteURL != "" {
		var out entitlementsResponse
		if err := f.remoteJSON(ctx, http.MethodGet, "/api/entitlements?account_id="+url.QueryEscape(accountID), nil, &out); err != nil {
			return nil, err
		}
		if out.Entitlements == nil {
			out.Entitlements = []Entitlement{}
		}
		return out.Entitlements, nil
	}
	if err := f.readyForOperation(); err != nil {
		return nil, err
	}
	resp, err := f.localEntitlementsResponse(ctx, accountID)
	if err != nil {
		return nil, err
	}
	return resp.Entitlements, nil
}

func (f *Fixture) remoteJSON(ctx context.Context, method, path string, body any, out any) error {
	return iapDoJSON(ctx, f.remoteURL, method, path, body, out)
}

func iapDoJSON(ctx context.Context, base, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := newLoopbackClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var apiErr apiErrorBody
		_ = json.Unmarshal(raw, &apiErr)
		code := apiErr.Error
		if code == "" {
			code = "iap_fixture_rejected"
		}
		return mapAPIError(resp.StatusCode, code, apiErr.Detail)
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode iap fixture response: %w", err)
		}
	}
	return nil
}

// NewRemoteFixture connects the replay client and local evidence capture to an
// already-running lab-iap service reachable only on loopback or the internal
// lab-iap service hostname.
func NewRemoteFixture(ctx context.Context, baseURL, engagementID string) (*Fixture, error) {
	return NewRemoteFixtureWithOptions(ctx, baseURL, Options{EngagementID: engagementID})
}

// NewRemoteFixtureWithOptions connects to a running lab-iap service with an
// injectable Task 5 evidence.Store, explicit engagement/scope/approval/artifact
// binding, capability source and persistent data directory. External evidence
// stores are never closed or deleted by Close.
func NewRemoteFixtureWithOptions(ctx context.Context, baseURL string, opts Options) (*Fixture, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	base, err := validateFixtureBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	client := newLoopbackClient()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/healthz", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRequestBody))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("iap fixture health check status %d", resp.StatusCode)
	}
	var health struct {
		Status      string `json:"status"`
		FixtureID   string `json:"fixture_id"`
		PaymentMode string `json:"payment_mode"`
	}
	if err := json.Unmarshal(raw, &health); err != nil || health.Status != "ok" || health.FixtureID == "" {
		return nil, errors.New("iap fixture health response is invalid")
	}
	if health.PaymentMode != PaymentModeVulnerable && health.PaymentMode != PaymentModeSecure {
		return nil, fmt.Errorf("iap fixture reported unknown payment mode %q", health.PaymentMode)
	}
	if !accountIDPattern.MatchString(health.FixtureID) {
		return nil, errors.New("iap fixture reported invalid fixture id")
	}
	if opts.ID != "" && opts.ID != health.FixtureID {
		return nil, fmt.Errorf("iap remote fixture id %q does not match service fixture %q", opts.ID, health.FixtureID)
	}
	engagementID := strings.TrimSpace(opts.EngagementID)
	if engagementID == "" {
		engagementID = "eng-iap-remote"
	}
	if !accountIDPattern.MatchString(engagementID) {
		return nil, fmt.Errorf("engagement_id %q is invalid", engagementID)
	}
	_, accounts, skus, receipts, err := resolveConfig(Config{PaymentMode: health.PaymentMode})
	if err != nil {
		return nil, err
	}
	f := &Fixture{
		ID: health.FixtureID, EngagementID: engagementID, Name: "pwnix-lab-iap-remote",
		Status: string(domain.IAPFixtureReady), paymentMode: health.PaymentMode,
		accounts: accounts, accountSet: map[string]resolvedAccount{},
		skus: skus, skuSet: map[string]resolvedSKU{}, receipts: receipts, baseTime: iapBaseTime,
		baseURL: base, remoteURL: base,
		runID: opts.RunID, nodeID: opts.NodeID, actor: opts.Actor, nowFn: opts.Now,
		rateLimit: defaultRateLimit, rateWindow: defaultRateWindow,
	}
	for _, acct := range accounts {
		f.accountSet[acct.ID] = acct
	}
	for _, sku := range skus {
		f.skuSet[sku.Code] = sku
	}

	if opts.Evidence != nil {
		if opts.Evidence.Records == nil {
			return nil, errors.New("iap injected evidence store requires Records")
		}
		f.evidence = opts.Evidence
		f.ownEvidence = false
		f.store = opts.Evidence.Records
		f.ownStore = false
		f.artifactID, f.scopeRef, f.approvalID = opts.ArtifactID, opts.ScopeRef, opts.ApprovalID
	} else {
		workDir := strings.TrimSpace(opts.DataDir)
		if workDir == "" {
			workDir = filepath.Join(os.TempDir(), "pwnix-iap-remote-"+shortIAPHash(base+"|"+engagementID))
		}
		if err := os.MkdirAll(workDir, 0o700); err != nil {
			return nil, fmt.Errorf("iap remote data dir: %w", err)
		}
		dbPath := filepath.Join(workDir, "evidence.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			return nil, err
		}
		cleanup := func() { _ = st.Close() }
		if err := ensureEngagement(ctx, st, engagementID); err != nil {
			cleanup()
			return nil, err
		}
		evStore, err := newEvidenceStore(st, filepath.Join(workDir, "evidence"), filepath.Join(workDir, "master.key"), true)
		if err != nil {
			cleanup()
			return nil, err
		}
		binding, err := ProvisionEvidenceBinding(ctx, st, engagementID, health.FixtureID, opts.ArtifactID, opts.ScopeRef, opts.ApprovalID)
		if err != nil {
			cleanup()
			return nil, err
		}
		if opts.CapabilitySource == nil {
			if err := ProvisionIAPFixtureCapability(ctx, st, health.FixtureID); err != nil {
				cleanup()
				return nil, err
			}
		}
		f.store = st
		f.ownStore = true
		f.dbPath = dbPath
		f.tempDir = workDir
		f.ownTemp = false
		f.evidence = evStore
		f.ownEvidence = true
		f.artifactID, f.scopeRef, f.approvalID = binding.ArtifactID, binding.ScopeRef, binding.ApprovalID
	}
	if opts.CapabilitySource != nil {
		f.capabilitySource = opts.CapabilitySource
	} else if f.evidence != nil && f.evidence.Records != nil {
		f.capabilitySource = f.evidence.Records
	}
	if opts.EvidenceBinder != nil {
		f.evidenceBinder = opts.EvidenceBinder
	} else if f.evidence != nil && f.evidence.Records != nil {
		f.evidenceBinder = evidence.NewScopeCaptureBinder(f.evidence.Records)
	}
	if strings.TrimSpace(f.actor) == "" {
		f.actor = "iap-replay-client"
	}
	if err := RegisterFixture(f); err != nil {
		if f.ownStore && f.store != nil {
			_ = f.store.Close()
		}
		return nil, err
	}
	return f, nil
}

// --- HTTP handler ---

type apiErrorBody struct {
	Error  string `json:"error"`
	Detail string `json:"detail"`
}

func writeIAPError(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(apiErrorBody{Error: code, Detail: detail})
}

func writeIAPJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func mapAPIError(status int, code, detail string) error {
	switch code {
	case platform.CodeRateCapExceeded:
		return platform.Errorf(platform.CodeRateCapExceeded, "%s", detail)
	case platform.CodeScopeDenied:
		return platform.Errorf(platform.CodeScopeDenied, "%s", detail)
	case platform.CodeApprovalRequired:
		return platform.Errorf(platform.CodeApprovalRequired, "%s", detail)
	case platform.CodeIAPFixtureUnavailable:
		return platform.Errorf(platform.CodeIAPFixtureUnavailable, "%s", detail)
	}
	if detail != "" {
		return fmt.Errorf("iap fixture rejected request (%s, HTTP %d): %s", code, status, detail)
	}
	return fmt.Errorf("iap fixture rejected request (%s, HTTP %d)", code, status)
}

func statusForError(err error) (int, string, string) {
	if err == nil {
		return http.StatusOK, "", ""
	}
	detail := err.Error()
	if code := platform.Code(err); code != "" {
		switch code {
		case platform.CodeRateCapExceeded:
			return http.StatusTooManyRequests, code, detail
		case platform.CodeScopeDenied, platform.CodeApprovalRequired:
			return http.StatusForbidden, code, detail
		case platform.CodeIAPFixtureUnavailable, platform.CodeCapabilitySkip:
			return http.StatusServiceUnavailable, code, detail
		default:
			return http.StatusBadRequest, code, detail
		}
	}
	lower := strings.ToLower(detail)
	switch {
	case strings.Contains(lower, "secure mode rejected"):
		return http.StatusBadRequest, "secure_mode_rejected", detail
	case strings.Contains(lower, "receipt"):
		return http.StatusBadRequest, "invalid_receipt", detail
	case strings.Contains(lower, "unknown iap account") || strings.Contains(lower, "unknown account"):
		return http.StatusBadRequest, "unknown_account", detail
	default:
		return http.StatusBadRequest, "invalid_request", detail
	}
}

func decodeStrictJSON(r *http.Request, dst any, allowEmpty bool) error {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return errors.New("request body is required")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBody+1))
	if err != nil {
		return errors.New("request body could not be read")
	}
	if len(raw) > maxRequestBody {
		return errors.New("request body exceeds limit")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		if allowEmpty {
			return nil
		}
		return errors.New("request body is required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("request body is invalid JSON")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("request body has trailing JSON")
	}
	return nil
}

func (f *Fixture) buildHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", f.handleHealthz)
	mux.HandleFunc("GET /api/catalog", f.handleCatalog)
	mux.HandleFunc("POST /api/purchase", f.handlePurchase)
	mux.HandleFunc("POST /api/receipt/verify", f.handleReceiptVerify)
	mux.HandleFunc("GET /api/entitlements", f.handleEntitlements)
	mux.HandleFunc("GET /api/ledger", f.handleLedger)
	mux.HandleFunc("POST /api/reset", f.handleReset)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			if !f.allowRequest() {
				writeIAPError(w, http.StatusTooManyRequests, platform.CodeRateCapExceeded, "bounded iap fixture rate limit exceeded")
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func (f *Fixture) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeIAPJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"service":          "pwnix-lab-iap",
		"fixture_id":       f.ID,
		"payment_mode":     f.paymentMode,
		"mock_provider":    "local-mock",
		"external_network": false,
	})
}

func (f *Fixture) handleCatalog(w http.ResponseWriter, r *http.Request) {
	skus, err := f.localCatalog(r.Context())
	if err != nil {
		writeIAPError(w, http.StatusInternalServerError, "internal_error", "catalog unavailable")
		return
	}
	writeIAPJSON(w, http.StatusOK, catalogResponse{
		FixtureID: f.ID, PaymentMode: f.paymentMode, SKUs: skus,
	})
}

func (f *Fixture) handlePurchase(w http.ResponseWriter, r *http.Request) {
	if err := f.readyForOperation(); err != nil {
		status, code, detail := statusForError(err)
		writeIAPError(w, status, code, detail)
		return
	}
	var req purchaseRequest
	if err := decodeStrictJSON(r, &req, false); err != nil {
		writeIAPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Action != "" && req.Action != ReplayActionPurchase {
		writeIAPError(w, http.StatusBadRequest, "invalid_request", "purchase endpoint requires action purchase")
		return
	}
	if req.FixtureID != "" && req.FixtureID != f.ID {
		writeIAPError(w, http.StatusBadRequest, "invalid_request", "fixture_id does not match this fixture")
		return
	}
	in := mutationInput{
		AccountID: req.AccountID, SKU: req.SKU, QuantitySet: req.Quantity != nil,
		PriceSet: req.PriceCents != nil, Currency: req.Currency, Receipt: req.Receipt,
		Action: ReplayActionPurchase,
	}
	if req.Quantity != nil {
		in.Quantity = *req.Quantity
	}
	if req.PriceCents != nil {
		in.PriceCents = *req.PriceCents
	}
	resp, err := f.mutate(r.Context(), in)
	if err != nil {
		status, code, detail := statusForError(err)
		writeIAPError(w, status, code, detail)
		return
	}
	writeIAPJSON(w, http.StatusOK, resp)
}

func (f *Fixture) handleReceiptVerify(w http.ResponseWriter, r *http.Request) {
	if err := f.readyForOperation(); err != nil {
		status, code, detail := statusForError(err)
		writeIAPError(w, status, code, detail)
		return
	}
	var req purchaseRequest
	if err := decodeStrictJSON(r, &req, false); err != nil {
		writeIAPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if req.Action != "" && req.Action != ReplayActionReceiptVerify && req.Action != ReplayActionGrant {
		writeIAPError(w, http.StatusBadRequest, "invalid_request", "receipt endpoint requires action receipt_verify")
		return
	}
	if req.FixtureID != "" && req.FixtureID != f.ID {
		writeIAPError(w, http.StatusBadRequest, "invalid_request", "fixture_id does not match this fixture")
		return
	}
	in := mutationInput{
		AccountID: req.AccountID, SKU: req.SKU, QuantitySet: req.Quantity != nil,
		PriceSet: req.PriceCents != nil, Currency: req.Currency, Receipt: req.Receipt,
		Action: ReplayActionReceiptVerify, ReceiptRequired: true,
	}
	if req.Quantity != nil {
		in.Quantity = *req.Quantity
	}
	if req.PriceCents != nil {
		in.PriceCents = *req.PriceCents
	}
	resp, err := f.mutate(r.Context(), in)
	if err != nil {
		status, code, detail := statusForError(err)
		writeIAPError(w, status, code, detail)
		return
	}
	writeIAPJSON(w, http.StatusOK, resp)
}

func (f *Fixture) accountIDQuery(r *http.Request) (string, error) {
	accountID := strings.TrimSpace(r.URL.Query().Get("account_id"))
	if !accountIDPattern.MatchString(accountID) {
		return "", errors.New("account_id query parameter is required and invalid")
	}
	return accountID, nil
}

func (f *Fixture) handleLedger(w http.ResponseWriter, r *http.Request) {
	if err := f.readyForOperation(); err != nil {
		status, code, detail := statusForError(err)
		writeIAPError(w, status, code, detail)
		return
	}
	accountID, err := f.accountIDQuery(r)
	if err != nil {
		writeIAPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	resp, err := f.localLedgerResponse(r.Context(), accountID)
	if err != nil {
		status, code, detail := statusForError(err)
		writeIAPError(w, status, code, detail)
		return
	}
	writeIAPJSON(w, http.StatusOK, resp)
}

func (f *Fixture) handleEntitlements(w http.ResponseWriter, r *http.Request) {
	if err := f.readyForOperation(); err != nil {
		status, code, detail := statusForError(err)
		writeIAPError(w, status, code, detail)
		return
	}
	accountID, err := f.accountIDQuery(r)
	if err != nil {
		writeIAPError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	resp, err := f.localEntitlementsResponse(r.Context(), accountID)
	if err != nil {
		status, code, detail := statusForError(err)
		writeIAPError(w, status, code, detail)
		return
	}
	writeIAPJSON(w, http.StatusOK, resp)
}

func (f *Fixture) handleReset(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength != 0 {
		var body map[string]any
		if err := decodeStrictJSON(r, &body, true); err != nil {
			writeIAPError(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
	}
	if err := f.Reset(r.Context()); err != nil {
		status, code, detail := statusForError(err)
		writeIAPError(w, status, code, detail)
		return
	}
	writeIAPJSON(w, http.StatusOK, map[string]any{
		"status": "reset", "fixture_id": f.ID,
		"catalog_count": len(f.skus), "account_count": len(f.accounts),
	})
}
