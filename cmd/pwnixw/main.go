package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"pwnix/internal/agents"
	"pwnix/internal/anon"
	"pwnix/internal/approval"
	"pwnix/internal/argvgate"
	"pwnix/internal/artifacts"
	"pwnix/internal/attack"
	"pwnix/internal/attackkb"
	"pwnix/internal/buildinfo"
	"pwnix/internal/campaign"
	cloudpkg "pwnix/internal/cloud"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/cmdrules"
	"pwnix/internal/config"
	"pwnix/internal/credinject"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/cryptoproof/bitcoin"
	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/cryptoproof/solana"
	"pwnix/internal/curator"
	"pwnix/internal/cveauto"
	"pwnix/internal/datatools"
	"pwnix/internal/dind"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/emulation"
	"pwnix/internal/engine"
	"pwnix/internal/evidence"
	"pwnix/internal/gateway"
	"pwnix/internal/impactproof"
	"pwnix/internal/intel"
	"pwnix/internal/inteltools"
	"pwnix/internal/kb"
	"pwnix/internal/kbtools"
	"pwnix/internal/knowledge"
	"pwnix/internal/labrunner"
	"pwnix/internal/labservice"
	"pwnix/internal/logging"
	"pwnix/internal/m9wiring"
	"pwnix/internal/notify"
	"pwnix/internal/oast"
	"pwnix/internal/ops"
	"pwnix/internal/osinttools"
	"pwnix/internal/partner"
	"pwnix/internal/partnertools"
	"pwnix/internal/partnerwiring"
	"pwnix/internal/phase3tools"
	"pwnix/internal/platformapp"
	"pwnix/internal/platformtools"
	"pwnix/internal/playbooks"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/ratelimit"
	"pwnix/internal/report"
	"pwnix/internal/research"
	"pwnix/internal/researchtools"
	"pwnix/internal/retention"
	"pwnix/internal/rtguard"
	"pwnix/internal/rtnet"
	runtimepkg "pwnix/internal/runtime"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/secrets"
	"pwnix/internal/services"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/toolexec"
	"pwnix/internal/tor"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
	"pwnix/internal/winrm"
)

const (
	adminTokenBytes  = 32
	proxySecretBytes = 32
)

// workerRuntime holds the provisioned sandbox state for the M3 worker loop.
type workerRuntime struct {
	cfg     config.Config
	store   *store.Store
	manager *sandbox.Manager
	guard   sandbox.GuardEndpoint
	admin   *rtguard.AdminClient
	// lab holds the Phase 3 lab runners and service manager wired into the
	// engine, toolexec and periodic reconcile/TTL sweeps.
	lab      *labServiceRuntime
	vault    *vault.Service
	redactor *vault.Redactor
}

// labServiceRuntime groups the baseline lab runners and service manager.
type labServiceRuntime struct {
	Runner  *labrunner.DindRunner
	Wine    *labrunner.WineRunner
	QEMU    *labrunner.QEMURunnerAdapter
	Manager *labservice.Manager
}

// buildLabServiceRuntime constructs the baseline lab runner abstraction and
// service manager. No schedulers or containers are started here; startup and
// periodic reconcile wiring belong to Task 9.
func buildLabServiceRuntime(st *store.Store, engine *dind.Client, manager *sandbox.Manager, cfg config.Config) (*labServiceRuntime, error) {
	runner := labrunner.NewDindRunner(engine, manager)
	wine, err := labrunner.NewWineRunner(engine, manager, cfg.LabWineImage)
	if err != nil {
		return nil, err
	}
	qemu := labrunner.NewQEMURunnerAdapter()
	lr := &labServiceRuntime{
		Runner: runner,
		Wine:   wine,
		QEMU:   qemu,
		Manager: &labservice.Manager{
			Store:      st,
			Runner:     runner,
			AuxRunners: []labrunner.Runner{wine, qemu},
			Now:        time.Now,
		},
	}
	return lr, nil
}

// configurePhase3Executor wires the ephemeral Phase 3 lab runner, Wine runner
// and baseline notconfigured QEMU adapter into the tool executor. No dind or
// image calls are made here; execution remains lazy and fail-closed.
func configurePhase3Executor(ex *toolexec.Executor, lab toolexec.Phase3ToolRunner, wine, qemu labrunner.Runner) {
	if ex == nil {
		return
	}
	ex.LabRunner = lab
	ex.WineRunner = wine
	ex.QEMURunner = qemu
}

// registerPhase3InternalTools installs the Phase 3 lab service internal tool
// specs bound to exec in the shared engine registry.
func registerPhase3InternalTools(exec *phase3tools.Executor) error {
	return phase3tools.RegisterInternalTools(exec)
}

// buildAtomicRunner assembles the production U3 atomic experiment runner with
// the pinned catalog, shared vault/redactor, artifact store, attack recorder,
// approval service and cap tracker. A missing/invalid pinned catalog fails
// closed instead of exposing a runner that can only error at execution time.
// atomicCatalogAbsent reports whether the pinned atomic catalog directory does
// not exist at all. It distinguishes the expected dev case (the gowatch rtw
// image ships without the catalog) from a present-but-invalid catalog, which
// must stay a fatal misconfiguration. Prod bakes the catalog in, so this
// returns false there.
func atomicCatalogAbsent(cfg config.Config) bool {
	dir := strings.TrimSpace(cfg.AtomicCatalogDir)
	if dir == "" {
		dir = config.DefaultAtomicCatalogDir
	}
	_, err := os.Stat(dir)
	return os.IsNotExist(err)
}

func buildAtomicRunner(
	st *store.Store,
	attackRec *attack.Recorder,
	sessions emulation.SessionExecutor,
	caps *policy.CapTracker,
	approvals *approval.Service,
	vaultSvc *vault.Service,
	redactor *vault.Redactor,
	artStore *artifacts.Store,
	cfg config.Config,
) (*emulation.Runner, error) {
	if st == nil {
		return nil, errors.New("rtw: atomic runner store is not configured")
	}
	if attackRec == nil {
		return nil, errors.New("rtw: atomic runner attack recorder is not configured")
	}
	if sessions == nil {
		return nil, errors.New("rtw: atomic runner session executor is not configured")
	}
	if caps == nil {
		return nil, errors.New("rtw: atomic runner cap tracker is not configured")
	}
	if approvals == nil {
		return nil, errors.New("rtw: atomic runner approval service is not configured")
	}
	if vaultSvc == nil || vaultSvc.Store == nil || vaultSvc.Sealer == nil {
		return nil, errors.New("rtw: atomic runner vault is not configured")
	}
	if redactor == nil {
		return nil, errors.New("rtw: atomic runner redactor is not configured")
	}
	if artStore == nil || artStore.Records == nil {
		return nil, errors.New("rtw: atomic runner artifact store is not configured")
	}
	dir := strings.TrimSpace(cfg.AtomicCatalogDir)
	if dir == "" {
		dir = config.DefaultAtomicCatalogDir
	}
	catalog, err := emulation.LoadCatalog(dir)
	if err != nil {
		return nil, fmt.Errorf("rtw: load pinned atomic catalog %q: %w", dir, err)
	}
	return &emulation.Runner{
		Store:      st,
		Attack:     attackRec,
		Sessions:   sessions,
		Caps:       caps,
		Approvals:  approvals,
		Catalog:    catalog,
		CatalogDir: dir,
		Artifacts:  artStore,
		Vault:      vaultSvc,
		Redactor:   redactor,
		Now:        time.Now,
	}, nil
}

// preparePlaybookRuntime registers internal-tool roles for playbook validation
// and syncs the embedded playbook catalog. Invalid catalogs fail startup.
func preparePlaybookRuntime(ctx context.Context, st *store.Store) (*playbooks.Service, error) {
	if st == nil {
		return nil, errors.New("rtw: store is not configured")
	}
	if err := engine.RegisterInternalToolRoles(); err != nil {
		return nil, fmt.Errorf("rtw: register internal tool roles: %w", err)
	}
	svc := playbooks.NewService(st, time.Now)
	if _, err := svc.SyncCatalog(ctx); err != nil {
		return nil, fmt.Errorf("rtw: sync playbook catalog: %w", err)
	}
	return svc, nil
}

// runLabMaintenanceOnce performs one Phase 3 lab maintenance pass: availability
// refresh, TTL cleanup and orphan reconcile for every engagement (orphans are
// swept even when no service row exists). Availability/service status/health
// rows are persisted in SQLite for rtd. Uses the manager clock when set.
func runLabMaintenanceOnce(ctx context.Context, st *store.Store, mgr *labservice.Manager) error {
	if st == nil {
		return errors.New("rtw: store is not configured")
	}
	if mgr == nil {
		return errors.New("rtw: lab service manager is not configured")
	}
	var errs []error
	if err := mgr.UpdateAvailability(ctx); err != nil {
		errs = append(errs, fmt.Errorf("update lab availability: %w", err))
	}
	now := time.Now()
	if mgr.Now != nil {
		now = mgr.Now()
	}
	if err := mgr.CleanupExpired(ctx, now); err != nil {
		errs = append(errs, fmt.Errorf("cleanup expired lab services: %w", err))
	}
	engagements, err := st.ListEngagements(ctx)
	if err != nil {
		errs = append(errs, fmt.Errorf("list engagements for lab reconcile: %w", err))
		return errors.Join(errs...)
	}
	for _, eng := range engagements {
		if err := mgr.Reconcile(ctx, eng.ID); err != nil {
			errs = append(errs, fmt.Errorf("reconcile lab services for engagement %q: %w", eng.ID, err))
		}
	}
	return errors.Join(errs...)
}

// runLabMaintenanceScheduler ticks periodic lab reconcile/TTL cleanup until ctx
// is cancelled. Interval <= 0 disables periodic scheduling.
func runLabMaintenanceScheduler(ctx context.Context, interval time.Duration, logger *slog.Logger, st *store.Store, mgr *labservice.Manager) {
	if interval <= 0 {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			if err := runLabMaintenanceOnce(ctx, st, mgr); err != nil && ctx.Err() == nil {
				logger.Warn("lab maintenance pass failed", "error", err)
			}
		}
	}
}

// cleanupLabServicesOnShutdown stops and removes all active lab services on
// operator kill/shutdown using a detached bounded context.
func cleanupLabServicesOnShutdown(parent context.Context, mgr *labservice.Manager) error {
	if mgr == nil {
		return nil
	}
	if parent == nil {
		parent = context.Background()
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(parent), 30*time.Second)
	defer cancel()
	return mgr.CleanupAll(cleanupCtx, "operator_kill")
}

// runtime is populated only after provisioning succeeds and before "rtw ready"
// is logged. The guard admin token lives inside admin (in memory only).
var runtime *workerRuntime

// proxySecretStore issues one stable random secret per engagement for the
// lifetime of this worker process. Secrets are kept in memory only and never
// logged; a generation failure returns "" so toolexec fails closed.
type proxySecretStore struct {
	mu      sync.Mutex
	secrets map[string]string
}

func (p *proxySecretStore) get(engagementID string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.secrets == nil {
		p.secrets = make(map[string]string)
	}
	if secret, ok := p.secrets[engagementID]; ok {
		return secret
	}
	buf := make([]byte, proxySecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	secret := hex.EncodeToString(buf)
	p.secrets[engagementID] = secret
	return secret
}

type engineSessionOpAdapter struct{ eng *engine.Engine }

func (a engineSessionOpAdapter) EnqueueSessionOp(ctx context.Context, op partner.SessionOpPayload) (string, error) {
	if a.eng == nil {
		return "", errors.New("rtw: engine is not configured for session ops")
	}
	return a.eng.EnqueueSessionOp(ctx, engine.SessionOpPayload{
		Op: op.Op, SessionID: op.SessionID, ActionID: op.ActionID,
		ApprovalID: op.ApprovalID, ApprovalHash: op.ApprovalHash,
		ServiceProfile: op.ServiceProfile, Action: op.Action, InputJSON: op.InputJSON,
		CredentialRef: op.CredentialRef,
	})
}

// labEnvRoleContextProvider grants HasLabContext=true for env=lab engagements,
// so lab_replay specialist nodes do not fail closed with lab_context_required
// on a GUI-only declared-lab run. Production and unknown environments keep the
// fail-closed zero value.
type labEnvRoleContextProvider struct {
	store interface {
		GetEngagement(ctx context.Context, id string) (*domain.Engagement, error)
	}
}

func (p *labEnvRoleContextProvider) RoleCapabilityContext(ctx context.Context, run *domain.Run, _ *domain.Node) engine.WorkerRoleContext {
	if p == nil || p.store == nil || run == nil || strings.TrimSpace(run.EngagementID) == "" {
		return engine.WorkerRoleContext{}
	}
	eng, err := p.store.GetEngagement(ctx, run.EngagementID)
	if err != nil || eng == nil {
		return engine.WorkerRoleContext{}
	}
	return engine.WorkerRoleContext{HasLabContext: eng.Environment == domain.EnvironmentLab}
}

type partnerOperationStarter struct{ svc *partner.OperationService }

func (p partnerOperationStarter) StartPartnerOperation(ctx context.Context, req engine.PartnerOperationRequest) (engine.PartnerOperationResult, error) {
	if p.svc == nil {
		return engine.PartnerOperationResult{}, errors.New("rtw: partner operation service is not configured")
	}
	op, err := p.svc.Start(ctx, partner.StartRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		Kind: req.Kind, TargetID: req.TargetID, ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
	})
	if err != nil {
		return engine.PartnerOperationResult{}, err
	}
	return engine.PartnerOperationResult{
		OperationID: op.ID, Plane: op.Plane, Status: op.Status, AnonymityProfileHash: op.AnonymityProfileHash,
	}, nil
}

func main() {
	if err := run(); err != nil {
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}
	ipRedactor := anon.LocalIPRedactor()
	redactors := []anon.ByteRedactor{ipRedactor.RedactBytes, tor.RedactLog}
	logger, logWriter, logErr := anon.NewRedactingFileLogger(cfg.LogLevel, cfg.LogDir, "rtw.jsonl", cfg.LogMaxBytes, cfg.LogMaxFiles, redactors...)
	if logErr != nil {
		logger = logging.New(cfg.LogLevel, anon.NewRedactingWriter(os.Stdout, redactors...))
		logger.Warn("system log file unavailable; continuing with stdout", "error", logErr)
	} else {
		defer logWriter.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger.Info("rtw starting", "worker_id", cfg.WorkerID, "data_dir", cfg.DataDir, "log_dir", cfg.LogDir, "log_level", cfg.LogLevel)
	toolcatalog.LoadEnvOverrides(logger)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		logger.Error("create data dir", "error", err)
		return err
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		logger.Error("open store", "error", err)
		return err
	}
	defer st.Close()
	if err := cmdrules.Watch(ctx, st, logger); err != nil {
		logger.Error("command rules", "error", err)
		return err
	}
	st.TextSanitizer = ipRedactor.Redact
	if err := platformtools.RegisterAll(); err != nil {
		logger.Error("register M10 platform tools", "error", err)
		return err
	}
	sealer, err := secrets.LoadOrCreate(cfg.MasterKeyPath)
	if err != nil {
		logger.Error("load master key", "error", err)
		return err
	}

	dindClient, err := dind.New(cfg.DockerHost, nil)
	if err != nil {
		logger.Error("create dind client", "error", err)
		return err
	}
	manager := sandbox.NewManager(dindClient, cfg.AssetsDir)
	if err := manager.EnsureImages(ctx); err != nil {
		logger.Error("ensure sandbox images", "error", err)
		return err
	}
	adminToken, err := generateAdminToken()
	if err != nil {
		logger.Error("generate guard admin token", "error", err)
		return err
	}
	torSettings := &tor.SettingsService{Store: st, Sealer: sealer}
	if controlPassword, terr := torSettings.ControlPassword(ctx); terr == nil {
		manager.TorControlPassword = controlPassword
	} else if !errors.Is(terr, tor.ErrTorControlUnavailable) {
		logger.Warn("tor control password unavailable", "error", terr)
	}
	guard, err := manager.EnsureGuard(ctx, adminToken)
	if err != nil {
		logger.Error("ensure rtguard", "error", err)
		return err
	}
	adminClient := rtguard.NewAdminClient(guard.AdminURL, adminToken, nil)
	if err := adminClient.Health(ctx); err != nil {
		logger.Error("verify rtguard admin", "error", err)
		return err
	}

	// V2 U1/U2: generate a second random admin token and try to ensure the
	// shared rtnet container. rtnet unavailability must only fail gateway-mode
	// manifests closed; non-gateway tools and the rest of rtw keep running.
	netAdminToken, err := generateAdminToken()
	if err != nil {
		logger.Error("generate rtnet admin token", "error", err)
		return err
	}
	var netAdminClient *rtnet.AdminClient
	netEndpoint, netErr := manager.EnsureNet(ctx, netAdminToken)
	if netErr != nil {
		// Startup is not retried: gateway-mode tools stay fail-closed until
		// the operator restarts rtw with a healthy rtnet container.
		logger.Warn("rtnet unavailable; gateway tools will fail closed until restart", "error", netErr)
	} else {
		netAdminClient, netErr = newRTNetAdminClient(ctx, netEndpoint, netAdminToken, nil)
		if netErr != nil {
			logger.Warn("rtnet health check failed; gateway tools will fail closed until restart", "error", netErr)
			netAdminClient = nil
		}
	}

	q := queue.NewSQLite(st.DB())
	vaultSvc := &vault.Service{Store: st, Sealer: sealer}
	redactor, err := vault.BuildRedactor(ctx, st, sealer)
	if err != nil {
		logger.Error("build redactor", "error", err)
		return err
	}
	vaultSvc.Redactor = redactor
	seedCaptureRedactor(ctx, st, sealer, redactor)
	captureSvc := &trajectory.CaptureService{
		Store:    st,
		Blobs:    &trajectory.BlobStore{Dir: cfg.TrajectoryBlobDir, Sealer: sealer, MaxBytes: cfg.TraceMaxBlobBytes},
		Redactor: redactor,
		Now:      time.Now,
		Mode:     captureModeResolver(st, domain.TraceCaptureMode(cfg.TraceCaptureMode), cfg.TraceSampleRate, nil),
	}
	captureSvc.AssistantMode = assistantCaptureModeResolver(st, domain.TraceCaptureMode(cfg.TraceCaptureMode), cfg.TraceSampleRate, nil)
	gwClient := gateway.New(providers.NewRegistry(), st)
	gwClient.SystemPromptSuffixFunc = llmSystemPromptSuffixResolver(st)
	gwClient.Capturer = captureSvc
	agentSet := agents.NewSet(gwClient)
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(cfg.DataDir, "artifacts"), Sanitizer: st.SanitizeText}
	proxySecrets := &proxySecretStore{}
	tools := buildToolExecutor(st, artStore, manager, adminClient, netAdminClient, proxySecrets.get, netAdminToken)
	if err := configureArgvGateExecutor(tools, cfg); err != nil {
		logger.Error("configure argvgate rule pack", "error", err)
		return err
	}
	configureCredentialExecutor(tools, vaultSvc, redactor)
	tools.AttackStepHook = attack.M10Hooks(*attack.NewRecorder(st, time.Now))
	cloudBroker := buildCloudBroker(st, sealer, cfg.AllowInsecureLabEndpoints, vaultSvc)
	if _, merr := cloudBroker.MigrateLegacyCloudCredentials(ctx); merr != nil {
		logger.Error("legacy cloud credential migration failed", "error", merr)
		return merr
	}
	configureCloudExecutor(tools, cloudBroker, manager, st)
	intelClient := &intel.Client{}
	intelSvc := intel.NewService(st, sealer, intelClient, nil)
	webResearchSvc := &intel.WebResearchService{
		Intel:     intelSvc,
		Store:     st,
		Artifacts: artStore,
		Client:    intelClient,
		Redactor:  redactor,
	}
	internalTools := inteltools.NewInternalTools(intelSvc, webResearchSvc)
	kbSvc := kb.NewService(st, artStore, time.Now)
	kbTools := kbtools.New(kbSvc)
	knowledgeSvc := &knowledge.Service{
		Store: st, Blobs: captureSvc.Blobs, Redactor: redactor, Now: time.Now,
	}
	kbTools.SetKnowledge(knowledgeSvc)
	attackKBTools := attackkb.New(st, attackkb.WithRedactor(redactor))
	lakeIngestor := &distill.LakeIngestor{Knowledge: knowledgeSvc, Now: time.Now}
	distillSvc := &distill.Service{
		Store:      st,
		KB:         kbSvc,
		Artifacts:  artStore,
		Lake:       lakeIngestor,
		Agents:     agentSet,
		Sealer:     sealer,
		Redactor:   redactor,
		ProbeTools: distillProbeTools,
		Techniques: distillTechniques(st),
		Now:        time.Now,
	}
	cveFetcher := &cveauto.Fetcher{
		Intel:        intelSvc,
		Client:       intelClient,
		Store:        st,
		KB:           kbSvc,
		Artifacts:    artStore,
		Redactor:     redactor,
		Now:          time.Now,
		HostLimiters: cveauto.NewHostLimiterRegistry(time.Now),
	}
	// Single distill.Service is also the single AI promoter implementation.
	cveAutoSvc := &cveauto.Service{
		Store:      st,
		KB:         kbSvc,
		Artifacts:  artStore,
		Lake:       lakeIngestor,
		Distiller:  distillSvc,
		Agents:     agentSet,
		Sealer:     sealer,
		Redactor:   redactor,
		Fetcher:    cveFetcher,
		Techniques: distillTechniques(st),
		ProbeTools: distillProbeTools,
		Promoter:   distillSvc,
		Now:        time.Now,
	}
	payloadLookup := buildPayloadLookupService(manager)
	oastService := oast.NewService(st, sealer)
	oastService.AnonymousRequired = true
	m11Dialer := &tor.Dialer{SocksAddr: "172.28.0.2:9050", DNSAddr: "172.28.0.2:5353", Timeout: 30 * time.Second}
	m11Profiles := &tor.ProfileService{Store: st, Sealer: sealer, Now: time.Now}
	m11Settings := &tor.SettingsService{Store: st, Sealer: sealer, Now: time.Now}
	m11Partner := &partner.Service{
		Store: st, Sealer: sealer, Tor: m11Profiles, TorSettings: m11Settings, OAST: oastService, Now: time.Now,
		OASTPolicy: oast.AnonymousPolicy{
			Mode:        oast.OASTOnionOnly,
			TorResolver: m11Dialer.LookupIP,
			TorTransport: tor.NewTorRoundTripper(m11Dialer, func(c context.Context) (tor.Credentials, error) {
				id, ok := tor.EngagementIDFromContext(c)
				if !ok {
					return tor.Credentials{}, tor.ErrTorProfileRequired
				}
				return m11Profiles.Resolve(c, id)
			}, 30*time.Second),
		},
	}
	if err := m11Partner.ApplyOASTPolicy(ctx); err != nil {
		logger.Error("apply OAST policy", "error", err)
		return err
	}
	partnerEgress := &partner.PartnerEgressPolicy{
		Store: st, Profiles: m11Profiles, Guards: adminClient, Network: manager,
		Endpoint: manager.TorEndpoint, ProxySecret: proxySecrets.get,
	}
	partnerNotify := partner.NewPartnerNotificationService(st, time.Now)
	flagRegistry := anon.NewExemptionRegistry()
	flagSvc := &partner.FlagService{
		Store: st, Artifacts: artStore, Exempt: flagRegistry, Now: time.Now,
		Evidence: &partner.EvidenceVault{Sealer: sealer, Dir: filepath.Join(cfg.DataDir, "partner-evidence"), Now: time.Now},
	}
	if err := flagSvc.LoadExemptions(ctx); err != nil {
		logger.Warn("load partner flag exemptions", "error", err)
	}
	baseRedactor, _ := partner.BuildBaseRedactor(ctx, partner.BaseRedactorDeps{
		Store: st, Sealer: sealer, VaultRedactor: redactor, IP: anon.LocalIPRedactor(),
	})
	tools.Exempt = flagRegistry
	tools.BaseRedactor = baseRedactor
	torProvider := &partnerwiring.TorManagerProvider{
		Store: st, Manager: manager, Settings: m11Settings, Profiles: m11Profiles, Sealer: sealer, Now: time.Now,
	}
	tools.Profiles = m11Profiles
	tools.TorProvider = partnerwiring.TorEndpointEnsurer{Provider: torProvider}
	partnerOps := &partner.OperationService{
		Store: st, Partner: m11Partner, Approvals: &approval.Service{Store: st, Now: time.Now},
		Tor: torProvider, Resolver: m11Dialer, Guards: adminClient, TorSettings: m11Settings, Now: time.Now,
	}
	devReportSvc := &partner.DevReportService{
		Store: st, Artifacts: artStore, Exempt: flagRegistry, BaseRedactor: baseRedactor, Now: time.Now,
	}
	sourceSvc := &partner.SourceService{
		Store: st, Sessions: partnerwiring.NewStoreSessionService(st), Evidence: flagSvc.Evidence,
		Artifacts: artStore, Now: time.Now,
	}
	proofSvc := &partner.ProofService{
		Store: st, Partner: m11Partner, Artifacts: artStore,
		Leaks: &anon.Runner{Redactor: anon.LocalIPRedactor()},
		Tor: partnerwiring.TorControlProofClient{
			Endpoint: manager.TorEndpoint,
			Password: m11Settings.ControlPassword,
			Timeout:  5 * time.Second,
		},
		Now: time.Now,
	}
	if err := partnertools.RegisterAll(&partnertools.Services{
		Source: sourceSvc, Proof: proofSvc, Reports: devReportSvc,
	}); err != nil {
		logger.Error("register partner internal tools", "error", err)
		return err
	}
	curatorPipeline := buildCuratorPipeline(st, sealer, artStore, intelSvc, intelClient, agentSet, kbSvc)
	router := &engine.StoreRouter{Store: st, Sealer: sealer}
	labRuntime, err := buildLabServiceRuntime(st, dindClient, manager, cfg)
	if err != nil {
		logger.Error("build lab service runtime", "error", err)
		return err
	}
	configurePhase3Executor(tools, manager, labRuntime.Wine, labRuntime.QEMU)
	phase3Exec := &phase3tools.Executor{
		Store:     st,
		Manager:   labRuntime.Manager,
		Artifacts: artStore,
		Now:       time.Now,
	}
	if err := registerPhase3InternalTools(phase3Exec); err != nil {
		logger.Error("register phase3 internal tools", "error", err)
		return err
	}
	playbookService, err := preparePlaybookRuntime(ctx, st)
	if err != nil {
		logger.Error("prepare playbook runtime", "error", err)
		return err
	}
	attackRecorder := attack.NewRecorder(st, time.Now)
	v2Wiring, err := buildV2Wiring(st, dindClient, vaultSvc, redactor, cfg)
	if err != nil {
		logger.Error("build v2 runtime wiring", "error", err)
		return err
	}
	attackRecorder.Caps = v2Wiring.Caps
	attackRecorder.Redactor = redactor
	cloudFindings := &cloudpkg.FindingsHook{
		Store: st, Verify: v2Wiring.Verify, Attack: attackRecorder,
		Redactor: redactor, Caps: v2Wiring.Caps, Now: time.Now,
	}
	configureCloudV2Executor(tools, v2Wiring.Caps, cloudFindings)
	cloudRuntime := &cloudpkg.Runtime{
		Store: st, Broker: cloudBroker, Runner: manager, Guard: adminClient,
		Provider: v2Wiring.Runtimes[runtimepkg.ProviderDind],
		Caps:     v2Wiring.Caps, Redactor: redactor, Now: time.Now, ProxySecret: proxySecrets.get,
	}
	v2Wiring.CloudRuntime = cloudRuntime
	servicesManager := &services.Manager{
		Store: st, Runtimes: v2Wiring.Runtimes, Vault: vaultSvc, Redactor: redactor,
		Caps: v2Wiring.Caps, Approvals: services.NewSharedApprovals(v2Wiring.Approvals, time.Now),
		Registry: services.BuiltinRegistry(), Runner: labRuntime.Runner, Artifacts: artStore,
		Attack: attackRecorder, Now: time.Now, HealthInterval: cfg.ServiceHealthInterval,
		ServiceTTL: cfg.ServiceTTL,
		L2Provider: manager, WindowsNetwork: manager,
	}
	if netAdminClient != nil {
		servicesManager.Gateway = &gateway.Controller{Store: st, Admin: netAdminClient, Redactor: redactor, Now: time.Now}
	}
	v2Wiring.Cleanup.Services = servicesManager
	cleanupExecs := &attack.CleanupExecutors{
		Store: st, Redactor: redactor, Now: time.Now, Artifacts: artStore,
		SessionStopper: servicesManager,
		CommandRunner:  &attack.RuntimeCommandRunner{Store: st, Runtimes: v2Wiring.Runtimes},
		Runtimes:       v2Wiring.Runtimes,
		CloudCleanup: &cloudpkg.CleanupExecutor{
			Store: st, Broker: cloudBroker, Redactor: redactor, Caps: v2Wiring.Caps, Now: time.Now,
		},
	}
	if err := v2Wiring.Cleanup.RegisterCleanupExecutors(cleanupExecs); err != nil {
		logger.Error("register cleanup executors", "error", err)
		return err
	}
	// U3 Task 7: Wire WindowsRunner through WinRM/QEMU and route lab_windows
	// windows_native manifests away from the Wine container fallback.
	winrmClient := winrm.NewClient(st, winrm.NewRuntimeTransport(v2Wiring.Runtimes[runtimepkg.ProviderDind]), vaultSvc, redactor, time.Now)
	windowsRunner := &services.WindowsRunner{
		Store: st, Manager: servicesManager, WinRM: winrmClient, Vault: vaultSvc,
		Redactor: redactor, Caps: v2Wiring.Caps, Approvals: servicesManager.Approvals, Now: time.Now,
	}
	servicesManager.Windows = windowsRunner
	tools.WindowsRunner = windowsNativeRunnerAdapter{runner: windowsRunner}
	if mapped, aerr := servicesManager.AdaptLegacyLabServices(ctx); aerr != nil {
		logger.Error("legacy lab service adaptation failed", "error", aerr)
		return aerr
	} else if mapped > 0 {
		logger.Info("legacy lab services adapted", "mapped", mapped)
	}
	labRuntime.Manager.Services = servicesManager
	evidenceStore := buildEvidenceStore(cfg.DataDir, st, sealer, redactor)
	tools.EvidenceStore = evidenceStore
	cryptoEvidenceSvc, err := buildCryptoEvidenceService(ctx, st, artStore, sealer, v2Wiring.Verify, redactor, time.Now)
	if err != nil {
		logger.Error("load crypto evidence registry", "error", err)
		return err
	}
	cryptoAdapters := buildCryptoAdapters(cfg, st, vaultSvc, time.Now)
	cryptoImpactSvc := buildCryptoImpactService(st, cryptoEvidenceSvc, v2Wiring.Approvals, cryptoAdapters, time.Now)
	cryptoScanner := &cryptoproof.Scanner{
		Evidence: cryptoEvidenceSvc, Store: st, Redactor: redactor, Now: time.Now,
		ArtifactSource: cryptoproof.NewV4ArtifactSource(st, artStore, &platformapp.ArtifactService{Store: st, Artifacts: artStore}),
	}
	reaAnalyzer := buildREASandboxAnalyzer(manager)
	reportSvc, err := report.NewService(report.ServiceDeps{
		Store: st, Artifacts: artStore, Verify: v2Wiring.Verify, Redactor: redactor,
		Approvals: v2Wiring.Approvals, Now: time.Now,
		Narrator:   (&engine.ReporterNarrator{Agents: agentSet, Router: router, Store: st, Now: time.Now}).Narrate,
		MaxTimeout: cfg.ReportTimeout, Sanitizer: st.SanitizeText,
	})
	if err != nil {
		logger.Error("build report service", "error", err)
		return err
	}
	reportSvc.Evidence = cryptoEvidenceSvc
	reportSvc.Exempt = &partner.FlagExemption{Registry: flagRegistry, BaseRedactor: baseRedactor}
	reportSvc.PartnerSource = partner.NewSectionSource(st, artStore, flagSvc, time.Now)
	pocSvc, err := poc.NewService(poc.ServiceDeps{
		Store: st, Artifacts: artStore, Verify: v2Wiring.Verify, Redactor: redactor,
		Approvals: v2Wiring.Approvals,
		Executor:  &poc.SandboxExecutor{Sandbox: manager, Image: manager.SandboxImageRef(), ProxySecret: proxySecrets.get},
		Scope:     &poc.StoreScopeValidator{Store: st, Now: time.Now}, Now: time.Now,
		DefaultTimeout: cfg.POCReplayTimeout, SandboxImageRef: manager.SandboxImageRef(),
	})
	if err != nil {
		logger.Error("build poc service", "error", err)
		return err
	}
	researchServices, researchVerifier, researchToolsExecutor, patchCurator, err := buildResearchWorkerServices(
		cfg, st, artStore, sealer, redactor, vaultSvc, dindClient, manager, v2Wiring, pocSvc, reportSvc, proxySecrets.get,
	)
	if err != nil {
		logger.Error("build research services", "error", err)
		return err
	}
	_ = patchCurator
	retentionBackupDir := filepath.Join(cfg.DataDir, "backups")
	retentionService := &retention.Service{
		Store:             st,
		Artifacts:         artStore,
		DataDir:           cfg.DataDir,
		LogDir:            cfg.LogDir,
		BackupDir:         retentionBackupDir,
		DatasetDir:        cfg.DatasetDir,
		TrajectoryBlobDir: cfg.TrajectoryBlobDir,
		Now:               time.Now,
	}
	eng := newWorkerEngine(cfg, engine.Config{
		Store:               st,
		Queue:               q,
		Agents:              agentSet,
		Tools:               tools,
		Router:              router,
		WorkerID:            cfg.WorkerID,
		InternalTools:       internalTools,
		KBTools:             kbTools,
		AttackKB:            attackKBTools,
		PayloadLookup:       payloadLookup,
		OAST:                oastService,
		OSINT:               &osinttools.Service{Intel: intelSvc, Store: st, Now: time.Now},
		ResearchTools:       researchToolsExecutor,
		ResearchVerifier:    researchVerifier,
		Research:            researchServices,
		ApprovalWorkflow:    researchServices.Approvals,
		PatchCurator:        patchCurator,
		WatchIntel:          intelSvc,
		Curator:             curatorPipeline,
		Distiller:           distillSvc,
		CVEResearch:         cveAutoSvc,
		CVEVerify:           cveAutoSvc,
		CVEResearchPrefetch: cveAutoSvc,
		KBPacks:             &curator.OfflinePackStore{Store: st, Dir: cfg.KBPacksDir, Now: time.Now},
		Artifacts:           artStore,
		Phase3Tools:         phase3Exec,
		LabServices:         labRuntime.Manager,
		Services:            servicesManager,
		WindowsRunner:       windowsRunner,
		Playbooks:           playbookService,
		Attack:              attackRecorder,
		ExperimentKinds:     engine.NewExperimentNodeDispatcher(),
		LogDir:              cfg.LogDir,
		REAAnalyzer:         reaAnalyzer,
		EvidenceStore:       evidenceStore,
		CryptoProof:         cryptoImpactSvc,
		CryptoExecutor:      cryptoImpactSvc.Executor,
		CryptoScanner:       cryptoScanner,
		CryptoKeyProvider:   cryptoEvidenceKeyProvider(cryptoEvidenceSvc),
		Reports:             reportSvc,
		POCs:                pocSvc,
		Retention:           retentionService,
		NodeHandlers: map[domain.NodeType]engine.NodeHandler{
			domain.NodeReportRender: &engine.ReportRenderHandler{Reports: reportSvc, Store: st, Now: time.Now},
		},
		PartnerEgress:      partnerEgress,
		SessionEgress:      partnerEgress,
		NotifyPolicy:       partnerNotify,
		LocalNotifications: partnerNotify,
		PartnerOperations:  partnerOperationStarter{svc: partnerOps},
		FlagExemption:      flagRegistry,
		BaseRedactor:       baseRedactor,
	}, v2Wiring)
	sourceSvc.Session = partnerwiring.NewSourceSessionAdapter(st, st, engineSessionOpAdapter{eng: eng}, artStore, time.Now)
	if eng != nil {
		eng.IntegrityDataDir = cfg.DataDir
		eng.IntegritySealer = sealer
		// Declared-lab engagements are their own isolated lab context for the
		// specialist gate: the onboarding plan (docs/superpowers/plans/2027-01-02-lab-gui-complete-onboarding.md)
		// auto-verifies the lab target as a topology asset, so lab_replay nodes
		// must not fail with lab_context_required on a GUI-only lab run. For
		// env=production we keep HasLabContext=false so the fail-closed gate
		// still refuses lab_replay without a real replica.
		eng.WorkerRoleContexts = &labEnvRoleContextProvider{store: st}
	}
	atomicRunner, err := buildAtomicRunner(
		st, attackRecorder, &engine.AtomicSessionExecutor{Engine: eng},
		v2Wiring.Caps, v2Wiring.Approvals, vaultSvc, redactor, artStore, cfg,
	)
	switch {
	case err == nil:
		if regErr := eng.RegisterExperimentKind("atomic", &engine.AtomicExperimentHandler{Runner: atomicRunner}); regErr != nil {
			logger.Error("register atomic experiment handler", "error", regErr)
			return regErr
		}
	case atomicCatalogAbsent(cfg):
		// The pinned atomic catalog is baked only into the prod rtw image; the
		// dev (gowatch) image ships without it on purpose (see compose.dev.yaml).
		// Degrade gracefully instead of aborting worker boot: atomic experiments
		// are unavailable, but the worker loop (supervisor turns, campaign jobs)
		// still runs. A catalog that is PRESENT but invalid stays fatal below.
		logger.Warn("atomic experiment runner disabled: pinned atomic catalog absent (expected in dev rtw image)", "error", err)
	default:
		logger.Error("build atomic experiment runner", "error", err)
		return err
	}
	campaignSvc := campaign.NewService(st, redactor)
	campaignSvc.Now = time.Now
	campaignSvc.Executor = eng
	coverageSvc := campaign.NewCoverageService(st, redactor)
	coverageSvc.Now = time.Now
	labSvc := &engine.LabService{
		Store: st, Artifacts: artStore, Redactor: redactor, Now: time.Now, Vault: vaultSvc,
	}
	eng.CampaignService = campaignSvc
	eng.CoverageService = coverageSvc
	eng.LabService = labSvc
	eng.LabSourceMaxBytes = cfg.LabSourceMaxBytes
	m9wiring.Wire(eng, m9wiring.Deps{
		Store: st, Artifacts: artStore, Redactor: redactor, Vault: vaultSvc,
		Approvals: v2Wiring.Approvals, Caps: v2Wiring.Caps, Attack: attackRecorder, Now: time.Now,
	})
	if cfg.TelegramConfigured() {
		eng.CampaignNotifier = &campaign.NotifyService{
			Store: st, Redactor: redactor, Now: time.Now,
			Sender: notify.NewTelegramSender(cfg.TelegramBotToken, cfg.TelegramChatID, nil),
		}
	}
	phase3Exec.Jobs = eng

	runtime = &workerRuntime{
		cfg:      cfg,
		store:    st,
		manager:  manager,
		guard:    guard,
		admin:    adminClient,
		lab:      labRuntime,
		vault:    vaultSvc,
		redactor: redactor,
	}
	if err := runLabMaintenanceOnce(ctx, st, labRuntime.Manager); err != nil {
		logger.Warn("startup lab reconcile failed", "error", err)
	}
	if _, err := servicesManager.Reconcile(ctx, time.Now()); err != nil {
		logger.Warn("startup service reconcile failed", "error", err)
	}
	if err := runOrphanReconcileOnce(ctx, st, v2Wiring.Runtimes, logger); err != nil {
		logger.Warn("startup orphan reconcile failed", "error", err)
	}
	if err := eng.ReconcileResearch(ctx); err != nil {
		logger.Warn("startup research reconcile failed", "error", err)
	}
	if rep, serr := eng.SweepOrphanPersistence(ctx, ""); serr != nil {
		logger.Warn("startup orphan persistence sweep failed", "error", serr)
	} else if rep.ActionsDrained > 0 || rep.ItemsRepaired > 0 || rep.ItemsEscalated > 0 {
		logger.Info("startup orphan persistence sweep", "runs", rep.RunsProcessed, "actions_drained", rep.ActionsDrained, "items_repaired", rep.ItemsRepaired, "items_escalated", rep.ItemsEscalated)
	}
	logger.Info("rtguard ready", "admin_url", guard.AdminURL, "container_id", guard.ContainerID)
	if netErr == nil && netAdminClient != nil {
		logger.Info("rtnet ready", "admin_url", netEndpoint.AdminURL, "container_id", netEndpoint.ContainerID)
	} else {
		logger.Warn("rtnet degraded; only gateway-mode tools are affected")
	}
	logger.Info("rtw ready", "worker_id", cfg.WorkerID)

	schedCtx, cancelSched := context.WithCancel(ctx)
	defer cancelSched()
	schedDone := make(chan struct{})
	if cfg.CVEWatchTickInterval > 0 {
		go func() {
			defer close(schedDone)
			eng.RunCVEWatchScheduler(schedCtx, cfg.CVEWatchTickInterval, logger)
		}()
	} else {
		close(schedDone)
	}
	curatorSchedDone := make(chan struct{})
	if cfg.CuratorTickInterval > 0 {
		go func() {
			defer close(curatorSchedDone)
			eng.RunCuratorScheduler(schedCtx, cfg.CuratorTickInterval, logger)
		}()
	} else {
		close(curatorSchedDone)
	}
	// The distiller backlog shares the curator tick. There is no separate env:
	// when the curator tick is disabled, auto-compile still runs only after a
	// successful curator pass (hook) and through manual/batch enqueues.
	distillSchedDone := make(chan struct{})
	if cfg.CuratorTickInterval > 0 {
		go func() {
			defer close(distillSchedDone)
			eng.RunDistillScheduler(schedCtx, cfg.CuratorTickInterval, logger)
		}()
	} else {
		close(distillSchedDone)
	}
	// CVE auto research/verification shares the curator tick too; no new env.
	cveAutoSchedDone := make(chan struct{})
	if cfg.CuratorTickInterval > 0 {
		go func() {
			defer close(cveAutoSchedDone)
			eng.RunCVEResearchScheduler(schedCtx, cfg.CuratorTickInterval, logger)
		}()
	} else {
		close(cveAutoSchedDone)
	}
	labSchedDone := make(chan struct{})
	if cfg.LabReconcileInterval > 0 && labRuntime != nil {
		go func() {
			defer close(labSchedDone)
			runLabMaintenanceScheduler(schedCtx, cfg.LabReconcileInterval, logger, st, labRuntime.Manager)
		}()
	} else {
		close(labSchedDone)
	}
	servicesSchedDone := make(chan struct{})
	if cfg.LabReconcileInterval > 0 {
		go func() {
			defer close(servicesSchedDone)
			ticker := time.NewTicker(cfg.LabReconcileInterval)
			defer ticker.Stop()
			for {
				select {
				case <-schedCtx.Done():
					return
				case <-ticker.C:
					if _, err := servicesManager.Reconcile(schedCtx, time.Now()); err != nil && schedCtx.Err() == nil {
						logger.Warn("service reconcile pass failed", "error", err)
					}
				}
			}
		}()
	} else {
		close(servicesSchedDone)
	}
	reconcileDone := make(chan struct{})
	if cfg.ReconcileInterval > 0 {
		go func() {
			defer close(reconcileDone)
			runOrphanReconcileScheduler(schedCtx, cfg.ReconcileInterval, logger, st, v2Wiring.Runtimes)
		}()
	} else {
		close(reconcileDone)
	}
	researchReconcileDone := make(chan struct{})
	if cfg.ReconcileInterval > 0 {
		go func() {
			defer close(researchReconcileDone)
			eng.RunResearchReconcileScheduler(schedCtx, cfg.ReconcileInterval, logger)
		}()
	} else {
		close(researchReconcileDone)
	}
	retentionSchedDone := make(chan struct{})
	if cfg.RetentionTickInterval > 0 {
		go func() {
			defer close(retentionSchedDone)
			eng.RunRetentionScheduler(schedCtx, cfg.RetentionTickInterval, logger)
		}()
	} else {
		close(retentionSchedDone)
	}
	integritySchedDone := make(chan struct{})
	if cfg.IntegrityTickInterval > 0 {
		go func() {
			defer close(integritySchedDone)
			eng.RunIntegrityScheduler(schedCtx, cfg.IntegrityTickInterval, logger)
		}()
	} else {
		close(integritySchedDone)
	}
	patchRefreshDone := make(chan struct{})
	if cfg.CuratorTickInterval > 0 && patchCurator != nil && len(patchCurator.PackDirs) > 0 {
		go func() {
			defer close(patchRefreshDone)
			eng.RunResearchPatchRefreshScheduler(schedCtx, cfg.CuratorTickInterval, logger)
		}()
	} else {
		close(patchRefreshDone)
	}

	// The worker loop owns all job execution, including notify_finding. When
	// ctx is cancelled on stop/shutdown, in-flight notification HTTP requests
	// and retry waits observe cancellation; the loop exits and releases the
	// lease path cleanly. No separate notifier goroutine is started.
	loop := newWorkerLoop(eng, logger, cfg)
	loopStarted := make(chan struct{})
	var loopStartOnce sync.Once
	loop.OnStart = func() {
		loopStartOnce.Do(func() { close(loopStarted) })
	}
	heartbeat := ops.NewWorkerHeartbeat(cfg.ReadyPath, cfg.WorkerID, buildinfo.Current().Version)
	heartbeatCtx, cancelHeartbeat := context.WithCancel(ctx)
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		if err := heartbeat.Run(heartbeatCtx, loopStarted); err != nil && ctx.Err() == nil {
			logger.Warn("worker readiness heartbeat stopped", "error", err)
		}
	}()
	loopErr := make(chan error, 1)
	go func() {
		loopErr <- loop.Run(ctx)
	}()
	var runErr error
	received := false
	select {
	case runErr = <-loopErr:
		received = true
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		logger.Info("rtw stopping", "worker_id", cfg.WorkerID)
	}
	if !received {
		runErr = <-loopErr
	}
	// Stop heartbeating as soon as the worker loop has stopped and wait for
	// the final atomic removal so a stale ready file is never left behind.
	cancelHeartbeat()
	<-heartbeatDone
	cancelSched()
	<-schedDone
	<-curatorSchedDone
	<-distillSchedDone
	<-cveAutoSchedDone
	<-labSchedDone
	<-servicesSchedDone
	<-reconcileDone
	<-researchReconcileDone
	<-retentionSchedDone
	<-integritySchedDone
	<-patchRefreshDone
	if labRuntime != nil {
		if cleanupErr := cleanupLabServicesOnShutdown(ctx, labRuntime.Manager); cleanupErr != nil {
			logger.Warn("shutdown lab cleanup failed", "error", cleanupErr)
		}
	}
	if runErr != nil {
		logger.Error("worker loop stopped", "error", runErr)
		return runErr
	}
	return nil
}

// captureModeResolver derives the per-call capture mode from the global
// PWNIX_TRACE_CAPTURE gate (off|metadata|full), the engagement trace_capture_mode
// override, and the TraceSampleRate probability using math/rand/v2 per
// process. The global mode acts as a ceiling and default-off kill switch: both
// global and engagement modes must be non-off, so the default configuration
// captures nothing. Sampling is skipped for rate 1.0 (tests) and skipped when
// either mode is off.
func captureModeResolver(st *store.Store, global domain.TraceCaptureMode, sampleRate float64, sample func() float64) func(context.Context, string) domain.TraceCaptureMode {
	globalMode := global.Effective()
	if !globalMode.Valid() || globalMode == domain.TraceCaptureOff || st == nil || sampleRate <= 0 {
		return func(context.Context, string) domain.TraceCaptureMode { return domain.TraceCaptureOff }
	}
	if sampleRate > 1 {
		sampleRate = 1
	}
	if sample == nil {
		sample = mathrand.Float64
	}
	return func(ctx context.Context, engagementID string) domain.TraceCaptureMode {
		if ctx == nil || ctx.Err() != nil {
			return domain.TraceCaptureOff
		}
		eng, err := st.GetEngagement(ctx, engagementID)
		if err != nil || eng == nil {
			return domain.TraceCaptureOff
		}
		engMode := eng.TraceCaptureMode.Effective()
		if !engMode.Valid() || engMode == domain.TraceCaptureOff {
			return domain.TraceCaptureOff
		}
		mode := engMode
		if globalMode == domain.TraceCaptureMetadata {
			mode = domain.TraceCaptureMetadata
		}
		if sampleRate < 1 && sample() >= sampleRate {
			return domain.TraceCaptureOff
		}
		return mode
	}
}

// assistantCaptureModeResolver applies the same PWNIX_TRACE_CAPTURE_MODE ceiling
// and sample rate as captureModeResolver to the global
// assistant_trace_capture_mode setting (the assistant has no engagement).
func assistantCaptureModeResolver(st *store.Store, global domain.TraceCaptureMode, sampleRate float64, sample func() float64) func(context.Context) domain.TraceCaptureMode {
	globalMode := global.Effective()
	if !globalMode.Valid() || globalMode == domain.TraceCaptureOff || st == nil || sampleRate <= 0 {
		return func(context.Context) domain.TraceCaptureMode { return domain.TraceCaptureOff }
	}
	if sample == nil {
		sample = mathrand.Float64
	}
	return func(ctx context.Context) domain.TraceCaptureMode {
		if ctx == nil || ctx.Err() != nil {
			return domain.TraceCaptureOff
		}
		mode, err := st.TraceCaptureModeSetting(ctx, domain.AssistantTraceCaptureModeSetting)
		if err != nil || mode == domain.TraceCaptureOff {
			return domain.TraceCaptureOff
		}
		if globalMode == domain.TraceCaptureMetadata {
			mode = domain.TraceCaptureMetadata
		}
		if sampleRate < 1 && sample() >= sampleRate {
			return domain.TraceCaptureOff
		}
		return mode
	}
}

// seedCaptureRedactor registers exact provider keys, extra header values and
// vault credential secrets known at startup into the shared in-memory
// redactor. Values are decrypted in memory only and never logged or persisted.
// Errors are ignored: capture remains fail-closed on redaction failure.
func seedCaptureRedactor(ctx context.Context, st *store.Store, sealer *secrets.Sealer, redactor *vault.Redactor) {
	if st == nil || sealer == nil || redactor == nil {
		return
	}
	if profiles, err := st.ListProviderProfiles(ctx); err == nil {
		for _, p := range profiles {
			if len(p.APIKeyEncrypted) > 0 {
				if plain, err := sealer.Open(p.APIKeyEncrypted); err == nil {
					redactor.AddSecretBytes(plain)
				}
			}
			if len(p.ExtraHeadersEncrypted) > 0 {
				if plain, err := sealer.Open(p.ExtraHeadersEncrypted); err == nil {
					var headers map[string]string
					if json.Unmarshal(plain, &headers) == nil {
						for _, value := range headers {
							redactor.AddSecret(value)
						}
					} else {
						redactor.AddSecretBytes(plain)
					}
				}
			}
		}
	}
	if engagements, err := st.ListEngagements(ctx); err == nil {
		for _, e := range engagements {
			creds, err := st.ListCredentialsByEngagement(ctx, e.ID)
			if err != nil {
				continue
			}
			for _, c := range creds {
				if len(c.SecretEncrypted) == 0 {
					continue
				}
				if plain, err := sealer.Open(c.SecretEncrypted); err == nil {
					redactor.AddSecretBytes(plain)
				}
			}
		}
	}
}

// distillProbeTools returns the sandbox tool catalog allowed in distiller
// attack ideas. It is a snapshot read of the embedded manifest list.
func distillProbeTools() []string {
	manifests := toolcatalog.List()
	out := make([]string, 0, len(manifests))
	for _, m := range manifests {
		if m.Name == "gated_bash" {
			// Disabled-by-default gated tool: never advertise as a probe tool.
			continue
		}
		out = append(out, m.Name)
	}
	return out
}

// distillTechniques loads the bounded local ATT&CK catalog from kb_ttps.
func distillTechniques(st *store.Store) func(context.Context) ([]agents.DistillerTechnique, error) {
	return func(ctx context.Context) ([]agents.DistillerTechnique, error) {
		ids, err := st.KBTTPTechniqueIDs(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]agents.DistillerTechnique, 0, len(ids))
		for _, id := range ids {
			out = append(out, agents.DistillerTechnique{ID: id})
		}
		return out, nil
	}
}

// buildCuratorPipeline assembles the production curator pipeline wired to the
// shared store, intel service/safe HTTP client, artifact store, agent set,
// KB service and sealer. Model routing and provider credentials are resolved
// from curator_settings.model_routing_json + active provider profiles at run
// time (decrypted in memory only via the sealer; never persisted/logged).
func buildCuratorPipeline(
	st *store.Store,
	sealer *secrets.Sealer,
	artStore *artifacts.Store,
	intelSvc *intel.Service,
	intelClient *intel.Client,
	agentSet *agents.Set,
	kbSvc *kb.Service,
) *curator.Pipeline {
	return &curator.Pipeline{
		Store:     st,
		Intel:     intelSvc,
		Artifacts: artStore,
		Agents:    agentSet,
		KB:        kbSvc,
		HTTP:      intelClient,
		Sealer:    sealer,
		Now:       time.Now,
	}
}

// rtnetAdminURLForManager returns the configured or deterministic default
// rtnet admin URL without provisioning the rtnet container.
func rtnetAdminURLForManager(m *sandbox.Manager) string {
	if m != nil {
		if custom := strings.TrimSpace(m.RTNetAdminURL); custom != "" {
			return strings.TrimRight(custom, "/")
		}
		if m.RTNetAdminPort > 0 {
			return fmt.Sprintf("http://dind:%d", m.RTNetAdminPort)
		}
	}
	return fmt.Sprintf("http://dind:%d", sandbox.DefaultRTNetAdminPort)
}

// buildToolExecutor assembles the tool execution pipeline with the canonical
// rtguard/rtnet admin clients and persist store wired for gateway mode.
func buildToolExecutor(
	st *store.Store,
	artStore *artifacts.Store,
	manager *sandbox.Manager,
	guard *rtguard.AdminClient,
	netClient *rtnet.AdminClient,
	proxySecret func(engagementID string) string,
	netAdminToken string,
) *toolexec.Executor {
	return &toolexec.Executor{
		Store:      st,
		Artifacts:  artStore,
		Sandbox:    manager,
		Guard:      guard,
		NetGuard:   netClient,
		NetAudit:   netClient,
		AuditStore: st,
		L3: &toolexec.L3Gateway{
			Store:   st,
			Sandbox: manager,
			Client:  netClient,
			Rates:   toolexec.StoreRateResolver{Store: st},
			Now:     time.Now,
			Events:  st,
		},
		Resolver:        net.DefaultResolver,
		Now:             time.Now,
		ProxySecret:     proxySecret,
		RTNetAdminToken: netAdminToken,
		// Production M6 wires no credential resolver: credential-requiring
		// tools fail closed with credential_unavailable before sandbox
		// execution until V2 U1 vault integration supplies the resolver.
		CredentialResolver: nil,
		// Curated datasets are staged read-only from pwnix-data:local via the
		// validated catalog reader (Task 8).
		DataStager: datatools.Stager{Reader: manager},
	}
}

// configureArgvGateExecutor builds the closed argvgate registry from the
// compiled built-in rule pack using the operator's validated rule-name
// selection (PWNIX_ARGVGATE_ENABLED_RULES). Empty selection keeps the compiled
// default (curl + openssl). Selection cannot add commands/validators or bypass
// engagement policy default-deny.
func configureArgvGateExecutor(ex *toolexec.Executor, cfg config.Config) error {
	if ex == nil {
		return errors.New("rtw: tool executor is not configured")
	}
	reg, err := argvgate.NewRegistryFromEnabledRules(cfg.ArgvGateEnabledRules)
	if err != nil {
		return fmt.Errorf("rtw: build argvgate rule pack: %w", err)
	}
	ex.ArgvGateRegistry = reg
	return nil
}

// configureCredentialExecutor wires the U2 vault-backed credential injector
// into the M6 tool executor. Missing store/vault leaves the injector nil so
// credential-requiring tools keep failing closed.
func configureCredentialExecutor(ex *toolexec.Executor, vaultSvc *vault.Service, redactor *vault.Redactor) {
	if ex == nil {
		return
	}
	if redactor != nil {
		ex.Redactor = redactor
	}
	if vaultSvc == nil || ex.Store == nil {
		return
	}
	ex.Vault = vaultSvc
	ex.CredInjector = &credinject.Injector{Store: ex.Store, Vault: vaultSvc, Now: time.Now}
}

// buildPayloadLookupService wires the local payload_lookup service over the
// sandbox manager's allowlisted data reader (no network, no sandbox execution).
func buildPayloadLookupService(manager *sandbox.Manager) *datatools.Service {
	return datatools.NewService(manager)
}

// buildCloudBroker constructs the cloud credential broker. When a U1 vault
// service is supplied it returns the vault-backed broker; otherwise the legacy
// M7 sealed-table broker compatibility path is retained for existing callers.
// Construction performs no dind or network calls.
func buildCloudBroker(st *store.Store, sealer *secrets.Sealer, allowInsecureLabEndpoints bool, vaults ...*vault.Service) *cloudbroker.Broker {
	var broker *cloudbroker.Broker
	if len(vaults) > 0 && vaults[0] != nil {
		broker = cloudbroker.NewVaultBroker(st, vaults[0], vaults[0].Redactor)
	} else {
		broker = cloudbroker.NewBroker(st, sealer)
	}
	broker.AllowInsecureLabEndpoints = allowInsecureLabEndpoints
	return broker
}

// configureCloudExecutor wires cloud broker, cloud runner, and fail-closed
// cloud settings reader into the tool executor. Cloud images remain lazy and
// no dind call is made here.
func configureCloudExecutor(
	ex *toolexec.Executor,
	broker toolexec.CloudBroker,
	runner toolexec.CloudRunner,
	settings toolexec.CloudSettingsReader,
) {
	if ex == nil {
		return
	}
	ex.CloudBroker = broker
	ex.CloudRunner = runner
	ex.CloudSettings = settings
}

// configureCloudV2Executor wires the shared V2 cap tracker and cloud findings
// hook into the production tool executor after buildV2Wiring initializes them.
func configureCloudV2Executor(ex *toolexec.Executor, caps *policy.CapTracker, findings toolexec.CloudFindingsRecorder) {
	if ex == nil {
		return
	}
	ex.Caps = caps
	ex.CloudFindings = findings
}

// v2Wiring groups the V2 U1 runtime, cleanup and verification services shared
// by the rtw worker engine and periodic orphan reconciler.
type v2Wiring struct {
	Vault        *vault.Service
	Redactor     *vault.Redactor
	Approvals    *approval.Service
	Verify       *verify.Service
	Caps         *policy.CapTracker
	Notify       *notify.Service
	Chains       *verify.ChainService
	Runtimes     map[string]runtimepkg.RuntimeProvider
	Cleanup      *engine.CleanupOrchestrator
	CloudRuntime *cloudpkg.Runtime
}

// newRTNetAdminClient builds the single rtnet AdminClient for a validated
// EnsureNet endpoint and fails closed unless bearer-authenticated
// GET /admin/health succeeds. It never falls back to an unauthenticated
// /health path or a second admin client type.
func newRTNetAdminClient(ctx context.Context, endpoint sandbox.GuardEndpoint, token string, httpClient *http.Client) (*rtnet.AdminClient, error) {
	baseURL := strings.TrimSpace(endpoint.AdminURL)
	if baseURL == "" {
		return nil, errors.New("rtw: rtnet admin endpoint is not configured")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("rtw: rtnet admin token is required")
	}
	client := rtnet.NewAdminClient(baseURL, token, httpClient)
	if err := client.Health(ctx); err != nil {
		return nil, fmt.Errorf("rtw: verify rtnet admin health: %w", err)
	}
	return client, nil
}

// buildV2Wiring constructs the V2 U1 services/runtimes passed into the worker
// engine. Construction performs no dind or network calls. QEMURuntime expects
// matching base qcow2 images in cfg.QEMUImageDir (rtw-visible ImageDir/<ref>)
// AND in the dind named DataVolume cfg.QEMUDataVolume (/data/<ref>); see
// compose.yaml for the operator provisioning contract. QEMU Reset requires a
// prior Snapshot and a stopped/quiesced runner (Task 6 contract).
func buildV2Wiring(st *store.Store, dindClient *dind.Client, vaultSvc *vault.Service, redactor *vault.Redactor, cfg config.Config) (*v2Wiring, error) {
	if st == nil {
		return nil, errors.New("rtw: store is not configured")
	}
	if dindClient == nil {
		return nil, errors.New("rtw: dind client is not configured")
	}
	if vaultSvc == nil {
		return nil, errors.New("rtw: vault service is not configured")
	}
	if vaultSvc.Store == nil {
		return nil, errors.New("rtw: vault store is not configured")
	}
	if vaultSvc.Sealer == nil {
		return nil, errors.New("rtw: vault sealer is not configured")
	}
	if vaultSvc.Redactor == nil && redactor != nil {
		vaultSvc.Redactor = redactor
	}
	now := time.Now
	approvals := &approval.Service{Store: st, Now: now, Sanitizer: st.SanitizeText}
	verifySvc := &verify.Service{Store: st, Now: now, MinLabReplays: cfg.MinLabReplays, AllowTargetVerification: cfg.AllowTargetVerification}
	capTracker := &policy.CapTracker{Store: st, Now: now}
	telegramAPIBase := strings.TrimSpace(cfg.TelegramAPIBase)
	if telegramAPIBase == "" {
		telegramAPIBase = notify.DefaultTelegramBaseURL
	}
	notifySvc := &notify.Service{
		Store: st, Sealer: vaultSvc.Sealer, Redactor: redactor,
		HTTP:            &http.Client{Timeout: config.DefaultNotifyHTTPTimeout},
		Now:             now,
		TelegramBaseURL: telegramAPIBase,
		PublicBaseURL:   strings.TrimSpace(cfg.PublicBaseURL),
	}
	chainSvc := &verify.ChainService{
		Store: st, Now: now, Approvals: approvals, Findings: verifySvc, Redactor: redactor,
	}
	dindRuntime := &runtimepkg.DindRuntime{
		Engine:   dindClient,
		Vault:    vaultSvc,
		Redactor: redactor,
		Now:      now,
	}
	imageDir := strings.TrimSpace(cfg.QEMUImageDir)
	if imageDir == "" {
		imageDir = filepath.Join(cfg.DataDir, "vm-images")
	}
	runnerImage := strings.TrimSpace(cfg.QEMURunnerImage)
	if runnerImage == "" {
		runnerImage = config.DefaultQEMURunnerImage
	}
	dataVolume := strings.TrimSpace(cfg.QEMUDataVolume)
	if dataVolume == "" {
		dataVolume = config.DefaultQEMUDataVolume
	}
	qemuRuntime := &runtimepkg.QEMURuntime{
		Engine:      dindClient,
		ImageDir:    imageDir,
		RunnerImage: runnerImage,
		DataVolume:  dataVolume,
		Now:         now,
	}
	runtimes := map[string]runtimepkg.RuntimeProvider{
		runtimepkg.ProviderDind: dindRuntime,
		runtimepkg.ProviderQEMU: qemuRuntime,
	}
	// The cleanup orchestrator's built-in default session executor executes
	// domain.CleanupKindSession actions against Runtimes[provider] and
	// force-cleans the container/VM; no duplicate executor is registered.
	cleanup := &engine.CleanupOrchestrator{
		Store:    st,
		Runtimes: runtimes,
		Now:      now,
	}
	return &v2Wiring{
		Vault:     vaultSvc,
		Redactor:  redactor,
		Approvals: approvals,
		Verify:    verifySvc,
		Caps:      capTracker,
		Notify:    notifySvc,
		Chains:    chainSvc,
		Runtimes:  runtimes,
		Cleanup:   cleanup,
	}, nil
}

// newWorkerEngine constructs the rtw worker engine with the V2 U1 scheduler,
// session TTL, runtimes, cleanup, vault, approvals, caps, redactor and verify
// wiring applied to ec.
// newWorkerLoop builds the rtw worker loop and binds its graceful-drain
// timeout to config (PWNIX_SHUTDOWN_TIMEOUT, default 45s). Compose sets rtw's
// stop_grace_period above this so the drain completes before SIGKILL.
func newWorkerLoop(eng *engine.Engine, logger *slog.Logger, cfg config.Config) *engine.WorkerLoop {
	loop := engine.NewWorkerLoop(eng, logger)
	loop.ShutdownTimeout = cfg.ShutdownTimeout
	loop.MaxConcurrentJobs = cfg.MaxConcurrentRuns
	return loop
}

func newWorkerEngine(cfg config.Config, ec engine.Config, wiring *v2Wiring) *engine.Engine {
	ec.MaxConcurrentNodes = cfg.MaxConcurrentNodes
	ec.SessionTTL = cfg.SessionTTL
	if ec.Queue == nil && ec.Store != nil {
		ec.Queue = queue.NewSQLite(ec.Store.DB())
	}
	if wiring != nil {
		ec.Runtimes = wiring.Runtimes
		if wiring.CloudRuntime != nil {
			runtimes := make(map[string]runtimepkg.RuntimeProvider, len(wiring.Runtimes)+1)
			for k, v := range wiring.Runtimes {
				runtimes[k] = v
			}
			runtimes[string(domain.SessionProviderCloud)] = wiring.CloudRuntime
			ec.Runtimes = runtimes
		}
		ec.Cleanup = wiring.Cleanup
		ec.Caps = wiring.Caps
		ec.Approvals = wiring.Approvals
		ec.Vault = wiring.Vault
		ec.Redactor = wiring.Redactor
		ec.Verify = wiring.Verify
		ec.Notifier = wiring.Notify
		ec.Chains = wiring.Chains
		ec.ChainService = wiring.Chains
	}
	eng := engine.New(ec)
	if wiring != nil && eng != nil {
		// Wire the shared finding/chain event hooks after the engine exists so
		// notify_finding jobs are enqueued on the shared SQLite queue with the
		// documented per-finding/per-chain dedupe keys. Enqueue is best-effort
		// and failures never fail findings, chains or runs.
		if wiring.Verify != nil && wiring.Verify.OnFindingEvent == nil {
			wiring.Verify.OnFindingEvent = func(ctx context.Context, finding domain.Finding, eventKind string) {
				enqueueFindingNotification(eng, ctx, finding, eventKind)
			}
		}
		if wiring.Chains != nil && wiring.Chains.OnChainEvent == nil {
			wiring.Chains.OnChainEvent = func(ctx context.Context, chain domain.FindingChain, eventKind string) {
				enqueueChainNotification(eng, ctx, chain, eventKind)
			}
		}
		if wiring.Chains != nil && wiring.Chains.Store != nil {
			if err := registerChainAnalysis(eng, wiring); err != nil {
				// Registration failure is logged and leaves the engine
				// without chain_analysis rather than breaking unrelated jobs.
				slog.Default().Error("rtw: register chain analysis handler failed", "error", err)
			}
		}
	}
	return eng
}

// enqueueFindingNotification enqueues the notify_finding job for finding
// new_finding/finding_verified events with dedupe finding:<id>:<eventKind>.
func enqueueFindingNotification(eng *engine.Engine, ctx context.Context, finding domain.Finding, eventKind string) {
	if eng == nil {
		return
	}
	switch eventKind {
	case domain.NotificationEventNewFinding, domain.NotificationEventFindingVerified:
	default:
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, _ = eng.EnqueueNotificationBestEffort(ctx, engine.NotifyFindingPayload{
		FindingID:    finding.ID,
		EventKind:    eventKind,
		EngagementID: finding.EngagementID,
		RunID:        finding.RunID,
		Severity:     string(finding.Severity),
		DedupeKey:    "finding:" + finding.ID + ":" + eventKind,
	})
}

// enqueueChainNotification enqueues the notify_finding job for chain
// chain_created/chain_upgraded events with dedupe
// chain:<id>:<eventKind>:<severity>. Non-escalating chain_verified callbacks
// are audit-only and intentionally not enqueued.
func enqueueChainNotification(eng *engine.Engine, ctx context.Context, chain domain.FindingChain, eventKind string) {
	if eng == nil {
		return
	}
	switch eventKind {
	case domain.NotificationEventChainCreated, domain.NotificationEventChainUpgraded:
	default:
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, _ = eng.EnqueueNotificationBestEffort(ctx, engine.NotifyFindingPayload{
		ChainID:      chain.ID,
		EventKind:    eventKind,
		EngagementID: chain.EngagementID,
		RunID:        chain.RunID,
		Severity:     string(chain.ChainSeverity),
		DedupeKey:    "chain:" + chain.ID + ":" + eventKind + ":" + string(chain.ChainSeverity),
	})
}

// registerChainAnalysis registers the deterministic graph-aware chain_analysis
// experiment handler on the engine's shared U2 ExperimentNodeDispatcher. It
// reuses the same dispatcher as atomic/differential/oast/replica/generic (no
// second dispatcher) and fails closed on duplicate/invalid registration.
func registerChainAnalysis(eng *engine.Engine, wiring *v2Wiring) error {
	if eng == nil {
		return errors.New("rtw: chain analysis engine is not configured")
	}
	if wiring == nil || wiring.Chains == nil || wiring.Chains.Store == nil {
		return errors.New("rtw: chain analysis chain service is not configured")
	}
	return eng.RegisterExperimentKind(engine.ExperimentKindChainAnalysis, &engine.ChainAnalysisHandler{
		Store: eng.Store, Chains: wiring.Chains, Now: eng.Now, Caps: eng.Caps,
	})
}

// runOrphanReconcileOnce performs one startup/periodic orphan reconciliation
// pass over active engagements using the configured runtime providers.
func runOrphanReconcileOnce(ctx context.Context, st *store.Store, runtimes map[string]runtimepkg.RuntimeProvider, logger *slog.Logger) error {
	return engine.ReconcileOrphans(ctx, st, runtimes, logger, time.Now().UTC())
}

// runOrphanReconcileScheduler ticks ReconcileOrphans until ctx is cancelled.
// Interval <= 0 disables periodic scheduling.
func runOrphanReconcileScheduler(ctx context.Context, interval time.Duration, logger *slog.Logger, st *store.Store, runtimes map[string]runtimepkg.RuntimeProvider) {
	if interval <= 0 {
		return
	}
	if logger == nil {
		logger = slog.Default()
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			if err := runOrphanReconcileOnce(ctx, st, runtimes, logger); err != nil && ctx.Err() == nil {
				logger.Warn("orphan reconcile pass failed", "error", err)
			}
		}
	}
}

func researchImageEnv(cfg config.Config) func(string) string {
	return func(key string) string {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
		switch key {
		case "PWNIX_BUILD_IMAGE_C", "PWNIX_REPLICA_IMAGE_C":
			return strings.TrimSpace(cfg.BuildImageC)
		case "PWNIX_BUILD_IMAGE_GO", "PWNIX_REPLICA_IMAGE_GO":
			return strings.TrimSpace(cfg.BuildImageGO)
		case "PWNIX_BUILD_IMAGE_PY", "PWNIX_REPLICA_IMAGE_PY":
			return strings.TrimSpace(cfg.BuildImagePY)
		case "PWNIX_SEMGREP_IMAGE":
			return strings.TrimSpace(os.Getenv("PWNIX_SEMGREP_IMAGE"))
		case "PWNIX_CODEQL_IMAGE":
			return strings.TrimSpace(os.Getenv("PWNIX_CODEQL_IMAGE"))
		}
		return ""
	}
}

// gitCLICloner is the rtw GitCloner for authorized allowlisted repositories.
// It never uses a shell, disables hooks/file protocols/prompts, bounds the
// checkout bytes and removes the temporary checkout after reading regular
// files (skipping .git and symlinks).
type gitCLICloner struct{}

func (g *gitCLICloner) Clone(ctx context.Context, req research.CloneRequest) (research.CloneResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	repoURL := strings.TrimSpace(req.RepoURL)
	if !strings.HasPrefix(strings.ToLower(repoURL), "https://") || strings.ContainsAny(repoURL, " \t\r\n\x00") {
		return research.CloneResult{}, errors.New("research: git clone requires an https repository URL")
	}
	ref := strings.TrimSpace(req.Ref)
	if strings.HasPrefix(ref, "-") || strings.Contains(ref, "..") || strings.ContainsAny(ref, " \t\r\n\x00") {
		return research.CloneResult{}, errors.New("research: invalid git ref")
	}
	maxBytes := req.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 128 << 20
	}
	dir, err := os.MkdirTemp("", "pwnix-research-git-*")
	if err != nil {
		return research.CloneResult{}, errors.New("research: git clone workspace unavailable")
	}
	_ = os.Chmod(dir, 0o700)
	defer os.RemoveAll(dir)
	baseEnv := append([]string{}, os.Environ()...)
	baseEnv = append(baseEnv,
		"HOME="+dir, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_ASKPASS=/bin/false",
		"GIT_LFS_SKIP_SMUDGE=1",
	)
	args := []string{
		"-c", "protocol.file.allow=never",
		"-c", "core.symlinks=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "advice.detachedHead=false",
		"clone", "--depth=1", "--no-tags", "--single-branch",
	}
	if ref != "" {
		args = append(args, "--branch", ref)
	}
	args = append(args, repoURL, dir)
	clone := exec.CommandContext(ctx, "git", args...)
	clone.Env = baseEnv
	if err := clone.Run(); err != nil {
		return research.CloneResult{}, errors.New("research: git clone failed")
	}
	rev := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "HEAD")
	rev.Env = baseEnv
	commitBytes, err := rev.Output()
	if err != nil {
		return research.CloneResult{}, errors.New("research: git rev-parse failed")
	}
	commit := strings.TrimSpace(string(commitBytes))
	if commit != "" {
		for _, r := range commit {
			if r == 0 || r == 0x7f || r < 0x20 {
				return research.CloneResult{}, errors.New("research: invalid git commit")
			}
		}
	}
	files := []research.CloneFile{}
	var total int64
	rootPrefix := filepath.Clean(dir) + string(filepath.Separator)
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		name := d.Name()
		if name == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > maxBytes || total+info.Size() > maxBytes {
			return errors.New("research: git checkout exceeds size limit")
		}
		rel := strings.TrimPrefix(p, rootPrefix)
		rel = filepath.ToSlash(rel)
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		total += int64(len(data))
		if total > maxBytes {
			return errors.New("research: git checkout exceeds size limit")
		}
		if len(files) >= 20000 {
			return errors.New("research: git checkout exceeds file count limit")
		}
		files = append(files, research.CloneFile{Path: rel, Content: data})
		return nil
	})
	if err != nil {
		return research.CloneResult{}, errors.New("research: git checkout bounded read failed")
	}
	return research.CloneResult{RefCommit: commit, Files: files}, nil
}

type researchManagerEgress struct {
	manager     *sandbox.Manager
	proxySecret func(string) string
}

func (e *researchManagerEgress) EnsureEgress(ctx context.Context, engagementID string) (research.ProxyEndpoint, error) {
	if e == nil || e.manager == nil {
		return research.ProxyEndpoint{}, errors.New("research: egress manager is not configured")
	}
	secret := ""
	if e.proxySecret != nil {
		secret = strings.TrimSpace(e.proxySecret(engagementID))
	}
	if secret == "" {
		return research.ProxyEndpoint{}, errors.New("research: engagement egress secret unavailable")
	}
	info, err := e.manager.EnsureResearchNetwork(ctx, engagementID, secret)
	if err != nil {
		return research.ProxyEndpoint{}, err
	}
	return research.ProxyEndpoint{
		ProxyURL: info.ProxyURL, NetworkMode: "proxy",
	}, nil
}

// researchDifferentialRouter builds one guarded differential client per
// engagement on demand using stored scope rules and rate-limit settings.
type researchDifferentialRouter struct {
	Store       *store.Store
	Manager     *sandbox.Manager
	ProxySecret func(string) string
	Redactor    *vault.Redactor
	Now         func() time.Time

	mu      sync.Mutex
	clients map[string]*research.GuardedDifferentialClient
}

func (r *researchDifferentialRouter) clientFor(ctx context.Context, engagementID string) (*research.GuardedDifferentialClient, error) {
	if r == nil || r.Store == nil {
		return nil, errors.New("research: differential router store is not configured")
	}
	engagementID = strings.TrimSpace(engagementID)
	if engagementID == "" {
		return nil, research.ErrScopeDenied
	}
	r.mu.Lock()
	if c := r.clients[engagementID]; c != nil {
		r.mu.Unlock()
		return c, nil
	}
	r.mu.Unlock()
	rules, err := r.Store.ListScopeRules(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	matcher, err := scope.Compile(rules)
	if err != nil {
		return nil, err
	}
	settings, err := r.Store.GetRateLimitSettings(ctx)
	if err != nil {
		return nil, err
	}
	domainRules, err := r.Store.ListRateLimitRules(ctx)
	if err != nil {
		return nil, err
	}
	rlSettings := ratelimit.Settings{
		DefaultRequestsPerMinute:          settings.DefaultRequestsPerMinute,
		DefaultBurst:                      settings.DefaultBurst,
		DefaultMaxConcurrent:              settings.DefaultMaxConcurrent,
		DefaultDNSQueriesPerMinute:        settings.DefaultDNSQueriesPerMinute,
		DefaultMaxRequestsPerRunPerDomain: settings.DefaultMaxRequestsPerRunPerDomain,
	}
	rlRules := make([]ratelimit.Rule, 0, len(domainRules))
	for _, rule := range domainRules {
		rlRules = append(rlRules, ratelimit.Rule{
			Pattern:                    rule.Pattern,
			RequestsPerMinute:          rule.RequestsPerMinute,
			Burst:                      rule.Burst,
			MaxConcurrent:              rule.MaxConcurrent,
			DNSQueriesPerMinute:        rule.DNSQueriesPerMinute,
			MaxRequestsPerRunPerDomain: rule.MaxRequestsPerRunPerDomain,
			Enabled:                    rule.Enabled,
		})
	}
	limiter := ratelimit.New(rlSettings, rlRules, r.Now)
	client, err := research.NewGuardedDifferentialClient(research.GuardedDifferentialClient{
		EngagementID: engagementID,
		Matcher:      matcher,
		Limiter:      limiter,
		Egress:       &researchManagerEgress{manager: r.Manager, proxySecret: r.ProxySecret},
		Redactor:     r.Redactor,
		Store:        r.Store,
		Now:          r.Now,
	})
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.clients == nil {
		r.clients = map[string]*research.GuardedDifferentialClient{}
	}
	if existing := r.clients[engagementID]; existing != nil {
		r.mu.Unlock()
		return existing, nil
	}
	r.clients[engagementID] = client
	r.mu.Unlock()
	return client, nil
}

func (r *researchDifferentialRouter) Do(ctx context.Context, req research.HTTPRequest) (research.HTTPResponse, error) {
	if r == nil || r.Store == nil {
		return research.HTTPResponse{}, errors.New("research: differential router store is not configured")
	}
	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		return research.HTTPResponse{}, research.ErrDifferentialRequestRejected
	}
	run, err := r.Store.GetRun(ctx, runID)
	if err != nil {
		return research.HTTPResponse{}, research.ErrDifferentialRequestRejected
	}
	client, err := r.clientFor(ctx, run.EngagementID)
	if err != nil {
		return research.HTTPResponse{}, err
	}
	return client.Do(ctx, req)
}

func buildResearchWorkerServices(
	cfg config.Config,
	st *store.Store,
	artStore *artifacts.Store,
	sealer *secrets.Sealer,
	redactor *vault.Redactor,
	vaultSvc *vault.Service,
	dindClient *dind.Client,
	manager *sandbox.Manager,
	wiring *v2Wiring,
	pocSvc *poc.Service,
	reportSvc *report.Service,
	proxySecret func(string) string,
) (*research.Services, *research.ResearchVerifier, *researchtools.Default, *curator.PatchCurator, error) {
	if st == nil || artStore == nil {
		return nil, nil, nil, nil, errors.New("rtw: research store/artifacts are not configured")
	}
	now := time.Now
	runner := &research.DindSandboxRunner{
		Engine:   dindClient,
		Provider: wiring.Runtimes[runtimepkg.ProviderDind],
		Vault:    vaultSvc, Redactor: redactor,
		AllowInternalMirror: cfg.ResearchSandboxNetwork == "internal-mirror",
		MirrorNetwork:       "pwnix-research-mirror",
	}
	availability := &research.ToolAvailability{
		Probe: runner.ProbeImage, Now: now, CacheTTL: research.DefaultToolAvailabilityTTL,
	}
	approvals := &research.ResearchApprovals{Store: st, Service: wiring.Approvals, Now: now}
	caps := &research.Caps{Tracker: wiring.Caps, Store: st, Now: now}
	allowlist, err := research.ParseRepoAllowlist(cfg.ResearchRepoAllowlist)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	limits := research.Limits{
		MaxArchiveBytes: cfg.ResearchMaxArchiveBytes, MaxExtractedBytes: cfg.ResearchMaxExtractedBytes,
		MaxFiles: cfg.ResearchMaxFiles, MaxFileBytes: cfg.ResearchMaxFileBytes,
		MaxPathLen: cfg.ResearchMaxPathLen, MaxLineRunes: cfg.ResearchMaxLineRunes,
		MaxCompressionRatio: cfg.ResearchMaxCompressionRatio,
	}
	getenv := researchImageEnv(cfg)
	ingest := &research.IngestService{
		Store: st, Artifacts: artStore, Redactor: redactor,
		Cloner: &gitCLICloner{}, Allowlist: allowlist, Limits: limits,
		UploadTmpDir: cfg.ResearchUploadTmpDir, Now: now,
	}
	query := &research.QueryService{Store: st, Artifacts: artStore, Redactor: redactor, Now: now}
	index := &research.IndexService{Store: st, Artifacts: artStore, Now: now}
	build := &research.BuildService{
		Store: st, Artifacts: artStore, Redactor: redactor, Runner: runner,
		Availability: research.ToolAvailability{
			Probe: runner.ProbeImage, Now: now, CacheTTL: research.DefaultToolAvailabilityTTL,
		},
		Caps: caps, Enabled: cfg.ResearchEnableBuild,
		Profiles: research.DefaultBuildProfiles(), NetworkMode: cfg.ResearchSandboxNetwork,
		Now: now, Getenv: getenv,
	}
	builtin := &research.BuiltinAnalyzer{Store: st, Artifacts: artStore, Redactor: redactor, Now: now}
	static := &research.StaticService{
		Store: st, Artifacts: artStore, Redactor: redactor, Source: query,
		Builtin: builtin,
		Analyzers: map[string]research.Analyzer{
			"semgrep": &research.SemgrepAdapter{
				Runner: runner, Availability: availability, Store: st, Artifacts: artStore,
				Redactor: redactor, Getenv: getenv,
			},
			"codeql": &research.CodeQLAdapter{
				Runner: runner, Availability: availability, Store: st, Artifacts: artStore,
				Redactor: redactor, Getenv: getenv,
			},
		},
		Availability: availability, Caps: caps, Now: now,
	}
	patches := &research.PatchService{Store: st, Artifacts: artStore, Redactor: redactor, Now: now}
	patchPack := &research.PatchPackService{Patches: patches, Now: now}
	variant := &research.VariantService{Store: st, Source: query, Patches: patches, Caps: caps, Now: now}
	harness := &research.HarnessGenerator{Store: st, Artifacts: artStore, Source: query, Redactor: redactor, Now: now}
	crash := &research.CrashService{
		Store: st, Artifacts: artStore, Redactor: redactor, Runner: runner,
		Availability: availability, Caps: caps, Now: now, Getenv: getenv,
	}
	fuzz := &research.FuzzService{
		Store: st, Artifacts: artStore, Redactor: redactor, Runner: runner,
		Availability: availability, Harness: harness, CrashIngest: crash,
		Approvals: approvals, Caps: caps, Enabled: cfg.ResearchEnableFuzz,
		Now: now, Getenv: getenv, NetworkMode: cfg.ResearchSandboxNetwork,
		MaxBudgetSeconds: cfg.ResearchFuzzBudgetSeconds, MaxCrashesLimit: cfg.ResearchMaxCrashes,
		MaxFuzzInputBytes: cfg.ResearchMaxFuzzInputBytes, Heartbeat: 100 * time.Millisecond,
	}
	hypothesis := &research.HypothesisService{
		Store: st, Caps: caps, Approvals: approvals, Redactor: redactor, Now: now,
		MaxIterations: cfg.ResearchMaxIterations,
	}
	differential := &research.DifferentialService{
		Store: st, Artifacts: artStore, Redactor: redactor, Approvals: approvals, Caps: caps,
		Client: &researchDifferentialRouter{
			Store: st, Manager: manager, ProxySecret: proxySecret, Redactor: redactor, Now: now,
		},
		Now: now,
	}
	replica := &research.ReplicaService{
		Store: st, Runtime: wiring.Runtimes[runtimepkg.ProviderDind], Source: query,
		Build: build, Artifacts: artStore, Redactor: redactor,
		Approvals: approvals, Caps: caps, Now: now, Getenv: getenv,
		Profiles: research.DefaultReplicaProfiles(),
	}
	oast := &research.OASTAdapter{
		Store: st, Artifacts: artStore, Redactor: redactor, Runner: runner,
		Availability: availability, Sealer: sealer, Approvals: approvals, Caps: caps, Now: now,
		Config: research.OASTConfig{
			Enabled: cfg.ResearchEnableOAST, ImageRef: cfg.InteractshImage,
			Domain: strings.TrimSpace(cfg.OASTDomain), CallbackMode: cfg.OASTCallbackMode,
			PollInterval: cfg.OASTPollInterval, DefaultTTL: cfg.OASTTTL,
			MaxTTL: research.MaxOASTTTL, ServerBaseURL: strings.TrimSpace(cfg.OASTServerURL),
		},
	}
	verifier := &research.ResearchVerifier{
		Store: st, Verify: wiring.Verify, Artifacts: artStore, POC: pocSvc, Reports: reportSvc,
		Redactor: redactor, KB: &research.StoreKBLookup{Store: st},
		Approvals: approvals, Caps: caps, Now: now,
	}
	services := &research.Services{
		Store: st, Artifacts: artStore, Redactor: redactor, Approvals: approvals, Caps: caps,
		Availability: availability, Ingest: ingest, Index: index, Query: query, Build: build,
		Static: static, Patches: patches, PatchPack: patchPack, Variant: variant,
		Harness: harness, Fuzz: fuzz, Crash: crash, Hypothesis: hypothesis,
		Differential: differential, Replica: replica, OAST: oast, Verify: verifier,
		UploadTmpDir: cfg.ResearchUploadTmpDir,
	}
	tools := &researchtools.Default{
		Store: st, Artifacts: artStore, Query: query, Patches: patches, Variant: variant,
		Build: build, Static: static, Fuzz: fuzz, Crash: crash,
		Hypothesis: hypothesis, Differential: differential, OAST: oast, Replica: replica,
		Verify: verifier, VerifyService: wiring.Verify, POCs: pocSvc, Caps: caps,
		Services: services, Redactor: redactor, Now: now,
	}
	patchCurator := &curator.PatchCurator{
		Store: st, Importer: patchPack, PackDirs: cfg.ResearchPatchPackDirs, Now: now,
	}
	return services, verifier, tools, patchCurator, nil
}

func buildCryptoEvidenceService(ctx context.Context, st *store.Store, artStore *artifacts.Store, sealer *secrets.Sealer, verifySvc *verify.Service, redactor *vault.Redactor, now func() time.Time) (*evidence.Service, error) {
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = artStore
	registry.Sealer = sealer
	registry.Redactor = redactor
	registry.Now = now
	if err := registry.LoadExemptions(ctx); err != nil {
		return nil, fmt.Errorf("load persisted evidence exemptions: %w", err)
	}
	return &evidence.Service{
		Store: st, Artifacts: artStore, Sealer: sealer, Verify: verifySvc,
		Redactor: redactor, Registry: registry, Now: now,
	}, nil
}

const cryptoGlobalSettingsStoreKey = "v5_crypto_settings"

// cryptoEngagementMainnetEnabled resolves mainnet enablement at request time
// from the engagement crypto proof config (and the persisted global settings
// fallback when no engagement row exists). It never enables mainnet by default.
func cryptoEngagementMainnetEnabled(st *store.Store) func(context.Context, string) bool {
	return func(ctx context.Context, engagementID string) bool {
		if st == nil || strings.TrimSpace(engagementID) == "" {
			return false
		}
		cfg, err := st.GetCryptoProofConfig(ctx, engagementID)
		if err == nil && cfg != nil {
			return cfg.MainnetEnabled
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return false
		}
		raw, err := st.GetSetting(ctx, cryptoGlobalSettingsStoreKey)
		if err != nil {
			return false
		}
		var rec struct {
			MainnetEnabled bool `json:"mainnet_enabled"`
		}
		if json.Unmarshal([]byte(raw), &rec) != nil {
			return false
		}
		return rec.MainnetEnabled
	}
}

// cryptoStoreEndpointProvider resolves engagement-scoped RPC vault references
// from crypto_rpc_endpoints. There are no bundled defaults or public URLs; a
// missing/blank/unresolvable reference fails closed.
type cryptoStoreEndpointProvider struct {
	Store *store.Store
	Vault *vault.Service
}

func (p cryptoStoreEndpointProvider) Resolve(ctx context.Context, engagementID string, chain impactproof.Chain, network impactproof.Network, kind cryptoproof.EndpointKind) (cryptoproof.Endpoint, error) {
	if p.Store == nil || strings.TrimSpace(engagementID) == "" {
		return cryptoproof.Endpoint{}, fmt.Errorf("%w: endpoint reference unavailable", cryptoproof.ErrRPCNotConfigured)
	}
	rows, err := p.Store.ListCryptoRPCEndpoints(ctx, engagementID)
	if err != nil {
		return cryptoproof.Endpoint{}, fmt.Errorf("%w: resolve endpoint reference", cryptoproof.ErrRPCNotConfigured)
	}
	for _, ep := range rows {
		if ep.Chain != domain.Chain(chain) || ep.Network != domain.Network(network) ||
			ep.Kind != domain.RPCEndpointKind(kind) || !ep.Enabled {
			continue
		}
		ref := strings.TrimSpace(ep.URLRef)
		if ref == "" {
			continue
		}
		if p.Vault == nil {
			return cryptoproof.Endpoint{}, fmt.Errorf("%w: vault resolver unavailable", cryptoproof.ErrRPCNotConfigured)
		}
		plain, verr := p.Vault.Resolve(ctx, ref, engagementID)
		if verr != nil || len(plain) == 0 {
			return cryptoproof.Endpoint{}, fmt.Errorf("%w: endpoint reference could not be resolved", cryptoproof.ErrRPCNotConfigured)
		}
		url := strings.TrimSpace(string(plain))
		for i := range plain {
			plain[i] = 0
		}
		if url == "" {
			return cryptoproof.Endpoint{}, fmt.Errorf("%w: endpoint resolved empty", cryptoproof.ErrRPCNotConfigured)
		}
		expected := strings.TrimSpace(ep.ExpectedChainID)
		endpoint := cryptoproof.Endpoint{URL: url, Ref: ref}
		switch chain {
		case impactproof.ChainEVM:
			endpoint.ChainID = expected
		case impactproof.ChainSolana:
			endpoint.GenesisHash = expected
		case impactproof.ChainBitcoin:
			endpoint.ExpectedChain = expected
		}
		return endpoint, nil
	}
	return cryptoproof.Endpoint{}, fmt.Errorf("%w: endpoint not configured", cryptoproof.ErrRPCNotConfigured)
}

func buildCryptoAdapters(cfg config.Config, st *store.Store, vaultSvc *vault.Service, now func() time.Time) map[impactproof.Chain]impactproof.ChainAdapter {
	return buildCryptoAdaptersWithHTTPClient(cfg, st, vaultSvc, now, nil)
}

func buildCryptoAdaptersWithHTTPClient(cfg config.Config, st *store.Store, vaultSvc *vault.Service, now func() time.Time, httpClient *http.Client) map[impactproof.Chain]impactproof.ChainAdapter {
	provider := cryptoStoreEndpointProvider{Store: st, Vault: vaultSvc}
	mainnetEnabled := cryptoEngagementMainnetEnabled(st)
	adapters := map[impactproof.Chain]impactproof.ChainAdapter{}
	if adapter, err := evm.New(evm.Config{
		EndpointProvider: provider, VerifierEndpointProvider: provider,
		MainnetEnabled: cfg.CryptoLiveEnabled, MainnetEnabledFunc: mainnetEnabled,
		HTTPClient: httpClient, Now: now,
	}); err == nil {
		adapters[impactproof.ChainEVM] = adapter
	}
	if adapter, err := solana.New(solana.Config{
		EndpointProvider: provider, VerifierEndpointProvider: provider,
		ExpectedGenesis: strings.TrimSpace(cfg.CryptoSolanaExpectedGenesis),
		MainnetEnabled:  cfg.CryptoLiveEnabled, MainnetEnabledFunc: mainnetEnabled,
		HTTPClient: httpClient, Now: now,
	}); err == nil {
		adapters[impactproof.ChainSolana] = adapter
	}
	if adapter, err := bitcoin.New(bitcoin.Config{
		EndpointProvider: provider, VerifierEndpointProvider: provider,
		MainnetEnabled: cfg.CryptoLiveEnabled, MainnetEnabledFunc: mainnetEnabled,
		HTTPClient: httpClient, Now: now,
	}); err == nil {
		adapters[impactproof.ChainBitcoin] = adapter
	}
	return adapters
}

func buildCryptoImpactService(st *store.Store, ev *evidence.Service, approvals *approval.Service, adapters map[impactproof.Chain]impactproof.ChainAdapter, now func() time.Time) *impactproof.Service {
	executor := &impactproof.Executor{Store: st, Adapters: adapters, Evidence: ev, Now: now}
	return &impactproof.Service{
		Store: st, Executor: executor, Approvals: approvals, Evidence: ev,
		Now: now, Actor: "operator", KeyProvider: cryptoEvidenceKeyProvider(ev),
	}
}

func cryptoEvidenceKeyProvider(ev *evidence.Service) func(ctx context.Context, proof domain.CryptoProofRun, plan impactproof.SweepPlan) (impactproof.KeyMaterial, error) {
	return func(ctx context.Context, proof domain.CryptoProofRun, _ impactproof.SweepPlan) (impactproof.KeyMaterial, error) {
		if ev == nil || ev.Store == nil {
			return impactproof.KeyMaterial{}, errors.New("crypto key provider: evidence service is not configured")
		}
		if strings.TrimSpace(proof.KeyFindingID) == "" {
			return impactproof.KeyMaterial{}, errors.New("crypto key provider: proof has no key finding")
		}
		finding, err := ev.Store.GetCryptoWalletFinding(ctx, proof.KeyFindingID)
		if err != nil {
			return impactproof.KeyMaterial{}, errors.New("crypto key provider: key finding is unavailable")
		}
		if finding.EngagementID != proof.EngagementID || !finding.Validated || strings.TrimSpace(finding.EvidenceID) == "" {
			return impactproof.KeyMaterial{}, errors.New("crypto key provider: key finding is not valid for proof")
		}
		raw, err := ev.OpenRaw(ctx, finding.EvidenceID, evidence.Actor{Kind: "operator", ID: "crypto_key_provider"}, evidence.PurposeVerifier)
		if err != nil {
			return impactproof.KeyMaterial{}, errors.New("crypto key provider: verifier-scoped evidence read failed")
		}
		return impactproof.KeyMaterial{Format: string(finding.Format), Bytes: raw}, nil
	}
}

// generateAdminToken returns a random 32-byte hex token for the rtguard admin
// API. The token is only passed to the guard container env and kept in memory.
func generateAdminToken() (string, error) {
	buf := make([]byte, adminTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate guard admin token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
