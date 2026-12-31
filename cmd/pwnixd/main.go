package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"pwnix/internal/anon"
	"pwnix/internal/api"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/config"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/cryptoproof/bitcoin"
	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/cryptoproof/solana"
	"pwnix/internal/curator"
	"pwnix/internal/cveauto"
	"pwnix/internal/distill"
	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/evidence"
	"pwnix/internal/impactplanner"
	"pwnix/internal/impactproof"
	"pwnix/internal/kb"
	"pwnix/internal/knowledge"
	"pwnix/internal/logging"
	"pwnix/internal/m9wiring"
	"pwnix/internal/metrics"
	"pwnix/internal/notify"
	"pwnix/internal/oast"
	"pwnix/internal/ops"
	"pwnix/internal/partner"
	"pwnix/internal/partnertools"
	"pwnix/internal/partnerwiring"
	"pwnix/internal/platformapp"
	"pwnix/internal/platformtools"
	"pwnix/internal/playbooks"
	"pwnix/internal/poc"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/reaadapter"
	"pwnix/internal/report"
	"pwnix/internal/research"
	"pwnix/internal/secrets"
	"pwnix/internal/services"
	"pwnix/internal/store"
	"pwnix/internal/toolcatalog"
	"pwnix/internal/tor"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

//go:embed all:webdist
var webDistFS embed.FS

func main() {
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}
	ipRedactor := anon.LocalIPRedactor()
	redactors := []anon.ByteRedactor{ipRedactor.RedactBytes, tor.RedactLog}
	logger, logWriter, logErr := anon.NewRedactingFileLogger(cfg.LogLevel, cfg.LogDir, "rtd.jsonl", cfg.LogMaxBytes, cfg.LogMaxFiles, redactors...)
	if logErr != nil {
		logger = logging.New(cfg.LogLevel, anon.NewRedactingWriter(os.Stdout, redactors...))
		logger.Warn("system log file unavailable; continuing with stdout", "error", logErr)
	} else {
		defer logWriter.Close()
	}
	if err := run(cfg, logger); err != nil {
		logger.Error("rtd exited", "error", err)
		os.Exit(1)
	}
}

func run(cfg config.Config, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Info("rtd starting", "data_dir", cfg.DataDir, "log_dir", cfg.LogDir, "http_addr", cfg.HTTPAddr, "log_level", cfg.LogLevel)
	// Operator-supplied extra dangerous-command patterns (comma-separated),
	// escalated to "destructive" by the command classifier for every agent.
	if extra := strings.TrimSpace(os.Getenv("PWNIX_EXTRA_DESTRUCTIVE_PATTERNS")); extra != "" {
		pats := strings.Split(extra, ",")
		toolcatalog.SetCustomDestructivePatterns(pats)
		logger.Info("loaded extra destructive command patterns", "count", len(pats))
	}
	// Owner standing pre-authorization: destructive commands the owner permits
	// for autonomous runs. Everything outside this list stays hard-denied.
	if allow := strings.TrimSpace(os.Getenv("PWNIX_OWNER_AUTHORIZED_DESTRUCTIVE")); allow != "" {
		pats := strings.Split(allow, ",")
		toolcatalog.SetOwnerAuthorizedDestructive(pats)
		logger.Info("loaded owner-authorized destructive commands", "count", len(pats))
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	st.TextSanitizer = anon.LocalIPRedactor().Redact
	sealer, err := secrets.LoadOrCreate(cfg.MasterKeyPath)
	if err != nil {
		return err
	}
	token, err := api.LoadOrCreateToken(cfg.AuthTokenPath)
	if err != nil {
		return err
	}
	apiDeps, err := buildAPIDeps(cfg, st, sealer, token, logger)
	if err != nil {
		return err
	}
	apiSrv := api.New(apiDeps)
	webFS, err := fs.Sub(webDistFS, "webdist")
	if err != nil {
		return err
	}
	static := newStaticHandler(webFS)
	apiHandler := api.RequestLoggingMiddleware(logger)(apiSrv.Handler())
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiHandler.ServeHTTP(w, r)
			return
		}
		static.ServeHTTP(w, r)
	})
	// Server-lifetime base context: request contexts derive from it, and the
	// shutdown hook cancels it so long-lived streams (SSE) exit promptly when
	// graceful shutdown begins instead of blocking http.Server.Shutdown.
	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()
	httpSrv := newHTTPServer(cfg.HTTPAddr, hostGuard(allowedHosts(cfg.HTTPAddr), root), baseCtx, cancelBase)
	errCh := make(chan error, 1)
	go func() {
		logger.Info("rtd listening", "addr", cfg.HTTPAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http server: %w", err)
		}
	}()
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	shutdownTimeout := cfg.HTTPShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = config.DefaultHTTPShutdownTimeout
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	return httpSrv.Shutdown(shutdownCtx)
}

// newHTTPServer builds the rtd HTTP server with BaseContext bound to the
// server-lifetime context and a shutdown hook that cancels it. Request
// contexts derive from baseCtx, so active SSE streams observe cancellation as
// soon as Shutdown starts and no longer hold graceful shutdown open.
func newHTTPServer(addr string, handler http.Handler, baseCtx context.Context, cancelBase context.CancelFunc) *http.Server {
	srv := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	srv.BaseContext = func(net.Listener) context.Context { return baseCtx }
	if cancelBase != nil {
		srv.RegisterOnShutdown(cancelBase)
	}
	return srv
}

// allowedHosts builds the set of Host-header hostnames the daemon accepts. It is
// the DNS-rebinding defense: the daemon binds loopback and serves a full-perm
// operator token from an unauthenticated bootstrap endpoint, so a browser lured
// to a malicious page must not be able to reach it under an attacker-owned
// hostname. Loopback literals are always allowed; the configured bind host is
// added when it is specific (not a wildcard); PWNIX_ALLOWED_HOSTS (trusted env,
// comma-separated) extends the set for reverse-proxy / remote deployments.
func allowedHosts(bindAddr string) map[string]bool {
	set := map[string]bool{"127.0.0.1": true, "::1": true, "localhost": true}
	if h, _, err := net.SplitHostPort(bindAddr); err == nil {
		switch h = strings.ToLower(strings.TrimSpace(h)); h {
		case "", "0.0.0.0", "::":
			// wildcard bind: no single expected host; rely on loopback + env.
		default:
			set[h] = true
		}
	}
	for _, h := range strings.Split(os.Getenv("PWNIX_ALLOWED_HOSTS"), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			set[h] = true
		}
	}
	return set
}

// hostGuard rejects any request whose Host-header hostname is not in allow,
// before routing. This blocks DNS-rebinding: after a rebind the request still
// carries the attacker's hostname in Host, which is not allow-listed.
func hostGuard(allow map[string]bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		} else {
			host = strings.Trim(host, "[]")
		}
		if host = strings.ToLower(strings.TrimSpace(host)); host == "" || !allow[host] {
			http.Error(w, "forbidden: host not allowed", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// buildAPIDeps assembles the API dependencies used by rtd, including the
// artifact store rooted inside the configured data directory and a lightweight
// engine used for API-only run control (start/pause/resume/stop), playbook run
// dispatch and supervisor chat job enqueueing. The worker loop in rtw owns job
// execution. Playbook catalog/role setup failures fail startup: serving a
// healthy API with an empty catalog would be misleading.
func buildAPIDeps(cfg config.Config, st *store.Store, sealer *secrets.Sealer, token string, logger *slog.Logger) (api.Deps, error) {
	if logger == nil {
		logger = slog.Default()
	}
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(cfg.DataDir, "artifacts"), Sanitizer: st.SanitizeText}
	verifySvc := &verify.Service{Store: st, Now: time.Now, MinLabReplays: cfg.MinLabReplays, AllowTargetVerification: cfg.AllowTargetVerification}
	approvalSvc := &approval.Service{Store: st, Now: time.Now, Sanitizer: st.SanitizeText}
	capTracker := &policy.CapTracker{Store: st, Now: time.Now}
	playbookSvc := playbooks.NewService(st, time.Now)
	if err := engine.RegisterInternalToolRoles(); err != nil {
		return api.Deps{}, fmt.Errorf("rtd: register internal tool roles: %w", err)
	}
	if err := engine.EnsureInternalToolsRegistered(); err != nil {
		return api.Deps{}, fmt.Errorf("rtd: register internal tools: %w", err)
	}
	if err := platformtools.RegisterAll(); err != nil {
		return api.Deps{}, fmt.Errorf("rtd: register M10 platform tools: %w", err)
	}
	syncResult, err := playbookSvc.SyncCatalog(context.Background())
	if err != nil {
		return api.Deps{}, fmt.Errorf("rtd: sync playbook catalog: %w", err)
	}
	logger.Info("playbook catalog synced", "created", syncResult.Created,
		"updated", syncResult.Updated, "unchanged", syncResult.Unchanged)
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
	if err := m11Partner.ApplyOASTPolicy(context.Background()); err != nil {
		return api.Deps{}, fmt.Errorf("rtd: apply OAST policy: %w", err)
	}
	partnerNotify := partner.NewPartnerNotificationService(st, time.Now)
	flagRegistry := anon.NewExemptionRegistry()
	flagSvc := &partner.FlagService{
		Store: st, Artifacts: artStore, Exempt: flagRegistry, Now: time.Now,
		Evidence: &partner.EvidenceVault{Sealer: sealer, Dir: filepath.Join(cfg.DataDir, "partner-evidence"), Now: time.Now},
	}
	if err := flagSvc.LoadExemptions(context.Background()); err != nil {
		return api.Deps{}, fmt.Errorf("rtd: load partner flag exemptions: %w", err)
	}
	partnerRedactor, err := vault.BuildRedactor(context.Background(), st, sealer)
	if err != nil {
		return api.Deps{}, fmt.Errorf("rtd: build redactor: %w", err)
	}
	baseRedactor, _ := partner.BuildBaseRedactor(context.Background(), partner.BaseRedactorDeps{
		Store: st, Sealer: sealer, VaultRedactor: partnerRedactor, IP: anon.LocalIPRedactor(),
	})
	redactor, err := vault.BuildRedactor(context.Background(), st, sealer)
	if err != nil {
		return api.Deps{}, fmt.Errorf("rtd: build redactor: %w", err)
	}
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor}
	notifySvc := &notify.Service{
		Store: st, Sealer: sealer, Redactor: redactor,
		HTTP: &http.Client{Timeout: 10 * time.Second}, Now: time.Now,
		TelegramBaseURL: notify.DefaultTelegramBaseURL,
	}
	var runEngine *engine.Engine
	chainSvc := &verify.ChainService{
		Store: st, Now: time.Now, Approvals: approvalSvc, Findings: verifySvc, Redactor: redactor,
		OnChainEvent: func(ctx context.Context, chain domain.FindingChain, eventKind string) {
			if runEngine == nil {
				return
			}
			switch eventKind {
			case domain.NotificationEventChainCreated, domain.NotificationEventChainUpgraded:
			default:
				return
			}
			payload := engine.NotifyFindingPayload{
				ChainID:      chain.ID,
				EventKind:    eventKind,
				EngagementID: chain.EngagementID,
				RunID:        chain.RunID,
				Severity:     string(chain.ChainSeverity),
				DedupeKey:    "chain:" + chain.ID + ":" + eventKind + ":" + string(chain.ChainSeverity),
			}
			_, _ = runEngine.EnqueueNotificationBestEffort(ctx, payload)
		},
	}
	reportSvc, err := report.NewService(report.ServiceDeps{
		Store: st, Artifacts: artStore, Verify: verifySvc, Redactor: redactor,
		Approvals: approvalSvc, Now: time.Now, Narrator: nil, MaxTimeout: cfg.ReportTimeout,
		Sanitizer: st.SanitizeText, Exempt: &partner.FlagExemption{Registry: flagRegistry, BaseRedactor: baseRedactor},
	})
	if err != nil {
		return api.Deps{}, fmt.Errorf("rtd: report service: %w", err)
	}
	pocSvc, err := poc.NewService(poc.ServiceDeps{
		Store: st, Artifacts: artStore, Verify: verifySvc, Redactor: redactor,
		Approvals: approvalSvc, Executor: nil,
		Scope: &poc.StoreScopeValidator{Store: st, Now: time.Now},
		Now:   time.Now, DefaultTimeout: cfg.POCReplayTimeout, SandboxImageRef: "pwnix-sandbox-web:local",
	})
	if err != nil {
		return api.Deps{}, fmt.Errorf("rtd: poc service: %w", err)
	}
	kbSvc := kb.NewService(st, artStore, time.Now)
	// rtd reads/settings/status and enqueues CVE auto-verification jobs; rtw
	// owns the provider gateway, evidence fetcher, agents and actual work.
	cveAutoSvc := &cveauto.Service{
		Store:     st,
		KB:        kbSvc,
		Artifacts: artStore,
		Now:       time.Now,
	}
	evidenceStore := &evidence.Store{
		Records:         st,
		Sealer:          sealer,
		Dir:             filepath.Join(cfg.DataDir, "evidence"),
		OperatorSecrets: redactor,
		Base:            redactor,
		Binder:          evidence.NewScopeCaptureBinder(st),
		Exempt:          evidence.NewExemptor(redactor),
	}
	cryptoEvidenceSvc, err := buildCryptoEvidenceService(context.Background(), st, artStore, sealer, verifySvc, redactor, time.Now)
	if err != nil {
		return api.Deps{}, fmt.Errorf("rtd: load crypto evidence registry: %w", err)
	}
	reportSvc.Evidence = cryptoEvidenceSvc
	reportSvc.PartnerSource = partner.NewSectionSource(st, artStore, flagSvc, time.Now)
	devReportSvc := &partner.DevReportService{Store: st, Artifacts: artStore, Exempt: flagRegistry, BaseRedactor: baseRedactor, Now: time.Now}
	if err := partnertools.RegisterAll(&partnertools.Services{Reports: devReportSvc}); err != nil {
		return api.Deps{}, fmt.Errorf("rtd: register partner internal tools: %w", err)
	}
	partnerOps := &partner.OperationService{
		Store: st, Partner: m11Partner, Approvals: approvalSvc,
		Resolver: m11Dialer, TorSettings: m11Settings, Now: time.Now,
	}
	partnerCollection := &partner.CollectionService{
		Store: st, Flags: flagSvc, Evidence: flagSvc.Evidence, Artifacts: artStore, Now: time.Now,
	}
	partnerProof := &partner.ProofService{Store: st, Partner: m11Partner, Artifacts: artStore, Now: time.Now}
	partnerScorecard := &partner.ScorecardService{Store: st, Artifacts: artStore, Now: time.Now}
	partnerRetention := &partner.RetentionService{Store: st, Evidence: flagSvc.Evidence, Artifacts: artStore, Vault: vaultSvc, Now: time.Now}
	partnerImpact := &partner.ImpactProofService{Store: st, Artifacts: artStore, Now: time.Now}
	partnerSource := &partner.SourceService{Store: st, Evidence: flagSvc.Evidence, Artifacts: artStore, Now: time.Now}
	cryptoAdapters := buildCryptoAdapters(cfg, st, vaultSvc, time.Now)
	cryptoImpactSvc := buildCryptoImpactService(st, cryptoEvidenceSvc, approvalSvc, cryptoAdapters, time.Now)
	cryptoImpactSvc.PartnerFlags = &partnerwiring.PartnerFlagSource{Store: st, EvidenceV5: cryptoEvidenceSvc, Now: time.Now}
	cryptoScanner := &cryptoproof.Scanner{
		Evidence: cryptoEvidenceSvc, Store: st, Redactor: redactor, Now: time.Now,
		ArtifactSource: cryptoproof.NewV4ArtifactSource(st, artStore, &platformapp.ArtifactService{Store: st, Artifacts: artStore}),
	}
	reaAnalyzer := reaadapter.NewCLI(nil)
	runEngine = engine.New(engine.Config{
		Store:              st,
		Queue:              queue.NewSQLite(st.DB()),
		WorkerID:           "rtd",
		Artifacts:          artStore,
		Vault:              vaultSvc,
		Redactor:           redactor,
		Verify:             verifySvc,
		Approvals:          approvalSvc,
		Notifier:           notifySvc,
		Chains:             chainSvc,
		ChainService:       chainSvc,
		Caps:               capTracker,
		Playbooks:          playbookSvc,
		CVEResearch:        cveAutoSvc,
		CVEVerify:          cveAutoSvc,
		REAAnalyzer:        reaAnalyzer,
		EvidenceStore:      evidenceStore,
		LabSourceMaxBytes:  cfg.LabSourceMaxBytes,
		CryptoProof:        cryptoImpactSvc,
		CryptoExecutor:     cryptoImpactSvc.Executor,
		CryptoScanner:      cryptoScanner,
		CryptoKeyProvider:  cryptoEvidenceKeyProvider(cryptoEvidenceSvc),
		NotifyPolicy:       partnerNotify,
		LocalNotifications: partnerNotify,
	})
	verifySvc.OnFindingEvent = func(ctx context.Context, finding domain.Finding, eventKind string) {
		if runEngine == nil {
			return
		}
		switch eventKind {
		case domain.NotificationEventNewFinding, domain.NotificationEventFindingVerified:
		default:
			return
		}
		payload := engine.NotifyFindingPayload{
			FindingID:    finding.ID,
			EventKind:    eventKind,
			EngagementID: finding.EngagementID,
			RunID:        finding.RunID,
			Severity:     string(finding.Severity),
			DedupeKey:    "finding:" + finding.ID + ":" + eventKind,
		}
		_, _ = runEngine.EnqueueNotificationBestEffort(ctx, payload)
	}
	campaignSvc := campaign.NewService(st, redactor)
	campaignSvc.Now = time.Now
	campaignSvc.Executor = runEngine
	coverageSvc := campaign.NewCoverageService(st, redactor)
	coverageSvc.Now = time.Now
	labSvc := &engine.LabService{Store: st, Artifacts: artStore, Redactor: redactor, Now: time.Now}
	runEngine.CampaignService = campaignSvc
	runEngine.CoverageService = coverageSvc
	runEngine.LabService = labSvc
	m9wiring.Wire(runEngine, m9wiring.Deps{
		Store: st, Artifacts: artStore, Redactor: redactor, Vault: vaultSvc,
		Approvals: approvalSvc, Caps: capTracker, Attack: runEngine.Attack, Now: time.Now,
	})
	var campaignNotify *campaign.NotifyService
	if cfg.TelegramConfigured() {
		campaignNotify = &campaign.NotifyService{
			Store: st, Redactor: redactor, Now: time.Now,
			Sender: notify.NewTelegramSender(cfg.TelegramBotToken, cfg.TelegramChatID, nil),
		}
		runEngine.CampaignNotifier = campaignNotify
	}
	logDir := strings.TrimSpace(cfg.LogDir)
	if logDir == "" && strings.TrimSpace(cfg.DataDir) != "" {
		logDir = filepath.Join(cfg.DataDir, "logs")
	}
	// The broker reads cloud settings lazily from the store at call time; no
	// dind/network access happens at construction. rtd uses the same
	// vault-backed broker as rtw so M7 cloud account/credential routes keep
	// working after the shared legacy migration marker is present.
	cloudBroker := cloudbroker.NewVaultBroker(st, vaultSvc, redactor)
	cloudBroker.AllowInsecureLabEndpoints = cfg.AllowInsecureLabEndpoints
	if _, err := cloudBroker.MigrateLegacyCloudCredentials(context.Background()); err != nil {
		return api.Deps{}, fmt.Errorf("rtd: migrate cloud credentials: %w", err)
	}
	// rtd-side services.Manager handles profile validation, shared step-up
	// approval request/consume, caps and service session enrollment; runtime
	// workloads are dispatched by rtw through queued session_op jobs.
	servicesManager := &services.Manager{
		Store: st, Vault: vaultSvc, Redactor: redactor, Caps: capTracker,
		Approvals: services.NewSharedApprovals(approvalSvc, time.Now),
		Registry:  services.BuiltinRegistry(), Now: time.Now,
	}
	// rtd only reads/promotes/deletes the distiller corpus and enqueues compile
	// jobs; rtw owns the provider gateway and actual compilation.
	distillSvc := &distill.Service{
		Store: st,
		Lake: &distill.LakeIngestor{
			Knowledge: &knowledge.Service{Store: st, Now: time.Now},
			Now:       time.Now,
		},
		Now: time.Now,
	}
	cveAutoSvc.Distiller = distillSvc
	cveAutoSvc.Lake = distillSvc.Lake
	// V2 U5 research services wired in rtd for local reads, synchronous local
	// operations (archive ingest, patch import, variant analysis, harness
	// generation, approvals/caps prechecks) and job enqueueing. Dind work is
	// dispatched to rtw through the shared queue.
	researchServices, err := buildResearchAPIServices(cfg, st, artStore, sealer, redactor, approvalSvc, capTracker, verifySvc, reportSvc, pocSvc)
	if err != nil {
		return api.Deps{}, fmt.Errorf("rtd: research services: %w", err)
	}
	runEngine.Research = researchServices
	runEngine.ApprovalWorkflow = researchServices.Approvals
	impactRegistry, err := impactplanner.NewRegistry(impactplanner.RegistryDeps{Store: st, Now: time.Now})
	if err != nil {
		return api.Deps{}, fmt.Errorf("rtd: impact planner registry: %w", err)
	}
	impactCleanup := runEngine.Cleanup
	if impactCleanup == nil {
		impactCleanup = &engine.CleanupOrchestrator{Store: st, Now: time.Now}
	}
	impactPlanner, err := impactplanner.NewPlanner(impactplanner.PlannerDeps{
		Store: st, Registry: impactRegistry, Evidence: cryptoEvidenceSvc,
		Coverage: coverageSvc, Approvals: approvalSvc, Caps: capTracker,
		Cleanup:       engine.ImpactPlannerCleanupRunner{Orchestrator: impactCleanup},
		Executor:      engine.ImpactPlannerActionExecutor{},
		ChainAnalysis: impactplanner.CandidateChainAnalysisRunner{Store: st, Proposer: chainSvc},
		Now:           time.Now,
	})
	if err != nil {
		return api.Deps{}, fmt.Errorf("rtd: impact planner: %w", err)
	}
	cryptoDefaultNetwork := cfg.CryptoDefaultNetwork
	if cryptoDefaultNetwork == "" {
		cryptoDefaultNetwork = domain.NetworkLabLocal
	}
	datasetDir := strings.TrimSpace(cfg.DatasetDir)
	if datasetDir == "" {
		datasetDir = filepath.Join(cfg.DataDir, "datasets")
	}
	metricsSvc := &metrics.Service{
		Store:        st,
		DataDir:      cfg.DataDir,
		LogDir:       logDir,
		BackupDir:    filepath.Join(cfg.DataDir, "backups"),
		ArtifactsDir: filepath.Join(cfg.DataDir, "artifacts"),
		DatasetDir:   datasetDir,
		Now:          time.Now,
	}
	dbPath := cfg.DBPath
	if strings.TrimSpace(dbPath) == "" && strings.TrimSpace(cfg.DataDir) != "" {
		dbPath = filepath.Join(cfg.DataDir, "rt.db")
	}
	masterKeyPath := cfg.MasterKeyPath
	if strings.TrimSpace(masterKeyPath) == "" && strings.TrimSpace(cfg.DataDir) != "" {
		masterKeyPath = filepath.Join(cfg.DataDir, "master.key")
	}
	return api.Deps{
		Store:              st,
		Sealer:             sealer,
		Readiness:          &ops.ReadinessDeps{DBPath: dbPath, DataDir: cfg.DataDir, MasterKeyPath: masterKeyPath},
		Auth:               api.NewAuth(token),
		Tester:             providers.NewRegistry(),
		IntelTester:        api.NewIntelConnectivityTester(nil),
		Artifacts:          artStore,
		Engine:             runEngine,
		KB:                 kbSvc,
		Playbooks:          playbookSvc,
		CloudBroker:        cloudBroker,
		KBPacks:            &curator.OfflinePackStore{Store: st, Dir: cfg.KBPacksDir, Now: time.Now},
		KBRefresh:          runEngine,
		Distiller:          distillSvc,
		DistillEnqueuer:    runEngine,
		AutoVerify:         cveAutoSvc,
		AutoVerifyEnqueuer: runEngine,
		RetentionEnqueuer:  runEngine,
		Metrics:            metricsSvc,
		// rtd enqueues lab_service_stop jobs on the same SQLite queue that rtw
		// claims from; it never touches dind or lab runners.
		LabCommander: runEngine,
		Services:     servicesManager,
		Vault:        vaultSvc,
		Verify:       verifySvc,
		Approvals:    approvalSvc,
		Research:     researchServices,
		ResearchJobs: runEngine,
		Notify:       notifySvc,
		Chains:       chainSvc,
		Reports:      reportSvc,
		POC:          pocSvc,
		OAST:         oastService,
		Partner: api.PartnerServices{
			Partner: m11Partner, Operations: partnerOps, Notifications: partnerNotify,
			Collection: partnerCollection, Flags: flagSvc, Retention: partnerRetention,
			Source: partnerSource, ImpactProof: partnerImpact, Proof: partnerProof,
			Scorecard: partnerScorecard, Reports: devReportSvc, ImpactProofV5: cryptoImpactSvc,
		},
		Caps:                capTracker,
		LogDir:              logDir,
		PlatformArtifacts:   &platformapp.ArtifactService{Store: st, Artifacts: artStore},
		PlatformTargets:     &platformapp.TargetService{Store: st},
		Profiles:            &platformapp.ProfileRegistry{},
		EvidenceStore:       evidenceStore,
		REAAdapter:          reaAnalyzer,
		Campaign:            campaignSvc,
		Coverage:            coverageSvc,
		CampaignLab:         labSvc,
		CampaignNotify:      campaignNotify,
		CampaignLabEnqueuer: runEngine,
		Evidence:            cryptoEvidenceSvc,
		ImpactProof:         cryptoImpactSvc,
		CryptoEngine:        runEngine,
		CryptoSettings: &api.CryptoSettings{
			DefaultNetwork: cryptoDefaultNetwork,
			MainnetEnabled: cfg.CryptoLiveEnabled,
			Caps:           policy.DefaultCryptoCaps(),
		},
		ImpactPlanner: impactPlanner,
	}, nil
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
		}
		return ""
	}
}

func buildResearchAPIServices(
	cfg config.Config,
	st *store.Store,
	artStore *artifacts.Store,
	sealer *secrets.Sealer,
	redactor *vault.Redactor,
	approvalSvc *approval.Service,
	capTracker *policy.CapTracker,
	verifySvc *verify.Service,
	reportSvc *report.Service,
	pocSvc *poc.Service,
) (*research.Services, error) {
	if st == nil || artStore == nil {
		return nil, errors.New("rtd: research store/artifacts are not configured")
	}
	now := time.Now
	allowlist, err := research.ParseRepoAllowlist(cfg.ResearchRepoAllowlist)
	if err != nil {
		return nil, fmt.Errorf("parse repo allowlist: %w", err)
	}
	limits := research.Limits{
		MaxArchiveBytes:     cfg.ResearchMaxArchiveBytes,
		MaxExtractedBytes:   cfg.ResearchMaxExtractedBytes,
		MaxFiles:            cfg.ResearchMaxFiles,
		MaxFileBytes:        cfg.ResearchMaxFileBytes,
		MaxPathLen:          cfg.ResearchMaxPathLen,
		MaxLineRunes:        cfg.ResearchMaxLineRunes,
		MaxCompressionRatio: cfg.ResearchMaxCompressionRatio,
	}
	approvals := &research.ResearchApprovals{Store: st, Service: approvalSvc, Now: now}
	caps := &research.Caps{Tracker: capTracker, Store: st, Now: now}
	getenv := researchImageEnv(cfg)
	ingest := &research.IngestService{
		Store: st, Artifacts: artStore, Redactor: redactor, Allowlist: allowlist,
		Limits: limits, UploadTmpDir: cfg.ResearchUploadTmpDir, Now: now,
	}
	query := &research.QueryService{Store: st, Artifacts: artStore, Redactor: redactor, Now: now}
	index := &research.IndexService{Store: st, Artifacts: artStore, Now: now}
	build := &research.BuildService{
		Store: st, Artifacts: artStore, Redactor: redactor, Caps: caps,
		Enabled: cfg.ResearchEnableBuild, Profiles: research.DefaultBuildProfiles(),
		NetworkMode: cfg.ResearchSandboxNetwork, Now: now, Getenv: getenv,
	}
	builtin := &research.BuiltinAnalyzer{Store: st, Artifacts: artStore, Redactor: redactor, Now: now}
	static := &research.StaticService{
		Store: st, Artifacts: artStore, Redactor: redactor, Source: query,
		Builtin: builtin, Caps: caps, Now: now,
	}
	patches := &research.PatchService{Store: st, Artifacts: artStore, Redactor: redactor, Now: now}
	patchPack := &research.PatchPackService{Patches: patches, Now: now}
	variant := &research.VariantService{Store: st, Source: query, Patches: patches, Caps: caps, Now: now}
	harness := &research.HarnessGenerator{Store: st, Artifacts: artStore, Source: query, Redactor: redactor, Now: now}
	crash := &research.CrashService{Store: st, Artifacts: artStore, Redactor: redactor, Caps: caps, Now: now, Getenv: getenv}
	fuzz := &research.FuzzService{
		Store: st, Artifacts: artStore, Redactor: redactor, Harness: harness,
		CrashIngest: crash, Approvals: approvals, Caps: caps,
		Enabled: cfg.ResearchEnableFuzz, Now: now, Getenv: getenv,
		NetworkMode:      cfg.ResearchSandboxNetwork,
		MaxBudgetSeconds: cfg.ResearchFuzzBudgetSeconds, MaxCrashesLimit: cfg.ResearchMaxCrashes,
		MaxFuzzInputBytes: cfg.ResearchMaxFuzzInputBytes, DeferAvailabilityProbe: true,
	}
	hypothesis := &research.HypothesisService{
		Store: st, Caps: caps, Approvals: approvals, Redactor: redactor, Now: now,
		MaxIterations: cfg.ResearchMaxIterations,
	}
	differential := &research.DifferentialService{
		Store: st, Artifacts: artStore, Redactor: redactor, Approvals: approvals, Caps: caps, Now: now,
	}
	replica := &research.ReplicaService{
		Store: st, Source: query, Build: build, Artifacts: artStore, Redactor: redactor,
		Approvals: approvals, Caps: caps, Now: now, Getenv: getenv,
	}
	oast := &research.OASTAdapter{
		Store: st, Artifacts: artStore, Redactor: redactor, Sealer: sealer,
		Approvals: approvals, Caps: caps, Now: now,
		Config: research.OASTConfig{
			Enabled: cfg.ResearchEnableOAST, ImageRef: cfg.InteractshImage,
			Domain: strings.TrimSpace(cfg.OASTDomain), CallbackMode: cfg.OASTCallbackMode,
			PollInterval: cfg.OASTPollInterval, DefaultTTL: cfg.OASTTTL,
			MaxTTL: research.MaxOASTTTL, ServerBaseURL: strings.TrimSpace(cfg.OASTServerURL),
		},
	}
	verifier := &research.ResearchVerifier{
		Store: st, Verify: verifySvc, Artifacts: artStore, POC: pocSvc, Reports: reportSvc,
		Redactor: redactor, KB: &research.StoreKBLookup{Store: st},
		Approvals: approvals, Caps: caps, Now: now,
	}
	return &research.Services{
		Store: st, Artifacts: artStore, Redactor: redactor, Approvals: approvals, Caps: caps,
		Ingest: ingest, Index: index, Query: query, Build: build, Static: static,
		Patches: patches, PatchPack: patchPack, Variant: variant, Harness: harness,
		Fuzz: fuzz, Crash: crash, Hypothesis: hypothesis, Differential: differential,
		Replica: replica, OAST: oast, Verify: verifier, UploadTmpDir: cfg.ResearchUploadTmpDir,
	}, nil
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
