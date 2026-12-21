package main

import (
	"context"
	"embed"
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

	"pwnix/internal/api"
	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/cloudbroker"
	"pwnix/internal/config"
	"pwnix/internal/curator"
	"pwnix/internal/cveauto"
	"pwnix/internal/distill"
	"pwnix/internal/engine"
	"pwnix/internal/evidence"
	"pwnix/internal/kb"
	"pwnix/internal/knowledge"
	"pwnix/internal/logging"
	"pwnix/internal/notify"
	"pwnix/internal/platformapp"
	"pwnix/internal/playbooks"
	"pwnix/internal/policy"
	"pwnix/internal/providers"
	"pwnix/internal/queue"
	"pwnix/internal/reaadapter"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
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
	logger, logWriter, logErr := logging.NewFileLogger(cfg.LogLevel, cfg.LogDir, "rtd.jsonl", cfg.LogMaxBytes, cfg.LogMaxFiles)
	if logErr != nil {
		logger = logging.New(cfg.LogLevel, os.Stdout)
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
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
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
	httpSrv := newHTTPServer(cfg.HTTPAddr, root, baseCtx, cancelBase)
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
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(cfg.DataDir, "artifacts")}
	redactor := vault.NewRedactor()
	vaultSvc := &vault.Service{Store: st, Sealer: sealer, Redactor: redactor}
	verifySvc := &verify.Service{Store: st, Now: time.Now, MinLabReplays: cfg.MinLabReplays}
	approvalSvc := &approval.Service{Store: st, Now: time.Now}
	capTracker := &policy.CapTracker{Store: st, Now: time.Now}
	playbookSvc := playbooks.NewService(st, time.Now)
	if err := engine.RegisterInternalToolRoles(); err != nil {
		return api.Deps{}, fmt.Errorf("rtd: register internal tool roles: %w", err)
	}
	syncResult, err := playbookSvc.SyncCatalog(context.Background())
	if err != nil {
		return api.Deps{}, fmt.Errorf("rtd: sync playbook catalog: %w", err)
	}
	logger.Info("playbook catalog synced", "created", syncResult.Created,
		"updated", syncResult.Updated, "unchanged", syncResult.Unchanged)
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
	reaAnalyzer := reaadapter.NewCLI(nil)
	runEngine := engine.New(engine.Config{
		Store:             st,
		Queue:             queue.NewSQLite(st.DB()),
		WorkerID:          "rtd",
		Artifacts:         artStore,
		Vault:             vaultSvc,
		Redactor:          redactor,
		Verify:            verifySvc,
		Approvals:         approvalSvc,
		Caps:              capTracker,
		Playbooks:         playbookSvc,
		CVEResearch:       cveAutoSvc,
		CVEVerify:         cveAutoSvc,
		REAAnalyzer:       reaAnalyzer,
		EvidenceStore:     evidenceStore,
		LabSourceMaxBytes: cfg.LabSourceMaxBytes,
	})
	campaignSvc := campaign.NewService(st, redactor)
	campaignSvc.Now = time.Now
	campaignSvc.Executor = runEngine
	coverageSvc := campaign.NewCoverageService(st, redactor)
	coverageSvc.Now = time.Now
	labSvc := &engine.LabService{Store: st, Artifacts: artStore, Redactor: redactor, Now: time.Now}
	runEngine.CampaignService = campaignSvc
	runEngine.CoverageService = coverageSvc
	runEngine.LabService = labSvc
	var campaignNotify *campaign.NotifyService
	if cfg.TelegramConfigured() {
		campaignNotify = &campaign.NotifyService{
			Store: st, Redactor: redactor, Now: time.Now,
			Sender: notify.NewTelegramSender(cfg.TelegramBotToken, cfg.TelegramChatID, nil),
		}
		runEngine.Notifier = campaignNotify
	}
	logDir := strings.TrimSpace(cfg.LogDir)
	if logDir == "" && strings.TrimSpace(cfg.DataDir) != "" {
		logDir = filepath.Join(cfg.DataDir, "logs")
	}
	// The broker reads cloud settings lazily from the store at call time; no
	// dind/network access happens at construction.
	cloudBroker := cloudbroker.NewBroker(st, sealer)
	cloudBroker.AllowInsecureLabEndpoints = cfg.AllowInsecureLabEndpoints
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
	return api.Deps{
		Store:              st,
		Sealer:             sealer,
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
		// rtd enqueues lab_service_stop jobs on the same SQLite queue that rtw
		// claims from; it never touches dind or lab runners.
		LabCommander:        runEngine,
		Vault:               vaultSvc,
		Verify:              verifySvc,
		Approvals:           approvalSvc,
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
	}, nil
}
