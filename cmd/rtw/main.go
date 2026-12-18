package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"rtresearch/internal/agents"
	"rtresearch/internal/artifacts"
	"rtresearch/internal/config"
	"rtresearch/internal/curator"
	"rtresearch/internal/dind"
	"rtresearch/internal/engine"
	"rtresearch/internal/gateway"
	"rtresearch/internal/intel"
	"rtresearch/internal/inteltools"
	"rtresearch/internal/kb"
	"rtresearch/internal/kbtools"
	"rtresearch/internal/logging"
	"rtresearch/internal/providers"
	"rtresearch/internal/queue"
	"rtresearch/internal/rtguard"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
	"rtresearch/internal/toolexec"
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
	logger, logWriter, logErr := logging.NewFileLogger(cfg.LogLevel, cfg.LogDir, "rtw.jsonl", cfg.LogMaxBytes, cfg.LogMaxFiles)
	if logErr != nil {
		logger = logging.New(cfg.LogLevel, os.Stdout)
		logger.Warn("system log file unavailable; continuing with stdout", "error", logErr)
	} else {
		defer logWriter.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	logger.Info("rtw starting", "worker_id", cfg.WorkerID, "data_dir", cfg.DataDir, "log_dir", cfg.LogDir, "log_level", cfg.LogLevel)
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

	q := queue.NewSQLite(st.DB())
	gwClient := gateway.New(providers.NewRegistry(), st)
	agentSet := agents.NewSet(gwClient)
	artStore := &artifacts.Store{Records: st, Dir: filepath.Join(cfg.DataDir, "artifacts")}
	proxySecrets := &proxySecretStore{}
	tools := &toolexec.Executor{
		Store:       st,
		Artifacts:   artStore,
		Sandbox:     manager,
		Guard:       adminClient,
		ProxySecret: proxySecrets.get,
	}
	intelClient := &intel.Client{}
	intelSvc := intel.NewService(st, sealer, intelClient, nil)
	webResearchSvc := &intel.WebResearchService{
		Intel:     intelSvc,
		Store:     st,
		Artifacts: artStore,
		Client:    intelClient,
	}
	internalTools := inteltools.NewInternalTools(intelSvc, webResearchSvc)
	kbSvc := kb.NewService(st, artStore, time.Now)
	kbTools := kbtools.New(kbSvc)
	curatorPipeline := buildCuratorPipeline(st, sealer, artStore, intelSvc, intelClient, agentSet, kbSvc)
	router := &engine.StoreRouter{Store: st, Sealer: sealer}
	eng := engine.New(engine.Config{
		Store:         st,
		Queue:         q,
		Agents:        agentSet,
		Tools:         tools,
		Router:        router,
		WorkerID:      cfg.WorkerID,
		InternalTools: internalTools,
		KBTools:       kbTools,
		WatchIntel:    intelSvc,
		Curator:       curatorPipeline,
		Artifacts:     artStore,
	})

	runtime = &workerRuntime{
		cfg:     cfg,
		store:   st,
		manager: manager,
		guard:   guard,
		admin:   adminClient,
	}
	logger.Info("rtguard ready", "admin_url", guard.AdminURL, "container_id", guard.ContainerID)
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

	loop := engine.NewWorkerLoop(eng, logger)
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
	cancelSched()
	<-schedDone
	<-curatorSchedDone
	if runErr != nil {
		logger.Error("worker loop stopped", "error", runErr)
		return runErr
	}
	return nil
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

// generateAdminToken returns a random 32-byte hex token for the rtguard admin
// API. The token is only passed to the guard container env and kept in memory.
func generateAdminToken() (string, error) {
	buf := make([]byte, adminTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate guard admin token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
