package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"rtresearch/internal/config"
	"rtresearch/internal/dind"
	"rtresearch/internal/logging"
	"rtresearch/internal/rtguard"
	"rtresearch/internal/sandbox"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

const adminTokenBytes = 32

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
	logger := logging.New(cfg.LogLevel, os.Stdout)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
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
	if _, err := secrets.LoadOrCreate(cfg.MasterKeyPath); err != nil {
		logger.Error("load master key", "error", err)
		return err
	}

	engine, err := dind.New(cfg.DockerHost, nil)
	if err != nil {
		logger.Error("create dind client", "error", err)
		return err
	}
	manager := sandbox.NewManager(engine, cfg.AssetsDir)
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

	runtime = &workerRuntime{
		cfg:     cfg,
		store:   st,
		manager: manager,
		guard:   guard,
		admin:   adminClient,
	}
	logger.Info("rtguard ready", "admin_url", guard.AdminURL, "container_id", guard.ContainerID)
	logger.Info("rtw ready", "worker_id", cfg.WorkerID)
	<-ctx.Done()
	logger.Info("rtw stopping", "worker_id", cfg.WorkerID)
	return nil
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
