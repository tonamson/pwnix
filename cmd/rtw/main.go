package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"rtresearch/internal/config"
	"rtresearch/internal/logging"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}
	logger := logging.New(cfg.LogLevel, os.Stdout)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		logger.Error("create data dir", "error", err)
		os.Exit(1)
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		logger.Error("open store", "error", err)
		os.Exit(1)
	}
	defer st.Close()
	if _, err := secrets.LoadOrCreate(cfg.MasterKeyPath); err != nil {
		logger.Error("load master key", "error", err)
		os.Exit(1)
	}
	logger.Info("rtw ready", "worker_id", cfg.WorkerID)
	<-ctx.Done()
	logger.Info("rtw stopping", "worker_id", cfg.WorkerID)
}
