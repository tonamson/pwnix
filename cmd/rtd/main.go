package main

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"rtresearch/internal/api"
	"rtresearch/internal/config"
	"rtresearch/internal/logging"
	"rtresearch/internal/providers"
	"rtresearch/internal/secrets"
	"rtresearch/internal/store"
)

//go:embed all:webdist
var webDistFS embed.FS

func main() {
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}
	logger := logging.New(cfg.LogLevel, os.Stdout)
	if err := run(cfg, logger); err != nil {
		logger.Error("rtd exited", "error", err)
		os.Exit(1)
	}
}

func run(cfg config.Config, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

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
	apiSrv := api.New(api.Deps{Store: st, Sealer: sealer, Auth: api.NewAuth(token), Tester: providers.NewRegistry()})
	webFS, err := fs.Sub(webDistFS, "webdist")
	if err != nil {
		return err
	}
	static := newStaticHandler(webFS)
	apiHandler := apiSrv.Handler()
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiHandler.ServeHTTP(w, r)
			return
		}
		static.ServeHTTP(w, r)
	})
	httpSrv := &http.Server{Addr: cfg.HTTPAddr, Handler: root, ReadHeaderTimeout: 5 * time.Second}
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
