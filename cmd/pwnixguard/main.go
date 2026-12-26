// Command rtguard is the egress guard service: it runs the authenticated HTTP
// proxy/CONNECT listener and the bearer-authenticated admin policy API.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pwnix/internal/anon"
	"pwnix/internal/envx"
	"pwnix/internal/logging"
	"pwnix/internal/rtguard"
	"pwnix/internal/tor"
)

const (
	envAdminToken = "PWNIX_GUARD_ADMIN_TOKEN"
	envProxyAddr  = "PWNIX_GUARD_PROXY_ADDR"
	envAdminAddr  = "PWNIX_GUARD_ADMIN_ADDR"

	defaultProxyAddr = ":8080"
	defaultAdminAddr = ":18080"

	readHeaderTimeout = 5 * time.Second
	shutdownTimeout   = 5 * time.Second
)

func redactedGuardWriter(getenv func(string) string) io.Writer {
	redactors := []anon.ByteRedactor{
		anon.LocalIPRedactor().RedactBytes,
		tor.RedactLog,
		anon.ExactValueByteRedactor(strings.TrimSpace(getenv("PWNIX_TOR_CONTROL_PASSWORD"))),
	}
	return anon.NewRedactingWriter(os.Stdout, redactors...)
}

func main() {
	logger := logging.New(envx.Getenv("PWNIX_LOG_LEVEL"), redactedGuardWriter(envx.Getenv))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, logger, envx.Getenv); err != nil {
		logger.Error("rtguard exited", "error", err)
		os.Exit(1)
	}
}

func loadConfig(getenv func(string) string) (rtguard.Config, string, string, error) {
	adminToken := strings.TrimSpace(getenv(envAdminToken))
	if adminToken == "" {
		return rtguard.Config{}, "", "", fmt.Errorf("%s is required", envAdminToken)
	}
	proxyAddr := strings.TrimSpace(getenv(envProxyAddr))
	if proxyAddr == "" {
		proxyAddr = defaultProxyAddr
	}
	adminAddr := strings.TrimSpace(getenv(envAdminAddr))
	if adminAddr == "" {
		adminAddr = defaultAdminAddr
	}
	socksAddr := strings.TrimSpace(getenv("PWNIX_TOR_SOCKS_ADDR"))
	if socksAddr == "" {
		socksAddr = "172.28.0.2:9050"
	}
	dnsAddr := strings.TrimSpace(getenv("PWNIX_TOR_DNS_ADDR"))
	if dnsAddr == "" {
		dnsAddr = "172.28.0.2:5353"
	}
	dialer := &tor.Dialer{SocksAddr: socksAddr, DNSAddr: dnsAddr, Timeout: 30 * time.Second}
	return rtguard.Config{AdminToken: adminToken, Tor: rtguard.NewTorDialer(dialer)}, proxyAddr, adminAddr, nil
}

func run(ctx context.Context, logger *slog.Logger, getenv func(string) string) error {
	cfg, proxyAddr, adminAddr, err := loadConfig(getenv)
	if err != nil {
		return err
	}
	if logger == nil {
		logger = logging.New("info", redactedGuardWriter(getenv))
	}

	server := rtguard.New(cfg)
	proxyServer := &http.Server{
		Addr:              proxyAddr,
		Handler:           server.ProxyHandler(),
		ReadHeaderTimeout: readHeaderTimeout,
	}
	adminServer := &http.Server{
		Addr:              adminAddr,
		Handler:           server.AdminHandler(),
		ReadHeaderTimeout: readHeaderTimeout,
	}

	errCh := make(chan error, 2)
	go func() {
		logger.Info("rtguard proxy listening", "addr", proxyAddr)
		if serveErr := proxyServer.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("proxy server: %w", serveErr)
		}
	}()
	go func() {
		logger.Info("rtguard admin listening", "addr", adminAddr)
		if serveErr := adminServer.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("admin server: %w", serveErr)
		}
	}()

	shutdown := func() error {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		proxyErr := proxyServer.Shutdown(shutdownCtx)
		adminErr := adminServer.Shutdown(shutdownCtx)
		return errors.Join(proxyErr, adminErr)
	}

	select {
	case serveErr := <-errCh:
		_ = shutdown()
		return serveErr
	case <-ctx.Done():
		logger.Info("rtguard shutting down")
		return shutdown()
	}
}
