// Command lab-xenforo runs the owner-built V4 XenForo-style lab fixture.
// It is lab-only and makes no third-party network requests.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"pwnix/internal/labfixtures"
)

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func main() {
	seedPath := flag.String("seed", envOr("PWNIX_XENFORO_SEED", "/app/seed.sql"), "path to deterministic seed SQL")
	dbPath := flag.String("db", envOr("PWNIX_XENFORO_DB", "/tmp/xenforo.db"), "lab-local SQLite database path")
	addr := flag.String("addr", envOr("PWNIX_XENFORO_ADDR", ":8080"), "listen address")
	flag.Parse()

	seedSQL, err := os.ReadFile(*seedPath)
	if err != nil {
		log.Fatalf("lab-xenforo: read seed SQL: %v", err)
	}
	fixture, err := labfixtures.OpenXenForoServer(*dbPath, seedSQL)
	if err != nil {
		log.Fatalf("lab-xenforo: initialize fixture: %v", err)
	}
	defer func() { _ = fixture.Close() }()

	server := &http.Server{
		Addr:              *addr,
		Handler:           fixture.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	log.Printf("lab-xenforo: owner-built lab fixture listening on %s (seed=%s, db=%s)", *addr, *seedPath, *dbPath)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("lab-xenforo: serve: %v", err)
	}
}
