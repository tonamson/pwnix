// Command pwnix-lab-iap runs the owner-operated V4 game/IAP lab fixture HTTP
// server inside the isolated lab-v4-iap compose profile. It is a mock-only
// loopback/internal lab service: it never uses external network egress, never
// calls a real payment provider and never reads provider credentials.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pwnix/internal/iaplab"
)

func envDefault(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func runHealthcheck() int {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + envDefault("PWNIX_IAP_HEALTH_PORT", "8080") + "/healthz")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--healthcheck" {
		os.Exit(runHealthcheck())
	}
	addr := envDefault("PWNIX_IAP_ADDR", "0.0.0.0:8080")
	mode := envDefault("PWNIX_IAP_PAYMENT_MODE", iaplab.PaymentModeVulnerable)
	dataDir := envDefault("PWNIX_IAP_DATA_DIR", "/tmp/pwnix-lab-iap")
	fixtureID := envDefault("PWNIX_IAP_FIXTURE_ID", "iap-lab-1")
	engagementID := envDefault("PWNIX_IAP_ENGAGEMENT_ID", "eng-iap-lab")

	seedPath := envDefault("PWNIX_IAP_SEED_PATH", "/app/seed.sql")
	seedSQL, err := os.ReadFile(seedPath)
	if err != nil || len(strings.TrimSpace(string(seedSQL))) == 0 {
		log.Fatalf("pwnix-lab-iap: required seed asset %s is missing or empty", seedPath)
	}

	ctx := context.Background()
	fixture, err := iaplab.NewFixtureWithOptions(ctx, iaplab.Options{
		ID: fixtureID, EngagementID: engagementID, Name: "pwnix-lab-iap",
		Config:  iaplab.Config{PaymentMode: mode},
		DataDir: dataDir, NoListener: true,
	})
	if err != nil {
		log.Fatalf("pwnix-lab-iap: initialize fixture: %v", err)
	}
	defer func() { _ = fixture.Close() }()

	server := &http.Server{
		Addr:              addr,
		Handler:           fixture.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	log.Printf("pwnix-lab-iap: listening on %s mode=%s fixture=%s", addr, mode, fixtureID)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("pwnix-lab-iap: server error: %v", err)
	}
}
