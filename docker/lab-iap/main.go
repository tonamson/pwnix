// Command pwnix-lab-iap runs the owner-operated V4 game/IAP lab fixture HTTP
// server inside the isolated lab-v4-iap compose profile and provides the
// fixed-argv `replay` action mode used by the iap_server_replay tool manifest.
// It is a mock-only lab service/client: it never uses external network egress,
// never calls a real payment provider and never reads provider credentials.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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

type replayCLIProof struct {
	FixtureID   string          `json:"fixture_id"`
	AccountID   string          `json:"account_id"`
	SKU         string          `json:"sku"`
	Action      string          `json:"action"`
	Before      json.RawMessage `json:"before"`
	After       json.RawMessage `json:"after"`
	SHA256      string          `json:"sha256"`
	EvidenceIDs []string        `json:"evidence_ids"`
	OrderID     string          `json:"order_id"`
	ReceiptID   string          `json:"receipt_id"`
	Summary     string          `json:"summary"`
	Query       string          `json:"query"`
	ApprovalID  string          `json:"approval_id,omitempty"`
	ScopeRef    string          `json:"scope_ref,omitempty"`
	ArtifactID  string          `json:"artifact_id,omitempty"`
}

func envBool(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func runReplayCLI(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fixtureID := fs.String("fixture-id", "", "lab fixture id")
	accountID := fs.String("account-id", "", "seeded lab account id")
	sku := fs.String("sku", "", "catalog sku")
	action := fs.String("action", "", "purchase or receipt_verify")
	quantity := fs.Int("quantity", 0, "bounded quantity (default 1)")
	priceCents := fs.Int64("price-cents", 0, "client-supplied unit price in cents")
	receipt := fs.String("receipt", "", "mock lab receipt token")
	endpoint := fs.String("endpoint", "", "isolated lab-iap service endpoint URL")
	dataDir := fs.String("data-dir", envDefault("PWNIX_IAP_DATA_DIR", ""), "persistent evidence data directory")
	approvalID := fs.String("approval-id", envDefault("PWNIX_IAP_APPROVAL_ID", ""), "existing approved iap_replay approval id")
	scopeRef := fs.String("scope-ref", envDefault("PWNIX_IAP_SCOPE_REF", ""), "existing engagement scope rule id")
	artifactID := fs.String("artifact-id", envDefault("PWNIX_IAP_ARTIFACT_ID", ""), "existing validated game_iap artifact id")
	engagementID := fs.String("engagement-id", envDefault("PWNIX_IAP_ENGAGEMENT_ID", "eng-iap-tool"), "evidence engagement id")
	provisionDefaults := fs.Bool("provision-lab-defaults", envBool("PWNIX_IAP_PROVISION_LAB_DEFAULTS"),
		"explicitly provision lab-only approval/scope/artifact/capability defaults in the persistent evidence store")
	proofOnly := fs.Bool("proof-only", envBool("PWNIX_IAP_PROOF_ONLY"),
		"perform remote replay and emit raw proof for host-side Task 5 evidence capture (no local evidence store)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	if strings.TrimSpace(*fixtureID) == "" || strings.TrimSpace(*accountID) == "" ||
		strings.TrimSpace(*sku) == "" || strings.TrimSpace(*action) == "" {
		return errors.New("--fixture-id, --account-id, --sku and --action are required")
	}
	if *action != iaplab.ReplayActionPurchase && *action != iaplab.ReplayActionReceiptVerify {
		return fmt.Errorf("--action must be %s or %s", iaplab.ReplayActionPurchase, iaplab.ReplayActionReceiptVerify)
	}
	if *action == iaplab.ReplayActionReceiptVerify && strings.TrimSpace(*receipt) == "" {
		return errors.New("--receipt is required for receipt_verify")
	}
	target := strings.TrimSpace(*endpoint)
	if target == "" {
		target = strings.TrimSpace(envDefault("PWNIX_IAP_ENDPOINT", envDefault("PWNIX_V4_IAP_URL", "")))
	}
	if target == "" {
		return errors.New("--endpoint (or PWNIX_IAP_ENDPOINT/PWNIX_V4_IAP_URL) is required; ephemeral local fallback is disabled")
	}
	resolvedApproval := strings.TrimSpace(*approvalID)
	resolvedScope := strings.TrimSpace(*scopeRef)
	resolvedArtifact := strings.TrimSpace(*artifactID)
	engagement := strings.TrimSpace(*engagementID)

	if *proofOnly {
		if *provisionDefaults {
			return errors.New("--proof-only cannot be combined with --provision-lab-defaults")
		}
		if resolvedApproval == "" || resolvedScope == "" || resolvedArtifact == "" {
			return errors.New("--artifact-id, --scope-ref and --approval-id (or env) are required for proof-only replay")
		}
		effectivePrice := *priceCents
		if *action == iaplab.ReplayActionPurchase && !visited["price-cents"] {
			skus, err := iaplab.RemoteCatalog(ctx, target)
			if err != nil {
				return err
			}
			found := false
			for _, catalogSKU := range skus {
				if catalogSKU.SKU == *sku {
					effectivePrice = catalogSKU.PriceCents
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("sku %q is not in fixture catalog", *sku)
			}
		}
		proof, err := iaplab.ExecuteHTTPReplay(ctx, target, iaplab.Replay{
			FixtureID: *fixtureID, AccountID: *accountID, SKU: *sku,
			Quantity: *quantity, PriceCents: effectivePrice, Receipt: *receipt, Action: *action,
		})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(replayCLIProof{
			FixtureID: *fixtureID, AccountID: *accountID, SKU: *sku, Action: *action,
			Before: proof.Before, After: proof.After, SHA256: proof.SHA256,
			EvidenceIDs: []string{}, OrderID: proof.OrderID, ReceiptID: proof.ReceiptID,
			Summary: proof.Summary, Query: proof.Query,
			ApprovalID: resolvedApproval, ScopeRef: resolvedScope, ArtifactID: resolvedArtifact,
		})
	}

	dir := strings.TrimSpace(*dataDir)
	if dir == "" {
		return errors.New("--data-dir (or PWNIX_IAP_DATA_DIR) is required for persistent evidence")
	}
	evStore, closeEvidence, err := iaplab.OpenPersistentEvidenceStore(ctx, dir, engagement)
	if err != nil {
		return err
	}
	defer func() { _ = closeEvidence() }()

	if *provisionDefaults {
		binding, err := iaplab.ProvisionEvidenceBinding(ctx, evStore.Records, engagement, *fixtureID, resolvedArtifact, resolvedScope, resolvedApproval)
		if err != nil {
			return err
		}
		if err := iaplab.ProvisionIAPFixtureCapability(ctx, evStore.Records, *fixtureID); err != nil {
			return err
		}
		resolvedArtifact, resolvedScope, resolvedApproval = binding.ArtifactID, binding.ScopeRef, binding.ApprovalID
	} else if resolvedApproval == "" || resolvedScope == "" || resolvedArtifact == "" {
		return errors.New("--artifact-id, --scope-ref and --approval-id are required unless --provision-lab-defaults is explicit")
	}

	fixture, err := iaplab.NewRemoteFixtureWithOptions(ctx, target, iaplab.Options{
		ID: *fixtureID, EngagementID: engagement, Evidence: evStore,
		ArtifactID: resolvedArtifact, ScopeRef: resolvedScope, ApprovalID: resolvedApproval,
		RunID: envDefault("PWNIX_IAP_RUN_ID", ""), NodeID: envDefault("PWNIX_IAP_NODE_ID", ""),
	})
	if err != nil {
		return err
	}
	defer func() { _ = fixture.Close() }()

	effectivePrice := *priceCents
	if *action == iaplab.ReplayActionPurchase && !visited["price-cents"] {
		skus, err := fixture.Catalog(ctx)
		if err != nil {
			return err
		}
		found := false
		for _, catalogSKU := range skus {
			if catalogSKU.SKU == *sku {
				effectivePrice = catalogSKU.PriceCents
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("sku %q is not in fixture catalog", *sku)
		}
	}
	proof, err := (&iaplab.Replay{
		FixtureID: fixture.ID, AccountID: *accountID, SKU: *sku,
		Quantity: *quantity, PriceCents: effectivePrice, Receipt: *receipt, Action: *action,
	}).Execute(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(replayCLIProof{
		FixtureID: fixture.ID, AccountID: *accountID, SKU: *sku, Action: *action,
		Before: proof.Before, After: proof.After, SHA256: proof.SHA256,
		EvidenceIDs: proof.EvidenceIDs, OrderID: proof.OrderID, ReceiptID: proof.ReceiptID,
		Summary: proof.Summary, Query: proof.Query,
		ApprovalID: resolvedApproval, ScopeRef: resolvedScope, ArtifactID: resolvedArtifact,
	})
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--healthcheck" {
		os.Exit(runHealthcheck())
	}
	if len(os.Args) > 1 && os.Args[1] == "replay" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := runReplayCLI(ctx, os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "pwnix-lab-iap replay: %v\n", err)
			os.Exit(1)
		}
		return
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
	if err := iaplab.VerifySeedSQL(string(seedSQL), fixtureID, engagementID); err != nil {
		log.Fatalf("pwnix-lab-iap: seed asset %s verification failed: %v", seedPath, err)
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
