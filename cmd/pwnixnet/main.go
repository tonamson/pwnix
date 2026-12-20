// Command rtnet is the L3 scope gateway: it installs a fail-closed nftables
// table, serves the bearer-authenticated admin policy API, and runs the
// validating DNS guard on UDP and TCP port 53.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"pwnix/internal/envx"
	"pwnix/internal/logging"
	"pwnix/internal/rtnet"
)

const (
	envAdminToken  = "PWNIX_RTNET_ADMIN_TOKEN"
	envAdminAddr   = "PWNIX_RTNET_ADMIN_ADDR"
	envDNSAddr     = "PWNIX_RTNET_DNS_ADDR"
	envEgressIface = "PWNIX_RTNET_EGRESS_IFACE"

	defaultAdminAddr   = "0.0.0.0:18081"
	defaultDNSAddr     = "0.0.0.0:53"
	defaultEgressIface = "eth0"

	nftCommandTimeout = 5 * time.Second
	readHeaderTimeout = 5 * time.Second
	shutdownTimeout   = 5 * time.Second
	maxStdoutBytes    = 8 << 20
	maxStderrBytes    = 64 << 10
	defaultAuditLimit = 1000
)

type config struct {
	AdminToken  string
	AdminAddr   string
	AdminPort   int
	DNSAddr     string
	EgressIface string
}

func loadConfig(getenv func(string) string) (config, error) {
	token := strings.TrimSpace(getenv(envAdminToken))
	if token == "" {
		return config{}, fmt.Errorf("%s is required", envAdminToken)
	}
	adminAddr := strings.TrimSpace(getenv(envAdminAddr))
	if adminAddr == "" {
		adminAddr = defaultAdminAddr
	}
	adminPort, err := adminPortFromAddr(adminAddr)
	if err != nil {
		return config{}, fmt.Errorf("invalid %s: %w", envAdminAddr, err)
	}
	dnsAddr := strings.TrimSpace(getenv(envDNSAddr))
	if dnsAddr == "" {
		dnsAddr = defaultDNSAddr
	}
	egressIface := strings.TrimSpace(getenv(envEgressIface))
	if egressIface == "" {
		egressIface = defaultEgressIface
	}
	if err := rtnet.ValidateEgressInterface(egressIface); err != nil {
		return config{}, err
	}
	return config{
		AdminToken:  token,
		AdminAddr:   adminAddr,
		AdminPort:   adminPort,
		DNSAddr:     dnsAddr,
		EgressIface: egressIface,
	}, nil
}

func adminPortFromAddr(addr string) (int, error) {
	_, portRaw, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil || port < 0 || port > 65535 {
		return 0, errors.New("invalid admin port")
	}
	if port == 0 {
		// Port 0 asks the listener for an ephemeral port (tests only); nftables
		// still needs a concrete default port.
		return rtnet.DefaultAdminPort, nil
	}
	return port, nil
}

type commandRunner interface {
	Run(ctx context.Context, name string, args []string, stdin []byte) (stdout []byte, stderr []byte, err error)
}

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	remaining := c.max - c.buf.Len()
	if remaining > 0 {
		if len(p) > remaining {
			_, _ = c.buf.Write(p[:remaining])
		} else {
			_, _ = c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (c *cappedBuffer) Bytes() []byte {
	return append([]byte(nil), c.buf.Bytes()...)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	stdout := &cappedBuffer{max: maxStdoutBytes}
	stderr := &cappedBuffer{max: maxStderrBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

type nftApplier struct {
	runner          commandRunner
	timeout         time.Duration
	egressInterface string
	adminPort       int

	mu       sync.Mutex
	lastGood string
}

var _ rtnet.Applier = (*nftApplier)(nil)

func newNftApplier(runner commandRunner) *nftApplier {
	return newNftApplierWithOptions(runner, defaultEgressIface, 0)
}

func newNftApplierWithOptions(runner commandRunner, egressInterface string, adminPort int) *nftApplier {
	if runner == nil {
		runner = execRunner{}
	}
	if egressInterface == "" {
		egressInterface = defaultEgressIface
	}
	if adminPort <= 0 {
		adminPort = rtnet.DefaultAdminPort
	}
	return &nftApplier{
		runner:          runner,
		timeout:         nftCommandTimeout,
		egressInterface: egressInterface,
		adminPort:       adminPort,
	}
}

func (a *nftApplier) commandTimeout() time.Duration {
	if a.timeout <= 0 {
		return nftCommandTimeout
	}
	return a.timeout
}

// Apply replaces table inet rtnet: it deletes any existing table (ignoring a
// missing table) and loads script on stdin with `nft -f -`. No shell is
// involved and the script is never passed on the command line. On any failure
// it restores the last-good script (or the base fail-closed drop table when no
// script has succeeded yet) before returning the error.
func (a *nftApplier) Apply(ctx context.Context, script string) error {
	if strings.TrimSpace(script) == "" {
		return errors.New("rtnet: empty nft script")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.swap(ctx, script); err != nil {
		recoveryScript := a.lastGood
		if strings.TrimSpace(recoveryScript) == "" {
			baseScript, baseErr := rtnet.GenerateBaseNftablesWithOptions(rtnet.NftablesOptions{
				EgressInterface: a.egressInterface,
				AdminPort:       a.adminPort,
			})
			if baseErr != nil {
				return fmt.Errorf("%w (fail-closed recovery base generation failed: %v)", err, baseErr)
			}
			recoveryScript = baseScript
		}
		recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), 2*a.commandTimeout())
		defer recoveryCancel()
		if recoveryErr := a.swap(recoveryCtx, recoveryScript); recoveryErr != nil {
			return fmt.Errorf("%w (fail-closed recovery failed: %v)", err, recoveryErr)
		}
		return err
	}
	a.lastGood = script
	return nil
}

func (a *nftApplier) swap(ctx context.Context, script string) error {
	deleteCtx, deleteCancel := context.WithTimeout(ctx, a.commandTimeout())
	_, _, _ = a.runner.Run(deleteCtx, "nft", []string{"delete", "table", "inet", "rtnet"}, nil)
	deleteCancel()

	applyCtx, applyCancel := context.WithTimeout(ctx, a.commandTimeout())
	defer applyCancel()
	_, stderr, err := a.runner.Run(applyCtx, "nft", []string{"-f", "-"}, []byte(script))
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		if msg != "" {
			return fmt.Errorf("rtnet: apply nftables: %w: %s", err, msg)
		}
		return fmt.Errorf("rtnet: apply nftables: %w", err)
	}
	return nil
}

// ReadCounters executes `nft -j list table inet rtnet` and parses named
// counters from the JSON output.
func (a *nftApplier) ReadCounters(ctx context.Context) ([]rtnet.CounterStat, error) {
	readCtx, cancel := context.WithTimeout(ctx, a.commandTimeout())
	defer cancel()
	stdout, stderr, err := a.runner.Run(readCtx, "nft", []string{"-j", "list", "table", "inet", "rtnet"}, nil)
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		if msg != "" {
			return nil, fmt.Errorf("rtnet: read nft counters: %w: %s", err, msg)
		}
		return nil, fmt.Errorf("rtnet: read nft counters: %w", err)
	}
	return rtnet.ParseNftCountersJSON(stdout)
}

type policyState struct {
	mu   sync.RWMutex
	snap rtnet.PolicySnapshot
}

func (s *policyState) Current() rtnet.PolicySnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snap
}

func (s *policyState) Set(snapshot rtnet.PolicySnapshot) {
	s.mu.Lock()
	s.snap = snapshot
	s.mu.Unlock()
}

type runtimeDeps struct {
	runner   commandRunner
	resolver rtnet.Resolver
	now      func() time.Time
	// ready, when non-nil, is called after the admin listener is accepting
	// and before run blocks waiting for shutdown.
	ready func(adminURL, dnsAddr string)
}

func main() {
	logger := logging.New(envx.Getenv("PWNIX_LOG_LEVEL"), os.Stdout)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, logger, envx.Getenv, runtimeDeps{}); err != nil {
		logger.Error("rtnet exited", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, logger *slog.Logger, getenv func(string) string, deps runtimeDeps) error {
	cfg, err := loadConfig(getenv)
	if err != nil {
		return err
	}
	if logger == nil {
		logger = logging.New("info", os.Stdout)
	}
	now := deps.now
	if now == nil {
		now = time.Now
	}
	runner := deps.runner
	if runner == nil {
		runner = execRunner{}
	}
	resolver := deps.resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	applier := newNftApplierWithOptions(runner, cfg.EgressIface, cfg.AdminPort)
	nftOptions := rtnet.NftablesOptions{
		EgressInterface: cfg.EgressIface,
		AdminPort:       cfg.AdminPort,
	}

	baseScript, err := rtnet.GenerateBaseNftablesWithOptions(nftOptions)
	if err != nil {
		return err
	}
	if err := applier.Apply(ctx, baseScript); err != nil {
		return fmt.Errorf("install base fail-closed policy: %w", err)
	}
	logger.Info("rtnet base fail-closed policy installed", "egress_iface", cfg.EgressIface)

	state := &policyState{}
	ring := rtnet.NewAuditRing(defaultAuditLimit)
	apply := func(snapshot rtnet.PolicySnapshot) error {
		script, err := rtnet.GenerateNftablesWithOptions(snapshot, nftOptions)
		if err != nil {
			return err
		}
		if err := applier.Apply(ctx, script); err != nil {
			return err
		}
		state.Set(snapshot)
		return nil
	}
	handler := rtnet.NewAdminHandler(cfg.AdminToken, state.Current, apply, rtnet.AdminOptions{
		Stats:      applier,
		Now:        now,
		AuditLimit: defaultAuditLimit,
		Audit:      ring,
	})
	dnsServer := rtnet.NewDNSServer(state.Current, resolver, now)
	dnsServer.SetAuditRing(ring)

	adminListener, err := net.Listen("tcp", cfg.AdminAddr)
	if err != nil {
		return fmt.Errorf("admin listen: %w", err)
	}
	adminServer := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
	}

	dnsCtx, dnsCancel := context.WithCancel(ctx)
	defer dnsCancel()
	dnsDone := make(chan struct{})
	errCh := make(chan error, 2)

	go func() {
		logger.Info("rtnet admin listening", "addr", adminListener.Addr().String())
		if serveErr := adminServer.Serve(adminListener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			select {
			case errCh <- fmt.Errorf("admin server: %w", serveErr):
			default:
			}
		}
	}()
	go func() {
		defer close(dnsDone)
		logger.Info("rtnet dns listening", "addr", cfg.DNSAddr)
		if serveErr := dnsServer.ListenAndServe(dnsCtx, cfg.DNSAddr); serveErr != nil {
			select {
			case errCh <- fmt.Errorf("dns server: %w", serveErr):
			default:
			}
		}
	}()

	if deps.ready != nil {
		deps.ready("http://"+adminListener.Addr().String(), cfg.DNSAddr)
	}

	shutdown := func() error {
		dnsCancel()
		select {
		case <-dnsDone:
		case <-time.After(shutdownTimeout):
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		return adminServer.Shutdown(shutdownCtx)
	}

	select {
	case serveErr := <-errCh:
		_ = shutdown()
		return serveErr
	case <-ctx.Done():
		logger.Info("rtnet shutting down")
		return shutdown()
	}
}
