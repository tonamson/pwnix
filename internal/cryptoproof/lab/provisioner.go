// Package lab owns the lazy, local-only crypto lab chain provisioner and
// fixture target for V5 impact proofs. It never enables mainnet, never dials a
// public RPC, never mounts the host filesystem or Docker socket, and never
// starts a privileged lab container. Provisioning runs through the narrow
// Runner interface (the dind REST adapter inside gotool-dind, or a fake in
// unit tests) with fixed argv arrays and no shell.
package lab

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"pwnix/internal/dind"
	"pwnix/internal/impactproof"
)

// Digest-pinned runtime images resolved with Docker at execution on
// 2026-12-21. Never replace these with floating tags or guessed digests.
const (
	EVMLabImageRef     = "ghcr.io/foundry-rs/foundry:v1.4.1@sha256:629bebb49d1ba44a52a9fc14229dd58930e3193b4b206ae43ad00089e9ead95b"
	SolanaLabImageRef  = "solanalabs/solana:v1.18.26@sha256:098806e64d44bccdbedbf07c2edabd1c850b92c8a4a0f81eba9c789034813db6"
	BitcoinLabImageRef = "bitcoin/bitcoin:28.0@sha256:45002e8f1e4abde81dc92117e91972352b5d2df171126a4a6a827f7eccb10d5b"

	// The fixture target is built locally from digest-pinned base images; its
	// build context source checksum is verified and recorded.
	FixtureLabImageRef       = "pwnix-crypto-lab-target:local"
	FixtureBuildBaseImageRef = "golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe"
	FixtureRunBaseImageRef   = "debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c"

	fixtureSourceChecksumValue = "sha256:6bfa2709e2f9b92157c79bf327ea0f0b1a078caa6609b708031de35ae9bfcf65"
	fixtureSourceLabel         = "org.pwnix.crypto.lab.fixture_source_sha256"
	fixtureImageBuildTag       = FixtureLabImageRef

	KindEVMAnvil          = "evm_anvil"
	KindEVMHardhat        = "evm_hardhat"
	KindSolanaValidator   = "solana_validator"
	KindBitcoinRegtest    = "bitcoin_regtest"
	LabStateRunning       = "running"
	LabStateStopped       = "stopped"
	LabStateCleanupFailed = "cleanup_failed"
	LabStateMissing       = "missing"
	defaultLabIDHexBytes  = 6
)

// Short aliases for the pinned lab images.
const (
	EVMImageRef     = EVMLabImageRef
	SolanaImageRef  = SolanaLabImageRef
	BitcoinImageRef = BitcoinLabImageRef
)

// Deterministic capability skip codes (capability_unavailable:<code>).
const (
	CapabilityCryptoLab                 = "crypto_lab"
	CapabilityAnvil                     = "anvil"
	CapabilityHardhat                   = "hardhat"
	CapabilitySolanaValidator           = "solana_validator"
	CapabilityBitcoind                  = "bitcoind"
	CapabilityFixtureTarget             = "fixture_target"
	SkipCryptoLabDisabled               = "crypto_lab_disabled"
	SkipImageUnpinned                   = "image_unpinned"
	SkipAnvilImageUnavailable           = "anvil_image_unavailable"
	SkipHardhatImageUnavailable         = "hardhat_image_unavailable"
	SkipSolanaValidatorImageUnavailable = "solana_validator_image_unavailable"
	SkipBitcoindImageUnavailable        = "bitcoind_image_unavailable"
	SkipFixtureImageUnavailable         = "fixture_image_unavailable"
	SkipDindUnavailable                 = "dind_unavailable"
	SkipCleanupFailed                   = "cleanup_failed"
)

var (
	ErrMainnetNotAllowed = errors.New("lab: mainnet is not allowed for crypto lab")
	ErrImageUnpinned     = errors.New("lab: image reference is not digest-pinned")
	ErrInvalidSpec       = errors.New("lab: invalid lab spec")
	ErrCleanupFailed     = errors.New("lab: cleanup_failed")
	ErrLabNotFound       = errors.New("lab: lab not found")

	digestRefRegexp     = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	checksumRegexp      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	labIDRegexp         = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,48}$`)
	containerNameRegexp = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)
)

// Provisioner is the V5 Task 6 lab lifecycle contract.
type Provisioner interface {
	Up(ctx context.Context, spec LabSpec) (LabRuntime, error)
	Down(ctx context.Context, id string) error
	Status(ctx context.Context, id string) (LabStatus, error)
}

// TokenSpec is one deterministic lab token requested in a LabSpec.
type TokenSpec struct {
	AssetKind    impactproof.AssetKind
	Symbol       string
	Decimals     int
	AmountAtomic string
	Address      string
}

// ImageRef records one image pin used by a lab spec. DigestPinned registry
// images require @sha256:<64hex>; locally built images require digest-pinned
// build inputs and a verified source checksum.
type ImageRef struct {
	Name              string
	Ref               string
	DigestPinned      bool
	BuildInputsPinned bool
	Checksum          string
}

// LabSpec is the requested lazy lab chain. Network is always lab_local;
// mainnet and testnet are rejected. ImagesPinned is true only when every image
// is digest-pinned (or locally built from digest-pinned inputs with a source
// checksum).
type LabSpec struct {
	Kind         string
	Chain        impactproof.Chain
	Network      impactproof.Network
	Tokens       []TokenSpec
	UTXOCount    int
	WalletKeyRef string
	Ports        []int
	Timeout      time.Duration
	ImagesPinned bool
	ImageRefs    []ImageRef
}

// LabRuntime is the result of a successful Up. Network is the isolated
// internal Docker network name. RPCURL, VerifierRPCURL and FixtureURL are
// internal-only lab network URLs; callers must use HTTPClient, which routes
// fixed-argv helper exec requests inside the isolated network (no host port
// publish and no external egress). VerifierRPCURL is the same lab node
// (shared_node verification mode until Task 7 adds independent verification
// paths).
type LabRuntime struct {
	ID                string
	Kind              string
	Chain             impactproof.Chain
	Network           string
	RPCURL            string
	VerifierRPCURL    string
	InternalRPCURL    string
	FixtureURL        string
	FixtureArtifactID string
	ContainerIDs      []string
	Containers        map[string]string
	HostPorts         map[string]int
	WalletAddress     string
	WalletKeyRef      string
	TokenAddresses    []string
	ExpectedGenesis   string
	RPCAuthUser       string
	RPCAuthPass       string
	HTTPClient        *http.Client
	httpTransport     http.RoundTripper
	CreatedAt         time.Time
}

// Fixture returns the runtime fixture target descriptor.
func (r LabRuntime) Fixture() FixtureTarget {
	return FixtureTarget{URL: r.FixtureURL, ArtifactID: r.FixtureArtifactID}
}

// CleanupOptions carries retention metadata into cleanup attestation.
type CleanupOptions struct {
	EvidenceIDs []string
	CustodyHead string
	Purged      bool
}

// CleanupAttestation is the evidence-retaining lab teardown attestation.
type CleanupAttestation struct {
	LabID             string
	Network           string
	NetworkRemoved    bool
	ContainerIDs      []string
	ContainersStopped []string
	EvidenceRetained  []string
	CustodyHead       string
	Purged            bool
	Failed            bool
	FailureReason     string
	FailureDetail     string
	Steps             []string
	StartedAt         time.Time
	CompletedAt       time.Time
}

// LabStatus is the bounded status check result.
type LabStatus struct {
	ID             string
	State          string
	Running        bool
	NetworkPresent bool
	Containers     map[string]bool
	ContainerIDs   []string
	Cleanup        *CleanupAttestation
	CheckedAt      time.Time
}

// SkipError is a deterministic capability_unavailable skip. It is returned
// instead of a fake runtime/proof whenever an image or the lab environment is
// unavailable.
type SkipError struct {
	Capability string
	Code       string
	Detail     string
}

func (e *SkipError) Error() string {
	if e == nil {
		return ""
	}
	if e.Detail != "" {
		return e.Reason() + ": " + e.Detail
	}
	return e.Reason()
}

// Reason returns capability_unavailable:<code>.
func (e *SkipError) Reason() string {
	if e == nil {
		return ""
	}
	return CapabilityUnavailable(e.Code)
}

// CapabilityUnavailable formats a deterministic capability skip code.
func CapabilityUnavailable(code string) string {
	return "capability_unavailable:" + code
}

// IsSkipError reports whether err is a lab capability skip.
func IsSkipError(err error) (*SkipError, bool) {
	var skip *SkipError
	if errors.As(err, &skip) {
		return skip, true
	}
	return nil, false
}

// CryptoLabEnabled reports whether PWNIX_CRYPTO_LAB opts into the gated lab.
func CryptoLabEnabled() bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv("PWNIX_CRYPTO_LAB")))
	return raw == "1" || raw == "true"
}

// HardhatCapability reports the optional Hardhat compatibility capability
// truthfully: no digest-pinned Hardhat lab image is resolved for Task 6.
func HardhatCapability() impactproof.Capability {
	return impactproof.Capability{
		Name:   CapabilityHardhat,
		Status: "unavailable",
		Reason: CapabilityUnavailable(SkipHardhatImageUnavailable),
	}
}

func fixtureImageRef() ImageRef {
	return ImageRef{
		Name:              "fixture",
		Ref:               FixtureLabImageRef,
		DigestPinned:      false,
		BuildInputsPinned: true,
		Checksum:          fixtureSourceChecksumValue,
	}
}

// ImagesArePinned audits the LabSpec image references. ImagesPinned must equal
// this result; unpinned refs or floating latest tags fail closed.
func (s LabSpec) ImagesArePinned() bool {
	if len(s.ImageRefs) == 0 {
		return false
	}
	for _, ref := range s.ImageRefs {
		if strings.TrimSpace(ref.Name) == "" || strings.TrimSpace(ref.Ref) == "" {
			return false
		}
		lower := strings.ToLower(ref.Ref)
		if strings.Contains(lower, ":latest") || strings.ContainsAny(ref.Ref, " \t\r\n") {
			return false
		}
		if ref.DigestPinned {
			if !digestRefRegexp.MatchString(ref.Ref) {
				return false
			}
			continue
		}
		if !ref.BuildInputsPinned || !strings.Contains(lower, "local") {
			return false
		}
		if !checksumRegexp.MatchString(ref.Checksum) {
			return false
		}
	}
	return true
}

func chainCapabilityAndSkip(kind string) (string, string, error) {
	switch kind {
	case KindEVMAnvil:
		return CapabilityAnvil, SkipAnvilImageUnavailable, nil
	case KindEVMHardhat:
		return CapabilityHardhat, SkipHardhatImageUnavailable, nil
	case KindSolanaValidator:
		return CapabilitySolanaValidator, SkipSolanaValidatorImageUnavailable, nil
	case KindBitcoinRegtest:
		return CapabilityBitcoind, SkipBitcoindImageUnavailable, nil
	default:
		return "", "", fmt.Errorf("%w: unknown kind %q", ErrInvalidSpec, kind)
	}
}

func chainForKind(kind string) impactproof.Chain {
	switch kind {
	case KindEVMAnvil, KindEVMHardhat:
		return impactproof.ChainEVM
	case KindSolanaValidator:
		return impactproof.ChainSolana
	case KindBitcoinRegtest:
		return impactproof.ChainBitcoin
	default:
		return ""
	}
}

// ValidateLabSpec validates a LabSpec. Mainnet is always rejected; only
// lab_local is accepted by this provisioner.
func ValidateLabSpec(spec LabSpec) error {
	if spec.Network == impactproof.NetworkMainnet {
		return ErrMainnetNotAllowed
	}
	if spec.Network != impactproof.NetworkLabLocal {
		return fmt.Errorf("%w: network must be %s, got %q", ErrInvalidSpec, impactproof.NetworkLabLocal, spec.Network)
	}
	if !spec.Chain.Valid() {
		return fmt.Errorf("%w: unknown chain %q", ErrInvalidSpec, spec.Chain)
	}
	if spec.Kind == "" {
		return fmt.Errorf("%w: kind is required", ErrInvalidSpec)
	}
	capability, _, err := chainCapabilityAndSkip(spec.Kind)
	if err != nil {
		return err
	}
	if spec.Kind == KindEVMHardhat {
		return &SkipError{Capability: capability, Code: SkipHardhatImageUnavailable, Detail: "no digest-pinned Hardhat image resolved"}
	}
	if got := chainForKind(spec.Kind); got != spec.Chain {
		return fmt.Errorf("%w: kind %s requires chain %s, got %s", ErrInvalidSpec, spec.Kind, got, spec.Chain)
	}
	if strings.TrimSpace(spec.WalletKeyRef) == "" {
		return fmt.Errorf("%w: wallet_key_ref is required", ErrInvalidSpec)
	}
	if spec.Timeout <= 0 || spec.Timeout > 15*time.Minute {
		return fmt.Errorf("%w: timeout must be positive and <= 15m", ErrInvalidSpec)
	}
	if len(spec.Tokens) > 16 {
		return fmt.Errorf("%w: too many tokens", ErrInvalidSpec)
	}
	for i, token := range spec.Tokens {
		if !token.AssetKind.Valid() {
			return fmt.Errorf("%w: token %d has unknown asset kind", ErrInvalidSpec, i)
		}
		if strings.TrimSpace(token.Symbol) == "" || len(token.Symbol) > 16 || strings.ContainsAny(token.Symbol, "\x00\r\n") {
			return fmt.Errorf("%w: token %d symbol is invalid", ErrInvalidSpec, i)
		}
		if token.Decimals < 0 || token.Decimals > 36 {
			return fmt.Errorf("%w: token %d decimals out of range", ErrInvalidSpec, i)
		}
	}
	switch spec.Kind {
	case KindEVMAnvil:
		if len(spec.Tokens) > 0 {
			for _, token := range spec.Tokens {
				if token.AssetKind != impactproof.AssetERC20 {
					return fmt.Errorf("%w: EVM lab tokens must be erc20", ErrInvalidSpec)
				}
			}
		}
	case KindSolanaValidator:
		for _, token := range spec.Tokens {
			if token.AssetKind != impactproof.AssetSPL {
				return fmt.Errorf("%w: Solana lab tokens must be spl", ErrInvalidSpec)
			}
		}
	case KindBitcoinRegtest:
		if spec.UTXOCount < 1 || spec.UTXOCount > 100 {
			return fmt.Errorf("%w: bitcoin utxo_count must be between 1 and 100", ErrInvalidSpec)
		}
	}
	return nil
}

// Runner is the narrow Docker Engine abstraction used by DindProvisioner.
// DindRunner implements it through the internal/dind REST client (no host
// Docker socket and no shell).
type Runner interface {
	Ping(ctx context.Context) error
	ImagePresent(ctx context.Context, ref string) (bool, error)
	ImageLabels(ctx context.Context, ref string) (map[string]string, error)
	PullImage(ctx context.Context, ref string) error
	BuildImage(ctx context.Context, contextTar io.Reader, tag string) error
	NetworkCreate(ctx context.Context, opts dind.NetworkCreateOptions) (string, error)
	NetworkInspect(ctx context.Context, name string) (bool, error)
	NetworkRemove(ctx context.Context, name string) error
	ContainerCreate(ctx context.Context, name string, spec dind.ContainerSpec) (string, error)
	ContainerStart(ctx context.Context, id string) error
	ContainerRunning(ctx context.Context, id string) (bool, error)
	ContainerStop(ctx context.Context, id string, timeout time.Duration) error
	ContainerRemove(ctx context.Context, id string, force, removeVolumes bool) error
	ContainerLogsLimited(ctx context.Context, id string, maxBytes int64) (string, error)
	ContainerExec(ctx context.Context, id string, cmd, env []string, timeout time.Duration, maxBytes int64) (dind.ExecResult, error)
}

// DindRunner adapts the internal/dind REST client to Runner.
type DindRunner struct {
	Client *dind.Client
}

func (r *DindRunner) Ping(ctx context.Context) error {
	if r == nil || r.Client == nil {
		return errors.New("lab: dind client is not configured")
	}
	return r.Client.Ping(ctx)
}

func (r *DindRunner) ImagePresent(ctx context.Context, ref string) (bool, error) {
	return r.Client.ImageInspect(ctx, ref)
}

func (r *DindRunner) ImageLabels(ctx context.Context, ref string) (map[string]string, error) {
	meta, err := r.Client.ImageMetadata(ctx, ref)
	if err != nil {
		return nil, err
	}
	return meta.Labels, nil
}

func (r *DindRunner) PullImage(ctx context.Context, ref string) error {
	return r.Client.PullImage(ctx, ref)
}

func (r *DindRunner) BuildImage(ctx context.Context, contextTar io.Reader, tag string) error {
	return r.Client.BuildImage(ctx, contextTar, tag)
}

func (r *DindRunner) NetworkCreate(ctx context.Context, opts dind.NetworkCreateOptions) (string, error) {
	return r.Client.NetworkCreateWithOptions(ctx, opts)
}

func (r *DindRunner) NetworkInspect(ctx context.Context, name string) (bool, error) {
	return r.Client.NetworkInspect(ctx, name)
}

func (r *DindRunner) NetworkRemove(ctx context.Context, name string) error {
	err := r.Client.NetworkRemove(ctx, name)
	if isDindNotFound(err) {
		return nil
	}
	return err
}

func (r *DindRunner) ContainerCreate(ctx context.Context, name string, spec dind.ContainerSpec) (string, error) {
	return r.Client.ContainerCreate(ctx, name, spec)
}

func (r *DindRunner) ContainerStart(ctx context.Context, id string) error {
	return r.Client.ContainerStart(ctx, id)
}

func (r *DindRunner) ContainerRunning(ctx context.Context, id string) (bool, error) {
	return r.Client.ContainerRunning(ctx, id)
}

func (r *DindRunner) ContainerStop(ctx context.Context, id string, timeout time.Duration) error {
	err := r.Client.ContainerStop(ctx, id, timeout)
	if isDindNotFound(err) {
		return nil
	}
	return err
}

func (r *DindRunner) ContainerRemove(ctx context.Context, id string, force, removeVolumes bool) error {
	err := r.Client.ContainerRemoveWithVolumes(ctx, id, force, removeVolumes)
	if isDindNotFound(err) {
		return nil
	}
	return err
}

func (r *DindRunner) ContainerLogsLimited(ctx context.Context, id string, maxBytes int64) (string, error) {
	stdout, stderr, _, err := r.Client.ContainerLogsLimited(ctx, id, maxBytes)
	if err != nil {
		return "", err
	}
	return string(stdout) + string(stderr), nil
}

func (r *DindRunner) ContainerExec(ctx context.Context, id string, cmd, env []string, timeout time.Duration, maxBytes int64) (dind.ExecResult, error) {
	return r.Client.ContainerExec(ctx, id, cmd, env, timeout, maxBytes)
}

func isDindNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, dind.ErrNotFound) {
		return true
	}
	var apiErr *dind.APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return true
	}
	return false
}

type labRecord struct {
	runtime LabRuntime
	state   string
	cleanup *CleanupAttestation
}

// DindProvisioner provisions lazy isolated lab chains through a Runner.
type DindProvisioner struct {
	Runner    Runner
	Gate      func() bool
	Now       func() time.Time
	ReachHost string

	mu         sync.Mutex
	records    map[string]*labRecord
	usedPorts  map[int]bool
	nextSubnet int
}

func (p *DindProvisioner) nowUTC() time.Time {
	if p != nil && p.Now != nil {
		return p.Now().UTC()
	}
	return time.Now().UTC()
}

func (p *DindProvisioner) gateEnabled() bool {
	if p != nil && p.Gate != nil {
		return p.Gate()
	}
	return CryptoLabEnabled()
}

func (p *DindProvisioner) registerRuntime(rt LabRuntime) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.records == nil {
		p.records = map[string]*labRecord{}
	}
	if p.usedPorts == nil {
		p.usedPorts = map[int]bool{}
	}
	p.records[rt.ID] = &labRecord{runtime: rt, state: LabStateRunning}
	for _, port := range rt.HostPorts {
		p.usedPorts[port] = true
	}
}

func (p *DindProvisioner) allocatePortLocked(preferred int) int {
	if p.usedPorts == nil {
		p.usedPorts = map[int]bool{}
	}
	port := preferred
	for p.usedPorts[port] {
		port++
	}
	p.usedPorts[port] = true
	return port
}

func (p *DindProvisioner) allocateSubnetLocked() (int, string, error) {
	p.nextSubnet++
	if p.nextSubnet > 250 || p.nextSubnet < 1 {
		p.nextSubnet = 1
	}
	idx := p.nextSubnet
	subnet := fmt.Sprintf("10.250.%d.0/24", idx)
	return idx, subnet, nil
}

func (p *DindProvisioner) reachHost() string {
	if h := strings.TrimSpace(p.ReachHost); h != "" {
		return h
	}
	for _, key := range []string{"DOCKER_HOST", "PWNIX_DIND_HOST"} {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			continue
		}
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			h := u.Hostname()
			if h == "localhost" {
				return "127.0.0.1"
			}
			return h
		}
	}
	return "dind"
}

func (p *DindProvisioner) httpClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func ensureRegistryImage(ctx context.Context, runner Runner, ref, capability, skipCode string) error {
	present, err := runner.ImagePresent(ctx, ref)
	if err != nil {
		return &SkipError{Capability: capability, Code: skipCode, Detail: "image inspect failed"}
	}
	if present {
		return nil
	}
	if err := runner.PullImage(ctx, ref); err != nil {
		return &SkipError{Capability: capability, Code: skipCode, Detail: "image pull failed for " + ref}
	}
	present, err = runner.ImagePresent(ctx, ref)
	if err != nil || !present {
		return &SkipError{Capability: capability, Code: skipCode, Detail: "image unavailable after pull: " + ref}
	}
	return nil
}

func ensureFixtureImage(ctx context.Context, runner Runner) error {
	present, err := runner.ImagePresent(ctx, FixtureLabImageRef)
	if err != nil {
		return &SkipError{Capability: CapabilityFixtureTarget, Code: SkipFixtureImageUnavailable, Detail: "fixture image inspect failed"}
	}
	if present {
		labels, labelErr := runner.ImageLabels(ctx, FixtureLabImageRef)
		if labelErr == nil && labels[fixtureSourceLabel] == fixtureSourceChecksumValue {
			return nil
		}
		// Missing/mismatched provenance label: rebuild from the pinned source
		// below (never trust an unverified local image).
	}
	// Ensure both digest-pinned base images exist before the classic Docker
	// build API call (the builder does not pull missing FROM images itself).
	for _, base := range []string{FixtureBuildBaseImageRef, FixtureRunBaseImageRef} {
		basePresent, baseErr := runner.ImagePresent(ctx, base)
		if baseErr != nil {
			return &SkipError{Capability: CapabilityFixtureTarget, Code: SkipFixtureImageUnavailable, Detail: "fixture base image inspect failed"}
		}
		if !basePresent {
			if pullErr := runner.PullImage(ctx, base); pullErr != nil {
				return &SkipError{Capability: CapabilityFixtureTarget, Code: SkipFixtureImageUnavailable, Detail: "fixture base image pull failed for " + base}
			}
		}
	}
	contextTar, err := fixtureImageBuildContext()
	if err != nil {
		return &SkipError{Capability: CapabilityFixtureTarget, Code: SkipFixtureImageUnavailable, Detail: "fixture build context failed"}
	}
	if err := runner.BuildImage(ctx, bytes.NewReader(contextTar), fixtureImageBuildTag); err != nil {
		return &SkipError{Capability: CapabilityFixtureTarget, Code: SkipFixtureImageUnavailable, Detail: "fixture image build failed for " + FixtureLabImageRef + ": " + sanitizeLabError(err.Error())}
	}
	present, err = runner.ImagePresent(ctx, FixtureLabImageRef)
	if err != nil || !present {
		return &SkipError{Capability: CapabilityFixtureTarget, Code: SkipFixtureImageUnavailable, Detail: "fixture image missing after build"}
	}
	return nil
}

func fixtureImageBuildContext() ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	files := []struct {
		name string
		data []byte
	}{
		{"Dockerfile", []byte(fixtureImageDockerfile)},
		{"docker/crypto-lab-target/main.go", []byte(fixtureMainSource)},
	}
	for _, f := range files {
		hdr := &tar.Header{
			Name:     f.name,
			Mode:     0o644,
			Size:     int64(len(f.data)),
			ModTime:  time.Unix(0, 0).UTC(),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// FixtureImageSourceChecksum returns the sha256 checksum of the embedded
// fixture target main.go.
func FixtureImageSourceChecksum() string {
	sum := sha256.Sum256([]byte(fixtureMainSource))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func fixtureImageChecksum() string {
	return fixtureSourceChecksumValue
}

func newLabID() (string, error) {
	b := make([]byte, defaultLabIDHexBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := "lab-" + hex.EncodeToString(b)
	if !labIDRegexp.MatchString(id) {
		return "", errors.New("lab: generated invalid lab id")
	}
	return id, nil
}

func labLabels(id string, spec LabSpec, role string) map[string]string {
	return map[string]string{
		"pwnix.crypto.lab.id":       id,
		"pwnix.crypto.lab.kind":     spec.Kind,
		"pwnix.crypto.lab.chain":    string(spec.Chain),
		"pwnix.crypto.lab.network":  string(spec.Network),
		"pwnix.crypto.lab.role":     role,
		"pwnix.crypto.lab.lab_only": "true",
	}
}

func fixtureContainerSpec(networkName, staticIP string, mat fixtureMaterial, labels map[string]string) (dind.ContainerSpec, error) {
	pids := int64(64)
	spec := dind.ContainerSpec{
		Image:           FixtureLabImageRef,
		Env:             fixtureContainerEnv(mat),
		User:            "65532:65532",
		WorkingDir:      "/app",
		ReadOnlyRootfs:  true,
		Tmpfs:           map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=32m"},
		Memory:          128 << 20,
		NanoCPUs:        250_000_000,
		PidsLimit:       &pids,
		CapDrop:         []string{"ALL"},
		SecurityOpt:     []string{"no-new-privileges"},
		NetworkMode:     networkName,
		NetworkStaticIP: staticIP,
		Labels:          labels,
		AutoRemove:      false,
	}
	return spec, nil
}

func helperContainerSpec(networkName, staticIP string, labels map[string]string) dind.ContainerSpec {
	pids := int64(32)
	return dind.ContainerSpec{
		Image:           FixtureLabImageRef,
		Entrypoint:      []string{"/bin/sleep"},
		Cmd:             []string{"infinity"},
		User:            "65532:65532",
		WorkingDir:      "/tmp",
		ReadOnlyRootfs:  true,
		Tmpfs:           map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=16m"},
		Memory:          64 << 20,
		NanoCPUs:        100_000_000,
		PidsLimit:       &pids,
		CapDrop:         []string{"ALL"},
		SecurityOpt:     []string{"no-new-privileges"},
		NetworkMode:     networkName,
		NetworkStaticIP: staticIP,
		Labels:          labels,
		AutoRemove:      false,
	}
}

func fixtureContainerEnv(mat fixtureMaterial) []string {
	return []string{
		"PWNIX_CRYPTO_FIXTURE_CHAIN=" + string(mat.chain),
		"PWNIX_CRYPTO_FIXTURE_ADDR=0.0.0.0:8080",
		"PWNIX_CRYPTO_FIXTURE_CONFIG_B64=" + base64.StdEncoding.EncodeToString(mat.configJSON),
		"PWNIX_CRYPTO_FIXTURE_DEBUG_B64=" + base64.StdEncoding.EncodeToString(mat.debugLog),
	}
}

// Up provisions the requested lab chain lazily. It fails closed with a
// deterministic capability_unavailable skip when the gate is disabled, images
// are unpinned/unavailable, or the chain image cannot be provisioned. Any
// partial failure removes created containers and the internal network.
func (p *DindProvisioner) Up(ctx context.Context, spec LabSpec) (LabRuntime, error) {
	var zero LabRuntime
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !p.gateEnabled() {
		return zero, &SkipError{Capability: CapabilityCryptoLab, Code: SkipCryptoLabDisabled, Detail: "PWNIX_CRYPTO_LAB is not enabled"}
	}
	if spec.Network == impactproof.NetworkMainnet {
		return zero, ErrMainnetNotAllowed
	}
	if err := ValidateLabSpec(spec); err != nil {
		var skip *SkipError
		if errors.As(err, &skip) {
			return zero, skip
		}
		return zero, err
	}
	capability, skipCode, err := chainCapabilityAndSkip(spec.Kind)
	if err != nil {
		return zero, err
	}
	if !spec.ImagesPinned || !spec.ImagesArePinned() {
		return zero, &SkipError{Capability: capability, Code: SkipImageUnpinned, Detail: "lab images must be digest-pinned at execution"}
	}
	if p.Runner == nil {
		return zero, errors.New("lab: runner is not configured")
	}

	var chainImageRef string
	for _, ref := range spec.ImageRefs {
		if ref.Name == "fixture" {
			continue
		}
		chainImageRef = ref.Ref
		break
	}
	if chainImageRef == "" {
		return zero, &SkipError{Capability: capability, Code: SkipImageUnpinned, Detail: "missing chain image reference"}
	}
	if err := ensureRegistryImage(ctx, p.Runner, chainImageRef, capability, skipCode); err != nil {
		return zero, err
	}
	if err := ensureFixtureImage(ctx, p.Runner); err != nil {
		return zero, err
	}

	id, err := newLabID()
	if err != nil {
		return zero, err
	}
	networkName := "pwnix-crypto-lab-" + id
	p.mu.Lock()
	subnetIdx, subnet, err := p.allocateSubnetLocked()
	p.mu.Unlock()
	if err != nil {
		return zero, err
	}

	mat, err := generateFixtureMaterial(spec)
	if err != nil {
		return zero, err
	}

	fixtureIP := fmt.Sprintf("10.250.%d.10", subnetIdx)
	chainIP := fmt.Sprintf("10.250.%d.20", subnetIdx)
	helperIP := fmt.Sprintf("10.250.%d.30", subnetIdx)
	netLabels := map[string]string{
		"pwnix.crypto.lab.id":       id,
		"pwnix.crypto.lab.kind":     spec.Kind,
		"pwnix.crypto.lab.chain":    string(spec.Chain),
		"pwnix.crypto.lab.lab_only": "true",
	}
	networkID, err := p.Runner.NetworkCreate(ctx, dind.NetworkCreateOptions{
		Name:     networkName,
		Driver:   "bridge",
		Internal: true,
		Subnet:   subnet,
		Options: map[string]string{
			"com.docker.network.bridge.enable_ip_masquerade": "false",
		},
		Labels: netLabels,
	})
	if err != nil {
		return zero, fmt.Errorf("lab: create isolated internal network: %w", err)
	}
	_ = networkID

	createdIDs := make([]string, 0, 3)
	cleanupPartial := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var failures []string
		for _, cid := range createdIDs {
			if err := p.Runner.ContainerRemove(cleanupCtx, cid, true, true); err != nil {
				failures = append(failures, err.Error())
			}
		}
		if err := p.Runner.NetworkRemove(cleanupCtx, networkName); err != nil {
			failures = append(failures, err.Error())
		}
		if len(failures) > 0 {
			return fmt.Errorf("%w: %s", ErrCleanupFailed, strings.Join(failures, "; "))
		}
		return nil
	}
	fail := func(err error) (LabRuntime, error) {
		cleanupErr := cleanupPartial()
		if cleanupErr != nil {
			return zero, errors.Join(err, cleanupErr)
		}
		return zero, err
	}

	fixtureName := networkName + "-fixture"
	chainName := networkName + "-chain"
	helperName := networkName + "-helper"
	if !containerNameRegexp.MatchString(fixtureName) || !containerNameRegexp.MatchString(chainName) || !containerNameRegexp.MatchString(helperName) {
		return fail(errors.New("lab: generated invalid container name"))
	}

	fixtureSpec, err := fixtureContainerSpec(networkName, fixtureIP, mat, labLabels(id, spec, "fixture"))
	if err != nil {
		return fail(err)
	}
	fixtureID, err := p.Runner.ContainerCreate(ctx, fixtureName, fixtureSpec)
	if err != nil {
		return fail(fmt.Errorf("lab: create fixture container: %w", err))
	}
	createdIDs = append(createdIDs, fixtureID)
	if err := p.Runner.ContainerStart(ctx, fixtureID); err != nil {
		return fail(fmt.Errorf("lab: start fixture container: %w", err))
	}

	var chainSpec dind.ContainerSpec
	var bitcoinUser, bitcoinPass string
	switch spec.Kind {
	case KindEVMAnvil:
		chainSpec = evmContainerSpec(networkName, chainIP, labLabels(id, spec, "chain"))
	case KindSolanaValidator:
		chainSpec = solanaContainerSpec(networkName, chainIP, labLabels(id, spec, "chain"))
	case KindBitcoinRegtest:
		bitcoinUser, bitcoinPass, err = newBitcoinRPCSecret()
		if err != nil {
			return fail(err)
		}
		chainSpec = bitcoinContainerSpec(networkName, chainIP, bitcoinUser, bitcoinPass, labLabels(id, spec, "chain"))
	default:
		return fail(fmt.Errorf("lab: unsupported kind %q", spec.Kind))
	}
	chainID, err := p.Runner.ContainerCreate(ctx, chainName, chainSpec)
	if err != nil {
		return fail(fmt.Errorf("lab: create chain container: %w", err))
	}
	createdIDs = append(createdIDs, chainID)
	if err := p.Runner.ContainerStart(ctx, chainID); err != nil {
		return fail(fmt.Errorf("lab: start chain container: %w", err))
	}

	helperSpec := helperContainerSpec(networkName, helperIP, labLabels(id, spec, "helper"))
	helperID, err := p.Runner.ContainerCreate(ctx, helperName, helperSpec)
	if err != nil {
		return fail(fmt.Errorf("lab: create helper container: %w", err))
	}
	createdIDs = append(createdIDs, helperID)
	if err := p.Runner.ContainerStart(ctx, helperID); err != nil {
		return fail(fmt.Errorf("lab: start helper container: %w", err))
	}

	// All lab HTTP traffic (provisioning, readiness and Task 5 adapter
	// inspection) goes through the fixed-argv helper exec inside the isolated
	// internal lab network; no host port is published and the lab network has
	// no external egress.
	transport := &helperRoundTripper{runner: p.Runner, helperID: helperID, timeout: 30 * time.Second}
	httpClient := &http.Client{Timeout: 60 * time.Second, Transport: transport}
	fixtureURL := fmt.Sprintf("http://%s:8080", fixtureIP)
	rpcURL := fmt.Sprintf("http://%s:%d", chainIP, rpcContainerPort(spec.Kind))
	deadline := time.Now().Add(spec.Timeout)
	if deadlineFromCtx, ok := ctx.Deadline(); ok && deadlineFromCtx.Before(deadline) {
		deadline = deadlineFromCtx
	}

	if err := waitFixtureReady(ctx, httpClient, fixtureURL+"/healthz", deadline); err != nil {
		return fail(fmt.Errorf("lab: fixture target did not become ready: %w", err))
	}

	var expectedGenesis string
	switch spec.Kind {
	case KindEVMAnvil:
		if err := waitEVMReady(ctx, httpClient, rpcURL, deadline); err != nil {
			return fail(err)
		}
		if err := provisionEVMState(ctx, httpClient, rpcURL, mat); err != nil {
			return fail(fmt.Errorf("lab: provision EVM chain state: %w", err))
		}
	case KindSolanaValidator:
		if err := waitSolanaReady(ctx, httpClient, rpcURL, deadline); err != nil {
			return fail(err)
		}
		genesis, err := provisionSolanaState(ctx, httpClient, rpcURL, mat)
		if err != nil {
			return fail(fmt.Errorf("lab: provision Solana chain state: %w", err))
		}
		expectedGenesis = genesis
	case KindBitcoinRegtest:
		if err := waitBitcoinReady(ctx, httpClient, rpcURL, bitcoinUser, bitcoinPass, deadline); err != nil {
			return fail(err)
		}
		if err := provisionBitcoinState(ctx, httpClient, rpcURL, bitcoinUser, bitcoinPass, mat); err != nil {
			return fail(fmt.Errorf("lab: provision Bitcoin chain state: %w", err))
		}
	}

	// Confirm fixture config is actually served and matches the generated
	// material before returning a runtime.
	configBody, status, err := fetchLabURL(ctx, httpClient, fixtureURL+"/config.json", "", "")
	if err != nil || status != http.StatusOK || !bytes.Equal(configBody, mat.configJSON) {
		if err == nil {
			err = fmt.Errorf("fixture config mismatch or status %d", status)
		}
		return fail(fmt.Errorf("lab: fixture target config check failed: %w", err))
	}

	now := p.nowUTC()
	tokenAddrs := make([]string, 0, len(mat.tokens))
	for _, tok := range mat.tokens {
		tokenAddrs = append(tokenAddrs, tok.Address)
	}
	rt := LabRuntime{
		ID:                id,
		Kind:              spec.Kind,
		Chain:             spec.Chain,
		Network:           networkName,
		RPCURL:            rpcURL,
		VerifierRPCURL:    rpcURL,
		InternalRPCURL:    rpcURL,
		FixtureURL:        fixtureURL,
		FixtureArtifactID: "lab-fixture-" + id,
		ContainerIDs:      []string{fixtureID, chainID, helperID},
		Containers:        map[string]string{"fixture": fixtureID, "chain": chainID, "helper": helperID},
		WalletAddress:     mat.walletAddress,
		WalletKeyRef:      spec.WalletKeyRef,
		TokenAddresses:    tokenAddrs,
		ExpectedGenesis:   expectedGenesis,
		RPCAuthUser:       bitcoinUser,
		RPCAuthPass:       bitcoinPass,
		HTTPClient:        httpClient,
		httpTransport:     transport,
		CreatedAt:         now,
	}
	p.registerRuntime(rt)
	return rt, nil
}

func rpcContainerPort(kind string) int {
	switch kind {
	case KindEVMAnvil:
		return 8545
	case KindSolanaValidator:
		return 8899
	case KindBitcoinRegtest:
		return 18443
	default:
		return 0
	}
}

func waitFixtureReady(ctx context.Context, client *http.Client, target string, deadline time.Time) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, status, err := fetchLabURL(ctx, client, target, "", "")
		if err == nil && status == http.StatusOK {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timeout waiting for fixture target health")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func waitEVMReady(ctx context.Context, client *http.Client, rpcURL string, deadline time.Time) error {
	rpc := &labRPCClient{url: rpcURL, httpClient: client}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var chainID string
		if err := rpc.Call(ctx, "eth_chainId", nil, &chainID); err == nil {
			if parsed, err := strconv.ParseInt(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(chainID)), "0x"), 16, 64); err == nil && parsed == 31337 {
				return nil
			}
			return fmt.Errorf("lab: Anvil RPC reported unexpected chain id %q", chainID)
		}
		if time.Now().After(deadline) {
			return errors.New("timeout waiting for Anvil RPC readiness")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func waitSolanaReady(ctx context.Context, client *http.Client, rpcURL string, deadline time.Time) error {
	rpc := &labRPCClient{url: rpcURL, httpClient: client}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var genesis string
		if err := rpc.Call(ctx, "getGenesisHash", nil, &genesis); err == nil && strings.TrimSpace(genesis) != "" {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timeout waiting for solana-test-validator RPC readiness")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func waitBitcoinReady(ctx context.Context, client *http.Client, rpcURL, user, pass string, deadline time.Time) error {
	rpc := &labRPCClient{url: rpcURL, user: user, pass: pass, httpClient: client}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var info struct {
			Chain string `json:"chain"`
		}
		if err := rpc.Call(ctx, "getblockchaininfo", nil, &info); err == nil {
			if info.Chain == "regtest" {
				return nil
			}
			return fmt.Errorf("lab: bitcoind reported unexpected chain %q", info.Chain)
		}
		if time.Now().After(deadline) {
			return errors.New("timeout waiting for bitcoind regtest RPC readiness")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// Down tears down a lab and returns a cleanup_failed error (wrapping
// ErrCleanupFailed) when container or network removal fails. Evidence is
// retained by reference in the attestation.
func (p *DindProvisioner) Down(ctx context.Context, id string) error {
	_, err := p.DownWithAttestation(ctx, id, CleanupOptions{})
	return err
}

// DownWithAttestation performs teardown and returns the cleanup attestation.
func (p *DindProvisioner) DownWithAttestation(ctx context.Context, id string, opts CleanupOptions) (CleanupAttestation, error) {
	var zero CleanupAttestation
	if ctx == nil {
		ctx = context.Background()
	}
	p.mu.Lock()
	rec, ok := p.records[id]
	if !ok {
		p.mu.Unlock()
		return zero, ErrLabNotFound
	}
	rt := rec.runtime
	p.mu.Unlock()

	started := p.nowUTC()
	att := CleanupAttestation{
		LabID:            id,
		Network:          rt.Network,
		ContainerIDs:     append([]string(nil), rt.ContainerIDs...),
		EvidenceRetained: append([]string(nil), opts.EvidenceIDs...),
		CustodyHead:      opts.CustodyHead,
		Purged:           opts.Purged,
		StartedAt:        started,
	}
	var failures []string
	roles := make([]string, 0, len(rt.Containers))
	for role := range rt.Containers {
		roles = append(roles, role)
	}
	if len(roles) == 0 && len(rt.ContainerIDs) > 0 {
		for i, cid := range rt.ContainerIDs {
			roles = append(roles, fmt.Sprintf("container-%d", i))
			if rt.Containers == nil {
				rt.Containers = map[string]string{}
			}
			rt.Containers[fmt.Sprintf("container-%d", i)] = cid
		}
	}
	sort.Strings(roles)
	for _, role := range roles {
		cid := rt.Containers[role]
		if cid == "" {
			continue
		}
		att.Steps = append(att.Steps, "stop_container:"+role+":"+cid)
		if err := p.Runner.ContainerStop(ctx, cid, 5*time.Second); err != nil && !isDindNotFound(err) {
			failures = append(failures, fmt.Sprintf("stop %s: %v", role, err))
		}
		att.Steps = append(att.Steps, "remove_container:"+role+":"+cid)
		if err := p.Runner.ContainerRemove(ctx, cid, true, true); err != nil {
			failures = append(failures, fmt.Sprintf("remove %s: %v", role, err))
			continue
		}
		att.ContainersStopped = append(att.ContainersStopped, cid)
	}
	if rt.Network != "" {
		att.Steps = append(att.Steps, "remove_network:"+rt.Network)
		if err := p.Runner.NetworkRemove(ctx, rt.Network); err != nil {
			failures = append(failures, fmt.Sprintf("remove network: %v", err))
		} else {
			att.NetworkRemoved = true
		}
	}
	att.CompletedAt = p.nowUTC()
	if len(failures) > 0 {
		att.Failed = true
		att.FailureReason = SkipCleanupFailed
		att.FailureDetail = strings.Join(failures, "; ")
	} else {
		att.FailureReason = ""
	}

	p.mu.Lock()
	if rec, ok := p.records[id]; ok {
		rec.cleanup = &att
		if att.Failed {
			rec.state = LabStateCleanupFailed
		} else {
			rec.state = LabStateStopped
			for _, port := range rec.runtime.HostPorts {
				delete(p.usedPorts, port)
			}
		}
		rec.runtime.ContainerIDs = nil
	}
	p.mu.Unlock()

	if att.Failed {
		return att, fmt.Errorf("%w: %s", ErrCleanupFailed, att.FailureDetail)
	}
	return att, nil
}

// Attestation returns the last cleanup attestation for id.
func (p *DindProvisioner) Attestation(id string) (CleanupAttestation, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec, ok := p.records[id]
	if !ok || rec.cleanup == nil {
		return CleanupAttestation{}, false
	}
	return *rec.cleanup, true
}

// Status reports truthful container/network state for a lab id.
func (p *DindProvisioner) Status(ctx context.Context, id string) (LabStatus, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	status := LabStatus{ID: id, State: LabStateMissing, CheckedAt: p.nowUTC()}
	p.mu.Lock()
	rec, ok := p.records[id]
	if !ok {
		p.mu.Unlock()
		return status, nil
	}
	rt := rec.runtime
	state := rec.state
	var cleanup *CleanupAttestation
	if rec.cleanup != nil {
		copyAtt := *rec.cleanup
		cleanup = &copyAtt
	}
	p.mu.Unlock()

	status.Cleanup = cleanup
	status.Containers = map[string]bool{}
	status.ContainerIDs = append([]string(nil), rt.ContainerIDs...)
	if state == LabStateCleanupFailed {
		status.State = LabStateCleanupFailed
		status.Running = false
		if p.Runner != nil && rt.Network != "" {
			present, err := p.Runner.NetworkInspect(ctx, rt.Network)
			if err == nil {
				status.NetworkPresent = present
			}
		}
		return status, nil
	}
	anyRunning := false
	for role, cid := range rt.Containers {
		if cid == "" {
			continue
		}
		running := false
		if p.Runner != nil {
			if r, err := p.Runner.ContainerRunning(ctx, cid); err == nil {
				running = r
			}
		}
		status.Containers[role] = running
		if running {
			anyRunning = true
		}
	}
	if p.Runner != nil && rt.Network != "" {
		if present, err := p.Runner.NetworkInspect(ctx, rt.Network); err == nil {
			status.NetworkPresent = present
		}
	}
	status.Running = anyRunning
	if anyRunning || state == LabStateRunning {
		status.State = LabStateRunning
	} else {
		status.State = LabStateStopped
		if state == LabStateStopped {
			status.State = LabStateStopped
		}
	}
	return status, nil
}

// helperRoundTripper executes one bounded HTTP request inside the isolated lab
// network via fixed-argv Docker exec on the helper container, so no host port
// is published and the internal lab network keeps no external egress.
type helperRoundTripper struct {
	runner   Runner
	helperID string
	timeout  time.Duration
}

func (t *helperRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("lab helper: invalid request")
	}
	ctx := req.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	scheme := strings.ToLower(req.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, errors.New("lab helper: unsupported URL scheme")
	}
	var body []byte
	if req.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(req.Body, (1<<20)+1))
		_ = req.Body.Close()
		if err != nil || len(raw) > 1<<20 {
			return nil, errors.New("lab helper: request body too large")
		}
		body = raw
	}
	env := []string{
		"PWNIX_CRYPTO_HTTP_METHOD=" + method,
		"PWNIX_CRYPTO_HTTP_URL=" + req.URL.String(),
		"PWNIX_CRYPTO_HTTP_CONTENT_TYPE=" + req.Header.Get("Content-Type"),
		"PWNIX_CRYPTO_HTTP_ACCEPT=" + req.Header.Get("Accept"),
	}
	if len(body) > 0 {
		env = append(env, "PWNIX_CRYPTO_HTTP_BODY_B64="+base64.StdEncoding.EncodeToString(body))
	}
	if auth := req.Header.Get("Authorization"); auth != "" {
		env = append(env, "PWNIX_CRYPTO_HTTP_AUTHORIZATION="+auth)
	}
	if t.runner == nil || strings.TrimSpace(t.helperID) == "" {
		return nil, errors.New("lab helper: not configured")
	}
	timeout := t.timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	res, err := t.runner.ContainerExec(ctx, t.helperID,
		[]string{"/usr/local/bin/pwnix-crypto-lab-target", "--http-do"},
		env, timeout, 12<<20)
	if err != nil {
		return nil, fmt.Errorf("lab helper http %s exec failed", method)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("lab helper http %s failed", method)
	}
	var envelope struct {
		Status      int    `json:"status"`
		ContentType string `json:"content_type"`
		BodyB64     string `json:"body_b64"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(res.Stdout), &envelope); err != nil || envelope.Status < 100 || envelope.Status > 599 {
		return nil, fmt.Errorf("lab helper http %s returned invalid response", method)
	}
	respBody, err := base64.StdEncoding.DecodeString(envelope.BodyB64)
	if err != nil {
		return nil, fmt.Errorf("lab helper http %s returned invalid body", method)
	}
	header := make(http.Header)
	if envelope.ContentType != "" {
		header.Set("Content-Type", envelope.ContentType)
	}
	return &http.Response{
		StatusCode:    envelope.Status,
		Status:        fmt.Sprintf("%d %s", envelope.Status, http.StatusText(envelope.Status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(respBody)),
		ContentLength: int64(len(respBody)),
		Request:       req,
	}, nil
}

// labRPCClient is a bounded JSON-RPC 2.0 client used only for lab
// provisioning/readiness checks. It never uses package-level HTTP helpers.
type labRPCClient struct {
	url        string
	user, pass string
	httpClient *http.Client
	nextID     int64
}

func (c *labRPCClient) Call(ctx context.Context, method string, params any, out any) error {
	raw, err := c.callRaw(ctx, method, params)
	if err != nil {
		return err
	}
	if out != nil {
		if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
			return fmt.Errorf("lab rpc %s returned null result", method)
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("lab rpc %s decode result: %w", method, err)
		}
	}
	return nil
}

func (c *labRPCClient) callRaw(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if c.httpClient == nil {
		c.httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	c.nextID++
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      c.nextID,
		"method":  method,
	}
	if params != nil {
		payload["params"] = params
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.user != "" || c.pass != "" {
		req.SetBasicAuth(c.user, c.pass)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("lab rpc %s request failed", method)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("lab rpc %s response read failed", method)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("lab rpc %s returned http status %d", method, resp.StatusCode)
	}
	var parsed struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("lab rpc %s returned malformed json", method)
	}
	if parsed.Error != nil {
		return nil, fmt.Errorf("lab rpc %s error %d: %s", method, parsed.Error.Code, sanitizeLabError(parsed.Error.Message))
	}
	return parsed.Result, nil
}

func sanitizeLabError(msg string) string {
	msg = strings.TrimSpace(msg)
	if len(msg) > 256 {
		msg = msg[:256]
	}
	for _, r := range msg {
		if r < 0x20 || r == 0x7f {
			return "rpc error"
		}
	}
	return msg
}

func fetchLabURL(ctx context.Context, client *http.Client, rawURL, user, pass string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

// basicAuthTransport adds lab-only HTTP Basic auth (used for bitcoind regtest
// RPC) while preserving the injected base transport.
type basicAuthTransport struct {
	user, pass string
	base       http.RoundTripper
}

func (t *basicAuthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.SetBasicAuth(t.user, t.pass)
	base := t.base
	if base == nil {
		base = &http.Transport{Proxy: nil}
	}
	return base.RoundTrip(clone)
}

// RPCHTTPClient returns an HTTP client that adds lab-only Basic auth for the
// bitcoind regtest endpoint. It is never used for mainnet/testnet.
func RPCHTTPClient(user, pass string) *http.Client {
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: &basicAuthTransport{user: user, pass: pass, base: &http.Transport{Proxy: nil}},
	}
}

// 32-byte random helper for lab-only credentials and IDs.
func randomHexBytes(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
