package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"pwnix/internal/artifacts"
	"pwnix/internal/cryptoproof"
	"pwnix/internal/cryptoproof/bitcoin"
	"pwnix/internal/cryptoproof/evm"
	"pwnix/internal/cryptoproof/solana"
	"pwnix/internal/dind"
	"pwnix/internal/domain"
	"pwnix/internal/evidence"
	"pwnix/internal/impactproof"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

// fakeRunner is an in-memory Runner used only by ungated unit tests. It never
// contacts Docker or any external service.
type fakeRunner struct {
	mu sync.Mutex

	images        map[string]bool
	labels        map[string]map[string]string
	pullErr       map[string]error
	buildErr      error
	built         []string
	pulled        []string
	presentChecks []string

	networks          map[string]bool
	networkCreateErr  error
	networkRemoveErr  error
	networksCreated   []dind.NetworkCreateOptions
	networksRemoved   []string
	containers        map[string]dind.ContainerSpec
	containerRunning  map[string]bool
	containersCreated []string
	containersStopped []string
	containersRemoved []string
	stopErr           error
	removeErr         error
	createSpecs       map[string]dind.ContainerSpec
	execResult        dind.ExecResult
	execErr           error
	execCalls         [][]string
	logs              string
	pingErr           error
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{
		images:           map[string]bool{},
		labels:           map[string]map[string]string{},
		pullErr:          map[string]error{},
		networks:         map[string]bool{},
		containers:       map[string]dind.ContainerSpec{},
		containerRunning: map[string]bool{},
		createSpecs:      map[string]dind.ContainerSpec{},
	}
}

func (f *fakeRunner) Ping(context.Context) error { return f.pingErr }

func (f *fakeRunner) ImagePresent(_ context.Context, ref string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.presentChecks = append(f.presentChecks, ref)
	return f.images[ref], nil
}

func (f *fakeRunner) ImageLabels(_ context.Context, ref string) (map[string]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.images[ref] {
		return nil, errors.New("image not found")
	}
	out := map[string]string{}
	for k, v := range f.labels[ref] {
		out[k] = v
	}
	return out, nil
}

func (f *fakeRunner) PullImage(_ context.Context, ref string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pulled = append(f.pulled, ref)
	if err := f.pullErr[ref]; err != nil {
		return err
	}
	f.images[ref] = true
	return nil
}

func (f *fakeRunner) BuildImage(_ context.Context, r io.Reader, tag string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, _ = io.Copy(io.Discard, r)
	f.built = append(f.built, tag)
	if f.buildErr != nil {
		return f.buildErr
	}
	f.images[tag] = true
	return nil
}

func (f *fakeRunner) NetworkCreate(_ context.Context, opts dind.NetworkCreateOptions) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.networkCreateErr != nil {
		return "", f.networkCreateErr
	}
	f.networks[opts.Name] = true
	f.networksCreated = append(f.networksCreated, opts)
	return "net-" + opts.Name, nil
}

func (f *fakeRunner) NetworkInspect(_ context.Context, name string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.networks[name], nil
}

func (f *fakeRunner) NetworkRemove(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.networksRemoved = append(f.networksRemoved, name)
	if f.networkRemoveErr != nil {
		return f.networkRemoveErr
	}
	delete(f.networks, name)
	return nil
}

func (f *fakeRunner) ContainerCreate(_ context.Context, name string, spec dind.ContainerSpec) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := "cid-" + name
	f.containers[id] = spec
	f.createSpecs[id] = spec
	f.containerRunning[id] = false
	f.containersCreated = append(f.containersCreated, id)
	return id, nil
}

func (f *fakeRunner) ContainerStart(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.containerRunning[id] = true
	return nil
}

func (f *fakeRunner) ContainerRunning(_ context.Context, id string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.containerRunning[id], nil
}

func (f *fakeRunner) ContainerStop(_ context.Context, id string, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stopErr != nil {
		return f.stopErr
	}
	f.containersStopped = append(f.containersStopped, id)
	f.containerRunning[id] = false
	return nil
}

func (f *fakeRunner) ContainerRemove(_ context.Context, id string, _, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.removeErr != nil {
		return f.removeErr
	}
	f.containersRemoved = append(f.containersRemoved, id)
	delete(f.containers, id)
	delete(f.containerRunning, id)
	return nil
}

func (f *fakeRunner) ContainerLogsLimited(context.Context, string, int64) (string, error) {
	return f.logs, nil
}

func (f *fakeRunner) ContainerExec(_ context.Context, _ string, cmd, _ []string, _ time.Duration, _ int64) (dind.ExecResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.execCalls = append(f.execCalls, append([]string(nil), cmd...))
	return f.execResult, f.execErr
}

func labTestProvisioner(r Runner) *DindProvisioner {
	p := &DindProvisioner{
		Runner: r,
		Gate:   func() bool { return true },
		Now:    func() time.Time { return time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC) },
	}
	return p
}

func TestLabSpecsNeverMainnetAndImagesPinned(t *testing.T) {
	specs := []struct {
		name      string
		spec      LabSpec
		cap       string
		tokenCnt  int
		utxoCount int
	}{
		{"evm", EVMSpec(3), CapabilityAnvil, 3, 0},
		{"solana", SolanaSpec(2), CapabilitySolanaValidator, 2, 0},
		{"bitcoin", BitcoinSpec(3), CapabilityBitcoind, 0, 3},
	}
	for _, tc := range specs {
		t.Run(tc.name, func(t *testing.T) {
			spec := tc.spec
			require.NotEqual(t, impactproof.NetworkMainnet, spec.Network)
			require.Equal(t, impactproof.NetworkLabLocal, spec.Network)
			require.False(t, spec.Network.Valid() && spec.Network == impactproof.NetworkMainnet)
			require.NotEmpty(t, spec.Timeout)
			require.True(t, spec.ImagesPinned, "lab images must be digest-pinned at execution")
			require.NotEmpty(t, spec.Kind)
			require.NotEmpty(t, spec.WalletKeyRef)
			require.NotEmpty(t, spec.ImageRefs)
			require.True(t, spec.ImagesArePinned(), "ImagesPinned must match the image pin audit")
			for _, ref := range spec.ImageRefs {
				require.NotEmpty(t, ref.Name)
				require.NotEmpty(t, ref.Ref)
				require.False(t, strings.Contains(strings.ToLower(ref.Ref), ":latest"), "latest tag rejected: %s", ref)
				if ref.DigestPinned {
					require.Regexp(t, regexp.MustCompile(`@sha256:[0-9a-f]{64}$`), ref.Ref)
				} else {
					require.True(t, ref.BuildInputsPinned, "non-registry image %s requires digest-pinned build inputs", ref.Ref)
					require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), ref.Checksum)
				}
			}
			require.NotEmpty(t, tc.cap)
			require.Equal(t, tc.tokenCnt, len(spec.Tokens))
			require.Equal(t, tc.utxoCount, spec.UTXOCount)
		})
	}

	// An unpinned (tag-only) image makes ImagesPinned false and Up fails with
	// an exact capability skip before touching Docker.
	unpinned := EVMSpec(3)
	unpinned.ImageRefs[0].Ref = "ghcr.io/foundry-rs/foundry:stable"
	unpinned.ImageRefs[0].DigestPinned = false
	unpinned.ImagesPinned = unpinned.ImagesArePinned()
	require.False(t, unpinned.ImagesPinned)
	runner := newFakeRunner()
	p := labTestProvisioner(runner)
	_, err := p.Up(context.Background(), unpinned)
	var skip *SkipError
	require.ErrorAs(t, err, &skip)
	require.Equal(t, "capability_unavailable:image_unpinned", skip.Reason())
	require.Empty(t, runner.presentChecks)
	require.Empty(t, runner.networksCreated)

	// Mutating the flag without fixing the refs still fails closed.
	lying := EVMSpec(3)
	lying.ImageRefs[0].Ref = "ghcr.io/foundry-rs/foundry:stable"
	lying.ImagesPinned = true
	_, err = p.Up(context.Background(), lying)
	require.ErrorAs(t, err, &skip)
	require.Equal(t, "capability_unavailable:image_unpinned", skip.Reason())
}

func TestLabMissingImageSkip(t *testing.T) {
	cases := []struct {
		name string
		spec LabSpec
		code string
	}{
		{"evm", EVMSpec(3), SkipAnvilImageUnavailable},
		{"solana", SolanaSpec(2), SkipSolanaValidatorImageUnavailable},
		{"bitcoin", BitcoinSpec(3), SkipBitcoindImageUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := newFakeRunner()
			runner.pullErr[tc.spec.ImageRefs[0].Ref] = errors.New("registry unavailable")
			p := labTestProvisioner(runner)
			rt, err := p.Up(context.Background(), tc.spec)
			require.Error(t, err)
			require.Zero(t, rt)
			var skip *SkipError
			require.ErrorAs(t, err, &skip)
			require.Equal(t, "capability_unavailable:"+tc.code, skip.Reason())
			require.Contains(t, err.Error(), "capability_unavailable:"+tc.code)
			require.Empty(t, runner.networksCreated, "no network may be created when an image is unavailable")
			require.Empty(t, runner.containersCreated, "no fake runtime/proof may be created")
			require.Len(t, runner.presentChecks, 1)
		})
	}

	t.Run("fixture build image unavailable", func(t *testing.T) {
		spec := EVMSpec(3)
		runner := newFakeRunner()
		runner.images[spec.ImageRefs[0].Ref] = true
		runner.buildErr = errors.New("base image pull denied")
		p := labTestProvisioner(runner)
		rt, err := p.Up(context.Background(), spec)
		require.Error(t, err)
		require.Zero(t, rt)
		var skip *SkipError
		require.ErrorAs(t, err, &skip)
		require.Equal(t, "capability_unavailable:"+SkipFixtureImageUnavailable, skip.Reason())
		require.Empty(t, runner.networksCreated)
		require.Empty(t, runner.containersCreated)
	})

	t.Run("gate disabled makes no docker calls", func(t *testing.T) {
		runner := newFakeRunner()
		p := &DindProvisioner{
			Runner: runner,
			Gate:   func() bool { return false },
			Now:    func() time.Time { return time.Now().UTC() },
		}
		rt, err := p.Up(context.Background(), EVMSpec(3))
		require.Error(t, err)
		require.Zero(t, rt)
		var skip *SkipError
		require.ErrorAs(t, err, &skip)
		require.Equal(t, "capability_unavailable:"+SkipCryptoLabDisabled, skip.Reason())
		require.Empty(t, runner.presentChecks)
		require.Empty(t, runner.pulled)
		require.Empty(t, runner.networksCreated)
		require.Empty(t, runner.containersCreated)
	})

	t.Run("mainnet spec rejected", func(t *testing.T) {
		runner := newFakeRunner()
		spec := EVMSpec(3)
		spec.Network = impactproof.NetworkMainnet
		p := labTestProvisioner(runner)
		_, err := p.Up(context.Background(), spec)
		require.ErrorIs(t, err, ErrMainnetNotAllowed)
		require.Empty(t, runner.presentChecks)
	})
}

func TestLabCleanup(t *testing.T) {
	const custodyHead = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	runner := newFakeRunner()
	p := labTestProvisioner(runner)
	rt := LabRuntime{
		ID:           "lab-clean-1",
		Kind:         KindEVMAnvil,
		Chain:        impactproof.ChainEVM,
		Network:      "pwnix-crypto-lab-lab-clean-1",
		RPCURL:       "http://dind:18545",
		FixtureURL:   "http://dind:18080",
		ContainerIDs: []string{"cid-fixture", "cid-chain"},
		Containers:   map[string]string{"fixture": "cid-fixture", "chain": "cid-chain"},
		CreatedAt:    time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC),
	}
	runner.containers["cid-fixture"] = dind.ContainerSpec{Image: EVMImageRef}
	runner.containers["cid-chain"] = dind.ContainerSpec{Image: EVMImageRef}
	runner.containerRunning["cid-fixture"] = true
	runner.containerRunning["cid-chain"] = true
	runner.networks[rt.Network] = true
	p.registerRuntime(rt)

	att, err := p.DownWithAttestation(context.Background(), rt.ID, CleanupOptions{
		EvidenceIDs: []string{"cap-fixture-1", "cap-tx-2"},
		CustodyHead: custodyHead,
	})
	require.NoError(t, err)
	require.Equal(t, rt.ID, att.LabID)
	require.Equal(t, rt.Network, att.Network)
	require.ElementsMatch(t, []string{"cid-fixture", "cid-chain"}, att.ContainersStopped)
	require.ElementsMatch(t, []string{"cid-fixture", "cid-chain"}, att.ContainerIDs)
	require.True(t, att.NetworkRemoved)
	require.Equal(t, []string{"cap-fixture-1", "cap-tx-2"}, att.EvidenceRetained)
	require.Equal(t, custodyHead, att.CustodyHead)
	require.False(t, att.Purged)
	require.False(t, att.Failed)
	require.Empty(t, att.FailureReason)
	require.NotEmpty(t, att.Steps)
	require.False(t, att.StartedAt.IsZero())
	require.False(t, att.CompletedAt.IsZero())
	require.ElementsMatch(t, []string{"cid-fixture", "cid-chain"}, runner.containersStopped)
	require.ElementsMatch(t, []string{"cid-fixture", "cid-chain"}, runner.containersRemoved)
	require.Equal(t, []string{rt.Network}, runner.networksRemoved)
	require.False(t, runner.networks[rt.Network])
	require.Empty(t, runner.containers)

	status, err := p.Status(context.Background(), rt.ID)
	require.NoError(t, err)
	require.Equal(t, LabStateStopped, status.State)
	require.False(t, status.Running)
	require.False(t, status.NetworkPresent)
	require.NotNil(t, status.Cleanup)
	require.False(t, status.Cleanup.Failed)
	require.Equal(t, att.CustodyHead, status.Cleanup.CustodyHead)

	// Cleanup failure is reported deterministically as cleanup_failed and
	// blocks new runs for the same lab record until resolved.
	failRunner := newFakeRunner()
	failRunner.networkRemoveErr = errors.New("network busy")
	failP := labTestProvisioner(failRunner)
	failRT := rt
	failRT.ID = "lab-clean-2"
	failRT.Network = "pwnix-crypto-lab-lab-clean-2"
	failRunner.containers["cid-fixture-2"] = dind.ContainerSpec{Image: EVMImageRef}
	failRunner.containers["cid-chain-2"] = dind.ContainerSpec{Image: EVMImageRef}
	failRunner.containerRunning["cid-fixture-2"] = true
	failRunner.containerRunning["cid-chain-2"] = true
	failRunner.networks[failRT.Network] = true
	failRT.ContainerIDs = []string{"cid-fixture-2", "cid-chain-2"}
	failRT.Containers = map[string]string{"fixture": "cid-fixture-2", "chain": "cid-chain-2"}
	failP.registerRuntime(failRT)

	attFail, err := failP.DownWithAttestation(context.Background(), failRT.ID, CleanupOptions{EvidenceIDs: []string{"cap-keep"}})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrCleanupFailed)
	require.Contains(t, err.Error(), "cleanup_failed")
	require.True(t, attFail.Failed)
	require.Equal(t, "cleanup_failed", attFail.FailureReason)
	require.False(t, attFail.NetworkRemoved)
	require.ElementsMatch(t, []string{"cid-fixture-2", "cid-chain-2"}, attFail.ContainersStopped)
	require.Equal(t, []string{"cap-keep"}, attFail.EvidenceRetained)
	require.True(t, failRunner.networks[failRT.Network], "failed network removal leaves network state truthful")

	failStatus, err := failP.Status(context.Background(), failRT.ID)
	require.NoError(t, err)
	require.Equal(t, LabStateCleanupFailed, failStatus.State)
	require.NotNil(t, failStatus.Cleanup)
	require.True(t, failStatus.Cleanup.Failed)
	require.Equal(t, "cleanup_failed", failStatus.Cleanup.FailureReason)

	// A missing lab is reported as missing, not running.
	missing, err := failP.Status(context.Background(), "lab-does-not-exist")
	require.NoError(t, err)
	require.Equal(t, LabStateMissing, missing.State)
	require.False(t, missing.Running)
}

func yamlStringList(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		return []string{x}
	default:
		return nil
	}
}

func yamlMap(t *testing.T, v any, label string) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	require.True(t, ok, "%s must be a map", label)
	return m
}

func hasResourceCaps(svc map[string]any) bool {
	mem := svc["mem_limit"] != nil
	cpu := svc["cpus"] != nil
	pids := svc["pids_limit"] != nil
	if deploy, ok := svc["deploy"].(map[string]any); ok {
		if res, ok := deploy["resources"].(map[string]any); ok {
			if lim, ok := res["limits"].(map[string]any); ok {
				mem = mem || lim["memory"] != nil
				cpu = cpu || lim["cpus"] != nil
				pids = pids || lim["pids"] != nil
			}
		}
	}
	return mem && cpu && pids
}

func TestBitcoinLabSpecEnablesTxIndex(t *testing.T) {
	spec := bitcoinContainerSpec("crypto-lab-net-test", "10.0.0.2", "user", "pass", map[string]string{})
	require.Contains(t, spec.Cmd, "-txindex=1", "bitcoind must enable txindex so confirmed getrawtransaction receipts work")
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "compose.yaml"))
	require.NoError(t, err)
	require.Contains(t, string(data), "-txindex=1", "compose crypto-lab-bitcoin must enable txindex")
}

func TestLabIsolationNoEgress(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "compose.yaml"))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(data, &doc))
	services := yamlMap(t, doc["services"], "services")
	networks := yamlMap(t, doc["networks"], "networks")

	labNet := yamlMap(t, networks["crypto-lab-net"], "crypto-lab-net")
	require.Equal(t, true, labNet["internal"], "crypto-lab-net must be internal (no external egress)")
	require.NotContains(t, strings.ToLower(string(data)), "docker.sock")

	required := []string{
		"crypto-lab-evm",
		"crypto-lab-solana",
		"crypto-lab-bitcoin",
		"crypto-lab-fixture",
		"crypto-tools-evm",
		"crypto-tools-solana",
		"crypto-tools-bitcoin",
	}
	for _, name := range required {
		raw, ok := services[name]
		require.True(t, ok, "compose must define %s", name)
		svc := yamlMap(t, raw, name)
		profiles := yamlStringList(svc["profiles"])
		require.NotEmpty(t, profiles, "%s must be profile-gated/lazy", name)
		require.Subset(t, []string{"crypto-lab", "crypto-tools"}, profiles, "%s profile", name)
		require.NotContains(t, profiles, "dev")
		if strings.HasPrefix(name, "crypto-lab-") {
			require.Contains(t, profiles, "crypto-lab")
		} else {
			require.Contains(t, profiles, "crypto-tools")
		}

		// No host mounts, privileges, socket, host network or published ports.
		_, hasVolumes := svc["volumes"]
		require.False(t, hasVolumes, "%s must not mount host paths/volumes", name)
		require.NotEqual(t, true, svc["privileged"], "%s must not be privileged", name)
		require.NotContains(t, svc, "pid", "%s must not share pid namespace", name)
		require.NotContains(t, svc, "ipc", "%s must not share ipc namespace", name)
		if nm, ok := svc["network_mode"].(string); ok {
			require.NotEqual(t, "host", nm, "%s must not use host network", name)
		}
		_, hasPorts := svc["ports"]
		require.False(t, hasPorts, "%s must not publish host ports in compose", name)
		serialized, _ := json.Marshal(svc)
		require.NotContains(t, strings.ToLower(string(serialized)), "docker.sock")
		require.NotContains(t, strings.ToLower(string(serialized)), "privileged")

		// Hardened non-root runtime.
		user, _ := svc["user"].(string)
		require.NotEmpty(t, user, "%s must set a non-root user", name)
		require.NotRegexp(t, regexp.MustCompile(`^(0|root)(:|$)`), user, "%s user must be non-root", name)
		require.Equal(t, true, svc["read_only"], "%s rootfs must be read-only", name)
		require.Contains(t, yamlStringList(svc["cap_drop"]), "ALL", "%s must drop all caps", name)
		secOpts := strings.ToLower(strings.Join(yamlStringList(svc["security_opt"]), ","))
		require.Contains(t, secOpts, "no-new-privileges", "%s must set no-new-privileges", name)
		require.True(t, hasResourceCaps(svc), "%s must define memory/cpu/pids caps", name)

		// Isolated internal network only.
		nets := yamlStringList(svc["networks"])
		require.Equal(t, []string{"crypto-lab-net"}, nets, "%s must only attach crypto-lab-net", name)

		// External images must be digest-pinned; the fixture image is locally
		// built from digest-pinned base images.
		if image, ok := svc["image"].(string); ok && name != "crypto-lab-fixture" {
			require.Regexp(t, regexp.MustCompile(`@sha256:[0-9a-f]{64}$`), image, "%s image must be digest-pinned", name)
			require.NotContains(t, strings.ToLower(image), ":latest")
		}
	}

	// Fixture target builds from a digest-pinned Dockerfile only.
	fixture := yamlMap(t, services["crypto-lab-fixture"], "crypto-lab-fixture")
	build := yamlMap(t, fixture["build"], "crypto-lab-fixture build")
	require.Equal(t, "docker/crypto-lab-target.Dockerfile", build["dockerfile"])
	require.NotContains(t, strings.ToLower(fmtAny(build)), "latest")

	// Default services stay untouched and never attach crypto-lab-net.
	for name, raw := range services {
		if strings.HasPrefix(name, "crypto-lab-") || strings.HasPrefix(name, "crypto-tools-") {
			continue
		}
		svc, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		require.NotContains(t, yamlStringList(svc["networks"]), "crypto-lab-net", "%s must not attach crypto-lab-net", name)
	}

	df, err := os.ReadFile(filepath.Join("..", "..", "..", "docker", "crypto-lab-target.Dockerfile"))
	require.NoError(t, err)
	fromLines := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindAllStringSubmatch(string(df), -1)
	require.NotEmpty(t, fromLines)
	for _, m := range fromLines {
		require.Regexp(t, regexp.MustCompile(`@sha256:[0-9a-f]{64}$`), m[1], "fixture Dockerfile FROM must be digest-pinned")
	}
	require.Contains(t, string(df), "USER 65532:65532", "fixture image must run non-root")
	require.NotContains(t, strings.ToLower(string(df)), ":latest")
	require.NotContains(t, string(df), "docker.sock")

	// Embedded fixture source must stay byte-identical to the repo files.
	mainSrc, err := os.ReadFile(filepath.Join("..", "..", "..", "docker", "crypto-lab-target", "main.go"))
	require.NoError(t, err)
	require.Equal(t, string(df), fixtureImageDockerfile)
	require.Equal(t, string(mainSrc), fixtureMainSource)
	require.Equal(t, FixtureImageSourceChecksum(), fixtureImageChecksum())
	require.Contains(t, string(df), FixtureImageSourceChecksum(), "fixture Dockerfile checksum/label must match embedded source")

	// Smoke script exists, is executable and passes shell syntax check.
	scriptPath := filepath.Join("..", "..", "..", "scripts", "v5-crypto-lab-smoke.sh")
	info, err := os.Stat(scriptPath)
	require.NoError(t, err)
	require.NotZero(t, info.Mode().Perm()&0o111, "smoke script must be executable")
	out, err := exec.Command("sh", "-n", scriptPath).CombinedOutput()
	require.NoError(t, err, "sh -n failed: %s", out)
	scriptBody, err := os.ReadFile(scriptPath)
	require.NoError(t, err)
	require.Contains(t, string(scriptBody), "PWNIX_CRYPTO_LAB")
	require.Contains(t, string(scriptBody), "--profile crypto-lab")
	require.Contains(t, string(scriptBody), "--profile crypto-tools")
	require.NotContains(t, string(scriptBody), "docker compose down")
	require.NotContains(t, string(scriptBody), "--privileged")
}

func fmtAny(v any) string {
	data, _ := json.Marshal(v)
	return string(data)
}

type labTestEnv struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	svc    *evidence.Service
	arts   *artifacts.Store
	eng    domain.Engagement
	now    time.Time
	nowFn  func() time.Time
	idMu   sync.Mutex
	idSeq  int
	dir    string
	sealer *secrets.Sealer
}

func (e *labTestEnv) nextID() string {
	e.idMu.Lock()
	defer e.idMu.Unlock()
	e.idSeq++
	return "cap_lab_" + string(rune('a'+e.idSeq))
}

func newLabTestEnv(t *testing.T) *labTestEnv {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{0x4c}, 32))
	require.NoError(t, err)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	redactor := vault.NewRedactor()
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(dir, "artifacts"), Now: nowFn}
	verifySvc := &verify.Service{Store: st, Now: nowFn}
	registry := evidence.NewRegistry(st, redactor)
	registry.Artifacts = arts
	registry.Sealer = sealer
	registry.Now = nowFn
	env := &labTestEnv{
		t: t, ctx: ctx, st: st, arts: arts, now: now, nowFn: nowFn, dir: dir, sealer: sealer,
	}
	env.svc = &evidence.Service{
		Store: st, Artifacts: arts, Sealer: sealer, Verify: verifySvc,
		Redactor: redactor, Registry: registry, Now: nowFn, NewID: env.nextID,
	}
	eng := domain.Engagement{
		ID: "eng-crypto-lab", Name: "V5 crypto lab", Client: "owner",
		AuthorizedBy: "owner", Status: domain.EngagementDraft,
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateEngagement(ctx, eng))
	env.eng = eng
	return env
}

func getBody(t *testing.T, client *http.Client, url string) (int, []byte) {
	t.Helper()
	resp, err := client.Get(url)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	require.NoError(t, err)
	return resp.StatusCode, body
}

func scannerForTest(env *labTestEnv) *cryptoproof.Scanner {
	return &cryptoproof.Scanner{Evidence: env.svc, Now: env.nowFn}
}

func findingsHaveFormat(findings []domain.CryptoWalletFinding, format domain.KeyFormat) (domain.CryptoWalletFinding, bool) {
	for _, f := range findings {
		if f.Format == format {
			return f, true
		}
	}
	return domain.CryptoWalletFinding{}, false
}

func TestLabFixtureTargetScan(t *testing.T) {
	cases := []struct {
		name        string
		chain       impactproof.Chain
		tokens      int
		utxos       int
		format      domain.KeyFormat
		wantToken   bool
		debugNeedle string
	}{
		{"evm", impactproof.ChainEVM, 3, 0, domain.KeyFormatEVMPrivateKey, true, "private_key"},
		{"solana", impactproof.ChainSolana, 2, 0, domain.KeyFormatSolanaKeypair, true, "keypair"},
		{"bitcoin", impactproof.ChainBitcoin, 0, 3, domain.KeyFormatBitcoinWIF, false, "bitcoin_wif"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newLabTestEnv(t)
			fixture, err := NewFixtureTarget(FixtureOptions{
				ID:         "fixture-" + tc.name,
				Chain:      tc.chain,
				TokenCount: tc.tokens,
				UTXOCount:  tc.utxos,
			})
			require.NoError(t, err)
			require.Equal(t, tc.chain, fixture.Chain())
			require.NotEmpty(t, fixture.WalletAddress())
			if tc.wantToken {
				require.Len(t, fixture.TokenAddresses(), tc.tokens)
			}
			// Generated material must differ across runs (no fixed keys).
			other, err := NewFixtureTarget(FixtureOptions{ID: "other-" + tc.name, Chain: tc.chain, TokenCount: tc.tokens, UTXOCount: tc.utxos})
			require.NoError(t, err)
			require.NotEqual(t, fixture.WalletAddress(), other.WalletAddress())

			srv := httptest.NewServer(fixture.Handler())
			t.Cleanup(srv.Close)
			fixture.URL = srv.URL
			client := &http.Client{Timeout: 5 * time.Second}
			code, configBody := getBody(t, client, srv.URL+"/config.json")
			require.Equal(t, http.StatusOK, code)
			code, debugBody := getBody(t, client, srv.URL+"/debug.log")
			require.Equal(t, http.StatusOK, code)
			code, healthBody := getBody(t, client, srv.URL+"/healthz")
			require.Equal(t, http.StatusOK, code)
			require.Contains(t, string(healthBody), "ok")
			require.NotEmpty(t, configBody)
			require.NotEmpty(t, debugBody)
			require.Contains(t, string(configBody), `"lab_only":true`)
			require.Contains(t, string(configBody), fixture.WalletAddress())
			require.Contains(t, string(debugBody), tc.debugNeedle)
			for _, tokenAddr := range fixture.TokenAddresses() {
				require.Contains(t, string(configBody), tokenAddr)
				require.Contains(t, string(debugBody), tokenAddr)
			}
			if tc.chain == impactproof.ChainBitcoin {
				require.Contains(t, string(configBody), "utxos")
				require.Contains(t, string(debugBody), fixture.WalletAddress())
			}
			require.NotContains(t, string(configBody), "OPERATOR_SECRET_SENTINEL")
			require.NotContains(t, string(debugBody), "OPERATOR_SECRET_SENTINEL")

			sc := scannerForTest(env)
			resCfg, err := sc.ScanBytes(env.ctx, cryptoproof.ScanRequest{
				EngagementID: env.eng.ID,
				ArtifactID:   fixture.ArtifactID,
				Source:       "fixture",
				SourceRef:    fixture.ArtifactID,
				Path:         "config.json",
				Data:         configBody,
			})
			require.NoError(t, err)
			finding, ok := findingsHaveFormat(resCfg.Findings, tc.format)
			require.True(t, ok, "scanner must discover %s from fixture config.json", tc.format)
			require.True(t, finding.Validated)
			require.NotEmpty(t, finding.Address)
			require.NotEmpty(t, finding.EvidenceID)
			require.NotEmpty(t, resCfg.Captures)
			require.Equal(t, domain.SecretClassTargetEvidence, resCfg.Captures[0].Class)
			cipher, _, err := env.arts.Read(env.ctx, resCfg.Captures[0].ArtifactID, 1<<20)
			require.NoError(t, err)
			require.NotContains(t, string(cipher), "private_key")
			require.NotContains(t, string(cipher), fixture.WalletAddress())

			resLog, err := sc.ScanBytes(env.ctx, cryptoproof.ScanRequest{
				EngagementID: env.eng.ID,
				ArtifactID:   fixture.ArtifactID,
				Source:       "fixture",
				SourceRef:    fixture.ArtifactID + ":debug.log",
				Path:         "debug.log",
				Data:         debugBody,
			})
			require.NoError(t, err)
			_, ok = findingsHaveFormat(resLog.Findings, tc.format)
			require.True(t, ok, "scanner must discover %s from fixture debug.log", tc.format)
			require.NotEmpty(t, resLog.Captures)

			// Findings expose masked previews only (no raw key material survives
			// in list output); Task 4 masked-preview tests enforce the format.
			for _, f := range append(resCfg.Findings, resLog.Findings...) {
				require.NotEmpty(t, f.MaskedPreview)
				require.LessOrEqual(t, len(f.MaskedPreview), 256)
			}
		})
	}
}

func requireCryptoLabGate(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv("PWNIX_CRYPTO_LAB") != "1" {
		t.Skip(reason)
	}
}

func dindHostForTest(t *testing.T) (*dind.Client, string) {
	t.Helper()
	host := strings.TrimSpace(os.Getenv("PWNIX_DIND_HOST"))
	if host == "" {
		host = strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	}
	if host == "" {
		host = "tcp://dind:2375"
	}
	client, err := dind.New(host, &http.Client{Timeout: 30 * time.Second})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := client.Ping(ctx); err != nil {
		t.Skipf("capability_unavailable:dind_unavailable: nested dind is not reachable for crypto lab: %v", err)
	}
	reach := "dind"
	if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
		h := u.Hostname()
		if h == "localhost" {
			h = "127.0.0.1"
		}
		reach = h
	}
	return client, reach
}

func realLabProvisioner(t *testing.T) (*DindProvisioner, *DindRunner, string) {
	t.Helper()
	client, reach := dindHostForTest(t)
	runner := &DindRunner{Client: client}
	p := &DindProvisioner{
		Runner:    runner,
		ReachHost: reach,
		Gate:      func() bool { return os.Getenv("PWNIX_CRYPTO_LAB") == "1" },
	}
	return p, runner, reach
}

func cleanupLab(t *testing.T, p *DindProvisioner, id string, evidenceIDs []string) CleanupAttestation {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	att, err := p.DownWithAttestation(ctx, id, CleanupOptions{EvidenceIDs: evidenceIDs})
	require.NoError(t, err)
	return att
}

func upLabOrSkip(t *testing.T, p *DindProvisioner, spec LabSpec) LabRuntime {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), spec.Timeout+3*time.Minute)
	defer cancel()
	rt, err := p.Up(ctx, spec)
	if err != nil {
		var skip *SkipError
		if errors.As(err, &skip) {
			t.Skipf("%s: %s", skip.Reason(), skip.Detail)
		}
		require.NoError(t, err)
	}
	require.NotEmpty(t, rt.ID)
	require.NotEmpty(t, rt.RPCURL)
	require.NotEmpty(t, rt.FixtureURL)
	require.Len(t, rt.ContainerIDs, 3)
	require.NotEmpty(t, rt.Network)
	statusCtx, statusCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer statusCancel()
	status, err := p.Status(statusCtx, rt.ID)
	require.NoError(t, err)
	require.Equal(t, LabStateRunning, status.State)
	require.True(t, status.Running)
	require.True(t, status.NetworkPresent)
	return rt
}

func fetchFixture(t *testing.T, rt LabRuntime) ([]byte, []byte) {
	t.Helper()
	client := rt.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	code, cfg := getBody(t, client, rt.FixtureURL+"/config.json")
	require.Equal(t, http.StatusOK, code)
	code, dbg := getBody(t, client, rt.FixtureURL+"/debug.log")
	require.Equal(t, http.StatusOK, code)
	require.NotEmpty(t, cfg)
	require.NotEmpty(t, dbg)
	return cfg, dbg
}

// TestLabEVMProvisionScanInspect covers provision + fixture scan + Task 5
// inspection on the real Anvil lab chain. The full all-token sweep/sign/
// broadcast/receipt/independent-verifier end-to-end assertions belong to Task 7
// (Sweeper/verifier) and are intentionally not faked here.
func TestLabEVMProvisionScanInspect(t *testing.T) {
	requireCryptoLabGate(t, "PWNIX_CRYPTO_LAB not set: Foundry/Anvil lab image not enabled")
	p, _, _ := realLabProvisioner(t)
	spec := EVMSpec(3)
	rt := upLabOrSkip(t, p, spec)
	cleaned := false
	t.Cleanup(func() {
		if !cleaned {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			_, _ = p.DownWithAttestation(ctx, rt.ID, CleanupOptions{})
		}
	})
	cfg, dbg := fetchFixture(t, rt)
	require.Contains(t, string(cfg), `"chain":"evm"`)
	require.Contains(t, string(dbg), "private_key")
	require.Len(t, rt.TokenAddresses, 3)
	for _, addr := range rt.TokenAddresses {
		require.Contains(t, string(cfg), addr)
		require.Contains(t, string(dbg), addr)
	}

	env := newLabTestEnv(t)
	sc := scannerForTest(env)
	res, err := sc.ScanBytes(env.ctx, cryptoproof.ScanRequest{
		EngagementID: env.eng.ID,
		ArtifactID:   rt.FixtureArtifactID,
		Source:       "fixture",
		SourceRef:    rt.FixtureArtifactID,
		Path:         "config.json",
		Data:         cfg,
	})
	require.NoError(t, err)
	finding, ok := findingsHaveFormat(res.Findings, domain.KeyFormatEVMPrivateKey)
	require.True(t, ok, "fixture config must expose an EVM private key")
	require.True(t, finding.Validated)
	require.NotEmpty(t, finding.EvidenceID)
	require.NotEmpty(t, res.Captures)

	adapter, err := evm.New(evm.Config{RPC: rt.RPCURL, ChainID: 31337, HTTPClient: rt.HTTPClient})
	require.NoError(t, err)
	require.NoError(t, adapter.ValidateAddress(finding.Address))
	snap, err := adapter.Inspect(env.ctx, impactproof.InspectRequest{
		EngagementID:   env.eng.ID,
		Chain:          impactproof.ChainEVM,
		Network:        impactproof.NetworkLabLocal,
		Address:        finding.Address,
		TokenAllowlist: rt.TokenAddresses,
		MaxCalls:       200,
		Deadline:       time.Now().Add(30 * time.Second),
	})
	require.NoError(t, err)
	require.Equal(t, impactproof.ChainEVM, snap.Chain)
	require.Equal(t, impactproof.NetworkLabLocal, snap.Network)
	require.NotEqual(t, "0", snap.NativeAtomic)
	require.Len(t, snap.Tokens, 3, "EVM lab must expose 3 ERC20 balances + native")
	for _, tok := range snap.Tokens {
		require.Equal(t, impactproof.AssetERC20, tok.AssetKind)
		require.NotEqual(t, "0", tok.BalanceAtomic)
		require.NotEmpty(t, tok.Symbol)
		require.Greater(t, tok.Decimals, 0)
	}
	require.NotEmpty(t, snap.BlockHeight)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), snap.RawResponseSHA256)

	captureIDs := make([]string, 0, len(res.Captures))
	for _, c := range res.Captures {
		captureIDs = append(captureIDs, c.ID)
	}
	att := cleanupLab(t, p, rt.ID, captureIDs)
	cleaned = true
	require.False(t, att.Failed)
	require.True(t, att.NetworkRemoved)
	require.Len(t, att.ContainersStopped, 3)
	require.Equal(t, captureIDs, att.EvidenceRetained)
}

// TestLabSolanaProvisionScanInspect covers provision + fixture scan + Task 5
// inspection on solana-test-validator (2 SPL mints + SOL). Sweep/verify
// assertions are deferred to Task 7.
func TestLabSolanaProvisionScanInspect(t *testing.T) {
	requireCryptoLabGate(t, "PWNIX_CRYPTO_LAB not set: solana-test-validator lab image not enabled")
	p, _, _ := realLabProvisioner(t)
	spec := SolanaSpec(2)
	rt := upLabOrSkip(t, p, spec)
	cleaned := false
	t.Cleanup(func() {
		if !cleaned {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			_, _ = p.DownWithAttestation(ctx, rt.ID, CleanupOptions{})
		}
	})
	cfg, dbg := fetchFixture(t, rt)
	require.Contains(t, string(cfg), `"chain":"solana"`)
	require.Contains(t, string(dbg), "keypair")
	require.NotEmpty(t, rt.ExpectedGenesis)
	require.Len(t, rt.TokenAddresses, 2)
	for _, addr := range rt.TokenAddresses {
		require.Contains(t, string(cfg), addr)
	}

	env := newLabTestEnv(t)
	sc := scannerForTest(env)
	res, err := sc.ScanBytes(env.ctx, cryptoproof.ScanRequest{
		EngagementID: env.eng.ID,
		ArtifactID:   rt.FixtureArtifactID,
		Source:       "fixture",
		SourceRef:    rt.FixtureArtifactID,
		Path:         "config.json",
		Data:         cfg,
	})
	require.NoError(t, err)
	finding, ok := findingsHaveFormat(res.Findings, domain.KeyFormatSolanaKeypair)
	require.True(t, ok, "fixture config must expose a Solana keypair")
	require.True(t, finding.Validated)
	require.NotEmpty(t, finding.EvidenceID)
	require.NotEmpty(t, res.Captures)
	require.Equal(t, rt.WalletAddress, finding.Address)

	adapter, err := solana.New(solana.Config{RPC: rt.RPCURL, ExpectedGenesis: rt.ExpectedGenesis, HTTPClient: rt.HTTPClient})
	require.NoError(t, err)
	snap, err := adapter.Inspect(env.ctx, impactproof.InspectRequest{
		EngagementID: env.eng.ID,
		Chain:        impactproof.ChainSolana,
		Network:      impactproof.NetworkLabLocal,
		Address:      finding.Address,
		MaxCalls:     200,
		Deadline:     time.Now().Add(30 * time.Second),
	})
	require.NoError(t, err)
	require.Equal(t, impactproof.ChainSolana, snap.Chain)
	require.NotEqual(t, "0", snap.NativeAtomic, "solana snapshot: %+v", snap)
	require.Len(t, snap.Tokens, 2, "solana lab must expose 2 SPL balances + SOL")
	for _, tok := range snap.Tokens {
		require.Equal(t, impactproof.AssetSPL, tok.AssetKind)
		require.NotEqual(t, "0", tok.BalanceAtomic)
		require.Greater(t, tok.Decimals, 0)
	}
	require.NotEmpty(t, snap.BlockHeight)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), snap.RawResponseSHA256)

	captureIDs := make([]string, 0, len(res.Captures))
	for _, c := range res.Captures {
		captureIDs = append(captureIDs, c.ID)
	}
	att := cleanupLab(t, p, rt.ID, captureIDs)
	cleaned = true
	require.False(t, att.Failed)
	require.True(t, att.NetworkRemoved)
	require.Len(t, att.ContainersStopped, 3)
	require.Equal(t, captureIDs, att.EvidenceRetained)
}

// TestLabBitcoinProvisionScanInspect covers provision + fixture scan + Task 5
// inspection on bitcoind regtest (3 UTXOs). Sweep/verify assertions are
// deferred to Task 7.
func TestLabBitcoinProvisionScanInspect(t *testing.T) {
	requireCryptoLabGate(t, "PWNIX_CRYPTO_LAB not set: bitcoind regtest lab image not enabled")
	p, _, _ := realLabProvisioner(t)
	spec := BitcoinSpec(3)
	rt := upLabOrSkip(t, p, spec)
	cleaned := false
	t.Cleanup(func() {
		if !cleaned {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			_, _ = p.DownWithAttestation(ctx, rt.ID, CleanupOptions{})
		}
	})
	cfg, dbg := fetchFixture(t, rt)
	require.Contains(t, string(cfg), `"chain":"bitcoin"`)
	require.Contains(t, string(cfg), "utxos")
	require.Contains(t, string(dbg), "bitcoin_wif")
	require.NotEmpty(t, rt.RPCAuthUser)
	require.NotEmpty(t, rt.RPCAuthPass)

	env := newLabTestEnv(t)
	sc := scannerForTest(env)
	res, err := sc.ScanBytes(env.ctx, cryptoproof.ScanRequest{
		EngagementID: env.eng.ID,
		ArtifactID:   rt.FixtureArtifactID,
		Source:       "fixture",
		SourceRef:    rt.FixtureArtifactID,
		Path:         "config.json",
		Data:         cfg,
	})
	require.NoError(t, err)
	finding, ok := findingsHaveFormat(res.Findings, domain.KeyFormatBitcoinWIF)
	require.True(t, ok, "fixture config must expose a Bitcoin WIF")
	require.True(t, finding.Validated)
	require.NotEmpty(t, finding.EvidenceID)
	require.NotEmpty(t, res.Captures)

	adapter, err := bitcoin.New(bitcoin.Config{
		RPC:           rt.RPCURL,
		ExpectedChain: "regtest",
		Network:       impactproof.NetworkLabLocal,
		HTTPClient:    &http.Client{Timeout: 15 * time.Second, Transport: &basicAuthTransport{user: rt.RPCAuthUser, pass: rt.RPCAuthPass, base: rt.httpTransport}},
	})
	require.NoError(t, err)
	snap, err := adapter.Inspect(env.ctx, impactproof.InspectRequest{
		EngagementID: env.eng.ID,
		Chain:        impactproof.ChainBitcoin,
		Network:      impactproof.NetworkLabLocal,
		Address:      finding.Address,
		MaxCalls:     200,
		Deadline:     time.Now().Add(30 * time.Second),
	})
	require.NoError(t, err)
	require.Equal(t, impactproof.ChainBitcoin, snap.Chain)
	require.Equal(t, "15000000000", snap.NativeAtomic, "3 mature 50 BTC regtest coinbase UTXOs")
	require.Empty(t, snap.Tokens, "Bitcoin lab has no token assets")
	require.NotEmpty(t, snap.BlockHeight)
	require.Regexp(t, regexp.MustCompile(`^sha256:[0-9a-f]{64}$`), snap.RawResponseSHA256)
	foundNonBitcoinSkip := false
	for _, skip := range snap.Skipped {
		if skip.Reason == "skipped:non_bitcoin_asset" {
			foundNonBitcoinSkip = true
		}
	}
	require.True(t, foundNonBitcoinSkip, "Bitcoin inspection must record non_bitcoin_asset skip")

	captureIDs := make([]string, 0, len(res.Captures))
	for _, c := range res.Captures {
		captureIDs = append(captureIDs, c.ID)
	}
	att := cleanupLab(t, p, rt.ID, captureIDs)
	cleaned = true
	require.False(t, att.Failed)
	require.True(t, att.NetworkRemoved)
	require.Len(t, att.ContainersStopped, 3)
	require.Equal(t, captureIDs, att.EvidenceRetained)
}

// TestLabHardhatCompatibility is the optional Hardhat compatibility gate. No
// digest-pinned Hardhat lab image is resolved for Task 6; the capability is
// recorded as unavailable rather than faked.
func TestLabHardhatCompatibility(t *testing.T) {
	requireCryptoLabGate(t, "PWNIX_CRYPTO_LAB not set: optional Hardhat compatibility lab disabled")
	cap := HardhatCapability()
	require.Equal(t, "unavailable", cap.Status)
	require.Equal(t, "capability_unavailable:"+SkipHardhatImageUnavailable, cap.Reason)
	require.NoError(t, cap.Validate())
	t.Skip("capability_unavailable:hardhat_image_unavailable: no digest-pinned Hardhat image resolved in Task 6; Anvil EVM lab is exercised by TestLabEVMProvisionScanInspect")
}
