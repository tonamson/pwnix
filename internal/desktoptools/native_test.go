package desktoptools

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/labrunner"
	"pwnix/internal/platform"
	"pwnix/internal/reaadapter"
)

type fakeNativeExec struct {
	mu      sync.Mutex
	calls   [][]string
	handler func(argv []string) (stdout, stderr []byte, err error)
}

func (f *fakeNativeExec) Run(_ context.Context, argv []string, stdin []byte) ([]byte, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string(nil), argv...))
	f.mu.Unlock()
	if f.handler == nil {
		return nil, nil, errors.New("unexpected execution")
	}
	return f.handler(argv)
}

func (f *fakeNativeExec) recorded() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]string, len(f.calls))
	for i, call := range f.calls {
		out[i] = append([]string(nil), call...)
	}
	return out
}

func TestDesktopNativeProviderFallback(t *testing.T) {
	ctx := context.Background()

	t.Run("rea unavailable falls back to objdump", func(t *testing.T) {
		exec := &fakeNativeExec{handler: func(argv []string) ([]byte, []byte, error) {
			joined := strings.Join(argv, " ")
			switch {
			case len(argv) > 0 && argv[0] == "rea":
				return nil, []byte("provider offline"), errors.New("rea unavailable")
			case joined == "objdump --version":
				return []byte("GNU objdump (GNU Binutils) 2.40\n"), nil, nil
			case joined == "objdump -f /work/input/app.exe":
				return []byte("file format elf64-x86-64\narchitecture: i386:x86-64\nstart address 0x401000\n"), nil, nil
			default:
				return nil, []byte("secret stdout"), fmt.Errorf("unexpected argv %q", joined)
			}
		}}
		rep, err := NativeReportWith(ctx, "/work/input/app.exe", "rea", NativeOptions{
			REA:  reaadapter.NewCLI(exec),
			Exec: exec,
		})
		require.NoError(t, err)
		require.Equal(t, "objdump", rep.Provider)
		require.Equal(t, "elf64-x86-64", rep.Format)
		require.Equal(t, "i386:x86-64", rep.Architecture)
		require.NotEmpty(t, rep.Facts)
		require.NotEmpty(t, rep.Limitations)
		require.Contains(t, strings.Join(rep.Limitations, " "), "rea")

		var sawObjdumpInspect bool
		for _, argv := range exec.recorded() {
			if strings.Join(argv, " ") == "objdump -f /work/input/app.exe" {
				sawObjdumpInspect = true
			}
		}
		require.True(t, sawObjdumpInspect)
	})

	t.Run("rea adapter success", func(t *testing.T) {
		exec := &fakeNativeExec{handler: func(argv []string) ([]byte, []byte, error) {
			joined := strings.Join(argv, " ")
			switch {
			case joined == "rea --version --json":
				return []byte(`{"name":"rea-agents","version":"7.1.0","runtime":{"id":"node","version":"24.22.1"},"supported_runtime":{"satisfied":true}}`), nil, nil
			case joined == "rea doctor --json":
				return []byte(`{"version":"7.1.0","node_version":"24.22.1","healthy":true,"providers":[{"name":"rea","status":"available"}]}`), nil, nil
			case strings.HasPrefix(joined, "rea inspect-artifact /work/input/app.exe "):
				return []byte(`{"facts":[{"id":"f-1","kind":"format","summary":"PE32 executable","evidence_id":"ev-1"}],"evidence_ids":["ev-1"],"limitations":["provider summary only"]}`), nil, nil
			default:
				return nil, nil, fmt.Errorf("unexpected argv %q", joined)
			}
		}}
		rep, err := NativeReportWith(ctx, "/work/input/app.exe", "rea", NativeOptions{
			REA:  reaadapter.NewCLI(exec),
			Exec: exec,
		})
		require.NoError(t, err)
		require.Equal(t, "rea", rep.Provider)
		require.NotEmpty(t, rep.Facts)
		require.Contains(t, rep.EvidenceIDs, "ev-1")
		require.NotEmpty(t, rep.Limitations)
	})

	t.Run("all providers unavailable returns capability skip and no fake report", func(t *testing.T) {
		failing := &fakeNativeExec{handler: func(argv []string) ([]byte, []byte, error) {
			return nil, nil, errors.New("provider binary unavailable")
		}}
		rep, err := NativeReportWith(ctx, "/work/input/app.exe", "rea", NativeOptions{
			REA:  reaadapter.NewCLI(failing),
			Exec: failing,
		})
		require.Error(t, err)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
		require.Empty(t, rep.Provider)
		require.Empty(t, rep.Facts)
		require.Empty(t, rep.EvidenceIDs)
		require.NotEmpty(t, rep.Limitations)
		require.Contains(t, strings.Join(rep.Limitations, " "), "unavailable")
	})

	t.Run("default fail-closed has no host executor", func(t *testing.T) {
		rep, err := NativeReport(ctx, "/work/input/app.exe", "rea")
		require.Error(t, err)
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
		require.Empty(t, rep.Facts)
		require.NotEmpty(t, rep.Limitations)
	})

	t.Run("unsupported and commercial providers", func(t *testing.T) {
		_, err := NativeReportWith(ctx, "/work/input/app.exe", "definitely-unknown-provider", NativeOptions{})
		require.Equal(t, platform.CodeUnsupportedTargetKind, platform.Code(err), err)

		_, err = NativeReportWith(ctx, "/work/input/app.exe", "ida", NativeOptions{})
		require.Equal(t, platform.CodeCapabilitySkip, platform.Code(err), err)
		require.Contains(t, strings.ToLower(err.Error()), "license")
	})

	t.Run("path outside artifact mount rejected before execution", func(t *testing.T) {
		for _, unsafePath := range []string{
			"/etc/passwd",
			"/proc/self/environ",
			"/work/input",
			"/work/input/",
			"/work/input/../etc/passwd",
			"/work/input/a\x00b",
			"/work/input/app\n.exe",
			"relative/app.exe",
			`C:\Windows\System32\app.exe`,
			`/work/input/dir\app.exe`,
			"/work/input/dir/../../etc/passwd",
		} {
			exec := &fakeNativeExec{handler: func(argv []string) ([]byte, []byte, error) {
				t.Fatalf("executor must not be called for unsafe path %q: %v", unsafePath, argv)
				return nil, nil, nil
			}}
			_, err := NativeReportWith(ctx, unsafePath, "objdump", NativeOptions{Exec: exec})
			require.Error(t, err, unsafePath)
			require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err), unsafePath)
			require.Empty(t, exec.recorded(), unsafePath)
		}
		for _, safePath := range []string{"/work/input/app.exe", "/work/input/nested/app.bin"} {
			cleaned, err := validateNativeArtifactPath(safePath)
			require.NoError(t, err, safePath)
			require.Equal(t, safePath, cleaned)
		}
	})
}

type fakeRunner struct {
	available bool
	reason    string
	err       error
}

func (f fakeRunner) Available(context.Context) (labrunner.Availability, error) {
	return labrunner.Availability{Available: f.available, Reason: f.reason}, f.err
}

func capabilityRow(t *testing.T, rows []DesktopCapability, name platform.CapabilityName) DesktopCapability {
	t.Helper()
	for _, row := range rows {
		if row.Name == name {
			return row
		}
	}
	t.Fatalf("capability row %s not found", name)
	return DesktopCapability{}
}

func TestQEMUWineCapabilitySkip(t *testing.T) {
	ctx := context.Background()

	rows := DesktopCapabilities(ctx, DesktopProbeOptions{
		QEMU:   fakeRunner{available: false, reason: "fake qemu unavailable on host"},
		Wine:   fakeRunner{available: false, reason: "fake wine unavailable on host"},
		HostOS: "linux",
	})
	require.Len(t, rows, 4)

	qemu := capabilityRow(t, rows, CapabilityWindowsQEMU)
	require.Equal(t, platform.CapabilitySkipped, qemu.Status)
	require.Equal(t, platform.CodeQEMUUnavailable, qemu.Code)
	require.Contains(t, qemu.Reason, "fake qemu unavailable")
	require.NoError(t, qemu.Validate())

	wine := capabilityRow(t, rows, CapabilityWindowsWine)
	require.Equal(t, platform.CapabilitySkipped, wine.Status)
	require.Equal(t, platform.CodeWineUnavailable, wine.Code)
	require.Contains(t, wine.Reason, "fake wine unavailable")
	require.NoError(t, wine.Validate())

	macos := capabilityRow(t, rows, CapabilityMacOSNative)
	require.Equal(t, platform.CapabilitySkipped, macos.Status)
	require.Equal(t, platform.CodeCapabilitySkip, macos.Code)
	require.Contains(t, macos.Reason, "macOS")
	require.Contains(t, macos.Reason, "linux")
	require.NoError(t, macos.Validate())

	desktopLab := capabilityRow(t, rows, platform.CapDesktopLab)
	require.NotEqual(t, platform.CapabilityAvailable, desktopLab.Status)
	require.Equal(t, platform.CodeDesktopLabUnavailable, desktopLab.Code)
	require.NotEmpty(t, desktopLab.Reason)
	require.NoError(t, desktopLab.Validate())

	err := RequireQEMU(ctx, fakeRunner{available: false, reason: "fake qemu unavailable"})
	require.Error(t, err)
	require.Equal(t, platform.CodeQEMUUnavailable, platform.Code(err), err)
	require.Contains(t, err.Error(), "fake qemu unavailable")

	err = RequireWine(ctx, fakeRunner{available: false, reason: "fake wine unavailable"})
	require.Error(t, err)
	require.Equal(t, platform.CodeWineUnavailable, platform.Code(err), err)

	// The real baseline QEMU adapter is notconfigured and must report skip,
	// never a fabricated pass.
	baselineQEMU := ProbeQEMU(ctx, nil)
	require.Equal(t, platform.CapabilitySkipped, baselineQEMU.Status)
	require.Equal(t, platform.CodeQEMUUnavailable, baselineQEMU.Code)
	require.NotEmpty(t, baselineQEMU.Reason)

	// A fake available probe is allowed to report available with probe proof.
	availableQEMU := ProbeQEMU(ctx, fakeRunner{available: true, reason: "fake qemu ready"})
	require.Equal(t, platform.CapabilityAvailable, availableQEMU.Status)
	require.Empty(t, availableQEMU.Code)
	require.NotEmpty(t, availableQEMU.ProbeHash)
	require.False(t, availableQEMU.VerifiedAt.IsZero())
	require.NoError(t, availableQEMU.Validate())
	require.NoError(t, RequireQEMU(ctx, fakeRunner{available: true, reason: "fake qemu ready"}))

	darwinRows := DesktopCapabilities(ctx, DesktopProbeOptions{
		QEMU:   fakeRunner{available: false, reason: "qemu unavailable"},
		Wine:   fakeRunner{available: false, reason: "wine unavailable"},
		HostOS: "darwin",
	})
	darwinMac := capabilityRow(t, darwinRows, CapabilityMacOSNative)
	require.Equal(t, platform.CapabilitySkipped, darwinMac.Status)
	require.Contains(t, darwinMac.Reason, "approved")
}

func TestDesktopLiveFixture(t *testing.T) {
	if os.Getenv("PWNIX_V4_DESKTOP_LIVE") != "1" {
		t.Skip("PWNIX_V4_DESKTOP_LIVE is not set; live desktop fixture skipped (no live network or browser launched)")
	}
	endpoint := strings.TrimSpace(os.Getenv("PWNIX_V4_DESKTOP_CDP_ENDPOINT"))
	if endpoint == "" {
		t.Skip("PWNIX_V4_DESKTOP_LIVE=1 but PWNIX_V4_DESKTOP_CDP_ENDPOINT is not configured; no live desktop fixture environment available")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	targetID := strings.TrimSpace(os.Getenv("PWNIX_V4_DESKTOP_CDP_TARGET"))
	rep, err := ProbeCDP(ctx, endpoint, targetID, 1<<20)
	if err != nil {
		t.Skipf("PWNIX_V4_DESKTOP_LIVE=1 but live desktop fixture is unavailable: %v", err)
	}
	require.NotEmpty(t, rep.Targets)
}
