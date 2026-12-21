package runtime

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// WindowsBaseImage is the operator-supplied Windows qcow2 base image name
	// validated in QEMURuntime.ImageDir (/data/windows.qcow2 in dind).
	WindowsBaseImage = "windows.qcow2"
	// WindowsWinRMPort is the only allowed Windows VM management port. It is
	// forwarded inside the QEMU user-mode netdev to the runner container's
	// isolated lab-windows network interface (never published to the host).
	WindowsWinRMPort = 5985
	// WindowsNetworkPrefix identifies the isolated per-engagement internal
	// lab-windows dind network (rt-labwin-<engagementID>).
	WindowsNetworkPrefix = "rt-labwin-"
	// LabWindowsSegmentPrefix prefixes the registered lab-windows segment name.
	LabWindowsSegmentPrefix = "lab-windows-"
)

// WindowsNetworkSpec describes the isolated network attachment for a QEMU
// Windows VM runner container. WinRM is forwarded only inside the QEMU
// user-mode netdev on the runner container and is reachable exclusively from
// other containers on the internal rt-labwin-<engagementID> network.
// NetworkSpec is the U3 alias for WindowsNetworkSpec.
type NetworkSpec = WindowsNetworkSpec

type WindowsNetworkSpec struct {
	NetworkName string
	RunnerIP    string
	WinRMPort   int
}

func (s WindowsNetworkSpec) validate() error {
	if !strings.HasPrefix(s.NetworkName, WindowsNetworkPrefix) || len(s.NetworkName) <= len(WindowsNetworkPrefix) {
		return fmt.Errorf("runtime: windows VM network %q must be an isolated %s<engagement> network", s.NetworkName, WindowsNetworkPrefix)
	}
	if strings.ContainsAny(s.NetworkName, " \t\r\n/") {
		return errors.New("runtime: windows VM network name is invalid")
	}
	if strings.TrimSpace(s.RunnerIP) == "" {
		return errors.New("runtime: windows VM runner IP is required")
	}
	if s.WinRMPort == 0 {
		s.WinRMPort = WindowsWinRMPort
	}
	if s.WinRMPort != WindowsWinRMPort {
		return fmt.Errorf("runtime: windows VM WinRM port must be %d, got %d", WindowsWinRMPort, s.WinRMPort)
	}
	return nil
}

// WindowsNetworkFromSpec derives the WindowsNetworkSpec from a WorkloadSpec,
// returning ok=false for non-Windows VMs. Windows VMs are identified by the
// Windows base image, the rt.profile=lab-windows label, or an isolated
// rt-labwin-<engagementID> network attachment.
func WindowsNetworkFromSpec(spec WorkloadSpec) (WindowsNetworkSpec, bool) {
	isWindows := spec.ImageRef == WindowsBaseImage ||
		(spec.Labels != nil && spec.Labels["rt.profile"] == "lab-windows")
	if !isWindows && len(spec.Networks) > 0 && strings.HasPrefix(spec.Networks[0].SegmentID, WindowsNetworkPrefix) {
		isWindows = true
	}
	if !isWindows {
		return WindowsNetworkSpec{}, false
	}
	out := WindowsNetworkSpec{WinRMPort: WindowsWinRMPort}
	if len(spec.Networks) > 0 {
		out.NetworkName = spec.Networks[0].SegmentID
		out.RunnerIP = spec.Networks[0].IP
	}
	return out, true
}

// BuildQEMUWindowsArgs returns the deterministic QEMU args for a Windows VM:
// the standard BuildQEMUArgs plus a QEMU user-mode NIC that forwards WinRM
// (TCP 5985) inside the runner container only. There is no host port
// publication; the runner container itself is attached only to the isolated
// internal rt-labwin-<engagementID> network.
func BuildQEMUWindowsArgs(overlay string, limits ResourceLimits, netSpec WindowsNetworkSpec) ([]string, error) {
	if netSpec.WinRMPort == 0 {
		netSpec.WinRMPort = WindowsWinRMPort
	}
	if err := netSpec.validate(); err != nil {
		return nil, err
	}
	args := BuildQEMUArgs(overlay, limits)
	netdev := fmt.Sprintf("user,id=n0,hostfwd=tcp:0.0.0.0:%d-:%d", netSpec.WinRMPort, netSpec.WinRMPort)
	args = append(args,
		"-netdev", netdev,
		"-device", "virtio-net-pci,netdev=n0",
	)
	return args, nil
}

// BuildQEMUWindowsArgs is the method form of the exported helper.
func (r *QEMURuntime) BuildQEMUWindowsArgs(overlay string, limits ResourceLimits, netSpec WindowsNetworkSpec) ([]string, error) {
	return BuildQEMUWindowsArgs(overlay, limits, netSpec)
}
