package rlenv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"pwnix/internal/envx"
)

// ComposeCommand is one docker compose command produced by
// ComposeLabResetter.BuildResetCommands. Name is always "docker" and Args
// begins with "compose"; Env is the full environment for exec.Cmd.
type ComposeCommand struct {
	Name string
	Args []string
	Env  []string
	Dir  string
}

// ComposeLabResetter implements LabResetter by recreating the selected lab
// compose profile on a training runner where the Docker CLI is available.
// Reset runs `docker compose ... down --remove-orphans` followed by
// `docker compose ... up -d --force-recreate --wait` for the profile selected
// by ResetSpec.Lab. Named volumes are preserved (so base QEMU images and
// caches are not destroyed); lab containers are recreated from scratch.
//
// The compose environment always pins COMPOSE_PROJECT_NAME and, when
// configured, PWNIX_LAB_SUBNET and PWNIX_LAB_IP. No secret values are passed or
// logged.
type ComposeLabResetter struct {
	// ProjectName overrides COMPOSE_PROJECT_NAME (default env
	// COMPOSE_PROJECT_NAME, then "pwnix").
	ProjectName string
	// ComposeFile optionally adds `-f <ComposeFile>`.
	ComposeFile string
	// Dir optionally sets the working directory for docker compose.
	Dir string
	// Subnet overrides PWNIX_LAB_SUBNET (default env PWNIX_LAB_SUBNET).
	Subnet string
	// LabIP overrides PWNIX_LAB_IP (default env PWNIX_LAB_IP).
	LabIP string
	// RunCommand optionally replaces command execution (tests); nil uses
	// exec.CommandContext("docker", "compose", ...).
	RunCommand func(ctx context.Context, cmd ComposeCommand) error
}

var _ LabResetter = (*ComposeLabResetter)(nil)

var composeProjectNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// ErrUnsupportedLabProfile is returned when ResetSpec.Lab does not map to a
// known compose lab profile.
var ErrUnsupportedLabProfile = errors.New("rlenv: unsupported lab profile")

func composeProfileForLab(lab string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(lab)) {
	case "", "web", "lab-web", "lab_web", "juice-shop":
		return "lab-web", nil
	case "apt", "lab-apt", "lab_apt", "apt_internal":
		return "lab-apt", nil
	case "qemu", "qemu-windows", "qemu_windows", "windows", "vm":
		return "qemu-windows", nil
	case "lab", "owasp", "owasp10", "lab-owasp10":
		return "lab-owasp10", nil
	case "lab-cloud", "cloud":
		return "lab-cloud", nil
	case "lab-game-iap", "game-iap":
		return "lab-v4-iap", nil
	case "lab-research", "research":
		return "lab-research", nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedLabProfile, cleanComposeLabel(lab))
	}
}

func cleanComposeLabel(raw string) string {
	s := strings.ToValidUTF8(raw, "")
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s))
}

func mergeComposeEnv(overrides map[string]string) []string {
	base := os.Environ()
	managed := map[string]bool{
		"COMPOSE_PROJECT_NAME": true,
		"PWNIX_LAB_SUBNET":     true,
		"PWNIX_LAB_IP":         true,
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		key, _, found := strings.Cut(entry, "=")
		if found && managed[key] {
			continue
		}
		out = append(out, entry)
	}
	// Deterministic append order.
	for _, key := range []string{"COMPOSE_PROJECT_NAME", "PWNIX_LAB_SUBNET", "PWNIX_LAB_IP"} {
		if value, ok := overrides[key]; ok && value != "" {
			out = append(out, key+"="+value)
		}
	}
	return out
}

// BuildResetCommands validates the reset spec and returns the deterministic
// docker compose down/up commands. It never executes them.
func (r *ComposeLabResetter) BuildResetCommands(spec ResetSpec) ([]ComposeCommand, error) {
	var zero []ComposeCommand
	profile, err := composeProfileForLab(spec.Lab)
	if err != nil {
		return zero, err
	}
	project := ""
	if r != nil {
		project = strings.TrimSpace(r.ProjectName)
	}
	if project == "" {
		project = strings.TrimSpace(os.Getenv("COMPOSE_PROJECT_NAME"))
	}
	if project == "" {
		project = "pwnix"
	}
	if !composeProjectNamePattern.MatchString(project) {
		return zero, errors.New("rlenv: COMPOSE_PROJECT_NAME must match [a-z0-9][a-z0-9_-]*")
	}
	subnet := ""
	labIP := ""
	composeFile := ""
	dir := ""
	if r != nil {
		subnet = strings.TrimSpace(r.Subnet)
		labIP = strings.TrimSpace(r.LabIP)
		composeFile = strings.TrimSpace(r.ComposeFile)
		dir = strings.TrimSpace(r.Dir)
	}
	if subnet == "" {
		subnet = strings.TrimSpace(envx.Getenv("PWNIX_LAB_SUBNET"))
	}
	if labIP == "" {
		labIP = strings.TrimSpace(envx.Getenv("PWNIX_LAB_IP"))
	}
	if subnet != "" {
		if ip, _, err := net.ParseCIDR(subnet); err != nil || ip == nil {
			return zero, errors.New("rlenv: PWNIX_LAB_SUBNET must be a valid CIDR")
		}
	}
	if labIP != "" {
		if ip := net.ParseIP(labIP); ip == nil {
			return zero, errors.New("rlenv: PWNIX_LAB_IP must be a valid IP address")
		}
	}
	if composeFile != "" && (strings.ContainsRune(composeFile, 0) || strings.ContainsAny(composeFile, "\r\n")) {
		return zero, errors.New("rlenv: invalid compose file path")
	}
	if dir != "" && (strings.ContainsRune(dir, 0) || strings.ContainsAny(dir, "\r\n")) {
		return zero, errors.New("rlenv: invalid compose working directory")
	}
	overrides := map[string]string{"COMPOSE_PROJECT_NAME": project}
	if subnet != "" {
		overrides["PWNIX_LAB_SUBNET"] = subnet
	}
	if labIP != "" {
		overrides["PWNIX_LAB_IP"] = labIP
	}
	env := mergeComposeEnv(overrides)
	base := []string{"compose"}
	if composeFile != "" {
		base = append(base, "-f", composeFile)
	}
	base = append(base, "-p", project, "--profile", profile)
	downArgs := append(append([]string{}, base...), "down", "--remove-orphans")
	upArgs := append(append([]string{}, base...), "up", "-d", "--force-recreate", "--wait")
	return []ComposeCommand{
		{Name: "docker", Args: downArgs, Env: env, Dir: dir},
		{Name: "docker", Args: upArgs, Env: env, Dir: dir},
	}, nil
}

// Reset validates the spec, builds the compose commands and executes them in
// order. Context cancellation stops execution and is returned wrapped.
func (r *ComposeLabResetter) Reset(ctx context.Context, spec ResetSpec) error {
	if ctx == nil {
		return errors.New("rlenv: reset context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	commands, err := r.BuildResetCommands(spec)
	if err != nil {
		return err
	}
	for _, command := range commands {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := r.runComposeCommand(ctx, command); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			return fmt.Errorf("rlenv: compose reset: %w", err)
		}
	}
	return nil
}

func (r *ComposeLabResetter) runComposeCommand(ctx context.Context, command ComposeCommand) error {
	if r != nil && r.RunCommand != nil {
		return r.RunCommand(ctx, command)
	}
	args := command.Args
	if len(args) == 0 || args[0] != "compose" {
		return errors.New("compose command must start with \"compose\"")
	}
	composeArgs := append([]string{"compose"}, args[1:]...)
	cmd := exec.CommandContext(ctx, "docker", composeArgs...)
	cmd.Env = command.Env
	if cmd.Env == nil {
		cmd.Env = os.Environ()
	}
	if command.Dir != "" {
		cmd.Dir = command.Dir
	}
	output, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(output))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		if msg == "" {
			return fmt.Errorf("docker compose failed: %w", err)
		}
		return fmt.Errorf("docker compose failed: %w: %s", err, msg)
	}
	return nil
}
