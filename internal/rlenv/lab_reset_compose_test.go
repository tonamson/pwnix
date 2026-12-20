package rlenv_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/rlenv"
)

func TestComposeResetterBuildCommandsForLabProfiles(t *testing.T) {
	t.Setenv("COMPOSE_PROJECT_NAME", "rt-u7-test")
	t.Setenv("PWNIX_LAB_SUBNET", "172.31.245.0/24")
	t.Setenv("PWNIX_LAB_IP", "172.31.245.10")

	cases := []struct {
		lab     string
		profile string
	}{
		{"", "lab-web"},
		{"web", "lab-web"},
		{"lab-web", "lab-web"},
		{"apt", "lab-apt"},
		{"lab-apt", "lab-apt"},
		{"qemu", "qemu-windows"},
		{"qemu-windows", "qemu-windows"},
		{"windows", "qemu-windows"},
		{"lab-owasp10", "lab-owasp10"},
	}
	for _, tc := range cases {
		t.Run("lab="+tc.lab, func(t *testing.T) {
			r := &rlenv.ComposeLabResetter{}
			commands, err := r.BuildResetCommands(rlenv.ResetSpec{
				Lab: tc.lab, TargetURL: "http://172.31.245.10:3000", EngagementID: "eng-1",
			})
			require.NoError(t, err)
			require.Len(t, commands, 2)
			require.Equal(t, "docker", commands[0].Name)
			require.Equal(t, "docker", commands[1].Name)
			require.Equal(t, []string{
				"compose", "-p", "rt-u7-test", "--profile", tc.profile,
				"down", "--remove-orphans",
			}, commands[0].Args)
			require.Equal(t, []string{
				"compose", "-p", "rt-u7-test", "--profile", tc.profile,
				"up", "-d", "--force-recreate", "--wait",
			}, commands[1].Args)
			require.Contains(t, commands[0].Env, "COMPOSE_PROJECT_NAME=rt-u7-test")
			require.Contains(t, commands[0].Env, "PWNIX_LAB_SUBNET=172.31.245.0/24")
			require.Contains(t, commands[0].Env, "PWNIX_LAB_IP=172.31.245.10")
			require.Equal(t, commands[0].Env, commands[1].Env)
		})
	}
}

func TestComposeResetterOverridesAndValidation(t *testing.T) {
	t.Setenv("COMPOSE_PROJECT_NAME", "env-project")
	t.Setenv("PWNIX_LAB_SUBNET", "172.31.240.0/24")
	t.Setenv("PWNIX_LAB_IP", "172.31.240.10")

	r := &rlenv.ComposeLabResetter{
		ProjectName: "rt-u7-override",
		ComposeFile: "compose.training.yaml",
		Dir:         "/src",
		Subnet:      "172.31.246.0/24",
		LabIP:       "172.31.246.10",
	}
	commands, err := r.BuildResetCommands(rlenv.ResetSpec{Lab: "lab-apt"})
	require.NoError(t, err)
	require.Equal(t, []string{
		"compose", "-f", "compose.training.yaml", "-p", "rt-u7-override",
		"--profile", "lab-apt", "down", "--remove-orphans",
	}, commands[0].Args)
	require.Contains(t, commands[0].Env, "COMPOSE_PROJECT_NAME=rt-u7-override")
	require.Contains(t, commands[0].Env, "PWNIX_LAB_SUBNET=172.31.246.0/24")
	require.Contains(t, commands[0].Env, "PWNIX_LAB_IP=172.31.246.10")
	require.NotContains(t, commands[0].Env, "COMPOSE_PROJECT_NAME=env-project")
	require.Equal(t, "/src", commands[0].Dir)
	require.Equal(t, "/src", commands[1].Dir)

	t.Setenv("COMPOSE_PROJECT_NAME", "")
	t.Setenv("PWNIX_LAB_SUBNET", "")
	t.Setenv("PWNIX_LAB_IP", "")
	defaults, err := (&rlenv.ComposeLabResetter{}).BuildResetCommands(rlenv.ResetSpec{Lab: "lab-web"})
	require.NoError(t, err)
	require.Contains(t, defaults[0].Env, "COMPOSE_PROJECT_NAME=pwnix")
	require.False(t, slices.Contains(defaults[0].Env, "PWNIX_LAB_SUBNET="))
	require.False(t, slices.Contains(defaults[0].Env, "PWNIX_LAB_IP="))

	for _, tc := range []struct {
		name     string
		resetter *rlenv.ComposeLabResetter
		spec     rlenv.ResetSpec
	}{
		{"unknown lab", &rlenv.ComposeLabResetter{}, rlenv.ResetSpec{Lab: "lab-nope"}},
		{"invalid project", &rlenv.ComposeLabResetter{ProjectName: "Bad Project"}, rlenv.ResetSpec{Lab: "lab-web"}},
		{"invalid subnet", &rlenv.ComposeLabResetter{Subnet: "not-a-cidr"}, rlenv.ResetSpec{Lab: "lab-web"}},
		{"invalid lab ip", &rlenv.ComposeLabResetter{LabIP: "999.1.1.1"}, rlenv.ResetSpec{Lab: "lab-web"}},
		{"invalid compose file", &rlenv.ComposeLabResetter{ComposeFile: "a\nb"}, rlenv.ResetSpec{Lab: "lab-web"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.resetter.BuildResetCommands(tc.spec)
			require.Error(t, err)
			if tc.name == "unknown lab" {
				require.True(t, errors.Is(err, rlenv.ErrUnsupportedLabProfile))
			}
		})
	}
}

func TestComposeResetterResetRunsCommandsInOrder(t *testing.T) {
	t.Setenv("COMPOSE_PROJECT_NAME", "rt-u7-run")

	var got []rlenv.ComposeCommand
	r := &rlenv.ComposeLabResetter{
		RunCommand: func(ctx context.Context, cmd rlenv.ComposeCommand) error {
			require.NoError(t, ctx.Err())
			got = append(got, cmd)
			return nil
		},
	}
	require.NoError(t, r.Reset(context.Background(), rlenv.ResetSpec{Lab: "qemu-windows", EngagementID: "eng-1"}))
	require.Len(t, got, 2)
	require.Equal(t, "down", got[0].Args[5])
	require.Equal(t, "up", got[1].Args[5])
	require.Equal(t, "qemu-windows", got[0].Args[4])

	// Context cancellation and command errors are surfaced.
	r.RunCommand = func(ctx context.Context, cmd rlenv.ComposeCommand) error {
		return context.Canceled
	}
	err := r.Reset(context.Background(), rlenv.ResetSpec{Lab: "lab-web"})
	require.ErrorIs(t, err, context.Canceled)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = r.Reset(ctx, rlenv.ResetSpec{Lab: "lab-web"})
	require.ErrorIs(t, err, context.Canceled)

	// Nil context is rejected without executing anything.
	var nilCtx context.Context
	err = r.Reset(nilCtx, rlenv.ResetSpec{Lab: "lab-web"})
	require.Error(t, err)
}

func TestComposeResetterLiveGuarded(t *testing.T) {
	if os.Getenv("PWNIX_LAB_RESET_LIVE") == "" {
		t.Skip("PWNIX_LAB_RESET_LIVE is not set; live compose lab reset skipped (default tests never invoke host Docker)")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI unavailable on this runner; live compose lab reset skipped")
	}
	r := &rlenv.ComposeLabResetter{}
	require.NoError(t, r.Reset(context.Background(), rlenv.ResetSpec{Lab: "lab-web"}))
}
