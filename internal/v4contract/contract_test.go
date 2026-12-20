package v4contract_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/agents"
	"pwnix/internal/store"
	"pwnix/internal/v4contract"
)

// newTestStore mirrors internal/store's newTestStore helper (which is
// unexported in package store) by opening the same migrated temp SQLite store.
func newTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestV4BaselineContract(t *testing.T) {
	st := newTestStore(t)
	require.NoError(t, v4contract.CheckV3(context.Background(), st))
	require.True(t, agents.ValidWorkerRole("rea_analyst"))
	require.NoError(t, v4contract.ValidatePins(v4contract.Pins{
		REAVersion:  "7.1.0",
		NodeVersion: "24.22.1",
		ImageRef:    "pwnix-tools-rea:local",
	}))
	err := v4contract.ValidatePins(v4contract.Pins{REAVersion: "latest"})
	require.Error(t, err)
	require.Equal(t, "rea_version_unverified", v4contract.Code(err))
	require.Equal(t, v4contract.CodeREAVersionUnverified, v4contract.Code(err))

	baseline := v4contract.CurrentBaseline()
	for _, table := range baseline.Tables {
		var name string
		row := st.DB().QueryRowContext(context.Background(),
			`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table)
		require.NoError(t, row.Scan(&name), "missing V3 table %s", table)
		require.Equal(t, table, name)
	}
}

func TestBaselineValues(t *testing.T) {
	b := v4contract.CurrentBaseline()
	require.Equal(t, "00024_engagement_test_type.sql", b.LatestMigration)
	require.Equal(t, "00025_v4_mobile_desktop.sql", b.V4Migration)
	require.Equal(t, []string{
		"campaign_states",
		"campaign_briefs",
		"campaign_plans",
		"campaign_coverage_items",
		"campaign_labs",
		"campaign_triggers",
	}, b.Tables)
	require.Equal(t, []string{
		"recon", "analyst", "exploit", "verifier", "lab_replay", "rea_analyst",
	}, b.Roles)
	require.Contains(t, b.Skills, "core")
	require.Contains(t, b.Skills, "rea_analyst")
	require.Contains(t, b.Skills, "shared/evidence-capture")
	require.NotEmpty(t, b.Routes)
	for _, route := range b.Routes {
		require.True(t, strings.HasPrefix(route, "/api/v1/"), "route %q must be an /api/v1 convention", route)
	}
}

func TestCheckV3MissingTableError(t *testing.T) {
	st := newTestStore(t)
	_, err := st.DB().ExecContext(context.Background(), `DROP TABLE campaign_triggers`)
	require.NoError(t, err)
	err = v4contract.CheckV3(context.Background(), st)
	require.EqualError(t, err, "v3_contract_missing: campaign_triggers")
	require.Equal(t, v4contract.CodeV3ContractMissing, v4contract.Code(err))
}

func TestValidatePinsRejectsUnpinnedValues(t *testing.T) {
	valid := v4contract.Pins{
		REAVersion:  "7.1.0",
		NodeVersion: "24.22.1",
		ImageRef:    "pwnix-tools-rea:local",
	}
	require.NoError(t, v4contract.ValidatePins(valid))

	cases := []struct {
		name string
		edit func(*v4contract.Pins)
		code string
	}{
		{"rea latest", func(p *v4contract.Pins) { p.REAVersion = "latest" }, "rea_version_unverified"},
		{"rea empty", func(p *v4contract.Pins) { p.REAVersion = "" }, "rea_version_unverified"},
		{"rea mismatch", func(p *v4contract.Pins) { p.REAVersion = "7.0.0" }, "rea_version_unverified"},
		{"node latest", func(p *v4contract.Pins) { p.NodeVersion = "latest" }, "rea_node_unsupported"},
		{"node mismatch", func(p *v4contract.Pins) { p.NodeVersion = "22.0.0" }, "rea_node_unsupported"},
		{"image latest", func(p *v4contract.Pins) { p.ImageRef = "pwnix-tools-rea:latest" }, "rea_version_unverified"},
		{"image empty", func(p *v4contract.Pins) { p.ImageRef = "" }, "rea_version_unverified"},
		{"image mismatch", func(p *v4contract.Pins) { p.ImageRef = "other:local" }, "rea_version_unverified"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pins := valid
			tc.edit(&pins)
			err := v4contract.ValidatePins(pins)
			require.Error(t, err)
			require.Equal(t, tc.code, v4contract.Code(err))
		})
	}
}
