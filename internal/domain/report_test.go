package domain_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/domain"
)

func TestReportEnumsAndDefaults(t *testing.T) {
	require.True(t, domain.ReportProfileBugBounty.Valid())
	require.True(t, domain.ReportProfileClientRedteam.Valid())
	require.True(t, domain.ReportProfileAPTAttack.Valid())
	require.True(t, domain.ReportProfileTechnicalWriteup.Valid())
	require.False(t, domain.ReportProfile("pdf").Valid())
	require.Equal(t, domain.ReportProfileBugBounty, domain.DefaultReportProfile)
	require.Equal(t, domain.ReportLanguageEN, domain.DefaultReportLanguage)
	require.True(t, domain.ReportLanguageEN.Valid())
	require.True(t, domain.ReportLanguageVI.Valid())
	require.False(t, domain.ReportLanguage("fr").Valid())
	require.True(t, domain.ReportRunStatusPending.Valid())
	require.True(t, domain.ReportRunStatusRendered.Valid())
	require.True(t, domain.ReportRunStatusFailed.Valid())
	require.False(t, domain.ReportRunStatus("done").Valid())
	for _, f := range []domain.ReportFormat{domain.ReportFormatZip, domain.ReportFormatMD, domain.ReportFormatJSON, domain.ReportFormatHTML} {
		require.True(t, f.Valid())
	}
	require.False(t, domain.ReportFormat("pdf").Valid())
	for _, s := range []domain.POCPackageStatus{domain.POCPackageStatusDraft, domain.POCPackageStatusPackaged, domain.POCPackageStatusVerified, domain.POCPackageStatusInvalid} {
		require.True(t, s.Valid())
	}
	require.False(t, domain.POCPackageStatus("bogus").Valid())
}
