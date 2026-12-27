package agents

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNormalizeAgentReportCoercesExpectedCheckDrift(t *testing.T) {
	report := AgentReport{
		Status: ReportStatusDone,
		Findings: []AgentFinding{
			{
				Title: "json path placed in value",
				POC: &AgentFindingPOC{Language: "http", Script: "GET /x", ExpectedCheck: &AgentExpectedCheck{
					Kind: "json_path", Value: "$.data", StatusCode: 200,
				}},
			},
			{
				Title: "http status with explanatory value",
				POC: &AgentFindingPOC{Language: "http", Script: "GET /x", ExpectedCheck: &AgentExpectedCheck{
					Kind: "http_status", Value: "some text", StatusCode: 403,
				}},
			},
			{
				Title: "json path missing root prefix",
				POC: &AgentFindingPOC{Language: "http", Script: "GET /x", ExpectedCheck: &AgentExpectedCheck{
					Kind: "json_path", JSONPath: "question.question", Value: "yes",
				}},
			},
			{
				Title: "invalid json path falls back to status",
				POC: &AgentFindingPOC{Language: "http", Script: "GET /x", ExpectedCheck: &AgentExpectedCheck{
					Kind: "json_path", JSONPath: "data[0].id", StatusCode: 500,
				}},
			},
			{
				Title: "unrecoverable malformed PoC is dropped, finding kept",
				POC: &AgentFindingPOC{Language: "http", Script: "GET /x", ExpectedCheck: &AgentExpectedCheck{
					Kind: "json_path", JSONPath: "data[0].id",
				}},
			},
		},
	}
	NormalizeAgentReport(&report)
	require.NoError(t, ValidateAgentReport(report))
	require.Equal(t, "json_path", report.Findings[0].POC.ExpectedCheck.Kind)
	require.Equal(t, "$.data", report.Findings[0].POC.ExpectedCheck.JSONPath)
	require.Empty(t, report.Findings[0].POC.ExpectedCheck.Value)
	require.Zero(t, report.Findings[0].POC.ExpectedCheck.StatusCode)

	require.Equal(t, "http_status", report.Findings[1].POC.ExpectedCheck.Kind)
	require.Equal(t, 403, report.Findings[1].POC.ExpectedCheck.StatusCode)
	require.Empty(t, report.Findings[1].POC.ExpectedCheck.Value)

	require.Equal(t, "$.question.question", report.Findings[2].POC.ExpectedCheck.JSONPath)
	require.Equal(t, "yes", report.Findings[2].POC.ExpectedCheck.Value)

	require.Equal(t, "http_status", report.Findings[3].POC.ExpectedCheck.Kind)
	require.Equal(t, 500, report.Findings[3].POC.ExpectedCheck.StatusCode)
	require.Nil(t, report.Findings[4].POC)
}
