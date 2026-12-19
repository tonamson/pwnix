package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAssistantNormalizeContext(t *testing.T) {
	t.Run("empty and null", func(t *testing.T) {
		for _, raw := range []json.RawMessage{nil, {}, json.RawMessage("null")} {
			got, err := NormalizeAssistantContext(raw)
			require.NoError(t, err)
			require.JSONEq(t, `{}`, string(got))
		}
	})

	t.Run("canonical sorted whitelist", func(t *testing.T) {
		raw := json.RawMessage(`{"run_id":"run-1","page_path":"/runs","locale":"vi","cve_id":"cve-2024-1234"}`)
		got, err := NormalizeAssistantContext(raw)
		require.NoError(t, err)
		require.Equal(t, `{"cve_id":"CVE-2024-1234","locale":"vi","page_path":"/runs","run_id":"run-1"}`, string(got))
	})

	t.Run("unknown key", func(t *testing.T) {
		_, err := NormalizeAssistantContext(json.RawMessage(`{"token":"x"}`))
		require.ErrorIs(t, err, ErrAssistantInvalidContext)
	})

	t.Run("non object", func(t *testing.T) {
		_, err := NormalizeAssistantContext(json.RawMessage(`["/runs"]`))
		require.ErrorIs(t, err, ErrAssistantInvalidContext)
	})

	t.Run("non string value", func(t *testing.T) {
		_, err := NormalizeAssistantContext(json.RawMessage(`{"run_id":1}`))
		require.ErrorIs(t, err, ErrAssistantInvalidContext)
	})

	t.Run("bad page paths", func(t *testing.T) {
		for _, value := range []string{"runs", "//evil", "/a//b", "/a\nb"} {
			raw, err := json.Marshal(map[string]string{"page_path": value})
			require.NoError(t, err)
			_, err = NormalizeAssistantContext(raw)
			require.ErrorIs(t, err, ErrAssistantInvalidContext, value)
		}
		raw, err := json.Marshal(map[string]string{"page_path": "/" + strings.Repeat("a", 256)})
		require.NoError(t, err)
		_, err = NormalizeAssistantContext(raw)
		require.ErrorIs(t, err, ErrAssistantInvalidContext)
	})

	t.Run("bad locale", func(t *testing.T) {
		_, err := NormalizeAssistantContext(json.RawMessage(`{"locale":"fr"}`))
		require.ErrorIs(t, err, ErrAssistantInvalidContext)
	})

	t.Run("bad selected tab", func(t *testing.T) {
		_, err := NormalizeAssistantContext(json.RawMessage(`{"selected_tab":"billing"}`))
		require.ErrorIs(t, err, ErrAssistantInvalidContext)
	})

	t.Run("bad cve", func(t *testing.T) {
		for _, value := range []string{"CVE-24-1234", "CVE-2024-123", "x", "CVE-2024-1234/extra"} {
			_, err := NormalizeAssistantContext(json.RawMessage(`{"cve_id":"` + value + `"}`))
			require.ErrorIs(t, err, ErrAssistantInvalidContext, value)
		}
	})

	t.Run("bad id", func(t *testing.T) {
		for _, value := range []string{"-run", "run/1", strings.Repeat("a", 129)} {
			raw, err := json.Marshal(map[string]string{"run_id": value})
			require.NoError(t, err)
			_, err = NormalizeAssistantContext(raw)
			require.ErrorIs(t, err, ErrAssistantInvalidContext, value)
		}
	})
}

func TestAssistantValidateTitleAndText(t *testing.T) {
	title := strings.Repeat("t", AssistantMaxTitleRunes)
	got, err := ValidateAssistantTitle("  " + title + "  ")
	require.NoError(t, err)
	require.Equal(t, title, got)
	_, err = ValidateAssistantTitle(strings.Repeat("t", AssistantMaxTitleRunes+1))
	require.ErrorIs(t, err, ErrAssistantInvalidTitle)
	_, err = ValidateAssistantTitle("line\nbreak")
	require.ErrorIs(t, err, ErrAssistantInvalidTitle)

	for _, text := range []string{"", "   ", "\n\t"} {
		_, err := ValidateAssistantText(text)
		require.ErrorIs(t, err, ErrAssistantInvalidText, text)
	}
	full := strings.Repeat("x", AssistantMaxTextRunes)
	got, err = ValidateAssistantText(full)
	require.NoError(t, err)
	require.Len(t, []rune(got), AssistantMaxTextRunes)
	_, err = ValidateAssistantText(strings.Repeat("x", AssistantMaxTextRunes+1))
	require.ErrorIs(t, err, ErrAssistantInvalidText)
	got, err = ValidateAssistantText("  hello\nworld\t ")
	require.NoError(t, err)
	require.Equal(t, "hello\nworld", got)
	_, err = ValidateAssistantText("hello\x00world")
	require.ErrorIs(t, err, ErrAssistantInvalidText)
}

func TestAssistantCursor(t *testing.T) {
	at := time.Date(2026, 12, 19, 10, 0, 0, 123456789, time.UTC)
	cursor := AssistantCursor{CreatedAt: at, ID: "thread-1"}
	encoded := cursor.Encode()
	require.NotEmpty(t, encoded)
	require.NotContains(t, encoded, "thread-1")
	decoded, err := ParseAssistantCursor(encoded)
	require.NoError(t, err)
	require.Equal(t, cursor.ID, decoded.ID)
	require.True(t, cursor.CreatedAt.Equal(decoded.CreatedAt))

	for _, invalid := range []string{"", "not-base64!", "aGVsbG8=", encoded + "!"} {
		_, err := ParseAssistantCursor(invalid)
		require.ErrorIs(t, err, ErrAssistantInvalidCursor, invalid)
	}
}

func TestAssistantPayloadHash(t *testing.T) {
	payload := []byte(`{"engagement_id":"eng-1","goal":"recon"}`)
	got := HashAssistantActionPayload(payload)
	sum := sha256.Sum256(payload)
	require.Equal(t, hex.EncodeToString(sum[:]), got)
	require.Len(t, got, 64)
	require.Equal(t, got, HashAssistantActionPayload(payload))
	require.NotEqual(t, got, HashAssistantActionPayload([]byte(`{"goal":"recon","engagement_id":"eng-1"}`)))
}

func TestAssistantPayloadStrictDecode(t *testing.T) {
	var create AssistantEngagementCreatePayload
	err := DecodeAssistantActionPayload([]byte(`{"name":"Acme","bogus":true}`), &create)
	require.Error(t, err)

	err = DecodeAssistantActionPayload([]byte(`{"name":"Acme"} {"name":"Other"}`), &create)
	require.Error(t, err)

	err = DecodeAssistantActionPayload([]byte(`{"name":"Acme","profile":"web","environment":"production","trace_capture_mode":"off"}`), &create)
	require.NoError(t, err)
	require.Equal(t, "Acme", create.Name)

	var policy AssistantPolicyUpdatePayload
	err = DecodeAssistantActionPayload([]byte(`{"engagement_id":"eng-1","approval_mode":"strict","max_rate_per_min":20,"l3_gateway_enabled":true,"caps_json":"{}","skip_approval":true}`), &policy)
	require.Error(t, err)

	err = DecodeAssistantActionPayload([]byte(`{"engagement_id":"eng-1","approval_mode":"strict","max_rate_per_min":20,"l3_gateway_enabled":true,"caps_json":"{}"}`), &policy)
	require.NoError(t, err)
	require.Equal(t, "eng-1", policy.EngagementID)
	require.NotNil(t, policy.ApprovalMode)
	require.Equal(t, ApprovalModeStrict, *policy.ApprovalMode)
	require.NotNil(t, policy.MaxRatePerMin)
	require.Equal(t, 20, *policy.MaxRatePerMin)
}

func TestAssistantActionStatusAndTypeConstants(t *testing.T) {
	for _, status := range []string{
		AssistantActionPending, AssistantActionExecuting, AssistantActionSucceeded,
		AssistantActionFailed, AssistantActionRejected, AssistantActionExpired, AssistantActionSuperseded,
	} {
		require.True(t, ValidAssistantActionStatus(status), status)
	}
	require.False(t, ValidAssistantActionStatus("confirmed"))

	for _, actionType := range []string{
		AssistantActionEngagementCreate, AssistantActionEngagementUpdate,
		AssistantActionEngagementActivate, AssistantActionEngagementArchive,
		AssistantActionScopeAdd, AssistantActionScopeDelete, AssistantActionPolicyUpdate,
		AssistantActionRunStart, AssistantActionPlaybookRun, AssistantActionReportRequest,
		AssistantActionRunControl, AssistantActionCleanupPropose,
	} {
		require.True(t, ValidAssistantActionType(actionType), actionType)
	}
	require.False(t, ValidAssistantActionType("action.confirm"))
	require.Equal(t, 15*time.Minute, AssistantActionTTL)
}

func TestAssistantActionSummaryValidation(t *testing.T) {
	valid := AssistantActionSummary{
		Complete: true,
		Target: AssistantActionTarget{
			Kind:   AssistantActionTargetEngagement,
			ID:     "eng-1",
			Label:  "Acme Q1",
			UIPath: "/engagements?id=eng-1",
		},
		Fields: []AssistantActionField{
			{Key: "status", From: "draft", To: "active"},
			{Key: "valid_to", Value: "2026-12-31T00:00:00Z"},
			{Key: "passive_sources_enabled", Value: []string{"crt.sh"}},
		},
		Consequences: []string{"activates", "authorizationWindowApplies"},
	}
	require.NoError(t, valid.Validate())
	encoded, err := MarshalAssistantActionSummary(valid)
	require.NoError(t, err)
	require.True(t, json.Valid(encoded))

	incomplete := valid
	incomplete.Complete = false
	err = incomplete.Validate()
	require.ErrorIs(t, err, ErrAssistantSummaryInvalid)
	require.Contains(t, err.Error(), "summary_incomplete")

	tooManyFields := valid
	tooManyFields.Fields = make([]AssistantActionField, AssistantSummaryMaxFields+1)
	for i := range tooManyFields.Fields {
		tooManyFields.Fields[i] = AssistantActionField{Key: "k", Value: "v"}
	}
	require.ErrorIs(t, tooManyFields.Validate(), ErrAssistantSummaryInvalid)

	tooLongValue := valid
	tooLongValue.Fields = []AssistantActionField{{Key: "notes", Value: strings.Repeat("x", AssistantSummaryMaxValueRunes+1)}}
	require.ErrorIs(t, tooLongValue.Validate(), ErrAssistantSummaryInvalid)

	oversize := valid
	oversize.Fields = make([]AssistantActionField, 64)
	for i := range oversize.Fields {
		oversize.Fields[i] = AssistantActionField{Key: "field", Value: strings.Repeat("y", AssistantSummaryMaxValueRunes)}
	}
	require.ErrorIs(t, oversize.Validate(), ErrAssistantSummaryInvalid)

	badTarget := valid
	badTarget.Target.Kind = "database"
	require.ErrorIs(t, badTarget.Validate(), ErrAssistantSummaryInvalid)

	badConsequence := valid
	badConsequence.Consequences = []string{"runsShell"}
	require.ErrorIs(t, badConsequence.Validate(), ErrAssistantSummaryInvalid)

	badArray := valid
	badArray.Fields = []AssistantActionField{{Key: "ports", Value: []any{"443", 1}}}
	require.ErrorIs(t, badArray.Validate(), ErrAssistantSummaryInvalid)

	nilArrays := AssistantActionSummary{
		Complete: true,
		Target:   AssistantActionTarget{Kind: AssistantActionTargetRun, Label: "Run"},
	}
	require.NoError(t, nilArrays.Validate())
	encoded, err = MarshalAssistantActionSummary(nilArrays)
	require.NoError(t, err)
	require.Contains(t, string(encoded), `"fields":[]`)
	require.Contains(t, string(encoded), `"consequences":[]`)
}

func TestAssistantContextErrorsAreStable(t *testing.T) {
	_, err := NormalizeAssistantContext(json.RawMessage(`{"unknown":"x"}`))
	require.True(t, errors.Is(err, ErrAssistantInvalidContext))
}
