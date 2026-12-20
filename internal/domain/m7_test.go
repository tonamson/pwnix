package domain

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestM7CloudRatePolicyAndLabProfilesJSON(t *testing.T) {
	p, err := CloudRatePolicyFromJSON([]byte(`{"requests_per_minute":60,"burst":10,"max_concurrent":2}`))
	require.NoError(t, err)
	require.Equal(t, CloudRatePolicy{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 2}, p)
	require.NoError(t, p.Validate())

	for _, raw := range []string{
		`{"requests_per_minute":0,"burst":10,"max_concurrent":2}`,
		`{"requests_per_minute":601,"burst":10,"max_concurrent":2}`,
		`{"requests_per_minute":60,"burst":0,"max_concurrent":2}`,
		`{"requests_per_minute":60,"burst":101,"max_concurrent":2}`,
		`{"requests_per_minute":60,"burst":10,"max_concurrent":0}`,
		`{"requests_per_minute":60,"burst":10,"max_concurrent":17}`,
		`{"requests_per_minute":60,"burst":10,"max_concurrent":2,"extra":1}`,
		`{"requests_per_minute":60,"burst":10}`,
		`{"requests_per_minute":60.5,"burst":10,"max_concurrent":2}`,
		`[]`, `null`, `not-json`,
		`{"requests_per_minute":"60","burst":10,"max_concurrent":2}`,
	} {
		_, err := CloudRatePolicyFromJSON([]byte(raw))
		require.Error(t, err, "raw=%s", raw)
	}
	require.Error(t, (CloudRatePolicy{RequestsPerMinute: 0, Burst: 10, MaxConcurrent: 2}).Validate())
	require.Equal(t, CloudRatePolicy{RequestsPerMinute: 60, Burst: 10, MaxConcurrent: 2}, DefaultCloudRatePolicy())

	profiles, err := LabProfilesFromJSON([]byte(`["lab-cloud","lab-isolated","lab-windows"]`))
	require.NoError(t, err)
	require.Equal(t, []string{"lab-cloud", "lab-isolated", "lab-windows"}, profiles)
	iapProfiles, err := LabProfilesFromJSON([]byte(`["lab-game-iap"]`))
	require.NoError(t, err)
	require.Equal(t, []string{"lab-game-iap"}, iapProfiles)
	require.NoError(t, ValidateLabProfiles([]string{"lab-cloud", "lab-isolated", "lab-windows", "lab-game-iap"}))
	require.NoError(t, ValidateLabProfiles([]string{"lab-cloud"}))
	require.NoError(t, ValidateLabProfiles(nil))
	require.NoError(t, ValidateLabProfiles([]string{}))
	for _, raw := range []string{
		`["lab-home"]`, `["lab-cloud","lab-cloud"]`, `["lab-cloud "]`,
		`[""]`, `"lab-cloud"`, `{}`, `not-json`, `["lab-cloud",1]`,
	} {
		_, err := LabProfilesFromJSON([]byte(raw))
		require.Error(t, err, "raw=%s", raw)
	}
	require.Error(t, ValidateLabProfiles([]string{"lab-home"}))
	require.Error(t, ValidateLabProfiles([]string{"lab-cloud", "lab-cloud"}))
	require.Error(t, ValidateLabProfiles([]string{"lab-cloud "}))
	require.True(t, ValidLabProfile("lab-cloud"))
	require.True(t, ValidLabProfile("lab-game-iap"))
	require.False(t, ValidLabProfile("lab-home"))
	require.True(t, LabProfileCloud.Valid())
	require.True(t, LabProfileIsolated.Valid())
	require.True(t, LabProfileWindows.Valid())
	require.True(t, LabProfileGameIAP.Valid())
	require.False(t, LabProfile("bogus").Valid())

	// Provider/status/enum validators.
	for _, p := range []CloudProvider{CloudProviderAWS, CloudProviderAzure, CloudProviderGCP} {
		require.True(t, p.Valid())
	}
	require.False(t, CloudProvider("oracle").Valid())
	require.True(t, CloudCredentialStatusActive.Valid())
	require.True(t, CloudCredentialStatusRevoked.Valid())
	require.False(t, CloudCredentialStatus("expired").Valid())
	for _, s := range []LabServiceStatus{"creating", "running", "stopping", "stopped", "failed", "cleaned"} {
		require.True(t, s.Valid(), string(s))
	}
	require.False(t, LabServiceStatus("queued").Valid())
	for _, h := range []LabServiceHealth{"unknown", "healthy", "unhealthy"} {
		require.True(t, h.Valid(), string(h))
	}
	require.False(t, LabServiceHealth("degraded").Valid())
	for _, c := range []LabServiceCleanupState{"none", "requested", "done", "failed"} {
		require.True(t, c.Valid(), string(c))
	}
	require.False(t, LabServiceCleanupState("pending").Valid())
	for _, s := range []LabServiceActionStatus{"pending", "running", "done", "failed", "denied"} {
		require.True(t, s.Valid(), string(s))
	}
	require.False(t, LabServiceActionStatus("bogus").Valid())
	for _, k := range []LabAvailabilityKind{"runner", "image"} {
		require.True(t, k.Valid(), string(k))
	}
	require.False(t, LabAvailabilityKind("host").Valid())

	require.NoError(t, ValidateCredentialTTLSeconds(30))
	require.NoError(t, ValidateCredentialTTLSeconds(3600))
	require.Error(t, ValidateCredentialTTLSeconds(29))
	require.Error(t, ValidateCredentialTTLSeconds(3601))
}

func TestM7JSONBoundaryValidators(t *testing.T) {
	validCleanup := []string{
		`{}`,
		`{"containers":["c1","c2"],"volumes":["v1"],"networks":["n1"],"labels":{"k":"v"},"timeout_seconds":30}`,
	}
	for _, raw := range validCleanup {
		require.NoError(t, ValidateCleanupSpecJSON([]byte(raw)), raw)
	}
	invalidCleanup := []string{
		`[]`, `null`, `not-json`, `{"unknown":1}`,
		`{"containers":"not-array"}`, `{"containers":[1]}`,
		`{"containers":[""]}`, `{"containers":["bad\u0000"]}`,
		`{"volumes":["` + strings.Repeat("a", 300) + `"]}`,
		`{"labels":{"k":1}}`, `{"labels":{"":"v"}}`, `{"labels":{"k":"bad\u0000"}}`,
		`{"timeout_seconds":0}`, `{"timeout_seconds":3601}`, `{"timeout_seconds":1.5}`,
		`{"timeout_seconds":"30"}`,
		`{"containers":["` + strings.Repeat("a", 17*1024) + `"]}`,
	}
	for _, raw := range invalidCleanup {
		require.Error(t, ValidateCleanupSpecJSON([]byte(raw)), raw)
	}

	validLimits := []string{
		`{}`,
		`{"memory_bytes":67108864,"nano_cpus":0.05,"pids_limit":32,"ttl_seconds":60,"timeout_seconds":1}`,
		`{"memory_bytes":4294967296,"nano_cpus":2.0,"pids_limit":2048,"ttl_seconds":7200,"timeout_seconds":3600}`,
	}
	for _, raw := range validLimits {
		require.NoError(t, ValidateLimitsJSON([]byte(raw)), raw)
	}
	invalidLimits := []string{
		`[]`, `not-json`, `{"unknown":1}`,
		`{"memory_bytes":67108863}`, `{"memory_bytes":4294967297}`, `{"memory_bytes":"1"}`,
		`{"memory_bytes":999999999999999999999999}`,
		`{"nano_cpus":0.049}`, `{"nano_cpus":2.001}`, `{"nano_cpus":NaN}`, `{"nano_cpus":"0.5"}`,
		`{"pids_limit":31}`, `{"pids_limit":2049}`, `{"pids_limit":32.5}`,
		`{"ttl_seconds":59}`, `{"ttl_seconds":7201}`,
		`{"timeout_seconds":0}`, `{"timeout_seconds":3601}`,
		`{"memory_bytes":4294967296,"pad":"` + strings.Repeat("a", 4200) + `"}`,
	}
	for _, raw := range invalidLimits {
		require.Error(t, ValidateLimitsJSON([]byte(raw)), raw)
	}

	validMeta := []string{
		`{}`,
		`{"purpose":"lab","nested":{"a":["x",1,true,null]}}`,
		`{"a":{"b":{"c":{"d":"deep-ok"}}}}`,
	}
	for _, raw := range validMeta {
		require.NoError(t, ValidateMetadataJSON([]byte(raw)), raw)
	}
	invalidMeta := []string{
		`[]`, `not-json`,
		`{"a":{"b":{"c":{"d":{"e":"too-deep"}}}}}`,
		`{"secret":"x"}`, `{"my_password":"x"}`, `{"TOKEN":"x"}`,
		`{"note":"contains private_key here"}`, `{"x":"AWS_SECRET_ACCESS_KEY"}`,
		`{"note":"has \u0000 control"}`,
		`{"note":"` + strings.Repeat("a", 1025) + `"}`,
		`{"pad":"` + strings.Repeat("a", 17*1024) + `"}`,
		`{"x":1} trailing`,
	}
	for _, raw := range invalidMeta {
		require.Error(t, ValidateMetadataJSON([]byte(raw)), raw)
	}

	// Endpoint allowlist JSON.
	require.NoError(t, ValidateEndpointAllowlistJSON([]byte(`{}`)))
	require.NoError(t, ValidateEndpointAllowlistJSON([]byte(`{"aws":["amazonaws.com","*.amazonaws.com"],"azure":[],"gcp":["googleapis.com"]}`)))
	for _, raw := range []string{
		`[]`, `not-json`, `{"oracle":["x"]}`,
		`{"aws":"amazonaws.com"}`, `{"aws":[1]}`,
		`{"aws":[""]}`, `{"aws":["bad host"]}`,
		`{"aws":["` + strings.Repeat("a", 300) + `"]}`,
		`{"aws":["` + strings.Repeat("a", 17*1024) + `"]}`,
	} {
		require.Error(t, ValidateEndpointAllowlistJSON([]byte(raw)), raw)
	}
}

func TestM7ActionInputJSONValidator(t *testing.T) {
	schema := []byte(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{
			"target":{"type":"string","minLength":1,"maxLength":64},
			"count":{"type":"integer","minimum":1,"maximum":10}
		},
		"required":["target"]
	}`)
	require.NoError(t, ValidateActionInputJSON(schema, []byte(`{"target":"10.0.0.5","count":2}`)))
	require.NoError(t, ValidateActionInputJSONSyntax([]byte(`{"anything":{"nested":true}}`)))

	for _, raw := range []string{
		`{}`,
		`{"target":"10.0.0.5","extra":true}`,
		`{"target":""}`,
		`{"target":"10.0.0.5","count":11}`,
		`{"target":"10.0.0.5","count":1.5}`,
		`{"target":"10.0.0.5","count":"2"}`,
		`{"target":"../etc/passwd"}`,
		`{"target":"..\\windows"}`,
		`{"target":".."}`,
		`{"target":"bad\u0000char"}`,
		`{"target":"bad\nchar"}`,
		`[]`, `not-json`, `{"target":"x"} trailing`,
		`{"target":"` + strings.Repeat("a", 65) + `"}`,
	} {
		require.Error(t, ValidateActionInputJSON(schema, []byte(raw)), raw)
	}
	// >64KiB input rejects even if schema would accept it.
	bigSchema := []byte(`{"type":"object","additionalProperties":false,"properties":{"blob":{"type":"string"}},"required":["blob"]}`)
	big := []byte(`{"blob":"` + strings.Repeat("a", 65*1024) + `"}`)
	require.Error(t, ValidateActionInputJSON(bigSchema, big))

	// Schema must be valid, object-typed, and reject unknown properties.
	require.Error(t, ValidateActionInputJSON([]byte(`not-json`), []byte(`{}`)))
	require.Error(t, ValidateActionInputJSON([]byte(`{"type":"object","properties":{"a":{"type":"string"}}}`), []byte(`{"a":"x","b":1}`)))
	require.Error(t, ValidateActionInputJSON([]byte(`{"type":"string"}`), []byte(`"x"`)))

	require.Error(t, ValidateActionInputJSONSyntax([]byte(`not-json`)))
	require.Error(t, ValidateActionInputJSONSyntax([]byte(`{"path":"../x"}`)))
	require.Error(t, ValidateActionInputJSONSyntax([]byte(`{"path":"a\u0007b"}`)))
}
