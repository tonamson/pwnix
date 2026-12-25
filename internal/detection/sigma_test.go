package detection

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const validSigma = `title: Suspicious PowerShell Encoded Command
id: 11111111-1111-4111-8111-111111111111
status: experimental
description: Detects PowerShell launched with an encoded command argument.
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: \powershell.exe
    CommandLine|contains: ' -enc '
  condition: selection
level: high
tags:
  - attack.execution
  - attack.t1059.001
license: DRL-1.1
`

func TestSigmaParse(t *testing.T) {
	r, err := ParseSigma([]byte(validSigma))
	require.NoError(t, err)
	require.Equal(t, "Suspicious PowerShell Encoded Command", r.Title)
	require.Equal(t, "11111111-1111-4111-8111-111111111111", r.ID)
	require.Equal(t, "high", r.Level)
	require.NotEmpty(t, r.LogSource)
	require.NotEmpty(t, r.Detection)
	require.Len(t, r.SHA256, 64)
	require.Equal(t, validSigma, string(r.RawYAML))
}

func TestSigmaParseErrors(t *testing.T) {
	cases := map[string]struct {
		in     string
		errIs  error
		errSub string
	}{
		"empty":            {in: "", errIs: ErrInvalidSigma},
		"not yaml mapping": {in: "- just\n- a\n- list\n", errIs: ErrInvalidSigma},
		"missing title": {in: strings.Replace(validSigma,
			"title: Suspicious PowerShell Encoded Command\n", "", 1), errIs: ErrInvalidSigma, errSub: "title"},
		"missing detection": {in: `title: x
id: y
level: low
logsource:
  product: windows
tags:
  - attack.t1046
`, errIs: ErrInvalidSigma, errSub: "detection"},
		"no condition": {in: `title: x
id: y
level: low
logsource:
  product: windows
detection:
  selection:
    a: b
tags:
  - attack.t1046
`, errIs: ErrInvalidSigma, errSub: "condition"},
		"no attack tag": {in: `title: x
id: y
level: low
logsource:
  product: windows
detection:
  selection:
    a: b
  condition: selection
tags:
  - some.other.tag
`, errIs: ErrNoAttackTag},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSigma([]byte(tc.in))
			require.Error(t, err)
			require.ErrorIs(t, err, tc.errIs)
			if tc.errSub != "" {
				require.Contains(t, err.Error(), tc.errSub)
			}
		})
	}
}

func TestSigmaParseOversize(t *testing.T) {
	big := validSigma + "\n# " + strings.Repeat("A", MaxSigmaBytes)
	_, err := ParseSigma([]byte(big))
	require.ErrorIs(t, err, ErrInvalidSigma)
	require.Contains(t, err.Error(), "exceeds max")
}

func TestSigmaParseControlChars(t *testing.T) {
	in := strings.Replace(validSigma, "Suspicious PowerShell Encoded Command",
		"Bad\x01Title", 1)
	_, err := ParseSigma([]byte(in))
	require.ErrorIs(t, err, ErrInvalidSigma)
	require.Contains(t, err.Error(), "control characters")
}

func TestSigmaAttackMapping(t *testing.T) {
	r := Rule{Tags: []string{"attack.t1046", "attack.discovery", "attack.T1046", "attack.t1059.001"}}
	ids, err := AttackTechniqueIDs(r)
	require.NoError(t, err)
	require.Equal(t, []string{"T1046", "T1059.001"}, ids) // uppercased, deduped, sorted
}

func TestSigmaAttackMappingMalformed(t *testing.T) {
	r := Rule{Tags: []string{"attack.t999"}} // too few digits
	_, err := AttackTechniqueIDs(r)
	require.ErrorIs(t, err, ErrInvalidSigma)
}

func TestSigmaUnsupported(t *testing.T) {
	cases := map[string]string{
		"aggregation": `title: t
id: i
level: low
logsource:
  product: windows
detection:
  selection:
    EventID: 4625
  condition: selection | count() by User > 5
tags:
  - attack.t1046
`,
		"near": `title: t
id: i
level: low
logsource:
  product: windows
detection:
  sel1:
    a: b
  sel2:
    c: d
  condition: sel1 | near sel2
tags:
  - attack.t1046
`,
		"bad modifier": `title: t
id: i
level: low
logsource:
  product: windows
detection:
  selection:
    Field|base64offset|contains: abc
  condition: selection
tags:
  - attack.t1046
`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			r, err := ParseSigma([]byte(raw))
			require.NoError(t, err)
			err = Supported(r)
			require.Error(t, err)
			require.ErrorIs(t, err, ErrUnsupportedSigma)
		})
	}
}

func TestSigmaSupportedOK(t *testing.T) {
	r, err := ParseSigma([]byte(validSigma))
	require.NoError(t, err)
	require.NoError(t, Supported(r))
}

func TestSigmaUnsupportedOversizeContent(t *testing.T) {
	r := Rule{RawYAML: []byte(strings.Repeat("x", MaxRuleContentBytes+1)), Detection: map[string]any{"condition": "selection"}}
	err := Supported(r)
	require.ErrorIs(t, err, ErrUnsupportedSigma)
	require.True(t, errors.Is(err, ErrUnsupportedSigma))
}
