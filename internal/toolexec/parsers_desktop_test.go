package toolexec

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDesktopOutputParsersRegisteredAndStructured(t *testing.T) {
	for _, name := range []string{"desktop-asar-json", "desktop-cdp-json", "desktop-native-json"} {
		_, ok := lookupParser(name)
		require.True(t, ok, "desktop parser %s must be registered", name)
	}

	t.Run("asar JSON", func(t *testing.T) {
		input := `{"files":["app/main.js","package.json"],"total":2,"main":"app/main.js","preload":"app/preload.js","fuses":["RunAsNode=false"],"limitations":["token=asar-secret-sentinel"],"executed":false}`
		out, ok := ParseToolOutput("desktop-asar-json", []byte(input), 65536)
		require.True(t, ok)
		require.LessOrEqual(t, len(out), 65536)
		var parsed DesktopASARNormalizedOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "desktop-asar-json", parsed.Parser)
		require.ElementsMatch(t, []string{"app/main.js", "package.json"}, parsed.Files)
		require.Equal(t, 2, parsed.Total)
		require.Equal(t, "app/main.js", parsed.Main)
		require.Equal(t, "app/preload.js", parsed.Preload)
		require.Equal(t, []string{"RunAsNode=false"}, parsed.Fuses)
		require.False(t, parsed.Executed)
		require.NotContains(t, out, "asar-secret-sentinel")
	})

	t.Run("asar newline listing", func(t *testing.T) {
		out, ok := ParseToolOutput("desktop-asar-json", []byte("app/main.js\npackage.json\n"), 65536)
		require.True(t, ok)
		var parsed DesktopASARNormalizedOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.ElementsMatch(t, []string{"app/main.js", "package.json"}, parsed.Files)
		require.False(t, parsed.Executed)
	})

	t.Run("cdp array and object", func(t *testing.T) {
		arrayInput := `[{"id":"target-1","type":"page","title":"Lab token=cdp-secret-sentinel","url":"http://127.0.0.1:3000/index.html?token=url-secret","attached":true}]`
		out, ok := ParseToolOutput("desktop-cdp-json", []byte(arrayInput), 65536)
		require.True(t, ok)
		var parsed DesktopCDPNormalizedOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "desktop-cdp-json", parsed.Parser)
		require.Equal(t, []string{"target-1"}, parsed.Targets)
		require.Len(t, parsed.Pages, 1)
		require.Equal(t, "target-1", parsed.Pages[0].ID)
		require.Equal(t, "page", parsed.Pages[0].Type)
		require.True(t, parsed.Pages[0].Attached)
		require.NotContains(t, out, "cdp-secret-sentinel")
		require.NotContains(t, out, "url-secret")

		objectInput := `{"pages":[{"id":"target-2","type":"page","title":"ok","url":"http://127.0.0.1:3000/"}],"targets":["target-2"],"limitations":["bounded"]}`
		out, ok = ParseToolOutput("desktop-cdp-json", []byte(objectInput), 65536)
		require.True(t, ok)
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, []string{"target-2"}, parsed.Targets)
		require.Equal(t, []string{"bounded"}, parsed.Limitations)
	})

	t.Run("native JSON", func(t *testing.T) {
		input := `{"provider":"rea","format":"PE32","architecture":"x86-64","facts":["format: PE32","credential=AKIAABCDEFGHIJKLMNOP"],"evidence_ids":["ev-1"],"limitations":["bounded"]}`
		out, ok := ParseToolOutput("desktop-native-json", []byte(input), 65536)
		require.True(t, ok)
		var parsed DesktopNativeNormalizedOutput
		require.NoError(t, json.Unmarshal([]byte(out), &parsed))
		require.Equal(t, "desktop-native-json", parsed.Parser)
		require.Equal(t, "rea", parsed.Provider)
		require.Equal(t, "PE32", parsed.Format)
		require.Equal(t, "x86-64", parsed.Architecture)
		require.NotEmpty(t, parsed.Facts)
		require.Equal(t, []string{"ev-1"}, parsed.EvidenceIDs)
		require.NotContains(t, out, "AKIAABCDEFGHIJKLMNOP")
	})
}

func TestDesktopOutputParsersMalformedAndOversizeFallback(t *testing.T) {
	inputs := [][]byte{
		[]byte("{"),
		[]byte("not json at all"),
		[]byte("\x00\xff\xfeBearer malformed-secret-sentinel"),
		[]byte(strings.Repeat("A", desktopParserMaxInputBytes+16)),
		[]byte(`{"unexpected":["token=malformed-secret-sentinel"]}`),
	}
	parsers := []string{"desktop-asar-json", "desktop-cdp-json", "desktop-native-json"}
	for _, parser := range parsers {
		for i, input := range inputs {
			out, ok := ParseToolOutput(parser, input, 512)
			require.True(t, ok, "%s input %d", parser, i)
			require.LessOrEqual(t, len(out), 512, "%s input %d exceeded max bytes", parser, i)
			require.True(t, json.Valid([]byte(out)), "%s input %d must return valid JSON", parser, i)
			require.NotContains(t, out, "\x00", "%s input %d emitted NUL", parser, i)
			require.NotContains(t, out, "malformed-secret-sentinel", "%s input %d leaked secret", parser, i)
		}
	}

	// Empty input is handled by ParseToolOutput's common empty check.
	for _, parser := range parsers {
		_, ok := ParseToolOutput(parser, nil, 512)
		require.False(t, ok, parser)
	}
}
