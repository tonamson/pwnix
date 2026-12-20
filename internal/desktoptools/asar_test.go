package desktoptools

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"pwnix/internal/platform"
)

type fixtureFile struct {
	name string
	data []byte
}

func encodeASARBytes(t *testing.T, header any, contents []byte) []byte {
	t.Helper()
	jsonBytes, err := json.Marshal(header)
	require.NoError(t, err)
	pad := (4 - ((4 + len(jsonBytes)) % 4)) % 4
	payload := make([]byte, 4+len(jsonBytes)+pad)
	binary.LittleEndian.PutUint32(payload[0:4], uint32(len(jsonBytes)))
	copy(payload[4:], jsonBytes)
	headerPickle := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(headerPickle[0:4], uint32(len(payload)))
	copy(headerPickle[4:], payload)

	out := make([]byte, 0, 8+len(headerPickle)+len(contents))
	var sizeBuf [8]byte
	binary.LittleEndian.PutUint32(sizeBuf[0:4], 4)
	binary.LittleEndian.PutUint32(sizeBuf[4:8], uint32(len(headerPickle)))
	out = append(out, sizeBuf[:]...)
	out = append(out, headerPickle...)
	out = append(out, contents...)
	return out
}

func buildASARFixture(t *testing.T, files []fixtureFile) []byte {
	t.Helper()
	contents := make([]byte, 0)
	rootFiles := map[string]any{}
	for _, file := range files {
		offset := len(contents)
		contents = append(contents, file.data...)
		parts := strings.Split(file.name, "/")
		node := rootFiles
		for i, part := range parts {
			if i == len(parts)-1 {
				node[part] = map[string]any{
					"offset": strconv.Itoa(offset),
					"size":   len(file.data),
				}
				continue
			}
			child, ok := node[part].(map[string]any)
			if !ok {
				child = map[string]any{"files": map[string]any{}}
				node[part] = child
			}
			node = child["files"].(map[string]any)
		}
	}
	return encodeASARBytes(t, map[string]any{"files": rootFiles}, contents)
}

func writeTempASAR(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sample.asar")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func TestInspectASARNoExecution(t *testing.T) {
	// Put fake node/electron/npm launchers first on PATH. Any execution during
	// inspection would create the marker file.
	binDir := t.TempDir()
	marker := filepath.Join(binDir, "executed-marker")
	for _, name := range []string{"node", "electron", "npm", "npx"} {
		script := "#!/bin/sh\nprintf x >> '" + marker + "'\nexit 0\n"
		require.NoError(t, os.WriteFile(filepath.Join(binDir, name), []byte(script), 0o755))
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	rep, err := InspectASAR(filepath.Join("testdata", "app.asar"), 100)
	require.NoError(t, err)
	require.False(t, rep.Executed)
	require.ElementsMatch(t, []string{
		"app/main.js",
		"app/preload.js",
		"data/empty.txt",
		"node_modules/dep/index.js",
		"package.json",
	}, rep.Files)
	require.Equal(t, "app/main.js", rep.Main)
	require.Equal(t, "app/preload.js", rep.Preload)
	require.ElementsMatch(t, []string{
		"EnableNodeCliInspectArguments=false",
		"RunAsNode=false",
	}, rep.Fuses)
	require.NotEmpty(t, rep.Limitations)
	_, statErr := os.Stat(marker)
	require.True(t, os.IsNotExist(statErr), "InspectASAR must not launch Node, Electron, npm or npx")
}

func TestInspectASARBoundsAndSafety(t *testing.T) {
	t.Run("entry cap truncates with limitation", func(t *testing.T) {
		data := buildASARFixture(t, []fixtureFile{
			{name: "a.js", data: []byte("a")},
			{name: "b.js", data: []byte("b")},
			{name: "c.js", data: []byte("c")},
		})
		rep, err := InspectASAR(writeTempASAR(t, data), 2)
		require.NoError(t, err)
		require.Len(t, rep.Files, 2)
		require.Contains(t, strings.Join(rep.Limitations, " "), "truncated")
		require.Contains(t, strings.Join(rep.Limitations, " "), "package.json")
	})

	t.Run("unsafe entries rejected", func(t *testing.T) {
		cases := []struct {
			name   string
			header map[string]any
		}{
			{"parent traversal", map[string]any{"files": map[string]any{"../escape.txt": map[string]any{"offset": "0", "size": 0}}}},
			{"absolute path", map[string]any{"files": map[string]any{"/etc/passwd": map[string]any{"offset": "0", "size": 0}}}},
			{"backslash separator", map[string]any{"files": map[string]any{"dir\\evil.txt": map[string]any{"offset": "0", "size": 0}}}},
			{"windows drive", map[string]any{"files": map[string]any{"C:evil": map[string]any{"offset": "0", "size": 0}}}},
			{"symlink link field", map[string]any{"files": map[string]any{"link.txt": map[string]any{"link": "/etc/passwd"}}}},
			{"nested traversal", map[string]any{"files": map[string]any{"app": map[string]any{"files": map[string]any{"..": map[string]any{"offset": "0", "size": 0}}}}}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := InspectASAR(writeTempASAR(t, encodeASARBytes(t, tc.header, nil)), 100)
				require.Error(t, err)
				require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err), err)
			})
		}
	})

	t.Run("oversized header rejected", func(t *testing.T) {
		buf := make([]byte, 16)
		binary.LittleEndian.PutUint32(buf[0:4], 4)
		binary.LittleEndian.PutUint32(buf[4:8], uint32(MaxASARHeaderBytes+4))
		_, err := InspectASAR(writeTempASAR(t, buf), 100)
		require.Equal(t, platform.CodeAppArtifactTooLarge, platform.Code(err), err)
	})

	t.Run("malformed header rejected", func(t *testing.T) {
		buf := make([]byte, 16)
		binary.LittleEndian.PutUint32(buf[0:4], 4)
		binary.LittleEndian.PutUint32(buf[4:8], 8)
		_, err := InspectASAR(writeTempASAR(t, buf), 100)
		require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err), err)
	})

	t.Run("empty path rejected", func(t *testing.T) {
		_, err := InspectASAR("", 100)
		require.Equal(t, platform.CodeAppArtifactInvalid, platform.Code(err), err)
	})

	t.Run("unpacked entries listed with limitation", func(t *testing.T) {
		header := map[string]any{"files": map[string]any{
			"native.bin": map[string]any{"size": 4, "unpacked": true},
		}}
		rep, err := InspectASAR(writeTempASAR(t, encodeASARBytes(t, header, nil)), 100)
		require.NoError(t, err)
		require.Equal(t, []string{"native.bin"}, rep.Files)
		require.Contains(t, strings.Join(rep.Limitations, " "), "unpacked")
	})
}
