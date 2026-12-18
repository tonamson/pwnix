package logging

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func readLogFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

func TestRotatingWriterRotatesAndPrunes(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "logs", "nested")
	path := filepath.Join(nested, "rtd.jsonl")
	rw := &RotatingWriter{Path: path, MaxBytes: 50, MaxFiles: 3}

	write := func(chunk string) {
		n, err := rw.Write([]byte(chunk))
		require.NoError(t, err)
		require.Equal(t, len(chunk), n)
	}

	write("aaaaaaaaaaaaaaaaaaaa") // 20 bytes
	write("bbbbbbbbbbbbbbbbbbbb") // 40 bytes, still <= 50
	write("cccccccccccccccccccc") // 60 > 50 -> rotate; active 20
	require.FileExists(t, path)
	require.FileExists(t, path+".1")
	require.NoFileExists(t, path+".2")
	require.Equal(t, "aaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbb", readLogFile(t, path+".1"))
	require.Equal(t, "cccccccccccccccccccc", readLogFile(t, path))

	write("dddddddddddddddddddd") // active 40
	write("eeeeeeeeeeeeeeeeeeee") // 60 > 50 -> rotate; prune oldest
	require.FileExists(t, path+".1")
	require.FileExists(t, path+".2")
	require.NoFileExists(t, path+".3")
	require.Equal(t, "ccccccccccccccccccccdddddddddddddddddddd", readLogFile(t, path+".1"))
	require.Equal(t, "aaaaaaaaaaaaaaaaaaaabbbbbbbbbbbbbbbbbbbb", readLogFile(t, path+".2"))
	require.Equal(t, "eeeeeeeeeeeeeeeeeeee", readLogFile(t, path))

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	dirInfo, err := os.Stat(nested)
	require.NoError(t, err)
	require.True(t, dirInfo.IsDir())
}

func TestRotatingWriterMaxFilesOne(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rtd.jsonl")
	rw := &RotatingWriter{Path: path, MaxBytes: 20, MaxFiles: 1}
	_, err := rw.Write([]byte("12345678901234567890")) // exactly 20
	require.NoError(t, err)
	_, err = rw.Write([]byte("abc"))
	require.NoError(t, err)
	require.Equal(t, "abc", readLogFile(t, path))
	require.NoFileExists(t, path+".1")
}

func TestRotatingWriterOversizedSingleWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rtd.jsonl")
	rw := &RotatingWriter{Path: path, MaxBytes: 10, MaxFiles: 2}

	big := strings.Repeat("z", 100)
	n, err := rw.Write([]byte(big))
	require.NoError(t, err)
	require.Equal(t, 100, n)
	require.Equal(t, big, readLogFile(t, path))
	require.NoFileExists(t, path+".1")

	// The next small write rotates the oversized active file once, then
	// writes directly to the fresh active file.
	_, err = rw.Write([]byte("tail"))
	require.NoError(t, err)
	require.Equal(t, big, readLogFile(t, path+".1"))
	require.Equal(t, "tail", readLogFile(t, path))
	require.NoFileExists(t, path+".2")
}

func TestRotatingWriterAppendsExistingAndLazyRotates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rtd.jsonl")
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("x", 80)), 0o600))

	rw := &RotatingWriter{Path: path, MaxBytes: 100, MaxFiles: 3}
	_, err := rw.Write([]byte("0123456789")) // 90 <= 100 -> append
	require.NoError(t, err)
	require.Len(t, readLogFile(t, path), 90)

	_, err = rw.Write([]byte(strings.Repeat("y", 30))) // 120 > 100 -> rotate
	require.NoError(t, err)
	require.Len(t, readLogFile(t, path+".1"), 90)
	require.Len(t, readLogFile(t, path), 30)

	// Existing file already >= MaxBytes is rotated lazily on next write.
	require.NoError(t, os.WriteFile(path, []byte(strings.Repeat("q", 150)), 0o600))
	_, err = rw.Write([]byte("new"))
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("q", 150), readLogFile(t, path+".1"))
	require.Equal(t, "new", readLogFile(t, path))
}

func TestRotatingWriterDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "defaults.jsonl")
	rw := &RotatingWriter{Path: path}
	_, err := rw.Write([]byte("hello\n"))
	require.NoError(t, err)
	require.Equal(t, "hello\n", readLogFile(t, path))
	require.Equal(t, DefaultMaxLogBytes, rw.maxBytes())
	require.Equal(t, DefaultMaxLogFiles, rw.maxFiles())
	require.NoError(t, rw.Close())
}

func TestRotatingWriterConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rtd.jsonl")
	rw := &RotatingWriter{Path: path, MaxBytes: 256, MaxFiles: 50}

	const workers = 8
	const perWorker = 40
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				line := fmt.Sprintf(`{"worker":%d,"i":%d}`+"\n", worker, i)
				_, err := rw.Write([]byte(line))
				require.NoError(t, err)
			}
		}(w)
	}
	wg.Wait()

	// Collect all files active + backups, verify every line is intact JSON
	// and every write appears exactly once.
	matches, err := filepath.Glob(path + "*")
	require.NoError(t, err)
	sort.Strings(matches)
	require.Greater(t, len(matches), 1, "expected rotation to produce backups")
	seen := map[string]int{}
	for _, file := range matches {
		content := readLogFile(t, file)
		for _, line := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
			var obj struct {
				Worker int `json:"worker"`
				I      int `json:"i"`
			}
			require.NoError(t, json.Unmarshal([]byte(line), &obj), line)
			seen[fmt.Sprintf("%d:%d", obj.Worker, obj.I)]++
		}
	}
	require.Len(t, seen, workers*perWorker)
	for key, count := range seen {
		require.Equal(t, 1, count, key)
	}
}

func TestRotatingWriterErrorPaths(t *testing.T) {
	dir := t.TempDir()

	// Path is a directory: Write returns an error instead of panicking.
	dirPath := filepath.Join(dir, "as-dir")
	require.NoError(t, os.MkdirAll(dirPath, 0o700))
	rw := &RotatingWriter{Path: dirPath}
	_, err := rw.Write([]byte("x"))
	require.Error(t, err)

	// Parent component is a regular file: MkdirAll fails cleanly.
	parentFile := filepath.Join(dir, "parent-file")
	require.NoError(t, os.WriteFile(parentFile, []byte("x"), 0o600))
	rw = &RotatingWriter{Path: filepath.Join(parentFile, "child.jsonl")}
	_, err = rw.Write([]byte("x"))
	require.Error(t, err)

	empty := &RotatingWriter{}
	_, err = empty.Write([]byte("x"))
	require.Error(t, err)
}

func TestNewFileLoggerWritesJSONLines(t *testing.T) {
	dir := t.TempDir()
	var stdout bytes.Buffer
	logger, writer, err := NewFileLoggerTo("info", &stdout, filepath.Join(dir, "logs"), "rtd.jsonl", 10<<20, 5)
	require.NoError(t, err)
	defer writer.Close()

	// Embedded newlines/quotes must stay on one JSON line (no log injection).
	logger.Info("hello\nworld", "run_id", "r1", "note", "a\tb\"c")
	logger.Debug("suppressed")
	require.NoError(t, writer.Close())

	path := filepath.Join(dir, "logs", "rtd.jsonl")
	data := readLogFile(t, path)
	require.Equal(t, stdout.String(), data, "stdout and file should receive identical JSON lines")
	lines := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	require.Len(t, lines, 1)
	var parsed map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &parsed))
	require.Equal(t, "INFO", parsed["level"])
	require.Equal(t, "hello\nworld", parsed["msg"])
	require.Equal(t, "r1", parsed["run_id"])
	require.Equal(t, "a\tb\"c", parsed["note"])
	require.NotContains(t, data, "suppressed")

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestNewFileLoggerValidationErrors(t *testing.T) {
	dir := t.TempDir()
	_, _, err := NewFileLoggerTo("info", io.Discard, "", "rtd.jsonl", 0, 0)
	require.Error(t, err)
	_, _, err = NewFileLoggerTo("info", io.Discard, dir, "../evil.jsonl", 0, 0)
	require.Error(t, err)
	_, _, err = NewFileLoggerTo("info", io.Discard, dir, "sub/file.jsonl", 0, 0)
	require.Error(t, err)
	_, _, err = NewFileLoggerTo("info", io.Discard, dir, "", 0, 0)
	require.Error(t, err)
	_, _, err = NewFileLoggerTo("info", io.Discard, dir, "..", 0, 0)
	require.Error(t, err)

	// Directory collision: parent is a file, setup must report an error.
	filePath := filepath.Join(dir, "as-file")
	require.NoError(t, os.WriteFile(filePath, []byte("x"), 0o600))
	_, _, err = NewFileLoggerTo("info", io.Discard, filePath, "rtd.jsonl", 0, 0)
	require.Error(t, err)
}

func TestNewFileLoggerDefaultsAndNilStdout(t *testing.T) {
	dir := t.TempDir()
	logger, writer, err := NewFileLoggerTo("warn", nil, dir, "rtw.jsonl", 0, 0)
	require.NoError(t, err)
	defer writer.Close()
	logger.Info("suppressed")
	logger.Warn("kept", "worker_id", "w1")
	data := readLogFile(t, filepath.Join(dir, "rtw.jsonl"))
	require.NotContains(t, data, "suppressed")
	require.Contains(t, data, `"msg":"kept"`)
	require.Equal(t, filepath.Join(dir, "rtw.jsonl"), writer.Path)
}
