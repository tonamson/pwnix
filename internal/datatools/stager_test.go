package datatools

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"rtresearch/internal/toolcatalog"
)

type fixtureFileReader struct {
	mu      sync.Mutex
	data    map[string][]byte
	err     error
	calls   []string
	callFn  func(id string) ([]byte, error)
	context func(ctx context.Context, id string) error
}

func (f *fixtureFileReader) ReadDataFile(ctx context.Context, datasetID string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, datasetID)
	fn := f.callFn
	err := f.err
	data := f.data[datasetID]
	ctxFn := f.context
	f.mu.Unlock()
	if ctxFn != nil {
		if err := ctxFn(ctx, datasetID); err != nil {
			return nil, err
		}
	}
	if fn != nil {
		return fn(datasetID)
	}
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), data...), nil
}

func (f *fixtureFileReader) callSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func TestStagerAdapterImplementsToolexecAndValidates(t *testing.T) {
	ctx := context.Background()
	ds, ok := toolcatalog.GetDataSet("dir-small")
	require.True(t, ok)
	fixture := []byte("dir-small-fixture")
	reader := &fixtureFileReader{data: map[string][]byte{"dir-small": fixture}}
	stager := Stager{Reader: reader}
	// Compile/runtime interface compatibility with Task 5 DataStager.
	var asInterface interface {
		StageDataset(ctx context.Context, id string) ([]byte, error)
	} = stager
	got, err := asInterface.StageDataset(ctx, "dir-small")
	require.NoError(t, err)
	require.Equal(t, fixture, got)
	require.Equal(t, []string{"dir-small"}, reader.callSnapshot())

	// Returned bytes are defensive copies.
	got[0] = 'X'
	again, err := stager.StageDataset(ctx, "dir-small")
	require.NoError(t, err)
	require.Equal(t, fixture, again)
	require.Len(t, reader.callSnapshot(), 2)

	// Unknown/traversal IDs fail before calling the reader.
	fresh := &fixtureFileReader{data: map[string][]byte{"dir-small": fixture}}
	badStager := Stager{Reader: fresh}
	for _, id := range []string{"", " ", "unknown", "../etc/passwd", "dir-small/../x", "payloads-index\x00"} {
		_, err := badStager.StageDataset(ctx, id)
		require.Error(t, err, "id %q", id)
	}
	require.Empty(t, fresh.callSnapshot())

	// Reader errors, empty data and oversize bytes fail closed.
	_, err = (Stager{}).StageDataset(ctx, "dir-small")
	require.Error(t, err)
	require.Contains(t, err.Error(), "reader is not configured")

	failing := &fixtureFileReader{err: errors.New("dind unavailable")}
	_, err = (Stager{Reader: failing}).StageDataset(ctx, "dir-small")
	require.Error(t, err)
	require.Contains(t, err.Error(), "dind unavailable")

	empty := &fixtureFileReader{data: map[string][]byte{"dir-small": {}}}
	_, err = (Stager{Reader: empty}).StageDataset(ctx, "dir-small")
	require.Error(t, err)
	require.Contains(t, err.Error(), "empty")

	tooBig := &fixtureFileReader{data: map[string][]byte{"dir-small": make([]byte, ds.MaxBytes+1)}}
	_, err = (Stager{Reader: tooBig}).StageDataset(ctx, "dir-small")
	require.Error(t, err)
	require.Contains(t, err.Error(), "max_bytes")
	require.Equal(t, []string{"dir-small"}, tooBig.callSnapshot())
}
