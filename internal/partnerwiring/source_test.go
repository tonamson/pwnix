package partnerwiring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/partner"
	"pwnix/internal/store"
)

type fakeSourceU1 struct {
	actions []domain.SessionAction
	ops     []partner.SessionOpPayload
	arts    *artifacts.Store
}

func (f *fakeSourceU1) CreateSession(context.Context, domain.Session) error { return nil }
func (f *fakeSourceU1) GetSession(context.Context, string) (*domain.Session, error) {
	return nil, nil
}
func (f *fakeSourceU1) CreateSessionAction(_ context.Context, a domain.SessionAction) error {
	f.actions = append(f.actions, a)
	return nil
}
func (f *fakeSourceU1) ListSessionActionsBySession(context.Context, string) ([]domain.SessionAction, error) {
	return f.actions, nil
}
func (f *fakeSourceU1) EnqueueSessionOp(ctx context.Context, op partner.SessionOpPayload) (string, error) {
	f.ops = append(f.ops, op)
	var in struct {
		Cmd []string `json:"cmd"`
	}
	_ = json.Unmarshal([]byte(op.InputJSON), &in)
	payload := []byte("hello")
	media := "text/plain"
	if len(in.Cmd) > 0 && in.Cmd[0] == "find" {
		payload = []byte("a.txt\t5\n")
		media = "text/plain"
	}
	art, err := f.arts.Put(ctx, "run-1", "session:"+op.SessionID, domain.ArtifactUntrusted, media, payload)
	if err != nil {
		return "", err
	}
	for i := range f.actions {
		if f.actions[i].ID == op.ActionID {
			f.actions[i].Status = domain.SessionActionDone
			f.actions[i].OutputArtifactID = art.ID
		}
	}
	return "job-1", nil
}

func TestSourceSessionAdapterUsesSessionActions(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	arts := &artifacts.Store{Records: st, Dir: filepath.Join(t.TempDir(), "artifacts"), Now: func() time.Time { return time.Unix(0, 0) }}
	fake := &fakeSourceU1{arts: arts}
	adapter := NewSourceSessionAdapter(st, fake, fake, arts, func() time.Time { return time.Unix(0, 0) })
	adapter.PollAttempts = 2
	adapter.PollInterval = time.Millisecond
	authCtx := partner.WithSourceActionAuth(ctx, partner.SourceActionAuth{
		RunID: "run-1", NodeID: "node-1", ApprovalID: "apr-1", ApprovalHash: "hash-1",
	})
	entries, err := adapter.List(authCtx, "sess-1", "/src")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "a.txt", entries[0].Path)
	require.Equal(t, int64(5), entries[0].Size)
	require.Len(t, fake.actions, 1)
	require.Equal(t, "exec", fake.actions[0].Action)
	require.Equal(t, "apr-1", fake.actions[0].ApprovalID)
	require.Equal(t, "run-1", fake.actions[0].RunID)
	var cmd struct {
		Cmd []string `json:"cmd"`
	}
	require.NoError(t, json.Unmarshal([]byte(fake.actions[0].InputJSON), &cmd))
	require.Equal(t, "find", cmd.Cmd[0])
	require.Equal(t, "/src", cmd.Cmd[1])

	read, err := adapter.ReadChunk(authCtx, "sess-1", "src/a.txt", 0, 5)
	require.NoError(t, err)
	require.Equal(t, []byte("hello"), read.Data)
	sum := sha256.Sum256([]byte("hello"))
	require.Equal(t, hex.EncodeToString(sum[:]), read.ChunkSHA256)
	require.Len(t, fake.ops, 2)
	require.Equal(t, "exec", fake.ops[1].Op)
	require.Equal(t, "sess-1", fake.ops[1].SessionID)
	require.Equal(t, "hash-1", fake.ops[1].ApprovalHash)
	require.Contains(t, fake.ops[1].InputJSON, `"dd"`)
	require.Contains(t, fake.ops[1].InputJSON, "skip=0")
	require.Contains(t, fake.ops[1].InputJSON, "count=5")

	// Invalid root/chunk rejected before creating actions.
	_, err = adapter.List(authCtx, "sess-1", "relative")
	require.Error(t, err)
	_, err = adapter.ReadChunk(authCtx, "sess-1", "a", -1, 1)
	require.Error(t, err)
	require.Len(t, fake.actions, 2)

	// Nil service fails closed.
	_, err = (*M9SessionCollector)(nil).CollectViaSession(ctx, partner.SessionCollectRequest{}, nil)
	require.Error(t, err)
}
