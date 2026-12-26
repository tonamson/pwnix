package partnerwiring

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/artifacts"
	"pwnix/internal/collection"
	"pwnix/internal/domain"
	"pwnix/internal/partner"
	"pwnix/internal/store"
)

type StoreSessionService struct{ Store *store.Store }

func NewStoreSessionService(st *store.Store) *StoreSessionService {
	return &StoreSessionService{Store: st}
}

func (s *StoreSessionService) GetSession(ctx context.Context, id string) (*domain.Session, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("partnerwiring: store is not configured")
	}
	return s.Store.GetSession(ctx, id)
}

// SourceSessionAdapter implements partner.SourceSession using only approved U1
// session exec actions with fixed argv (no host filesystem, shell or network).
type SourceSessionAdapter struct {
	Store        *store.Store
	Sessions     partner.SessionService
	Ops          partner.SessionOperator
	Artifacts    *artifacts.Store
	Now          func() time.Time
	PollAttempts int
	PollInterval time.Duration
}

func NewSourceSessionAdapter(st *store.Store, sessions partner.SessionService, ops partner.SessionOperator, arts *artifacts.Store, now func() time.Time) *SourceSessionAdapter {
	return &SourceSessionAdapter{Store: st, Sessions: sessions, Ops: ops, Artifacts: arts, Now: now}
}

func (a *SourceSessionAdapter) poll() (int, time.Duration) {
	attempts := a.PollAttempts
	if attempts <= 0 {
		attempts = 200
	}
	interval := a.PollInterval
	if interval <= 0 {
		interval = 25 * time.Millisecond
	}
	return attempts, interval
}

func (a *SourceSessionAdapter) exec(ctx context.Context, sessionID string, argv []string) ([]byte, error) {
	if a == nil || a.Sessions == nil || a.Ops == nil || a.Artifacts == nil {
		return nil, errors.New("partnerwiring: source session adapter is not configured")
	}
	auth, _ := partner.SourceActionAuthFromContext(ctx)
	input, _ := json.Marshal(map[string]any{"cmd": argv})
	act := domain.SessionAction{
		ID: uuid.NewString(), SessionID: sessionID, RunID: auth.RunID, NodeID: auth.NodeID,
		ApprovalID: auth.ApprovalID, Action: "exec", InputJSON: string(input),
		Status: domain.SessionActionPending, CreatedAt: time.Now().UTC(),
	}
	if err := a.Sessions.CreateSessionAction(ctx, act); err != nil {
		return nil, err
	}
	if _, err := a.Ops.EnqueueSessionOp(ctx, partner.SessionOpPayload{
		Op: "exec", SessionID: sessionID, ActionID: act.ID, Action: "exec",
		ApprovalID: auth.ApprovalID, ApprovalHash: auth.ApprovalHash, InputJSON: act.InputJSON,
	}); err != nil {
		return nil, err
	}
	attempts, interval := a.poll()
	for i := 0; i < attempts; i++ {
		actions, err := a.Sessions.ListSessionActionsBySession(ctx, sessionID)
		if err != nil {
			return nil, err
		}
		for _, cur := range actions {
			if cur.ID != act.ID {
				continue
			}
			switch cur.Status {
			case domain.SessionActionDone:
				if strings.TrimSpace(cur.OutputArtifactID) == "" {
					return nil, nil
				}
				data, _, rerr := a.Artifacts.Read(ctx, cur.OutputArtifactID, 64<<20)
				if rerr != nil {
					return nil, rerr
				}
				return data, nil
			case domain.SessionActionFailed, domain.SessionActionDenied:
				return nil, fmt.Errorf("partnerwiring: source session action %s", cur.Status)
			}
		}
		time.Sleep(interval)
	}
	return nil, errors.New("partnerwiring: source session action timed out")
}

func (a *SourceSessionAdapter) List(ctx context.Context, sessionID, root string) ([]partner.SourceEntry, error) {
	root = strings.TrimSpace(root)
	if root == "" || !strings.HasPrefix(root, "/") || strings.ContainsAny(root, "\x00\r\n") {
		return nil, errors.New("partnerwiring: invalid source root")
	}
	out, err := a.exec(ctx, sessionID, []string{"find", root, "-type", "f", "-printf", "%P\t%s\n"})
	if err != nil {
		return nil, err
	}
	var entries []partner.SourceEntry
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		size, serr := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		if serr != nil || size < 0 {
			continue
		}
		entries = append(entries, partner.SourceEntry{Path: strings.TrimPrefix(parts[0], "./"), Size: size, Mode: 0o600})
	}
	return entries, nil
}

func (a *SourceSessionAdapter) ReadChunk(ctx context.Context, sessionID, p string, offset, length int64) (partner.SourceRead, error) {
	if strings.TrimSpace(p) == "" || offset < 0 || length <= 0 || length > 64<<20 || strings.ContainsAny(p, "\x00\r\n") {
		return partner.SourceRead{}, errors.New("partnerwiring: invalid source chunk request")
	}
	out, err := a.exec(ctx, sessionID, []string{"dd", "if=" + p, "bs=1", "skip=" + strconv.FormatInt(offset, 10), "count=" + strconv.FormatInt(length, 10), "status=none"})
	if err != nil {
		return partner.SourceRead{}, err
	}
	sum := sha256.Sum256(out)
	return partner.SourceRead{Data: out, ChunkSHA256: hex.EncodeToString(sum[:])}, nil
}

// M9SessionCollector adapts the real M9 collection.Service to the partner
// SessionCollector contract with the raw capture sink installed for the call.
type M9SessionCollector struct {
	Service *collection.Service
	mu      sync.Mutex
}

func NewM9SessionCollector(svc *collection.Service) *M9SessionCollector {
	return &M9SessionCollector{Service: svc}
}

func (m *M9SessionCollector) CollectViaSession(ctx context.Context, req partner.SessionCollectRequest, sink domain.RawCaptureSink) (string, error) {
	if m == nil || m.Service == nil {
		return "", errors.New("partnerwiring: M9 collection service is not configured")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Service.RawCapture = sink
	res, err := m.Service.CollectFile(ctx, collection.CollectRequest{
		EngagementID: req.EngagementID, RunID: req.RunID, NodeID: req.NodeID,
		TargetID: req.TargetID, EndpointRef: req.EndpointRef, SessionID: req.SessionID,
		RemotePath: req.RemotePath, Purpose: req.Purpose, MaxBytes: req.MaxBytes,
		ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
	})
	if err != nil {
		return "", err
	}
	return res.ArtifactID, nil
}

var _ partner.SourceSession = (*SourceSessionAdapter)(nil)
var _ partner.SessionCollector = (*M9SessionCollector)(nil)
var _ partner.SourceSessionService = (*StoreSessionService)(nil)
