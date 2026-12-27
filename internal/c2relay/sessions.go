package c2relay

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"pwnix/internal/implant"
)

var (
	ErrInvalidConfig    = errors.New("c2relay: invalid config")
	ErrUnauthorized     = errors.New("c2relay: unauthorized")
	ErrReplay           = errors.New("c2relay: replay rejected")
	ErrQueueFull        = errors.New("c2relay: command queue full")
	ErrSessionNotFound  = errors.New("c2relay: session not found")
	ErrSessionClosed    = errors.New("c2relay: session closed")
	ErrDuplicateSession = errors.New("c2relay: duplicate session")
	ErrSessionLimit     = errors.New("c2relay: session limit exceeded")
	ErrTransferMismatch = errors.New("c2relay: chunk transfer mismatch")
)

const (
	SessionConnected    = "connected"
	SessionReconnecting = "reconnecting"
	SessionDisconnected = "disconnected"
	SessionClosed       = "closed"
)

type SessionMeta struct {
	ID           string    `json:"id"`
	ImplantID    string    `json:"implant_id"`
	Platform     string    `json:"platform"`
	Architecture string    `json:"architecture"`
	Transport    string    `json:"transport"`
	RemoteLabel  string    `json:"remote_label"`
	State        string    `json:"state"`
	Reconnects   int       `json:"reconnects"`
	CreatedAt    time.Time `json:"created_at"`
	LastSeenAt   time.Time `json:"last_seen_at"`
	LastSeq      uint64    `json:"last_seq"`
	Pending      int       `json:"pending_commands"`
}

type sessionState struct {
	meta       SessionMeta
	key        []byte
	replay     *implant.ReplayWindow
	serverSeq  uint64
	queue      []implant.CommandPayload
	queueDepth int
	results    map[string]implant.ResultPayload
	chunks     map[string][]implant.ChunkPayload
	chunkBytes map[string]int
	closed     bool
}

// SessionRegistry is the bounded in-memory implant session registry. Keys are
// never returned in summaries; callers address sessions by ID only.
type SessionRegistry struct {
	mu          sync.Mutex
	now         func() time.Time
	maxSessions int
	maxQueue    int
	maxChunks   int
	maxBytes    int64
	sessions    map[string]*sessionState
}

type SessionLimits struct {
	MaxSessions int
	MaxQueue    int
	MaxChunks   int
	MaxBytes    int64
}

func NewSessionRegistry(limits SessionLimits, now func() time.Time) *SessionRegistry {
	if limits.MaxSessions <= 0 {
		limits.MaxSessions = 256
	}
	if limits.MaxQueue <= 0 {
		limits.MaxQueue = 16
	}
	if limits.MaxChunks <= 0 {
		limits.MaxChunks = 1024
	}
	if limits.MaxBytes <= 0 {
		limits.MaxBytes = 64 << 20
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &SessionRegistry{
		now: now, maxSessions: limits.MaxSessions, maxQueue: limits.MaxQueue,
		maxChunks: limits.MaxChunks, maxBytes: limits.MaxBytes,
		sessions: map[string]*sessionState{},
	}
}

func (r *SessionRegistry) current() time.Time {
	if r != nil && r.now != nil {
		return r.now().UTC()
	}
	return time.Now().UTC()
}

func cloneKey(key []byte) []byte { return append([]byte(nil), key...) }

// Register binds an enrolled implant session with its derived session key.
func (r *SessionRegistry) Register(meta SessionMeta, key []byte) error {
	if r == nil {
		return errors.New("c2relay: session registry is not configured")
	}
	if meta.ID == "" || meta.ImplantID == "" || len(key) != implant.KeySize {
		return ErrInvalidConfig
	}
	if meta.State == "" {
		meta.State = SessionConnected
	}
	now := r.current()
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = now
	}
	meta.LastSeenAt = now
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.sessions[meta.ID]; exists {
		return ErrDuplicateSession
	}
	active := 0
	for _, s := range r.sessions {
		if !s.closed {
			active++
		}
	}
	if active >= r.maxSessions {
		return ErrSessionLimit
	}
	r.sessions[meta.ID] = &sessionState{
		meta: meta, key: cloneKey(key), replay: implant.NewReplayWindow(),
		queueDepth: r.maxQueue, results: map[string]implant.ResultPayload{},
		chunks: map[string][]implant.ChunkPayload{}, chunkBytes: map[string]int{},
	}
	return nil
}

func (r *SessionRegistry) Get(id string) (SessionMeta, error) {
	if r == nil {
		return SessionMeta{}, ErrSessionNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return SessionMeta{}, ErrSessionNotFound
	}
	meta := s.meta
	meta.Pending = len(s.queue)
	return meta, nil
}

func (r *SessionRegistry) List() []SessionMeta {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]SessionMeta, 0, len(r.sessions))
	for _, s := range r.sessions {
		meta := s.meta
		meta.Pending = len(s.queue)
		out = append(out, meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (r *SessionRegistry) SessionKey(id string) ([]byte, error) {
	if r == nil {
		return nil, ErrSessionNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return nil, ErrSessionNotFound
	}
	if s.closed {
		return nil, ErrSessionClosed
	}
	return cloneKey(s.key), nil
}

func (r *SessionRegistry) AcceptSeq(id string, seq uint64) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok || s.closed {
		return false
	}
	if !s.replay.Accept(seq) {
		return false
	}
	s.meta.LastSeq = s.replay.Highest()
	s.meta.LastSeenAt = r.current()
	s.meta.State = SessionConnected
	return true
}

func (r *SessionRegistry) NextServerSeq(id string) (uint64, error) {
	if r == nil {
		return 0, ErrSessionNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return 0, ErrSessionNotFound
	}
	if s.closed {
		return 0, ErrSessionClosed
	}
	s.serverSeq++
	return s.serverSeq, nil
}

func (r *SessionRegistry) Touch(id string) error {
	if r == nil {
		return ErrSessionNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok || s.closed {
		return ErrSessionNotFound
	}
	s.meta.LastSeenAt = r.current()
	return nil
}

func (r *SessionRegistry) Disconnect(id string) error {
	if r == nil {
		return ErrSessionNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok || s.closed {
		return ErrSessionNotFound
	}
	s.meta.State = SessionDisconnected
	return nil
}

// MarkReconnected records a resume after reconnect and returns the reconnect
// count. It fails closed for unknown/closed sessions.
func (r *SessionRegistry) MarkReconnected(id string) (int, error) {
	if r == nil {
		return 0, ErrSessionNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok || s.closed {
		return 0, ErrSessionNotFound
	}
	s.meta.Reconnects++
	s.meta.State = SessionConnected
	s.meta.LastSeenAt = r.current()
	return s.meta.Reconnects, nil
}

// Sweep marks connected sessions idle longer than timeout as disconnected and
// returns the affected IDs.
func (r *SessionRegistry) Sweep(timeout time.Duration) []string {
	if r == nil || timeout <= 0 {
		return nil
	}
	now := r.current()
	r.mu.Lock()
	defer r.mu.Unlock()
	var idle []string
	for id, s := range r.sessions {
		if s.closed {
			continue
		}
		if s.meta.State == SessionConnected && now.Sub(s.meta.LastSeenAt) > timeout {
			s.meta.State = SessionDisconnected
			idle = append(idle, id)
		}
	}
	sort.Strings(idle)
	return idle
}

func (r *SessionRegistry) EnqueueCommand(id string, cmd implant.CommandPayload) error {
	if r == nil {
		return ErrSessionNotFound
	}
	if err := cmd.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if s.closed {
		return ErrSessionClosed
	}
	if len(s.queue) >= s.queueDepth {
		return ErrQueueFull
	}
	s.queue = append(s.queue, cmd)
	return nil
}

func (r *SessionRegistry) PopCommand(id string) (implant.CommandPayload, error) {
	var zero implant.CommandPayload
	if r == nil {
		return zero, ErrSessionNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return zero, ErrSessionNotFound
	}
	if s.closed {
		return zero, ErrSessionClosed
	}
	if len(s.queue) == 0 {
		return zero, errors.New("c2relay: command queue is empty")
	}
	cmd := s.queue[0]
	s.queue = s.queue[1:]
	return cmd, nil
}

func (r *SessionRegistry) CompleteCommand(id string, res implant.ResultPayload) error {
	if r == nil {
		return ErrSessionNotFound
	}
	if err := res.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if s.closed {
		return ErrSessionClosed
	}
	if len(s.results) >= 1024 {
		return errors.New("c2relay: result store full")
	}
	s.results[res.CommandID] = res
	s.meta.LastSeenAt = r.current()
	return nil
}

func (r *SessionRegistry) Result(id, commandID string) (implant.ResultPayload, error) {
	if r == nil {
		return implant.ResultPayload{}, ErrSessionNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return implant.ResultPayload{}, ErrSessionNotFound
	}
	res, ok := s.results[commandID]
	if !ok {
		return implant.ResultPayload{}, errors.New("c2relay: result not found")
	}
	return res, nil
}

func (r *SessionRegistry) RecordChunk(id string, chunk implant.ChunkPayload) (complete bool, data []byte, err error) {
	if r == nil {
		return false, nil, ErrSessionNotFound
	}
	if err := chunk.Validate(); err != nil {
		return false, nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return false, nil, ErrSessionNotFound
	}
	if s.closed {
		return false, nil, ErrSessionClosed
	}
	list := s.chunks[chunk.TransferID]
	if len(list) > 0 && (list[0].Total != chunk.Total || list[0].TransferID != chunk.TransferID) {
		return false, nil, ErrTransferMismatch
	}
	if len(list) >= r.maxChunks || len(list) >= chunk.Total {
		return false, nil, ErrTransferMismatch
	}
	total := int64(s.chunkBytes[chunk.TransferID]) + int64(len(chunk.Data))
	if total > r.maxBytes {
		return false, nil, errors.New("c2relay: chunk transfer exceeds byte bound")
	}
	list = append(list, chunk)
	s.chunks[chunk.TransferID] = list
	s.chunkBytes[chunk.TransferID] = int(total)
	s.meta.LastSeenAt = r.current()
	if len(list) < chunk.Total {
		return false, nil, nil
	}
	// Sort by index before reassembly; reject duplicates/gaps in Reassemble.
	sorted := append([]implant.ChunkPayload(nil), list...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Index < sorted[j].Index })
	reassembled, rerr := implant.ReassembleChunks(sorted, int(r.maxBytes))
	if rerr != nil {
		return false, nil, rerr
	}
	return true, reassembled, nil
}

func (r *SessionRegistry) TransferData(id, transferID string) ([]byte, bool, error) {
	if r == nil {
		return nil, false, ErrSessionNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return nil, false, ErrSessionNotFound
	}
	list := append([]implant.ChunkPayload(nil), s.chunks[transferID]...)
	if len(list) == 0 {
		return nil, false, nil
	}
	if len(list) < list[0].Total {
		return nil, false, nil
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Index < list[j].Index })
	data, err := implant.ReassembleChunks(list, int(r.maxBytes))
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func (r *SessionRegistry) Close(id string) error {
	if r == nil {
		return ErrSessionNotFound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return ErrSessionNotFound
	}
	if s.closed {
		return nil
	}
	s.closed = true
	s.meta.State = SessionClosed
	for i := range s.key {
		s.key[i] = 0
	}
	s.key = nil
	s.queue = nil
	return nil
}

func (r *SessionRegistry) Remove(id string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sessions[id]; ok {
		for i := range s.key {
			s.key[i] = 0
		}
		delete(r.sessions, id)
	}
}

var _ = context.Background
