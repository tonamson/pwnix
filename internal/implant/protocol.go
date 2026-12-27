package implant

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const (
	EnvelopeVersion = 1
	maxEnvelopeSize = 1 << 20
	maxPayloadSize  = 512 << 10
	maxCommandIDLen = 128
	maxTransferSize = 64 << 20
	maxChunkBytes   = 256 << 10
	maxChunkCount   = 4096
)

const (
	EnvEnroll    = "enroll"
	EnvHello     = "hello"
	EnvResume    = "resume"
	EnvHeartbeat = "heartbeat"
	EnvAck       = "ack"
	EnvCommand   = "command"
	EnvResult    = "result"
	EnvChunk     = "chunk"
	EnvUninstall = "uninstall"
)

var validEnvelopeTypes = map[string]bool{
	EnvEnroll: true, EnvHello: true, EnvResume: true, EnvHeartbeat: true,
	EnvAck: true, EnvCommand: true, EnvResult: true, EnvChunk: true, EnvUninstall: true,
}

var commandIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// Envelope is the outer bounded transport frame. Payload plaintext is AEAD
// sealed and authenticated with the type/session/sequence header as AAD.
type Envelope struct {
	Version    int    `json:"version"`
	Type       string `json:"type"`
	SessionID  string `json:"session_id"`
	Seq        uint64 `json:"seq"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func (e Envelope) Validate(maxBytes int) error {
	if e.Version != EnvelopeVersion {
		return errors.New("implant: unsupported envelope version")
	}
	if !validEnvelopeTypes[e.Type] {
		return errors.New("implant: unknown envelope type")
	}
	if e.SessionID == "" || len(e.SessionID) > 128 || strings.ContainsAny(e.SessionID, " \t\r\n\x00") {
		return errors.New("implant: invalid envelope session_id")
	}
	if e.Seq == 0 {
		return errors.New("implant: envelope sequence must be positive")
	}
	nonce, err := base64.RawStdEncoding.DecodeString(e.Nonce)
	if err != nil || len(nonce) != NonceSize {
		return errors.New("implant: invalid envelope nonce")
	}
	ct, err := base64.RawStdEncoding.DecodeString(e.Ciphertext)
	if err != nil || len(ct) == 0 {
		return errors.New("implant: invalid envelope ciphertext")
	}
	limit := maxEnvelopeSize
	if maxBytes > 0 && maxBytes < limit {
		limit = maxBytes
	}
	if len(e.Ciphertext)+len(e.Nonce)+len(e.Type)+len(e.SessionID) > limit {
		return errors.New("implant: envelope exceeds max bytes")
	}
	return nil
}

func envelopeAAD(typ, sessionID string, seq uint64) []byte {
	return []byte(fmt.Sprintf("%s|%s|%d", typ, sessionID, seq))
}

func DecodeEnvelope(raw []byte, maxBytes int) (Envelope, error) {
	var env Envelope
	limit := maxEnvelopeSize
	if maxBytes > 0 && maxBytes < limit {
		limit = maxBytes
	}
	if err := decodeStrict(raw, limit, &env); err != nil {
		return env, err
	}
	if err := env.Validate(limit); err != nil {
		return env, err
	}
	return env, nil
}

// SealEnvelope strictly marshals payload, seals it for seq and returns the
// bounded envelope JSON.
func SealEnvelope(key []byte, typ, sessionID string, seq uint64, maxBytes int, payload any) ([]byte, error) {
	if !validEnvelopeTypes[typ] {
		return nil, errors.New("implant: unknown envelope type")
	}
	if sessionID == "" || len(sessionID) > 128 {
		return nil, errors.New("implant: invalid session id")
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if len(plain) == 0 || len(plain) > maxPayloadSize {
		return nil, errors.New("implant: payload exceeds bound")
	}
	nonce, ct, err := SealMessage(key, seq, envelopeAAD(typ, sessionID, seq), plain)
	if err != nil {
		return nil, err
	}
	env := Envelope{
		Version: EnvelopeVersion, Type: typ, SessionID: sessionID, Seq: seq,
		Nonce:      base64.RawStdEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawStdEncoding.EncodeToString(ct),
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	limit := maxEnvelopeSize
	if maxBytes > 0 && maxBytes < limit {
		limit = maxBytes
	}
	if len(raw) > limit {
		return nil, errors.New("implant: sealed envelope exceeds max bytes")
	}
	if err := env.Validate(limit); err != nil {
		return nil, err
	}
	return raw, nil
}

// OpenEnvelope decodes and decrypts an envelope, returning the typed outer
// envelope and bounded payload plaintext. Replay rejection is caller-owned.
func OpenEnvelope(key []byte, raw []byte, maxBytes int) (Envelope, []byte, error) {
	env, err := DecodeEnvelope(raw, maxBytes)
	if err != nil {
		return env, nil, err
	}
	nonce, _ := base64.RawStdEncoding.DecodeString(env.Nonce)
	ct, _ := base64.RawStdEncoding.DecodeString(env.Ciphertext)
	plain, err := OpenMessage(key, env.Seq, envelopeAAD(env.Type, env.SessionID, env.Seq), nonce, ct)
	if err != nil {
		return env, nil, errors.New("implant: envelope authentication failed")
	}
	if len(plain) > maxPayloadSize {
		return env, nil, errors.New("implant: plaintext exceeds bound")
	}
	return env, plain, nil
}

type HelloPayload struct {
	ImplantID    string `json:"implant_id"`
	PublicKey    string `json:"public_key"`
	Platform     string `json:"platform"`
	Architecture string `json:"architecture"`
	Nonce        string `json:"nonce"`
}

type ResumePayload struct {
	ImplantID string `json:"implant_id"`
	SessionID string `json:"session_id"`
	LastSeq   uint64 `json:"last_seq"`
	Nonce     string `json:"nonce"`
}

func DecodeResume(raw []byte) (ResumePayload, error) {
	var p ResumePayload
	if err := decodeStrict(raw, maxPayloadSize, &p); err != nil {
		return p, err
	}
	if !validImplantID(p.ImplantID) || p.SessionID == "" || len(p.SessionID) > 128 {
		return p, errors.New("implant: invalid resume payload")
	}
	return p, nil
}

type AckPayload struct {
	SessionID  string `json:"session_id"`
	Seq        uint64 `json:"seq"`
	Status     string `json:"status"`
	ServerTime string `json:"server_time,omitempty"`
}

type HeartbeatPayload struct {
	ImplantID     string `json:"implant_id"`
	SessionID     string `json:"session_id"`
	UptimeSeconds int64  `json:"uptime_seconds"`
	LastCommandID string `json:"last_command_id,omitempty"`
}

type CommandPayload struct {
	CommandID string          `json:"command_id"`
	Action    string          `json:"action"`
	Args      json.RawMessage `json:"args,omitempty"`
}

type ResultPayload struct {
	CommandID      string `json:"command_id"`
	Status         string `json:"status"`
	Output         string `json:"output,omitempty"`
	ArtifactSHA256 string `json:"artifact_sha256,omitempty"`
	Error          string `json:"error,omitempty"`
}

type ChunkPayload struct {
	TransferID string `json:"transfer_id"`
	Index      int    `json:"index"`
	Total      int    `json:"total"`
	Offset     int64  `json:"offset"`
	Data       []byte `json:"data"`
	SHA256     string `json:"sha256"`
}

var validCommandActions = map[string]bool{
	"ping": true, "uninstall": true, "collect_file": true,
}

func ValidCommandAction(action string) bool { return validCommandActions[action] }

func (c CommandPayload) Validate() error {
	if !commandIDPattern.MatchString(c.CommandID) {
		return errors.New("implant: invalid command_id")
	}
	if !ValidCommandAction(c.Action) {
		return errors.New("implant: unknown command action")
	}
	if len(c.Args) > 64<<10 {
		return errors.New("implant: command args exceed bound")
	}
	if len(c.Args) > 0 && !json.Valid(c.Args) {
		return errors.New("implant: command args are not valid JSON")
	}
	return nil
}

func DecodeCommand(raw []byte) (CommandPayload, error) {
	var cmd CommandPayload
	if err := decodeStrict(raw, maxPayloadSize, &cmd); err != nil {
		return cmd, err
	}
	if err := cmd.Validate(); err != nil {
		return cmd, err
	}
	return cmd, nil
}

func (r ResultPayload) Validate() error {
	if !commandIDPattern.MatchString(r.CommandID) {
		return errors.New("implant: invalid result command_id")
	}
	if r.Status != "ok" && r.Status != "error" {
		return errors.New("implant: invalid result status")
	}
	if len(r.Output) > 256<<10 || len(r.Error) > 4096 {
		return errors.New("implant: result exceeds bound")
	}
	if r.ArtifactSHA256 != "" && !isHexSHA256(r.ArtifactSHA256) {
		return errors.New("implant: invalid result artifact_sha256")
	}
	return nil
}

func DecodeResult(raw []byte) (ResultPayload, error) {
	var res ResultPayload
	if err := decodeStrict(raw, maxPayloadSize, &res); err != nil {
		return res, err
	}
	if err := res.Validate(); err != nil {
		return res, err
	}
	return res, nil
}

func DecodeAck(raw []byte) (AckPayload, error) {
	var ack AckPayload
	if err := decodeStrict(raw, maxPayloadSize, &ack); err != nil {
		return ack, err
	}
	if ack.SessionID == "" || ack.Status == "" || len(ack.Status) > 64 {
		return ack, errors.New("implant: invalid ack payload")
	}
	return ack, nil
}

func DecodeHeartbeat(raw []byte) (HeartbeatPayload, error) {
	var hb HeartbeatPayload
	if err := decodeStrict(raw, maxPayloadSize, &hb); err != nil {
		return hb, err
	}
	if !validImplantID(hb.ImplantID) || hb.SessionID == "" || hb.UptimeSeconds < 0 {
		return hb, errors.New("implant: invalid heartbeat payload")
	}
	return hb, nil
}

func isHexSHA256(v string) bool {
	if len(v) != 64 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

func (c ChunkPayload) Validate() error {
	if c.TransferID == "" || len(c.TransferID) > 128 {
		return errors.New("implant: invalid chunk transfer_id")
	}
	if c.Total < 1 || c.Total > maxChunkCount || c.Index < 0 || c.Index >= c.Total {
		return errors.New("implant: invalid chunk index/total")
	}
	if c.Offset < 0 || len(c.Data) == 0 || len(c.Data) > maxChunkBytes {
		return errors.New("implant: invalid chunk offset/data")
	}
	sum := sha256.Sum256(c.Data)
	if c.SHA256 == "" || !isHexSHA256(c.SHA256) || !strings.EqualFold(c.SHA256, hex.EncodeToString(sum[:])) {
		return errors.New("implant: chunk sha256 mismatch")
	}
	return nil
}

func DecodeChunk(raw []byte) (ChunkPayload, error) {
	var c ChunkPayload
	if err := decodeStrict(raw, maxPayloadSize, &c); err != nil {
		return c, err
	}
	if err := c.Validate(); err != nil {
		return c, err
	}
	return c, nil
}

// ChunkFile splits data into bounded chunks with per-chunk SHA-256.
func ChunkFile(transferID string, data []byte, chunkSize, maxChunks int) ([]ChunkPayload, error) {
	if transferID == "" || len(transferID) > 128 {
		return nil, errors.New("implant: invalid transfer_id")
	}
	if len(data) == 0 || len(data) > maxTransferSize {
		return nil, errors.New("implant: transfer data is empty or exceeds bound")
	}
	if chunkSize <= 0 || chunkSize > maxChunkBytes {
		return nil, errors.New("implant: invalid chunk size")
	}
	if maxChunks <= 0 || maxChunks > maxChunkCount {
		maxChunks = maxChunkCount
	}
	total := (len(data) + chunkSize - 1) / chunkSize
	if total > maxChunks {
		return nil, errors.New("implant: transfer exceeds max chunks")
	}
	out := make([]ChunkPayload, 0, total)
	for i := 0; i < total; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(data) {
			end = len(data)
		}
		chunk := append([]byte(nil), data[start:end]...)
		sum := sha256.Sum256(chunk)
		out = append(out, ChunkPayload{
			TransferID: transferID, Index: i, Total: total, Offset: int64(start),
			Data: chunk, SHA256: hex.EncodeToString(sum[:]),
		})
	}
	return out, nil
}

// ReassembleChunks verifies contiguous indexes, offsets and hashes and returns
// the bounded reassembled payload.
func ReassembleChunks(chunks []ChunkPayload, maxBytes int) ([]byte, error) {
	if len(chunks) == 0 || len(chunks) > maxChunkCount {
		return nil, errors.New("implant: chunks are empty or exceed bound")
	}
	if maxBytes <= 0 || maxBytes > maxTransferSize {
		maxBytes = maxTransferSize
	}
	total := chunks[0].Total
	if total != len(chunks) {
		return nil, errors.New("implant: chunk total does not match count")
	}
	var out []byte
	for i, c := range chunks {
		if err := c.Validate(); err != nil {
			return nil, err
		}
		if c.Index != i || c.Total != total || c.Offset != int64(len(out)) || c.TransferID != chunks[0].TransferID {
			return nil, errors.New("implant: chunk sequence/offset mismatch")
		}
		if len(out)+len(c.Data) > maxBytes {
			return nil, errors.New("implant: reassembled transfer exceeds bound")
		}
		out = append(out, c.Data...)
	}
	return out, nil
}
