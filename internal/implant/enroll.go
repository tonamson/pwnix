package implant

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

const (
	enrollmentNonceBytes = 16
	maxEnrollmentJSON    = 16 << 10
)

type EnrollmentRequest struct {
	ImplantID    string `json:"implant_id"`
	Platform     string `json:"platform"`
	Architecture string `json:"architecture"`
	PublicKey    string `json:"public_key"`
	Nonce        string `json:"nonce"`
	Token        string `json:"token"`
}

func (r EnrollmentRequest) Validate() error {
	if !validImplantID(r.ImplantID) {
		return errors.New("implant: enrollment implant_id is invalid")
	}
	if !validPlatformArch(r.Platform, r.Architecture) {
		return errors.New("implant: enrollment platform/architecture is unsupported")
	}
	pub, err := base64.RawStdEncoding.DecodeString(r.PublicKey)
	if err != nil || len(pub) != KeySize {
		return errors.New("implant: enrollment public_key is invalid")
	}
	nonce, err := base64.RawStdEncoding.DecodeString(r.Nonce)
	if err != nil || len(nonce) < enrollmentNonceBytes {
		return errors.New("implant: enrollment nonce is invalid")
	}
	if strings.TrimSpace(r.Token) == "" || len(r.Token) > 256 {
		return errors.New("implant: enrollment token is invalid")
	}
	return nil
}

type EnrollmentResponse struct {
	SessionID       string    `json:"session_id"`
	ServerPublicKey string    `json:"server_public_key"`
	ServerNonce     string    `json:"server_nonce"`
	ExpiresAt       time.Time `json:"expires_at"`
}

func (r EnrollmentResponse) Validate() error {
	if r.SessionID == "" || len(r.SessionID) > 128 {
		return errors.New("implant: enrollment response session_id is invalid")
	}
	pub, err := base64.RawStdEncoding.DecodeString(r.ServerPublicKey)
	if err != nil || len(pub) != KeySize {
		return errors.New("implant: enrollment response server_public_key is invalid")
	}
	nonce, err := base64.RawStdEncoding.DecodeString(r.ServerNonce)
	if err != nil || len(nonce) < enrollmentNonceBytes {
		return errors.New("implant: enrollment response server_nonce is invalid")
	}
	if r.ExpiresAt.IsZero() {
		return errors.New("implant: enrollment response expires_at is required")
	}
	return nil
}

func DecodeEnrollmentRequest(raw []byte) (EnrollmentRequest, error) {
	var req EnrollmentRequest
	if err := decodeStrict(raw, maxEnrollmentJSON, &req); err != nil {
		return req, err
	}
	if err := req.Validate(); err != nil {
		return req, err
	}
	return req, nil
}

func DecodeEnrollmentResponse(raw []byte) (EnrollmentResponse, error) {
	var resp EnrollmentResponse
	if err := decodeStrict(raw, maxEnrollmentJSON, &resp); err != nil {
		return resp, err
	}
	if err := resp.Validate(); err != nil {
		return resp, err
	}
	return resp, nil
}

func decodeStrict(data []byte, maxBytes int, out any) error {
	if len(data) == 0 || (maxBytes > 0 && len(data) > maxBytes) {
		return errors.New("implant: JSON input is empty or exceeds bound")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("implant: strict JSON decode: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("implant: trailing JSON data")
	}
	return nil
}

// NewEnrollmentToken returns a 256-bit random base64url enrollment token.
func NewEnrollmentToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashEnrollmentToken stores only a SHA-256 token hash.
func HashEnrollmentToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func enrollmentInfo(sessionID, clientNonce, serverNonce string) string {
	return "session|" + sessionID + "|" + clientNonce + "|" + serverNonce
}

// EnrollmentServer authenticates one bounded enrollment request with a
// single-use token hash and performs the X25519 key exchange.
type EnrollmentServer struct {
	mu        sync.Mutex
	TokenHash string
	ImplantID string
	ExpiresAt time.Time
	Now       func() time.Time
	used      bool
}

func NewEnrollmentServer(token, implantID string, expiresAt time.Time) (*EnrollmentServer, error) {
	if strings.TrimSpace(token) == "" || !validImplantID(implantID) || expiresAt.IsZero() {
		return nil, errors.New("implant: enrollment server requires token, implant_id and expiry")
	}
	return &EnrollmentServer{TokenHash: HashEnrollmentToken(token), ImplantID: implantID, ExpiresAt: expiresAt}, nil
}

func (s *EnrollmentServer) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *EnrollmentServer) Enroll(ctx context.Context, req EnrollmentRequest) (EnrollmentResponse, []byte, error) {
	var zero EnrollmentResponse
	if s == nil || s.TokenHash == "" || s.ImplantID == "" {
		return zero, nil, errors.New("implant: enrollment server is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return zero, nil, err
	}
	if err := req.Validate(); err != nil {
		return zero, nil, err
	}
	if req.ImplantID != s.ImplantID {
		return zero, nil, errors.New("implant: enrollment implant_id mismatch")
	}
	sum := sha256.Sum256([]byte(req.Token))
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(s.TokenHash)) != 1 {
		return zero, nil, errors.New("implant: enrollment token rejected")
	}
	now := s.now()
	if !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt) {
		return zero, nil, errors.New("implant: enrollment token expired")
	}
	s.mu.Lock()
	if s.used {
		s.mu.Unlock()
		return zero, nil, errors.New("implant: enrollment token already used")
	}
	s.used = true
	s.mu.Unlock()

	server, err := GenerateIdentity()
	if err != nil {
		return zero, nil, err
	}
	sNonceRaw := make([]byte, enrollmentNonceBytes)
	if _, err := rand.Read(sNonceRaw); err != nil {
		zeroBytes(sNonceRaw)
		return zero, nil, err
	}
	sidRaw := make([]byte, 16)
	if _, err := rand.Read(sidRaw); err != nil {
		return zero, nil, err
	}
	sessionID := "sess_" + hex.EncodeToString(sidRaw)
	clientPub, _ := base64.RawStdEncoding.DecodeString(req.PublicKey)
	serverNonce := base64.RawStdEncoding.EncodeToString(sNonceRaw)
	key, err := DeriveSessionKey(server.Private, clientPub, []byte(req.Token), enrollmentInfo(sessionID, req.Nonce, serverNonce))
	zeroBytes(server.Private)
	zeroBytes(sNonceRaw)
	if err != nil {
		return zero, nil, err
	}
	resp := EnrollmentResponse{
		SessionID:       sessionID,
		ServerPublicKey: base64.RawStdEncoding.EncodeToString(server.Public),
		ServerNonce:     serverNonce,
		ExpiresAt:       now.Add(time.Hour),
	}
	if err := resp.Validate(); err != nil {
		zeroBytes(key)
		return zero, nil, err
	}
	return resp, key, nil
}

// CompleteEnrollment derives the same session key on the client/agent side.
func CompleteEnrollment(clientPrivate []byte, resp EnrollmentResponse, token, clientNonce string) ([]byte, error) {
	if err := resp.Validate(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("implant: enrollment token is required")
	}
	peer, err := base64.RawStdEncoding.DecodeString(resp.ServerPublicKey)
	if err != nil || len(peer) != KeySize {
		return nil, errors.New("implant: invalid server public key")
	}
	return DeriveSessionKey(clientPrivate, peer, []byte(token), enrollmentInfo(resp.SessionID, clientNonce, resp.ServerNonce))
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
