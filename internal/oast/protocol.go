package oast

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"github.com/google/uuid"
)

// Pinned interactsh-server v1.4.1 protocol constants (see
// pkg/settings/default.go upstream): 20-character xid correlation ID plus a
// 13-character zbase32 nonce form the callback host label.
const (
	ProtocolCorrelationLength = correlationLen
	ProtocolNonceLength       = nonceLength
)

// ProtocolSession holds one interactsh-server v1.4.1 client registration's
// cryptographic material: RSA private key for decrypting poll entries, the
// poll secret-key, and the correlation/nonce/callback identity. It contains no
// server auth token; callers keep that sealed separately.
type ProtocolSession struct {
	CorrelationID string
	SecretKey     string
	Nonce         string
	PrivateKey    *rsa.PrivateKey
	PublicKey     string
}

// NewProtocolSession creates RSA-2048 registration material and a fresh
// interactsh v1.4.1 correlation ID/nonce/secret-key using the same verified
// encoders as Service.RegisterSession.
func NewProtocolSession() (*ProtocolSession, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, errors.New("oast: generate protocol key failed")
	}
	pubEncoded, err := encodePublicKey(&priv.PublicKey)
	if err != nil {
		return nil, errors.New("oast: encode protocol public key failed")
	}
	correlationID, err := generateCorrelationID()
	if err != nil {
		return nil, errors.New("oast: generate protocol correlation id failed")
	}
	nonce, err := generateNonce()
	if err != nil {
		return nil, errors.New("oast: generate protocol nonce failed")
	}
	return &ProtocolSession{
		CorrelationID: correlationID,
		SecretKey:     uuid.NewString(),
		Nonce:         nonce,
		PrivateKey:    priv,
		PublicKey:     pubEncoded,
	}, nil
}

// CallbackHost returns the full "<correlation><nonce>.<host>" interactsh
// callback host for the configured server domain.
func (s *ProtocolSession) CallbackHost(serverHost string) string {
	if s == nil {
		return ""
	}
	return s.CorrelationID + s.Nonce + "." + serverHost
}

// RegisterJSON encodes the exact v1.4.1 POST /register body
// {public-key, secret-key, correlation-id}.
func (s *ProtocolSession) RegisterJSON() ([]byte, error) {
	if s == nil || s.PublicKey == "" || s.SecretKey == "" || s.CorrelationID == "" {
		return nil, errors.New("oast: protocol session is incomplete")
	}
	return json.Marshal(registerRequest{
		PublicKey:     s.PublicKey,
		SecretKey:     s.SecretKey,
		CorrelationID: s.CorrelationID,
	})
}

// PollQuery returns the exact v1.4.1 GET /poll query (id=<correlation-id>,
// secret=<secret-key>). Callers must never log the returned URL.
func (s *ProtocolSession) PollQuery() url.Values {
	q := url.Values{}
	if s == nil {
		return q
	}
	q.Set("id", s.CorrelationID)
	q.Set("secret", s.SecretKey)
	return q
}

// ValidProtocolCorrelationID reports whether raw is a valid 20-character
// interactsh v1.4.1 xid correlation ID.
func ValidProtocolCorrelationID(raw string) bool {
	if len(raw) != correlationLen {
		return false
	}
	for i := 0; i < len(raw); i++ {
		found := false
		for j := 0; j < len(xidAlphabet); j++ {
			if raw[i] == xidAlphabet[j] {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// ValidateProtocolRegisterResponse strictly validates the v1.4.1 /register
// response: only message and optional capabilities are allowed, message must
// be exactly "registration successful", and capabilities (when present) must
// be valid JSON.
func ValidateProtocolRegisterResponse(body []byte) error {
	var resp registerResponse
	if err := strictDecodeJSON(body, &resp); err != nil {
		return errors.New("oast: invalid register response")
	}
	if resp.Message != "registration successful" {
		return errors.New("oast: registration rejected")
	}
	if len(bytesTrimSpace(resp.Capabilities)) > 0 && !json.Valid(resp.Capabilities) {
		return errors.New("oast: invalid register response capabilities")
	}
	return nil
}

func bytesTrimSpace(raw []byte) []byte {
	start := 0
	end := len(raw)
	for start < end && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r' || raw[start] == '\n') {
		start++
	}
	for end > start && (raw[end-1] == ' ' || raw[end-1] == '\t' || raw[end-1] == '\r' || raw[end-1] == '\n') {
		end--
	}
	return raw[start:end]
}

// DecodeProtocolPollResponse strictly decodes the v1.4.1 /poll response and
// RSA-OAEP/AES-256-CTR decrypts `data` entries, yielding bounded, sanitized,
// redacted interactions (with plaintext `extra`/`tlddata` also parsed). The
// token and poll secret are never included in errors.
func (s *ProtocolSession) DecodeProtocolPollResponse(body []byte) ([]Interaction, error) {
	if s == nil || s.PrivateKey == nil {
		return nil, errors.New("oast: protocol session is incomplete")
	}
	var resp pollResponse
	if err := strictDecodeJSON(body, &resp); err != nil {
		return nil, fmt.Errorf("%w: invalid poll response", ErrUnavailable)
	}
	return decodeProtocolPollResponse(resp, s.PrivateKey)
}

func decodeProtocolPollResponse(resp pollResponse, priv *rsa.PrivateKey) ([]Interaction, error) {
	if len(resp.AESKey) > 4096 {
		return nil, fmt.Errorf("%w: poll aes key is too large", ErrUnavailable)
	}
	var interactions []Interaction
	decryptAttempts := 0
	appendEncrypted := func(entries []string) error {
		for _, entry := range entries {
			if len(interactions) >= MaxInteractions || decryptAttempts >= maxDecryptAttempts {
				return nil
			}
			if len(entry) > maxPayloadBytes {
				return fmt.Errorf("%w: poll interaction payload is too large", ErrUnavailable)
			}
			// Count every RSA-OAEP attempt, not only successfully parsed
			// interactions, so a malicious server cannot force unbounded
			// private-key operations with undecryptable entries.
			decryptAttempts++
			plain, derr := decryptInteraction(priv, resp.AESKey, entry)
			if derr != nil {
				// Skip undecryptable/malformed attacker-influenced entries.
				continue
			}
			if item, ok := parseInteraction(plain); ok {
				interactions = append(interactions, item)
			}
		}
		return nil
	}
	if err := appendEncrypted(resp.Data); err != nil {
		return nil, err
	}
	appendPlain := func(entries []string) {
		for _, entry := range entries {
			if len(interactions) >= MaxInteractions {
				return
			}
			if len(entry) > maxPayloadBytes {
				continue
			}
			if item, ok := parseInteraction([]byte(entry)); ok {
				interactions = append(interactions, item)
			}
		}
	}
	appendPlain(resp.Extra)
	appendPlain(resp.TLDData)
	return interactions, nil
}
