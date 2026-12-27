package implant

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

const (
	KeySize          = 32
	NonceSize        = 12
	MaxNonceSeq      = ^uint64(0)
	ReplayWindowSize = 64
)

type KeyPair struct {
	Private []byte
	Public  []byte
}

// GenerateIdentity creates a fresh X25519 identity key pair.
func GenerateIdentity() (KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		Private: append([]byte(nil), priv.Bytes()...),
		Public:  append([]byte(nil), priv.PublicKey().Bytes()...),
	}, nil
}

// PublicKeyFor returns the X25519 public key for a 32-byte private key.
func PublicKeyFor(private []byte) ([]byte, error) {
	if len(private) != KeySize {
		return nil, errors.New("implant: private key must be 32 bytes")
	}
	priv, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, fmt.Errorf("implant: invalid private key: %w", err)
	}
	return append([]byte(nil), priv.PublicKey().Bytes()...), nil
}

// DeriveSessionKey performs X25519 ECDH and binds the shared secret to the
// enrollment token, context info and both public keys with an HMAC-SHA256 KDF.
func DeriveSessionKey(localPrivate, peerPublic, enrollmentToken []byte, info string) ([]byte, error) {
	if len(localPrivate) != KeySize || len(peerPublic) != KeySize {
		return nil, errors.New("implant: X25519 keys must be 32 bytes")
	}
	priv, err := ecdh.X25519().NewPrivateKey(localPrivate)
	if err != nil {
		return nil, fmt.Errorf("implant: invalid local key: %w", err)
	}
	pub, err := ecdh.X25519().NewPublicKey(peerPublic)
	if err != nil {
		return nil, fmt.Errorf("implant: invalid peer key: %w", err)
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("implant: key exchange failed: %w", err)
	}
	defer zero(shared)
	mac := hmac.New(sha256.New, shared)
	mac.Write([]byte("pwnix-implant-v1|"))
	tokHash := sha256.Sum256(enrollmentToken)
	mac.Write(tokHash[:])
	mac.Write([]byte("|" + info))
	// Sort both public keys so initiator/responder derive the same key.
	localPub := priv.PublicKey().Bytes()
	peerPub := pub.Bytes()
	if bytes.Compare(localPub, peerPub) > 0 {
		localPub, peerPub = peerPub, localPub
	}
	mac.Write(localPub)
	mac.Write(peerPub)
	return mac.Sum(nil), nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// SeqNonce returns the deterministic 12-byte AES-GCM nonce for sequence.
func SeqNonce(seq uint64) []byte {
	nonce := make([]byte, NonceSize)
	binary.BigEndian.PutUint64(nonce[4:], seq)
	return nonce
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, errors.New("implant: session key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealMessage encrypts plaintext with AES-256-GCM using the sequence-bound
// deterministic nonce and AEAD additional data.
func SealMessage(key []byte, seq uint64, aad, plaintext []byte) (nonce, ciphertext []byte, err error) {
	if seq == 0 {
		return nil, nil, errors.New("implant: sequence must be positive")
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = SeqNonce(seq)
	return nonce, aead.Seal(nil, nonce, plaintext, aad), nil
}

// OpenMessage decrypts ciphertext and verifies the sequence-bound nonce.
func OpenMessage(key []byte, seq uint64, aad, nonce, ciphertext []byte) ([]byte, error) {
	if seq == 0 {
		return nil, errors.New("implant: sequence must be positive")
	}
	if len(nonce) != NonceSize || !hmac.Equal(nonce, SeqNonce(seq)) {
		return nil, errors.New("implant: nonce does not match sequence")
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, aad)
}

// ReplayWindow rejects duplicate, zero and too-old sequence numbers.
type ReplayWindow struct {
	mu      sync.Mutex
	size    uint64
	highest uint64
	bits    uint64
}

func NewReplayWindow() *ReplayWindow { return &ReplayWindow{size: ReplayWindowSize} }

func (w *ReplayWindow) Accept(seq uint64) bool {
	if w == nil || seq == 0 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	size := w.size
	if size == 0 || size > 64 {
		size = ReplayWindowSize
	}
	if seq > w.highest {
		shift := seq - w.highest
		if shift >= size {
			w.bits = 0
		} else {
			w.bits <<= shift
		}
		w.bits |= 1
		w.highest = seq
		return true
	}
	diff := w.highest - seq
	if diff >= size {
		return false
	}
	bit := uint64(1) << diff
	if w.bits&bit != 0 {
		return false
	}
	w.bits |= bit
	return true
}

func (w *ReplayWindow) Highest() uint64 {
	if w == nil {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.highest
}
