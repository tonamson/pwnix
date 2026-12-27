package payload

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	MaxPayloadBytes = 16 << 20
	MaxEncodedBytes = 32 << 20
)

var ErrEncodeInvalid = errors.New("payload: invalid encoding")

// Encode applies the selected bounded payload encoder. xor_rolling requires a
// caller-provided non-secret obfuscation seed; no key material is embedded.
func Encode(encoder string, data, seed []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > MaxPayloadBytes {
		return nil, fmt.Errorf("%w: payload size out of bounds", ErrEncodeInvalid)
	}
	switch encoder {
	case "none":
		return append([]byte(nil), data...), nil
	case "base64":
		out := make([]byte, base64.RawStdEncoding.EncodedLen(len(data)))
		base64.RawStdEncoding.Encode(out, data)
		return out, nil
	case "hex":
		out := make([]byte, hex.EncodedLen(len(data)))
		hex.Encode(out, data)
		return out, nil
	case "xor_rolling":
		if len(seed) < 8 || len(seed) > 64 {
			return nil, fmt.Errorf("%w: xor_rolling seed must be 8..64 bytes", ErrEncodeInvalid)
		}
		stream := rollingKeystream(seed, len(data))
		out := make([]byte, len(data))
		for i := range data {
			out[i] = data[i] ^ stream[i]
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unsupported encoder %q", ErrEncodeInvalid, encoder)
	}
}

// Decode reverses Encode for the same encoder/seed.
func Decode(encoder string, data, seed []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > MaxEncodedBytes {
		return nil, fmt.Errorf("%w: encoded payload size out of bounds", ErrEncodeInvalid)
	}
	switch encoder {
	case "none":
		return append([]byte(nil), data...), nil
	case "base64":
		out, err := base64.RawStdEncoding.DecodeString(string(data))
		if err != nil || len(out) == 0 || len(out) > MaxPayloadBytes {
			return nil, fmt.Errorf("%w: base64 decode", ErrEncodeInvalid)
		}
		return out, nil
	case "hex":
		out, err := hex.DecodeString(string(data))
		if err != nil || len(out) == 0 || len(out) > MaxPayloadBytes {
			return nil, fmt.Errorf("%w: hex decode", ErrEncodeInvalid)
		}
		return out, nil
	case "xor_rolling":
		if len(seed) < 8 || len(seed) > 64 {
			return nil, fmt.Errorf("%w: xor_rolling seed must be 8..64 bytes", ErrEncodeInvalid)
		}
		stream := rollingKeystream(seed, len(data))
		out := make([]byte, len(data))
		for i := range data {
			out[i] = data[i] ^ stream[i]
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: unsupported encoder %q", ErrEncodeInvalid, encoder)
	}
}

func rollingKeystream(seed []byte, n int) []byte {
	out := make([]byte, 0, n)
	var counter uint32
	buf := make([]byte, len(seed)+4)
	copy(buf, seed)
	for len(out) < n {
		binary.BigEndian.PutUint32(buf[len(seed):], counter)
		sum := sha256.Sum256(buf)
		need := n - len(out)
		if need > len(sum) {
			need = len(sum)
		}
		out = append(out, sum[:need]...)
		counter++
	}
	return out
}

// Obfuscate applies the profile's deterministic fixture-level obfuscation.
// Production symbol stripping is performed by the pinned builder build flags.
func Obfuscate(profile string, data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > MaxPayloadBytes {
		return nil, fmt.Errorf("%w: payload size out of bounds", ErrEncodeInvalid)
	}
	switch profile {
	case "none":
		return append([]byte(nil), data...), nil
	case "strip_symbols":
		var b bytes.Buffer
		for _, c := range data {
			if c == '\n' || c == '\t' || (c >= 0x20 && c <= 0x7e) {
				b.WriteByte(c)
			}
		}
		if b.Len() == 0 {
			return nil, fmt.Errorf("%w: obfuscation produced empty payload", ErrEncodeInvalid)
		}
		return b.Bytes(), nil
	case "split_sections":
		chunk := 64
		var b bytes.Buffer
		var hdr [4]byte
		for off := 0; off < len(data); off += chunk {
			end := off + chunk
			if end > len(data) {
				end = len(data)
			}
			binary.BigEndian.PutUint32(hdr[:], uint32(end-off))
			b.Write(hdr[:])
			b.Write(data[off:end])
		}
		if b.Len() > MaxPayloadBytes {
			return nil, fmt.Errorf("%w: split_sections exceeds bound", ErrEncodeInvalid)
		}
		return b.Bytes(), nil
	default:
		return nil, fmt.Errorf("%w: unsupported obfuscation profile %q", ErrEncodeInvalid, profile)
	}
}
