package payload

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/implant"
)

const (
	outputMagic      = "PWNIXPN1"
	outputVersion    = uint32(1)
	outputHeaderSize = 8 + 4 + 4 + 4 + 16
)

var (
	ErrBuilderUnavailable = errors.New("payload: builder sealer is required")
	ErrOutputInvalid      = errors.New("payload: invalid built payload output")
)

// BuildRequest selects a profile and supplies the validated non-secret implant
// config plus an optional prebuilt binary (deterministic fixture when empty).
type BuildRequest struct {
	Profile       Profile        `json:"profile"`
	Config        implant.Config `json:"config"`
	SourcePayload []byte         `json:"source_payload,omitempty"`
	EncodeSeed    []byte         `json:"encode_seed,omitempty"`
}

// BuildOutput is the deterministic built payload blob plus hashes/metadata.
// SealedConfig carries the sealer-encrypted non-secret config only.
type BuildOutput struct {
	ID                 string  `json:"id"`
	Profile            Profile `json:"profile"`
	ProfileHash        string  `json:"profile_hash"`
	ConfigSHA256       string  `json:"config_sha256"`
	SealedConfig       []byte  `json:"-"`
	SealedConfigSHA256 string  `json:"sealed_config_sha256"`
	SourceSHA256       string  `json:"source_sha256"`
	PayloadSHA256      string  `json:"payload_sha256"`
	Output             []byte  `json:"-"`
	OutputSHA256       string  `json:"output_sha256"`
	OutputSize         int     `json:"output_size"`
	Encoder            string  `json:"encoder"`
	Obfuscation        string  `json:"obfuscation"`
	LoaderAction       string  `json:"loader_action,omitempty"`
}

// Builder deterministically assembles a payload/stager blob using the pinned
// builder profile semantics. It never embeds credentials or plaintext config.
type Builder struct {
	Sealer implant.Sealer
}

func NewBuilder(sealer implant.Sealer) (*Builder, error) {
	if sealer == nil {
		return nil, ErrBuilderUnavailable
	}
	return &Builder{Sealer: sealer}, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (b *Builder) Build(req BuildRequest) (BuildOutput, error) {
	var zero BuildOutput
	if b == nil || b.Sealer == nil {
		return zero, ErrBuilderUnavailable
	}
	p := normalizeProfile(req.Profile)
	if err := ValidateConfigForProfile(p, req.Config); err != nil {
		return zero, err
	}
	profileHash, err := p.Hash()
	if err != nil {
		return zero, err
	}
	configJSON, err := json.Marshal(req.Config)
	if err != nil {
		return zero, err
	}
	configSHA := sha256Hex(configJSON)
	sealed, err := implant.SealConfig(b.Sealer, req.Config)
	if err != nil {
		return zero, err
	}
	if len(sealed) == 0 || len(sealed) > MaxEncodedBytes {
		return zero, fmt.Errorf("%w: sealed config size out of bounds", ErrOutputInvalid)
	}
	// The sealed config output must never equal raw config plaintext.
	if string(sealed) == string(configJSON) || strings.Contains(string(sealed), `"endpoints"`) {
		return zero, fmt.Errorf("%w: sealer did not protect config", ErrOutputInvalid)
	}
	source := req.SourcePayload
	if len(source) == 0 {
		source, err = FixturePayload(p)
		if err != nil {
			return zero, err
		}
	}
	if len(source) > MaxPayloadBytes {
		return zero, fmt.Errorf("%w: source payload exceeds bound", ErrOutputInvalid)
	}
	sourceCopy := append([]byte(nil), source...)
	sourceSHA := sha256Hex(sourceCopy)
	obf, err := Obfuscate(p.Obfuscation, sourceCopy)
	if err != nil {
		return zero, err
	}
	encoded, err := Encode(p.Encoder, obf, req.EncodeSeed)
	if err != nil {
		return zero, err
	}
	if len(encoded) == 0 || len(encoded) > MaxEncodedBytes {
		return zero, fmt.Errorf("%w: encoded payload out of bounds", ErrOutputInvalid)
	}
	profileHashBytes := []byte(profileHash)
	if len(profileHashBytes) < 16 {
		return zero, fmt.Errorf("%w: profile hash too short", ErrOutputInvalid)
	}
	out := make([]byte, 0, outputHeaderSize+len(sealed)+len(encoded))
	out = append(out, []byte(outputMagic)...)
	var hdr [12]byte
	binary.BigEndian.PutUint32(hdr[0:4], outputVersion)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(sealed)))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(encoded)))
	out = append(out, hdr[:]...)
	out = append(out, profileHashBytes[:16]...)
	out = append(out, sealed...)
	out = append(out, encoded...)
	if len(out) > MaxEncodedBytes+outputHeaderSize {
		return zero, fmt.Errorf("%w: output exceeds bound", ErrOutputInvalid)
	}
	outputSHA := sha256Hex(out)
	buildSeed := fmt.Sprintf("%s|%s|%s|%s|%s|%s", profileHash, configSHA, sourceSHA, string(encoded), outputSHA, sha256Hex(req.EncodeSeed))
	idHash := sha256Hex([]byte(buildSeed))
	result := BuildOutput{
		ID: "pay_" + idHash[:12], Profile: p, ProfileHash: profileHash,
		ConfigSHA256: configSHA, SealedConfig: sealed,
		SealedConfigSHA256: sha256Hex(sealed), SourceSHA256: sourceSHA,
		PayloadSHA256: sha256Hex(obf), Output: out, OutputSHA256: outputSHA,
		OutputSize: len(out), Encoder: p.Encoder, Obfuscation: p.Obfuscation,
		LoaderAction: p.LoaderAction,
	}
	if parsed, err := ParseOutput(out); err != nil || parsed.SealedConfigSHA256 != result.SealedConfigSHA256 || parsed.EncodedPayloadSHA256 != sha256Hex(encoded) {
		return zero, fmt.Errorf("%w: self-check failed", ErrOutputInvalid)
	}
	return result, nil
}

type ParsedOutput struct {
	Version              uint32
	ProfileHashPrefix    string
	SealedConfig         []byte
	SealedConfigSHA256   string
	EncodedPayload       []byte
	EncodedPayloadSHA256 string
}

func ParseOutput(output []byte) (ParsedOutput, error) {
	var zero ParsedOutput
	if len(output) < outputHeaderSize || string(output[:8]) != outputMagic {
		return zero, fmt.Errorf("%w: bad header", ErrOutputInvalid)
	}
	version := binary.BigEndian.Uint32(output[8:12])
	if version != outputVersion {
		return zero, fmt.Errorf("%w: unsupported version", ErrOutputInvalid)
	}
	sealedLen := int(binary.BigEndian.Uint32(output[12:16]))
	encodedLen := int(binary.BigEndian.Uint32(output[16:20]))
	if sealedLen <= 0 || encodedLen <= 0 || sealedLen > MaxEncodedBytes || encodedLen > MaxEncodedBytes || outputHeaderSize+sealedLen+encodedLen != len(output) {
		return zero, fmt.Errorf("%w: header lengths invalid", ErrOutputInvalid)
	}
	prefix := hex.EncodeToString(output[20:36])
	sealed := append([]byte(nil), output[36:36+sealedLen]...)
	encoded := append([]byte(nil), output[36+sealedLen:]...)
	return ParsedOutput{
		Version: version, ProfileHashPrefix: prefix,
		SealedConfig: sealed, SealedConfigSHA256: sha256Hex(sealed),
		EncodedPayload: encoded, EncodedPayloadSHA256: sha256Hex(encoded),
	}, nil
}
