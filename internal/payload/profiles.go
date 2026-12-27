package payload

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"pwnix/internal/implant"
)

const (
	BuilderVersion = "m12-t12"

	VarietyImplant = "implant"
	VarietyStager  = "stager"
	VarietyLoader  = "loader"

	ObfuscationNone         = "none"
	ObfuscationStripSymbols = "strip_symbols"
	ObfuscationSplit        = "split_sections"

	EncoderNone       = "none"
	EncoderBase64     = "base64"
	EncoderHex        = "hex"
	EncoderXORRolling = "xor_rolling"
)

var profileNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// Profile selects one bounded payload/stager builder variant. It contains no
// credentials; C2 endpoints come only from the validated sealed implant config.
type Profile struct {
	Name             string `json:"name"`
	Variety          string `json:"variety"`
	Platform         string `json:"platform"`
	Arch             string `json:"arch"`
	Encoder          string `json:"encoder"`
	Obfuscation      string `json:"obfuscation"`
	LoaderAction     string `json:"loader_action,omitempty"`
	ConfigArtifactID string `json:"config_artifact_id,omitempty"`
}

func normalizeProfile(p Profile) Profile {
	p.Name = strings.TrimSpace(p.Name)
	p.Variety = strings.ToLower(strings.TrimSpace(p.Variety))
	p.Platform = strings.ToLower(strings.TrimSpace(p.Platform))
	p.Arch = strings.ToLower(strings.TrimSpace(p.Arch))
	p.Encoder = strings.ToLower(strings.TrimSpace(p.Encoder))
	p.Obfuscation = strings.ToLower(strings.TrimSpace(p.Obfuscation))
	p.LoaderAction = strings.ToLower(strings.TrimSpace(p.LoaderAction))
	p.ConfigArtifactID = strings.TrimSpace(p.ConfigArtifactID)
	return p
}

func validPlatformArch(platform, arch string) bool {
	switch platform {
	case "linux", "windows", "darwin":
	default:
		return false
	}
	switch arch {
	case "amd64", "arm64":
		return true
	}
	return false
}

func (p Profile) Validate() error {
	if !profileNameRE.MatchString(p.Name) {
		return fmt.Errorf("payload: profile name is invalid")
	}
	if !validPlatformArch(p.Platform, p.Arch) {
		return fmt.Errorf("payload: unsupported platform/arch")
	}
	switch p.Variety {
	case VarietyImplant, VarietyStager, VarietyLoader:
	default:
		return fmt.Errorf("payload: unsupported variety %q", p.Variety)
	}
	switch p.Encoder {
	case EncoderNone, EncoderBase64, EncoderHex, EncoderXORRolling:
	default:
		return fmt.Errorf("payload: unsupported encoder %q", p.Encoder)
	}
	switch p.Obfuscation {
	case ObfuscationNone, ObfuscationStripSymbols, ObfuscationSplit:
	default:
		return fmt.Errorf("payload: unsupported obfuscation %q", p.Obfuscation)
	}
	if p.Variety == VarietyLoader {
		// Fixed stealth actions compatible with the M12 stealth catalog.
		switch p.LoaderAction {
		case "in_memory_exec", "obfuscate_loader":
		default:
			return fmt.Errorf("payload: loader_action must be in_memory_exec or obfuscate_loader")
		}
	} else if p.LoaderAction != "" {
		return fmt.Errorf("payload: loader_action is only valid for loader profiles")
	}
	if p.ConfigArtifactID != "" && !profileNameRE.MatchString(p.ConfigArtifactID) {
		return fmt.Errorf("payload: config_artifact_id is invalid")
	}
	return nil
}

func (p Profile) CanonicalJSON() ([]byte, error) {
	p = normalizeProfile(p)
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(p)
}

func (p Profile) Hash() (string, error) {
	raw, err := p.CanonicalJSON()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ValidateConfigForProfile checks the sealed-config source config matches the
// profile platform/arch and cannot contain secret fields (implant.Config is
// strict/non-secret and validated independently).
func ValidateConfigForProfile(p Profile, cfg implant.Config) error {
	p = normalizeProfile(p)
	if err := p.Validate(); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Platform != p.Platform || cfg.Architecture != p.Arch {
		return fmt.Errorf("payload: profile platform/arch does not match implant config")
	}
	return nil
}

// FixturePayload produces a deterministic fixture payload for tests when no
// prebuilt source binary is supplied. Production builds consume the pinned
// builder output binary instead.
func FixturePayload(p Profile) ([]byte, error) {
	p = normalizeProfile(p)
	if err := p.Validate(); err != nil {
		return nil, err
	}
	hash, err := p.Hash()
	if err != nil {
		return nil, err
	}
	return []byte("PWNIX-PAYLOAD-FIXTURE:" + p.Name + ":" + p.Variety + ":" + p.Platform + ":" + p.Arch + ":" + hash[:16]), nil
}
