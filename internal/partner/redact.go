package partner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/anon"
	"pwnix/internal/intel"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/tor"
	"pwnix/internal/vault"
)

type EvidenceVault struct {
	Sealer *secrets.Sealer
	Dir    string
	Now    func() time.Time
}

type EvidenceRef struct {
	ID     string
	Path   string
	SHA256 string
	Size   int64
}

func (v *EvidenceVault) Put(_ context.Context, engagementID, provenance string, data []byte) (EvidenceRef, error) {
	if v == nil || v.Sealer == nil || strings.TrimSpace(v.Dir) == "" {
		return EvidenceRef{}, errors.New("partner: evidence vault is not configured")
	}
	_ = engagementID
	_ = provenance
	sealed, err := v.Sealer.Seal(data)
	if err != nil {
		return EvidenceRef{}, err
	}
	if err := os.MkdirAll(v.Dir, 0o700); err != nil {
		return EvidenceRef{}, err
	}
	id := uuid.NewString()
	path := filepath.Join(v.Dir, id+".sealed")
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		return EvidenceRef{}, err
	}
	sum := sha256.Sum256(data)
	return EvidenceRef{ID: id, Path: path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}, nil
}

func (v *EvidenceVault) Open(_ context.Context, ref EvidenceRef) ([]byte, error) {
	if v == nil || v.Sealer == nil {
		return nil, errors.New("partner: evidence vault is not configured")
	}
	sealed, err := os.ReadFile(ref.Path)
	if err != nil {
		return nil, err
	}
	plain, err := v.Sealer.Open(sealed)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(plain)
	if ref.SHA256 != "" && hex.EncodeToString(sum[:]) != ref.SHA256 {
		return nil, errors.New("partner: evidence hash mismatch")
	}
	return plain, nil
}

func (v *EvidenceVault) Delete(_ context.Context, ref EvidenceRef) error {
	if v == nil || strings.TrimSpace(ref.Path) == "" {
		return nil
	}
	if err := os.Remove(ref.Path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

type BaseRedactorDeps struct {
	Store         *store.Store
	Sealer        *secrets.Sealer
	VaultRedactor *vault.Redactor
	IP            *anon.IPRedactor
	ExtraSecrets  []string
}

// BuildBaseRedactor composes vault + intel + Tor sealed secrets + IP + extra.
func BuildBaseRedactor(ctx context.Context, deps BaseRedactorDeps) (func(string) string, error) {
	var extra []string
	extra = append(extra, deps.ExtraSecrets...)
	if deps.Store != nil && deps.Sealer != nil {
		if settings, err := deps.Store.GetTorSettings(ctx); err == nil {
			if len(settings.ControlPasswordEncrypted) > 0 {
				if plain, perr := deps.Sealer.Open(settings.ControlPasswordEncrypted); perr == nil {
					extra = append(extra, string(plain))
				}
			}
			if len(settings.BridgesEncrypted) > 0 {
				if plain, perr := deps.Sealer.Open(settings.BridgesEncrypted); perr == nil {
					extra = append(extra, string(plain))
				}
			}
		}
		if profiles, err := deps.Store.ListTorProfiles(ctx); err == nil {
			for _, p := range profiles {
				if len(p.SocksPasswordEncrypted) > 0 {
					if plain, perr := deps.Sealer.Open(p.SocksPasswordEncrypted); perr == nil {
						extra = append(extra, string(plain))
					}
				}
			}
		}
	}
	return func(s string) string {
		if deps.VaultRedactor != nil {
			s = deps.VaultRedactor.RedactString(s)
		}
		s = intel.RedactSecrets(s, extra)
		s = string(tor.RedactLog([]byte(s)))
		for _, secret := range extra {
			if secret != "" {
				s = strings.ReplaceAll(s, secret, "[REDACTED-SECRET]")
			}
		}
		if deps.IP != nil {
			s = deps.IP.Redact(s)
		}
		return s
	}, nil
}
