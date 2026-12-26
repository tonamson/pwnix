package tor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"pwnix/internal/domain"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

type ProfileService struct {
	Store  *store.Store
	Sealer *secrets.Sealer
	Now    func() time.Time
}

func (s *ProfileService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *ProfileService) Ensure(ctx context.Context, engagementID string) (domain.TorProfile, error) {
	if s == nil || s.Store == nil || s.Sealer == nil {
		return domain.TorProfile{}, errors.New("tor: profile service is not configured")
	}
	if existing, err := s.Store.GetTorProfile(ctx, engagementID); err == nil {
		return *existing, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return domain.TorProfile{}, err
	}
	creds, err := CredentialsFor(engagementID, rand.Reader)
	if err != nil {
		return domain.TorProfile{}, err
	}
	sealed, err := s.Sealer.Seal([]byte(creds.Password))
	if err != nil {
		return domain.TorProfile{}, err
	}
	now := s.now()
	p := domain.TorProfile{
		EngagementID: engagementID, Enabled: true, SocksUsername: creds.Username,
		SocksPasswordEncrypted: sealed, CircuitGeneration: 1, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.UpsertTorProfile(ctx, p); err != nil {
		return domain.TorProfile{}, err
	}
	return s.Ensure(ctx, engagementID)
}

func (s *ProfileService) Enable(ctx context.Context, engagementID string) (domain.TorProfile, error) {
	p, err := s.Ensure(ctx, engagementID)
	if err != nil {
		return p, err
	}
	if !p.Enabled {
		p.Enabled = true
		p.UpdatedAt = s.now()
		if err := s.Store.UpsertTorProfile(ctx, p); err != nil {
			return domain.TorProfile{}, err
		}
	}
	return p, nil
}

func (s *ProfileService) Resolve(ctx context.Context, engagementID string) (Credentials, error) {
	if s == nil || s.Store == nil || s.Sealer == nil {
		return Credentials{}, errors.New("tor: profile service is not configured")
	}
	p, err := s.Store.GetTorProfile(ctx, engagementID)
	if err != nil || !p.Enabled {
		return Credentials{}, ErrTorProfileRequired
	}
	plain, err := s.Sealer.Open(p.SocksPasswordEncrypted)
	if err != nil {
		return Credentials{}, ErrTorProfileRequired
	}
	return Credentials{Username: p.SocksUsername, Password: string(plain)}, nil
}

// Rotate replaces SOCKS credentials (or calls NEWNYM for control_newnym) and
// increments the circuit generation.
func (s *ProfileService) Rotate(ctx context.Context, engagementID string, control *ControlClient) (domain.TorProfile, error) {
	if s == nil || s.Store == nil || s.Sealer == nil {
		return domain.TorProfile{}, errors.New("tor: profile service is not configured")
	}
	p, err := s.Store.GetTorProfile(ctx, engagementID)
	if err != nil || !p.Enabled {
		return domain.TorProfile{}, ErrTorProfileRequired
	}
	settings, serr := s.Store.GetTorSettings(ctx)
	if serr != nil {
		return domain.TorProfile{}, serr
	}
	if settings.ControlEnabled && settings.RotationStrategy == "control_newnym" && control != nil {
		if err := control.NewNYM(ctx); err != nil {
			return domain.TorProfile{}, err
		}
	} else {
		plain := make([]byte, 32)
		if _, err := rand.Read(plain); err != nil {
			return domain.TorProfile{}, err
		}
		sealed, err := s.Sealer.Seal([]byte(hex.EncodeToString(plain)))
		if err != nil {
			return domain.TorProfile{}, err
		}
		p.SocksPasswordEncrypted = sealed
	}
	p.CircuitGeneration++
	p.UpdatedAt = s.now()
	if err := s.Store.UpsertTorProfile(ctx, *p); err != nil {
		return domain.TorProfile{}, err
	}
	return *p, nil
}

// SettingsService manages the sealed Tor control password lifecycle.
type SettingsService struct {
	Store  *store.Store
	Sealer *secrets.Sealer
	Now    func() time.Time
}

func (s *SettingsService) controlEnabled(ctx context.Context) (domain.TorSettings, bool, error) {
	if s == nil || s.Store == nil || s.Sealer == nil {
		return domain.TorSettings{}, false, errors.New("tor: settings service is not configured")
	}
	settings, err := s.Store.GetTorSettings(ctx)
	if err != nil {
		return domain.TorSettings{}, false, err
	}
	return settings, settings.ControlEnabled, nil
}

func (s *SettingsService) ControlEnabled(ctx context.Context) (bool, error) {
	_, enabled, err := s.controlEnabled(ctx)
	return enabled, err
}

func (s *SettingsService) GenerateControlPassword(ctx context.Context) (string, error) {
	settings, enabled, err := s.controlEnabled(ctx)
	if err != nil {
		return "", err
	}
	if !enabled {
		return "", ErrTorControlUnavailable
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	plaintext := hex.EncodeToString(raw)
	sealed, err := s.Sealer.Seal([]byte(plaintext))
	if err != nil {
		return "", err
	}
	settings.ControlPasswordEncrypted = sealed
	now := time.Now().UTC()
	if s.Now != nil {
		now = s.Now().UTC()
	}
	settings.UpdatedAt = now
	if err := s.Store.UpsertTorSettings(ctx, settings); err != nil {
		return "", err
	}
	return plaintext, nil
}

func (s *SettingsService) ControlPassword(ctx context.Context) (string, error) {
	settings, enabled, err := s.controlEnabled(ctx)
	if err != nil {
		return "", err
	}
	if !enabled || len(settings.ControlPasswordEncrypted) == 0 {
		return "", ErrTorControlUnavailable
	}
	plain, err := s.Sealer.Open(settings.ControlPasswordEncrypted)
	if err != nil {
		return "", ErrTorControlUnavailable
	}
	return string(plain), nil
}

func (s *SettingsService) HasControlPassword(ctx context.Context) (bool, error) {
	settings, enabled, err := s.controlEnabled(ctx)
	if err != nil {
		return false, err
	}
	return enabled && len(settings.ControlPasswordEncrypted) > 0, nil
}

func (s *SettingsService) ClearControlPassword(ctx context.Context) error {
	settings, enabled, err := s.controlEnabled(ctx)
	if err != nil {
		return err
	}
	if enabled {
		return fmt.Errorf("%w: disable control before clearing password", ErrTorControlUnavailable)
	}
	settings.ControlPasswordEncrypted = nil
	now := time.Now().UTC()
	if s.Now != nil {
		now = s.Now().UTC()
	}
	settings.UpdatedAt = now
	return s.Store.UpsertTorSettings(ctx, settings)
}

var _ = strings.TrimSpace
