package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"rtresearch/internal/domain"
)

var ErrNotFound = errors.New("not found")

const providerCols = `id, name, protocol, base_url, api_key_encrypted, auth_style, auth_header_name, extra_headers_encrypted, default_model, models_json, price_table_json, status, created_at, updated_at`

func (s *Store) CreateProviderProfile(ctx context.Context, p domain.ProviderProfile) error {
	modelsJSON, err := json.Marshal(p.Models)
	if err != nil {
		return fmt.Errorf("marshal models: %w", err)
	}
	if len(modelsJSON) == 0 {
		modelsJSON = []byte("[]")
	}
	price := p.PriceTableJSON
	if price == "" {
		price = "{}"
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO provider_profiles (`+providerCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, string(p.Protocol), p.BaseURL, p.APIKeyEncrypted, string(p.AuthStyle), p.AuthHeaderName,
		p.ExtraHeadersEncrypted, p.DefaultModel, string(modelsJSON), price, p.Status,
		formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return err
}

func scanProvider(sc interface{ Scan(...any) error }) (domain.ProviderProfile, error) {
	var p domain.ProviderProfile
	var protocol, authStyle, modelsJSON, createdAt, updatedAt string
	err := sc.Scan(&p.ID, &p.Name, &protocol, &p.BaseURL, &p.APIKeyEncrypted, &authStyle, &p.AuthHeaderName,
		&p.ExtraHeadersEncrypted, &p.DefaultModel, &modelsJSON, &p.PriceTableJSON, &p.Status, &createdAt, &updatedAt)
	if err != nil {
		return p, err
	}
	p.Protocol = domain.Protocol(protocol)
	p.AuthStyle = domain.AuthStyle(authStyle)
	_ = json.Unmarshal([]byte(modelsJSON), &p.Models)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *Store) GetProviderProfile(ctx context.Context, id string) (*domain.ProviderProfile, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+providerCols+` FROM provider_profiles WHERE id=?`, id)
	p, err := scanProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListProviderProfiles(ctx context.Context) ([]domain.ProviderProfile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+providerCols+` FROM provider_profiles ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ProviderProfile{}
	for rows.Next() {
		p, err := scanProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) UpdateProviderProfile(ctx context.Context, p domain.ProviderProfile) error {
	modelsJSON, err := json.Marshal(p.Models)
	if err != nil {
		return fmt.Errorf("marshal models: %w", err)
	}
	if p.PriceTableJSON == "" {
		p.PriceTableJSON = "{}"
	}
	res, err := s.db.ExecContext(ctx, `UPDATE provider_profiles SET name=?, protocol=?, base_url=?, api_key_encrypted=?, auth_style=?, auth_header_name=?, extra_headers_encrypted=?, default_model=?, models_json=?, price_table_json=?, status=?, updated_at=? WHERE id=?`,
		p.Name, string(p.Protocol), p.BaseURL, p.APIKeyEncrypted, string(p.AuthStyle), p.AuthHeaderName,
		p.ExtraHeadersEncrypted, p.DefaultModel, string(modelsJSON), p.PriceTableJSON, p.Status, formatTime(p.UpdatedAt), p.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteProviderProfile(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM provider_profiles WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
