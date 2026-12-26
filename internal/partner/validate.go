package partner

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"pwnix/internal/domain"
)

const (
	minSourceTotalBytes = 1 << 20
	maxSourceTotalBytes = 2 << 30
	minSourceChunkBytes = 1 << 20
	maxSourceChunkBytes = 32 << 20
	minSourceMaxFiles   = 1
	maxSourceMaxFiles   = 200000
	minRetentionDays    = 1
	maxRetentionDays    = 365
)

func validateAuthorizationArtifactMediaType(mediaType string) bool {
	switch strings.ToLower(strings.TrimSpace(mediaType)) {
	case "text/markdown", "text/plain", "application/pdf":
		return true
	}
	return false
}

func validateJumpCredential(cred *domain.Credential) error {
	if cred == nil {
		return errors.New("partner: jump host credential is not configured")
	}
	switch cred.Kind {
	case domain.CredentialSSHKey, domain.CredentialPassword, domain.CredentialAPIToken:
	default:
		return errors.New("partner: jump host credential kind must be ssh_key, password or api_token")
	}
	if cred.Status != "" && cred.Status != domain.CredentialStatusActive {
		return errors.New("partner: jump host credential is not active")
	}
	var meta map[string]any
	if strings.TrimSpace(cred.MetadataJSON) != "" {
		if err := json.Unmarshal([]byte(cred.MetadataJSON), &meta); err != nil {
			return errors.New("partner: jump host credential metadata is invalid")
		}
	}
	role, _ := meta["role"].(string)
	if strings.TrimSpace(role) != "jump_host" {
		return errors.New("partner: jump host credential metadata role must be jump_host")
	}
	return nil
}

func validateFingerprint(kind, expected string) error {
	kind = strings.TrimSpace(kind)
	expected = strings.TrimSpace(expected)
	if kind == "" && expected == "" {
		return nil
	}
	if kind != "protocol_banner_sha256" {
		return errors.New("partner: unsupported fingerprint_kind")
	}
	if len(expected) != 64 {
		return errors.New("partner: expected_fingerprint must be 64 lowercase hex characters")
	}
	for i := 0; i < len(expected); i++ {
		c := expected[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return errors.New("partner: expected_fingerprint must be 64 lowercase hex characters")
		}
	}
	return nil
}

func validateEndpointPort(port int) error {
	if port < 0 || port > 65535 {
		return errors.New("partner: target port must be between 0 and 65535")
	}
	return nil
}

func endpointHostAndPort(endpoint string, port int) (string, int, error) {
	raw := strings.TrimSpace(endpoint)
	if raw == "" {
		return "", 0, errors.New("partner: target endpoint is required")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return "", 0, errors.New("partner: target endpoint URL is invalid")
		}
		p := port
		if p == 0 {
			if ps := u.Port(); ps != "" {
				v, perr := strconv.Atoi(ps)
				if perr != nil || v < 1 || v > 65535 {
					return "", 0, errors.New("partner: target endpoint URL port is invalid")
				}
				p = v
			}
		}
		return u.Hostname(), p, nil
	}
	host := raw
	p := port
	if h, ps, err := net.SplitHostPort(raw); err == nil {
		host = h
		if p == 0 {
			v, perr := strconv.Atoi(ps)
			if perr != nil || v < 1 || v > 65535 {
				return "", 0, errors.New("partner: target endpoint port is invalid")
			}
			p = v
		}
	} else {
		host = strings.Trim(raw, "[]")
	}
	if strings.TrimSpace(host) == "" {
		return "", 0, errors.New("partner: target endpoint host is required")
	}
	return host, p, nil
}
