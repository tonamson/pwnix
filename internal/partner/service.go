package partner

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/domain"
	"pwnix/internal/oast"
	"pwnix/internal/platformtarget"
	"pwnix/internal/rtguard"
	"pwnix/internal/scope"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/tor"
	"pwnix/internal/vault"
)

type Resolver interface {
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
}

type GuardProfilePusher interface {
	PushAnonymity(ctx context.Context, engagementID string, profile rtguard.AnonymityProfile, require bool) error
}

type SourceSummary struct {
	Files          int      `json:"files"`
	Bytes          int64    `json:"bytes"`
	Languages      []string `json:"languages"`
	ManifestSHA256 string   `json:"manifest_sha256"`
	Findings       int      `json:"findings"`
}

var (
	ErrTorSettingsRequired     = errors.New("partner: tor settings service is required")
	ErrLabProfileNotSupported  = errors.New("partner: lab target mode is not supported")
	ErrTorUnsupportedProtocol  = errors.New("partner: only tcp protocol is supported")
	ErrOutOfScope              = errors.New("partner: target is out of scope")
	ErrOASTRequired            = errors.New("partner: OAST service is required")
	ErrSealerRequired          = errors.New("partner: sealer is required")
	ErrTorHealthTesterRequired = errors.New("partner: tor health tester is required")
)

type TorHealthStatus struct {
	Ready            bool      `json:"ready"`
	BootstrapPercent int       `json:"bootstrap_percent"`
	CheckedAt        time.Time `json:"checked_at"`
}

type TorHealthTester interface {
	TestTor(ctx context.Context) (TorHealthStatus, error)
}

type PlatformRegistry interface {
	Has(platform string) bool
}

type PlatformTargetResolver interface {
	RequireActive(ctx context.Context, engagementID, platform string) (*domain.AssignedPlatformTarget, error)
}

var _ PlatformTargetResolver = (*platformtarget.Service)(nil)

type Service struct {
	Store           *store.Store
	Vault           *vault.Service
	Approvals       *approval.Service
	Sealer          *secrets.Sealer
	Tor             *tor.ProfileService
	TorSettings     *tor.SettingsService
	TorHealth       TorHealthTester
	Resolver        Resolver
	Matcher         *scope.Matcher
	Guards          GuardProfilePusher
	Platform        PlatformRegistry
	PlatformTargets PlatformTargetResolver
	OAST            *oast.Service
	OASTPolicy      oast.AnonymousPolicy
	Now             func() time.Time
}

type ConfigureRequest struct {
	EngagementID                  string                       `json:"engagement_id,omitempty"`
	PartnerName                   string                       `json:"partner_name"`
	TargetKind                    domain.TargetKind            `json:"target_kind"`
	AuthorizationRecordArtifactID string                       `json:"authorization_record_artifact_id"`
	PartnerContact                string                       `json:"partner_contact,omitempty"`
	BlueTeamTelemetry             domain.BlueTeamTelemetryMode `json:"blue_team_telemetry,omitempty"`
	EgressMode                    domain.PartnerEgressMode     `json:"egress_mode,omitempty"`
	JumpHostEndpoint              string                       `json:"jump_host_endpoint,omitempty"`
	JumpHostCredentialRef         string                       `json:"jump_host_credential_ref,omitempty"`
	SourceMaxTotalBytes           int64                        `json:"source_max_total_bytes,omitempty"`
	SourceChunkBytes              int64                        `json:"source_chunk_bytes,omitempty"`
	SourceMaxFiles                int                          `json:"source_max_files,omitempty"`
	RetentionDays                 int                          `json:"retention_days,omitempty"`
}

type TargetRequest struct {
	EngagementID        string `json:"engagement_id,omitempty"`
	Label               string `json:"label"`
	Kind                string `json:"kind"`
	Endpoint            string `json:"endpoint"`
	PlatformTargetID    string `json:"platform_target_id,omitempty"`
	FingerprintKind     string `json:"fingerprint_kind,omitempty"`
	ExpectedFingerprint string `json:"expected_fingerprint,omitempty"`
	Port                int    `json:"port,omitempty"`
	Protocol            string `json:"protocol,omitempty"`
	CredentialRef       string `json:"credential_ref,omitempty"`
}

type Bundle struct {
	Partner       domain.PartnerEngagement `json:"partner"`
	Targets       []domain.PartnerTarget   `json:"targets"`
	Tor           domain.TorProfile        `json:"tor"`
	SourceSummary SourceSummary            `json:"source_summary"`
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) Configure(ctx context.Context, req ConfigureRequest) (domain.PartnerEngagement, error) {
	if s == nil || s.Store == nil {
		return domain.PartnerEngagement{}, errors.New("partner: store is required")
	}
	now := s.nowUTC()
	eng, err := s.Store.GetEngagement(ctx, strings.TrimSpace(req.EngagementID))
	if err != nil {
		return domain.PartnerEngagement{}, err
	}
	if eng.Status != domain.EngagementActive {
		return domain.PartnerEngagement{}, fmt.Errorf("partner: engagement is not active")
	}
	if now.Before(eng.ValidFrom) || now.After(eng.ValidTo) {
		return domain.PartnerEngagement{}, fmt.Errorf("partner: engagement authorization window is not active")
	}
	if strings.EqualFold(strings.TrimSpace(string(eng.Environment)), string(domain.EnvironmentLab)) {
		return domain.PartnerEngagement{}, ErrLabProfileNotSupported
	}
	if pol, perr := s.Store.GetEngagementPolicy(ctx, eng.ID); perr == nil && pol != nil {
		if len(pol.LabProfiles) > 0 {
			return domain.PartnerEngagement{}, ErrLabProfileNotSupported
		}
	} else if perr != nil && !errors.Is(perr, store.ErrNotFound) {
		return domain.PartnerEngagement{}, perr
	}

	req.PartnerName = strings.TrimSpace(req.PartnerName)
	if req.PartnerName == "" {
		return domain.PartnerEngagement{}, errors.New("partner: partner_name is required")
	}
	if !req.TargetKind.Valid() {
		return domain.PartnerEngagement{}, errors.New("partner: invalid target_kind")
	}
	if req.BlueTeamTelemetry == "" {
		req.BlueTeamTelemetry = domain.BlueTeamTelemetryNotAvailable
	}
	if !req.BlueTeamTelemetry.Valid() {
		return domain.PartnerEngagement{}, errors.New("partner: invalid blue_team_telemetry")
	}
	if req.EgressMode == "" {
		req.EgressMode = domain.PartnerEgressTorOnly
	}
	if !req.EgressMode.Valid() {
		return domain.PartnerEngagement{}, errors.New("partner: invalid egress_mode")
	}
	req.JumpHostEndpoint = strings.TrimSpace(req.JumpHostEndpoint)
	req.JumpHostCredentialRef = strings.TrimSpace(req.JumpHostCredentialRef)
	if (req.JumpHostEndpoint == "") != (req.JumpHostCredentialRef == "") {
		return domain.PartnerEngagement{}, errors.New("partner: jump host endpoint and credential must be set together")
	}
	if req.JumpHostEndpoint != "" {
		if req.EgressMode != domain.PartnerEgressTorOrJump {
			return domain.PartnerEngagement{}, errors.New("partner: jump host requires tor_or_jump egress mode")
		}
		cred, cerr := s.Store.GetCredential(ctx, req.JumpHostCredentialRef)
		if cerr != nil {
			return domain.PartnerEngagement{}, errors.New("partner: jump host credential not found")
		}
		if cred.EngagementID != eng.ID {
			return domain.PartnerEngagement{}, errors.New("partner: jump host credential belongs to another engagement")
		}
		if verr := validateJumpCredential(cred); verr != nil {
			return domain.PartnerEngagement{}, verr
		}
	}

	req.AuthorizationRecordArtifactID = strings.TrimSpace(req.AuthorizationRecordArtifactID)
	if req.AuthorizationRecordArtifactID == "" {
		return domain.PartnerEngagement{}, errors.New("partner: authorization record artifact is required")
	}
	art, aerr := s.Store.GetArtifact(ctx, req.AuthorizationRecordArtifactID)
	if aerr != nil {
		return domain.PartnerEngagement{}, errors.New("partner: authorization record artifact not found")
	}
	if !validateAuthorizationArtifactMediaType(art.MediaType) {
		return domain.PartnerEngagement{}, errors.New("partner: authorization record artifact media type is not supported")
	}
	if strings.TrimSpace(art.Path) == "" {
		return domain.PartnerEngagement{}, errors.New("partner: authorization record artifact is not readable")
	}
	f, oerr := os.Open(art.Path)
	if oerr != nil {
		return domain.PartnerEngagement{}, errors.New("partner: authorization record artifact is not readable")
	}
	_ = f.Close()

	if req.SourceMaxTotalBytes == 0 {
		req.SourceMaxTotalBytes = 268435456
	}
	if req.SourceChunkBytes == 0 {
		req.SourceChunkBytes = 8388608
	}
	if req.SourceMaxFiles == 0 {
		req.SourceMaxFiles = 50000
	}
	if req.RetentionDays == 0 {
		req.RetentionDays = 90
	}
	if req.SourceMaxTotalBytes < minSourceTotalBytes || req.SourceMaxTotalBytes > maxSourceTotalBytes {
		return domain.PartnerEngagement{}, errors.New("partner: source_max_total_bytes out of bounds")
	}
	if req.SourceChunkBytes < minSourceChunkBytes || req.SourceChunkBytes > maxSourceChunkBytes || req.SourceChunkBytes > req.SourceMaxTotalBytes {
		return domain.PartnerEngagement{}, errors.New("partner: source_chunk_bytes out of bounds")
	}
	if req.SourceMaxFiles < minSourceMaxFiles || req.SourceMaxFiles > maxSourceMaxFiles {
		return domain.PartnerEngagement{}, errors.New("partner: source_max_files out of bounds")
	}
	if req.RetentionDays < minRetentionDays || req.RetentionDays > maxRetentionDays {
		return domain.PartnerEngagement{}, errors.New("partner: retention_days out of bounds")
	}

	if s.Tor == nil {
		return domain.PartnerEngagement{}, fmt.Errorf("%w: tor profile service is not configured", tor.ErrTorProfileRequired)
	}
	if _, terr := s.Tor.Ensure(ctx, eng.ID); terr != nil {
		return domain.PartnerEngagement{}, fmt.Errorf("%w: %v", tor.ErrTorProfileRequired, terr)
	}
	profile, terr := s.Tor.Enable(ctx, eng.ID)
	if terr != nil {
		return domain.PartnerEngagement{}, fmt.Errorf("%w: %v", tor.ErrTorProfileRequired, terr)
	}
	if !profile.Enabled || len(profile.SocksPasswordEncrypted) == 0 {
		return domain.PartnerEngagement{}, fmt.Errorf("%w: tor profile is not enabled or sealed", tor.ErrTorProfileRequired)
	}

	var salt []byte
	createdAt := now
	if existing, gerr := s.Store.GetPartnerEngagement(ctx, eng.ID); gerr == nil && existing != nil {
		salt = append([]byte(nil), existing.FlagFingerprintSalt...)
		createdAt = existing.CreatedAt
	} else if gerr != nil && !errors.Is(gerr, store.ErrNotFound) {
		return domain.PartnerEngagement{}, gerr
	}
	if len(salt) != 32 {
		salt = make([]byte, 32)
		if _, rerr := rand.Read(salt); rerr != nil {
			return domain.PartnerEngagement{}, fmt.Errorf("partner: generate fingerprint salt: %w", rerr)
		}
	}
	row := domain.PartnerEngagement{
		EngagementID: eng.ID, PartnerName: req.PartnerName, TargetKind: req.TargetKind,
		AuthorizationRecordArtifactID: req.AuthorizationRecordArtifactID,
		PartnerContact:                strings.TrimSpace(req.PartnerContact),
		BlueTeamTelemetry:             req.BlueTeamTelemetry, EgressMode: req.EgressMode,
		JumpHostEndpoint: req.JumpHostEndpoint, JumpHostCredentialRef: req.JumpHostCredentialRef,
		SourceMaxTotalBytes: req.SourceMaxTotalBytes, SourceChunkBytes: req.SourceChunkBytes,
		SourceMaxFiles: req.SourceMaxFiles, RetentionDays: req.RetentionDays,
		FlagFingerprintSalt: salt, CreatedAt: createdAt, UpdatedAt: now,
	}
	if err := s.Store.UpsertPartnerEngagement(ctx, row); err != nil {
		return domain.PartnerEngagement{}, err
	}
	return row, nil
}

func (s *Service) AddTarget(ctx context.Context, req TargetRequest) (domain.PartnerTarget, error) {
	if s == nil || s.Store == nil {
		return domain.PartnerTarget{}, errors.New("partner: store is required")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.Label = strings.TrimSpace(req.Label)
	req.Endpoint = strings.TrimSpace(req.Endpoint)
	req.Kind = strings.TrimSpace(req.Kind)
	if req.EngagementID == "" || req.Label == "" || req.Endpoint == "" {
		return domain.PartnerTarget{}, errors.New("partner: engagement_id, label and endpoint are required")
	}
	if len(req.Label) > 256 || strings.ContainsAny(req.Label, "\x00\r\n") {
		return domain.PartnerTarget{}, errors.New("partner: invalid target label")
	}
	if !domain.PartnerTargetKind(req.Kind).Valid() {
		return domain.PartnerTarget{}, errors.New("partner: invalid target kind")
	}
	if err := validateEndpointPort(req.Port); err != nil {
		return domain.PartnerTarget{}, err
	}
	protocol := strings.ToLower(strings.TrimSpace(req.Protocol))
	if protocol == "" {
		protocol = "tcp"
	}
	if protocol != "tcp" {
		return domain.PartnerTarget{}, ErrTorUnsupportedProtocol
	}
	if err := validateFingerprint(req.FingerprintKind, req.ExpectedFingerprint); err != nil {
		return domain.PartnerTarget{}, err
	}
	if _, err := s.Store.GetPartnerEngagement(ctx, req.EngagementID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.PartnerTarget{}, errors.New("partner: partner engagement is not configured")
		}
		return domain.PartnerTarget{}, err
	}

	host, port, err := endpointHostAndPort(req.Endpoint, req.Port)
	if err != nil {
		return domain.PartnerTarget{}, err
	}
	matcher := s.Matcher
	if matcher == nil {
		rules, rerr := s.Store.ListScopeRules(ctx, req.EngagementID)
		if rerr != nil {
			return domain.PartnerTarget{}, rerr
		}
		compiled, cerr := scope.Compile(rules)
		if cerr != nil {
			return domain.PartnerTarget{}, ErrOutOfScope
		}
		matcher = compiled
	}
	var match scope.MatchResult
	if port > 0 {
		match = matcher.CheckHost(host, port)
	} else {
		match = matcher.CheckHostAnyPort(host)
	}
	if match.Excluded || !match.Allowed {
		return domain.PartnerTarget{}, ErrOutOfScope
	}

	req.CredentialRef = strings.TrimSpace(req.CredentialRef)
	req.PlatformTargetID = strings.TrimSpace(req.PlatformTargetID)
	kind := domain.PartnerTargetKind(req.Kind)
	if kind == domain.PartnerTargetK8sCluster || kind == domain.PartnerTargetSaaSTenant {
		if req.PlatformTargetID == "" {
			return domain.PartnerTarget{}, errors.New("partner: platform_target_id is required for platform targets")
		}
		if s.PlatformTargets == nil {
			return domain.PartnerTarget{}, errors.New("partner: platform target resolver is not configured")
		}
		platform := "kubernetes"
		if kind == domain.PartnerTargetSaaSTenant {
			platform = "identity"
		}
		active, aerr := s.PlatformTargets.RequireActive(ctx, req.EngagementID, platform)
		if aerr != nil || active == nil {
			return domain.PartnerTarget{}, errors.New("partner: active assigned platform target not found")
		}
		if active.EngagementID != req.EngagementID {
			return domain.PartnerTarget{}, errors.New("partner: platform target belongs to another engagement")
		}
		if active.TargetMode != domain.TargetModeAssignedSandbox {
			return domain.PartnerTarget{}, errors.New("partner: platform target mode must be assigned_sandbox")
		}
		endpointMatches := req.Endpoint == active.Endpoint ||
			(kind == domain.PartnerTargetSaaSTenant && active.TenantID != "" && req.Endpoint == active.TenantID)
		if !endpointMatches {
			return domain.PartnerTarget{}, errors.New("partner: endpoint does not match the assigned platform target")
		}
		if req.CredentialRef != active.CredentialRef {
			return domain.PartnerTarget{}, errors.New("partner: credential_ref does not match the assigned platform target")
		}
	} else if req.CredentialRef != "" {
		cred, cerr := s.Store.GetCredential(ctx, req.CredentialRef)
		if cerr != nil {
			return domain.PartnerTarget{}, errors.New("partner: credential not found")
		}
		if cred.EngagementID != req.EngagementID {
			return domain.PartnerTarget{}, errors.New("partner: credential belongs to another engagement")
		}
		if cred.Status == domain.CredentialStatusRevoked {
			return domain.PartnerTarget{}, errors.New("partner: credential is revoked")
		}
	}

	row := domain.PartnerTarget{
		ID: uuid.NewString(), EngagementID: req.EngagementID, Label: req.Label, Kind: req.Kind,
		Endpoint: req.Endpoint, Port: req.Port, Protocol: "tcp",
		FingerprintKind:     strings.TrimSpace(req.FingerprintKind),
		ExpectedFingerprint: strings.TrimSpace(req.ExpectedFingerprint),
		ScopeRuleID:         match.MatchedRuleID, CredentialRef: req.CredentialRef,
		PlatformTargetID: req.PlatformTargetID, CreatedAt: s.nowUTC(),
	}
	if err := s.Store.CreatePartnerTarget(ctx, row); err != nil {
		return domain.PartnerTarget{}, err
	}
	return row, nil
}

func (s *Service) ListTargets(ctx context.Context, engagementID string) ([]domain.PartnerTarget, error) {
	if s == nil || s.Store == nil {
		return nil, errors.New("partner: store is required")
	}
	return s.Store.ListPartnerTargets(ctx, strings.TrimSpace(engagementID))
}

func (s *Service) DeleteTarget(ctx context.Context, engagementID, targetID string) error {
	if s == nil || s.Store == nil {
		return errors.New("partner: store is required")
	}
	ok, err := s.Store.DeletePartnerTarget(ctx, strings.TrimSpace(engagementID), strings.TrimSpace(targetID))
	if err != nil {
		return err
	}
	if !ok {
		return store.ErrNotFound
	}
	return nil
}

func (s *Service) Get(ctx context.Context, engagementID string) (Bundle, error) {
	if s == nil || s.Store == nil {
		return Bundle{}, errors.New("partner: store is required")
	}
	engID := strings.TrimSpace(engagementID)
	p, err := s.Store.GetPartnerEngagement(ctx, engID)
	if err != nil {
		return Bundle{}, err
	}
	targets, err := s.Store.ListPartnerTargets(ctx, engID)
	if err != nil {
		return Bundle{}, err
	}
	if targets == nil {
		targets = []domain.PartnerTarget{}
	}
	profile, err := s.Store.GetTorProfile(ctx, engID)
	if err != nil {
		return Bundle{}, err
	}
	var summary SourceSummary
	_ = s.Store.DB().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(total_bytes),0), COALESCE(SUM(handoff_indexed_files),0) FROM partner_source_transfers WHERE engagement_id=?`, engID).
		Scan(&summary.Files, &summary.Bytes, new(int))
	// Also include files indexed across transfers for display.
	var indexed int
	_ = s.Store.DB().QueryRowContext(ctx, `SELECT COALESCE(SUM(handoff_indexed_files),0) FROM partner_source_transfers WHERE engagement_id=?`, engID).Scan(&indexed)
	if indexed > summary.Files {
		summary.Files = indexed
	}
	_ = s.Store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM partner_source_findings WHERE engagement_id=?`, engID).Scan(&summary.Findings)
	_ = s.Store.DB().QueryRowContext(ctx, `SELECT manifest_sha256 FROM partner_source_transfers WHERE engagement_id=? AND manifest_sha256 <> '' ORDER BY updated_at DESC LIMIT 1`, engID).Scan(&summary.ManifestSHA256)
	if summary.Languages == nil {
		summary.Languages = []string{}
	}
	return Bundle{Partner: *p, Targets: targets, Tor: *profile, SourceSummary: summary}, nil
}

func (s *Service) UpdateAnonymitySettings(ctx context.Context, input domain.TorSettingsUpdate) (domain.TorSettings, error) {
	if s == nil || s.TorSettings == nil {
		return domain.TorSettings{}, ErrTorSettingsRequired
	}
	if s.OAST == nil {
		return domain.TorSettings{}, ErrOASTRequired
	}
	if s.Sealer == nil {
		return domain.TorSettings{}, ErrSealerRequired
	}
	if s.Store == nil {
		return domain.TorSettings{}, errors.New("partner: store is required")
	}
	oastSettings, err := s.OAST.GetSettings(ctx)
	if err != nil {
		return domain.TorSettings{}, err
	}
	if err := oast.ValidateOASTEndpoint(oast.OASTMode(input.OASTMode), oastSettings.ServerURL); err != nil {
		return domain.TorSettings{}, err
	}
	current, gerr := s.Store.GetTorSettings(ctx)
	if gerr != nil {
		if !errors.Is(gerr, store.ErrNotFound) {
			return domain.TorSettings{}, gerr
		}
		current = domain.TorSettings{
			SocksPort: 9050, DNSPort: 5353, ControlPort: 9051,
			BootstrapTimeoutSeconds: 120, MaxRetryAttempts: 5, RetryBaseMS: 2000, RetryMaxMS: 60000,
			RotationStrategy: "socks_credentials", RequestTimeoutSeconds: 60, OASTMode: "disabled",
		}
	}
	updated := current
	updated.Enabled = input.Enabled
	updated.SocksPort = input.SocksPort
	updated.DNSPort = input.DNSPort
	updated.ControlPort = input.ControlPort
	updated.BridgeTransport = input.BridgeTransport
	updated.BootstrapTimeoutSeconds = input.BootstrapTimeoutSeconds
	updated.MaxRetryAttempts = input.MaxRetryAttempts
	updated.RetryBaseMS = input.RetryBaseMS
	updated.RetryMaxMS = input.RetryMaxMS
	updated.RotationStrategy = input.RotationStrategy
	updated.RequestTimeoutSeconds = input.RequestTimeoutSeconds
	updated.OASTMode = input.OASTMode
	updated.UpdatedBy = strings.TrimSpace(input.UpdatedBy)
	updated.UpdatedAt = s.nowUTC()

	if strings.TrimSpace(input.Bridges) != "" {
		sealed, serr := s.Sealer.Seal([]byte(input.Bridges))
		if serr != nil {
			return domain.TorSettings{}, fmt.Errorf("partner: seal bridges: %w", serr)
		}
		updated.BridgesEncrypted = sealed
	}

	if input.ControlEnabled {
		updated.ControlEnabled = true
		if len(updated.ControlPasswordEncrypted) == 0 {
			raw := make([]byte, 32)
			if _, rerr := rand.Read(raw); rerr != nil {
				return domain.TorSettings{}, fmt.Errorf("partner: generate control password: %w", rerr)
			}
			sealed, serr := s.Sealer.Seal([]byte(fmt.Sprintf("%x", raw)))
			if serr != nil {
				// Roll back to control disabled preserving prior sealed blobs.
				rollback := current
				rollback.ControlEnabled = false
				rollback.UpdatedAt = s.nowUTC()
				if rbErr := s.Store.UpsertTorSettings(ctx, rollback); rbErr != nil {
					return domain.TorSettings{}, fmt.Errorf("partner: seal control password: %v", serr)
				}
				return domain.TorSettings{}, fmt.Errorf("partner: seal control password: %w", serr)
			}
			updated.ControlPasswordEncrypted = sealed
		}
	} else {
		updated.ControlEnabled = false
		updated.ControlPasswordEncrypted = nil
	}
	if err := s.Store.UpsertTorSettings(ctx, updated); err != nil {
		return domain.TorSettings{}, err
	}
	if err := s.ApplyOASTPolicy(ctx); err != nil {
		return domain.TorSettings{}, err
	}
	masked := updated
	masked.ControlPasswordEncrypted = nil
	masked.BridgesEncrypted = nil
	return masked, nil
}

func (s *Service) ApplyOASTPolicy(ctx context.Context) error {
	if s == nil || s.OAST == nil {
		return ErrOASTRequired
	}
	if s.Sealer == nil {
		return ErrSealerRequired
	}
	if s.TorSettings == nil {
		return ErrTorSettingsRequired
	}
	settings, err := s.Store.GetTorSettings(ctx)
	if err != nil {
		return err
	}
	oastSettings, err := s.OAST.GetSettings(ctx)
	if err != nil {
		return err
	}
	mode := oast.OASTMode(settings.OASTMode)
	if err := oast.ValidateOASTEndpoint(mode, oastSettings.ServerURL); err != nil {
		return err
	}
	policy := s.OASTPolicy
	policy.Mode = mode
	if err := s.OAST.ConfigureAnonymous(policy); err != nil {
		return err
	}
	return nil
}

func (s *Service) TestTor(ctx context.Context) (TorHealthStatus, error) {
	if s == nil || s.TorHealth == nil {
		return TorHealthStatus{}, ErrTorHealthTesterRequired
	}
	status, err := s.TorHealth.TestTor(ctx)
	if err != nil {
		return TorHealthStatus{}, err
	}
	if status.CheckedAt.IsZero() {
		status.CheckedAt = s.nowUTC()
	}
	return status, nil
}

// jsonUnused keeps encoding/json referenced if future validation helpers move.
var _ = json.Valid
