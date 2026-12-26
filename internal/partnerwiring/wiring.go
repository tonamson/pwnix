package partnerwiring

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/evidence"
	"pwnix/internal/oast"
	"pwnix/internal/partner"
	"pwnix/internal/partnertools"
	"pwnix/internal/sandbox"
	"pwnix/internal/scope"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/tor"
	"pwnix/internal/vault"
)

var ErrMissingDependency = errors.New("partnerwiring: missing dependency")

type Deps struct {
	Store             *store.Store
	Vault             *vault.Service
	Approvals         *approval.Service
	Artifacts         *artifacts.Store
	Sealer            *secrets.Sealer
	Tor               *tor.ProfileService
	TorSettings       *tor.SettingsService
	TorHealth         partner.TorHealthTester
	TorProvider       partner.TorProvider
	Jump              partner.JumpProvider
	Resolver          partner.Resolver
	Matcher           *scope.Matcher
	ProofClient       partner.ProofClient
	Evidence          *evidence.Registry
	Platform          partner.PlatformRegistry
	PlatformTargets   partner.PlatformTargetResolver
	Impact            partner.ImpactExecutor
	AssignedTargets   partner.AssignedTargetRegistrar
	Leaks             partner.LeakRunner
	U5Ingest          partner.IngestStore
	U5Index           partner.U5IndexService
	SessionCollector  partner.SessionCollector
	SourceSession     partner.SourceSession
	SourceSessions    partner.SourceSessionService
	SourceCaps        *partner.SourceCaps
	UploadTmpDir      string
	U5MaxArchiveBytes int64
	Network           partner.NetworkEnsurer
	GuardProfiles     partner.GuardProfilePusher
	TorEndpoint       func() (sandbox.TorEndpoint, bool)
	ProxySecret       func(engagementID string) string
	OAST              *oast.Service
	OASTPolicy        *oast.AnonymousPolicy
	Exempt            *partner.ExemptionRegistry
	BaseRedactor      func(string) string
	Now               func() time.Time
}

type Services struct {
	Partner         *partner.Service
	Operations      *partner.OperationService
	Collection      *partner.CollectionService
	Flags           *partner.FlagService
	Source          *partner.SourceService
	ImpactProof     *partner.ImpactProofService
	Proof           *partner.ProofService
	Scorecard       *partner.ScorecardService
	Reports         *partner.DevReportService
	Retention       *partner.RetentionService
	Notifications   *partner.PartnerNotificationService
	Egress          *partner.PartnerEgressPolicy
	Exemptor        *partner.FlagExemption
	PartnerSections *partner.SectionSource
}

func isNilish(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return rv.IsNil()
	}
	return false
}

func requireField(name string, v any) error {
	if isNilish(v) {
		return fmt.Errorf("%w: %s", ErrMissingDependency, name)
	}
	return nil
}

func BuildServices(deps Deps) (*Services, error) {
	checks := []struct {
		name string
		v    any
	}{
		{"Store", deps.Store}, {"Vault", deps.Vault}, {"Approvals", deps.Approvals},
		{"Artifacts", deps.Artifacts}, {"Sealer", deps.Sealer}, {"Tor", deps.Tor},
		{"TorSettings", deps.TorSettings}, {"TorHealth", deps.TorHealth}, {"TorProvider", deps.TorProvider},
		{"Jump", deps.Jump}, {"Resolver", deps.Resolver}, {"Matcher", deps.Matcher},
		{"ProofClient", deps.ProofClient}, {"Evidence", deps.Evidence}, {"Platform", deps.Platform},
		{"PlatformTargets", deps.PlatformTargets}, {"Impact", deps.Impact}, {"AssignedTargets", deps.AssignedTargets},
		{"Leaks", deps.Leaks}, {"U5Ingest", deps.U5Ingest}, {"SessionCollector", deps.SessionCollector},
		{"SourceSession", deps.SourceSession}, {"SourceSessions", deps.SourceSessions}, {"SourceCaps", deps.SourceCaps},
		{"Network", deps.Network}, {"GuardProfiles", deps.GuardProfiles}, {"TorEndpoint", deps.TorEndpoint},
		{"ProxySecret", deps.ProxySecret}, {"OAST", deps.OAST}, {"OASTPolicy", deps.OASTPolicy},
		{"Exempt", deps.Exempt}, {"BaseRedactor", deps.BaseRedactor},
	}
	for _, c := range checks {
		if err := requireField(c.name, c.v); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(deps.UploadTmpDir) == "" {
		return nil, fmt.Errorf("%w: UploadTmpDir", ErrMissingDependency)
	}
	if deps.U5MaxArchiveBytes <= 0 {
		return nil, fmt.Errorf("%w: U5MaxArchiveBytes", ErrMissingDependency)
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	partnerSvc := &partner.Service{
		Store: deps.Store, Vault: deps.Vault, Approvals: deps.Approvals, Sealer: deps.Sealer,
		Tor: deps.Tor, TorSettings: deps.TorSettings, TorHealth: deps.TorHealth,
		Resolver: deps.Resolver, Matcher: deps.Matcher, Guards: deps.GuardProfiles,
		Platform: deps.Platform, PlatformTargets: deps.PlatformTargets,
		OAST: deps.OAST, OASTPolicy: *deps.OASTPolicy, Now: now,
	}
	flags := &partner.FlagService{Store: deps.Store, Exempt: deps.Exempt, Artifacts: deps.Artifacts, Now: now}
	services := &Services{
		Partner: partnerSvc,
		Operations: &partner.OperationService{
			Store: deps.Store, Partner: partnerSvc, Approvals: deps.Approvals,
			Tor: deps.TorProvider, Jump: deps.Jump, Resolver: deps.Resolver, Matcher: deps.Matcher,
			Guards: deps.GuardProfiles, TorSettings: deps.TorSettings, Now: now,
		},
		Collection: &partner.CollectionService{
			Store: deps.Store, Flags: flags, Sessions: deps.SessionCollector, Artifacts: deps.Artifacts, Now: now,
		},
		Flags: flags,
		Source: &partner.SourceService{
			Store: deps.Store, Session: deps.SourceSession, Sessions: deps.SourceSessions,
			Artifacts: deps.Artifacts, Caps: *deps.SourceCaps,
			Whitebox: &partner.U5Ingestor{
				Service: deps.U5Ingest, Index: deps.U5Index, UploadDir: deps.UploadTmpDir,
				MaxArchiveBytes: deps.U5MaxArchiveBytes, Now: now,
			},
			Now: now,
		},
		ImpactProof: &partner.ImpactProofService{
			Store: deps.Store, Impact: deps.Impact, Targets: deps.AssignedTargets, Artifacts: deps.Artifacts, Now: now,
		},
		Proof: &partner.ProofService{
			Store: deps.Store, Tor: deps.ProofClient, Leaks: deps.Leaks, Partner: partnerSvc, Artifacts: deps.Artifacts, Now: now,
		},
		Scorecard: &partner.ScorecardService{Store: deps.Store, Artifacts: deps.Artifacts, Now: now},
		Reports: &partner.DevReportService{
			Store: deps.Store, Artifacts: deps.Artifacts, Exempt: deps.Exempt, BaseRedactor: deps.BaseRedactor, Now: now,
		},
		Retention: &partner.RetentionService{
			Store: deps.Store, Artifacts: deps.Artifacts, Vault: deps.Vault, Now: now,
		},
		Notifications: partner.NewPartnerNotificationService(deps.Store, now),
		Egress: &partner.PartnerEgressPolicy{
			Store: deps.Store, Profiles: deps.Tor, Guards: deps.GuardProfiles, Network: deps.Network,
			Endpoint: deps.TorEndpoint, ProxySecret: deps.ProxySecret,
		},
		Exemptor: &partner.FlagExemption{Registry: deps.Exempt, BaseRedactor: deps.BaseRedactor},
	}
	services.PartnerSections = partner.NewSectionSource(deps.Store, deps.Artifacts, flags, now)
	// Evidence vault for flags/retention/source is constructed by callers via partner.EvidenceVault;
	// services that need it receive it through their explicit struct fields in cmd wiring.
	_ = context.Background
	return services, nil
}

func (s *Services) Tools() partnertools.Services {
	if s == nil {
		return partnertools.Services{}
	}
	return partnertools.Services{Source: s.Source, Proof: s.Proof, Reports: s.Reports}
}

func (s *Services) LoadExemptions(ctx context.Context) error {
	if s == nil || s.Flags == nil {
		return ErrMissingDependency
	}
	return s.Flags.LoadExemptions(ctx)
}
