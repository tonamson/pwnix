package poc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/approval"
	"pwnix/internal/artifacts"
	"pwnix/internal/domain"
	"pwnix/internal/store"
	"pwnix/internal/vault"
	"pwnix/internal/verify"
)

const defaultSandboxImageRef = "pwnix-sandbox-web:local"

type Service struct {
	Store           *store.Store
	Artifacts       *artifacts.Store
	Verify          *verify.Service
	Redactor        *vault.Redactor
	Approvals       *approval.Service
	Executor        Executor
	Scope           ScopeValidator
	Now             func() time.Time
	DefaultTimeout  time.Duration
	SandboxImageRef string
}

type ServiceDeps struct {
	Store           *store.Store
	Artifacts       *artifacts.Store
	Verify          *verify.Service
	Redactor        *vault.Redactor
	Approvals       *approval.Service
	Executor        Executor
	Scope           ScopeValidator
	Now             func() time.Time
	DefaultTimeout  time.Duration
	SandboxImageRef string
}

func NewService(deps ServiceDeps) (*Service, error) {
	if deps.Store == nil {
		return nil, ErrStoreRequired
	}
	if deps.Artifacts == nil {
		return nil, ErrArtifactsRequired
	}
	if deps.Verify == nil || deps.Verify.Store == nil {
		return nil, ErrVerifyRequired
	}
	if deps.Redactor == nil {
		return nil, ErrRedactorRequired
	}
	if deps.Approvals == nil || deps.Approvals.Store == nil {
		return nil, ErrApprovalsRequired
	}
	now := deps.Now
	if now == nil {
		now = time.Now
	}
	timeout := deps.DefaultTimeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	image := deps.SandboxImageRef
	if image == "" {
		image = defaultSandboxImageRef
	}
	return &Service{
		Store: deps.Store, Artifacts: deps.Artifacts, Verify: deps.Verify, Redactor: deps.Redactor,
		Approvals: deps.Approvals, Executor: deps.Executor, Scope: deps.Scope,
		Now: now, DefaultTimeout: timeout, SandboxImageRef: image,
	}, nil
}

func (s *Service) nowUTC() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) sandboxImageRef() string {
	if s != nil && s.SandboxImageRef != "" {
		return s.SandboxImageRef
	}
	return defaultSandboxImageRef
}

type PackageBundleFile struct {
	Path       string `json:"path"`
	Role       string `json:"role"`
	MediaType  string `json:"media_type"`
	ArtifactID string `json:"artifact_id"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Redacted   bool   `json:"redacted"`
}

type PackageBundle struct {
	SchemaVersion     int                 `json:"schema_version"`
	FindingID         string              `json:"finding_id"`
	POCID             string              `json:"poc_id"`
	Title             string              `json:"title"`
	Language          string              `json:"language"`
	Entrypoint        string              `json:"entrypoint"`
	Interpreter       string              `json:"interpreter"`
	Manifest          Manifest            `json:"manifest"`
	ManifestSHA256    string              `json:"manifest_sha256"`
	VerificationHash  string              `json:"verification_hash"`
	Status            string              `json:"status"`
	ScriptArtifactID  string              `json:"script_artifact_id"`
	ExpectedCheckJSON string              `json:"expected_check_json"`
	RedactionCount    int                 `json:"redaction_count"`
	Warnings          []string            `json:"warnings"`
	Files             []PackageBundleFile `json:"files"`
}

func (s *Service) BuildPackage(ctx context.Context, in BuildInput) (*Package, error) {
	return BuildPackage(ctx, BuildDeps{Store: s.Store, Artifacts: s.Artifacts, Redactor: s.Redactor, Now: s.Now}, in)
}

func (s *Service) packageLedger(ctx context.Context, pkg *Package) (*ValidateLedger, error) {
	if pkg == nil {
		return nil, ErrInvalidPackage
	}
	finding, err := s.Store.GetFinding(ctx, pkg.FindingID)
	if err != nil {
		return nil, err
	}
	pocRow, err := s.Store.GetPOC(ctx, pkg.POCID)
	if err != nil {
		return nil, err
	}
	if pocRow.FindingID != finding.ID {
		return nil, ErrInvalidPackage
	}
	return &ValidateLedger{
		FindingID: finding.ID, POCID: pocRow.ID, ScriptArtifactID: pocRow.ScriptArtifactID,
		ExpectedCheckJSON: pocRow.ExpectedCheckJSON,
		FindingVerified:   findingPackageReplayAllowed(*finding), HaveFindingStatus: true,
		LabEngagement:     s.labEngagement(ctx, finding.EngagementID),
	}, nil
}

// labEngagement reports whether the engagement is a lab (environment "lab").
// Lab packages may retain exploited credentials/PII as training data. Errors or
// unknown environments default to false (strict, non-lab).
func (s *Service) labEngagement(ctx context.Context, engagementID string) bool {
	if s.Store == nil || engagementID == "" {
		return false
	}
	eng, err := s.Store.GetEngagement(ctx, engagementID)
	return err == nil && eng != nil && eng.Environment == domain.EnvironmentLab
}

func (s *Service) StorePackage(ctx context.Context, pkg *Package) (*domain.POCPackage, error) {
	if pkg == nil {
		return nil, ErrInvalidPackage
	}
	if s.Redactor == nil {
		return nil, ErrRedactorRequired
	}
	ledger, err := s.packageLedger(ctx, pkg)
	if err != nil {
		return nil, err
	}
	if errs := ValidatePackage(pkg, ledger, s.Redactor); len(errs) > 0 {
		return nil, fmt.Errorf("%w: validation failed", ErrInvalidPackage)
	}
	finding, err := s.Store.GetFinding(ctx, pkg.FindingID)
	if err != nil {
		return nil, err
	}
	now := s.nowUTC()
	bundle := PackageBundle{
		SchemaVersion: 1, FindingID: pkg.FindingID, POCID: pkg.POCID, Title: pkg.Title,
		Language: pkg.Language, Entrypoint: pkg.Entrypoint, Interpreter: pkg.Interpreter,
		Manifest: pkg.Manifest, ManifestSHA256: pkg.ManifestSHA256, VerificationHash: pkg.VerificationHash,
		Status: pkg.Status, ScriptArtifactID: pkg.ScriptArtifactID, ExpectedCheckJSON: pkg.ExpectedCheckJSON,
		RedactionCount: pkg.RedactionCount, Warnings: append([]string{}, pkg.Warnings...),
		Files: []PackageBundleFile{},
	}
	for _, pf := range pkg.Files {
		art, err := s.Artifacts.Put(ctx, finding.RunID, "poc_package:"+pkg.POCID+":"+pf.Path, domain.ArtifactGenerated, pf.MediaType, pf.Data)
		if err != nil {
			return nil, fmt.Errorf("poc: store package file artifact: %w", err)
		}
		bundle.Files = append(bundle.Files, PackageBundleFile{
			Path: pf.Path, Role: pf.Role, MediaType: pf.MediaType, ArtifactID: art.ID,
			SHA256: pf.SHA256, Size: pf.Size, Redacted: pf.Redacted,
		})
	}
	bundleBytes, err := canonicalJSONBytes(bundle)
	if err != nil {
		return nil, err
	}
	bundleArt, err := s.Artifacts.Put(ctx, finding.RunID, "poc_package_bundle:"+pkg.POCID, domain.ArtifactGenerated, "application/json", bundleBytes)
	if err != nil {
		return nil, fmt.Errorf("poc: store package bundle artifact: %w", err)
	}
	row := domain.POCPackage{
		ID: uuid.NewString(), FindingID: pkg.FindingID, POCID: pkg.POCID,
		PackageArtifactID: bundleArt.ID, ManifestSHA256: pkg.ManifestSHA256,
		Entrypoint: pkg.Entrypoint, Language: pkg.Language,
		Status: domain.POCPackageStatusPackaged, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreatePOCPackage(ctx, row); err != nil {
		return nil, err
	}
	return &row, nil
}

func (s *Service) loadBundlePackage(ctx context.Context, row *domain.POCPackage) (*Package, map[string][]byte, error) {
	const maxBundleBytes = 2 << 20
	bundleData, _, err := s.Artifacts.Read(ctx, row.PackageArtifactID, maxBundleBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: package bundle unreadable", ErrInvalidPackage)
	}
	var bundle PackageBundle
	if err := json.Unmarshal(bundleData, &bundle); err != nil {
		return nil, nil, fmt.Errorf("%w: package bundle invalid", ErrInvalidPackage)
	}
	pkg := &Package{
		SchemaVersion: bundle.SchemaVersion, FindingID: bundle.FindingID, POCID: bundle.POCID,
		Title: bundle.Title, Language: bundle.Language, Entrypoint: bundle.Entrypoint,
		Interpreter: bundle.Interpreter, Manifest: bundle.Manifest, ManifestSHA256: row.ManifestSHA256,
		VerificationHash: bundle.VerificationHash, Status: string(row.Status),
		Warnings: append([]string{}, bundle.Warnings...), RedactionCount: bundle.RedactionCount,
		ScriptArtifactID: bundle.ScriptArtifactID, ExpectedCheckJSON: bundle.ExpectedCheckJSON,
		Files: []PackageFile{},
	}
	if pkg.ManifestSHA256 == "" {
		pkg.ManifestSHA256 = bundle.ManifestSHA256
	}
	files := map[string][]byte{}
	for _, bf := range bundle.Files {
		data, _, err := s.Artifacts.Read(ctx, bf.ArtifactID, maxPOCFileBytes+1)
		if err != nil || int64(len(data)) > maxPOCFileBytes {
			return nil, nil, fmt.Errorf("%w: package file artifact unreadable", ErrInvalidPackage)
		}
		pkg.Files = append(pkg.Files, PackageFile{
			Path: bf.Path, Role: bf.Role, MediaType: bf.MediaType, Data: data,
			SHA256: bf.SHA256, Size: bf.Size, Redacted: bf.Redacted,
		})
		files[bf.Path] = data
	}
	return pkg, files, nil
}

func (s *Service) PreviewPackage(ctx context.Context, pocID string) (PreviewView, error) {
	row, err := s.Store.GetLatestPOCPackageByPOC(ctx, pocID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return PreviewView{}, ErrPackageNotFound
		}
		return PreviewView{}, err
	}
	pkg, _, err := s.loadBundlePackage(ctx, row)
	if err != nil {
		return PreviewView{}, err
	}
	view := Preview(pkg)
	view.PackageID = row.ID
	view.Status = string(row.Status)
	view.ManifestSHA256 = row.ManifestSHA256
	return view, nil
}

func (s *Service) BuildStorePackage(ctx context.Context, in BuildInput) (*Package, domain.POCPackage, PreviewView, error) {
	pkg, err := s.BuildPackage(ctx, in)
	if err != nil {
		return nil, domain.POCPackage{}, PreviewView{}, err
	}
	row, err := s.StorePackage(ctx, pkg)
	if err != nil {
		return nil, domain.POCPackage{}, PreviewView{}, err
	}
	view := Preview(pkg)
	view.PackageID = row.ID
	view.Status = string(row.Status)
	view.ManifestSHA256 = row.ManifestSHA256
	return pkg, *row, view, nil
}

// POCReplayPayload is the queue payload for an approved PoC replay job. The
// engine package aliases this type so API/engine callers share one contract.
type POCReplayPayload struct {
	EngagementID    string   `json:"engagement_id"`
	RunID           string   `json:"run_id"`
	NodeID          string   `json:"node_id"`
	FindingID       string   `json:"finding_id"`
	POCID           string   `json:"poc_id"`
	PackageID       string   `json:"package_id"`
	Mode            string   `json:"mode"`
	Interpreter     string   `json:"interpreter"`
	Args            []string `json:"args"`
	TargetRef       string   `json:"target_ref"`
	TimeoutSeconds  int      `json:"timeout_seconds"`
	ApprovalID      string   `json:"approval_id"`
	ApprovalHash    string   `json:"approval_hash"`
	ReplayRequestID string   `json:"replay_request_id"`
	// Retest marks a retest replay (vs initial verification) so the completion
	// handler records a durable retest outcome. See ReplayApprovalRequest.Retest.
	Retest bool `json:"retest,omitempty"`
}
