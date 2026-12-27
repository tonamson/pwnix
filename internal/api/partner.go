package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/cryptoproof"
	"pwnix/internal/domain"
	"pwnix/internal/impactproof"
	"pwnix/internal/partner"
	"pwnix/internal/store"
	"pwnix/internal/tor"
)

// PartnerServices is the stable dependency carrier for M11 partner handlers.
type PartnerServices struct {
	Partner       *partner.Service
	Operations    *partner.OperationService
	Notifications *partner.PartnerNotificationService
	Collection    *partner.CollectionService
	Flags         *partner.FlagService
	Retention     *partner.RetentionService
	Source        *partner.SourceService
	ImpactProof   *partner.ImpactProofService
	Proof         *partner.ProofService
	Scorecard     *partner.ScorecardService
	Reports       *partner.DevReportService
	// ImpactProofV5 is the canonical V5 crypto transfer/evidence service used
	// by partner asset-approval/asset-transfers endpoints (M11 Task 8 reuse).
	ImpactProofV5 *impactproof.Service
}

func (s *Server) partnerService() *partner.Service {
	if s == nil {
		return nil
	}
	return s.partner.Partner
}

func writePartnerErr(w http.ResponseWriter, err error) {
	switch {
	case err == nil:
		return
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrConflict):
		status := http.StatusNotFound
		code := "not_found"
		if errors.Is(err, store.ErrConflict) {
			status, code = http.StatusConflict, "conflict"
		}
		writeError(w, status, code, err.Error())
	case errors.Is(err, partner.ErrTorHealthTesterRequired),
		errors.Is(err, partner.ErrOASTRequired),
		errors.Is(err, partner.ErrSealerRequired),
		errors.Is(err, partner.ErrTorSettingsRequired):
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", err.Error())
	case errors.Is(err, tor.ErrTorProfileRequired):
		writeError(w, http.StatusConflict, "tor_profile_required", err.Error())
	default:
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	}
}

type partnerEngagementResponse struct {
	EngagementID                  string `json:"engagement_id"`
	PartnerName                   string `json:"partner_name"`
	TargetKind                    string `json:"target_kind"`
	AuthorizationRecordArtifactID string `json:"authorization_record_artifact_id"`
	PartnerContact                string `json:"partner_contact"`
	BlueTeamTelemetry             string `json:"blue_team_telemetry"`
	EgressMode                    string `json:"egress_mode"`
	JumpHostEndpoint              string `json:"jump_host_endpoint"`
	JumpHostCredentialRef         string `json:"jump_host_credential_ref"`
	SourceMaxTotalBytes           int64  `json:"source_max_total_bytes"`
	SourceChunkBytes              int64  `json:"source_chunk_bytes"`
	SourceMaxFiles                int    `json:"source_max_files"`
	RetentionDays                 int    `json:"retention_days"`
	CreatedAt                     string `json:"created_at"`
	UpdatedAt                     string `json:"updated_at"`
}

func partnerEngagementResponseFrom(p domain.PartnerEngagement) partnerEngagementResponse {
	return partnerEngagementResponse{
		EngagementID: p.EngagementID, PartnerName: p.PartnerName, TargetKind: string(p.TargetKind),
		AuthorizationRecordArtifactID: p.AuthorizationRecordArtifactID, PartnerContact: p.PartnerContact,
		BlueTeamTelemetry: string(p.BlueTeamTelemetry), EgressMode: string(p.EgressMode),
		JumpHostEndpoint: p.JumpHostEndpoint, JumpHostCredentialRef: p.JumpHostCredentialRef,
		SourceMaxTotalBytes: p.SourceMaxTotalBytes, SourceChunkBytes: p.SourceChunkBytes,
		SourceMaxFiles: p.SourceMaxFiles, RetentionDays: p.RetentionDays,
		CreatedAt: p.CreatedAt.UTC().Format(time.RFC3339), UpdatedAt: p.UpdatedAt.UTC().Format(time.RFC3339),
	}
}

type partnerTargetResponse struct {
	ID                  string `json:"id"`
	EngagementID        string `json:"engagement_id"`
	Label               string `json:"label"`
	Kind                string `json:"kind"`
	Endpoint            string `json:"endpoint"`
	Port                int    `json:"port"`
	Protocol            string `json:"protocol"`
	FingerprintKind     string `json:"fingerprint_kind"`
	ExpectedFingerprint string `json:"expected_fingerprint"`
	ScopeRuleID         string `json:"scope_rule_id"`
	CredentialRef       string `json:"credential_ref"`
	PlatformTargetID    string `json:"platform_target_id"`
	CreatedAt           string `json:"created_at"`
}

func partnerTargetResponseFrom(t domain.PartnerTarget) partnerTargetResponse {
	return partnerTargetResponse{
		ID: t.ID, EngagementID: t.EngagementID, Label: t.Label, Kind: t.Kind, Endpoint: t.Endpoint,
		Port: t.Port, Protocol: t.Protocol, FingerprintKind: t.FingerprintKind,
		ExpectedFingerprint: t.ExpectedFingerprint, ScopeRuleID: t.ScopeRuleID,
		CredentialRef: t.CredentialRef, PlatformTargetID: t.PlatformTargetID,
		CreatedAt: t.CreatedAt.UTC().Format(time.RFC3339),
	}
}

type partnerTorResponse struct {
	EngagementID         string `json:"engagement_id"`
	Enabled              bool   `json:"enabled"`
	SocksUsername        string `json:"socks_username"`
	CircuitGeneration    int    `json:"circuit_generation"`
	ExitFingerprintHash  string `json:"exit_fingerprint_hash"`
	LastBootstrapPercent int    `json:"last_bootstrap_percent"`
	CreatedAt            string `json:"created_at"`
	UpdatedAt            string `json:"updated_at"`
}

type partnerBundleResponse struct {
	Partner       partnerEngagementResponse `json:"partner"`
	Targets       []partnerTargetResponse   `json:"targets"`
	Tor           partnerTorResponse        `json:"tor"`
	SourceSummary partner.SourceSummary     `json:"source_summary"`
}

func (s *Server) getPartnerEngagement(w http.ResponseWriter, r *http.Request) {
	svc := s.partnerService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner service is not configured")
		return
	}
	bundle, err := svc.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	targets := make([]partnerTargetResponse, 0, len(bundle.Targets))
	for _, t := range bundle.Targets {
		targets = append(targets, partnerTargetResponseFrom(t))
	}
	writeJSON(w, http.StatusOK, partnerBundleResponse{
		Partner: partnerEngagementResponseFrom(bundle.Partner),
		Targets: targets,
		Tor: partnerTorResponse{
			EngagementID: bundle.Tor.EngagementID, Enabled: bundle.Tor.Enabled,
			SocksUsername: bundle.Tor.SocksUsername, CircuitGeneration: bundle.Tor.CircuitGeneration,
			ExitFingerprintHash: bundle.Tor.ExitFingerprintHash, LastBootstrapPercent: bundle.Tor.LastBootstrapPercent,
			CreatedAt: bundle.Tor.CreatedAt.UTC().Format(time.RFC3339), UpdatedAt: bundle.Tor.UpdatedAt.UTC().Format(time.RFC3339),
		},
		SourceSummary: bundle.SourceSummary,
	})
}

func (s *Server) configurePartnerEngagement(w http.ResponseWriter, r *http.Request) {
	svc := s.partnerService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner service is not configured")
		return
	}
	var req partner.ConfigureRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.EngagementID = chi.URLParam(r, "id")
	row, err := svc.Configure(r.Context(), req)
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, partnerEngagementResponseFrom(row))
}

func (s *Server) listPartnerTargets(w http.ResponseWriter, r *http.Request) {
	svc := s.partnerService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner service is not configured")
		return
	}
	targets, err := svc.ListTargets(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	out := make([]partnerTargetResponse, 0, len(targets))
	for _, t := range targets {
		out = append(out, partnerTargetResponseFrom(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": out})
}

func (s *Server) addPartnerTarget(w http.ResponseWriter, r *http.Request) {
	svc := s.partnerService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner service is not configured")
		return
	}
	var req partner.TargetRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.EngagementID = chi.URLParam(r, "id")
	row, err := svc.AddTarget(r.Context(), req)
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, partnerTargetResponseFrom(row))
}

func (s *Server) deletePartnerTarget(w http.ResponseWriter, r *http.Request) {
	svc := s.partnerService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner service is not configured")
		return
	}
	if err := svc.DeleteTarget(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "targetID")); err != nil {
		writePartnerErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type anonymitySettingsResponse struct {
	Enabled                 bool   `json:"enabled"`
	SocksPort               int    `json:"socks_port"`
	DNSPort                 int    `json:"dns_port"`
	ControlPort             int    `json:"control_port"`
	ControlEnabled          bool   `json:"control_enabled"`
	HasControlPassword      bool   `json:"has_control_password"`
	BridgeTransport         string `json:"bridge_transport"`
	HasBridges              bool   `json:"has_bridges"`
	BootstrapTimeoutSeconds int    `json:"bootstrap_timeout_seconds"`
	MaxRetryAttempts        int    `json:"max_retry_attempts"`
	RetryBaseMS             int    `json:"retry_base_ms"`
	RetryMaxMS              int    `json:"retry_max_ms"`
	RotationStrategy        string `json:"rotation_strategy"`
	RequestTimeoutSeconds   int    `json:"request_timeout_seconds"`
	OASTMode                string `json:"oast_mode"`
	UpdatedAt               string `json:"updated_at"`
	UpdatedBy               string `json:"updated_by"`
}

func anonymitySettingsResponseFrom(t domain.TorSettings) anonymitySettingsResponse {
	return anonymitySettingsResponse{
		Enabled: t.Enabled, SocksPort: t.SocksPort, DNSPort: t.DNSPort, ControlPort: t.ControlPort,
		ControlEnabled: t.ControlEnabled, HasControlPassword: len(t.ControlPasswordEncrypted) > 0,
		BridgeTransport: t.BridgeTransport, HasBridges: len(t.BridgesEncrypted) > 0,
		BootstrapTimeoutSeconds: t.BootstrapTimeoutSeconds, MaxRetryAttempts: t.MaxRetryAttempts,
		RetryBaseMS: t.RetryBaseMS, RetryMaxMS: t.RetryMaxMS, RotationStrategy: t.RotationStrategy,
		RequestTimeoutSeconds: t.RequestTimeoutSeconds, OASTMode: t.OASTMode,
		UpdatedAt: t.UpdatedAt.UTC().Format(time.RFC3339), UpdatedBy: t.UpdatedBy,
	}
}

func (s *Server) getAnonymitySettings(w http.ResponseWriter, r *http.Request) {
	if s.partnerService() == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner service is not configured")
		return
	}
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "store is not configured")
		return
	}
	settings, err := s.deps.Store.GetTorSettings(r.Context())
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, anonymitySettingsResponseFrom(settings))
}

func (s *Server) updateAnonymitySettings(w http.ResponseWriter, r *http.Request) {
	svc := s.partnerService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner service is not configured")
		return
	}
	var req domain.TorSettingsUpdate
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if _, err := svc.UpdateAnonymitySettings(r.Context(), req); err != nil {
		writePartnerErr(w, err)
		return
	}
	if s.deps.Store != nil {
		if row, gerr := s.deps.Store.GetTorSettings(r.Context()); gerr == nil {
			writeJSON(w, http.StatusOK, anonymitySettingsResponseFrom(row))
			return
		}
	}
	writeJSON(w, http.StatusOK, anonymitySettingsResponseFrom(domain.TorSettings{}))
}

func (s *Server) testAnonymityTor(w http.ResponseWriter, r *http.Request) {
	svc := s.partnerService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner service is not configured")
		return
	}
	status, err := svc.TestTor(r.Context())
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) rotatePartnerAnonymity(w http.ResponseWriter, r *http.Request) {
	svc := s.partnerService()
	if svc == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner service is not configured")
		return
	}
	if svc.Tor == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "tor profile service is not configured")
		return
	}
	engagementID := chi.URLParam(r, "id")
	if _, err := svc.Get(r.Context(), engagementID); err != nil {
		writePartnerErr(w, err)
		return
	}
	profile, err := svc.Tor.Rotate(r.Context(), engagementID, nil)
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"engagement_id": engagementID, "circuit_generation": profile.CircuitGeneration,
	})
}

func (s *Server) getPartnerOperation(w http.ResponseWriter, r *http.Request) {
	if s.partner.Operations == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner operation service is not configured")
		return
	}
	op, err := s.partner.Operations.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, op)
}

func (s *Server) listPartnerOperations(w http.ResponseWriter, r *http.Request) {
	if s.partner.Operations == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner operation service is not configured")
		return
	}
	ops, err := s.partner.Operations.ListByEngagement(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"operations": ops})
}

func (s *Server) ackPartnerNotification(w http.ResponseWriter, r *http.Request) {
	if s.partner.Notifications == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner notification service is not configured")
		return
	}
	var req struct {
		AcknowledgedBy string `json:"acknowledged_by"`
		By             string `json:"by"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	by := req.AcknowledgedBy
	if by == "" {
		by = req.By
	}
	if by == "" {
		by = "operator"
	}
	if err := s.partner.Notifications.Acknowledge(r.Context(), chi.URLParam(r, "id"), by); err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "acknowledged"})
}

func (s *Server) listPartnerCollections(w http.ResponseWriter, r *http.Request) {
	if s.partner.Collection == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner collection service is not configured")
		return
	}
	rows, err := s.partner.Collection.ListByEngagement(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"collections": rows})
}

func (s *Server) listOperationCollections(w http.ResponseWriter, r *http.Request) {
	if s.partner.Collection == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner collection service is not configured")
		return
	}
	rows, err := s.partner.Collection.ListByOperation(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"collections": rows})
}

func (s *Server) listOperationFlags(w http.ResponseWriter, r *http.Request) {
	if s.partner.Flags == nil || s.partner.Flags.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner flag service is not configured")
		return
	}
	rows, err := s.partner.Flags.Store.ListPartnerFlagsByOperation(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"flags": rows})
}

func (s *Server) buildOperationFlagManifest(w http.ResponseWriter, r *http.Request) {
	if s.partner.Flags == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner flag service is not configured")
		return
	}
	manifest, artifactID, err := s.partner.Flags.BuildManifest(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"manifest": manifest, "artifact_id": artifactID})
}

func (s *Server) updatePartnerCollectionCustody(w http.ResponseWriter, r *http.Request) {
	if s.partner.Collection == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner collection service is not configured")
		return
	}
	var req struct {
		State string `json:"state"`
		Actor string `json:"actor"`
		Note  string `json:"note"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	row, err := s.partner.Collection.UpdateCustody(r.Context(), chi.URLParam(r, "id"), domain.CustodyState(req.State), domain.CustodyEntry{
		State: domain.CustodyState(req.State), Actor: req.Actor, Note: req.Note, At: s.deps.Now().UTC(),
	})
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, row)
}

func (s *Server) purgePartnerRetention(w http.ResponseWriter, r *http.Request) {
	if s.partner.Retention == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner retention service is not configured")
		return
	}
	res, err := s.partner.Retention.PurgeExpired(r.Context())
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) capturePartnerSource(w http.ResponseWriter, r *http.Request) {
	if s.partner.Source == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner source service is not configured")
		return
	}
	var req struct {
		OperationID  string `json:"operation_id"`
		RunID        string `json:"run_id"`
		NodeID       string `json:"node_id"`
		SessionID    string `json:"session_id"`
		RootPath     string `json:"root_path"`
		Format       string `json:"format"`
		ApprovalID   string `json:"approval_id"`
		ApprovalHash string `json:"approval_hash"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	tr, err := s.partner.Source.Capture(r.Context(), partner.SourceCaptureRequest{
		EngagementID: chi.URLParam(r, "id"), OperationID: req.OperationID, RunID: req.RunID,
		NodeID: req.NodeID, SessionID: req.SessionID, RootPath: req.RootPath, Format: req.Format,
		ApprovalID: req.ApprovalID, ApprovalHash: req.ApprovalHash,
	})
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, tr)
}

func (s *Server) listPartnerSource(w http.ResponseWriter, r *http.Request) {
	if s.partner.Source == nil || s.partner.Source.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner source service is not configured")
		return
	}
	operationID := strings.TrimSpace(r.URL.Query().Get("operation_id"))
	rows, err := s.partner.Source.Store.ListSourceTransfersByOperation(r.Context(), operationID)
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"transfers": rows})
}

func (s *Server) listPartnerSourceFindings(w http.ResponseWriter, r *http.Request) {
	if s.partner.Source == nil || s.partner.Source.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner source service is not configured")
		return
	}
	operationID := strings.TrimSpace(r.URL.Query().Get("operation_id"))
	rows, err := s.partner.Source.Store.ListSourceFindingsByOperation(r.Context(), operationID)
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": rows})
}

func (s *Server) resumePartnerSource(w http.ResponseWriter, r *http.Request) {
	if s.partner.Source == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner source service is not configured")
		return
	}
	tr, err := s.partner.Source.Resume(r.Context(), chi.URLParam(r, "transferID"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tr)
}

func (s *Server) handoffPartnerSource(w http.ResponseWriter, r *http.Request) {
	if s.partner.Source == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner source service is not configured")
		return
	}
	var req struct {
		License           string `json:"license"`
		AuthorizationNote string `json:"authorization_note"`
		SourceAssetName   string `json:"source_asset_name"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	res, err := s.partner.Source.Handoff(r.Context(), chi.URLParam(r, "transferID"), partner.HandoffRequest{
		License: req.License, AuthorizationNote: req.AuthorizationNote, SourceAssetName: req.SourceAssetName,
	})
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) getOperationAnonymity(w http.ResponseWriter, r *http.Request) {
	if s.partner.Proof == nil || s.partner.Proof.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner proof service is not configured")
		return
	}
	proofs, err := s.partner.Proof.Store.ListAnonymityProofsByOperation(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"proofs": proofs})
}

func (s *Server) partnerConfirmAnonymity(w http.ResponseWriter, r *http.Request) {
	if s.partner.Proof == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner proof service is not configured")
		return
	}
	var req struct {
		ArtifactID  string `json:"artifact_id"`
		ConfirmedBy string `json:"confirmed_by"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	proofs, err := s.partner.Proof.Store.ListAnonymityProofsByOperation(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	if len(proofs) == 0 {
		writeError(w, http.StatusNotFound, "not_found", "anonymity proof not found")
		return
	}
	if err := s.partner.Proof.AttachPartnerConfirmation(r.Context(), proofs[0].ID, req.ArtifactID, req.ConfirmedBy); err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "confirmed", "proof_id": proofs[0].ID})
}

func (s *Server) getOperationScorecard(w http.ResponseWriter, r *http.Request) {
	if s.partner.Scorecard == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner scorecard service is not configured")
		return
	}
	sc, err := s.partner.Scorecard.BuildForOperation(r.Context(), chi.URLParam(r, "id"), nil)
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) buildOperationScorecard(w http.ResponseWriter, r *http.Request) {
	if s.partner.Scorecard == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner scorecard service is not configured")
		return
	}
	var req struct {
		Inputs []partner.DetectionInput `json:"inputs"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	sc, err := s.partner.Scorecard.BuildForOperation(r.Context(), chi.URLParam(r, "id"), req.Inputs)
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) getOperationImpact(w http.ResponseWriter, r *http.Request) {
	if s.partner.ImpactProof == nil || s.partner.ImpactProof.Store == nil || s.deps.Artifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner impact service is not configured")
		return
	}
	op, err := s.partner.ImpactProof.Store.GetPartnerOperation(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	if op.ImpactDossierArtifactID == "" {
		writeError(w, http.StatusNotFound, "not_found", "impact dossier not found")
		return
	}
	data, _, err := s.deps.Artifacts.Read(r.Context(), op.ImpactDossierArtifactID, 1<<20)
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) generatePartnerDevReport(w http.ResponseWriter, r *http.Request) {
	if s.partner.Reports == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner dev report service is not configured")
		return
	}
	var req struct {
		RunID    string `json:"run_id"`
		Language string `json:"language"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rep, err := s.partner.Reports.Generate(r.Context(), partner.DevReportRequest{
		EngagementID: chi.URLParam(r, "id"), RunID: req.RunID, Language: req.Language,
	})
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) listPartnerReports(w http.ResponseWriter, r *http.Request) {
	if s.partner.Reports == nil || s.partner.Reports.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "partner dev report service is not configured")
		return
	}
	rows, err := s.partner.Reports.Store.ListArtifactsByProvenancePrefix(r.Context(), "partner_dev_report:"+chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": rows})
}

func normalizePartnerAssetChain(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "evm", "ethereum", "eth":
		return string(impactproof.ChainEVM)
	case "bitcoin", "btc":
		return string(impactproof.ChainBitcoin)
	case "solana", "sol":
		return string(impactproof.ChainSolana)
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func (s *Server) partnerAssetApproval(w http.ResponseWriter, r *http.Request) {
	svc := s.partner.ImpactProofV5
	if svc == nil || svc.Store == nil || svc.Executor == nil || svc.PartnerFlags == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "V5 impact proof service is not configured")
		return
	}
	var req struct {
		FlagID         string `json:"flag_id"`
		Chain          string `json:"chain"`
		CustodyAddress string `json:"custody_address"`
		Network        string `json:"network,omitempty"`
		Amount         string `json:"amount,omitempty"`
		Sweep          bool   `json:"sweep,omitempty"`
		ConfirmSweep   bool   `json:"confirm_sweep,omitempty"`
		FeeRate        string `json:"fee_rate,omitempty"`
		DryRun         bool   `json:"dry_run,omitempty"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	req.FlagID = strings.TrimSpace(req.FlagID)
	if req.FlagID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "flag_id is required")
		return
	}
	if strings.TrimSpace(req.Amount) != "" && req.Sweep {
		writeError(w, http.StatusBadRequest, "bad_request", "amount and sweep are mutually exclusive")
		return
	}
	if req.Sweep && !req.ConfirmSweep {
		writeError(w, http.StatusBadRequest, "bad_request", "sweep requires confirm_sweep")
		return
	}
	op, err := svc.Store.GetPartnerOperation(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	refs, err := svc.PartnerFlags.ListPartnerFlags(r.Context(), op.EngagementID, op.ID)
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	var ref impactproof.PartnerFlagRef
	found := false
	for _, candidate := range refs {
		if candidate.FlagID == req.FlagID {
			ref = candidate
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "not_found", "partner flag is not assigned to this operation")
		return
	}
	if req.Chain != "" && normalizePartnerAssetChain(req.Chain) != string(impactproof.ChainEVM) &&
		normalizePartnerAssetChain(req.Chain) != string(impactproof.ChainBitcoin) &&
		normalizePartnerAssetChain(req.Chain) != string(impactproof.ChainSolana) {
		writeError(w, http.StatusBadRequest, "bad_request", "unsupported chain")
		return
	}
	eng, err := svc.Store.GetEngagement(r.Context(), op.EngagementID)
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	if !eng.Authorized(s.v4Now()) {
		writeError(w, http.StatusConflict, "engagement_not_authorized", "engagement is not active or authorization is invalid")
		return
	}
	cfg, caps, _, err := s.effectiveCryptoConfig(r.Context(), op.EngagementID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "crypto config is unavailable")
		return
	}
	network := cfg.DefaultNetwork
	if strings.TrimSpace(req.Network) != "" {
		network = domain.Network(strings.TrimSpace(req.Network))
		if !network.Valid() {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid network")
			return
		}
	}
	if network == domain.NetworkMainnet && !cfg.MainnetEnabled {
		writeError(w, http.StatusConflict, "crypto_mainnet_disabled", "mainnet is disabled")
		return
	}
	local := *svc
	local.Actor = requestActor(r)
	proof, err := local.CreateFromPartnerFlag(r.Context(), ref, impactproof.Network(network))
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	if req.Chain != "" && normalizePartnerAssetChain(req.Chain) != string(proof.Chain) {
		writeError(w, http.StatusConflict, "crypto_from_mismatch", "requested chain does not match partner flag")
		return
	}
	if req.CustodyAddress != "" && !strings.EqualFold(strings.TrimSpace(req.CustodyAddress), proof.DestinationAddress) {
		writeError(w, http.StatusConflict, "crypto_destination_mismatch", "custody_address does not match registered destination")
		return
	}
	finding, err := local.Store.GetCryptoWalletFinding(r.Context(), proof.KeyFindingID)
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	if !finding.Validated || strings.TrimSpace(finding.Address) == "" {
		writeError(w, http.StatusConflict, "crypto_finding_required", "validated key finding is required")
		return
	}
	dest, err := local.Store.GetCryptoDestination(r.Context(), proof.DestinationID)
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	adapter := local.Executor.Adapters[impactproof.Chain(proof.Chain)]
	if adapter == nil {
		writeError(w, http.StatusConflict, "crypto_capability_unavailable", "chain capability is unavailable: rpc_not_configured")
		return
	}
	allowlist, err := parseTokenAllowlistJSON(cfg.TokenAllowlistJSON)
	if err != nil {
		writeError(w, http.StatusConflict, "crypto_caps_exceeded", "crypto token allowlist is malformed")
		return
	}
	feePolicy, err := s.cryptoFeePolicy(caps, proof.Chain, proof.Network)
	if err != nil {
		writeError(w, http.StatusConflict, "crypto_caps_exceeded", "crypto fee cap is not configured")
		return
	}
	snapshot, err := adapter.Inspect(cryptoproof.WithEngagementID(r.Context(), proof.EngagementID), impactproof.InspectRequest{
		EngagementID: proof.EngagementID, Address: finding.Address,
		Chain: impactproof.Chain(proof.Chain), Network: impactproof.Network(proof.Network),
		TokenAllowlist: allowlist,
	})
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	if err := snapshot.Validate(); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "invalid wallet snapshot")
		return
	}
	plan, err := local.Executor.Plan(r.Context(), impactproof.PlanRequest{
		EngagementID: proof.EngagementID, ProofRunID: proof.ID,
		Chain: impactproof.Chain(proof.Chain), Network: impactproof.Network(proof.Network),
		From: finding.Address, To: dest.Address, Snapshot: snapshot,
		FeePolicy: feePolicy, TokenAllowlist: allowlist, DryRun: true,
	})
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	fresh, err := local.Store.GetCryptoProofRun(r.Context(), proof.ID)
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	fresh.DestinationID = dest.ID
	fresh.DestinationAddress = dest.Address
	fresh.WalletAddress = finding.Address
	fresh.IntentHash = plan.IntentHash
	fresh.PlanHash = plan.PlanHash
	fresh.Status = domain.ProofPreviewed
	fresh.ResultJSON = mergeCryptoResultJSON(fresh.ResultJSON, map[string]any{
		"plan_id": plan.ID, "intent_hash": plan.IntentHash, "plan_hash": plan.PlanHash, "dry_run": true,
	})
	fresh.UpdatedAt = s.v4Now()
	updated, err := local.Store.UpdateCryptoProofRunIfStatus(r.Context(), *fresh,
		domain.ProofRequested, domain.ProofDiscovering, domain.ProofPlanned, domain.ProofPreviewed)
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	if !updated {
		writeError(w, http.StatusConflict, "crypto_proof_not_editable", "proof status cannot be previewed")
		return
	}
	reloaded, err := local.Store.GetCryptoProofRun(r.Context(), proof.ID)
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	proof = *reloaded
	response := map[string]any{
		"operation_id": op.ID,
		"proof_run_id": proof.ID,
		"plan_id":      plan.ID,
		"chain":        string(proof.Chain),
		"network":      string(proof.Network),
		"intent_hash":  proof.IntentHash,
		"plan_hash":    proof.PlanHash,
	}
	if req.DryRun {
		if local.KeyProvider == nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "crypto signing key provider is not configured")
			return
		}
		state, perr := local.Preview(r.Context(), proof.ID)
		if perr != nil {
			s.writeCryptoErr(w, perr)
			return
		}
		response["dry_run"] = true
		response["transfer"] = map[string]any{
			"transfer_id": state.TransferID, "status": state.Status,
			"tx_hash": s.cryptoRedactText(state.TxHash), "skip_reason": s.cryptoRedactText(state.SkipReason),
		}
		reloaded, rerr := local.Store.GetCryptoProofRun(r.Context(), proof.ID)
		if rerr != nil {
			s.writeCryptoErr(w, rerr)
			return
		}
		proof = *reloaded
	}
	mode := domain.Network(proof.Network)
	result, err := local.RequestApprovals(r.Context(), proof.ID, impactproof.ApprovalBinding{
		IntentHash: proof.IntentHash, PlanHash: proof.PlanHash,
		Mainnet: mode == domain.NetworkMainnet,
	})
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	approvalIDs := map[string]string{"tool_invocation": result.ToolApprovalID}
	approvalHashes := map[string]string{"tool_invocation": result.ToolHash}
	if result.Mainnet {
		approvalIDs["impact_confirmation"] = result.ImpactApprovalID
		approvalHashes["impact_confirmation"] = result.ImpactHash
	}
	s.appendCryptoAuditEvent(r, "partner_asset_approval_requested", map[string]any{
		"operation_id": op.ID, "proof_run_id": proof.ID, "flag_id": ref.FlagID,
		"engagement_id": proof.EngagementID, "intent_hash": result.IntentHash,
		"plan_hash": result.PlanHash, "mainnet": result.Mainnet,
	})
	response["approval_ids"] = approvalIDs
	response["approval_hashes"] = approvalHashes
	response["approval_id"] = result.ToolApprovalID
	response["approval_hash"] = result.ToolHash
	if result.Mainnet {
		response["impact_approval_id"] = result.ImpactApprovalID
		response["impact_approval_hash"] = result.ImpactHash
	}
	response["mainnet"] = result.Mainnet
	writeJSON(w, http.StatusCreated, response)
}

func (s *Server) listPartnerAssetMovements(w http.ResponseWriter, r *http.Request) {
	svc := s.partner.ImpactProofV5
	if svc == nil || svc.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "V5 impact proof service is not configured")
		return
	}
	op, err := svc.Store.GetPartnerOperation(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writePartnerErr(w, err)
		return
	}
	runs, err := svc.Store.ListCryptoProofRuns(r.Context(), op.EngagementID)
	if err != nil {
		s.writeCryptoErr(w, err)
		return
	}
	prefix := "partner:" + op.ID + "/"
	proofs := make([]map[string]any, 0)
	transfers := make([]map[string]any, 0)
	for _, run := range runs {
		if run.SourceKind != domain.SourcePartnerFlag || !strings.HasPrefix(run.SourceRef, prefix) {
			continue
		}
		proofs = append(proofs, map[string]any{
			"proof_run_id": run.ID, "status": string(run.Status),
			"chain": string(run.Chain), "network": string(run.Network),
			"intent_hash": run.IntentHash, "plan_hash": run.PlanHash,
			"source_ref": s.cryptoRedactText(run.SourceRef), "created_at": run.CreatedAt,
		})
		rows, terr := svc.Store.ListCryptoTransfersByProofRun(r.Context(), run.ID)
		if terr != nil {
			s.writeCryptoErr(w, terr)
			return
		}
		for _, tr := range rows {
			transfers = append(transfers, map[string]any{
				"transfer_id": tr.ID, "proof_run_id": tr.ProofRunID,
				"chain": string(tr.Chain), "network": string(tr.Network),
				"status": string(tr.Status), "tx_hash": s.cryptoRedactText(tr.TxHash),
				"asset_kind": string(tr.AssetKind), "asset_id": s.cryptoRedactText(tr.AssetID),
				"amount_atomic": tr.AmountAtomic, "fee_amount_atomic": tr.FeeAmountAtomic,
				"skip_reason": s.cryptoRedactText(tr.SkipReason), "evidence_id": tr.EvidenceID,
				"created_at": tr.CreatedAt,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"operation_id": op.ID, "proofs": proofs, "transfers": transfers,
	})
}
