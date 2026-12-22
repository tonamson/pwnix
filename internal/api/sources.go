package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"pwnix/internal/domain"
	"pwnix/internal/engine"
	"pwnix/internal/policy"
	"pwnix/internal/research"
	"pwnix/internal/store"
)

func (s *Server) researchSourceView(asset domain.SourceAsset) map[string]any {
	if asset.ID == "" {
		return map[string]any{}
	}
	// authorization_note is stored on source_assets only and never echoed by
	// API responses, logs or audit events.
	return map[string]any{
		"id":                   asset.ID,
		"engagement_id":        asset.EngagementID,
		"kind":                 string(asset.Kind),
		"uri":                  asset.URI,
		"artifact_id":          asset.ArtifactID,
		"manifest_artifact_id": asset.ArtifactID,
		"ref_commit":           asset.RefCommit,
		"license":              asset.License,
		"status":               string(asset.Status),
		"metadata_json":        redactJSONRaw(asset.MetadataJSON, s.apiRedactor()),
		"created_at":           asset.CreatedAt,
		"updated_at":           asset.UpdatedAt,
	}
}

func (s *Server) postSource(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || mediaType == "" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be multipart/form-data or application/json")
		return
	}
	switch mediaType {
	case "multipart/form-data":
		s.postSourceArchive(w, r, rs)
	case "application/json":
		s.postSourceRepo(w, r, rs)
	default:
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be multipart/form-data or application/json")
	}
}

func (s *Server) postSourceArchive(w http.ResponseWriter, r *http.Request, rs *research.Services) {
	if rs.Ingest == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research ingest service is not configured")
		return
	}
	_, params, err := mime.ParseMediaType(strings.TrimSpace(r.Header.Get("Content-Type")))
	if err != nil || strings.TrimSpace(params["boundary"]) == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid multipart content type")
		return
	}
	limits := research.DefaultLimits()
	if rs.Ingest.Limits.MaxArchiveBytes > 0 {
		limits.MaxArchiveBytes = rs.Ingest.Limits.MaxArchiveBytes
	}
	maxBody := limits.MaxArchiveBytes + research.MaxUploadOverheadBytes
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)

	uploadDir := strings.TrimSpace(rs.Ingest.UploadTmpDir)
	if uploadDir == "" {
		uploadDir = strings.TrimSpace(rs.UploadTmpDir)
	}
	if uploadDir == "" {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research upload temp directory is not configured")
		return
	}
	absDir, err := filepath.Abs(filepath.Clean(uploadDir))
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research upload temp directory is invalid")
		return
	}
	if info, lerr := os.Lstat(absDir); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research upload temp directory is invalid")
			return
		}
	} else if os.IsNotExist(lerr) {
		if mkErr := os.MkdirAll(absDir, 0o700); mkErr != nil {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research upload temp directory is unavailable")
			return
		}
	} else {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research upload temp directory is unavailable")
		return
	}
	_ = os.Chmod(absDir, 0o700)
	tmp, err := os.CreateTemp(absDir, ".research-upload-*")
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research upload temp file is unavailable")
		return
	}
	tmpName := tmp.Name()
	_ = tmp.Chmod(0o600)
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	fields := map[string]string{}
	archiveName := ""
	archiveWritten := false
	mr := multipart.NewReader(r.Body, params["boundary"])
	tooLarge := func() {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "archive upload exceeds size limit")
	}
	for {
		part, perr := mr.NextPart()
		if errors.Is(perr, io.EOF) {
			break
		}
		if perr != nil {
			if isMaxBytesErr(perr) {
				tooLarge()
			} else {
				writeError(w, http.StatusBadRequest, "bad_request", "invalid multipart upload")
			}
			return
		}
		name := part.FormName()
		filename := part.FileName()
		if filename != "" {
			if name != "archive" {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "bad_request", "unexpected multipart file field")
				return
			}
			if archiveWritten {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "bad_request", "duplicate archive field")
				return
			}
			base := filepath.Base(strings.ReplaceAll(filename, "\\", "/"))
			if base == "." || base == "/" || base == "" {
				base = "upload.bin"
			}
			archiveName = base
			n, copyErr := io.Copy(tmp, io.LimitReader(part, limits.MaxArchiveBytes+1))
			_ = part.Close()
			if copyErr != nil {
				if isMaxBytesErr(copyErr) || n > limits.MaxArchiveBytes {
					tooLarge()
				} else {
					writeError(w, http.StatusBadRequest, "bad_request", "archive upload failed")
				}
				return
			}
			if n > limits.MaxArchiveBytes {
				tooLarge()
				return
			}
			if n == 0 {
				writeError(w, http.StatusBadRequest, "bad_request", "archive file is empty")
				return
			}
			archiveWritten = true
			continue
		}
		switch name {
		case "engagement_id", "license", "authorization_note":
			if _, dup := fields[name]; dup {
				_ = part.Close()
				writeError(w, http.StatusBadRequest, "bad_request", "duplicate multipart field")
				return
			}
			data, rerr := io.ReadAll(io.LimitReader(part, 8193))
			_ = part.Close()
			if rerr != nil {
				if isMaxBytesErr(rerr) {
					tooLarge()
				} else {
					writeError(w, http.StatusBadRequest, "bad_request", "invalid multipart upload")
				}
				return
			}
			if len(data) > 8192 {
				writeError(w, http.StatusBadRequest, "bad_request", "multipart field too large")
				return
			}
			fields[name] = strings.TrimSpace(string(data))
		default:
			_ = part.Close()
			writeError(w, http.StatusBadRequest, "bad_request", "unexpected multipart field")
			return
		}
	}
	if !archiveWritten {
		writeError(w, http.StatusBadRequest, "bad_request", "archive file field is required")
		return
	}
	engagementID := fields["engagement_id"]
	license := fields["license"]
	authNote := fields["authorization_note"]
	if engagementID == "" || license == "" || authNote == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id, license and authorization_note are required")
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, engagementID, "", "") {
		return
	}
	if err := tmp.Close(); err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research upload temp file is unavailable")
		return
	}
	asset, err := rs.Ingest.IngestArchive(r.Context(), research.IngestArchiveRequest{
		EngagementID: engagementID, ArchivePath: tmpName, ArchiveName: archiveName,
		License: license, AuthorizationNote: authNote,
	})
	_ = os.Remove(tmpName)
	if err != nil {
		s.writeResearchError(w, engagementID, "", err)
		return
	}
	if asset == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	s.recordOperatorAuditEvent(r, "research_source_uploaded", map[string]any{
		"source_asset_id": asset.ID, "engagement_id": asset.EngagementID,
		"kind": string(asset.Kind), "artifact_id": asset.ArtifactID,
		"license_set": asset.License != "", "status": string(asset.Status),
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusCreated, s.researchSourceView(*asset))
}

type sourceRepoRequest struct {
	EngagementID      string `json:"engagement_id"`
	Kind              string `json:"kind"`
	RepoURL           string `json:"repo_url"`
	Ref               string `json:"ref,omitempty"`
	License           string `json:"license"`
	AuthorizationNote string `json:"authorization_note"`
}

func (s *Server) postSourceRepo(w http.ResponseWriter, r *http.Request, rs *research.Services) {
	if rs.Ingest == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research ingest service is not configured")
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var req sourceRepoRequest
	if err := decodeResearchJSON(w, r, &req, 64<<10); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.Kind = strings.ToLower(strings.TrimSpace(req.Kind))
	req.RepoURL = strings.TrimSpace(req.RepoURL)
	req.Ref = strings.TrimSpace(req.Ref)
	req.License = strings.TrimSpace(req.License)
	req.AuthorizationNote = strings.TrimSpace(req.AuthorizationNote)
	if req.Kind != string(domain.SourceKindRepo) {
		writeError(w, http.StatusBadRequest, "bad_request", "kind must be repo")
		return
	}
	if req.EngagementID == "" || req.RepoURL == "" || req.License == "" || req.AuthorizationNote == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id, repo_url, license and authorization_note are required")
		return
	}
	if err := rs.Ingest.ValidateRepoRequest(r.Context(), research.RepoRequest{
		EngagementID: req.EngagementID, URL: req.RepoURL, Ref: req.Ref,
		License: req.License, AuthorizationNote: req.AuthorizationNote,
	}); err != nil {
		s.writeResearchError(w, req.EngagementID, "", err)
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, req.EngagementID, "", "") {
		return
	}
	now := s.deps.Now().UTC()
	assetID := uuid.NewString()
	asset := domain.SourceAsset{
		ID: assetID, EngagementID: req.EngagementID, Kind: domain.SourceKindRepo,
		URI: req.RepoURL, License: req.License, AuthorizationNote: req.AuthorizationNote,
		Status: domain.SourceStatusUploaded, MetadataJSON: "{}", CreatedAt: now, UpdatedAt: now,
	}
	if err := rs.Store.CreateSourceAsset(r.Context(), asset); err != nil {
		s.writeResearchError(w, req.EngagementID, "", err)
		return
	}
	payload := engine.ResearchSourceIngestPayload{
		EngagementID: req.EngagementID, SourceAssetID: assetID,
		RepoURL: req.RepoURL, Ref: req.Ref, License: req.License,
	}
	raw, _ := json.Marshal(payload)
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchSourceIngest, raw)
	if err != nil {
		_, _ = rs.Store.DB().ExecContext(context.WithoutCancel(r.Context()), `DELETE FROM source_assets WHERE id=?`, assetID)
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_source_ingest_queued", map[string]any{
		"engagement_id": req.EngagementID, "source_asset_id": assetID, "job_id": jobID, "kind": "repo",
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "source_asset_id": assetID})
}

func (s *Server) listSources(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	engID := strings.TrimSpace(r.URL.Query().Get("engagement_id"))
	if engID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "engagement_id is required")
		return
	}
	assets, err := rs.Store.ListSourceAssetsByEngagement(r.Context(), engID)
	if err != nil {
		s.writeResearchError(w, engID, "", err)
		return
	}
	out := make([]map[string]any, 0, len(assets))
	for _, asset := range assets {
		out = append(out, s.researchSourceView(asset))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) getSource(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	asset, err := rs.Store.GetSourceAsset(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	view := s.researchSourceView(*asset)
	if files, ferr := rs.Store.ListSourceFilesByAsset(r.Context(), id); ferr == nil {
		view["file_count"] = len(files)
	}
	if findings, ferr := rs.Store.ListSourceFindingsByAsset(r.Context(), id); ferr == nil {
		view["finding_count"] = len(findings)
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) postSourceIndex(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	var body struct{}
	if err := decodeResearchJSONAllowEmpty(w, r, &body, 512); err != nil {
		writeDecodeErr(w, err)
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	asset, err := rs.Store.GetSourceAsset(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, asset.EngagementID, "", "") {
		return
	}
	raw, _ := json.Marshal(engine.ResearchSourceIndexPayload{EngagementID: asset.EngagementID, SourceAssetID: asset.ID})
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchSourceIndex, raw)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_source_index_requested", map[string]any{
		"source_asset_id": asset.ID, "engagement_id": asset.EngagementID, "job_id": jobID,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID})
}

// consumeResearchActionApproval evaluates policy and runs the shared step-up
// flow. refPrefix is used to record the single-use consumed_ref.
func (s *Server) consumeResearchActionApproval(ctx context.Context, w http.ResponseWriter, rs *research.Services, req research.ResearchActionRequest, approvalID, approvalHash, refPrefix string) (string, bool) {
	approvals, ok := s.requireResearchApprovals(w, rs)
	if !ok {
		return "", false
	}
	decision, err := approvals.Evaluate(ctx, req.EngagementID, req.ActionClass, req.Risk, "")
	if err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return "", false
	}
	if decision.Decision == policy.DecisionDeny {
		writeError(w, http.StatusForbidden, "policy_denied", "research policy denied the request")
		return "", false
	}
	approvalID = strings.TrimSpace(approvalID)
	approvalHash = strings.TrimSpace(approvalHash)
	if (approvalID == "") != (approvalHash == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "approval_id and approval_hash must be provided together")
		return "", false
	}
	if decision.Decision == policy.DecisionAutoAllow {
		if approvalID != "" || approvalHash != "" {
			writeError(w, http.StatusConflict, "approval_invalid", "approval is not required for this action")
			return "", false
		}
		return "", true
	}
	if approvalID == "" && approvalHash == "" {
		if _, err := approvals.RequireOrConsume(ctx, req, "", "", "operator", ""); err != nil {
			s.writeResearchError(w, req.EngagementID, req.RunID, err)
			return "", false
		}
		writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
		return "", false
	}
	plannedRef := refPrefix + uuid.NewString()
	if _, err := approvals.RequireOrConsume(ctx, req, approvalID, approvalHash, "operator", plannedRef); err != nil {
		s.writeResearchError(w, req.EngagementID, req.RunID, err)
		return "", false
	}
	return plannedRef, true
}

type sourceBuildRequest struct {
	Language     string `json:"language,omitempty"`
	Profile      string `json:"profile"`
	ApprovalID   string `json:"approval_id,omitempty"`
	ApprovalHash string `json:"approval_hash,omitempty"`
}

func (s *Server) postSourceBuild(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Build == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research build service is not configured")
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	asset, err := rs.Store.GetSourceAsset(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	var req sourceBuildRequest
	if err := decodeResearchJSON(w, r, &req, 64<<10); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.Profile = strings.TrimSpace(req.Profile)
	req.Language = strings.ToLower(strings.TrimSpace(req.Language))
	if req.Profile == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "profile is required")
		return
	}
	profiles := rs.Build.Profiles
	if len(profiles) == 0 {
		profiles = research.DefaultBuildProfiles()
	}
	profile, found := profiles[req.Profile]
	if !found {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown build profile")
		return
	}
	if req.Language == "" {
		req.Language = strings.ToLower(strings.TrimSpace(profile.Language))
	}
	if req.Language != strings.ToLower(strings.TrimSpace(profile.Language)) {
		writeError(w, http.StatusBadRequest, "bad_request", "language does not match build profile")
		return
	}
	if !rs.Build.Enabled {
		_ = research.AppendToolUnavailableEvent(r.Context(), rs.Store, asset.EngagementID, "", "source_build", "build_disabled")
		writeError(w, http.StatusConflict, "tool_unavailable", "research source build is disabled")
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, asset.EngagementID, "", "") {
		return
	}
	actionReq := research.SourceBuildApprovalRequest(asset.EngagementID, "", "", asset.ID, req.Language, req.Profile)
	approvalRef, ok := s.consumeResearchActionApproval(r.Context(), w, rs, actionReq, req.ApprovalID, req.ApprovalHash, "research_source_build:")
	if !ok {
		return
	}
	payload := engine.ResearchSourceBuildPayload{
		EngagementID: asset.EngagementID, SourceAssetID: asset.ID,
		Language: req.Language, Profile: req.Profile,
		ApprovalID: strings.TrimSpace(req.ApprovalID), ApprovalHash: strings.TrimSpace(req.ApprovalHash),
		ApprovalRef: approvalRef,
	}
	raw, _ := json.Marshal(payload)
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchSourceBuild, raw)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_source_build_requested", map[string]any{
		"source_asset_id": asset.ID, "engagement_id": asset.EngagementID,
		"job_id": jobID, "profile": req.Profile, "language": req.Language,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID})
}

func (s *Server) listSourceFiles(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetSourceAsset(r.Context(), id); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	files, err := rs.Store.ListSourceFilesByAsset(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": files})
}

func (s *Server) getSourceFileContent(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Query == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research query service is not configured")
		return
	}
	assetID := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetSourceAsset(r.Context(), assetID); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	fileID := strings.TrimSpace(chi.URLParam(r, "fileID"))
	if fileID == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "file_id is required")
		return
	}
	files, err := rs.Store.ListSourceFilesByAsset(r.Context(), assetID)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	var file *domain.SourceFile
	for i := range files {
		if files[i].ID == fileID {
			file = &files[i]
			break
		}
	}
	if file == nil {
		writeError(w, http.StatusNotFound, "not_found", "source file not found")
		return
	}
	content, err := rs.Query.ReadFile(r.Context(), assetID, file.Path, domain.MaxSourceContentBytes)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	if content == nil {
		writeError(w, http.StatusNotFound, "not_found", "source file not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"file_id":   file.ID,
		"path":      file.Path,
		"language":  file.Language,
		"sha256":    file.SHA256,
		"size":      file.Size,
		"trust":     "untrusted",
		"content":   sanitizeResearchPlainText(content.Content),
		"truncated": content.Truncated,
	})
}

func (s *Server) sourceQueryOr503(w http.ResponseWriter, rs *research.Services) (*research.QueryService, bool) {
	if rs.Query == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research query service is not configured")
		return nil, false
	}
	return rs.Query, true
}

func (s *Server) listSourceSymbols(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	q, ok := s.sourceQueryOr503(w, rs)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetSourceAsset(r.Context(), id); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > 100 {
		limit = 100
	}
	syms, err := q.Symbols(r.Context(), id, strings.TrimSpace(r.URL.Query().Get("name")), limit)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": syms})
}

func (s *Server) listSourceEdges(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetSourceAsset(r.Context(), id); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	edges, err := rs.Store.ListSourceEdgesByAsset(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": edges})
}

func (s *Server) listSourceRoutes(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	q, ok := s.sourceQueryOr503(w, rs)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetSourceAsset(r.Context(), id); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	routes, err := q.Routes(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": routes})
}

func (s *Server) listSourceSinks(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetSourceAsset(r.Context(), id); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	sinks, err := rs.Store.ListSourceSinksByAsset(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": sinks})
}

func (s *Server) listSourceDeps(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	q, ok := s.sourceQueryOr503(w, rs)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetSourceAsset(r.Context(), id); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	deps, err := q.Deps(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": deps})
}

func (s *Server) searchSource(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	q, ok := s.sourceQueryOr503(w, rs)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetSourceAsset(r.Context(), id); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	limit := 10
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be a positive integer")
			return
		}
		limit = n
	}
	if limit > 20 {
		limit = 20
	}
	searchQuery := strings.TrimSpace(r.URL.Query().Get("q"))
	if searchQuery == "" || len(searchQuery) > 256 || !utf8.ValidString(searchQuery) {
		writeError(w, http.StatusBadRequest, "bad_request", "q must be a bounded non-empty search query")
		return
	}
	hits, err := q.Search(r.Context(), id, searchQuery, limit)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	if hits == nil {
		hits = []domain.SourceSearchHit{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": hits})
}

type sourceStaticScanRequest struct {
	Analyzer         string `json:"analyzer"`
	CreateHypotheses bool   `json:"create_hypotheses,omitempty"`
	ApprovalID       string `json:"approval_id,omitempty"`
	ApprovalHash     string `json:"approval_hash,omitempty"`
}

func (s *Server) postSourceStaticScan(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Static == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research static service is not configured")
		return
	}
	enq, ok := s.researchEnqueuer(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	asset, err := rs.Store.GetSourceAsset(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	var req sourceStaticScanRequest
	if err := decodeResearchJSON(w, r, &req, 64<<10); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.Analyzer = strings.ToLower(strings.TrimSpace(req.Analyzer))
	switch req.Analyzer {
	case "builtin", "semgrep", "codeql", "all":
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "analyzer must be builtin, semgrep, codeql or all")
		return
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, asset.EngagementID, "", "") {
		return
	}
	actionReq := research.StaticScanApprovalRequest(asset.EngagementID, "", "", asset.ID, req.Analyzer, req.CreateHypotheses)
	approvalRef, ok := s.consumeResearchActionApproval(r.Context(), w, rs, actionReq, req.ApprovalID, req.ApprovalHash, "research_static_scan:")
	if !ok {
		return
	}
	payload := engine.ResearchStaticScanPayload{
		EngagementID: asset.EngagementID, SourceAssetID: asset.ID,
		Analyzer: req.Analyzer, CreateHypotheses: req.CreateHypotheses,
		ApprovalID: strings.TrimSpace(req.ApprovalID), ApprovalHash: strings.TrimSpace(req.ApprovalHash),
		ApprovalRef: approvalRef,
	}
	raw, _ := json.Marshal(payload)
	jobID, err := enq.EnqueueResearchJob(r.Context(), engine.JobKindResearchStaticScan, raw)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research job enqueue failed")
		return
	}
	s.recordOperatorAuditEvent(r, "research_static_scan_requested", map[string]any{
		"source_asset_id": asset.ID, "engagement_id": asset.EngagementID,
		"job_id": jobID, "analyzer": req.Analyzer, "create_hypotheses": req.CreateHypotheses,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID})
}

func (s *Server) listSourceFindings(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if _, err := rs.Store.GetSourceAsset(r.Context(), id); err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	findings, err := rs.Store.ListSourceFindingsByAsset(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	red := s.apiRedactor()
	out := make([]map[string]any, 0, len(findings))
	for _, f := range findings {
		out = append(out, map[string]any{
			"id": f.ID, "source_asset_id": f.SourceAssetID, "finding_id": f.FindingID,
			"file_id": f.FileID, "path": f.Path, "kind": f.Kind, "severity": f.Severity,
			"title": red.RedactString(f.Title), "description": red.RedactString(f.Description),
			"confidence": f.Confidence, "status": string(f.Status),
			"provenance_json": redactJSONRaw(f.ProvenanceJSON, red), "line": f.Line,
			"created_at": f.CreatedAt, "updated_at": f.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

type sourcePatchVariantRequest struct {
	PatchID        string   `json:"patch_id,omitempty"`
	CVEID          string   `json:"cve_id,omitempty"`
	SourceAssetIDs []string `json:"source_asset_ids,omitempty"`
	ApprovalID     string   `json:"approval_id,omitempty"`
	ApprovalHash   string   `json:"approval_hash,omitempty"`
}

func (s *Server) postSourcePatchVariants(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	if rs.Variant == nil {
		writeError(w, http.StatusServiceUnavailable, "service_unavailable", "research variant service is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	asset, err := rs.Store.GetSourceAsset(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	var req sourcePatchVariantRequest
	if err := decodeResearchJSON(w, r, &req, 64<<10); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.PatchID = strings.TrimSpace(req.PatchID)
	req.CVEID = strings.TrimSpace(req.CVEID)
	if (req.PatchID == "") == (req.CVEID == "") {
		writeError(w, http.StatusBadRequest, "bad_request", "exactly one of patch_id or cve_id is required")
		return
	}
	ids := make([]string, 0, len(req.SourceAssetIDs)+1)
	seen := map[string]bool{}
	for _, raw := range req.SourceAssetIDs {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		ids = append(ids, v)
	}
	if len(ids) == 0 {
		ids = []string{asset.ID}
	}
	for _, sourceID := range ids {
		other, gerr := rs.Store.GetSourceAsset(r.Context(), sourceID)
		if gerr != nil {
			if errors.Is(gerr, store.ErrNotFound) {
				writeError(w, http.StatusForbidden, "scope_denied", "source asset is outside engagement scope")
				return
			}
			s.writeResearchError(w, asset.EngagementID, "", gerr)
			return
		}
		if other == nil || other.EngagementID != asset.EngagementID {
			writeError(w, http.StatusForbidden, "scope_denied", "source assets must belong to the same engagement")
			return
		}
	}
	if !s.precheckResearchCapsCtx(r.Context(), w, rs, asset.EngagementID, "", "") {
		return
	}
	actionReq := research.VariantApprovalRequest(asset.EngagementID, "", "", req.PatchID, req.CVEID, ids)
	if _, ok := s.consumeResearchActionApproval(r.Context(), w, rs, actionReq, req.ApprovalID, req.ApprovalHash, "research_patch_variant:"); !ok {
		return
	}
	result, err := rs.Variant.FindVariants(r.Context(), research.VariantRequest{
		EngagementID: asset.EngagementID, PatchID: req.PatchID, CVEID: req.CVEID,
		SourceAssetIDs: ids,
	})
	if err != nil {
		s.writeResearchError(w, asset.EngagementID, "", err)
		return
	}
	hits := 0
	if result != nil {
		hits = len(result.Hits)
	}
	s.recordOperatorAuditEvent(r, "research_patch_variants_requested", map[string]any{
		"source_asset_id": asset.ID, "engagement_id": asset.EngagementID,
		"patch_id": req.PatchID, "cve_id": req.CVEID, "hits": hits,
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusOK, result)
}

type sourceDiffRequest struct {
	FromSourceID string `json:"from_source_id"`
	ToSourceID   string `json:"to_source_id"`
	Path         string `json:"path"`
}

func (s *Server) postSourceDiff(w http.ResponseWriter, r *http.Request) {
	rs, ok := s.requireResearch(w)
	if !ok {
		return
	}
	q, ok := s.sourceQueryOr503(w, rs)
	if !ok {
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	asset, err := rs.Store.GetSourceAsset(r.Context(), id)
	if err != nil {
		s.writeResearchError(w, "", "", err)
		return
	}
	var req sourceDiffRequest
	if err := decodeResearchJSON(w, r, &req, 64<<10); err != nil {
		writeDecodeErr(w, err)
		return
	}
	req.FromSourceID = strings.TrimSpace(req.FromSourceID)
	req.ToSourceID = strings.TrimSpace(req.ToSourceID)
	req.Path = strings.TrimSpace(req.Path)
	if req.FromSourceID == "" || req.ToSourceID == "" || req.Path == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "from_source_id, to_source_id and path are required")
		return
	}
	if err := domain.ValidateSourcePath(req.Path); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid source path")
		return
	}
	for _, sourceID := range []string{req.FromSourceID, req.ToSourceID} {
		other, gerr := rs.Store.GetSourceAsset(r.Context(), sourceID)
		if gerr != nil {
			s.writeResearchError(w, asset.EngagementID, "", gerr)
			return
		}
		if other == nil || other.EngagementID != asset.EngagementID {
			writeError(w, http.StatusForbidden, "scope_denied", "source assets must belong to the same engagement")
			return
		}
	}
	result, err := q.DiffSources(r.Context(), research.DiffRequest{
		FromSourceID: req.FromSourceID, ToSourceID: req.ToSourceID, Path: req.Path,
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "source file not found")
			return
		}
		s.writeResearchError(w, asset.EngagementID, "", err)
		return
	}
	s.recordOperatorAuditEvent(r, "research_source_diffed", map[string]any{
		"source_asset_id": asset.ID, "engagement_id": asset.EngagementID,
		"from_source_id": req.FromSourceID, "to_source_id": req.ToSourceID,
		"path_len": len(req.Path),
	}, s.deps.Now().UTC())
	writeJSON(w, http.StatusOK, result)
}
