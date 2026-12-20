package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/store"
)

const (
	v4DefaultAppArtifactMaxBytes int64 = int64(2) << 30
	v4MultipartOverheadBytes     int64 = 1 << 20
	v4APIStoreTimeLayout               = "2006-01-02T15:04:05.000000000Z"
)

func (s *Server) restoreAppArtifactIdentity(ctx context.Context, original domain.AppArtifact) error {
	_, err := s.deps.Store.DB().ExecContext(ctx,
		`UPDATE app_artifacts SET package_id=?, bundle_id=?, version=?, updated_at=? WHERE id=?`,
		original.PackageID, original.BundleID, original.Version,
		original.UpdatedAt.UTC().Format(v4APIStoreTimeLayout), original.ID)
	return err
}

// updateAppArtifactIdentity fills optional package/bundle/version identity on
// a validated app artifact row when the upload or authorization supplies it.
// Existing different values fail closed as app_artifact_invalid.
func (s *Server) updateAppArtifactIdentity(ctx context.Context, app domain.AppArtifact, packageID, bundleID, version string) (domain.AppArtifact, error) {
	red := s.v4Redactor()
	packageID = strings.TrimSpace(red.RedactString(strings.TrimSpace(packageID)))
	bundleID = strings.TrimSpace(red.RedactString(strings.TrimSpace(bundleID)))
	version = strings.TrimSpace(red.RedactString(strings.TrimSpace(version)))
	if packageID == "" && bundleID == "" && version == "" {
		return app, nil
	}
	next := app
	assign := func(current *string, incoming string) error {
		if incoming == "" {
			return nil
		}
		if *current != "" && *current != incoming {
			return platform.NewError(platform.CodeAppArtifactInvalid, "app artifact identity does not match")
		}
		*current = incoming
		return nil
	}
	if err := assign(&next.PackageID, packageID); err != nil {
		return app, err
	}
	if err := assign(&next.BundleID, bundleID); err != nil {
		return app, err
	}
	if err := assign(&next.Version, version); err != nil {
		return app, err
	}
	next.UpdatedAt = s.v4Now()
	if err := next.Validate(); err != nil {
		return app, platform.Wrap(platform.CodeAppArtifactInvalid, err, "app artifact identity is invalid")
	}
	if _, err := s.deps.Store.DB().ExecContext(ctx,
		`UPDATE app_artifacts SET package_id=?, bundle_id=?, version=?, updated_at=? WHERE id=?`,
		next.PackageID, next.BundleID, next.Version,
		next.UpdatedAt.UTC().Format(v4APIStoreTimeLayout), next.ID); err != nil {
		return app, err
	}
	return next, nil
}

func singleMultipartValue(values map[string][]string, key string) (string, error) {
	items := values[key]
	if len(items) == 0 {
		return "", nil
	}
	if len(items) > 1 {
		return "", errors.New("duplicate multipart field: " + key)
	}
	return items[0], nil
}

func (s *Server) appArtifactView(a domain.AppArtifact) map[string]any {
	r := s.v4Redactor()
	metadataRaw := redactJSONRaw(a.MetadataJSON, r)
	var metadata any
	if err := json.Unmarshal([]byte(metadataRaw), &metadata); err != nil {
		metadata = map[string]any{}
	}
	return map[string]any{
		"id":            a.ID,
		"engagement_id": a.EngagementID,
		"artifact_id":   a.ArtifactID,
		"kind":          r.RedactString(a.Kind),
		"target_kind":   string(a.TargetKind),
		"filename":      r.RedactString(a.Filename),
		"sha256":        a.SHA256,
		"size_bytes":    a.SizeBytes,
		"package_id":    r.RedactString(a.PackageID),
		"bundle_id":     r.RedactString(a.BundleID),
		"version":       r.RedactString(a.Version),
		"trust":         a.Trust,
		"status":        string(a.Status),
		"metadata_json": metadataRaw,
		"metadata":      metadata,
		"provenance": map[string]any{
			"artifact_id": a.ArtifactID,
			"sha256":      a.SHA256,
			"size_bytes":  a.SizeBytes,
			"trust":       a.Trust,
			"source":      "upload",
		},
		"created_at": a.CreatedAt,
		"updated_at": a.UpdatedAt,
	}
}

// postAppArtifact accepts a multipart owner app artifact upload (max 2 GiB by
// default), hashes and type-detects it in platformapp.ArtifactService, stores
// the bytes as an untrusted artifact and never executes them.
func (s *Server) postAppArtifact(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil || s.deps.PlatformArtifacts == nil || s.deps.Artifacts == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "app artifact service is not configured")
		return
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "multipart/form-data") {
		writeV4Code(w, http.StatusUnsupportedMediaType, platform.CodeAppArtifactUnsupported)
		return
	}
	svc := s.deps.PlatformArtifacts
	maxBytes := svc.MaxBytes
	if maxBytes <= 0 {
		maxBytes = v4DefaultAppArtifactMaxBytes
	}
	maxBody := maxBytes
	if maxBody <= (1<<63-1)-v4MultipartOverheadBytes {
		maxBody += v4MultipartOverheadBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) || strings.Contains(strings.ToLower(err.Error()), "request body too large") {
			writeV4Code(w, http.StatusRequestEntityTooLarge, platform.CodeAppArtifactTooLarge)
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", "invalid multipart upload")
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	form := r.MultipartForm
	if form == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid multipart upload")
		return
	}
	allowedValues := map[string]bool{
		"engagement_id": true, "target_kind": true, "authorization_note": true,
		"package_id": true, "bundle_id": true, "version": true,
	}
	for key := range form.Value {
		if !allowedValues[key] {
			writeError(w, http.StatusBadRequest, "bad_request", "unexpected multipart field")
			return
		}
	}
	for key, files := range form.File {
		if key != "file" && key != "artifact" {
			writeError(w, http.StatusBadRequest, "bad_request", "unexpected multipart file field")
			return
		}
		if len(files) != 1 {
			writeError(w, http.StatusBadRequest, "bad_request", "exactly one artifact file is required")
			return
		}
	}
	engagementID, err := singleMultipartValue(form.Value, "engagement_id")
	if err != nil || strings.TrimSpace(engagementID) == "" || strings.TrimSpace(engagementID) != engagementID {
		writeV4Code(w, http.StatusBadRequest, platform.CodeAppArtifactInvalid)
		return
	}
	targetKind, err := singleMultipartValue(form.Value, "target_kind")
	if err != nil || strings.TrimSpace(targetKind) == "" || strings.TrimSpace(targetKind) != targetKind {
		writeV4Code(w, http.StatusBadRequest, platform.CodeAppArtifactInvalid)
		return
	}
	authorizationNote, err := singleMultipartValue(form.Value, "authorization_note")
	if err != nil || strings.TrimSpace(authorizationNote) == "" {
		writeV4Code(w, http.StatusBadRequest, platform.CodeAppArtifactInvalid)
		return
	}
	if _, err := s.deps.Store.GetEngagement(r.Context(), engagementID); err != nil {
		writeV4Err(w, err, "engagement not found")
		return
	}
	fileHeaders := form.File["file"]
	if len(fileHeaders) == 0 {
		fileHeaders = form.File["artifact"]
	}
	if len(fileHeaders) != 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "exactly one artifact file is required")
		return
	}
	f, err := fileHeaders[0].Open()
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "artifact file could not be read")
		return
	}
	defer f.Close()
	packageID, err := singleMultipartValue(form.Value, "package_id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "package_id is invalid")
		return
	}
	bundleID, err := singleMultipartValue(form.Value, "bundle_id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "bundle_id is invalid")
		return
	}
	version, err := singleMultipartValue(form.Value, "version")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "version is invalid")
		return
	}
	red := s.v4Redactor()
	app, err := svc.Ingest(r.Context(), engagementID,
		red.RedactString(fileHeaders[0].Filename), targetKind, f,
		red.RedactString(authorizationNote))
	if err == nil {
		app, err = s.updateAppArtifactIdentity(r.Context(), app, packageID, bundleID, version)
	}
	if err != nil {
		code := platform.Code(err)
		if code == platform.CodeAppArtifactInvalid && strings.Contains(strings.ToLower(err.Error()), "not a supported") {
			code = platform.CodeAppArtifactUnsupported
		}
		if code == platform.CodeUnsupportedTargetKind {
			code = platform.CodeAppArtifactUnsupported
		}
		if code != "" {
			if code == platform.CodeAppArtifactTooLarge {
				writeV4Code(w, http.StatusRequestEntityTooLarge, code)
				return
			}
			if code == platform.CodeAppArtifactUnsupported {
				writeV4Code(w, http.StatusUnsupportedMediaType, code)
				return
			}
			writeV4Err(w, platform.NewError(code, ""), "app artifact not found")
			return
		}
		writeV4Err(w, err, "app artifact not found")
		return
	}
	s.recordOperatorAuditEvent(r, "app_artifact_uploaded", map[string]any{
		"app_artifact_id": app.ID,
		"engagement_id":   app.EngagementID,
		"artifact_id":     app.ArtifactID,
		"kind":            app.Kind,
		"target_kind":     string(app.TargetKind),
		"size_bytes":      app.SizeBytes,
		"sha256":          app.SHA256,
		"status":          string(app.Status),
	}, s.v4Now())
	w.Header().Set("Location", "/api/v1/app-artifacts/"+app.ID)
	writeJSON(w, http.StatusCreated, s.appArtifactView(app))
}

func (s *Server) getAppArtifact(w http.ResponseWriter, r *http.Request) {
	if s.deps.Store == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "store is not configured")
		return
	}
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	app, err := s.deps.Store.GetAppArtifact(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "app artifact not found")
		return
	}
	if err != nil {
		writeV4Err(w, err, "app artifact not found")
		return
	}
	writeJSON(w, http.StatusOK, s.appArtifactView(*app))
}
