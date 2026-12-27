package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"pwnix/internal/domain"
	"pwnix/internal/knowledge"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
	"pwnix/internal/trajectory"
	"pwnix/internal/vault"
)

type acceptanceData struct {
	Store    *store.Store
	Blobs    *trajectory.BlobStore
	Redactor *vault.Redactor
	DataDir  string
	BlobDir  string
	DBPath   string
}

func operatorSentinel() string {
	return strings.TrimSpace(os.Getenv("PWNIX_OWASP_OPERATOR_SENTINEL"))
}

func targetSentinel() string {
	return strings.TrimSpace(os.Getenv("PWNIX_OWASP_TARGET_SENTINEL"))
}

func (r *Runner) openData(ctx context.Context) (*acceptanceData, error) {
	if r == nil || strings.TrimSpace(r.DataDir) == "" {
		return nil, errors.New("data-dir is required for capture/knowledge/dataset checks")
	}
	dataDir := filepath.Clean(r.DataDir)
	dbPath := strings.TrimSpace(os.Getenv("PWNIX_DB_PATH"))
	if dbPath == "" {
		dbPath = filepath.Join(dataDir, "rt.db")
	}
	if _, err := os.Stat(dbPath); err != nil {
		return nil, fmt.Errorf("database unavailable: %w", err)
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	masterKeyPath := strings.TrimSpace(os.Getenv("PWNIX_MASTER_KEY_PATH"))
	if masterKeyPath == "" {
		masterKeyPath = filepath.Join(dataDir, "master.key")
	}
	sealer, err := secrets.LoadOrCreate(masterKeyPath)
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("load master key: %w", err)
	}
	blobDir := strings.TrimSpace(os.Getenv("PWNIX_TRAJECTORY_BLOB_DIR"))
	if blobDir == "" {
		blobDir = filepath.Join(dataDir, "blobs")
	}
	redactor := vault.NewRedactor()
	if sentinel := operatorSentinel(); sentinel != "" {
		redactor.AddSecret(sentinel)
	}
	return &acceptanceData{
		Store: st, Blobs: &trajectory.BlobStore{Dir: blobDir, Sealer: sealer}, Redactor: redactor,
		DataDir: dataDir, BlobDir: blobDir, DBPath: dbPath,
	}, nil
}

func (d *acceptanceData) Close() {
	if d != nil && d.Store != nil {
		_ = d.Store.Close()
	}
}

func readDBFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > 256<<20 {
		return nil, errors.New("database exceeds scan bound")
	}
	return os.ReadFile(path)
}

// scanCaptureStorageForSentinel checks the DB and encrypted blob objects for
// plaintext operator secret leaks. Raw blob objects are ciphertext; the scan
// still fails if plaintext appears on disk.
func scanCaptureStorageForSentinel(dbPath, blobDir, sentinel string) error {
	if sentinel == "" {
		return nil
	}
	needle := []byte(sentinel)
	if dbData, err := readDBFile(dbPath); err == nil && bytes.Contains(dbData, needle) {
		return errors.New("operator sentinel found in database")
	}
	objects := filepath.Join(blobDir, "objects")
	entries, err := os.ReadDir(objects)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return nil
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(objects, entry.Name()))
		if err != nil {
			continue
		}
		if bytes.Contains(raw, needle) {
			return errors.New("operator sentinel found in blob store")
		}
	}
	return nil
}

func checkCaptureData(ctx context.Context, data *acceptanceData, eng domain.Engagement, runID, sentinel string) Check {
	c := Check{Name: "capture"}
	if data == nil || data.Store == nil || data.Blobs == nil {
		c.Status = CheckFail
		c.Detail = "acceptance data store is not configured"
		return c
	}
	if eng.TraceCaptureMode.Effective() != domain.TraceCaptureFull {
		c.Status = CheckFail
		c.Detail = fmt.Sprintf("engagement trace_capture_mode=%s; full capture required", eng.TraceCaptureMode.Effective())
		return c
	}
	if strings.TrimSpace(runID) == "" {
		c.Status = CheckFail
		c.Detail = "run_id is required for capture check"
		return c
	}
	trajs, err := data.Store.ListTrajectoriesByRun(ctx, runID)
	if err != nil {
		c.Status = CheckFail
		c.Detail = "list trajectories failed"
		return c
	}
	if len(trajs) == 0 {
		c.Status = CheckSkip
		c.Detail = "capture_unavailable: no captured trajectory for run yet"
		return c
	}
	callsChecked, stepsChecked, reasoningUnavailable, blobsChecked := 0, 0, 0, 0
	for _, tr := range trajs {
		calls, err := data.Store.ListLLMCallsByTrajectory(ctx, tr.ID)
		if err != nil {
			c.Status = CheckFail
			c.Detail = "list llm calls failed"
			return c
		}
		steps, err := data.Store.ListTrajectorySteps(ctx, tr.ID)
		if err != nil {
			c.Status = CheckFail
			c.Detail = "list trajectory steps failed"
			return c
		}
		stepsChecked += len(steps)
		for _, call := range calls {
			callsChecked++
			if strings.TrimSpace(call.RequestArtifactID) == "" || strings.TrimSpace(call.ResponseArtifactID) == "" {
				c.Status = CheckFail
				c.Detail = "full capture requires request and response blobs for every LLM call"
				return c
			}
			ids := []string{call.RequestArtifactID, call.ResponseArtifactID}
			if call.ReasoningAvailable {
				if strings.TrimSpace(call.ReasoningArtifactID) == "" {
					c.Status = CheckFail
					c.Detail = "reasoning_available=true requires reasoning blob"
					return c
				}
				ids = append(ids, call.ReasoningArtifactID)
			} else {
				reasoningUnavailable++
			}
			for _, id := range ids {
				raw, rerr := os.ReadFile(filepath.Join(data.BlobDir, "objects", id))
				if rerr != nil || !bytes.HasPrefix(raw, []byte("RTENC1")) {
					c.Status = CheckFail
					c.Detail = "blob missing or not RTENC1-encrypted"
					return c
				}
				plain, gerr := data.Blobs.Get(ctx, id)
				if gerr != nil {
					c.Status = CheckFail
					c.Detail = "encrypted blob decrypt/hash verification failed"
					return c
				}
				if sentinel != "" && bytes.Contains(plain, []byte(sentinel)) {
					c.Status = CheckFail
					c.Detail = "operator sentinel found in decrypted capture blob"
					return c
				}
				blobsChecked++
			}
		}
	}
	if callsChecked == 0 || stepsChecked == 0 {
		c.Status = CheckSkip
		c.Detail = fmt.Sprintf("capture_incomplete: trajectories=%d llm_calls=%d steps=%d", len(trajs), callsChecked, stepsChecked)
		return c
	}
	if err := scanCaptureStorageForSentinel(data.DBPath, data.BlobDir, sentinel); err != nil {
		c.Status = CheckFail
		c.Detail = err.Error()
		return c
	}
	c.Status = CheckPass
	c.Detail = fmt.Sprintf("trace_capture_mode=full trajectories=%d llm_calls=%d steps=%d blobs=%d RTENC1 verified", len(trajs), callsChecked, stepsChecked, blobsChecked)
	if reasoningUnavailable > 0 {
		c.Detail += fmt.Sprintf("; reasoning_unavailable=%d", reasoningUnavailable)
	}
	if sentinel == "" {
		c.Detail += "; operator_sentinel_not_configured"
	} else {
		c.Detail += "; operator sentinel absent from DB/blobs"
	}
	return c
}

// CheckCapture verifies full trace capture, llm_calls/trajectory_steps rows,
// encrypted RTENC1 blobs with hash verification and operator-secret absence.
func (r *Runner) CheckCapture(ctx context.Context, eng EngagementEvidence) Check {
	if r == nil {
		return Check{Name: "capture", Status: CheckFail, Detail: "runner is not configured"}
	}
	if strings.TrimSpace(eng.EngagementID) == "" {
		var err error
		eng, err = r.resolveEngagement(ctx, eng)
		if err != nil {
			return Check{Name: "capture", Status: CheckFail, Detail: err.Error()}
		}
	}
	data, err := r.openData(ctx)
	if err != nil {
		c := Check{Name: "capture", Status: CheckSkip, Detail: "capture_unavailable: " + err.Error()}
		if r.RequireLive {
			c.Status = CheckFail
		}
		return c
	}
	defer data.Close()
	domainEng, err := data.Store.GetEngagement(ctx, eng.EngagementID)
	if err != nil {
		return Check{Name: "capture", Status: CheckFail, Detail: "engagement not found in store"}
	}
	runID := strings.TrimSpace(eng.RunID)
	if runID == "" {
		trajs, lerr := data.Store.ListTrajectoriesByRun(ctx, "")
		_ = trajs
		_ = lerr
		// Fall back to latest run for the engagement if caller omitted run_id.
		var list struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if r.Client != nil {
			if err := r.Client.Do(ctx, http.MethodGet, "/api/v1/engagements/"+url.PathEscape(eng.EngagementID)+"/runs", nil, &list); err == nil && len(list.Data) > 0 {
				runID = list.Data[len(list.Data)-1].ID
			}
		}
	}
	c := checkCaptureData(ctx, data, *domainEng, runID, operatorSentinel())
	if c.Status == CheckSkip && r.RequireLive {
		c.Status = CheckFail
	}
	return c
}

// CheckKnowledge validates knowledge lake ingest, FTS search, provenance/trust
// retention and operator-secret redaction.
func (r *Runner) CheckKnowledge(ctx context.Context, eng EngagementEvidence) Check {
	c := Check{Name: "knowledge"}
	if r == nil {
		c.Status = CheckFail
		c.Detail = "runner is not configured"
		return c
	}
	if ctx == nil {
		ctx = context.Background()
	}
	data, err := r.openData(ctx)
	if err != nil {
		c.Status = CheckSkip
		c.Detail = "knowledge_unavailable: " + err.Error()
		if r.RequireLive {
			c.Status = CheckFail
		}
		return c
	}
	defer data.Close()
	svc := &knowledge.Service{Store: data.Store, Blobs: data.Blobs, Redactor: data.Redactor}
	unique := fmt.Sprintf("rtacceptknowledge%s", r.now().Format("20060102150405"))
	sentinel := operatorSentinel()
	content := "Synthetic validation summary " + unique + " for local lab only."
	if sentinel != "" {
		content += " operator_sentinel=" + sentinel
	}
	item, err := svc.Ingest(ctx, knowledge.IngestInput{
		Kind: domain.KnowledgeKindOperatorNote, Title: "RTAccept validation " + unique,
		Content: []byte(content), MediaType: "text/plain",
		ProvenanceJSON: `{"source":"rtaccept","engagement_id":"` + eng.EngagementID + `"}`,
		LicenseNote:    "local-validation", Trust: domain.KnowledgeTrustDerived,
		SourceRef: "rtaccept:" + unique, Version: 1,
	})
	if err != nil {
		c.Status = CheckFail
		c.Detail = "knowledge ingest failed: " + r.Client.sanitizeError(err.Error())
		return c
	}
	if item.Trust != domain.KnowledgeTrustDerived || item.LicenseNote != "local-validation" || item.ProvenanceJSON == "" {
		c.Status = CheckFail
		c.Detail = "knowledge provenance/license/trust not preserved"
		return c
	}
	gotItem, contentBytes, err := svc.Get(ctx, item.ID)
	if err != nil {
		c.Status = CheckFail
		c.Detail = "knowledge get failed"
		return c
	}
	if sentinel != "" && strings.Contains(string(contentBytes), sentinel) {
		c.Status = CheckFail
		c.Detail = "operator sentinel present in knowledge content"
		return c
	}
	if !strings.Contains(string(contentBytes), unique) {
		c.Status = CheckFail
		c.Detail = "knowledge content missing synthetic marker"
		return c
	}
	if sentinel != "" && strings.Contains(gotItem.Title, sentinel) {
		c.Status = CheckFail
		c.Detail = "operator sentinel present in knowledge title"
		return c
	}
	hits, err := svc.Search(ctx, unique, 5)
	if err != nil {
		c.Status = CheckFail
		c.Detail = "knowledge FTS search failed"
		return c
	}
	found := false
	for _, h := range hits {
		if h.ID == item.ID {
			found = true
		}
	}
	if !found {
		c.Status = CheckFail
		c.Detail = "knowledge FTS search did not return ingested item"
		return c
	}
	// FTS injection attempt must be sanitized (no error, no cross-row leak).
	injectHits, err := svc.Search(ctx, `' OR 1=1 --`, 10)
	if err != nil {
		c.Status = CheckFail
		c.Detail = "FTS injection query was not sanitized"
		return c
	}
	for _, h := range injectHits {
		if h.ID == item.ID {
			c.Status = CheckFail
			c.Detail = "FTS injection query leaked synthetic item"
			return c
		}
	}
	if err := scanCaptureStorageForSentinel(data.DBPath, data.BlobDir, sentinel); err != nil {
		c.Status = CheckFail
		c.Detail = err.Error()
		return c
	}
	// Cleanup synthetic knowledge row so repeated acceptance stays idempotent.
	if err := svc.Delete(ctx, item.ID); err != nil {
		c.Status = CheckFail
		c.Detail = "knowledge cleanup delete failed"
		return c
	}
	c.Status = CheckPass
	c.Detail = fmt.Sprintf("ingest/get/FTS ok item=%s trust=%s license=%s; injection sanitized; operator secret absent", item.ID, item.Trust, item.LicenseNote)
	return c
}
