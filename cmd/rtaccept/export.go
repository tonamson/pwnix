package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type datasetManifest struct {
	SchemaVersion string         `json:"schema_version"`
	Kind          string         `json:"kind"`
	RowCount      int            `json:"row_count"`
	SHA256        string         `json:"sha256"`
	Splits        map[string]int `json:"splits"`
}

// validateDatasetFile parses one exported JSONL.gz dataset, validates row
// schema per format, manifest hash/count/splits, and the ATEC target-evidence
// boundary.
func validateDatasetFile(gzPath, manifestPath, format string, includeTarget bool, operatorSentinel, targetSentinel string) (datasetManifest, int, error) {
	var m datasetManifest
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return m, 0, errors.New("manifest missing")
	}
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		return m, 0, errors.New("manifest JSON invalid")
	}
	if m.SchemaVersion != "v1" || m.Kind != format {
		return m, 0, errors.New("manifest schema_version/kind mismatch")
	}
	if len(m.SHA256) != 64 {
		return m, 0, errors.New("manifest sha256 invalid")
	}
	if m.Splits == nil {
		return m, 0, errors.New("manifest splits missing")
	}
	sumSplits := 0
	for _, n := range m.Splits {
		if n < 0 {
			return m, 0, errors.New("manifest split negative")
		}
		sumSplits += n
	}
	if sumSplits != m.RowCount {
		return m, 0, errors.New("manifest splits do not sum to row_count")
	}
	gzBytes, err := os.ReadFile(gzPath)
	if err != nil {
		return m, 0, errors.New("dataset file missing")
	}
	sum := sha256.Sum256(gzBytes)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), m.SHA256) {
		return m, 0, errors.New("dataset sha256 mismatch")
	}
	zr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return m, 0, errors.New("dataset gzip invalid")
	}
	defer zr.Close()
	reader := bufio.NewReaderSize(io.LimitReader(zr, 64<<20), 64*1024)
	rows, targetMatches, operatorLeak := 0, 0, false
	for {
		line, rerr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var obj map[string]any
			if err := json.Unmarshal(trimmed, &obj); err != nil {
				return m, 0, errors.New("dataset row JSON invalid")
			}
			if err := validateDatasetRow(format, obj); err != nil {
				return m, rows, err
			}
			rows++
			text := string(trimmed)
			if operatorSentinel != "" && strings.Contains(text, operatorSentinel) {
				operatorLeak = true
			}
			if targetSentinel != "" && strings.Contains(text, targetSentinel) {
				targetMatches++
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			return m, 0, errors.New("dataset read failed")
		}
	}
	if rows != m.RowCount {
		return m, rows, fmt.Errorf("row_count mismatch rows=%d manifest=%d", rows, m.RowCount)
	}
	if operatorLeak {
		return m, rows, errors.New("operator sentinel leaked into dataset")
	}
	if includeTarget {
		if targetSentinel != "" && targetMatches == 0 {
			return m, rows, errors.New("target evidence sentinel missing from include-target-evidence dataset")
		}
	} else if targetSentinel != "" && targetMatches > 0 {
		return m, rows, errors.New("target evidence sentinel leaked into default dataset")
	}
	return m, rows, nil
}

func validateDatasetRow(format string, obj map[string]any) error {
	_, hasID := obj["id"].(string)
	if !hasID {
		return errors.New("dataset row missing id")
	}
	switch format {
	case "sft":
		if _, ok := obj["messages"].([]any); !ok {
			return errors.New("sft row missing messages array")
		}
		if _, ok := obj["reward"].(float64); !ok {
			return errors.New("sft row missing reward")
		}
	case "dpo":
		for _, k := range []string{"prompt_messages", "chosen", "rejected"} {
			if _, ok := obj[k].([]any); !ok {
				return fmt.Errorf("dpo row missing %s array", k)
			}
		}
	case "rl":
		if _, ok := obj["task"].(map[string]any); !ok {
			return errors.New("rl row missing task object")
		}
		if _, ok := obj["reward_spec"].(map[string]any); !ok {
			return errors.New("rl row missing reward_spec object")
		}
	case "raw":
		if _, ok := obj["trajectory"].(map[string]any); !ok {
			return errors.New("raw row missing trajectory object")
		}
		if _, ok := obj["steps"].([]any); !ok {
			return errors.New("raw row missing steps array")
		}
	default:
		return errors.New("unknown dataset format")
	}
	return nil
}

// checkExportTargetEvidenceBoundary is the unit-testable ATEC boundary
// assertion over one default and one include-target-evidence export.
func checkExportTargetEvidenceBoundary(defaultGz, defaultManifest, includeGz, includeManifest, format, operatorSentinel, targetSentinel string) error {
	if _, _, err := validateDatasetFile(defaultGz, defaultManifest, format, false, operatorSentinel, targetSentinel); err != nil {
		return fmt.Errorf("default export: %w", err)
	}
	if _, _, err := validateDatasetFile(includeGz, includeManifest, format, true, operatorSentinel, targetSentinel); err != nil {
		return fmt.Errorf("include-target-evidence export: %w", err)
	}
	return nil
}

func rtexportBin() string {
	if v := strings.TrimSpace(os.Getenv("PWNIX_RTEXPORT_BIN")); v != "" {
		return v
	}
	return "rtexport"
}

func setEnv(env []string, key, value string) []string {
	prefix := key + "="
	for i, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

// CheckDatasets runs rtexport for sft/dpo/rl/raw in default and
// include-target-evidence modes, validates manifests/schemas/hashes and the
// ATEC boundary, and checks dataset_exports persistence.
func (r *Runner) CheckDatasets(ctx context.Context, eng EngagementEvidence) Check {
	c := Check{Name: "datasets"}
	if r == nil {
		c.Status = CheckFail
		c.Detail = "runner is not configured"
		return c
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(eng.EngagementID) == "" {
		var err error
		eng, err = r.resolveEngagement(ctx, eng)
		if err != nil {
			c.Status = CheckFail
			c.Detail = err.Error()
			return c
		}
	}
	osent, tsent := operatorSentinel(), targetSentinel()
	if tsent == "" || osent == "" {
		c.Status = CheckSkip
		c.Detail = "sentinel_unavailable: PWNIX_OWASP_TARGET_SENTINEL and PWNIX_OWASP_OPERATOR_SENTINEL are required to verify the ATEC dataset boundary"
		if r.RequireLive {
			c.Status = CheckFail
		}
		return c
	}
	if _, err := exec.LookPath(rtexportBin()); err != nil {
		c.Status = CheckSkip
		c.Detail = "rtexport_unavailable: rtexport binary not found"
		if r.RequireLive {
			c.Status = CheckFail
		}
		return c
	}
	data, err := r.openData(ctx)
	if err != nil {
		c.Status = CheckSkip
		c.Detail = "datasets_unavailable: " + err.Error()
		if r.RequireLive {
			c.Status = CheckFail
		}
		return c
	}
	defer data.Close()
	baseDir := strings.TrimSpace(r.OutDir)
	if baseDir == "" {
		baseDir = os.TempDir()
	}
	outDir := filepath.Join(baseDir, "datasets-acceptance")
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		c.Status = CheckFail
		c.Detail = "cannot create dataset output directory"
		return c
	}
	formats := []string{"sft", "dpo", "rl", "raw"}
	checked := 0
	for _, format := range formats {
		incBase := filepath.Join(outDir, "include-"+format)
		defBase := filepath.Join(outDir, "eng-default-"+format)
		if err := r.runRtexportEngagement(ctx, defBase, format, eng.EngagementID, false); err != nil {
			c.Status = CheckFail
			c.Detail = err.Error()
			return c
		}
		if err := r.runRtexportEngagement(ctx, incBase, format, eng.EngagementID, true); err != nil {
			c.Status = CheckFail
			c.Detail = err.Error()
			return c
		}
		defManifest, defRows, err := validateDatasetFile(defBase+".jsonl.gz", defBase+".manifest.json", format, false, osent, tsent)
		if err != nil {
			c.Status = CheckFail
			c.Detail = fmt.Sprintf("dataset %s default validation failed: %v", format, err)
			return c
		}
		incManifest, incRows, err := validateDatasetFile(incBase+".jsonl.gz", incBase+".manifest.json", format, true, osent, tsent)
		if err != nil {
			c.Status = CheckFail
			c.Detail = fmt.Sprintf("dataset %s include-target validation failed: %v", format, err)
			return c
		}
		if err := checkExportTargetEvidenceBoundary(defBase+".jsonl.gz", defBase+".manifest.json", incBase+".jsonl.gz", incBase+".manifest.json", format, osent, tsent); err != nil {
			c.Status = CheckFail
			c.Detail = fmt.Sprintf("ATEC boundary failed for %s: %v", format, err)
			return c
		}
		if defRows == 0 || incRows == 0 || defManifest.RowCount == 0 || incManifest.RowCount == 0 {
			c.Status = CheckSkip
			c.Detail = fmt.Sprintf("dataset_format_empty: %s exported row_count=0 (manifest explicit, not passing)", format)
			if r.RequireLive {
				c.Status = CheckFail
			}
			return c
		}
		checked++
	}
	exports, err := data.Store.ListDatasetExports(ctx)
	if err != nil {
		c.Status = CheckFail
		c.Detail = "dataset_exports query failed"
		return c
	}
	if len(exports) == 0 {
		c.Status = CheckFail
		c.Detail = "dataset_exports table has no rows after exports"
		return c
	}
	c.Status = CheckPass
	c.Detail = fmt.Sprintf("formats=%d default+include exports validated (schemas/manifests/hashes/splits); ATEC target boundary verified; operator sentinel absent; dataset_exports=%d", checked, len(exports))
	return c
}

func (r *Runner) runRtexportEngagement(ctx context.Context, outBase, format, engagementID string, includeTarget bool) error {
	args := []string{"-format", format, "-out", outBase, "-engagement", engagementID, "-split", "all"}
	if includeTarget {
		args = append(args, "-include-target-evidence")
	}
	cmd := exec.CommandContext(ctx, rtexportBin(), args...)
	env := append([]string{}, os.Environ()...)
	env = setEnv(env, "PWNIX_DATA_DIR", r.DataDir)
	if os.Getenv("PWNIX_MASTER_KEY_PATH") == "" {
		env = setEnv(env, "PWNIX_MASTER_KEY_PATH", filepath.Join(r.DataDir, "master.key"))
	}
	if os.Getenv("PWNIX_TRAJECTORY_BLOB_DIR") == "" {
		env = setEnv(env, "PWNIX_TRAJECTORY_BLOB_DIR", filepath.Join(r.DataDir, "blobs"))
	}
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("rtexport %s failed: %v", format, err)
	}
	return nil
}
