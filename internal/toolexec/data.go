package toolexec

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"rtresearch/internal/toolcatalog"
)

const maxStagedDatasetsPerRun = 2

// DataStager stages bounded curated dataset bytes for /work/data/<id>.
type DataStager interface {
	StageDataset(ctx context.Context, id string) ([]byte, error)
}

// CollectFilesFunc computes the allowlisted /work/out/... collection paths
// for one manifest invocation. Pack tasks register per-tool resolvers so the
// executor can request collection without manifest schema changes.
type CollectFilesFunc func(manifest toolcatalog.Manifest, argsObj map[string]any) ([]string, error)

var (
	collectFilesMu       sync.RWMutex
	collectFilesRegistry = map[string]CollectFilesFunc{}
)

// RegisterCollectFiles registers a collect-paths resolver for tool. Duplicate,
// empty, or nil registrations are rejected fail-closed.
func RegisterCollectFiles(tool string, fn CollectFilesFunc) error {
	if strings.TrimSpace(tool) == "" || tool != strings.TrimSpace(tool) {
		return fmt.Errorf("toolexec: collect files tool name is required")
	}
	if fn == nil {
		return fmt.Errorf("toolexec: collect files resolver for %q is nil", tool)
	}
	collectFilesMu.Lock()
	defer collectFilesMu.Unlock()
	if _, exists := collectFilesRegistry[tool]; exists {
		return fmt.Errorf("toolexec: duplicate collect files resolver %q", tool)
	}
	collectFilesRegistry[tool] = fn
	return nil
}

func lookupCollectFiles(tool string) (CollectFilesFunc, bool) {
	collectFilesMu.RLock()
	defer collectFilesMu.RUnlock()
	fn, ok := collectFilesRegistry[tool]
	return fn, ok
}

func (e *Executor) stageDataInputs(ctx context.Context, manifest toolcatalog.Manifest, argsObj map[string]any) (map[string][]byte, []string, error) {
	if len(manifest.DataInputs) == 0 {
		return nil, nil, nil
	}
	if e.DataStager == nil {
		return nil, nil, fmt.Errorf("toolexec: data stager is not configured for tool %s", manifest.Name)
	}
	readOnly := make(map[string][]byte)
	var stagedIDs []string
	seen := make(map[string]bool)
	for _, field := range manifest.DataInputs {
		id := field
		if _, direct := toolcatalog.GetDataSet(field); !direct {
			raw, ok := argsObj[field]
			id, ok = raw.(string)
			if !ok || strings.TrimSpace(id) == "" {
				return nil, nil, fmt.Errorf("toolexec: data input %q must be a dataset ID string", field)
			}
		}
		id, err := toolcatalog.ValidateDatasetID(id)
		if err != nil {
			return nil, nil, fmt.Errorf("toolexec: invalid data input %q: %w", field, err)
		}
		if seen[id] {
			continue
		}
		if len(stagedIDs) >= maxStagedDatasetsPerRun {
			return nil, nil, fmt.Errorf("toolexec: too many datasets staged (max %d)", maxStagedDatasetsPerRun)
		}
		ds, ok := toolcatalog.GetDataSet(id)
		if !ok {
			return nil, nil, fmt.Errorf("toolexec: unknown dataset %q", id)
		}
		data, err := e.DataStager.StageDataset(ctx, id)
		if err != nil {
			return nil, nil, fmt.Errorf("toolexec: stage dataset %q: %w", id, err)
		}
		if int64(len(data)) > ds.MaxBytes {
			return nil, nil, fmt.Errorf("toolexec: dataset %q exceeds max_bytes %d", id, ds.MaxBytes)
		}
		readOnly["/work/data/"+id] = append([]byte(nil), data...)
		stagedIDs = append(stagedIDs, id)
		seen[id] = true
	}
	return readOnly, stagedIDs, nil
}
