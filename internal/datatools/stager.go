package datatools

import (
	"context"
	"errors"
	"fmt"

	"rtresearch/internal/toolcatalog"
	"rtresearch/internal/toolexec"
)

// DataFileReader reads one allowlisted curated dataset by ID. It is satisfied
// by *sandbox.Manager (production) and by fixture providers in tests.
type DataFileReader interface {
	ReadDataFile(ctx context.Context, datasetID string) ([]byte, error)
}

// Stager adapts a curated-data reader to the executor DataStager contract
// (Task 5 toolexec.DataStager). It validates the dataset allowlist and bounds
// before returning bytes for read-only staging under /work/data/<id>.
type Stager struct {
	Reader DataFileReader
}

var _ toolexec.DataStager = Stager{}

// StageDataset implements toolexec.DataStager.
func (s Stager) StageDataset(ctx context.Context, id string) ([]byte, error) {
	datasetID, err := toolcatalog.ValidateDatasetID(id)
	if err != nil {
		return nil, fmt.Errorf("datatools: stage dataset: %w", err)
	}
	ds, ok := toolcatalog.GetDataSet(datasetID)
	if !ok {
		return nil, fmt.Errorf("datatools: unknown dataset %q", id)
	}
	if s.Reader == nil {
		return nil, errors.New("datatools: data file reader is not configured")
	}
	data, err := s.Reader.ReadDataFile(ctx, datasetID)
	if err != nil {
		return nil, fmt.Errorf("datatools: read dataset %q: %w", datasetID, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("datatools: dataset %q is empty", datasetID)
	}
	if int64(len(data)) > ds.MaxBytes {
		return nil, fmt.Errorf("datatools: dataset %q exceeds max_bytes %d", datasetID, ds.MaxBytes)
	}
	return append([]byte(nil), data...), nil
}
