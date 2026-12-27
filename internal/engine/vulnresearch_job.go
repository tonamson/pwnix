package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"pwnix/internal/vulnresearch"
)

// JobKindVulnResearch is the queue job kind for M12 L5 autonomous
// vulnerability research operations (start/run/resume/stop/status).
const JobKindVulnResearch = "apt_vulnresearch"

const maxVulnResearchJobPayloadBytes = 512 << 10

// VulnResearchRunner is the engine boundary for the L5 vulnerability research
// service. Production wires *vulnresearch.Service; nil fails jobs closed.
type VulnResearchRunner interface {
	Start(ctx context.Context, req vulnresearch.Request) (vulnresearch.State, error)
	Run(ctx context.Context, runID string) (vulnresearch.State, error)
	Stop(ctx context.Context, runID string) (vulnresearch.State, error)
	Status(ctx context.Context, runID string) (vulnresearch.State, error)
}

// VulnResearchJobPayload is the strict bounded queue payload for
// apt_vulnresearch jobs.
type VulnResearchJobPayload struct {
	Operation string          `json:"operation"`
	Request   json.RawMessage `json:"request,omitempty"`
	VulnRunID string          `json:"vuln_run_id,omitempty"`
}

func decodeVulnResearchJobPayload(raw []byte) (VulnResearchJobPayload, error) {
	var p VulnResearchJobPayload
	if len(bytes.TrimSpace(raw)) == 0 || len(raw) > maxVulnResearchJobPayloadBytes {
		return p, errors.New("engine: apt_vulnresearch payload required and bounded")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("engine: decode apt_vulnresearch payload: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return p, errors.New("engine: apt_vulnresearch payload has trailing content")
	}
	p.Operation = strings.ToLower(strings.TrimSpace(p.Operation))
	p.VulnRunID = strings.TrimSpace(p.VulnRunID)
	if err := validateVulnResearchJobPayload(&p); err != nil {
		return p, err
	}
	return p, nil
}

func decodeVulnResearchRequest(raw json.RawMessage) (vulnresearch.Request, error) {
	var req vulnresearch.Request
	if len(bytes.TrimSpace(raw)) == 0 || len(raw) > maxVulnResearchJobPayloadBytes {
		return req, errors.New("engine: apt_vulnresearch request required and bounded")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, fmt.Errorf("engine: decode apt_vulnresearch request: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return req, errors.New("engine: apt_vulnresearch request has trailing content")
	}
	req.Normalize()
	if err := req.Validate(); err != nil {
		return req, err
	}
	return req, nil
}

func validateVulnResearchJobPayload(p *VulnResearchJobPayload) error {
	if p == nil {
		return errors.New("engine: apt_vulnresearch payload is nil")
	}
	switch p.Operation {
	case "start":
		if len(p.Request) == 0 {
			return errors.New("engine: apt_vulnresearch start requires request")
		}
		if _, err := decodeVulnResearchRequest(p.Request); err != nil {
			return err
		}
		if p.VulnRunID != "" {
			return errors.New("engine: apt_vulnresearch start request carries run_id")
		}
	case "run", "resume", "stop", "status":
		if p.VulnRunID == "" {
			return errors.New("engine: apt_vulnresearch operation requires vuln_run_id")
		}
		if len(p.Request) > 0 {
			return errors.New("engine: apt_vulnresearch request only allowed on start")
		}
	default:
		return fmt.Errorf("engine: apt_vulnresearch unsupported operation %q", p.Operation)
	}
	return nil
}

// EnqueueVulnResearch validates and enqueues one apt_vulnresearch job.
func (e *Engine) EnqueueVulnResearch(ctx context.Context, payload VulnResearchJobPayload) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	p := payload
	p.Operation = strings.ToLower(strings.TrimSpace(p.Operation))
	p.VulnRunID = strings.TrimSpace(p.VulnRunID)
	if err := validateVulnResearchJobPayload(&p); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("engine: encode apt_vulnresearch payload: %w", err)
	}
	id, err := e.Queue.Enqueue(ctx, JobKindVulnResearch, raw, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue apt_vulnresearch job: %w", err)
	}
	return id, nil
}

// ExecuteVulnResearchJob executes one strict apt_vulnresearch payload.
func (e *Engine) ExecuteVulnResearchJob(ctx context.Context, payload VulnResearchJobPayload) (vulnresearch.State, error) {
	if e == nil {
		return vulnresearch.State{}, errors.New("engine: engine is not configured")
	}
	if e.VulnResearch == nil {
		return vulnresearch.State{}, errors.New("engine: vulnerability research runner is not configured")
	}
	p := payload
	p.Operation = strings.ToLower(strings.TrimSpace(p.Operation))
	p.VulnRunID = strings.TrimSpace(p.VulnRunID)
	if err := validateVulnResearchJobPayload(&p); err != nil {
		return vulnresearch.State{}, err
	}
	switch p.Operation {
	case "start":
		req, err := decodeVulnResearchRequest(p.Request)
		if err != nil {
			return vulnresearch.State{}, err
		}
		state, err := e.VulnResearch.Start(ctx, req)
		if err != nil {
			return state, err
		}
		return e.VulnResearch.Run(ctx, state.RunID)
	case "run", "resume":
		return e.VulnResearch.Run(ctx, p.VulnRunID)
	case "stop":
		return e.VulnResearch.Stop(ctx, p.VulnRunID)
	case "status":
		return e.VulnResearch.Status(ctx, p.VulnRunID)
	default:
		return vulnresearch.State{}, fmt.Errorf("engine: apt_vulnresearch unsupported operation %q", p.Operation)
	}
}
