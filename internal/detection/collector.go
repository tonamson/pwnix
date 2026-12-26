package detection

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/artifacts"
	"pwnix/internal/assignedtarget"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

// Source allowlist for bounded telemetry collection.
var allowedTelemetrySources = map[string]bool{
	"winlog": true, "syslog": true, "http": true, "dns": true,
	"smb": true, "c2": true, "harness": true,
}

// SessionService is the U1 session lookup boundary used by the collector.
type SessionService interface {
	GetSession(ctx context.Context, id string) (*domain.Session, error)
}

// WinRMExport exports bounded Windows event telemetry through the U3 WinRM
// helper (fixed Get-WinEvent command; never arbitrary shell).
type WinRMExport interface {
	ExportEvents(ctx context.Context) ([]byte, error)
}

// OASTInteractions returns bounded OAST interaction telemetry JSONL.
type OASTInteractions interface {
	Interactions(ctx context.Context, engagementID string) ([]byte, error)
}

// ServiceLogs returns bounded service/harness log telemetry JSONL for one
// source (http/dns/smb/c2/syslog).
type ServiceLogs interface {
	Logs(ctx context.Context, engagementID, source string) ([]byte, error)
}

// CollectRequest is one bounded telemetry collection request.
type CollectRequest struct {
	EngagementID string
	RunID        string
	TargetID     string
	Sources      []string
	MaxBytes     int64
}

// Collector collects bounded redacted telemetry from the assigned target and
// harness-controlled sources. It never starts a SIEM container and never reads
// a host file.
type Collector struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Sessions  SessionService
	Targets   *assignedtarget.Resolver
	WinRM     WinRMExport
	OAST      OASTInteractions
	Services  ServiceLogs
	Now       func() time.Time
}

func (c *Collector) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

// Collect gathers telemetry for the requested allowlisted sources into one
// bounded redacted batch. Missing/unavailable source providers fail closed.
func (c *Collector) Collect(ctx context.Context, req CollectRequest) (Batch, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || c.Store == nil {
		return Batch{}, errors.New("detection: collector store is not configured")
	}
	req.EngagementID = strings.TrimSpace(req.EngagementID)
	req.RunID = strings.TrimSpace(req.RunID)
	req.TargetID = strings.TrimSpace(req.TargetID)
	if req.EngagementID == "" || req.RunID == "" {
		return Batch{}, errors.New("detection: engagement_id and run_id are required")
	}
	if len(req.Sources) == 0 || len(req.Sources) > 7 {
		return Batch{}, errors.New("detection: sources must contain between 1 and 7 entries")
	}
	limit := req.MaxBytes
	if limit <= 0 {
		limit = DefaultTelemetryMaxBytes
	}
	if limit > MaxTelemetryMaxBytes {
		limit = MaxTelemetryMaxBytes
	}
	if req.TargetID != "" && c.Targets != nil {
		resolved, err := c.Targets.Resolve(ctx, req.EngagementID, req.TargetID)
		if err != nil {
			return Batch{}, err
		}
		if resolved.Target.ID == "" {
			return Batch{}, assignedtarget.ErrTargetNotFound
		}
	}
	seen := map[string]bool{}
	sources := make([]string, 0, len(req.Sources))
	for _, raw := range req.Sources {
		src := strings.ToLower(strings.TrimSpace(raw))
		if !allowedTelemetrySources[src] {
			return Batch{}, fmt.Errorf("detection: unsupported telemetry source %q", raw)
		}
		if seen[src] {
			return Batch{}, fmt.Errorf("detection: duplicate telemetry source %q", src)
		}
		seen[src] = true
		sources = append(sources, src)
	}
	out := Batch{}
	for _, src := range sources {
		remaining := limit - out.Bytes
		if remaining <= 0 {
			out.Truncated = true
			break
		}
		var (
			batch Batch
			err   error
		)
		switch src {
		case "harness":
			batch, err = c.collectHarness(ctx, req, remaining)
		case "winlog":
			if c.WinRM == nil {
				return Batch{}, errors.New("detection: winlog export provider is unavailable")
			}
			var data []byte
			if data, err = c.WinRM.ExportEvents(ctx); err == nil {
				batch, err = ParseTelemetryJSONL(src, data, remaining)
			}
		case "http", "dns", "smb", "c2", "syslog":
			if c.Services == nil {
				if c.OAST != nil && (src == "http" || src == "dns" || src == "c2") {
					var data []byte
					if data, err = c.OAST.Interactions(ctx, req.EngagementID); err == nil {
						batch, err = ParseTelemetryJSONL(src, data, remaining)
					}
				} else {
					return Batch{}, fmt.Errorf("detection: %s telemetry provider is unavailable", src)
				}
			} else {
				var data []byte
				if data, err = c.Services.Logs(ctx, req.EngagementID, src); err == nil {
					batch, err = ParseTelemetryJSONL(src, data, remaining)
				}
			}
		}
		if err != nil {
			return Batch{}, fmt.Errorf("detection: collect %s telemetry: %w", src, err)
		}
		out.Events = append(out.Events, batch.Events...)
		out.Bytes += batch.Bytes
		out.Sources = append(out.Sources, src)
		if batch.Truncated {
			out.Truncated = true
		}
	}
	return out, nil
}

func (c *Collector) collectHarness(ctx context.Context, req CollectRequest, maxBytes int64) (Batch, error) {
	events, err := c.Store.ListEvents(ctx, &req.RunID, 0, 1000)
	if err != nil {
		return Batch{}, err
	}
	lines := make([]byte, 0)
	batch := Batch{Sources: []string{"harness"}}
	for _, ev := range events {
		fields := map[string]string{
			"kind": ev.Kind, "actor_type": ev.ActorType, "actor_id": ev.ActorID,
			"payload_json": ev.PayloadJSON,
		}
		if ev.NodeID != "" {
			fields["node_id"] = ev.NodeID
		}
		raw, err := json.Marshal(telemetryLine{
			Channel: ev.Kind, EventID: strconv.FormatInt(ev.Seq, 10),
			Timestamp: ev.Ts.UTC().Format(time.RFC3339Nano), Fields: fields,
		})
		if err != nil {
			continue
		}
		if batch.Bytes+int64(len(raw)) > maxBytes || len(batch.Events) >= MaxTelemetryEvents {
			batch.Truncated = true
			break
		}
		lines = append(lines, raw...)
		lines = append(lines, '\n')
		evt := redactEvent(Event{
			Source: "harness", Channel: ev.Kind, EventID: strconv.FormatInt(ev.Seq, 10),
			Timestamp: ev.Ts, Fields: fields,
		})
		batch.Events = append(batch.Events, evt)
		batch.Bytes += int64(len(raw))
	}
	return batch, nil
}

func redactEvent(ev Event) Event {
	ev.Raw = redactValue(ev.Raw)
	fields := make(map[string]string, len(ev.Fields))
	for k, v := range ev.Fields {
		fields[k] = redactValue(v)
	}
	ev.Fields = fields
	return ev
}
