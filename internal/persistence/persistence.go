// Package persistence builds and manages cross-platform persistent agent
// definitions (systemd, cron, init, Windows scheduled task/service/WMI/registry,
// launchd). It never executes host commands directly: all commands/files are
// injected as bounded data to a fixed-allowlist Executor.
package persistence

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"pwnix/internal/attack"
	"pwnix/internal/domain"
	"pwnix/internal/store"
)

var (
	ErrInvalidSpec  = errors.New("persistence: invalid spec")
	ErrInvalidPlan  = errors.New("persistence: invalid plan")
	ErrHostCommand  = errors.New("persistence: command not in fixed allowlist")
	ErrVerifyFailed = errors.New("persistence: verification failed")
)

const (
	PhaseInstall = "install"
	PhaseVerify  = "verify"
	PhaseRemove  = "remove"

	maxSpecJSONBytes = 16 << 10
)

type Method string

const (
	MethodSystemdUser        Method = "linux_systemd_user"
	MethodSystemdSystem      Method = "linux_systemd_system"
	MethodCronUser           Method = "linux_cron_user"
	MethodCronSystem         Method = "linux_cron_system"
	MethodInitScript         Method = "linux_init_script"
	MethodWindowsScheduled   Method = "windows_scheduled_task"
	MethodWindowsService     Method = "windows_service"
	MethodWindowsWMI         Method = "windows_wmi_subscription"
	MethodWindowsRegistryRun Method = "windows_registry_run"
	MethodWindowsRegistrySvc Method = "windows_registry_service"
	MethodLaunchdAgent       Method = "darwin_launchd_agent"
	MethodLaunchdDaemon      Method = "darwin_launchd_daemon"
)

// FileOp is a bounded file write/delete rendered by the target Executor.
type FileOp struct {
	Path    string `json:"path"`
	Content string `json:"content,omitempty"`
	Mode    int    `json:"mode,omitempty"`
	Remove  bool   `json:"remove,omitempty"`
}

// Step is one bounded install/verify/remove action. Files are written (or
// removed) before Argv is executed when both are present.
type Step struct {
	Phase       string   `json:"phase"`
	Description string   `json:"description,omitempty"`
	Argv        []string `json:"argv,omitempty"`
	Files       []FileOp `json:"files,omitempty"`
}

// Plan is the deterministic persistence definition for one Spec.
type Plan struct {
	Spec  Spec   `json:"spec"`
	Steps []Step `json:"steps"`
}

type Result struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

type Command struct {
	SessionID string
	Step      Step
}

// Executor is the fixed target/executor boundary. Implementations must only
// execute validated persistence steps; tests inject an in-memory fake and no
// production code in this package invokes a host shell.
type Executor interface {
	Execute(ctx context.Context, cmd Command) (Result, error)
}

// Target identifies the assigned session/target receiving the persistence.
type Target struct {
	ID          string `json:"id"`
	Platform    string `json:"platform"`
	SessionID   string `json:"session_id"`
	Address     string `json:"address"`
	ScopeTarget string `json:"scope_target,omitempty"`
	Port        int    `json:"port,omitempty"`
}

func (t Target) Validate() error {
	if !validID(t.ID) || !validID(t.SessionID) || !validPlatform(t.Platform) {
		return fmt.Errorf("%w: target id/session/platform is invalid", ErrInvalidSpec)
	}
	if strings.TrimSpace(t.Address) == "" || len(t.Address) > 512 || strings.ContainsAny(t.Address, "\x00\r\n") {
		return fmt.Errorf("%w: target address is invalid", ErrInvalidSpec)
	}
	if t.ScopeTarget != "" && (len(t.ScopeTarget) > 512 || strings.ContainsAny(t.ScopeTarget, "\x00\r\n")) {
		return fmt.Errorf("%w: target scope_target is invalid", ErrInvalidSpec)
	}
	if t.Port < 0 || t.Port > 65535 {
		return fmt.Errorf("%w: target port is invalid", ErrInvalidSpec)
	}
	return nil
}

// Spec is the non-secret persistence definition. It references a sealed config
// file path only and never accepts secret fields/values.
type Spec struct {
	ID              string `json:"id"`
	EngagementID    string `json:"engagement_id"`
	RunID           string `json:"run_id,omitempty"`
	ImplantID       string `json:"implant_id,omitempty"`
	TargetID        string `json:"target_id"`
	Platform        string `json:"platform"`
	Method          Method `json:"method"`
	Name            string `json:"name"`
	IntervalSeconds int    `json:"interval_seconds"`
	TTLSeconds      int    `json:"ttl_seconds,omitempty"`
	SelfHeal        bool   `json:"self_heal,omitempty"`
	ConfigRef       string `json:"config_ref"`
	ConfigSHA256    string `json:"config_sha256,omitempty"`
}

var (
	validIDRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	nameRE      = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)
	sha256RE    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	linuxPathRE = regexp.MustCompile(`^/(?:var/lib|etc)/pwnix-agent/[A-Za-z0-9._/-]+\.sealed$`)
	winPathRE   = regexp.MustCompile(`^C:[\\/]ProgramData[\\/]PwnixAgent[\\/][A-Za-z0-9._\\/-]+\.sealed$`)
)

func validID(v string) bool { return validIDRE.MatchString(v) }

func validPlatform(v string) bool {
	return v == "linux" || v == "windows" || v == "darwin"
}

func containsSecretMarker(v string) bool {
	lower := strings.ToLower(v)
	for _, marker := range []string{"password=", "token=", "secret=", "begin private key", "private key", "\x00"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func validateConfigRef(platform, ref string) error {
	if ref == "" || len(ref) > 512 || strings.ContainsAny(ref, " \t\r\n;&|`$<>\"") || strings.Contains(ref, "..") {
		return fmt.Errorf("%w: config_ref must be a bounded sealed file path", ErrInvalidSpec)
	}
	if containsSecretMarker(ref) {
		return fmt.Errorf("%w: config_ref contains secret-like content", ErrInvalidSpec)
	}
	switch platform {
	case "linux", "darwin":
		if !linuxPathRE.MatchString(ref) {
			return fmt.Errorf("%w: config_ref must be under /var/lib/pwnix-agent/ or /etc/pwnix-agent/ and end .sealed", ErrInvalidSpec)
		}
	case "windows":
		normalized := strings.ReplaceAll(ref, "/", "\\")
		if !winPathRE.MatchString(normalized) || strings.Contains(normalized, "..") {
			return fmt.Errorf("%w: config_ref must be under C:\\ProgramData\\PwnixAgent\\ and end .sealed", ErrInvalidSpec)
		}
	}
	return nil
}

func (s Spec) Validate() error {
	for _, id := range []string{s.ID, s.EngagementID, s.TargetID} {
		if !validID(id) {
			return fmt.Errorf("%w: id is invalid", ErrInvalidSpec)
		}
	}
	for _, id := range []string{s.RunID, s.ImplantID} {
		if id != "" && !validID(id) {
			return fmt.Errorf("%w: optional id is invalid", ErrInvalidSpec)
		}
	}
	if !validPlatform(s.Platform) {
		return fmt.Errorf("%w: unsupported platform %q", ErrInvalidSpec, s.Platform)
	}
	info, ok := MethodInfoFor(s.Method)
	if !ok || info.Platform != s.Platform {
		return fmt.Errorf("%w: method %q is not valid for platform %q", ErrInvalidSpec, s.Method, s.Platform)
	}
	if !nameRE.MatchString(s.Name) {
		return fmt.Errorf("%w: name must be lowercase a-z0-9- (3..32 chars)", ErrInvalidSpec)
	}
	if s.IntervalSeconds < 5 || s.IntervalSeconds > 86400 {
		return fmt.Errorf("%w: interval_seconds must be in [5,86400]", ErrInvalidSpec)
	}
	if s.TTLSeconds != 0 && (s.TTLSeconds < 60 || s.TTLSeconds > 30*86400) {
		return fmt.Errorf("%w: ttl_seconds must be 0 or in [60,2592000]", ErrInvalidSpec)
	}
	if err := validateConfigRef(s.Platform, s.ConfigRef); err != nil {
		return err
	}
	if s.ConfigSHA256 != "" && !sha256RE.MatchString(s.ConfigSHA256) {
		return fmt.Errorf("%w: config_sha256 must be 64 lowercase hex", ErrInvalidSpec)
	}
	return nil
}

// DecodeSpec strictly decodes a bounded non-secret persistence spec. Unknown
// fields (including token/password/secret) fail closed.
func DecodeSpec(raw []byte) (Spec, error) {
	var spec Spec
	if len(raw) == 0 || len(raw) > maxSpecJSONBytes {
		return spec, fmt.Errorf("%w: spec JSON empty or exceeds bound", ErrInvalidSpec)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return spec, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return spec, fmt.Errorf("%w: trailing JSON data", ErrInvalidSpec)
	}
	if err := spec.Validate(); err != nil {
		return spec, err
	}
	return spec, nil
}

// Service installs/verifies/removes persistence definitions through the
// injected Executor and persists durable records/events.
type Service struct {
	Executor Executor
	Store    *store.Store
	Recorder *attack.Recorder
	Clock    func() time.Time
}

func NewService(exec Executor, st *store.Store, recorder *attack.Recorder, now func() time.Time) (*Service, error) {
	if exec == nil || st == nil {
		return nil, fmt.Errorf("%w: executor and store are required", ErrInvalidSpec)
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Service{Executor: exec, Store: st, Recorder: recorder, Clock: now}, nil
}

func (s *Service) now() time.Time {
	if s != nil && s.Clock != nil {
		return s.Clock().UTC()
	}
	return time.Now().UTC()
}

func newRecordID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "pers_" + hex.EncodeToString(buf), nil
}

func planRef(spec Spec) string {
	return "m12-persistence:" + string(spec.Method) + ":" + spec.Name
}

func (s *Service) runPhase(ctx context.Context, target Target, steps []Step, phase string, wantPhase string) (bool, error) {
	ran := false
	for _, step := range steps {
		if step.Phase != wantPhase {
			continue
		}
		if err := validateStep(step); err != nil {
			return false, err
		}
		ran = true
		res, err := s.Executor.Execute(ctx, Command{SessionID: target.SessionID, Step: step})
		if err != nil {
			return false, err
		}
		if res.ExitCode != 0 {
			return false, nil
		}
	}
	if !ran {
		return false, fmt.Errorf("%w: plan missing %s step", ErrInvalidPlan, wantPhase)
	}
	return true, nil
}

func (s *Service) appendEvent(ctx context.Context, spec Spec, target Target, kind string, extra map[string]any) error {
	payload := map[string]any{
		"method": string(spec.Method), "name": spec.Name, "platform": spec.Platform,
		"target_id": target.ID, "implant_id": spec.ImplantID, "self_heal": spec.SelfHeal,
	}
	for k, v := range extra {
		payload[k] = v
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var runID *string
	if strings.TrimSpace(spec.RunID) != "" {
		rid := spec.RunID
		runID = &rid
	}
	_, err = s.Store.AppendEvent(ctx, domain.Event{
		RunID: runID, Ts: s.now(), Kind: kind, ActorType: "operator", ActorID: "m12-persistence",
		NodeID: target.ID, PayloadJSON: string(raw),
	})
	return err
}

func techniqueForMethod(m Method) string {
	switch m {
	case MethodSystemdUser, MethodSystemdSystem, MethodInitScript, MethodWindowsService:
		return "T1543.002"
	case MethodCronUser, MethodCronSystem:
		return "T1053.003"
	case MethodWindowsScheduled:
		return "T1053.005"
	case MethodWindowsWMI:
		return "T1053.005"
	case MethodWindowsRegistryRun, MethodWindowsRegistrySvc:
		return "T1547.001"
	case MethodLaunchdAgent, MethodLaunchdDaemon:
		return "T1543.001"
	default:
		return "T1053.005"
	}
}

// Install applies the persistence definition, verifies it, registers the
// mandatory cleanup action when a Recorder is configured, and persists a
// durable verified record. Re-installing an active plan is idempotent.
func (s *Service) Install(ctx context.Context, spec Spec, target Target) (domain.APTPersistenceRecord, error) {
	var zero domain.APTPersistenceRecord
	if s == nil || s.Executor == nil || s.Store == nil {
		return zero, fmt.Errorf("%w: service is not configured", ErrInvalidSpec)
	}
	if err := spec.Validate(); err != nil {
		return zero, err
	}
	if err := target.Validate(); err != nil {
		return zero, err
	}
	if spec.Platform != target.Platform || spec.TargetID != target.ID {
		return zero, fmt.Errorf("%w: spec/target platform or target mismatch", ErrInvalidSpec)
	}
	plan, err := BuildPlan(spec)
	if err != nil {
		return zero, err
	}
	ok, err := s.runPhase(ctx, target, plan.Steps, PhaseInstall, PhaseInstall)
	if err != nil {
		_ = s.appendEvent(ctx, spec, target, "m12_persistence_install_failed", map[string]any{"error": "install_executor_error"})
		return zero, err
	}
	if !ok {
		_ = s.appendEvent(ctx, spec, target, "m12_persistence_install_failed", map[string]any{"error": "install_exit_nonzero"})
		rec, e := s.upsertRecord(ctx, spec, target, "failed", s.now(), time.Time{})
		if e == nil {
			return rec, fmt.Errorf("%w: install step failed", ErrVerifyFailed)
		}
		return zero, fmt.Errorf("%w: install step failed", ErrVerifyFailed)
	}
	verified, err := s.runPhase(ctx, target, plan.Steps, PhaseVerify, PhaseVerify)
	if err != nil || !verified {
		rec, e := s.upsertRecord(ctx, spec, target, "failed", s.now(), time.Time{})
		_ = s.appendEvent(ctx, spec, target, "m12_persistence_verify_failed", map[string]any{"error": "verify_failed"})
		if e != nil {
			return zero, e
		}
		if err != nil {
			return rec, err
		}
		return rec, ErrVerifyFailed
	}
	now := s.now()
	if s.Recorder != nil {
		rollbackArgv := plan.RollbackArgv()
		scopeTarget := target.ScopeTarget
		if scopeTarget == "" {
			scopeTarget = target.Address
		}
		cleanupID, rerr := s.Recorder.RecordM12Persistence(ctx, attack.M12PersistenceInput{
			EngagementID: spec.EngagementID, RunID: spec.RunID, NodeID: target.ID,
			TechniqueID: techniqueForMethod(spec.Method), Target: target.Address,
			ScopeTarget: scopeTarget, TargetPort: target.Port,
			Description:       "M12 persistent agent module " + string(spec.Method) + "/" + spec.Name,
			DetectionGuidance: "Monitor persistence definitions for " + spec.Name,
			ArtifactID:        planRef(spec), SessionID: target.SessionID,
			RollbackArgv: rollbackArgv, VerifyType: "exit_zero",
		})
		if rerr != nil {
			// Persistence is not registered as verified without mandatory cleanup.
			_, _ = s.upsertRecord(ctx, spec, target, "failed", now, time.Time{})
			return zero, rerr
		}
		rec, uerr := s.upsertRecord(ctx, spec, target, "verified", now, time.Time{})
		if uerr != nil {
			return zero, uerr
		}
		_ = s.appendEvent(ctx, spec, target, "m12_persistence_installed", map[string]any{
			"record_id": rec.ID, "cleanup_action_id": cleanupID,
		})
		return rec, nil
	}
	rec, err := s.upsertRecord(ctx, spec, target, "verified", now, time.Time{})
	if err != nil {
		return zero, err
	}
	_ = s.appendEvent(ctx, spec, target, "m12_persistence_installed", map[string]any{"record_id": rec.ID})
	return rec, nil
}

func (s *Service) upsertRecord(ctx context.Context, spec Spec, target Target, status string, installedAt, removedAt time.Time) (domain.APTPersistenceRecord, error) {
	var zero domain.APTPersistenceRecord
	existing, err := s.Store.ListAPTPersistenceRecordsByEngagement(ctx, spec.EngagementID)
	if err != nil {
		return zero, err
	}
	ref := planRef(spec)
	for _, row := range existing {
		if row.ArtifactID == ref && row.Status != "removed" {
			if err := s.Store.UpdateAPTPersistenceStatus(ctx, row.ID, status, installedAt, removedAt); err != nil {
				return zero, err
			}
			updated, err := s.Store.GetAPTPersistenceRecord(ctx, row.ID)
			if err != nil {
				return zero, err
			}
			return *updated, nil
		}
	}
	id, err := newRecordID()
	if err != nil {
		return zero, err
	}
	now := s.now()
	row := domain.APTPersistenceRecord{
		ID: id, EngagementID: spec.EngagementID, ImplantID: spec.ImplantID,
		TargetID: target.ID, Technique: techniqueForMethod(spec.Method), ArtifactID: ref,
		Status: status, InstalledAt: installedAt, RemovedAt: removedAt, CreatedAt: now, UpdatedAt: now,
	}
	if err := s.Store.CreateAPTPersistenceRecord(ctx, row); err != nil {
		return zero, err
	}
	loaded, err := s.Store.GetAPTPersistenceRecord(ctx, id)
	if err != nil {
		return zero, err
	}
	return *loaded, nil
}

// Verify executes the fixed verify phase and reports whether the persistence
// definition is still present/active.
func (s *Service) Verify(ctx context.Context, spec Spec, target Target) (bool, error) {
	if s == nil || s.Executor == nil {
		return false, fmt.Errorf("%w: service is not configured", ErrInvalidSpec)
	}
	if err := spec.Validate(); err != nil {
		return false, err
	}
	if err := target.Validate(); err != nil {
		return false, err
	}
	if spec.Platform != target.Platform || spec.TargetID != target.ID {
		return false, fmt.Errorf("%w: spec/target mismatch", ErrInvalidSpec)
	}
	plan, err := BuildPlan(spec)
	if err != nil {
		return false, err
	}
	ok, err := s.runPhase(ctx, target, plan.Steps, PhaseVerify, PhaseVerify)
	if err != nil {
		return false, err
	}
	return ok, nil
}

// Remove applies the idempotent fixed remove phase and marks the durable record
// removed. Authored destructive host commands do not exist in any plan.
func (s *Service) Remove(ctx context.Context, spec Spec, target Target, recordID string) error {
	if s == nil || s.Executor == nil || s.Store == nil {
		return fmt.Errorf("%w: service is not configured", ErrInvalidSpec)
	}
	if err := spec.Validate(); err != nil {
		return err
	}
	if err := target.Validate(); err != nil {
		return err
	}
	if spec.Platform != target.Platform || spec.TargetID != target.ID {
		return fmt.Errorf("%w: spec/target mismatch", ErrInvalidSpec)
	}
	if _, err := s.Store.GetAPTPersistenceRecord(ctx, recordID); err != nil {
		return err
	}
	plan, err := BuildPlan(spec)
	if err != nil {
		return err
	}
	ok, err := s.runPhase(ctx, target, plan.Steps, PhaseRemove, PhaseRemove)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: remove step failed", ErrVerifyFailed)
	}
	now := s.now()
	if err := s.Store.UpdateAPTPersistenceStatus(ctx, recordID, "removed", time.Time{}, now); err != nil {
		return err
	}
	return s.appendEvent(ctx, spec, target, "m12_persistence_removed", map[string]any{"record_id": recordID})
}
