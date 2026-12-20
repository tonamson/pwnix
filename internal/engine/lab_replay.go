package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"pwnix/internal/agents"
	"pwnix/internal/artifacts"
	"pwnix/internal/campaign"
	"pwnix/internal/domain"
	"pwnix/internal/platform"
	"pwnix/internal/runtime"
	"pwnix/internal/store"
	"pwnix/internal/vault"
)

// RuntimeProvider is the runtime provider abstraction consumed by the lab
// replay engine. It is an alias of runtime.RuntimeProvider so every existing
// dind/QEMU/cloud provider and test fake satisfies it.
type RuntimeProvider = runtime.RuntimeProvider

// Explicit fail-closed lab capability/job errors. Error() strings always
// contain these stable codes.
const (
	LabErrorRuntimeUnavailable           = "lab_runtime_unavailable"
	LabErrorVictimBrowserUnavailable     = "lab_victim_browser_unavailable"
	LabErrorVictimInteractionUnavailable = "lab_victim_interaction_unavailable"
	LabErrorVictimInteractionMissing     = "lab_victim_interaction_missing"
	LabErrorSeedCredentialUnavailable    = "lab_seed_credential_unavailable"
)

var (
	// ErrLabRuntimeUnavailable reports a missing/unconfigured runtime provider,
	// unavailable allowlisted lab image, missing required capability (verified
	// internal network or source upload) or failed runtime lifecycle operation.
	ErrLabRuntimeUnavailable = errors.New(LabErrorRuntimeUnavailable)
	// ErrLabVictimBrowserUnavailable reports that a lab requiring victim
	// browser automation has no verified victim-browser capability.
	ErrLabVictimBrowserUnavailable = errors.New(LabErrorVictimBrowserUnavailable)
	// ErrLabVictimInteractionUnavailable reports that no callback listener /
	// interaction source is available for the replay.
	ErrLabVictimInteractionUnavailable = errors.New(LabErrorVictimInteractionUnavailable)
	// ErrLabVictimInteractionMissing reports that replay observed no actual
	// victim interaction callback; no trigger is fabricated.
	ErrLabVictimInteractionMissing = errors.New(LabErrorVictimInteractionMissing)
	// ErrLabSeedCredentialUnavailable reports missing/invalid/unowned/inactive
	// vault credentials referenced by LabSpec.SeedAccounts.
	ErrLabSeedCredentialUnavailable = errors.New(LabErrorSeedCredentialUnavailable)
)

// Lab event kinds recorded on the hash-chained audit log.
const (
	LabEventStarting       = "campaign_lab_starting"
	LabEventReady          = "campaign_lab_ready"
	LabEventReplayStarted  = "campaign_lab_replay_started"
	LabEventVerified       = "campaign_lab_verified"
	LabEventStopped        = "campaign_lab_stopped"
	LabEventFailed         = "campaign_lab_failed"
	LabEventCleanup        = "campaign_lab_cleanup"
	LabEventSourceStaged   = "campaign_lab_source_staged"
	LabEventCapabilitySkip = "campaign_lab_capability_skip"
)

// DefaultLabBaseImage is the only allowlisted internal lab base image. Source
// code is mounted/uploaded into /work/src and never executed on the host.
const DefaultLabBaseImage = "pwnix-lab-tools:local"

const (
	labSourceUploadRoot = "/work/src"
	labCleanupTimeout   = 15 * time.Second
)

// LabReplayPayload is the queue payload for campaign_lab_replay jobs.
// V4 adds LabKind/PlatformSpecJSON additively; V3 V3 lab payloads leave both
// empty and keep their existing behavior.
type LabReplayPayload struct {
	EngagementID     string `json:"engagement_id"`
	LabID            string `json:"lab_id"`
	PlanID           string `json:"plan_id,omitempty"`
	Action           string `json:"action"`
	LabKind          string `json:"lab_kind,omitempty"`
	PlatformSpecJSON string `json:"platform_spec_json,omitempty"`
}

// CampaignLabReplayPayload is an additive alias for LabReplayPayload kept for
// plan/API callers that use the descriptive name. V3's actual payload type is
// LabReplayPayload (reconciled in the V4 baseline contract).
type CampaignLabReplayPayload = LabReplayPayload

func normalizePlatformLabReplayPayload(payload LabReplayPayload) (LabReplayPayload, error) {
	payload.LabKind = strings.TrimSpace(payload.LabKind)
	if payload.LabKind != "" && !campaign.ValidPlatformLabKind(payload.LabKind) {
		return payload, platform.Errorf(platform.CodeLabReplayUnavailable, "unsupported platform lab kind %q", payload.LabKind)
	}
	raw := strings.TrimSpace(payload.PlatformSpecJSON)
	if raw != "" {
		spec, err := campaign.ParsePlatformLabSpec(raw)
		if err != nil {
			return payload, platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform spec_json")
		}
		if payload.LabKind == "" {
			payload.LabKind = spec.Kind
		}
		if payload.LabKind != spec.Kind {
			return payload, platform.Errorf(platform.CodeLabReplayUnavailable,
				"lab_kind %q does not match platform spec kind %q", payload.LabKind, spec.Kind)
		}
		canonical, err := campaign.MarshalPlatformLabSpec(spec)
		if err != nil {
			return payload, platform.Wrap(platform.CodeLabReplayUnavailable, err, "invalid platform spec_json")
		}
		payload.PlatformSpecJSON = canonical
	}
	return payload, nil
}

func decodeLabReplayJobPayload(raw []byte) (LabReplayPayload, error) {
	var p LabReplayPayload
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return LabReplayPayload{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return LabReplayPayload{}, errors.New("unexpected trailing JSON")
		}
		return LabReplayPayload{}, fmt.Errorf("unexpected trailing data: %w", err)
	}
	return normalizePlatformLabReplayPayload(p)
}

// LabInteraction is one actual victim/lab interaction callback observed by
// the lab replay listener. Detail is redacted before any trigger is stored.
type LabInteraction struct {
	Kind               domain.TriggerKind
	DedupeKey          string
	Milestone          string
	Target             string
	Detail             string
	EvidenceArtifactID string
	EvidenceEventSeq   int64
	EvidenceRef        string
	RunID              string
	NodeID             string
	InteractionID      string
	Protocol           string
	Timestamp          string
}

// LabReplayRequest is passed to LabInteractionSource implementations after a
// lab workload is ready.
type LabReplayRequest struct {
	EngagementID string
	LabID        string
	PlanID       string
	Spec         campaign.LabSpec
	Workload     runtime.WorkloadRef
}

// LabInteractionSource provides actual victim interaction callbacks for a
// replay. Implementations must never fabricate callbacks; returning zero
// interactions fails the replay closed without emitting triggers.
type LabInteractionSource interface {
	LabReplayInteractions(ctx context.Context, req LabReplayRequest) ([]LabInteraction, error)
}

// LabVictimBrowserProvider reports verified victim-browser capability for a
// lab that requires stored-XSS/victim browser automation. Runtimes without
// this capability fail closed with lab_victim_browser_unavailable.
type LabVictimBrowserProvider interface {
	VerifyLabVictimBrowser(ctx context.Context, spec campaign.LabSpec) error
}

// LabNetworkProvider prepares a dedicated verified internal lab network (no
// external egress) and returns its runtime network segment ID. Lab replay
// fails closed with lab_runtime_unavailable when a runtime does not implement
// this capability or cannot verify/create the isolated network.
type LabNetworkProvider interface {
	EnsureLabNetwork(ctx context.Context, engagementID, labID string) (string, error)
}

// LabSourceUploader uploads one regular source file into an existing directory
// inside a running lab workload. DindRuntime implements this method via
// PutFile; lab replay uses runtime.Exec to create parent directories first and
// fails closed when the capability is absent.
type LabSourceUploader interface {
	PutFile(ctx context.Context, ref runtime.WorkloadRef, destDir, filename string, data []byte, mode int64) error
}

// LabService holds lab replay dependencies. Zero-value optional fields
// (Vault, Interactions, MaxSourceBytes, MaxSourceEntries, BaseImage) inherit
// engine/config defaults.
type LabService struct {
	Store     *store.Store
	Artifacts *artifacts.Store
	Runtime   RuntimeProvider
	Notifier  campaign.Notifier
	Redactor  *vault.Redactor
	Now       func() time.Time
	NewID     func() string

	// Additive optional fields (zero values are safe).
	Vault            *vault.Service
	Interactions     LabInteractionSource
	MaxSourceBytes   int64
	MaxSourceEntries int
	BaseImage        string
}

func (s *LabService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *LabService) newID() string {
	if s != nil && s.NewID != nil {
		if id := strings.TrimSpace(s.NewID()); id != "" {
			return id
		}
	}
	return uuid.NewString()
}

func (s *LabService) redactor() *vault.Redactor {
	if s != nil && s.Redactor != nil {
		return s.Redactor
	}
	return vault.NewRedactor()
}

func (e *Engine) effectiveLabRuntime() RuntimeProvider {
	if e == nil {
		return nil
	}
	if e.LabRuntime != nil {
		return e.LabRuntime
	}
	if e.LabService != nil && e.LabService.Runtime != nil {
		return e.LabService.Runtime
	}
	if e.Runtimes != nil {
		if rt := e.Runtimes["dind"]; rt != nil {
			return rt
		}
		if rt := e.Runtimes["lab"]; rt != nil {
			return rt
		}
		var sole RuntimeProvider
		for _, rt := range e.Runtimes {
			if rt == nil {
				continue
			}
			if sole != nil {
				sole = nil
				break
			}
			sole = rt
		}
		if sole != nil {
			return sole
		}
	}
	return nil
}

func (e *Engine) effectiveLabService() *LabService {
	if e == nil {
		return nil
	}
	if e.LabService != nil {
		cp := *e.LabService
		if cp.Store == nil {
			cp.Store = e.Store
		}
		if cp.Artifacts == nil {
			cp.Artifacts = e.Artifacts
		}
		if cp.Runtime == nil {
			cp.Runtime = e.effectiveLabRuntime()
		}
		if cp.Notifier == nil {
			cp.Notifier = e.campaignNotifier()
		}
		if cp.Redactor == nil {
			cp.Redactor = e.Redactor
		}
		if cp.Now == nil {
			cp.Now = e.Now
		}
		if cp.Vault == nil {
			cp.Vault = e.Vault
		}
		if cp.Interactions == nil {
			cp.Interactions = e.LabInteractions
		}
		if cp.MaxSourceBytes == 0 {
			cp.MaxSourceBytes = e.LabSourceMaxBytes
		}
		if cp.MaxSourceEntries == 0 {
			cp.MaxSourceEntries = e.LabSourceMaxEntries
		}
		if cp.Redactor == nil {
			cp.Redactor = e.effectiveRedactor()
		}
		return &cp
	}
	return &LabService{
		Store: e.Store, Artifacts: e.Artifacts, Runtime: e.effectiveLabRuntime(),
		Notifier: e.campaignNotifier(), Redactor: e.effectiveRedactor(),
		Now: e.Now, NewID: uuid.NewString, Vault: e.Vault,
		Interactions: e.LabInteractions, MaxSourceBytes: e.LabSourceMaxBytes,
		MaxSourceEntries: e.LabSourceMaxEntries,
	}
}

// EnqueueCampaignLab validates payload and enqueues one campaign_lab_replay
// job (start|replay|stop). It fails closed when the queue or lab ownership is
// missing.
func (e *Engine) EnqueueCampaignLab(ctx context.Context, payload LabReplayPayload) (string, error) {
	if e == nil || e.Queue == nil {
		return "", errors.New("engine: queue is not configured")
	}
	if e.Store == nil {
		return "", errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	payload.EngagementID = strings.TrimSpace(payload.EngagementID)
	payload.LabID = strings.TrimSpace(payload.LabID)
	payload.PlanID = strings.TrimSpace(payload.PlanID)
	payload.Action = strings.ToLower(strings.TrimSpace(payload.Action))
	if payload.EngagementID == "" || payload.LabID == "" {
		return "", errors.New("engine: campaign lab requires engagement_id and lab_id")
	}
	if !validLabAction(payload.Action) {
		return "", fmt.Errorf("engine: invalid campaign lab action %q", payload.Action)
	}
	var err error
	payload, err = normalizePlatformLabReplayPayload(payload)
	if err != nil {
		return "", err
	}
	lab, err := e.Store.GetCampaignLab(ctx, payload.LabID)
	if err != nil {
		return "", fmt.Errorf("engine: load campaign lab for enqueue: %w", err)
	}
	if lab.EngagementID != payload.EngagementID {
		return "", fmt.Errorf("engine: campaign lab %q does not belong to engagement %q", payload.LabID, payload.EngagementID)
	}
	if payload.LabKind != "" || payload.PlatformSpecJSON != "" {
		spec, specErr := campaign.ParsePlatformLabSpec(lab.SpecJSON)
		if specErr != nil {
			return "", platform.Wrap(platform.CodeLabReplayUnavailable, specErr, "campaign lab has no valid platform spec")
		}
		if payload.LabKind != "" && spec.Kind != payload.LabKind {
			return "", platform.Errorf(platform.CodeLabReplayUnavailable, "campaign lab kind %q does not match payload lab_kind %q", spec.Kind, payload.LabKind)
		}
		if payload.PlatformSpecJSON != "" {
			canonical, mErr := campaign.MarshalPlatformLabSpec(spec)
			if mErr != nil || canonical != payload.PlatformSpecJSON {
				return "", platform.Errorf(platform.CodeLabReplayUnavailable, "campaign lab spec does not match payload platform_spec_json")
			}
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("engine: encode campaign_lab_replay job payload: %w", err)
	}
	type campaignLabAtomicEnqueuer interface {
		EnqueueIfAbsent(ctx context.Context, kind string, payload []byte, runAt time.Time, same func([]byte) bool) (string, bool, error)
	}
	if atomicQ, ok := e.Queue.(campaignLabAtomicEnqueuer); ok {
		id, _, qerr := atomicQ.EnqueueIfAbsent(ctx, JobKindCampaignLabReplay, raw, e.now(), sameCampaignLabPayload(payload))
		if qerr != nil {
			return "", fmt.Errorf("engine: enqueue campaign_lab_replay job: %w", qerr)
		}
		return id, nil
	}
	id, err := e.Queue.Enqueue(ctx, JobKindCampaignLabReplay, raw, e.now())
	if err != nil {
		return "", fmt.Errorf("engine: enqueue campaign_lab_replay job: %w", err)
	}
	return id, nil
}

func sameCampaignLabPayload(want LabReplayPayload) func([]byte) bool {
	return func(raw []byte) bool {
		var p LabReplayPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return false
		}
		return strings.TrimSpace(p.EngagementID) == strings.TrimSpace(want.EngagementID) &&
			strings.TrimSpace(p.LabID) == strings.TrimSpace(want.LabID) &&
			strings.EqualFold(strings.TrimSpace(p.Action), strings.TrimSpace(want.Action)) &&
			strings.TrimSpace(p.LabKind) == strings.TrimSpace(want.LabKind) &&
			strings.TrimSpace(p.PlatformSpecJSON) == strings.TrimSpace(want.PlatformSpecJSON)
	}
}

func validLabAction(action string) bool {
	switch action {
	case "start", "replay", "stop":
		return true
	}
	return false
}

// ExecuteLabReplay executes a validated lab start/replay/stop action directly
// (queue jobs dispatch here). Only isolated lab runtime operations are
// allowed; live scope targets are rejected and startup/replay errors cleanup
// any created workload.
func (e *Engine) ExecuteLabReplay(ctx context.Context, payload LabReplayPayload) error {
	if e == nil || e.Store == nil {
		return errors.New("engine: store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	svc := e.effectiveLabService()
	if svc == nil || svc.Store == nil {
		return errors.New("engine: store is not configured")
	}
	payload.EngagementID = strings.TrimSpace(payload.EngagementID)
	payload.LabID = strings.TrimSpace(payload.LabID)
	payload.PlanID = strings.TrimSpace(payload.PlanID)
	payload.Action = strings.ToLower(strings.TrimSpace(payload.Action))
	if payload.EngagementID == "" || payload.LabID == "" {
		return errors.New("engine: campaign lab replay requires engagement_id and lab_id")
	}
	if !validLabAction(payload.Action) {
		return fmt.Errorf("engine: invalid campaign lab action %q", payload.Action)
	}
	var nerr error
	payload, nerr = normalizePlatformLabReplayPayload(payload)
	if nerr != nil {
		return nerr
	}
	labPtr, err := svc.Store.GetCampaignLab(ctx, payload.LabID)
	if err != nil {
		return fmt.Errorf("engine: load campaign lab %q: %w", payload.LabID, err)
	}
	lab := *labPtr
	if lab.EngagementID != payload.EngagementID {
		return fmt.Errorf("engine: campaign lab %q does not belong to engagement %q", lab.ID, payload.EngagementID)
	}
	engPtr, err := svc.Store.GetEngagement(ctx, lab.EngagementID)
	if err != nil {
		return fmt.Errorf("engine: load engagement %q for lab: %w", lab.EngagementID, err)
	}
	eng := *engPtr
	if payload.LabKind != "" || payload.PlatformSpecJSON != "" || isPlatformLabSpec(lab.SpecJSON) {
		return e.executePlatformLabReplay(ctx, svc, lab, eng, payload)
	}
	if payload.Action == "stop" {
		return e.executeLabStop(ctx, svc, lab, eng, payload)
	}
	if !eng.Authorized(svc.now()) {
		err := fmt.Errorf("engine: engagement %q is not active or authorization is invalid", eng.ID)
		return e.failLab(ctx, svc, lab, payload.Action, err, false)
	}
	plan, err := resolveLabPlan(ctx, svc.Store, lab, payload)
	if err != nil {
		return e.failLab(ctx, svc, lab, payload.Action, err, false)
	}
	spec, err := campaign.ParseLabSpec(lab.SpecJSON)
	if err != nil {
		return e.failLab(ctx, svc, lab, payload.Action, err, false)
	}
	if err := e.rejectLabLiveScope(ctx, lab, spec); err != nil {
		return e.failLab(ctx, svc, lab, payload.Action, err, false)
	}
	if err := validateLabSeedCredentials(ctx, svc, lab, spec); err != nil {
		return e.failLab(ctx, svc, lab, payload.Action, err, false)
	}
	switch payload.Action {
	case "start":
		if lab.Status != domain.LabPlanned && lab.Status != domain.LabReady {
			err := fmt.Errorf("engine: lab %q status %s is not startable (requires planned or ready)", lab.ID, lab.Status)
			return e.failLab(ctx, svc, lab, payload.Action, err, false)
		}
		if lab.Status == domain.LabReady {
			if _, ok := labRuntimeRef(lab); ok {
				return nil
			}
		}
		if svc.Runtime == nil {
			return e.failLab(ctx, svc, lab, payload.Action,
				fmt.Errorf("%w: runtime provider is not configured", ErrLabRuntimeUnavailable), false)
		}
		if err := e.ensureVictimBrowser(ctx, svc, spec); err != nil {
			_ = e.appendLabAuditEvent(ctx, svc, lab, plan.ID, LabEventCapabilitySkip, payload.Action, map[string]any{
				"capability": "victim_browser",
				"reason":     err.Error(),
			})
			return e.failLab(ctx, svc, lab, payload.Action, err, false)
		}
		started, _, err := e.startLabWorkload(ctx, svc, lab, plan, spec, payload.Action)
		if err != nil {
			return e.failLab(ctx, svc, started, payload.Action, err, true)
		}
		return nil
	case "replay":
		if lab.Status != domain.LabPlanned && lab.Status != domain.LabReady &&
			lab.Status != domain.LabRunning && lab.Status != domain.LabVerified {
			err := fmt.Errorf("engine: lab %q status %s is not replayable (requires planned, ready, running or verified)", lab.ID, lab.Status)
			return e.failLab(ctx, svc, lab, payload.Action, err, false)
		}
		return e.executeLabReplay(ctx, svc, lab, plan, spec, payload)
	}
	return fmt.Errorf("engine: unsupported lab action %q", payload.Action)
}

func resolveLabPlan(ctx context.Context, st *store.Store, lab domain.CampaignLab, payload LabReplayPayload) (domain.CampaignPlan, error) {
	planID := strings.TrimSpace(lab.PlanID)
	if p := strings.TrimSpace(payload.PlanID); p != "" {
		if planID != "" && planID != p {
			return domain.CampaignPlan{}, fmt.Errorf("engine: lab plan %q does not match payload plan %q", planID, p)
		}
		planID = p
	}
	if planID == "" {
		return domain.CampaignPlan{}, errors.New("engine: campaign lab requires an approved plan")
	}
	plan, err := st.GetCampaignPlan(ctx, planID)
	if err != nil {
		return domain.CampaignPlan{}, fmt.Errorf("engine: load campaign plan %q: %w", planID, err)
	}
	if plan.EngagementID != lab.EngagementID {
		return domain.CampaignPlan{}, fmt.Errorf("engine: campaign plan %q does not belong to engagement %q", planID, lab.EngagementID)
	}
	if plan.Status != domain.CampaignPlanApproved && plan.Status != domain.CampaignPlanRunning {
		return domain.CampaignPlan{}, fmt.Errorf("engine: campaign plan %q is not approved (status %s)", planID, plan.Status)
	}
	return *plan, nil
}

func labCredentialUnavailable(reason string) error {
	return fmt.Errorf("%w: %w: %s", ErrLabRuntimeUnavailable, ErrLabSeedCredentialUnavailable, reason)
}

func validateLabSeedCredentials(ctx context.Context, svc *LabService, lab domain.CampaignLab, spec campaign.LabSpec) error {
	if len(spec.SeedAccounts) == 0 {
		return nil
	}
	if svc.Vault == nil || svc.Vault.Store == nil || svc.Vault.Sealer == nil {
		return labCredentialUnavailable("vault is not configured for seeded lab accounts")
	}
	now := svc.now()
	for i, seed := range spec.SeedAccounts {
		cred, err := svc.Vault.Store.GetCredential(ctx, seed.CredentialRef)
		if err != nil || cred == nil {
			return labCredentialUnavailable(fmt.Sprintf("seed_accounts[%d] credential is missing or unavailable", i))
		}
		if cred.EngagementID != lab.EngagementID {
			return labCredentialUnavailable(fmt.Sprintf("seed_accounts[%d] credential does not belong to this engagement", i))
		}
		if cred.Status != domain.CredentialStatusActive {
			return labCredentialUnavailable(fmt.Sprintf("seed_accounts[%d] credential is not active", i))
		}
		if !cred.ValidUntil.IsZero() && now.After(cred.ValidUntil) {
			return labCredentialUnavailable(fmt.Sprintf("seed_accounts[%d] credential is expired", i))
		}
		// Resolve through the vault service so ownership, status, expiry and
		// decryptability are all verified without persisting plaintext.
		plaintext, rerr := svc.Vault.Resolve(ctx, seed.CredentialRef, lab.EngagementID)
		if rerr != nil || len(plaintext) == 0 {
			return labCredentialUnavailable(fmt.Sprintf("seed_accounts[%d] credential cannot be resolved", i))
		}
		for j := range plaintext {
			plaintext[j] = 0
		}
	}
	return nil
}

func (e *Engine) rejectLabLiveScope(ctx context.Context, lab domain.CampaignLab, spec campaign.LabSpec) error {
	if e == nil || e.Store == nil {
		return nil
	}
	raw := lab.SpecJSON
	if live, err := e.toolCallTargetsLiveScope(ctx, lab.EngagementID, raw); err != nil {
		return liveTargetPolicyError(agents.RoleLabReplay, "unable to verify lab spec against live engagement scope")
	} else if live {
		return liveTargetPolicyError(agents.RoleLabReplay, "lab spec references live engagement scope")
	}
	for _, candidate := range []string{spec.ServiceName, spec.SourcePath, spec.Notes} {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		b, _ := json.Marshal(map[string]any{"target": candidate})
		if live, err := e.toolCallTargetsLiveScope(ctx, lab.EngagementID, string(b)); err == nil && live {
			return liveTargetPolicyError(agents.RoleLabReplay, "lab spec references live engagement scope")
		}
	}
	// Fail closed if the raw spec text mentions a live scope rule/asset value.
	rules, err := e.Store.ListScopeRules(ctx, lab.EngagementID)
	if err == nil {
		lowerSpec := strings.ToLower(raw)
		for _, rule := range rules {
			if rule.Type == domain.ScopeExclude {
				continue
			}
			value := strings.ToLower(strings.TrimSpace(rule.Value))
			value = strings.TrimPrefix(value, "*.")
			if len(value) < 3 {
				continue
			}
			if strings.Contains(lowerSpec, value) {
				return liveTargetPolicyError(agents.RoleLabReplay, "lab spec references live engagement scope")
			}
		}
	}
	assets, err := e.Store.ListAssetsByEngagement(ctx, lab.EngagementID)
	if err == nil {
		lowerSpec := strings.ToLower(raw)
		for _, asset := range assets {
			for _, candidate := range []string{asset.IP, asset.Hostname, asset.Name} {
				value := strings.ToLower(strings.TrimSpace(candidate))
				if len(value) < 3 {
					continue
				}
				if strings.Contains(lowerSpec, value) {
					return liveTargetPolicyError(agents.RoleLabReplay, "lab spec references live engagement scope")
				}
			}
		}
	}
	return nil
}

func (e *Engine) ensureVictimBrowser(ctx context.Context, svc *LabService, spec campaign.LabSpec) error {
	if !spec.VictimBrowserRequired {
		return nil
	}
	provider, ok := svc.Runtime.(LabVictimBrowserProvider)
	if !ok {
		return fmt.Errorf("%w: runtime has no verified victim browser capability", ErrLabVictimBrowserUnavailable)
	}
	if err := provider.VerifyLabVictimBrowser(ctx, spec); err != nil {
		msg := svc.redactor().RedactString(err.Error())
		if strings.TrimSpace(msg) == "" {
			msg = "victim browser unavailable"
		}
		return fmt.Errorf("%w: %s", ErrLabVictimBrowserUnavailable, msg)
	}
	return nil
}

func (e *Engine) executeLabReplay(ctx context.Context, svc *LabService, lab domain.CampaignLab, plan domain.CampaignPlan, spec campaign.LabSpec, payload LabReplayPayload) error {
	if svc.Runtime == nil {
		return e.failLab(ctx, svc, lab, payload.Action, fmt.Errorf("%w: runtime provider is not configured", ErrLabRuntimeUnavailable), false)
	}
	if err := e.ensureVictimBrowser(ctx, svc, spec); err != nil {
		_ = e.appendLabAuditEvent(ctx, svc, lab, plan.ID, LabEventCapabilitySkip, payload.Action, map[string]any{
			"capability": "victim_browser",
			"reason":     err.Error(),
		})
		return e.failLab(ctx, svc, lab, payload.Action, err, false)
	}
	_, hasRef := labRuntimeRef(lab)
	if !hasRef {
		started, _, err := e.startLabWorkload(ctx, svc, lab, plan, spec, payload.Action)
		if err != nil {
			return e.failLab(ctx, svc, started, payload.Action, err, true)
		}
		lab = started
	}
	lab.Status = domain.LabRunning
	lab.UpdatedAt = svc.now()
	if err := svc.Store.UpdateCampaignLab(ctx, lab); err != nil {
		return e.failLab(ctx, svc, lab, payload.Action, fmt.Errorf("engine: mark lab running: %w", err), true)
	}
	if err := e.appendLabAuditEvent(ctx, svc, lab, plan.ID, LabEventReplayStarted, payload.Action, map[string]any{}); err != nil {
		return e.failLab(ctx, svc, lab, payload.Action, err, true)
	}
	ref, _ := labRuntimeRef(lab)
	interactions, err := e.collectLabInteractions(ctx, svc, lab, plan, spec, ref)
	if err != nil {
		return e.failLab(ctx, svc, lab, payload.Action, err, true)
	}
	if len(interactions) == 0 {
		return e.failLab(ctx, svc, lab, payload.Action, fmt.Errorf("%w: no victim interaction callback observed", ErrLabVictimInteractionMissing), true)
	}
	evidenceRefs := append([]string(nil), decodeStringArray(lab.EvidenceRefsJSON)...)
	for i, interaction := range interactions {
		trig, artifactID, err := e.labInteractionTrigger(svc, lab, plan, interaction)
		if err != nil {
			return e.failLab(ctx, svc, lab, payload.Action, fmt.Errorf("engine: lab interaction %d invalid: %w", i, err), true)
		}
		if _, err := e.EmitCampaignTrigger(ctx, trig); err != nil {
			return e.failLab(ctx, svc, lab, payload.Action, fmt.Errorf("engine: emit lab trigger: %w", err), true)
		}
		if artifactID != "" {
			evidenceRefs = appendUniqueString(evidenceRefs, artifactID)
		}
		if interaction.EvidenceRef != "" {
			evidenceRefs = appendUniqueString(evidenceRefs, triggerRedactString(svc.redactor(), interaction.EvidenceRef))
		}
		if err := e.appendLabAuditEvent(ctx, svc, lab, plan.ID, "campaign_lab_interaction", payload.Action, map[string]any{
			"trigger_id": trig.ID,
			"kind":       string(trig.Kind),
			"milestone":  interaction.Milestone,
		}); err != nil {
			return e.failLab(ctx, svc, lab, payload.Action, err, true)
		}
	}
	lab.EvidenceRefsJSON = encodeStringArray(evidenceRefs)
	lab.Status = domain.LabVerified
	lab.UpdatedAt = svc.now()
	if err := svc.Store.UpdateCampaignLab(ctx, lab); err != nil {
		return e.failLab(ctx, svc, lab, payload.Action, fmt.Errorf("engine: mark lab verified: %w", err), true)
	}
	if err := e.appendLabAuditEvent(ctx, svc, lab, plan.ID, LabEventVerified, payload.Action, map[string]any{
		"interaction_count": len(interactions),
		"evidence_refs":     evidenceRefs,
	}); err != nil {
		return err
	}
	return nil
}

func (e *Engine) collectLabInteractions(ctx context.Context, svc *LabService, lab domain.CampaignLab, plan domain.CampaignPlan, spec campaign.LabSpec, ref runtime.WorkloadRef) ([]LabInteraction, error) {
	var source LabInteractionSource
	if svc.Interactions != nil {
		source = svc.Interactions
	} else if e != nil && e.LabInteractions != nil {
		source = e.LabInteractions
	} else if s, ok := svc.Runtime.(LabInteractionSource); ok {
		source = s
	}
	if source == nil {
		return nil, fmt.Errorf("%w: no lab interaction callback listener configured", ErrLabVictimInteractionUnavailable)
	}
	interactions, err := source.LabReplayInteractions(ctx, LabReplayRequest{
		EngagementID: lab.EngagementID, LabID: lab.ID, PlanID: plan.ID,
		Spec: spec, Workload: ref,
	})
	if err != nil {
		msg := svc.redactor().RedactString(err.Error())
		if strings.TrimSpace(msg) == "" {
			msg = "callback listener failed"
		}
		return nil, fmt.Errorf("%w: %s", ErrLabVictimInteractionUnavailable, msg)
	}
	return interactions, nil
}

func (e *Engine) labInteractionTrigger(svc *LabService, lab domain.CampaignLab, plan domain.CampaignPlan, in LabInteraction) (domain.CampaignTrigger, string, error) {
	red := svc.redactor()
	kind := in.Kind
	if kind == "" {
		kind = domain.TriggerVictimTrigger
	}
	if !kind.Valid() {
		return domain.CampaignTrigger{}, "", fmt.Errorf("invalid trigger kind %q", kind)
	}
	dedupe := strings.TrimSpace(in.DedupeKey)
	if dedupe == "" {
		sum := sha256.Sum256([]byte(strings.Join([]string{
			lab.ID, string(kind), in.InteractionID, in.Milestone, in.Timestamp,
		}, "\x00")))
		dedupe = "lab:" + lab.ID + ":" + string(kind) + ":" + hex.EncodeToString(sum[:8])
	}
	dedupe = triggerRedactString(red, dedupe)
	if dedupe == "" {
		return domain.CampaignTrigger{}, "", errors.New("dedupe key is empty after redaction")
	}
	milestone := strings.TrimSpace(in.Milestone)
	if milestone == "" {
		milestone = string(kind)
	}
	runID := strings.TrimSpace(in.RunID)
	if runID == "" {
		runID = strings.TrimSpace(plan.RunID)
	}
	payload := map[string]any{
		"milestone":      milestone,
		"plan_id":        plan.ID,
		"lab_id":         lab.ID,
		"source":         "lab",
		"target":         strings.TrimSpace(in.Target),
		"detail":         in.Detail,
		"protocol":       in.Protocol,
		"interaction_id": strings.TrimSpace(in.InteractionID),
	}
	if in.EvidenceArtifactID != "" {
		payload["evidence_artifact_id"] = in.EvidenceArtifactID
	}
	if in.EvidenceRef != "" {
		payload["evidence_ref"] = in.EvidenceRef
	}
	if in.EvidenceEventSeq > 0 {
		payload["evidence_event_seq"] = in.EvidenceEventSeq
	}
	if in.Timestamp != "" {
		payload["timestamp"] = in.Timestamp
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return domain.CampaignTrigger{}, "", err
	}
	trig := domain.CampaignTrigger{
		EngagementID:        lab.EngagementID,
		Phase:               domain.TriggerPhaseLab,
		Kind:                kind,
		RunID:               runID,
		NodeID:              strings.TrimSpace(in.NodeID),
		LabID:               lab.ID,
		DedupeKey:           dedupe,
		PayloadRedactedJSON: string(raw),
	}
	prepared, err := e.prepareCampaignTrigger(trig, red)
	if err != nil {
		return domain.CampaignTrigger{}, "", err
	}
	return prepared, in.EvidenceArtifactID, nil
}

func (e *Engine) startLabWorkload(ctx context.Context, svc *LabService, lab domain.CampaignLab, plan domain.CampaignPlan, spec campaign.LabSpec, action string) (domain.CampaignLab, runtime.WorkloadRef, error) {
	if svc.Runtime == nil {
		return lab, runtime.WorkloadRef{}, fmt.Errorf("%w: runtime provider is not configured", ErrLabRuntimeUnavailable)
	}
	imageRef, err := resolveLabBaseImage(svc)
	if err != nil {
		return lab, runtime.WorkloadRef{}, err
	}
	lab.Status = domain.LabBuilding
	lab.UpdatedAt = svc.now()
	if err := svc.Store.UpdateCampaignLab(ctx, lab); err != nil {
		return lab, runtime.WorkloadRef{}, fmt.Errorf("engine: mark lab building: %w", err)
	}
	if err := e.appendLabAuditEvent(ctx, svc, lab, plan.ID, LabEventStarting, action, map[string]any{
		"kind": spec.Kind, "service_name": spec.ServiceName, "port": spec.Port,
	}); err != nil {
		return lab, runtime.WorkloadRef{}, err
	}
	sourceDir, sourceFiles, sourceBytes, cleanupSource, err := e.stageLabSource(ctx, svc, lab, plan, spec, action)
	if err != nil {
		return lab, runtime.WorkloadRef{}, err
	}
	defer cleanupSource()

	if sourceDir != "" {
		if _, ok := svc.Runtime.(LabSourceUploader); !ok {
			return lab, runtime.WorkloadRef{}, fmt.Errorf("%w: runtime lacks lab source upload capability", ErrLabRuntimeUnavailable)
		}
	}
	networkProvider, ok := svc.Runtime.(LabNetworkProvider)
	if !ok {
		return lab, runtime.WorkloadRef{}, fmt.Errorf("%w: runtime lacks verified internal lab network capability", ErrLabRuntimeUnavailable)
	}
	networkName, nerr := networkProvider.EnsureLabNetwork(ctx, lab.EngagementID, lab.ID)
	if nerr != nil {
		msg := svc.redactor().RedactString(nerr.Error())
		return lab, runtime.WorkloadRef{}, fmt.Errorf("%w: prepare verified internal lab network: %s", ErrLabRuntimeUnavailable, msg)
	}
	if err := validateLabNetworkSegment(networkName); err != nil {
		return lab, runtime.WorkloadRef{}, fmt.Errorf("%w: %s", ErrLabRuntimeUnavailable, err.Error())
	}
	networkName = strings.TrimSpace(networkName)
	limits := runtime.ResourceLimits{
		MemoryBytes: 512 << 20,
		NanoCPUs:    500_000_000,
		PidsLimit:   128,
		TTL:         30 * time.Minute,
		Timeout:     5 * time.Minute,
	}
	envs := map[string]string{
		"PWNIX_LAB_KIND":         spec.Kind,
		"PWNIX_LAB_SERVICE_NAME": spec.ServiceName,
		"PWNIX_LAB_PORT":         strconv.Itoa(spec.Port),
		"PWNIX_LAB_MODE":         "isolated",
		"PWNIX_LAB_NETWORK":      networkName,
	}
	if spec.SourcePath != "" {
		envs["PWNIX_LAB_SOURCE_PATH"] = spec.SourcePath
	}
	wSpec := runtime.WorkloadSpec{
		EngagementID: lab.EngagementID,
		RunID:        strings.TrimSpace(plan.RunID),
		Kind:         runtime.KindSession,
		ImageRef:     imageRef,
		Networks:     []runtime.NetworkAttachment{{SegmentID: networkName}},
		Envs:         envs,
		Limits:       limits,
		Cleanup: runtime.CleanupSpec{
			TTL:         30 * time.Minute,
			Remove:      true,
			ActionsJSON: `{"kind":"campaign_lab","lab_id":` + strconv.Quote(lab.ID) + `}`,
		},
		Labels: map[string]string{
			"lab.engagement_id": lab.EngagementID,
			"lab.lab_id":        lab.ID,
			"lab.kind":          spec.Kind,
			"lab.isolation":     "internal",
		},
		Environment: domain.EnvironmentLab,
	}
	ref, err := svc.Runtime.Create(ctx, wSpec)
	if err != nil {
		msg := svc.redactor().RedactString(err.Error())
		if errors.Is(err, runtime.ErrImageMissing) {
			return lab, runtime.WorkloadRef{}, fmt.Errorf("%w: lab image unavailable: %s", ErrLabRuntimeUnavailable, msg)
		}
		return lab, runtime.WorkloadRef{}, fmt.Errorf("%w: create lab workload: %s", ErrLabRuntimeUnavailable, msg)
	}
	if err := svc.Runtime.Start(ctx, ref); err != nil {
		cleanupErr := e.cleanupWorkloadDirect(ctx, svc, ref, lab, "start_error")
		msg := svc.redactor().RedactString(err.Error())
		joined := fmt.Errorf("%w: start lab workload: %s", ErrLabRuntimeUnavailable, msg)
		if cleanupErr != nil {
			return lab, runtime.WorkloadRef{}, errors.Join(joined, cleanupErr)
		}
		return lab, runtime.WorkloadRef{}, joined
	}
	ref.Running = true
	if sourceDir != "" {
		if uploadErr := uploadLabSource(ctx, svc, ref, sourceDir); uploadErr != nil {
			cleanupErr := e.cleanupWorkloadDirect(ctx, svc, ref, lab, "start_error")
			return lab, runtime.WorkloadRef{}, errors.Join(uploadErr, cleanupErr)
		}
		_ = sourceFiles
		_ = sourceBytes
	}
	refsJSON, err := encodeLabRuntimeRefs(lab, ref, networkName, "running", spec)
	if err != nil {
		cleanupErr := e.cleanupWorkloadDirect(ctx, svc, ref, lab, "start_error")
		return lab, runtime.WorkloadRef{}, errors.Join(err, cleanupErr)
	}
	lab.RuntimeRefsJSON = refsJSON
	lab.CredentialsRefsJSON = encodeSeedCredentialRefs(spec)
	lab.Status = domain.LabReady
	lab.UpdatedAt = svc.now()
	if err := svc.Store.UpdateCampaignLab(ctx, lab); err != nil {
		cleanupErr := e.cleanupWorkloadDirect(ctx, svc, ref, lab, "start_error")
		return lab, runtime.WorkloadRef{}, errors.Join(fmt.Errorf("engine: persist lab runtime refs: %w", err), cleanupErr)
	}
	if err := e.appendLabAuditEvent(ctx, svc, lab, plan.ID, LabEventReady, action, map[string]any{
		"workload_id": ref.ID, "provider": ref.Provider, "network": networkName,
		"kind": spec.Kind, "service_name": spec.ServiceName, "port": spec.Port,
	}); err != nil {
		return lab, ref, err
	}
	return lab, ref, nil
}

func resolveLabBaseImage(svc *LabService) (string, error) {
	image := strings.TrimSpace(svc.BaseImage)
	if image == "" {
		image = DefaultLabBaseImage
	}
	if image != DefaultLabBaseImage {
		return "", fmt.Errorf("%w: lab base image %q is not allowlisted", ErrLabRuntimeUnavailable, image)
	}
	return image, nil
}

func validateLabNetworkSegment(name string) error {
	if name == "" || strings.TrimSpace(name) != name {
		return errors.New("verified internal lab network segment is missing or malformed")
	}
	if len(name) > 128 {
		return errors.New("verified internal lab network segment is too long")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return errors.New("verified internal lab network segment contains a control character")
		}
	}
	if strings.ContainsAny(name, " \t\r\n/\\") {
		return errors.New("verified internal lab network segment contains invalid characters")
	}
	switch strings.ToLower(name) {
	case "none", "host", "bridge", "default", "nat":
		return errors.New("verified internal lab network segment must not be a default/host network")
	}
	return nil
}

func (e *Engine) stageLabSource(ctx context.Context, svc *LabService, lab domain.CampaignLab, plan domain.CampaignPlan, spec campaign.LabSpec, action string) (string, int, int64, func(), error) {
	noop := func() {}
	if strings.TrimSpace(spec.SourceArtifactID) == "" {
		return "", 0, 0, noop, nil
	}
	if svc.Artifacts == nil {
		return "", 0, 0, noop, errors.New("engine: lab source artifact store is not configured")
	}
	maxBytes := campaign.EffectiveLabSourceMaxBytes(svc.MaxSourceBytes)
	if maxBytes <= 0 {
		maxBytes = campaign.DefaultLabSourceMaxBytes
	}
	readLimit := maxBytes + 4<<20
	data, rec, err := svc.Artifacts.Read(ctx, spec.SourceArtifactID, readLimit+1)
	if err != nil {
		return "", 0, 0, noop, fmt.Errorf("engine: read lab source artifact: %w", redLabErr(svc, err))
	}
	if rec != nil && rec.Size > readLimit {
		return "", 0, 0, noop, fmt.Errorf("engine: lab source artifact exceeds %d byte limit", readLimit)
	}
	if int64(len(data)) > readLimit {
		return "", 0, 0, noop, fmt.Errorf("engine: lab source artifact exceeds %d byte limit", readLimit)
	}
	tmpDir, err := os.MkdirTemp("", "pwnix-lab-source-*")
	if err != nil {
		return "", 0, 0, noop, fmt.Errorf("engine: create lab source staging dir: %w", err)
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }
	out, err := campaign.ExtractLabSourceArchive(tmpDir, strings.NewReader(string(data)), maxBytes, svc.MaxSourceEntries)
	if err != nil {
		cleanup()
		return "", 0, 0, noop, fmt.Errorf("engine: unsafe lab source archive: %w", err)
	}
	if err := e.appendLabAuditEvent(ctx, svc, lab, plan.ID, LabEventSourceStaged, action, map[string]any{
		"source_artifact_id": spec.SourceArtifactID,
		"file_count":         out.Files,
		"bytes":              out.Bytes,
		"source_path":        spec.SourcePath,
	}); err != nil {
		cleanup()
		return "", 0, 0, noop, err
	}
	return out.Dir, out.Files, out.Bytes, cleanup, nil
}

type labSourceFile struct {
	rel      string
	destDir  string
	filename string
	data     []byte
}

func uploadLabSource(ctx context.Context, svc *LabService, ref runtime.WorkloadRef, sourceDir string) error {
	uploader, ok := svc.Runtime.(LabSourceUploader)
	if !ok {
		return fmt.Errorf("%w: runtime lacks lab source upload capability", ErrLabRuntimeUnavailable)
	}
	var files []labSourceFile
	dirSet := map[string]struct{}{labSourceUploadRoot: {}}
	err := filepath.WalkDir(sourceDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return fmt.Errorf("engine: extracted lab source contains non-regular entry")
		}
		rel, err := filepath.Rel(sourceDir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		dest := path.Join(labSourceUploadRoot, rel)
		destDir := path.Dir(dest)
		filename := path.Base(dest)
		if !strings.HasPrefix(destDir, labSourceUploadRoot) || strings.Contains(destDir, "..") ||
			!strings.HasPrefix(dest, labSourceUploadRoot+"/") || strings.Contains(rel, "..") {
			return fmt.Errorf("engine: extracted lab source path %q is unsafe", rel)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files = append(files, labSourceFile{rel: rel, destDir: destDir, filename: filename, data: data})
		dirSet[destDir] = struct{}{}
		return nil
	})
	if err != nil {
		return fmt.Errorf("engine: stage lab source upload: %s", svc.redactor().RedactString(err.Error()))
	}
	dirs := make([]string, 0, len(dirSet))
	for dir := range dirSet {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		res, execErr := svc.Runtime.Exec(ctx, ref, []string{"mkdir", "-p", dir}, runtime.ExecOptions{
			Timeout:  30 * time.Second,
			MaxBytes: 4096,
		})
		if execErr != nil {
			return fmt.Errorf("%w: create lab source directory %q: %s", ErrLabRuntimeUnavailable, dir, svc.redactor().RedactString(execErr.Error()))
		}
		if res.ExitCode != 0 {
			detail := svc.redactor().RedactString(strings.TrimSpace(string(res.Stderr)))
			if detail == "" {
				detail = "mkdir failed"
			}
			return fmt.Errorf("%w: create lab source directory %q failed (exit %d): %s", ErrLabRuntimeUnavailable, dir, res.ExitCode, detail)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].rel < files[j].rel })
	for _, f := range files {
		if uerr := uploader.PutFile(ctx, ref, f.destDir, f.filename, f.data, 0o444); uerr != nil {
			return fmt.Errorf("%w: upload lab source %q: %s", ErrLabRuntimeUnavailable, f.rel, svc.redactor().RedactString(uerr.Error()))
		}
	}
	return nil
}

func (e *Engine) executeLabStop(ctx context.Context, svc *LabService, lab domain.CampaignLab, eng domain.Engagement, payload LabReplayPayload) error {
	if lab.Status == domain.LabStopped {
		return nil
	}
	ref, hasRef := labRuntimeRef(lab)
	if !hasRef {
		lab.Status = domain.LabStopped
		lab.UpdatedAt = svc.now()
		if err := svc.Store.UpdateCampaignLab(ctx, lab); err != nil {
			return fmt.Errorf("engine: mark lab stopped: %w", err)
		}
		return e.appendLabAuditEvent(ctx, svc, lab, lab.PlanID, LabEventStopped, "stop", map[string]any{})
	}
	if svc.Runtime == nil {
		err := fmt.Errorf("%w: runtime provider is not configured for lab cleanup", ErrLabRuntimeUnavailable)
		return e.failLab(ctx, svc, lab, "stop", err, false)
	}
	cleanupErr := e.cleanupWorkloadRef(ctx, svc, ref, &lab, "stop")
	if cleanupErr != nil {
		lab.Status = domain.LabFailed
		lab.UpdatedAt = svc.now()
		_ = svc.Store.UpdateCampaignLab(ctx, lab)
		_ = e.appendLabAuditEvent(ctx, svc, lab, lab.PlanID, LabEventFailed, "stop", map[string]any{"error": cleanupErr.Error()})
		return cleanupErr
	}
	lab.Status = domain.LabStopped
	lab.UpdatedAt = svc.now()
	if err := svc.Store.UpdateCampaignLab(ctx, lab); err != nil {
		return fmt.Errorf("engine: mark lab stopped: %w", err)
	}
	return e.appendLabAuditEvent(ctx, svc, lab, lab.PlanID, LabEventStopped, "stop", map[string]any{"workload_id": ref.ID})
}

func (e *Engine) cleanupWorkloadDirect(ctx context.Context, svc *LabService, ref runtime.WorkloadRef, lab domain.CampaignLab, reason string) error {
	if svc.Runtime == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), labCleanupTimeout)
	defer cancel()
	var errs []error
	if err := svc.Runtime.Stop(cctx, ref, true); err != nil {
		errs = append(errs, fmt.Errorf("stop workload: %w", err))
	}
	if err := svc.Runtime.Cleanup(cctx, ref); err != nil {
		errs = append(errs, fmt.Errorf("cleanup workload: %w", err))
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %s", ErrLabRuntimeUnavailable, svc.redactor().RedactString(errors.Join(errs...).Error()))
	}
	_ = e.appendLabAuditEvent(ctx, svc, lab, lab.PlanID, LabEventCleanup, reason, map[string]any{
		"workload_id": ref.ID, "provider": ref.Provider, "cleaned": true,
	})
	return nil
}

func (e *Engine) cleanupWorkloadRef(ctx context.Context, svc *LabService, ref runtime.WorkloadRef, lab *domain.CampaignLab, reason string) error {
	if svc.Runtime == nil {
		return fmt.Errorf("%w: runtime provider is not configured for lab cleanup", ErrLabRuntimeUnavailable)
	}
	if lab == nil {
		return errors.New("engine: lab is nil")
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), labCleanupTimeout)
	defer cancel()
	var errs []error
	if err := svc.Runtime.Stop(cctx, ref, true); err != nil {
		errs = append(errs, fmt.Errorf("stop workload: %w", err))
	}
	if err := svc.Runtime.Cleanup(cctx, ref); err != nil {
		errs = append(errs, fmt.Errorf("cleanup workload: %w", err))
	}
	cleanupErr := errors.Join(errs...)
	refs := decodeRuntimeRefsMap(lab.RuntimeRefsJSON)
	refs["workload_id"] = ref.ID
	refs["provider"] = ref.Provider
	if cleanupErr == nil {
		refs["status"] = "stopped"
		refs["cleaned"] = true
		delete(refs, "cleanup_error")
	} else {
		refs["status"] = "cleanup_failed"
		refs["cleanup_error"] = svc.redactor().RedactString(cleanupErr.Error())
	}
	if refsJSON, encErr := json.Marshal(refs); encErr == nil {
		lab.RuntimeRefsJSON = string(refsJSON)
		lab.UpdatedAt = svc.now()
	}
	payload := map[string]any{"workload_id": ref.ID, "provider": ref.Provider, "cleaned": cleanupErr == nil}
	if cleanupErr != nil {
		payload["error"] = cleanupErr.Error()
		_ = e.appendLabAuditEvent(ctx, svc, *lab, lab.PlanID, LabEventCleanup, reason, payload)
		return fmt.Errorf("%w: %s", ErrLabRuntimeUnavailable, svc.redactor().RedactString(cleanupErr.Error()))
	}
	if err := e.appendLabAuditEvent(ctx, svc, *lab, lab.PlanID, LabEventCleanup, reason, payload); err != nil {
		return err
	}
	return nil
}

func (e *Engine) failLab(ctx context.Context, svc *LabService, lab domain.CampaignLab, action string, cause error, cleanup bool) error {
	if cause == nil {
		cause = errors.New("engine: lab operation failed")
	}
	var cleanupErr error
	if cleanup {
		if ref, ok := labRuntimeRef(lab); ok {
			cleanupErr = e.cleanupWorkloadRef(ctx, svc, ref, &lab, "error")
		}
	}
	lab.Status = domain.LabFailed
	lab.UpdatedAt = svc.now()
	if err := svc.Store.UpdateCampaignLab(ctx, lab); err != nil {
		cause = errors.Join(cause, fmt.Errorf("engine: mark lab failed: %w", err))
	}
	safeErr := svc.redactor().RedactString(cause.Error())
	if err := e.appendLabAuditEvent(ctx, svc, lab, lab.PlanID, LabEventFailed, action, map[string]any{"error": safeErr}); err != nil {
		cause = errors.Join(cause, err)
	}
	if cleanupErr != nil {
		return errors.Join(cause, cleanupErr)
	}
	return cause
}

func (e *Engine) appendLabAuditEvent(ctx context.Context, svc *LabService, lab domain.CampaignLab, planID, kind, action string, extra map[string]any) error {
	if e == nil || svc.Store == nil {
		return errors.New("engine: store is not configured")
	}
	payload := map[string]any{
		"engagement_id": lab.EngagementID,
		"lab_id":        lab.ID,
		"plan_id":       planID,
		"action":        action,
		"status":        string(lab.Status),
	}
	for k, v := range extra {
		payload[k] = v
	}
	return e.appendCampaignAuditEvent(ctx, kind, lab.EngagementID, "", "", payload)
}

func redLabErr(svc *LabService, err error) error {
	if err == nil {
		return nil
	}
	if svc == nil {
		return err
	}
	return errors.New(svc.redactor().RedactString(err.Error()))
}

func encodeLabRuntimeRefs(lab domain.CampaignLab, ref runtime.WorkloadRef, networkName, status string, spec campaign.LabSpec) (string, error) {
	refs := decodeRuntimeRefsMap(lab.RuntimeRefsJSON)
	refs["workload_id"] = ref.ID
	refs["provider"] = ref.Provider
	refs["image_ref"] = ref.ImageRef
	refs["kind"] = string(ref.Kind)
	refs["network"] = networkName
	refs["environment"] = "lab"
	refs["status"] = status
	refs["internal_network"] = true
	refs["external_egress"] = false
	if ref.RunID != "" {
		refs["run_id"] = ref.RunID
	}
	if len(ref.Labels) > 0 {
		refs["labels"] = ref.Labels
	}
	refs["service_name"] = spec.ServiceName
	refs["port"] = spec.Port
	if spec.SourceArtifactID != "" {
		refs["source_artifact_id"] = spec.SourceArtifactID
	}
	raw, err := json.Marshal(refs)
	if err != nil {
		return "", fmt.Errorf("engine: encode lab runtime refs: %w", err)
	}
	return string(raw), nil
}

func decodeRuntimeRefsMap(raw string) map[string]any {
	out := map[string]any{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return out
	}
	if obj, ok := v.(map[string]any); ok {
		for k, val := range obj {
			out[k] = val
		}
	}
	return out
}

func labRuntimeRef(lab domain.CampaignLab) (runtime.WorkloadRef, bool) {
	refs := decodeRuntimeRefsMap(lab.RuntimeRefsJSON)
	id, _ := refs["workload_id"].(string)
	if strings.TrimSpace(id) == "" {
		return runtime.WorkloadRef{}, false
	}
	provider, _ := refs["provider"].(string)
	imageRef, _ := refs["image_ref"].(string)
	kind, _ := refs["kind"].(string)
	runID, _ := refs["run_id"].(string)
	labels := map[string]string{}
	if raw, ok := refs["labels"].(map[string]any); ok {
		for k, v := range raw {
			if s, ok := v.(string); ok {
				labels[k] = s
			}
		}
	}
	ref := runtime.WorkloadRef{
		ID:           id,
		Provider:     provider,
		EngagementID: lab.EngagementID,
		RunID:        runID,
		Kind:         runtime.WorkloadKind(kind),
		ImageRef:     imageRef,
		Labels:       labels,
		Running:      true,
		Cleanup:      runtime.CleanupSpec{Remove: true},
	}
	if wkind, ok := refs["workload_kind"].(string); ok && wkind != "" {
		ref.Kind = runtime.WorkloadKind(wkind)
	}
	return ref, true
}

func encodeSeedCredentialRefs(spec campaign.LabSpec) string {
	refs := make([]string, 0, len(spec.SeedAccounts))
	for _, seed := range spec.SeedAccounts {
		if ref := strings.TrimSpace(seed.CredentialRef); ref != "" {
			refs = append(refs, ref)
		}
	}
	return encodeStringArray(refs)
}

func encodeStringArray(values []string) string {
	if values == nil {
		values = []string{}
	}
	raw, err := json.Marshal(values)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

func decodeStringArray(raw string) []string {
	var out []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &out); err != nil {
		return nil
	}
	return out
}

func appendUniqueString(values []string, add string) []string {
	if add == "" {
		return values
	}
	for _, v := range values {
		if v == add {
			return values
		}
	}
	return append(values, add)
}
