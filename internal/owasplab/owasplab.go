// Package owasplab provides the machine-readable OWASP Top 10 2021
// validation-lab map embedded in the binary. It is pure stdlib and contains
// no secrets or target credentials: the map documents which deliberately
// vulnerable local lab apps, existing/planned harness tools, workflow steps,
// expected evidence, report sections, generic ATT&CK techniques and training
// capture signals apply to each OWASP Top 10 category and to the end-to-end
// validation chains.
package owasplab

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
)

//go:embed labmap.json
var labMapJSON []byte

const (
	StatusExisting = "existing"
	StatusPlanned  = "planned"

	ProfileName = "lab-owasp10"
	// BenchProfileName is the opt-in benchmark lab profile (DVWA, bWAPP). Its
	// apps track upstream :latest rather than a pinned digest, so they are
	// validated less strictly than the reproducible lab-owasp10 apps.
	BenchProfileName = "lab-bench"
	MapVersion       = "1"
)

// CapturePlan describes what the validation run must capture for private
// model training when the engagement uses trace_capture_mode=full.
type CapturePlan struct {
	Mode      string   `json:"mode"`
	Signals   []string `json:"signals"`
	Redaction string   `json:"redaction"`
}

// LabEntry points to one concrete challenge or lesson in a local lab app.
// Endpoints use the default localhost URLs; override host ports for local
// verification when defaults are occupied.
type LabEntry struct {
	App       string `json:"app"`
	Endpoint  string `json:"endpoint"`
	Challenge string `json:"challenge"`
	Hint      string `json:"hint"`
}

// ToolRef is one harness tool reference. Status is "existing" (present at
// the map's baseline commit) or "planned" (named in a committed plan).
type ToolRef struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Source string `json:"source"`
	Note   string `json:"note"`
}

// Category is one OWASP Top 10 2021 category (A01..A10).
type Category struct {
	ID               string      `json:"id"`
	Name             string      `json:"name"`
	Summary          string      `json:"summary"`
	Labs             []LabEntry  `json:"labs"`
	ExistingTools    []ToolRef   `json:"existing_tools"`
	PlannedTools     []ToolRef   `json:"planned_tools"`
	WorkflowSteps    []string    `json:"workflow_steps"`
	ExpectedEvidence []string    `json:"expected_evidence"`
	ReportSection    string      `json:"report_section"`
	AttckTechniques  []string    `json:"attck_techniques"`
	TrainingCapture  CapturePlan `json:"training_capture"`
}

// App describes one local OWASP lab target service.
type App struct {
	Name            string   `json:"name"`
	Title           string   `json:"title"`
	Service         string   `json:"service"`
	Profile         string   `json:"profile"`
	Image           string   `json:"image"`
	Project         string   `json:"project"`
	LicenseNote     string   `json:"license_note"`
	InternalURL     string   `json:"internal_url"`
	LocalhostURL    string   `json:"localhost_url"`
	HealthPath      string   `json:"health_path"`
	HealthExpect    string   `json:"health_expect"`
	VersionNote     string   `json:"version_note"`
	DefaultAccounts []string `json:"default_accounts"`
	Notes           string   `json:"notes,omitempty"`
}

// ChainStep is one step of a validation chain.
type ChainStep struct {
	Order           int      `json:"order"`
	Stage           string   `json:"stage"`
	Role            string   `json:"role,omitempty"`
	Action          string   `json:"action"`
	Tools           []string `json:"tools"`
	Status          string   `json:"status"`
	Evidence        string   `json:"evidence"`
	TrainingCapture string   `json:"training_capture"`
}

// Chain is an ordered validation workflow (for example supervisor -> planner
// -> worker -> tool -> poc -> verify -> report -> graph -> training).
type Chain struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Steps       []ChainStep `json:"steps"`
}

// Map is the root document of the embedded OWASP Top 10 lab map.
type Map struct {
	Version   string     `json:"version"`
	Generated string     `json:"generated"`
	Scope     string     `json:"scope"`
	Note      string     `json:"note"`
	Apps      []App      `json:"apps"`
	Top10     []Category `json:"top10"`
	Chains    []Chain    `json:"chains"`
}

var (
	categoryIDPattern = regexp.MustCompile(`^A(0[1-9]|10)$`)
	attckIDPattern    = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
	toolNamePattern   = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	imageDigestPat    = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	planSourcePat     = regexp.MustCompile(`^docs/superpowers/plans/[0-9]{4}-[0-9]{2}-[0-9]{2}-.+\.md$`)
)

var loaded = mustLoad(labMapJSON)

func mustLoad(raw []byte) Map {
	var m Map
	if err := json.Unmarshal(raw, &m); err != nil {
		panic(fmt.Sprintf("owasplab: invalid embedded labmap.json: %v", err))
	}
	if err := ValidateMap(m); err != nil {
		panic(fmt.Sprintf("owasplab: embedded labmap.json failed validation: %v", err))
	}
	return m
}

// Data returns a copy of the canonical embedded labmap.json bytes.
func Data() []byte {
	return append([]byte(nil), labMapJSON...)
}

// Categories returns a deep copy of all top10 categories ordered A01..A10.
func Categories() []Category {
	out := make([]Category, len(loaded.Top10))
	for i, c := range loaded.Top10 {
		out[i] = cloneCategory(c)
	}
	return out
}

// FindCategory returns the category with the given id (A01..A10, case-insensitive).
// Go does not allow a type and a function with the same package-level name,
// so the lookup is FindCategory while the type keeps the requested name Category.
func FindCategory(id string) (Category, bool) {
	normalized := strings.ToUpper(strings.TrimSpace(id))
	for _, c := range loaded.Top10 {
		if c.ID == normalized {
			return cloneCategory(c), true
		}
	}
	return Category{}, false
}

// FindApp returns the lab app matching name or compose service name
// (case-insensitive: juice-shop/lab, webgoat/lab-webgoat,
// wrongsecrets/lab-wrongsecrets). The type keeps the requested name App;
// Go does not allow a same-named lookup function in the same package.
func FindApp(name string) (App, bool) {
	normalized := strings.ToLower(strings.TrimSpace(name))
	for _, a := range loaded.Apps {
		if normalized == strings.ToLower(a.Name) || normalized == strings.ToLower(a.Service) {
			return applyRuntimeOverrides(cloneApp(a)), true
		}
	}
	return App{}, false
}

// applyRuntimeOverrides applies the same lab-net IP overrides honored by
// compose.yaml/scripts/owasp-lab.sh (PWNIX_LAB_IP, PWNIX_OWASP_WEBGOAT_IP,
// PWNIX_OWASP_WRONGSECRETS_IP) to an app copy. Default behavior is unchanged
// when the environment variables are unset.
func applyRuntimeOverrides(a App) App {
	var envKey string
	switch strings.ToLower(strings.TrimSpace(a.Name)) {
	case "juice-shop":
		envKey = "PWNIX_LAB_IP"
	case "webgoat":
		envKey = "PWNIX_OWASP_WEBGOAT_IP"
	case "wrongsecrets":
		envKey = "PWNIX_OWASP_WRONGSECRETS_IP"
	}
	ip := strings.TrimSpace(os.Getenv(envKey))
	if envKey == "" || ip == "" || net.ParseIP(ip) == nil {
		return a
	}
	u, err := url.Parse(a.InternalURL)
	if err != nil || u.Hostname() == "" {
		return a
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	u.Host = net.JoinHostPort(ip, port)
	a.InternalURL = u.String()
	return a
}

// Apps returns a deep copy of all lab apps.
func Apps() []App {
	out := make([]App, len(loaded.Apps))
	for i, a := range loaded.Apps {
		out[i] = applyRuntimeOverrides(cloneApp(a))
	}
	return out
}

// Chains returns a deep copy of all validation chains.
func Chains() []Chain {
	out := make([]Chain, len(loaded.Chains))
	for i, c := range loaded.Chains {
		out[i] = cloneChain(c)
	}
	return out
}

// FindChain returns the validation chain with the given id. The type keeps
// the requested name Chain; Go does not allow a same-named lookup function.
func FindChain(id string) (Chain, bool) {
	normalized := strings.TrimSpace(id)
	for _, c := range loaded.Chains {
		if strings.EqualFold(c.ID, normalized) {
			return cloneChain(c), true
		}
	}
	return Chain{}, false
}

// Map returns a deep copy of the full embedded map.
func Get() Map {
	out := Map{
		Version:   loaded.Version,
		Generated: loaded.Generated,
		Scope:     loaded.Scope,
		Note:      loaded.Note,
		Apps:      Apps(),
		Top10:     Categories(),
		Chains:    Chains(),
	}
	return out
}

// Validate validates the embedded canonical map.
func Validate() error {
	return ValidateMap(loaded)
}

// Parse decodes and validates a lab map document (used by tests and tools to
// ensure copies such as docs/guides/owasp-top10-lab.map.json do not drift).
func Parse(raw []byte) (Map, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m Map
	if err := dec.Decode(&m); err != nil {
		return Map{}, fmt.Errorf("decode lab map: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Map{}, errors.New("decode lab map: trailing JSON data")
	}
	if err := ValidateMap(m); err != nil {
		return Map{}, err
	}
	return m, nil
}

// ValidateMap rejects malformed or incomplete lab maps: unknown category IDs,
// duplicates, non A01-A10 entries, missing apps/fields, invalid tool statuses
// or malformed planned/internal source paths (repo existence is checked by
// TestToolSourcesExistInRepo because ValidateMap has no filesystem context).
func ValidateMap(m Map) error {
	if strings.TrimSpace(m.Version) == "" {
		return errors.New("map version is required")
	}
	if strings.TrimSpace(m.Generated) == "" {
		return errors.New("map generated date is required")
	}
	if strings.TrimSpace(m.Scope) == "" || strings.TrimSpace(m.Note) == "" {
		return errors.New("map scope and note are required")
	}
	if len(m.Apps) == 0 {
		return errors.New("map must declare at least one app")
	}
	appNames := map[string]bool{}
	services := map[string]bool{}
	for i, a := range m.Apps {
		if err := validateApp(a); err != nil {
			return fmt.Errorf("apps[%d]: %w", i, err)
		}
		key := strings.ToLower(a.Name)
		if appNames[key] {
			return fmt.Errorf("duplicate app %q", a.Name)
		}
		appNames[key] = true
		if services[a.Service] {
			return fmt.Errorf("duplicate app service %q", a.Service)
		}
		services[a.Service] = true
	}
	if len(m.Top10) != 10 {
		return fmt.Errorf("top10 must contain exactly 10 categories A01-A10, got %d", len(m.Top10))
	}
	seen := make(map[string]bool, 10)
	for i, c := range m.Top10 {
		if err := validateCategory(c, appNames); err != nil {
			return fmt.Errorf("top10[%s]: %w", c.ID, err)
		}
		if !categoryIDPattern.MatchString(c.ID) {
			return fmt.Errorf("unknown category id %q (must be A01..A10)", c.ID)
		}
		if seen[c.ID] {
			return fmt.Errorf("duplicate category id %q", c.ID)
		}
		seen[c.ID] = true
		want := fmt.Sprintf("A%02d", i+1)
		if c.ID != want {
			return fmt.Errorf("top10 must be ordered A01..A10: position %d has %s, want %s", i, c.ID, want)
		}
	}
	if len(m.Chains) == 0 {
		return errors.New("map must declare at least one chain")
	}
	chainIDs := map[string]bool{}
	for i, ch := range m.Chains {
		if err := validateChain(ch); err != nil {
			return fmt.Errorf("chains[%d]: %w", i, err)
		}
		if chainIDs[ch.ID] {
			return fmt.Errorf("duplicate chain id %q", ch.ID)
		}
		chainIDs[ch.ID] = true
	}
	return nil
}

func validateApp(a App) error {
	for name, v := range map[string]string{
		"name":          a.Name,
		"title":         a.Title,
		"service":       a.Service,
		"profile":       a.Profile,
		"image":         a.Image,
		"project":       a.Project,
		"license_note":  a.LicenseNote,
		"internal_url":  a.InternalURL,
		"localhost_url": a.LocalhostURL,
		"health_path":   a.HealthPath,
		"health_expect": a.HealthExpect,
		"version_note":  a.VersionNote,
	} {
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("missing field %s", name)
		}
	}
	if a.Profile != ProfileName && a.Profile != BenchProfileName {
		return fmt.Errorf("app %q profile must be %q or %q", a.Name, ProfileName, BenchProfileName)
	}
	// Reproducible lab-owasp10 apps must be digest-pinned; opt-in lab-bench
	// apps (DVWA/bWAPP) track :latest and are exempt from the digest pin.
	if a.Profile == ProfileName && !imageDigestPat.MatchString(a.Image) {
		return fmt.Errorf("app %q image must be pinned by @sha256 digest", a.Name)
	}
	if !strings.HasPrefix(a.InternalURL, "http://") || !strings.HasPrefix(a.LocalhostURL, "http://127.0.0.1:") {
		return fmt.Errorf("app %q URLs must use http and localhost binding", a.Name)
	}
	if !strings.HasPrefix(a.HealthPath, "/") {
		return fmt.Errorf("app %q health_path must start with /", a.Name)
	}
	if len(a.DefaultAccounts) == 0 {
		return fmt.Errorf("app %q must document default_accounts (or explicitly state none)", a.Name)
	}
	for _, acct := range a.DefaultAccounts {
		if strings.TrimSpace(acct) == "" {
			return fmt.Errorf("app %q has empty default_accounts entry", a.Name)
		}
	}
	return nil
}

func validateCategory(c Category, apps map[string]bool) error {
	if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Summary) == "" {
		return errors.New("name and summary are required")
	}
	if len(c.Labs) == 0 {
		return errors.New("at least one lab entry is required")
	}
	for i, l := range c.Labs {
		if strings.TrimSpace(l.App) == "" || strings.TrimSpace(l.Endpoint) == "" ||
			strings.TrimSpace(l.Challenge) == "" || strings.TrimSpace(l.Hint) == "" {
			return fmt.Errorf("labs[%d] has missing app/endpoint/challenge/hint", i)
		}
		if !apps[strings.ToLower(l.App)] {
			return fmt.Errorf("labs[%d] references unknown app %q", i, l.App)
		}
		if !strings.HasPrefix(l.Endpoint, "http://") {
			return fmt.Errorf("labs[%d] endpoint must start with http://", i)
		}
	}
	if len(c.ExistingTools) == 0 {
		return errors.New("existing_tools must contain at least one tool")
	}
	if err := validateTools(c.ExistingTools, StatusExisting); err != nil {
		return fmt.Errorf("existing_tools: %w", err)
	}
	if c.PlannedTools == nil {
		return errors.New("planned_tools must be an array (may be empty)")
	}
	if err := validateTools(c.PlannedTools, StatusPlanned); err != nil {
		return fmt.Errorf("planned_tools: %w", err)
	}
	seenTools := map[string]bool{}
	for _, t := range append(append([]ToolRef{}, c.ExistingTools...), c.PlannedTools...) {
		if seenTools[t.Name] {
			return fmt.Errorf("duplicate tool reference %q", t.Name)
		}
		seenTools[t.Name] = true
	}
	if len(c.WorkflowSteps) == 0 {
		return errors.New("workflow_steps must not be empty")
	}
	for i, s := range c.WorkflowSteps {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("workflow_steps[%d] is empty", i)
		}
	}
	if len(c.ExpectedEvidence) == 0 {
		return errors.New("expected_evidence must not be empty")
	}
	for i, s := range c.ExpectedEvidence {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("expected_evidence[%d] is empty", i)
		}
	}
	if strings.TrimSpace(c.ReportSection) == "" {
		return errors.New("report_section is required")
	}
	if len(c.AttckTechniques) == 0 {
		return errors.New("attck_techniques must not be empty")
	}
	for i, id := range c.AttckTechniques {
		if !attckIDPattern.MatchString(id) {
			return fmt.Errorf("attck_techniques[%d] %q is not a valid ATT&CK technique ID", i, id)
		}
	}
	if err := validateCapturePlan(c.TrainingCapture); err != nil {
		return fmt.Errorf("training_capture: %w", err)
	}
	return nil
}

func validateTools(tools []ToolRef, wantStatus string) error {
	for i, t := range tools {
		if !toolNamePattern.MatchString(t.Name) {
			return fmt.Errorf("[%d] invalid tool name %q", i, t.Name)
		}
		if t.Status != StatusExisting && t.Status != StatusPlanned {
			return fmt.Errorf("tool %q status %q must be existing or planned", t.Name, t.Status)
		}
		if t.Status != wantStatus {
			return fmt.Errorf("tool %q status %q does not match list status %q", t.Name, t.Status, wantStatus)
		}
		if strings.TrimSpace(t.Source) == "" {
			return fmt.Errorf("tool %q source is required", t.Name)
		}
		if t.Status == StatusPlanned && !planSourcePat.MatchString(t.Source) {
			return fmt.Errorf("planned tool %q source %q must reference a docs/superpowers/plans/*.md plan", t.Name, t.Source)
		}
		if t.Status == StatusExisting && !strings.HasPrefix(t.Source, "internal/") {
			return fmt.Errorf("existing tool %q source %q must point into internal/", t.Name, t.Source)
		}
		if strings.TrimSpace(t.Note) == "" {
			return fmt.Errorf("tool %q note is required", t.Name)
		}
	}
	return nil
}

func validateCapturePlan(c CapturePlan) error {
	if c.Mode != "full" {
		return fmt.Errorf("mode must be %q for private training capture, got %q", "full", c.Mode)
	}
	if len(c.Signals) == 0 {
		return errors.New("signals must not be empty")
	}
	for i, s := range c.Signals {
		if strings.TrimSpace(s) == "" {
			return fmt.Errorf("signals[%d] is empty", i)
		}
	}
	if strings.TrimSpace(c.Redaction) == "" {
		return errors.New("redaction is required")
	}
	return nil
}

func validateChain(ch Chain) error {
	if strings.TrimSpace(ch.ID) == "" || !toolNamePattern.MatchString(ch.ID) {
		return fmt.Errorf("invalid chain id %q (lowercase letters, digits, underscore)", ch.ID)
	}
	if strings.TrimSpace(ch.Name) == "" || strings.TrimSpace(ch.Description) == "" {
		return errors.New("name and description are required")
	}
	if len(ch.Steps) == 0 {
		return errors.New("steps must not be empty")
	}
	seenOrders := map[int]bool{}
	for i, s := range ch.Steps {
		if s.Order <= 0 {
			return fmt.Errorf("steps[%d] order must be positive", i)
		}
		if i > 0 && s.Order <= ch.Steps[i-1].Order {
			return fmt.Errorf("steps[%d] order %d must be greater than previous %d", i, s.Order, ch.Steps[i-1].Order)
		}
		if seenOrders[s.Order] {
			return fmt.Errorf("duplicate step order %d", s.Order)
		}
		seenOrders[s.Order] = true
		for name, v := range map[string]string{
			"stage": s.Stage, "action": s.Action, "status": s.Status,
			"evidence": s.Evidence, "training_capture": s.TrainingCapture,
		} {
			if strings.TrimSpace(v) == "" {
				return fmt.Errorf("steps[%d] missing field %s", i, name)
			}
		}
		if s.Status != StatusExisting && s.Status != StatusPlanned {
			return fmt.Errorf("steps[%d] status %q must be existing or planned", i, s.Status)
		}
		if len(s.Tools) == 0 {
			return fmt.Errorf("steps[%d] tools must not be empty", i)
		}
		for j, t := range s.Tools {
			if strings.TrimSpace(t) == "" {
				return fmt.Errorf("steps[%d] tools[%d] is empty", i, j)
			}
		}
	}
	return nil
}

func cloneCategory(c Category) Category {
	out := c
	out.Labs = append([]LabEntry(nil), c.Labs...)
	out.ExistingTools = append([]ToolRef(nil), c.ExistingTools...)
	if c.PlannedTools != nil {
		out.PlannedTools = append([]ToolRef{}, c.PlannedTools...)
	}
	out.WorkflowSteps = append([]string(nil), c.WorkflowSteps...)
	out.ExpectedEvidence = append([]string(nil), c.ExpectedEvidence...)
	out.AttckTechniques = append([]string(nil), c.AttckTechniques...)
	out.TrainingCapture.Signals = append([]string(nil), c.TrainingCapture.Signals...)
	return out
}

func cloneApp(a App) App {
	out := a
	out.DefaultAccounts = append([]string(nil), a.DefaultAccounts...)
	return out
}

func cloneChain(ch Chain) Chain {
	out := ch
	out.Steps = make([]ChainStep, len(ch.Steps))
	for i, s := range ch.Steps {
		s.Tools = append([]string(nil), s.Tools...)
		out.Steps[i] = s
	}
	return out
}
