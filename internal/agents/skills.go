package agents

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

// skillSchemaVersion is the version prefix shared by every embedded skill and
// by PromptSchemaVersion. The aggregate suffix is the hash of all embedded
// skill content hashes, so any skill edit changes the recorded prompt version.
const skillSchemaVersion = "v3-campaign-concierge-1"

// Skill is one immutable embedded role skill or shared doctrine. Content is
// compiled into the binary; there is no runtime file, DB or environment
// override.
type Skill struct {
	Role    string
	Version string
	Hash    string
	Content string
}

//go:embed skills
var embeddedSkillsFS embed.FS

var roleSkillAllowlist = map[string]struct{}{
	RoleSupervisor:           {},
	RolePlanner:              {},
	RoleRecon:                {},
	RoleAnalyst:              {},
	RoleExploit:              {},
	RoleVerifier:             {},
	RoleLabReplay:            {},
	RoleREAAnalyst:           {},
	RoleReporter:             {},
	RoleCurator:              {},
	RoleAPTOperator:          {},
	RoleExploitResearcher:    {},
	RoleAutonomousSupervisor: {},
}

var roleSkillNames = []string{
	RoleSupervisor,
	RolePlanner,
	RoleRecon,
	RoleAnalyst,
	RoleExploit,
	RoleVerifier,
	RoleLabReplay,
	RoleREAAnalyst,
	RoleReporter,
	RoleCurator,
	RoleAPTOperator,
	RoleExploitResearcher,
	RoleAutonomousSupervisor,
}

// sharedDoctrineOrder fixes the composition order of shared doctrines before
// the role skill. The required boundary-first order is preserved: immutable
// core -> role-boundaries -> impact-escalation -> lab-opsec ->
// reverse-engineering -> evidence-capture -> role skill -> output schema.
var sharedDoctrineOrder = []string{
	"shared/role-boundaries",
	"shared/impact-escalation",
	"shared/lab-opsec",
	"shared/reverse-engineering",
	"shared/evidence-capture",
	"shared/anti-forensics",
}

// embeddedSkillTable is the read-only compiled skill table. It is loaded once
// at package initialization and is never mutated after loading.
var embeddedSkillTable = mustLoadEmbeddedSkills()

// PromptSchemaVersion identifies the prompt/tool schema version propagated to
// every agent gateway call so captured trajectories can be filtered by prompt
// version. The suffix is the first 12 hex characters of the aggregate SHA-256
// hash over all embedded role skills and shared doctrines.
var PromptSchemaVersion = skillSchemaVersion + "-" + allSkillsHash()[:12]

func mustLoadEmbeddedSkills() map[string]Skill {
	table, err := loadEmbeddedSkills()
	if err != nil {
		panic(fmt.Sprintf("agents: load embedded skills: %v", err))
	}
	return table
}

func loadEmbeddedSkills() (map[string]Skill, error) {
	expected := make(map[string]struct{}, len(sharedDoctrineOrder)+len(roleSkillNames))
	for _, name := range sharedDoctrineOrder {
		expected[name] = struct{}{}
	}
	for _, name := range roleSkillNames {
		if _, ok := roleSkillAllowlist[name]; !ok {
			return nil, fmt.Errorf("role %q not in allowlist", name)
		}
		expected[name] = struct{}{}
	}

	table := make(map[string]Skill, len(expected))
	err := fs.WalkDir(embeddedSkillsFS, "skills", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		key := strings.TrimPrefix(path, "skills/")
		if !strings.HasSuffix(key, ".md") {
			return fmt.Errorf("unexpected non-markdown skill file %q", key)
		}
		key = strings.TrimSuffix(key, ".md")
		if _, ok := expected[key]; !ok {
			return fmt.Errorf("unexpected embedded skill %q", key)
		}
		data, err := embeddedSkillsFS.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %q: %w", key, err)
		}
		content := string(data)
		if strings.TrimSpace(content) == "" {
			return fmt.Errorf("embedded skill %q is empty", key)
		}
		sum := sha256.Sum256(data)
		skill := Skill{
			Role:    key,
			Version: skillSchemaVersion,
			Hash:    hex.EncodeToString(sum[:]),
			Content: content,
		}
		if want := skillHeading(key); !strings.Contains(content, want) {
			return fmt.Errorf("embedded skill %q missing expected heading %q", key, want)
		}
		table[key] = skill
		return nil
	})
	if err != nil {
		return nil, err
	}
	for key := range expected {
		if _, ok := table[key]; !ok {
			return nil, fmt.Errorf("missing embedded skill %q", key)
		}
	}
	if len(table) != len(expected) {
		return nil, fmt.Errorf("embedded skill count %d != expected %d", len(table), len(expected))
	}
	return table, nil
}

var sharedSkillHeadings = map[string]string{
	"shared/role-boundaries":     "# ROLE BOUNDARIES DOCTRINE",
	"shared/impact-escalation":   "# IMPACT ESCALATION DOCTRINE",
	"shared/lab-opsec":           "# LAB-FIRST OPSEC DOCTRINE",
	"shared/reverse-engineering": "# REVERSE ENGINEERING DOCTRINE",
	"shared/evidence-capture":    "# EVIDENCE CAPTURE DOCTRINE",
	"shared/anti-forensics":      "# ANTI-FORENSICS DOCTRINE",
}

func skillHeading(key string) string {
	if heading, ok := sharedSkillHeadings[key]; ok {
		return heading
	}
	return "# " + strings.ToUpper(key) + " ROLE SKILL"
}

func cloneSkill(s Skill) Skill {
	s.Content = strings.Clone(s.Content)
	s.Role = strings.Clone(s.Role)
	s.Version = strings.Clone(s.Version)
	s.Hash = strings.Clone(s.Hash)
	return s
}

// EmbeddedSkills returns a deep copy of all embedded skills keyed by
// "shared/<name>" for shared doctrines and by role name for role skills.
// Mutating the returned map or values never mutates the embedded table.
func EmbeddedSkills() map[string]Skill {
	out := make(map[string]Skill, len(embeddedSkillTable))
	for key, skill := range embeddedSkillTable {
		out[key] = cloneSkill(skill)
	}
	return out
}

func normalizeSkillRole(role string) string {
	return strings.ToLower(strings.TrimSpace(role))
}

// RoleSkill returns the embedded role skill for an allowlisted role. Input is
// trimmed and lowercased; unknown, empty, path-like or mismatched entries fail
// closed with an error and zero Skill.
func RoleSkill(role string) (Skill, error) {
	normalized := normalizeSkillRole(role)
	if normalized == "" {
		return Skill{}, errors.New("agents: role skill name is required")
	}
	if _, ok := roleSkillAllowlist[normalized]; !ok {
		return Skill{}, fmt.Errorf("agents: unknown role skill %q", sanitizeToken(normalized, "unknown"))
	}
	skill, ok := embeddedSkillTable[normalized]
	if !ok {
		return Skill{}, fmt.Errorf("agents: role skill %q is not embedded", normalized)
	}
	if skill.Role != normalized {
		return Skill{}, fmt.Errorf("agents: role skill mismatch for %q", normalized)
	}
	if strings.TrimSpace(skill.Content) == "" || len(skill.Hash) != 64 {
		return Skill{}, fmt.Errorf("agents: role skill %q is invalid", normalized)
	}
	return cloneSkill(skill), nil
}

// ComposeSystemPrompt composes the immutable harness core, shared doctrines,
// the requested role skill and the optional output schema in deterministic
// order. The output schema, when non-empty, is always appended last.
func ComposeSystemPrompt(role, core, outputSchema string) (string, Skill, error) {
	skill, err := RoleSkill(role)
	if err != nil {
		return "", Skill{}, err
	}
	parts := make([]string, 0, len(sharedDoctrineOrder)+3)
	if trimmed := strings.TrimSpace(core); trimmed != "" {
		parts = append(parts, trimmed)
	}
	for _, name := range sharedDoctrineOrder {
		doctrine, ok := embeddedSkillTable[name]
		if !ok || doctrine.Role != name || strings.TrimSpace(doctrine.Content) == "" || len(doctrine.Hash) != 64 {
			return "", Skill{}, fmt.Errorf("agents: shared doctrine %q is unavailable", name)
		}
		parts = append(parts, strings.TrimSpace(doctrine.Content))
	}
	parts = append(parts, strings.TrimSpace(skill.Content))
	if trimmed := strings.TrimSpace(outputSchema); trimmed != "" {
		parts = append(parts, trimmed)
	}
	return strings.Join(parts, "\n\n"), skill, nil
}

// allSkillsHash returns the deterministic SHA-256 hex digest over all embedded
// skill keys and content hashes. It changes whenever any embedded skill changes.
func allSkillsHash() string {
	keys := make([]string, 0, len(embeddedSkillTable))
	for key := range embeddedSkillTable {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, key := range keys {
		skill := embeddedSkillTable[key]
		// Length-prefixed fields avoid ambiguity between key/hash boundaries.
		fmt.Fprintf(h, "%d:%s\x00%d:%s\x00%d:%s\x00%d:%s\x00", len(key), key, len(skill.Role), skill.Role, len(skill.Version), skill.Version, len(skill.Hash), skill.Hash)
	}
	return hex.EncodeToString(h.Sum(nil))
}
