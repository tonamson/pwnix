// Package argvrunner implements the no-shell structured plan runner used by
// the gated_bash tool. It verifies a canonical plan file hash, re-validates
// the plan structure fail-closed, and executes Simple/Pipeline/Sequence plans
// directly via os/exec without invoking any shell or performing expansion.
package argvrunner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// DefaultPlanPath is the fixed read-only plan path inside the sandbox.
	DefaultPlanPath = "/work/plan.json"
	// DefaultWorkDir is the fixed child working directory.
	DefaultWorkDir = "/work"
	// DefaultOutDir is the fixed safe redirect parent directory.
	DefaultOutDir = "/work/out"
	// FixedPath is the fixed absolute PATH used to resolve executables.
	FixedPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	// DefaultMaxOutputBytes bounds total runner stdout/stderr/redirect output.
	DefaultMaxOutputBytes = 262144
	// MaxPlanBytes bounds the canonical plan JSON file size.
	MaxPlanBytes = 256 * 1024
	// MaxTimeoutSeconds bounds plan timeout_seconds defense-in-depth.
	MaxTimeoutSeconds = 3600

	// ExitOK is a successful run.
	ExitOK = 0
	// ExitError is a runner I/O/redirect/execution setup failure.
	ExitError = 1
	// ExitUsage is a usage, plan verification, or plan validation failure.
	ExitUsage = 2
	// ExitTimeout is returned when the plan timeout expires.
	ExitTimeout = 124
	// ExitOutputLimit is returned when the bounded output cap is exceeded.
	ExitOutputLimit = 125
	// ExitCannotExecute is returned when an executable is not allowed or not executable.
	ExitCannotExecute = 126
	// ExitNotFound is returned when an executable cannot be found.
	ExitNotFound = 127
	// ExitCanceled is returned when the parent context is canceled.
	ExitCanceled = 130
)

var fixedPathDirs = []string{
	"/usr/local/sbin",
	"/usr/local/bin",
	"/usr/sbin",
	"/usr/bin",
	"/sbin",
	"/bin",
}

var (
	commandNamePattern   = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,63}$`)
	outputParserPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	safeLeafPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	approvalClassRegexp  = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	inputArtifactIDRegex = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

// defaultAllowedCommands is the runner's defense-in-depth command allowlist
// matching the initial gated_bash registry. A future rule must be added here
// explicitly as well as to the server-side registry.
var defaultAllowedCommands = map[string]bool{
	"curl":    true,
	"openssl": true,
}

// deniedCommandNames mirrors the closed parser/registry deny list as
// defense-in-depth: even a tampered plan must never execute a shell,
// interpreter, or dangerous utility through the runner.
var deniedCommandNames = map[string]bool{
	"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true, "csh": true,
	"tcsh": true, "fish": true, "ash": true, "busybox": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true,
	"php": true, "node": true, "nodejs": true, "lua": true, "awk": true, "gawk": true,
	"mawk": true, "sed": true,
	"env": true, "xargs": true, "find": true, "sudo": true, "doas": true, "su": true,
	"tee": true, "dd": true, "mount": true, "umount": true, "chmod": true, "chown": true,
	"chgrp": true, "rm": true, "rmdir": true, "mv": true, "cp": true, "ln": true,
	"nc": true, "ncat": true, "netcat": true, "socat": true, "ssh": true, "scp": true,
	"sftp": true, "rsync": true, "git": true, "make": true,
	"eval": true, "exec": true, "source": true, "command": true, "builtin": true,
	"cd": true, "export": true, "unset": true, "set": true, "shopt": true, "trap": true,
	"umask": true, "alias": true, "declare": true, "typeset": true, "read": true,
	"printf": true, "echo": true, "cat": true, "head": true, "tail": true, "grep": true,
	"cut": true, "tr": true, "sort": true, "uniq": true, "wc": true, "tar": true,
	"gzip": true, "gunzip": true, "unzip": true, "zip": true, "kill": true, "pkill": true,
	"killall": true, "ps": true, "top": true, "systemctl": true, "service": true,
	"crontab": true, "at": true, "batch": true, "nohup": true, "screen": true, "tmux": true,
}

var proxyEnvKeys = []string{
	"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
	"http_proxy", "https_proxy", "all_proxy",
}

var noProxyEnvKeys = []string{"NO_PROXY", "no_proxy"}

// Plan wire structs mirror the canonical argvgate Plan JSON schema. They are
// intentionally duplicated so the runner does not depend on policy/catalog
// packages and re-validates every security-relevant field itself.
type plan struct {
	SchemaVersion    int                `json:"schema_version"`
	Tool             string             `json:"tool"`
	Command          planCommand        `json:"command"`
	Segments         []planSegment      `json:"segments"`
	Targets          []string           `json:"targets"`
	NetworkMode      string             `json:"network_mode"`
	Gateway          *planGateway       `json:"gateway,omitempty"`
	TimeoutSeconds   int                `json:"timeout_seconds"`
	Image            string             `json:"image"`
	Risk             string             `json:"risk"`
	ApprovalClass    string             `json:"approval_class"`
	RequiresApproval bool               `json:"requires_approval"`
	Redirects        []planRedirect     `json:"redirects"`
	ScopeCheck       []planScopeCheck   `json:"scope_check"`
	ScopeRulesSHA256 string             `json:"scope_rules_sha256"`
	RateRulesSHA256  string             `json:"rate_rules_sha256"`
	OutputParser     string             `json:"output_parser"`
	InputArtifact    *planInputArtifact `json:"input_artifact,omitempty"`
	LabProfile       string             `json:"lab_profile,omitempty"`
	LabOnly          bool               `json:"lab_only,omitempty"`
}

type planInputArtifact struct {
	ID     string `json:"artifact_id"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type planCommand struct {
	Kind      string           `json:"kind"`
	Segments  []planCommandSeg `json:"segments"`
	Ops       []string         `json:"ops"`
	Redirects []planRedirect   `json:"redirects"`
}

type planCommandSeg struct {
	Argv      []string       `json:"argv"`
	Env       []planEnv      `json:"env"`
	Redirects []planRedirect `json:"redirects"`
}

type planEnv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type planRedirect struct {
	Fd     int    `json:"fd"`
	Op     string `json:"op"`
	Target string `json:"target"`
}

type planSegment struct {
	Index              int            `json:"index"`
	Name               string         `json:"name"`
	Executable         string         `json:"executable"`
	Argv               []string       `json:"argv"`
	Env                []planEnv      `json:"env"`
	Redirects          []planRedirect `json:"redirects"`
	Targets            []string       `json:"targets"`
	NetworkMode        string         `json:"network_mode"`
	Risk               string         `json:"risk"`
	ApprovalClass      string         `json:"approval_class"`
	RequiresApproval   bool           `json:"requires_approval"`
	RequiresCredential bool           `json:"requires_credential"`
	OutputParser       string         `json:"output_parser"`
	Classification     string         `json:"classification,omitempty"`
}

type planGateway struct {
	Target    string   `json:"target"`
	Ports     []int    `json:"ports"`
	Protocols []string `json:"protocols"`
}

type planScopeCheck struct {
	Target          string `json:"target"`
	Allowed         bool   `json:"allowed"`
	MatchedRuleID   string `json:"matched_rule_id,omitempty"`
	MatchedRuleKind string `json:"matched_rule_kind,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// Options configures a runner invocation. Zero values use production defaults
// (fixed /work paths, fixed PATH, 262144-byte output cap, process environment).
type Options struct {
	WorkDir        string
	OutDir         string
	PathDirs       []string
	MaxOutputBytes int
	Getenv         func(string) string
	// AllowedCommands overrides the runner defense-in-depth command allowlist
	// (tests/embedding seam). Empty uses {"curl","openssl"}.
	AllowedCommands []string
}

// Main is the CLI entry point. It requires exactly the fixed runner contract:
//
//	pwnix-argv-runner /work/plan.json sha256:<64 lowercase hex>
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != DefaultPlanPath || !validExpectedHash(args[1]) {
		writeSafe(stderr, "argv-runner: usage error\n")
		return ExitUsage
	}
	return RunFile(ctx, args[0], args[1], stdout, stderr, nil)
}

// RunFile verifies the plan file hash, parses and validates the plan
// fail-closed, and executes it without any shell. It returns a deterministic
// process exit code and never emits plan contents or secrets.
func RunFile(ctx context.Context, planPath, expectedHash string, stdout, stderr io.Writer, opts *Options) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if err := validatePlanPath(planPath); err != nil || !validExpectedHash(expectedHash) {
		writeSafe(stderr, "argv-runner: usage error\n")
		return ExitUsage
	}
	r := &Runner{stdout: stdout, stderr: stderr}
	if opts != nil {
		r.workDir = opts.WorkDir
		r.outDir = opts.OutDir
		r.pathDirs = append([]string(nil), opts.PathDirs...)
		r.maxOutputBytes = opts.MaxOutputBytes
		r.getenv = opts.Getenv
		if len(opts.AllowedCommands) > 0 {
			r.allowedCommands = make(map[string]bool, len(opts.AllowedCommands))
			for _, name := range opts.AllowedCommands {
				if !commandNamePattern.MatchString(name) || deniedCommandNames[name] {
					writeSafe(stderr, "argv-runner: invalid runner configuration\n")
					return ExitUsage
				}
				r.allowedCommands[name] = true
			}
		}
	}
	if r.allowedCommands == nil {
		r.allowedCommands = defaultAllowedCommands
	}
	if r.workDir == "" {
		r.workDir = DefaultWorkDir
	}
	if r.outDir == "" {
		r.outDir = DefaultOutDir
	}
	if len(r.pathDirs) == 0 {
		r.pathDirs = append([]string(nil), fixedPathDirs...)
	}
	if r.maxOutputBytes <= 0 {
		r.maxOutputBytes = DefaultMaxOutputBytes
	}
	if r.getenv == nil {
		r.getenv = os.Getenv
	}

	data, err := readPlanFile(planPath, MaxPlanBytes)
	if err != nil {
		writeSafe(stderr, "argv-runner: plan verification failed\n")
		return ExitUsage
	}
	expectedHex := strings.TrimPrefix(expectedHash, "sha256:")
	sum := sha256.Sum256(data)
	actualHex := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actualHex), []byte(expectedHex)) != 1 {
		writeSafe(stderr, "argv-runner: plan verification failed\n")
		return ExitUsage
	}
	p, err := parsePlan(data)
	if err != nil {
		writeSafe(stderr, "argv-runner: invalid plan\n")
		return ExitUsage
	}
	if err := validatePlan(p, r.pathDirs, r.allowedCommands); err != nil {
		writeSafe(stderr, "argv-runner: invalid plan\n")
		return ExitUsage
	}
	proxyEnv, err := r.collectProxyEnv(p)
	if err != nil {
		writeSafe(stderr, "argv-runner: invalid environment\n")
		return ExitUsage
	}
	return r.run(ctx, p, proxyEnv)
}

// Runner holds the per-invocation execution configuration and outputs. It has
// no shared mutable package state so concurrent invocations are independent.
type Runner struct {
	workDir         string
	outDir          string
	pathDirs        []string
	maxOutputBytes  int
	getenv          func(string) string
	stdout          io.Writer
	stderr          io.Writer
	allowedCommands map[string]bool
}

func writeSafe(w io.Writer, msg string) {
	if w == nil {
		return
	}
	_, _ = io.WriteString(w, msg)
}

func validExpectedHash(expected string) bool {
	const prefix = "sha256:"
	if len(expected) != len(prefix)+64 || !strings.HasPrefix(expected, prefix) {
		return false
	}
	return isLowerHex64(expected[len(prefix):])
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func validatePlanPath(p string) error {
	if p == "" || strings.ContainsRune(p, 0) || strings.Contains(p, "\\") {
		return errors.New("invalid plan path")
	}
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return errors.New("plan path must be clean absolute")
	}
	for _, r := range p {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return errors.New("plan path contains control character")
		}
	}
	return nil
}

func readPlanFile(planPath string, maxBytes int64) ([]byte, error) {
	f, err := openRegularFileNoFollow(planPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > maxBytes {
		return nil, errors.New("plan file must be a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("plan file exceeds maximum size")
	}
	return data, nil
}

func parsePlan(data []byte) (plan, error) {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return plan{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p plan
	if err := dec.Decode(&p); err != nil {
		return plan{}, err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return plan{}, errors.New("unexpected trailing JSON content")
	}
	return p, nil
}

func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := checkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func checkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("invalid JSON object key")
			}
			if seen[key] {
				return errors.New("duplicate JSON object key")
			}
			seen[key] = true
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return errors.New("unexpected JSON delimiter")
}

func validNetworkMode(mode string) bool {
	switch mode {
	case "none", "offline", "proxy", "gateway":
		return true
	}
	return false
}

func validRisk(risk string) bool {
	switch risk {
	case "low", "medium", "high", "critical":
		return true
	}
	return false
}

func printableText(s string, maxLen int) bool {
	if len(s) > maxLen || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func validateEnvList(env []planEnv) error {
	if env == nil {
		return errors.New("env must be an array")
	}
	seen := map[string]bool{}
	for _, e := range env {
		if e.Name != "LC_ALL" && e.Name != "LANG" {
			return errors.New("environment variable is not allowed")
		}
		if e.Value != "C" {
			return errors.New("environment value is not allowed")
		}
		if seen[e.Name] {
			return errors.New("duplicate environment variable")
		}
		seen[e.Name] = true
	}
	return nil
}

func validateRedirect(r planRedirect, seen map[string]bool) (leaf string, devNull bool, err error) {
	if r.Fd != 1 {
		return "", false, errors.New("only stdout redirects are allowed")
	}
	if r.Op != ">" && r.Op != ">>" {
		return "", false, errors.New("redirect operator is not allowed")
	}
	if r.Target == "" || strings.TrimSpace(r.Target) != r.Target {
		return "", false, errors.New("invalid redirect target")
	}
	for _, runeVal := range r.Target {
		if runeVal == 0 || unicode.IsControl(runeVal) || unicode.IsSpace(runeVal) || unicode.Is(unicode.Cf, runeVal) {
			return "", false, errors.New("invalid redirect target character")
		}
	}
	if seen[r.Target] {
		return "", false, errors.New("duplicate redirect target")
	}
	seen[r.Target] = true
	if r.Target == "/dev/null" {
		return "", true, nil
	}
	const prefix = "/work/out/"
	if !strings.HasPrefix(r.Target, prefix) {
		return "", false, errors.New("redirect outside /work/out")
	}
	name := strings.TrimPrefix(r.Target, prefix)
	if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") || !safeLeafPattern.MatchString(name) {
		return "", false, errors.New("unsafe redirect leaf")
	}
	if path.Clean(r.Target) != r.Target {
		return "", false, errors.New("redirect target not clean")
	}
	return name, false, nil
}

func redirectsEqual(a, b []planRedirect) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func validatePlan(p plan, pathDirs []string, allowedCommands map[string]bool) error {
	if allowedCommands == nil {
		allowedCommands = defaultAllowedCommands
	}
	if p.SchemaVersion != 1 {
		return errors.New("unsupported plan schema version")
	}
	if p.Tool != "gated_bash" {
		return errors.New("invalid plan tool")
	}
	if p.TimeoutSeconds < 1 || p.TimeoutSeconds > MaxTimeoutSeconds {
		return errors.New("timeout out of range")
	}
	if !validNetworkMode(p.NetworkMode) {
		return errors.New("invalid network mode")
	}
	if !validRisk(p.Risk) {
		return errors.New("invalid risk")
	}
	if !approvalClassRegexp.MatchString(p.ApprovalClass) {
		return errors.New("invalid approval class")
	}
	if strings.TrimSpace(p.Image) == "" || !printableText(p.Image, 512) || strings.ContainsAny(p.Image, " \t") {
		return errors.New("invalid image")
	}
	if !outputParserPattern.MatchString(p.OutputParser) {
		return errors.New("invalid output parser")
	}
	if !isLowerHex64(p.ScopeRulesSHA256) || !isLowerHex64(p.RateRulesSHA256) {
		return errors.New("invalid rule hashes")
	}
	if p.InputArtifact != nil {
		a := p.InputArtifact
		if !inputArtifactIDRegex.MatchString(a.ID) || a.Name == "" ||
			strings.ContainsAny(a.Name, "/\\") || strings.Contains(a.Name, "..") ||
			!safeLeafPattern.MatchString(a.Name) || !isLowerHex64(a.SHA256) ||
			a.Size < 1 || a.Size > 1<<20 {
			return errors.New("invalid input artifact binding")
		}
	}
	if p.LabOnly && strings.TrimSpace(p.LabProfile) == "" {
		return errors.New("lab_only requires lab_profile")
	}
	if p.LabProfile != "" && !printableText(p.LabProfile, 128) {
		return errors.New("invalid lab profile")
	}
	if p.Gateway != nil {
		if p.NetworkMode != "gateway" {
			return errors.New("gateway metadata requires gateway mode")
		}
		g := p.Gateway
		if g.Target == "" || !printableText(g.Target, 512) || strings.ContainsAny(g.Target, " \t\r\n") {
			return errors.New("invalid gateway target")
		}
		if g.Ports == nil || len(g.Ports) == 0 {
			return errors.New("gateway ports required")
		}
		seenPort := map[int]bool{}
		for _, port := range g.Ports {
			if port < 1 || port > 65535 || seenPort[port] {
				return errors.New("invalid gateway port")
			}
			seenPort[port] = true
		}
		if g.Protocols == nil || len(g.Protocols) == 0 {
			return errors.New("gateway protocols required")
		}
		seenProto := map[string]bool{}
		for _, proto := range g.Protocols {
			if (proto != "tcp" && proto != "udp") || seenProto[proto] {
				return errors.New("invalid gateway protocol")
			}
			seenProto[proto] = true
		}
	} else if p.NetworkMode == "gateway" {
		return errors.New("gateway mode requires gateway metadata")
	}

	if p.Targets == nil || p.Redirects == nil || p.ScopeCheck == nil {
		return errors.New("plan arrays must not be null")
	}
	targetSet := map[string]bool{}
	for _, target := range p.Targets {
		if target == "" || !printableText(target, 2048) {
			return errors.New("invalid target")
		}
		if targetSet[target] {
			return errors.New("duplicate target")
		}
		targetSet[target] = true
	}
	if len(p.Targets) == 0 && len(p.ScopeCheck) != 0 {
		return errors.New("scope check without targets")
	}
	if len(p.Targets) > 0 && len(p.ScopeCheck) == 0 {
		return errors.New("targets require scope checks")
	}
	for _, sc := range p.ScopeCheck {
		if sc.Target == "" || !printableText(sc.Target, 2048) {
			return errors.New("invalid scope check target")
		}
		if !targetSet[sc.Target] {
			return errors.New("scope check target not in targets")
		}
		if !sc.Allowed {
			return errors.New("scope check denied target")
		}
		if !printableText(sc.MatchedRuleID, 256) || !printableText(sc.MatchedRuleKind, 128) || !printableText(sc.Reason, 512) {
			return errors.New("invalid scope check metadata")
		}
	}

	if len(p.Command.Segments) == 0 || len(p.Command.Segments) > 8 {
		return errors.New("invalid segment count")
	}
	if len(p.Command.Segments) == 1 {
		if len(p.Command.Ops) != 0 || p.Command.Ops == nil || p.Command.Kind != "simple" {
			return errors.New("invalid simple command structure")
		}
	} else {
		if len(p.Command.Ops) != len(p.Command.Segments)-1 {
			return errors.New("operator count mismatch")
		}
		allPipes := true
		for _, op := range p.Command.Ops {
			switch op {
			case "|":
			case ";", "&&", "||":
				allPipes = false
			default:
				return errors.New("unsupported operator")
			}
		}
		wantKind := "sequence"
		if allPipes {
			wantKind = "pipeline"
		}
		if p.Command.Kind != wantKind {
			return errors.New("command kind mismatch")
		}
	}
	if p.Command.Redirects == nil {
		return errors.New("redirect array must not be null")
	}
	if len(p.Segments) != len(p.Command.Segments) {
		return errors.New("segment metadata mismatch")
	}
	allowedDirs := map[string]bool{}
	for _, dir := range pathDirs {
		if dir == "" || !strings.HasPrefix(dir, "/") || path.Clean(dir) != dir {
			return errors.New("invalid runner path dir")
		}
		allowedDirs[dir] = true
	}
	seenRedirects := map[string]bool{}
	var flattened []planRedirect
	var inputRefs []string
	hasProxy, hasGateway := false, false
	for i, cs := range p.Command.Segments {
		meta := p.Segments[i]
		if cs.Argv == nil || len(cs.Argv) == 0 || len(cs.Argv) > 64 {
			return errors.New("invalid argv")
		}
		if cs.Env == nil || cs.Redirects == nil {
			return errors.New("segment arrays must not be null")
		}
		if len(cs.Redirects) > 1 {
			return errors.New("multiple redirects on one segment")
		}
		name := cs.Argv[0]
		if !commandNamePattern.MatchString(name) || deniedCommandNames[name] || !allowedCommands[name] {
			return errors.New("command name not allowed")
		}
		for _, arg := range cs.Argv {
			if !printableText(arg, 2048) {
				return errors.New("invalid argv argument")
			}
			if arg == "/work/input" || strings.HasPrefix(arg, "/work/input/") ||
				arg == "/work/data" || strings.HasPrefix(arg, "/work/data/") {
				inputRefs = append(inputRefs, arg)
			}
		}
		if err := validateEnvList(cs.Env); err != nil {
			return err
		}
		for _, r := range cs.Redirects {
			if _, _, err := validateRedirect(r, seenRedirects); err != nil {
				return err
			}
			flattened = append(flattened, r)
		}
		if meta.Index != i || meta.Name != name || meta.Executable == "" {
			return errors.New("segment metadata mismatch")
		}
		if meta.Argv == nil || len(meta.Argv) != len(cs.Argv) {
			return errors.New("segment argv mismatch")
		}
		for j := range cs.Argv {
			if meta.Argv[j] != cs.Argv[j] {
				return errors.New("segment argv mismatch")
			}
		}
		if meta.Env == nil || len(meta.Env) != len(cs.Env) {
			return errors.New("segment env mismatch")
		}
		for j := range cs.Env {
			if meta.Env[j] != cs.Env[j] {
				return errors.New("segment env mismatch")
			}
		}
		if meta.Redirects == nil || !redirectsEqual(meta.Redirects, cs.Redirects) {
			return errors.New("segment redirects mismatch")
		}
		execPath := meta.Executable
		if strings.Contains(execPath, "\\") || strings.Contains(execPath, "..") ||
			!strings.HasPrefix(execPath, "/") || path.Clean(execPath) != execPath ||
			!printableText(execPath, 512) {
			return errors.New("invalid executable path")
		}
		if path.Base(execPath) != name || !allowedDirs[path.Dir(execPath)] {
			return errors.New("executable outside allowed directories")
		}
		if meta.Targets == nil {
			return errors.New("segment targets must not be null")
		}
		for _, t := range meta.Targets {
			if t == "" || !printableText(t, 2048) {
				return errors.New("invalid segment target")
			}
		}
		if !validNetworkMode(meta.NetworkMode) || !validRisk(meta.Risk) ||
			!approvalClassRegexp.MatchString(meta.ApprovalClass) {
			return errors.New("invalid segment policy metadata")
		}
		switch meta.NetworkMode {
		case "gateway":
			hasGateway = true
		case "proxy":
			hasProxy = true
		}
		if meta.RequiresCredential {
			return errors.New("credential-requiring segments are not supported")
		}
		if !outputParserPattern.MatchString(meta.OutputParser) {
			return errors.New("invalid segment output parser")
		}
		if meta.Classification != "" && !printableText(meta.Classification, 128) {
			return errors.New("invalid segment classification")
		}
	}
	for i, op := range p.Command.Ops {
		if op == "|" {
			if len(p.Segments[i].Redirects) > 0 || len(p.Segments[i+1].Redirects) > 0 {
				return errors.New("redirects in pipelines are not allowed")
			}
		}
	}
	if !redirectsEqual(p.Redirects, flattened) {
		return errors.New("top-level redirects mismatch")
	}
	if hasProxy && hasGateway {
		return errors.New("mixed proxy and gateway network modes are not allowed")
	}
	wantMode := "offline"
	if hasGateway {
		wantMode = "gateway"
	} else if hasProxy {
		wantMode = "proxy"
	}
	if p.NetworkMode != wantMode {
		return errors.New("plan network mode does not match segment modes")
	}
	if len(inputRefs) > 0 {
		if p.InputArtifact == nil {
			return errors.New("staged input path without input artifact binding")
		}
		expected := "/work/input/" + p.InputArtifact.Name
		for _, ref := range inputRefs {
			if ref != expected {
				return errors.New("input path does not match staged input artifact")
			}
		}
	} else if p.InputArtifact != nil {
		return errors.New("input artifact binding is not referenced by command")
	}
	return nil
}

func validateProxyURL(raw string) bool {
	if raw == "" || len(raw) > 2048 {
		return false
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return true
	}
	return false
}

func validateNoProxy(raw string) bool {
	if raw == "" || len(raw) > 2048 {
		return false
	}
	for _, r := range raw {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

func (r *Runner) collectProxyEnv(p plan) (map[string]string, error) {
	needsProxy := false
	for _, seg := range p.Segments {
		if seg.NetworkMode == "proxy" {
			needsProxy = true
			break
		}
	}
	if !needsProxy {
		return nil, nil
	}
	out := map[string]string{}
	foundProxyURL := false
	for _, key := range proxyEnvKeys {
		v := r.getenv(key)
		if v == "" {
			continue
		}
		if !validateProxyURL(v) {
			return nil, errors.New("invalid proxy URL")
		}
		out[key] = v
		foundProxyURL = true
	}
	if !foundProxyURL {
		return nil, errors.New("missing proxy environment for proxy segment")
	}
	for _, key := range noProxyEnvKeys {
		v := r.getenv(key)
		if v == "" {
			continue
		}
		if !validateNoProxy(v) {
			return nil, errors.New("invalid no_proxy value")
		}
		out[key] = v
	}
	return out, nil
}

func (r *Runner) envForSegment(seg planSegment, proxyEnv map[string]string) []string {
	values := map[string]string{
		"PATH":   FixedPath,
		"LC_ALL": "C",
		"LANG":   "C",
	}
	for _, e := range seg.Env {
		values[e.Name] = e.Value
	}
	if seg.NetworkMode == "proxy" {
		for k, v := range proxyEnv {
			values[k] = v
		}
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, k+"="+values[k])
	}
	return env
}

func (r *Runner) resolveExecutable(seg planSegment) (string, int, error) {
	foundNonExec := false
	resolved := ""
	for _, dir := range r.pathDirs {
		candidate := filepath.Join(dir, seg.Name)
		info, err := os.Stat(candidate)
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			foundNonExec = true
			continue
		}
		resolved = candidate
		break
	}
	if resolved == "" {
		if foundNonExec {
			return "", ExitCannotExecute, errors.New("executable not allowed")
		}
		return "", ExitNotFound, errors.New("executable not found")
	}
	planInfo, err := os.Stat(seg.Executable)
	if err != nil {
		return "", ExitNotFound, errors.New("executable not found")
	}
	if !planInfo.Mode().IsRegular() || planInfo.Mode().Perm()&0o111 == 0 {
		return "", ExitCannotExecute, errors.New("executable not allowed")
	}
	resolvedInfo, err := os.Stat(resolved)
	if err != nil || !os.SameFile(resolvedInfo, planInfo) {
		return "", ExitCannotExecute, errors.New("executable resolution mismatch")
	}
	return seg.Executable, 0, nil
}

type segmentGroup struct {
	start   int
	end     int // inclusive
	afterOp string
}

func groupSegments(ops []string) []segmentGroup {
	if len(ops) == 0 {
		return []segmentGroup{{start: 0, end: 0}}
	}
	var groups []segmentGroup
	start := 0
	for i, op := range ops {
		if op == "|" {
			continue
		}
		groups = append(groups, segmentGroup{start: start, end: i, afterOp: op})
		start = i + 1
	}
	groups = append(groups, segmentGroup{start: start, end: len(ops)})
	return groups
}

type groupResult struct {
	code  int
	fatal bool
}

type redirectHandle struct {
	file *os.File
	sync bool
}

func (h *redirectHandle) finish() error {
	if h == nil || h.file == nil {
		return nil
	}
	var firstErr error
	if h.sync {
		if err := h.file.Sync(); err != nil {
			firstErr = err
		}
	}
	if err := h.file.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	h.file = nil
	return firstErr
}

type outputLimiter struct {
	mu           sync.Mutex
	limit        int64
	written      int64
	exceededFlag bool
	cancel       context.CancelFunc
}

func newOutputLimiter(limit int, cancel context.CancelFunc) *outputLimiter {
	return &outputLimiter{limit: int64(limit), cancel: cancel}
}

func (l *outputLimiter) exceeded() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.exceededFlag
}

func (l *outputLimiter) writer(dst io.Writer) io.Writer {
	return &limitedWriter{l: l, dst: dst}
}

func (l *outputLimiter) writeString(dst io.Writer, msg string) {
	_, _ = l.writer(dst).Write([]byte(msg))
}

type limitedWriter struct {
	l   *outputLimiter
	dst io.Writer
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	l := w.l
	l.mu.Lock()
	if l.exceededFlag {
		l.mu.Unlock()
		return len(p), nil
	}
	remaining := l.limit - l.written
	if remaining <= 0 {
		l.exceededFlag = true
		l.mu.Unlock()
		l.cancel()
		return len(p), nil
	}
	writeLen := int64(len(p))
	truncated := false
	if writeLen > remaining {
		writeLen = remaining
		truncated = true
	}
	n, err := w.dst.Write(p[:writeLen])
	l.written += int64(n)
	if err != nil {
		l.mu.Unlock()
		return n, err
	}
	if truncated || int64(n) < int64(len(p)) {
		l.exceededFlag = true
		l.mu.Unlock()
		l.cancel()
		return len(p), nil
	}
	l.mu.Unlock()
	return len(p), nil
}

func (r *Runner) run(ctx context.Context, p plan, proxyEnv map[string]string) int {
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(p.TimeoutSeconds)*time.Second)
	defer cancel()
	limiter := newOutputLimiter(r.maxOutputBytes, cancel)
	groups := groupSegments(p.Command.Ops)
	lastStatus := ExitOK
	for gi, g := range groups {
		if gi > 0 {
			switch groups[gi-1].afterOp {
			case "&&":
				if lastStatus != 0 {
					continue
				}
			case "||":
				if lastStatus == 0 {
					continue
				}
			}
		}
		if limiter.exceeded() {
			return ExitOutputLimit
		}
		if runCtx.Err() != nil {
			return r.contextExit(runCtx, ctx, limiter)
		}
		res := r.runGroup(runCtx, ctx, p, g, proxyEnv, limiter)
		if limiter.exceeded() {
			return ExitOutputLimit
		}
		if res.fatal {
			return res.code
		}
		if runCtx.Err() != nil {
			return r.contextExit(runCtx, ctx, limiter)
		}
		lastStatus = res.code
	}
	return lastStatus
}

func (r *Runner) contextExit(runCtx, parent context.Context, limiter *outputLimiter) int {
	if limiter.exceeded() {
		return ExitOutputLimit
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		limiter.writeString(r.stderr, "argv-runner: timed out\n")
		return ExitTimeout
	}
	if parent.Err() != nil {
		limiter.writeString(r.stderr, "argv-runner: canceled\n")
		return ExitCanceled
	}
	return ExitTimeout
}

func (r *Runner) runGroup(runCtx, parentCtx context.Context, p plan, g segmentGroup, proxyEnv map[string]string, limiter *outputLimiter) groupResult {
	segments := p.Command.Segments[g.start : g.end+1]
	metas := p.Segments[g.start : g.end+1]
	n := len(segments)

	resolved := make([]string, n)
	for i := range segments {
		exe, code, err := r.resolveExecutable(metas[i])
		if err != nil {
			if code == ExitNotFound {
				limiter.writeString(r.stderr, "argv-runner: executable not found\n")
			} else {
				limiter.writeString(r.stderr, "argv-runner: executable not allowed\n")
			}
			return groupResult{code: code, fatal: true}
		}
		resolved[i] = exe
	}

	redirects := make([]*redirectHandle, n)
	cleanupRedirects := func() error {
		var firstErr error
		for i := range redirects {
			if redirects[i] == nil {
				continue
			}
			if err := redirects[i].finish(); err != nil && firstErr == nil {
				firstErr = err
			}
			redirects[i] = nil
		}
		return firstErr
	}
	for i := range segments {
		if len(segments[i].Redirects) == 0 {
			continue
		}
		redir := segments[i].Redirects[0]
		leaf, devNull, err := validateRedirect(redir, map[string]bool{})
		if err != nil {
			_ = cleanupRedirects()
			limiter.writeString(r.stderr, "argv-runner: redirect failed\n")
			return groupResult{code: ExitError, fatal: true}
		}
		if devNull {
			f, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
			if err != nil {
				_ = cleanupRedirects()
				limiter.writeString(r.stderr, "argv-runner: redirect failed\n")
				return groupResult{code: ExitError, fatal: true}
			}
			redirects[i] = &redirectHandle{file: f, sync: false}
			continue
		}
		f, err := openOutRedirect(r.outDir, leaf, redir.Op == ">>")
		if err != nil {
			_ = cleanupRedirects()
			limiter.writeString(r.stderr, "argv-runner: redirect failed\n")
			return groupResult{code: ExitError, fatal: true}
		}
		redirects[i] = &redirectHandle{file: f, sync: true}
	}

	type pipePair struct{ r, w *os.File }
	pipes := make([]pipePair, 0, n-1)
	closePipes := func() {
		for _, pp := range pipes {
			if pp.r != nil {
				_ = pp.r.Close()
			}
			if pp.w != nil {
				_ = pp.w.Close()
			}
		}
		pipes = nil
	}
	for i := 0; i < n-1; i++ {
		pr, pw, err := os.Pipe()
		if err != nil {
			closePipes()
			_ = cleanupRedirects()
			limiter.writeString(r.stderr, "argv-runner: execution failed\n")
			return groupResult{code: ExitError, fatal: true}
		}
		pipes = append(pipes, pipePair{r: pr, w: pw})
	}

	devNullIn, err := os.Open(os.DevNull)
	if err != nil {
		closePipes()
		_ = cleanupRedirects()
		limiter.writeString(r.stderr, "argv-runner: execution failed\n")
		return groupResult{code: ExitError, fatal: true}
	}

	cmds := make([]*exec.Cmd, n)
	for i := range segments {
		argv := segments[i].Argv
		cmd := exec.CommandContext(runCtx, resolved[i], argv[1:]...)
		cmd.Args[0] = argv[0]
		cmd.Dir = r.workDir
		cmd.Env = r.envForSegment(metas[i], proxyEnv)
		setProcessGroup(cmd)
		cmd.Cancel = func() error { return killProcessGroup(cmd) }
		cmd.WaitDelay = 2 * time.Second
		if i == 0 {
			cmd.Stdin = devNullIn
		} else {
			cmd.Stdin = pipes[i-1].r
		}
		if i == n-1 {
			if redirects[i] != nil {
				if redirects[i].sync {
					cmd.Stdout = limiter.writer(redirects[i].file)
				} else {
					// /dev/null discard does not count toward the output cap.
					cmd.Stdout = redirects[i].file
				}
			} else {
				cmd.Stdout = limiter.writer(r.stdout)
			}
		} else {
			cmd.Stdout = pipes[i].w
		}
		cmd.Stderr = limiter.writer(r.stderr)
		cmds[i] = cmd
	}

	started := make([]*exec.Cmd, 0, n)
	var startErr error
	for _, cmd := range cmds {
		if err := cmd.Start(); err != nil {
			startErr = err
			break
		}
		started = append(started, cmd)
	}
	_ = devNullIn.Close()
	for _, pp := range pipes {
		_ = pp.r.Close()
		_ = pp.w.Close()
	}
	if startErr != nil {
		for _, cmd := range started {
			_ = killProcessGroup(cmd)
		}
		for _, cmd := range started {
			_ = cmd.Wait()
		}
		_ = cleanupRedirects()
		if limiter.exceeded() {
			return groupResult{code: ExitOutputLimit, fatal: true}
		}
		if runCtx.Err() != nil {
			return groupResult{code: r.contextExit(runCtx, parentCtx, limiter), fatal: true}
		}
		limiter.writeString(r.stderr, "argv-runner: execution failed\n")
		return groupResult{code: ExitCannotExecute, fatal: true}
	}

	statuses := make([]int, len(started))
	for i, cmd := range started {
		_ = cmd.Wait()
		statuses[i] = exitStatus(cmd.ProcessState)
	}
	redirectErr := cleanupRedirects()
	if limiter.exceeded() {
		return groupResult{code: ExitOutputLimit, fatal: true}
	}
	if runCtx.Err() != nil {
		return groupResult{code: r.contextExit(runCtx, parentCtx, limiter), fatal: true}
	}
	if redirectErr != nil {
		limiter.writeString(r.stderr, "argv-runner: redirect failed\n")
		return groupResult{code: ExitError, fatal: true}
	}
	code := statuses[len(statuses)-1]
	return groupResult{code: code, fatal: false}
}
