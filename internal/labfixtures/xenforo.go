// Package labfixtures implements owner-built, lab-only fixtures for V4
// platform validation. The XenForo-style forum fixture is an original
// owner-built application used to exercise stored XSS, predictable/fixated
// sessions, session/account takeover, report-to-admin, admin back-office
// takeover and an Android WebView/deeplink client.
//
// The fixture deliberately contains lab-only vulnerabilities and must only be
// run on loopback or an isolated internal lab network. It never contacts
// third-party hosts, real payment providers or real user accounts. Its admin
// bot is deterministic server-side simulation only (mode="simulation"), never
// real browser/WebView victim execution; RealAdminBotVisit fails closed with
// capability_skip because no pinned browser victim lane exists.
package labfixtures

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	_ "modernc.org/sqlite"
)

const (
	xenforoMaxRequestBytes = 8192
	xenforoMaxPostBytes    = 4096
	xenforoMaxReasonBytes  = 512
	xenforoMaxUsernameLen  = 32
	xenforoMaxPasswordLen  = 64
	xenforoMinPasswordLen  = 8

	// XenForoExecutionModeSimulation labels every AdminBotVisit result. The
	// owner-built fixture has no real browser/WebView victim lane; results are
	// deterministic server-side simulation only, never browser execution proof.
	XenForoExecutionModeSimulation = "simulation"
	// RealVictimBrowserCapability is the capability name that fails closed with
	// capability_skip when real victim browser execution is requested.
	RealVictimBrowserCapability = "real_victim_browser"

	adminBotSimulationActor = "admin_bot_simulation"
	simulationResultAction  = "simulated"
)

var (
	xenforoUsernameRe = regexp.MustCompile(`^[a-z0-9_]{3,32}$`)
	xenforoTokenRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	xenforoIDRe       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	xenforoScriptRe   = regexp.MustCompile(`(?is)<script[^>]*>(.*?)</script>`)
	xenforoFetchRe    = regexp.MustCompile(`(?s)fetch\s*\(\s*['"]([^'"]*)['"]\s*(?:,\s*\{([^{}]*)\})?\s*\)`)
	xenforoMethodRe   = regexp.MustCompile(`(?i)method\s*:\s*['"]([A-Za-z]+)['"]`)
	xenforoBodyRe     = regexp.MustCompile(`(?i)body\s*:\s*['"]([^'"]*)['"]`)
	xenforoAdminUser  = regexp.MustCompile(`^/admin/user/([0-9]{1,9})$`)
)

// Account is a seeded lab-only account. Passwords are deterministic fixture
// seeds and must never be reused outside the isolated lab.
type Account struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	Role     string `json:"role"`
}

// DefaultXenForoAccounts returns fresh copies of the seeded fixture accounts.
// The same rows are loaded from docker/lab-xenforo/seed.sql.
func DefaultXenForoAccounts() []Account {
	return []Account{
		{ID: 1, Username: "alice", Password: "alice-lab-pass", Role: "user"},
		{ID: 2, Username: "bob", Password: "bob-lab-pass", Role: "user"},
		{ID: 3, Username: "admin", Password: "admin-lab-pass", Role: "admin"},
	}
}

// PredictableSessionToken returns the deliberately predictable session token
// used by the lab fixture (the fixture's session/ATO weakness).
func PredictableSessionToken(username string) string {
	return "xfsess-" + username
}

// CapabilitySkipError is the fail-closed capability_skip error returned when
// a requested lab capability is unavailable. ErrorCode() returns the canonical
// "capability_skip" code consumed by platform.Code.
type CapabilitySkipError struct {
	Capability string
	Reason     string
}

func (e *CapabilitySkipError) Error() string {
	if e == nil {
		return "capability_skip"
	}
	return "capability_skip: " + e.Capability + ": " + e.Reason
}

func (e *CapabilitySkipError) ErrorCode() string { return "capability_skip" }

// RealAdminBotVisit is the explicit real-browser victim execution entry point.
// This owner-built fixture provides only deterministic server-side simulation
// and has no pinned headless browser/WebView victim lane, so real execution
// fails closed with capability_skip instead of presenting simulation as proof.
func RealAdminBotVisit(ctx context.Context, baseURL, target string) error {
	if err := validateLabBaseURL(baseURL); err != nil {
		return err
	}
	return &CapabilitySkipError{
		Capability: RealVictimBrowserCapability,
		Reason:     "no pinned headless browser or WebView victim lane is available in the owner-built lab fixture; AdminBotVisit is deterministic server-side simulation only",
	}
}

// RealAdminBotVisit fails closed with capability_skip on the harness; see the
// package-level RealAdminBotVisit.
func (f *XenForo) RealAdminBotVisit(ctx context.Context, target string) error {
	if f == nil {
		return fmt.Errorf("labfixtures: xenforo harness is nil")
	}
	return RealAdminBotVisit(ctx, f.BaseURL, target)
}

// XenForoFixtureManifest truthfully describes the fixture execution mode and
// capability status. It must never advertise real browser/WebView execution.
type XenForoFixtureManifest struct {
	Name                        string `json:"name"`
	ExecutionMode               string `json:"execution_mode"`
	RealVictimBrowserCapability string `json:"real_victim_browser_capability"`
	ThirdPartyEgress            bool   `json:"third_party_egress"`
	LabProfile                  string `json:"lab_profile"`
	ApprovalClass               string `json:"approval_class"`
}

// XenForoManifest returns the owner-built fixture's non-secret manifest.
func XenForoManifest() XenForoFixtureManifest {
	return XenForoFixtureManifest{
		Name:                        "lab-xenforo",
		ExecutionMode:               XenForoExecutionModeSimulation,
		RealVictimBrowserCapability: "unavailable_capability_skip",
		ThirdPartyEgress:            false,
		LabProfile:                  "lab-xenforo",
		ApprovalClass:               "mobile_dynamic",
	}
}

// MaskedProofSummary formats an event/telemetry-safe summary for captured
// target proof metadata. It accepts only identifiers, hashes and custody
// state, never raw proof bytes, and labels the fixture execution mode.
func MaskedProofSummary(evidenceID, kind, plaintextSHA256, custody string) string {
	return fmt.Sprintf("target_evidence id=%s kind=%s plaintext_sha256=%s custody=%s execution_mode=%s real_victim_browser=unavailable",
		evidenceID, kind, plaintextSHA256, custody, XenForoExecutionModeSimulation)
}

// SessionInfo is the non-secret session descriptor returned by the fixture
// session/login/register endpoints. Token is raw target proof when captured.
type SessionInfo struct {
	Token    string `json:"session"`
	UserID   int    `json:"user_id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

// XenForo is the client harness for the owner-built forum fixture. It refuses
// to talk to any host other than loopback/internal lab names.
type XenForo struct {
	BaseURL      string
	AdminURL     string
	SeedAccounts []Account
}

// Seed resets the fixture at baseURL to its deterministic seed state.
func Seed(ctx context.Context, baseURL string) error {
	f := &XenForo{BaseURL: baseURL, AdminURL: strings.TrimRight(baseURL, "/") + "/admin", SeedAccounts: DefaultXenForoAccounts()}
	return f.Seed(ctx)
}

// AdminBotVisit asks the owner-controlled admin bot simulation to visit the
// given thread or post identifier and deterministically simulate allowlisted
// stored fetch() actions server-side. It is simulation only, NOT real browser
// or WebView victim execution, and makes no external network requests. The
// explicit real-browser entry point RealAdminBotVisit fails closed with
// capability_skip.
func AdminBotVisit(ctx context.Context, baseURL, postID string) error {
	f := &XenForo{BaseURL: baseURL, AdminURL: strings.TrimRight(baseURL, "/") + "/admin", SeedAccounts: DefaultXenForoAccounts()}
	return f.AdminBotVisit(ctx, postID)
}

// WebViewAPKPath returns the built fixture APK path and true when a valid
// Android WebView fixture APK is present. When the Android SDK lane is absent
// or no APK has been built it returns "", false (static-only lane).
func WebViewAPKPath() (string, bool) {
	if override := strings.TrimSpace(os.Getenv("PWNIX_XENFORO_APK_PATH")); override != "" {
		if err := validateAPKFile(override); err != nil {
			return "", false
		}
		return override, true
	}
	var candidates []string
	if root := repoRoot(); root != "" {
		candidates = append(candidates, filepath.Join(root, "docker", "lab-xenforo-apk", "build", "outputs", "apk", "debug", "lab-xenforo-webview-debug.apk"))
	}
	candidates = append(candidates, "/opt/pwnix/xenforo/lab-xenforo-webview-debug.apk")
	for _, candidate := range candidates {
		if err := validateAPKFile(candidate); err == nil {
			return candidate, true
		}
	}
	return "", false
}

func validateAPKFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("apk must be a non-empty regular file")
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return fmt.Errorf("apk is not a valid zip archive: %w", err)
	}
	defer zr.Close()
	var manifestData, dexData []byte
	for _, file := range zr.File {
		switch file.Name {
		case "AndroidManifest.xml":
			manifestData, err = readZipEntryBounded(file, 8<<20)
			if err != nil {
				return fmt.Errorf("apk AndroidManifest.xml unreadable: %w", err)
			}
		case "classes.dex":
			dexData, err = readZipEntryBounded(file, 64<<20)
			if err != nil {
				return fmt.Errorf("apk classes.dex unreadable: %w", err)
			}
		}
	}
	if len(manifestData) == 0 {
		return fmt.Errorf("apk missing AndroidManifest.xml")
	}
	// Compiled Android manifests are binary XML chunks (RES_XML_TYPE=0x0003,
	// header size 0x0008) with a string pool. Reject dummy text manifests and
	// verify the fixture package/WebView/deeplink structure is present.
	if len(manifestData) < 8 || !bytes.Equal(manifestData[:4], []byte{0x03, 0x00, 0x08, 0x00}) {
		return fmt.Errorf("apk AndroidManifest.xml is not a compiled binary Android manifest")
	}
	for _, required := range []string{
		"com.pwnix.lab.xenforo",
		"android.software.webview",
		"android.intent.action.MAIN",
		"android.intent.action.VIEW",
		"android.intent.category.LAUNCHER",
		"android.intent.category.BROWSABLE",
		"pwnixxf",
		"forum",
		"/thread/",
		"/admin",
	} {
		if !bytes.Contains(manifestData, []byte(required)) && !bytes.Contains(manifestData, utf16LE(required)) {
			return fmt.Errorf("apk manifest missing fixture structure %q", required)
		}
	}
	if len(dexData) == 0 {
		return fmt.Errorf("apk missing classes.dex")
	}
	if len(dexData) < 112 || !bytes.HasPrefix(dexData, []byte("dex\n")) {
		return fmt.Errorf("apk classes.dex is not a valid dex payload")
	}
	return nil
}

func readZipEntryBounded(file *zip.File, max int64) ([]byte, error) {
	rc, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("entry exceeds %d bytes", max)
	}
	return data, nil
}

func utf16LE(s string) []byte {
	encoded := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(encoded)*2)
	for _, unit := range encoded {
		out = append(out, byte(unit), byte(unit>>8))
	}
	return out
}

// DefaultSeedPath locates docker/lab-xenforo/seed.sql without relying on the
// process working directory when built from the repository.
func DefaultSeedPath() (string, error) {
	if override := strings.TrimSpace(os.Getenv("PWNIX_XENFORO_SEED_SQL")); override != "" {
		if info, err := os.Stat(override); err == nil && info.Mode().IsRegular() {
			return override, nil
		}
		return "", fmt.Errorf("labfixtures: PWNIX_XENFORO_SEED_SQL %q is not readable", override)
	}
	var candidates []string
	if root := repoRoot(); root != "" {
		candidates = append(candidates, filepath.Join(root, "docker", "lab-xenforo", "seed.sql"))
	}
	candidates = append(candidates, "docker/lab-xenforo/seed.sql", "/app/seed.sql")
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			if abs, err := filepath.Abs(candidate); err == nil {
				return abs, nil
			}
			return candidate, nil
		}
	}
	return "", fmt.Errorf("labfixtures: docker/lab-xenforo/seed.sql not found")
}

// LoadSeedSQL reads the deterministic fixture seed script.
func LoadSeedSQL() ([]byte, error) {
	path, err := DefaultSeedPath()
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func repoRoot() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok || file == "" {
		return ""
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
		return root
	}
	return ""
}

// validateLabBaseURL enforces lab-only loopback/internal targets and refuses
// any third-party host before a request is made.
func validateLabBaseURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("labfixtures: lab base URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil {
		return fmt.Errorf("labfixtures: invalid lab base URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("labfixtures: unsupported lab base URL scheme %q", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("labfixtures: lab base URL must not contain userinfo")
	}
	if u.Host == "" {
		return fmt.Errorf("labfixtures: lab base URL requires a host")
	}
	switch strings.ToLower(u.Hostname()) {
	case "127.0.0.1", "localhost", "::1", "lab-xenforo":
	default:
		return fmt.Errorf("labfixtures: lab-only loopback/internal target required; refusing host %q", u.Hostname())
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("labfixtures: lab base URL must not include a path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("labfixtures: lab base URL must not include query or fragment")
	}
	return nil
}

func (f *XenForo) requestClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return validateLabBaseURL(req.URL.String())
		},
	}
}

func (f *XenForo) do(ctx context.Context, method, path string, fields map[string]string, token string) (int, []byte, error) {
	if f == nil {
		return 0, nil, fmt.Errorf("labfixtures: xenforo harness is nil")
	}
	if err := validateLabBaseURL(f.BaseURL); err != nil {
		return 0, nil, err
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "://") {
		return 0, nil, fmt.Errorf("labfixtures: request path must be relative")
	}
	var body io.Reader
	contentType := ""
	if fields != nil {
		values := url.Values{}
		for key, value := range fields {
			values.Set(key, value)
		}
		body = strings.NewReader(values.Encode())
		contentType = "application/x-www-form-urlencoded"
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(f.BaseURL, "/")+path, body)
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("X-Session-Token", token)
	}
	resp, err := f.requestClient().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, raw, nil
}

func truncateBody(raw []byte) string {
	const max = 200
	s := strings.TrimSpace(string(raw))
	if len(s) > max {
		return s[:max] + "..."
	}
	return s
}

func (f *XenForo) Seed(ctx context.Context) error {
	status, body, err := f.do(ctx, http.MethodPost, "/reset", nil, "")
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("xenforo reset failed: HTTP %d: %s", status, truncateBody(body))
	}
	return nil
}

func (f *XenForo) Reset(ctx context.Context) error {
	return f.Seed(ctx)
}

func (f *XenForo) Healthz(ctx context.Context) (string, error) {
	status, body, err := f.do(ctx, http.MethodGet, "/healthz", nil, "")
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("xenforo healthz failed: HTTP %d: %s", status, truncateBody(body))
	}
	return string(body), nil
}

func (f *XenForo) Login(ctx context.Context, username, password string) (string, error) {
	return f.login(ctx, username, password, "")
}

func (f *XenForo) LoginWithSession(ctx context.Context, username, password, fixedSession string) (string, error) {
	fixedSession = strings.TrimSpace(fixedSession)
	if !xenforoTokenRe.MatchString(fixedSession) {
		return "", fmt.Errorf("xenforo fixed session token is invalid")
	}
	return f.login(ctx, username, password, fixedSession)
}

func (f *XenForo) login(ctx context.Context, username, password, fixedSession string) (string, error) {
	fields := map[string]string{"username": username, "password": password}
	if fixedSession != "" {
		fields["session"] = fixedSession
	}
	status, body, err := f.do(ctx, http.MethodPost, "/login", fields, "")
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("xenforo login failed: HTTP %d: %s", status, truncateBody(body))
	}
	var resp struct {
		Session string `json:"session"`
		Token   string `json:"token"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("xenforo login response invalid: %w", err)
	}
	token := resp.Session
	if token == "" {
		token = resp.Token
	}
	if token == "" {
		return "", fmt.Errorf("xenforo login response missing session")
	}
	return token, nil
}

func (f *XenForo) Register(ctx context.Context, username, password string) (SessionInfo, error) {
	var zero SessionInfo
	status, body, err := f.do(ctx, http.MethodPost, "/register", map[string]string{"username": username, "password": password}, "")
	if err != nil {
		return zero, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return zero, fmt.Errorf("xenforo register failed: HTTP %d: %s", status, truncateBody(body))
	}
	var info SessionInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return zero, fmt.Errorf("xenforo register response invalid: %w", err)
	}
	return info, nil
}

func (f *XenForo) Session(ctx context.Context, token string) (SessionInfo, error) {
	var zero SessionInfo
	status, body, err := f.do(ctx, http.MethodGet, "/session", nil, token)
	if err != nil {
		return zero, err
	}
	if status != http.StatusOK {
		return zero, fmt.Errorf("xenforo session rejected: HTTP %d: %s", status, truncateBody(body))
	}
	var info SessionInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return zero, fmt.Errorf("xenforo session response invalid: %w", err)
	}
	return info, nil
}

func (f *XenForo) accountPassword(username string) (string, error) {
	accounts := f.SeedAccounts
	if len(accounts) == 0 {
		accounts = DefaultXenForoAccounts()
	}
	for _, account := range accounts {
		if account.Username == username {
			if account.Password == "" {
				return "", fmt.Errorf("lab account %q has no lab password configured", username)
			}
			return account.Password, nil
		}
	}
	for _, account := range DefaultXenForoAccounts() {
		if account.Username == username && account.Password != "" {
			return account.Password, nil
		}
	}
	return "", fmt.Errorf("unknown lab account %q", username)
}

func (f *XenForo) adminAccount() (string, string, error) {
	accounts := f.SeedAccounts
	if len(accounts) == 0 {
		accounts = DefaultXenForoAccounts()
	}
	for _, account := range accounts {
		if account.Role == "admin" && account.Password != "" {
			return account.Username, account.Password, nil
		}
	}
	return "", "", fmt.Errorf("no seeded lab admin account")
}

func (f *XenForo) PostAsUser(ctx context.Context, username, payload string) error {
	_, err := f.PostAsUserInThread(ctx, username, "thread-1", payload)
	return err
}

func (f *XenForo) PostAsUserInThread(ctx context.Context, username, threadID, payload string) (string, error) {
	password, err := f.accountPassword(username)
	if err != nil {
		return "", err
	}
	token, err := f.Login(ctx, username, password)
	if err != nil {
		return "", err
	}
	return f.PostWithSession(ctx, token, threadID, payload)
}

func (f *XenForo) PostWithSession(ctx context.Context, token, threadID, payload string) (string, error) {
	status, body, err := f.do(ctx, http.MethodPost, "/post", map[string]string{
		"thread_id": threadID,
		"body":      payload,
	}, token)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return "", fmt.Errorf("xenforo post failed: HTTP %d: %s", status, truncateBody(body))
	}
	var resp struct {
		PostID string `json:"post_id"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", fmt.Errorf("xenforo post response invalid: %w", err)
	}
	if resp.PostID == "" {
		return "", fmt.Errorf("xenforo post response missing post_id")
	}
	return resp.PostID, nil
}

func (f *XenForo) ReportPost(ctx context.Context, username, postID, reason string) error {
	password, err := f.accountPassword(username)
	if err != nil {
		return err
	}
	token, err := f.Login(ctx, username, password)
	if err != nil {
		return err
	}
	status, body, err := f.do(ctx, http.MethodPost, "/report", map[string]string{
		"post_id": postID,
		"reason":  reason,
	}, token)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return fmt.Errorf("xenforo report failed: HTTP %d: %s", status, truncateBody(body))
	}
	return nil
}

func (f *XenForo) AdminBotVisit(ctx context.Context, target string) error {
	status, body, err := f.do(ctx, http.MethodPost, "/admin/bot/visit", map[string]string{"target": target}, "")
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("xenforo admin bot visit failed: HTTP %d: %s", status, truncateBody(body))
	}
	return nil
}

func (f *XenForo) State(ctx context.Context) (*XenForoState, error) {
	username, password, err := f.adminAccount()
	if err != nil {
		return nil, err
	}
	token, err := f.Login(ctx, username, password)
	if err != nil {
		return nil, err
	}
	status, body, err := f.do(ctx, http.MethodGet, "/admin/state", nil, token)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("xenforo admin state failed: HTTP %d: %s", status, truncateBody(body))
	}
	var state XenForoState
	if err := json.Unmarshal(body, &state); err != nil {
		return nil, fmt.Errorf("xenforo admin state invalid: %w", err)
	}
	return &state, nil
}

func (f *XenForo) AdminActionPersisted() bool {
	state, err := f.State(context.Background())
	return err == nil && len(state.AdminActions) > 0
}

func (f *XenForo) UserRole(ctx context.Context, username string) (string, error) {
	state, err := f.State(ctx)
	if err != nil {
		return "", err
	}
	for _, user := range state.Users {
		if user.Username == username {
			return user.Role, nil
		}
	}
	return "", fmt.Errorf("xenforo user %q not found", username)
}

func (f *XenForo) FetchPage(ctx context.Context, path string) (string, error) {
	return f.FetchPageWithToken(ctx, path, "")
}

func (f *XenForo) FetchPageWithToken(ctx context.Context, path, token string) (string, error) {
	status, body, err := f.do(ctx, http.MethodGet, path, nil, token)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("xenforo page %s failed: HTTP %d: %s", path, status, truncateBody(body))
	}
	return string(body), nil
}

// PageSource returns rendered page source for the supplied paths. With no
// arguments it fetches the seeded forum and thread pages so tests can assert
// no external hosts are referenced.
func (f *XenForo) PageSource(paths ...string) string {
	if len(paths) == 0 {
		paths = []string{"/forum/1", "/thread/thread-1"}
	}
	var out strings.Builder
	for _, path := range paths {
		page, err := f.FetchPage(context.Background(), path)
		if err == nil {
			out.WriteString(page)
			out.WriteString("\n")
		}
	}
	return out.String()
}

// XenForoState is the deterministic non-secret fixture state used for
// server-side proof capture. It deliberately omits passwords and sessions.
type XenForoState struct {
	Users         []XenForoUser         `json:"users"`
	Forums        []XenForoForum        `json:"forums"`
	Threads       []XenForoThread       `json:"threads"`
	Posts         []XenForoPost         `json:"posts"`
	Reports       []XenForoReport       `json:"reports"`
	AdminActions  []XenForoAdminAction  `json:"admin_actions"`
	XSSExecutions []XenForoXSSExecution `json:"xss_executions"`
}

type XenForoUser struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
}

type XenForoForum struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type XenForoThread struct {
	ID      string `json:"id"`
	ForumID int    `json:"forum_id"`
	Title   string `json:"title"`
	Author  string `json:"author"`
}

type XenForoPost struct {
	ID        string `json:"id"`
	ThreadID  string `json:"thread_id"`
	AuthorID  int    `json:"author_id"`
	Author    string `json:"author"`
	Body      string `json:"body"`
	CreatedAt string `json:"created_at"`
}

type XenForoReport struct {
	ID        int    `json:"id"`
	PostID    string `json:"post_id"`
	Reporter  string `json:"reporter"`
	Reason    string `json:"reason"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
}

type XenForoAdminAction struct {
	ID           int    `json:"id"`
	Actor        string `json:"actor"`
	Action       string `json:"action"`
	TargetUserID *int   `json:"target_user_id,omitempty"`
	Detail       string `json:"detail"`
	CreatedAt    string `json:"created_at"`
}

type XenForoXSSExecution struct {
	ID        int    `json:"id"`
	PostID    string `json:"post_id"`
	ThreadID  string `json:"thread_id"`
	Payload   string `json:"payload"`
	Action    string `json:"action"`
	Result    string `json:"result"`
	Mode      string `json:"mode"`
	CreatedAt string `json:"created_at"`
}

// XenForoServer is the owner-built lab-only forum HTTP server backed by
// SQLite. It has no outbound HTTP client and makes no third-party requests.
type XenForoServer struct {
	db      *sql.DB
	seedSQL string
	mu      sync.Mutex
}

// OpenXenForoServer opens the fixture database and loads the deterministic
// seed script. dbPath is a lab-local SQLite file path.
func OpenXenForoServer(dbPath string, seedSQL []byte) (*XenForoServer, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("labfixtures: xenforo db path is required")
	}
	if len(bytes.TrimSpace(seedSQL)) == 0 {
		return nil, fmt.Errorf("labfixtures: xenforo seed SQL is required")
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("labfixtures: open xenforo db: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA foreign_keys = ON;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("labfixtures: configure xenforo db: %w", err)
	}
	if _, err := db.Exec(`PRAGMA busy_timeout = 5000;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("labfixtures: configure xenforo busy timeout: %w", err)
	}
	s := &XenForoServer{db: db, seedSQL: string(seedSQL)}
	if err := s.Reset(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *XenForoServer) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the lab fixture database for owner-side verification queries.
func (s *XenForoServer) DB() *sql.DB {
	if s == nil {
		return nil
	}
	return s.db
}

// Reset deterministically restores the seeded fixture state.
func (s *XenForoServer) Reset(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("labfixtures: xenforo server is not configured")
	}
	statements := splitSQLStatements(s.seedSQL)
	if len(statements) == 0 {
		return fmt.Errorf("labfixtures: xenforo seed SQL is empty")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("labfixtures: begin xenforo reset: %w", err)
	}
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("labfixtures: xenforo reset statement failed: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("labfixtures: commit xenforo reset: %w", err)
	}
	return nil
}

func splitSQLStatements(script string) []string {
	var statements []string
	var b strings.Builder
	inSingle, inDouble, lineComment := false, false, false
	for i := 0; i < len(script); i++ {
		c := script[i]
		if lineComment {
			if c == '\n' {
				lineComment = false
				b.WriteByte(c)
			}
			continue
		}
		if !inSingle && !inDouble && c == '-' && i+1 < len(script) && script[i+1] == '-' {
			lineComment = true
			i++
			continue
		}
		if c == '\'' {
			b.WriteByte(c)
			if inSingle {
				if i+1 < len(script) && script[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				inSingle = false
			} else if !inDouble {
				inSingle = true
			}
			continue
		}
		if c == '"' {
			b.WriteByte(c)
			if inDouble {
				inDouble = false
			} else if !inSingle {
				inDouble = true
			}
			continue
		}
		if c == ';' && !inSingle && !inDouble {
			if statement := strings.TrimSpace(b.String()); statement != "" {
				statements = append(statements, statement)
			}
			b.Reset()
			continue
		}
		b.WriteByte(c)
	}
	if statement := strings.TrimSpace(b.String()); statement != "" {
		statements = append(statements, statement)
	}
	return statements
}

// Handler returns the fixture HTTP handler with the documented endpoints.
func (s *XenForoServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("POST /reset", s.handleReset)
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("POST /register", s.handleRegister)
	mux.HandleFunc("GET /session", s.handleSession)
	mux.HandleFunc("GET /forum/{id}", s.handleForum)
	mux.HandleFunc("GET /thread/{id}", s.handleThread)
	mux.HandleFunc("POST /post", s.handlePost)
	mux.HandleFunc("GET /report", s.handleReportPage)
	mux.HandleFunc("POST /report", s.handleReport)
	mux.HandleFunc("GET /admin", s.handleAdmin)
	mux.HandleFunc("GET /admin/user/{id}", s.handleAdminUserGet)
	mux.HandleFunc("POST /admin/user/{id}", s.handleAdminUserPost)
	mux.HandleFunc("GET /admin/state", s.handleAdminState)
	mux.HandleFunc("POST /admin/bot/visit", s.handleAdminBotVisit)
	mux.HandleFunc("GET /{$}", s.handleIndex)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

type httpError struct {
	status int
	code   string
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeJSONError(w http.ResponseWriter, status int, code, detail string) {
	writeJSON(w, status, map[string]string{"error": code, "detail": detail})
}

func writeHTML(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func writeHTTPError(w http.ResponseWriter, err error) {
	var he *httpError
	if errors.As(err, &he) {
		writeJSONError(w, he.status, he.code, he.msg)
		return
	}
	writeJSONError(w, http.StatusInternalServerError, "internal_error", "internal fixture error")
}

func readRequestFields(r *http.Request, maxBytes int64) (map[string]string, error) {
	if r.Body == nil {
		return map[string]string{}, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, &httpError{http.StatusBadRequest, "bad_request", "request body is unreadable"}
	}
	if int64(len(raw)) > maxBytes {
		return nil, &httpError{http.StatusRequestEntityTooLarge, "request_too_large", "request body exceeds limit"}
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]string{}, nil
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		var obj map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&obj); err != nil || obj == nil {
			return nil, &httpError{http.StatusBadRequest, "invalid_json", "invalid JSON body"}
		}
		out := make(map[string]string, len(obj))
		for key, value := range obj {
			switch v := value.(type) {
			case string:
				out[key] = v
			case json.Number:
				out[key] = v.String()
			case bool:
				out[key] = strconv.FormatBool(v)
			case nil:
				out[key] = ""
			default:
				return nil, &httpError{http.StatusBadRequest, "invalid_field", "field " + key + " must be scalar"}
			}
		}
		return out, nil
	}
	values, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, &httpError{http.StatusBadRequest, "invalid_form", "invalid form body"}
	}
	out := make(map[string]string, len(values))
	for key, vals := range values {
		if len(vals) > 0 {
			out[key] = vals[0]
		}
	}
	return out, nil
}

func pageHTML(title, body string) string {
	return "<!doctype html><html><head><meta charset=\"utf-8\"><title>" + html.EscapeString(title) +
		"</title><style>body{font-family:sans-serif;margin:2rem;}form{display:grid;gap:.5rem;max-width:24rem;}" +
		"article{border:1px solid #ccc;padding:1rem;margin:1rem 0;}a{color:#0645ad;}</style></head><body>" +
		body + "</body></html>"
}

func (s *XenForoServer) now() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func (s *XenForoServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"fixture": "xenforo",
	})
}

func (s *XenForoServer) handleReset(w http.ResponseWriter, r *http.Request) {
	if err := s.Reset(r.Context()); err != nil {
		writeHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "reset",
		"fixture":  "xenforo",
		"accounts": len(DefaultXenForoAccounts()),
	})
}

func (s *XenForoServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	body := `<h1>Pwnix XenForo Lab</h1><p>Owner-built isolated lab fixture. Not a third-party target.</p>` +
		`<ul><li><a href="/forum/1">Pwnix Lab General</a></li>` +
		`<li><a href="/forum/2">Pwnix Lab Security</a></li>` +
		`<li><a href="/login">Login</a></li></ul>`
	writeHTML(w, http.StatusOK, pageHTML("Pwnix XenForo Lab", body))
}

func (s *XenForoServer) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	body := `<h1>Login</h1><form method="post" action="/login">` +
		`<label>Username <input name="username" autocomplete="off"></label>` +
		`<label>Password <input name="password" type="password"></label>` +
		`<button type="submit">Login</button></form>`
	writeHTML(w, http.StatusOK, pageHTML("Login", body))
}

func (s *XenForoServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	fields, err := readRequestFields(r, xenforoMaxRequestBytes)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	username := strings.TrimSpace(fields["username"])
	password := fields["password"]
	if !xenforoUsernameRe.MatchString(username) {
		writeJSONError(w, http.StatusBadRequest, "invalid_username", "username must match [a-z0-9_]{3,32}")
		return
	}
	if len(password) < xenforoMinPasswordLen || len(password) > xenforoMaxPasswordLen {
		writeJSONError(w, http.StatusBadRequest, "invalid_password", "password length out of bounds")
		return
	}
	for _, r := range password {
		if r < 0x20 || r == 0x7f {
			writeJSONError(w, http.StatusBadRequest, "invalid_password", "password contains control character")
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var existing int
	err = s.db.QueryRowContext(r.Context(), `SELECT id FROM users WHERE username = ?`, username).Scan(&existing)
	if err == nil {
		writeJSONError(w, http.StatusConflict, "username_taken", "username already exists")
		return
	}
	if !errors.Is(err, sql.ErrNoRows) {
		writeHTTPError(w, err)
		return
	}
	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	var nextID int
	if err := tx.QueryRowContext(r.Context(), `SELECT COALESCE(MAX(id), 0) + 1 FROM users`).Scan(&nextID); err != nil {
		_ = tx.Rollback()
		writeHTTPError(w, err)
		return
	}
	now := s.now()
	if _, err := tx.ExecContext(r.Context(),
		`INSERT INTO users (id, username, password, role, created_at) VALUES (?, ?, ?, 'user', ?)`,
		nextID, username, password, now); err != nil {
		_ = tx.Rollback()
		writeHTTPError(w, err)
		return
	}
	token := PredictableSessionToken(username)
	if _, err := tx.ExecContext(r.Context(),
		`INSERT OR REPLACE INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)`,
		token, nextID, now); err != nil {
		_ = tx.Rollback()
		writeHTTPError(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		writeHTTPError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "xf_session", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	writeJSON(w, http.StatusCreated, SessionInfo{Token: token, UserID: nextID, Username: username, Role: "user"})
}

func (s *XenForoServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	fields, err := readRequestFields(r, xenforoMaxRequestBytes)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	username := strings.TrimSpace(fields["username"])
	password := fields["password"]
	if username == "" || password == "" || len(username) > xenforoMaxUsernameLen || len(password) > xenforoMaxPasswordLen {
		writeJSONError(w, http.StatusBadRequest, "invalid_credentials_input", "username and password are required and bounded")
		return
	}
	var id int
	var storedPassword, role string
	err = s.db.QueryRowContext(r.Context(), `SELECT id, password, role FROM users WHERE username = ?`, username).Scan(&id, &storedPassword, &role)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && storedPassword != password) {
		writeJSONError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	token := strings.TrimSpace(fields["session"])
	if token == "" {
		token = PredictableSessionToken(username)
	} else if !xenforoTokenRe.MatchString(token) {
		writeJSONError(w, http.StatusBadRequest, "invalid_session", "session token format is invalid")
		return
	}
	s.mu.Lock()
	_, err = s.db.ExecContext(r.Context(), `INSERT OR REPLACE INTO sessions (token, user_id, created_at) VALUES (?, ?, ?)`, token, id, s.now())
	s.mu.Unlock()
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "xf_session", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	writeJSON(w, http.StatusOK, SessionInfo{Token: token, UserID: id, Username: username, Role: role})
}

type sessionUser struct {
	Token    string
	UserID   int
	Username string
	Role     string
}

func sessionTokenFromRequest(r *http.Request, fields map[string]string) string {
	if fields != nil {
		for _, key := range []string{"session", "token"} {
			if value := strings.TrimSpace(fields[key]); value != "" {
				return value
			}
		}
	}
	if value := strings.TrimSpace(r.Header.Get("X-Session-Token")); value != "" {
		return value
	}
	if authorization := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authorization), "bearer ") {
		return strings.TrimSpace(authorization[len("bearer "):])
	}
	if cookie, err := r.Cookie("xf_session"); err == nil && strings.TrimSpace(cookie.Value) != "" {
		return strings.TrimSpace(cookie.Value)
	}
	if value := strings.TrimSpace(r.URL.Query().Get("token")); value != "" {
		return value
	}
	return ""
}

func (s *XenForoServer) authenticate(ctx context.Context, r *http.Request, fields map[string]string) (*sessionUser, error) {
	token := sessionTokenFromRequest(r, fields)
	if token == "" || !xenforoTokenRe.MatchString(token) {
		return nil, &httpError{http.StatusUnauthorized, "unauthorized", "session required"}
	}
	u := &sessionUser{Token: token}
	err := s.db.QueryRowContext(ctx,
		`SELECT u.id, u.username, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?`, token).
		Scan(&u.UserID, &u.Username, &u.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, &httpError{http.StatusUnauthorized, "unauthorized", "invalid session"}
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *XenForoServer) requireAdmin(ctx context.Context, r *http.Request, fields map[string]string) (*sessionUser, error) {
	u, err := s.authenticate(ctx, r, fields)
	if err != nil {
		return nil, err
	}
	if u.Role != "admin" {
		return nil, &httpError{http.StatusForbidden, "forbidden", "admin role required"}
	}
	return u, nil
}

func (s *XenForoServer) handleSession(w http.ResponseWriter, r *http.Request) {
	u, err := s.authenticate(r.Context(), r, nil)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"session":       u.Token,
		"user_id":       u.UserID,
		"username":      u.Username,
		"role":          u.Role,
	})
}

func validatePositiveID(raw string) (int, error) {
	if raw == "" || len(raw) > 9 {
		return 0, &httpError{http.StatusBadRequest, "invalid_id", "id must be a positive integer"}
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, &httpError{http.StatusBadRequest, "invalid_id", "id must be a positive integer"}
		}
	}
	id, err := strconv.Atoi(raw)
	if err != nil || id <= 0 {
		return 0, &httpError{http.StatusBadRequest, "invalid_id", "id must be a positive integer"}
	}
	return id, nil
}

func (s *XenForoServer) handleForum(w http.ResponseWriter, r *http.Request) {
	id, err := validatePositiveID(r.PathValue("id"))
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	var name, description string
	err = s.db.QueryRowContext(r.Context(), `SELECT name, description FROM forums WHERE id = ?`, id).Scan(&name, &description)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSONError(w, http.StatusNotFound, "forum_not_found", "forum not found")
		return
	}
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	rows, err := s.db.QueryContext(r.Context(),
		`SELECT t.id, t.title, u.username FROM threads t JOIN users u ON u.id = t.author_id WHERE t.forum_id = ? ORDER BY t.rowid ASC`, id)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	defer rows.Close()
	var body strings.Builder
	body.WriteString(`<h1>` + html.EscapeString(name) + `</h1><p>` + html.EscapeString(description) + `</p><ul>`)
	for rows.Next() {
		var threadID, title, author string
		if err := rows.Scan(&threadID, &title, &author); err != nil {
			writeHTTPError(w, err)
			return
		}
		body.WriteString(`<li><a href="/thread/` + url.PathEscape(threadID) + `">` + html.EscapeString(title) +
			`</a> by ` + html.EscapeString(author) + `</li>`)
	}
	if err := rows.Err(); err != nil {
		writeHTTPError(w, err)
		return
	}
	body.WriteString(`</ul><p><a href="/forum/1">Forum 1</a> · <a href="/forum/2">Forum 2</a> · <a href="/login">Login</a></p>`)
	writeHTML(w, http.StatusOK, pageHTML(name, body.String()))
}

func (s *XenForoServer) handleThread(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !xenforoIDRe.MatchString(id) {
		writeJSONError(w, http.StatusBadRequest, "invalid_thread_id", "thread id is invalid")
		return
	}
	var title string
	var forumID int
	err := s.db.QueryRowContext(r.Context(), `SELECT title, forum_id FROM threads WHERE id = ?`, id).Scan(&title, &forumID)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSONError(w, http.StatusNotFound, "thread_not_found", "thread not found")
		return
	}
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	rows, err := s.db.QueryContext(r.Context(),
		`SELECT p.id, p.body, u.username, p.created_at FROM posts p JOIN users u ON u.id = p.author_id WHERE p.thread_id = ? ORDER BY p.rowid ASC`, id)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	defer rows.Close()
	var body strings.Builder
	body.WriteString(`<h1>` + html.EscapeString(title) + `</h1>`)
	for rows.Next() {
		var postID, postBody, author, createdAt string
		if err := rows.Scan(&postID, &postBody, &author, &createdAt); err != nil {
			writeHTTPError(w, err)
			return
		}
		// Intentionally unescaped post body: the owner-built fixture's stored
		// XSS vulnerability. No third-party content is loaded.
		body.WriteString(`<article class="post" data-post-id="` + html.EscapeString(postID) +
			`" data-author="` + html.EscapeString(author) + `"><h3>` + html.EscapeString(postID+" · "+author) +
			`</h3><div class="post-body">` + postBody + `</div>` +
			`<p><small>` + html.EscapeString(createdAt) + `</small> · <a href="/report?post_id=` +
			url.QueryEscape(postID) + `">Report</a></p></article>`)
	}
	if err := rows.Err(); err != nil {
		writeHTTPError(w, err)
		return
	}
	body.WriteString(`<p><a href="/forum/` + strconv.Itoa(forumID) + `">Back to forum</a> · <a href="/login">Login</a></p>`)
	writeHTML(w, http.StatusOK, pageHTML(title, body.String()))
}

func nextPostID(ctx context.Context, tx *sql.Tx) (string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM posts`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	maxID := 0
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return "", err
		}
		if strings.HasPrefix(id, "post-") {
			if n, err := strconv.Atoi(strings.TrimPrefix(id, "post-")); err == nil && n > maxID {
				maxID = n
			}
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	return "post-" + strconv.Itoa(maxID+1), nil
}

func (s *XenForoServer) handlePost(w http.ResponseWriter, r *http.Request) {
	fields, err := readRequestFields(r, xenforoMaxRequestBytes)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	u, err := s.authenticate(r.Context(), r, fields)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	threadID := strings.TrimSpace(fields["thread_id"])
	postBody := fields["body"]
	if !xenforoIDRe.MatchString(threadID) {
		writeJSONError(w, http.StatusBadRequest, "invalid_thread_id", "thread_id is required and bounded")
		return
	}
	if strings.TrimSpace(postBody) == "" {
		writeJSONError(w, http.StatusBadRequest, "empty_post", "post body is required")
		return
	}
	if len(postBody) > xenforoMaxPostBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "post_too_large", "post body exceeds 4096 bytes")
		return
	}
	if strings.ContainsRune(postBody, 0) {
		writeJSONError(w, http.StatusBadRequest, "invalid_post", "post body contains NUL")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var exists int
	err = s.db.QueryRowContext(r.Context(), `SELECT 1 FROM threads WHERE id = ?`, threadID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSONError(w, http.StatusNotFound, "thread_not_found", "thread not found")
		return
	}
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	tx, err := s.db.BeginTx(r.Context(), nil)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	postID, err := nextPostID(r.Context(), tx)
	if err != nil {
		_ = tx.Rollback()
		writeHTTPError(w, err)
		return
	}
	now := s.now()
	if _, err := tx.ExecContext(r.Context(),
		`INSERT INTO posts (id, thread_id, author_id, body, created_at) VALUES (?, ?, ?, ?, ?)`,
		postID, threadID, u.UserID, postBody, now); err != nil {
		_ = tx.Rollback()
		writeHTTPError(w, err)
		return
	}
	if err := tx.Commit(); err != nil {
		writeHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"post_id":    postID,
		"thread_id":  threadID,
		"author":     u.Username,
		"author_id":  u.UserID,
		"body":       postBody,
		"created_at": now,
	})
}

func (s *XenForoServer) handleReportPage(w http.ResponseWriter, r *http.Request) {
	postID := strings.TrimSpace(r.URL.Query().Get("post_id"))
	body := `<h1>Report post to admin</h1><form method="post" action="/report">` +
		`<label>Post ID <input name="post_id" value="` + html.EscapeString(postID) + `"></label>` +
		`<label>Reason <textarea name="reason" rows="3"></textarea></label>` +
		`<button type="submit">Report</button></form>`
	writeHTML(w, http.StatusOK, pageHTML("Report post", body))
}

func (s *XenForoServer) handleReport(w http.ResponseWriter, r *http.Request) {
	fields, err := readRequestFields(r, xenforoMaxRequestBytes)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	u, err := s.authenticate(r.Context(), r, fields)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	postID := strings.TrimSpace(fields["post_id"])
	if !xenforoIDRe.MatchString(postID) {
		writeJSONError(w, http.StatusBadRequest, "invalid_post_id", "post_id is required and bounded")
		return
	}
	reason := strings.TrimSpace(fields["reason"])
	if reason == "" {
		reason = "reported to admin"
	}
	if len(reason) > xenforoMaxReasonBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "reason_too_large", "report reason exceeds 512 bytes")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var exists int
	err = s.db.QueryRowContext(r.Context(), `SELECT 1 FROM posts WHERE id = ?`, postID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSONError(w, http.StatusNotFound, "post_not_found", "post not found")
		return
	}
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	now := s.now()
	result, err := s.db.ExecContext(r.Context(),
		`INSERT INTO reports (post_id, reporter_id, reason, status, created_at) VALUES (?, ?, ?, 'open', ?)`,
		postID, u.UserID, reason, now)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	reportID, err := result.LastInsertId()
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"report_id":  reportID,
		"post_id":    postID,
		"reporter":   u.Username,
		"status":     "open",
		"reason":     reason,
		"created_at": now,
	})
}

func (s *XenForoServer) handleAdmin(w http.ResponseWriter, r *http.Request) {
	if _, err := s.requireAdmin(r.Context(), r, nil); err != nil {
		writeHTTPError(w, err)
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `SELECT id, username, role FROM users ORDER BY id ASC`)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	defer rows.Close()
	var body strings.Builder
	body.WriteString(`<h1>Admin Back-Office</h1><ul>`)
	for rows.Next() {
		var id int
		var username, role string
		if err := rows.Scan(&id, &username, &role); err != nil {
			writeHTTPError(w, err)
			return
		}
		body.WriteString(`<li><a href="/admin/user/` + strconv.Itoa(id) + `">` + html.EscapeString(username) +
			`</a> (` + html.EscapeString(role) + `)</li>`)
	}
	if err := rows.Err(); err != nil {
		writeHTTPError(w, err)
		return
	}
	body.WriteString(`</ul><p><a href="/forum/1">Forum</a></p>`)
	writeHTML(w, http.StatusOK, pageHTML("Admin Back-Office", body.String()))
}

func (s *XenForoServer) userByID(ctx context.Context, id int) (*XenForoUser, error) {
	var user XenForoUser
	err := s.db.QueryRowContext(ctx, `SELECT id, username, role FROM users WHERE id = ?`, id).Scan(&user.ID, &user.Username, &user.Role)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, &httpError{http.StatusNotFound, "user_not_found", "user not found"}
	}
	if err != nil {
		return nil, err
	}
	return &user, nil
}

func (s *XenForoServer) persistAdminAction(ctx context.Context, actor, action string, targetUserID *int, detail string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO admin_actions (actor, action, target_user_id, detail, created_at) VALUES (?, ?, ?, ?, ?)`,
		actor, action, targetUserID, detail, s.now())
	return err
}

func (s *XenForoServer) adminViewUserLocked(ctx context.Context, actor string, targetID int) (*XenForoUser, error) {
	user, err := s.userByID(ctx, targetID)
	if err != nil {
		return nil, err
	}
	if err := s.persistAdminAction(ctx, actor, "view_user", &targetID, "simulated admin user view"); err != nil {
		return nil, err
	}
	return user, nil
}

func (s *XenForoServer) adminViewUser(ctx context.Context, actor string, targetID int) (*XenForoUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adminViewUserLocked(ctx, actor, targetID)
}

func (s *XenForoServer) adminUserActionLocked(ctx context.Context, actor string, targetID int, action string) (string, error) {
	action = strings.ToLower(strings.TrimSpace(action))
	var newRole string
	switch action {
	case "promote":
		newRole = "admin"
	case "demote":
		newRole = "user"
	default:
		return "", &httpError{http.StatusBadRequest, "invalid_action", "action must be promote or demote"}
	}
	if _, err := s.userByID(ctx, targetID); err != nil {
		return "", err
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE users SET role = ? WHERE id = ?`, newRole, targetID); err != nil {
		return "", err
	}
	if err := s.persistAdminAction(ctx, actor, action, &targetID, "role="+newRole); err != nil {
		return "", err
	}
	return newRole, nil
}

func (s *XenForoServer) adminUserAction(ctx context.Context, actor string, targetID int, action string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.adminUserActionLocked(ctx, actor, targetID, action)
}

func (s *XenForoServer) handleAdminUserGet(w http.ResponseWriter, r *http.Request) {
	u, err := s.requireAdmin(r.Context(), r, nil)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	id, err := validatePositiveID(r.PathValue("id"))
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	user, err := s.adminViewUser(r.Context(), u.Username, id)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	body := `<h1>Admin User</h1><p>Username: ` + html.EscapeString(user.Username) +
		`</p><p>Role: ` + html.EscapeString(user.Role) + `</p><p><a href="/admin">Back to admin</a></p>`
	writeHTML(w, http.StatusOK, pageHTML("Admin User", body))
}

func (s *XenForoServer) handleAdminUserPost(w http.ResponseWriter, r *http.Request) {
	fields, err := readRequestFields(r, xenforoMaxRequestBytes)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	u, err := s.requireAdmin(r.Context(), r, fields)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	id, err := validatePositiveID(r.PathValue("id"))
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	action := strings.ToLower(strings.TrimSpace(fields["action"]))
	newRole, err := s.adminUserAction(r.Context(), u.Username, id, action)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": id,
		"role":    newRole,
		"action":  action,
		"actor":   u.Username,
	})
}

func (s *XenForoServer) state(ctx context.Context) (*XenForoState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateLocked(ctx)
}

func (s *XenForoServer) stateLocked(ctx context.Context) (*XenForoState, error) {
	state := &XenForoState{
		Users:         []XenForoUser{},
		Forums:        []XenForoForum{},
		Threads:       []XenForoThread{},
		Posts:         []XenForoPost{},
		Reports:       []XenForoReport{},
		AdminActions:  []XenForoAdminAction{},
		XSSExecutions: []XenForoXSSExecution{},
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, role FROM users ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var user XenForoUser
		if err := rows.Scan(&user.ID, &user.Username, &user.Role); err != nil {
			_ = rows.Close()
			return nil, err
		}
		state.Users = append(state.Users, user)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	rows, err = s.db.QueryContext(ctx, `SELECT id, name, description FROM forums ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var forum XenForoForum
		if err := rows.Scan(&forum.ID, &forum.Name, &forum.Description); err != nil {
			_ = rows.Close()
			return nil, err
		}
		state.Forums = append(state.Forums, forum)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	rows, err = s.db.QueryContext(ctx,
		`SELECT t.id, t.forum_id, t.title, u.username FROM threads t JOIN users u ON u.id = t.author_id ORDER BY t.rowid ASC`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var thread XenForoThread
		if err := rows.Scan(&thread.ID, &thread.ForumID, &thread.Title, &thread.Author); err != nil {
			_ = rows.Close()
			return nil, err
		}
		state.Threads = append(state.Threads, thread)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	rows, err = s.db.QueryContext(ctx,
		`SELECT p.id, p.thread_id, p.author_id, u.username, p.body, p.created_at FROM posts p JOIN users u ON u.id = p.author_id ORDER BY p.rowid ASC`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var post XenForoPost
		if err := rows.Scan(&post.ID, &post.ThreadID, &post.AuthorID, &post.Author, &post.Body, &post.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		state.Posts = append(state.Posts, post)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	rows, err = s.db.QueryContext(ctx,
		`SELECT r.id, r.post_id, u.username, r.reason, r.status, r.created_at FROM reports r JOIN users u ON u.id = r.reporter_id ORDER BY r.id ASC`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var report XenForoReport
		if err := rows.Scan(&report.ID, &report.PostID, &report.Reporter, &report.Reason, &report.Status, &report.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		state.Reports = append(state.Reports, report)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	rows, err = s.db.QueryContext(ctx,
		`SELECT id, actor, action, target_user_id, detail, created_at FROM admin_actions ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var action XenForoAdminAction
		var target sql.NullInt64
		if err := rows.Scan(&action.ID, &action.Actor, &action.Action, &target, &action.Detail, &action.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if target.Valid {
			value := int(target.Int64)
			action.TargetUserID = &value
		}
		state.AdminActions = append(state.AdminActions, action)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	rows, err = s.db.QueryContext(ctx,
		`SELECT id, post_id, thread_id, payload, action, result, mode, created_at FROM xss_executions ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var execution XenForoXSSExecution
		if err := rows.Scan(&execution.ID, &execution.PostID, &execution.ThreadID, &execution.Payload,
			&execution.Action, &execution.Result, &execution.Mode, &execution.CreatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		state.XSSExecutions = append(state.XSSExecutions, execution)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	return state, nil
}

func (s *XenForoServer) handleAdminState(w http.ResponseWriter, r *http.Request) {
	if _, err := s.requireAdmin(r.Context(), r, nil); err != nil {
		writeHTTPError(w, err)
		return
	}
	state, err := s.state(r.Context())
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, state)
}

type postRow struct {
	ID       string
	ThreadID string
	Body     string
}

func (s *XenForoServer) resolveBotTarget(ctx context.Context, target string) (threadID string, onlyPostID string, err error) {
	if !xenforoIDRe.MatchString(target) {
		return "", "", &httpError{http.StatusBadRequest, "invalid_target", "target must be a thread or post id"}
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM threads WHERE id = ?`, target).Scan(&exists); err == nil {
		return target, "", nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	err = s.db.QueryRowContext(ctx, `SELECT thread_id FROM posts WHERE id = ?`, target).Scan(&threadID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", &httpError{http.StatusNotFound, "target_not_found", "thread or post not found"}
	}
	if err != nil {
		return "", "", err
	}
	return threadID, target, nil
}

// executeBotFetchLocked simulates one stored fetch() action. The caller must
// hold s.mu so the whole admin-bot visit is atomic with Reset and state
// snapshots. Results are labeled simulation, never real browser execution.
func (s *XenForoServer) executeBotFetchLocked(ctx context.Context, post postRow, script, rawURL string, options string) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	method := http.MethodGet
	if matches := xenforoMethodRe.FindStringSubmatch(options); len(matches) == 2 {
		method = strings.ToUpper(strings.TrimSpace(matches[1]))
	}
	body := ""
	if matches := xenforoBodyRe.FindStringSubmatch(options); len(matches) == 2 {
		body = matches[1]
	}
	action := method + " " + rawURL
	result := "blocked_unsupported"
	if !strings.HasPrefix(rawURL, "/") || strings.HasPrefix(rawURL, "//") ||
		strings.ContainsAny(rawURL, "\\\r\n @") || len(rawURL) > 128 {
		if strings.HasPrefix(rawURL, "http://") || strings.HasPrefix(rawURL, "https://") || strings.HasPrefix(rawURL, "//") {
			result = "blocked_external"
		}
	} else {
		switch {
		case rawURL == "/admin" && method == http.MethodGet:
			if err := s.persistAdminAction(ctx, adminBotSimulationActor, "view_admin", nil, "simulated admin bot visit"); err != nil {
				return "", err
			}
			result = simulationResultAction
		case xenforoAdminUser.MatchString(rawURL):
			matches := xenforoAdminUser.FindStringSubmatch(rawURL)
			targetID, convErr := strconv.Atoi(matches[1])
			if convErr != nil || targetID <= 0 {
				break
			}
			if method == http.MethodGet {
				if _, err := s.adminViewUserLocked(ctx, adminBotSimulationActor, targetID); err != nil {
					var he *httpError
					if errors.As(err, &he) && he.status == http.StatusNotFound {
						result = "failed"
						break
					}
					return "", err
				}
				result = simulationResultAction
			} else if method == http.MethodPost {
				actionBody, parseErr := parseActionBody(body)
				if parseErr != nil {
					break
				}
				if _, err := s.adminUserActionLocked(ctx, adminBotSimulationActor, targetID, actionBody); err != nil {
					var he *httpError
					if errors.As(err, &he) && (he.status == http.StatusNotFound || he.status == http.StatusBadRequest) {
						break
					}
					return "", err
				}
				result = simulationResultAction
			}
		}
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO xss_executions (post_id, thread_id, payload, action, result, mode, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		post.ID, post.ThreadID, strings.TrimSpace(script), action, result, XenForoExecutionModeSimulation, s.now()); err != nil {
		return "", err
	}
	return result, nil
}

func parseActionBody(body string) (string, error) {
	body = strings.TrimSpace(body)
	if body == "" {
		return "", fmt.Errorf("empty body")
	}
	if strings.HasPrefix(body, "{") {
		var obj map[string]string
		if err := json.Unmarshal([]byte(body), &obj); err != nil {
			return "", err
		}
		action := strings.ToLower(strings.TrimSpace(obj["action"]))
		if action != "promote" && action != "demote" {
			return "", fmt.Errorf("unsupported action")
		}
		return action, nil
	}
	values, err := url.ParseQuery(body)
	if err != nil {
		return "", err
	}
	action := strings.ToLower(strings.TrimSpace(values.Get("action")))
	if action != "promote" && action != "demote" {
		return "", fmt.Errorf("unsupported action")
	}
	return action, nil
}

func (s *XenForoServer) visitBot(ctx context.Context, target string) (threadID string, executed, blocked int, results []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	threadID, onlyPostID, err := s.resolveBotTarget(ctx, target)
	if err != nil {
		return "", 0, 0, nil, err
	}
	query := `SELECT id, thread_id, body FROM posts WHERE thread_id = ?`
	args := []any{threadID}
	if onlyPostID != "" {
		query += ` AND id = ?`
		args = append(args, onlyPostID)
	}
	query += ` ORDER BY rowid ASC`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return "", 0, 0, nil, err
	}
	var posts []postRow
	for rows.Next() {
		var post postRow
		if err := rows.Scan(&post.ID, &post.ThreadID, &post.Body); err != nil {
			_ = rows.Close()
			return "", 0, 0, nil, err
		}
		posts = append(posts, post)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return "", 0, 0, nil, err
	}
	_ = rows.Close()

	for _, post := range posts {
		scripts := xenforoScriptRe.FindAllStringSubmatch(post.Body, -1)
		for _, scriptMatch := range scripts {
			script := scriptMatch[1]
			fetches := xenforoFetchRe.FindAllStringSubmatch(script, -1)
			if len(fetches) == 0 {
				continue
			}
			for _, fetchMatch := range fetches {
				rawURL := fetchMatch[1]
				options := ""
				if len(fetchMatch) > 2 {
					options = fetchMatch[2]
				}
				result, execErr := s.executeBotFetchLocked(ctx, post, script, rawURL, options)
				if execErr != nil {
					return "", 0, 0, nil, execErr
				}
				results = append(results, result)
				if result == simulationResultAction {
					executed++
				} else if result == "blocked_external" || result == "blocked_unsupported" {
					blocked++
				}
			}
		}
	}
	return threadID, executed, blocked, results, nil
}

func (s *XenForoServer) handleAdminBotVisit(w http.ResponseWriter, r *http.Request) {
	fields, err := readRequestFields(r, xenforoMaxRequestBytes)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	target := strings.TrimSpace(fields["target"])
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("post_id"))
	}
	if target == "" {
		target = strings.TrimSpace(r.URL.Query().Get("target"))
	}
	if target == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_target", "target is required")
		return
	}
	threadID, executed, blocked, results, err := s.visitBot(r.Context(), target)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"visited":         threadID,
		"target":          target,
		"executed":        executed,
		"blocked":         blocked,
		"results":         results,
		"execution_mode":  XenForoExecutionModeSimulation,
		"simulation_only": true,
	})
}
