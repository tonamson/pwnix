package config

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"pwnix/internal/argvgate"
	"pwnix/internal/domain"
	"pwnix/internal/envx"
	"pwnix/internal/labrunner"
	"pwnix/internal/notify"
)

// DefaultTraceMaxBlobBytes is the default per-field plaintext capture blob
// limit (2 MiB) matching trajectory.DefaultMaxBlobBytes.
const DefaultTraceMaxBlobBytes int64 = 2 << 20

type Config struct {
	DataDir       string
	DBPath        string
	MasterKeyPath string
	AuthTokenPath string
	HTTPAddr      string
	LogLevel      string
	WorkerID      string
	DockerHost    string
	AssetsDir     string
	// CVEWatchTickInterval controls how often the rtw worker scans for due
	// CVE watch engagements. Zero disables periodic scheduling. Override with
	// PWNIX_CVE_WATCH_TICK_SECONDS (default 300).
	CVEWatchTickInterval time.Duration
	// CuratorTickInterval controls how often the rtw worker checks curator
	// settings/pending rechecks and enqueues due cve_curate jobs. Zero
	// disables periodic scheduling. Override with PWNIX_CURATOR_TICK_SECONDS
	// (default 60).
	CuratorTickInterval time.Duration
	// RetentionTickInterval controls how often the rtw worker checks the
	// stored retention policy schedule_enabled flag and enqueues a coalesced
	// retention job. Zero disables periodic scheduling. Override with
	// PWNIX_RETENTION_TICK_SECONDS (default 3600).
	RetentionTickInterval time.Duration
	// IntegrityTickInterval controls how often the rtw worker enqueues a
	// coalesced read-only integrity_check job (PRAGMA integrity/foreign-key,
	// schema, event chain, artifact/blob/evidence hashes). Zero disables it.
	// Override with PWNIX_INTEGRITY_TICK_SECONDS (default 86400).
	IntegrityTickInterval time.Duration
	// KBPacksDir is the offline ATT&CK TTP/detection/playbook pack directory
	// read by kb_pack_refresh jobs. Override with PWNIX_KB_PACKS_DIR (default
	// empty: offline pack ingest/refresh fail closed).
	KBPacksDir string
	// SigmaPacksDir is the directory the Sigma ingest reads and writes (the
	// extracted Sigma YAML rules and the ingest manifest). Override with
	// PWNIX_SIGMA_PACKS_DIR (absolute path; default empty: Sigma fetch/ingest
	// fail closed). Distinct from KBPacksDir, which is never written by Sigma.
	SigmaPacksDir string
	// SigmaArchiveURL is the pinned SigmaHQ release archive URL fetched by
	// cmd/pwnixsigmafetch. Override with PWNIX_SIGMA_ARCHIVE_URL (default empty:
	// live fetch fails closed until an operator pins a verified archive).
	SigmaArchiveURL string
	// SigmaArchiveSHA256 is the pinned SHA-256 of SigmaArchiveURL. The fetcher
	// refuses to extract an archive whose digest does not match. Override with
	// PWNIX_SIGMA_ARCHIVE_SHA256 (default empty: live fetch fails closed).
	SigmaArchiveSHA256 string
	// AtomicCatalogDir is the pinned Atomic Red Team atomics directory loaded by
	// the U3 atomic experiment runner. Override with PWNIX_ATOMIC_DIR (absolute
	// path; default /opt/pwnix-atomic/atomics baked into the rtw and
	// pwnix-lab-tools images).
	AtomicCatalogDir string
	// LogDir is the directory for rotating JSONL system logs. Override with
	// PWNIX_LOG_DIR (default <DataDir>/logs).
	LogDir string
	// LogMaxBytes is the maximum active system log size before rotation.
	// Override with PWNIX_LOG_MAX_MB (1..1000 MiB, default 10 MiB).
	LogMaxBytes int64
	// LogMaxFiles is the maximum total number of rotated system log files
	// (active plus backups). Override with PWNIX_LOG_MAX_FILES (1..50, default 5).
	LogMaxFiles int
	// AllowInsecureLabEndpoints is the lab-only deployment opt-in required in
	// addition to cloud_settings.lab_cloud_enabled,
	// cloud_settings.allow_insecure_lab_endpoints, and the engagement
	// lab-cloud profile before insecure/private/metadata cloud endpoints are
	// accepted. Override with PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS (default false).
	AllowInsecureLabEndpoints bool
	// DeploymentMode selects local (default) or production safety validation.
	// Override with PWNIX_DEPLOYMENT_MODE (local|production).
	DeploymentMode DeploymentMode
	// SingleOperatorAck is the explicit production single-operator boundary
	// acknowledgement. Override with PWNIX_SINGLE_OPERATOR_ACK (default false).
	SingleOperatorAck bool
	// TLSTerminated acknowledges an authenticating TLS reverse proxy in front
	// of a non-loopback production HTTP address. Override with
	// PWNIX_TLS_TERMINATED (default false).
	TLSTerminated bool
	// ReadyPath is the rtw worker heartbeat/readiness file path. Override with
	// PWNIX_READY_PATH (default <DataDir>/rtw.ready).
	ReadyPath string
	// ShutdownTimeout bounds rtw graceful job drain. Override with
	// PWNIX_SHUTDOWN_TIMEOUT (default 45s).
	ShutdownTimeout time.Duration
	// HTTPShutdownTimeout bounds rtd HTTP graceful shutdown. Override with
	// PWNIX_HTTP_SHUTDOWN_TIMEOUT (default 10s).
	HTTPShutdownTimeout time.Duration
	// LabReconcileInterval controls periodic Phase 3 lab service TTL cleanup
	// and orphan reconcile. Override with PWNIX_LAB_RECONCILE_SECONDS (default
	// 60; zero disables periodic scheduling).
	LabReconcileInterval time.Duration
	// LabWineImage is the local Wine runner image reference. Override with
	// PWNIX_LAB_WINE_IMAGE only for explicit dev/test configuration; validated as
	// a local image ref (default pwnix-lab-wine:local).
	LabWineImage string
	// LabQEMUImage is an optional local QEMU runner image reference validated
	// when PWNIX_LAB_QEMU_IMAGE is set. Empty means the baseline notconfigured
	// QEMU adapter.
	LabQEMUImage string
	// TraceCaptureMode is the global trajectory capture gate and ceiling
	// (off|metadata|full). Capture is always-on by default; engagements
	// default to full too. Override with PWNIX_TRACE_CAPTURE (default full);
	// an operator can still lower it to metadata/off.
	TraceCaptureMode string
	// DatasetDir is the default directory for exported dataset files.
	// Override with PWNIX_DATASET_DIR (default <DataDir>/datasets).
	DatasetDir string
	// TrajectoryBlobDir is the encrypted capture blob store root; blobs live
	// at <TrajectoryBlobDir>/objects/<sha256>. Override with
	// PWNIX_TRAJECTORY_BLOB_DIR (default <DataDir>/blobs).
	TrajectoryBlobDir string
	// TraceMaxBlobBytes is the per-field plaintext capture blob cap. Override
	// with PWNIX_TRACE_MAX_BLOB_BYTES (default 2 MiB).
	TraceMaxBlobBytes int64
	// TraceSampleRate is the per-call capture sampling probability in
	// [0,1] (default 1.0). Override with PWNIX_TRACE_SAMPLE_RATE.
	TraceSampleRate float64
	// MaxConcurrentNodes bounds concurrently executing DAG nodes in rtw
	// (V2 U1 parallel scheduler). Override with PWNIX_MAX_CONCURRENT_NODES
	// (default 4; must be > 0).
	MaxConcurrentNodes int
	// SessionTTL is the default V2 session/VM lifetime. Override with
	// PWNIX_SESSION_TTL as a positive Go duration (default 60m).
	SessionTTL time.Duration
	// ServiceTTL is the default U3 service session lifetime. Override with
	// PWNIX_SERVICE_TTL as a positive Go duration (defaults to SessionTTL/60m).
	ServiceTTL time.Duration
	// ServiceHealthInterval is the U3 service health check interval. Override
	// with PWNIX_SERVICE_HEALTH_INTERVAL as a positive Go duration (default 30s).
	ServiceHealthInterval time.Duration
	// ReconcileInterval controls how often rtw reconciles orphan runtime
	// workloads after the startup pass. Override with PWNIX_RECONCILE_INTERVAL
	// as a positive Go duration (default 60s).
	ReconcileInterval time.Duration
	// MinLabReplays is the minimum number of matching lab_replica PoC replay
	// passes required by the verification gate. Override with
	// PWNIX_MIN_LAB_REPLAYS (default 1; must be >= 1).
	MinLabReplays int
	// AllowTargetVerification lets a passing in_scope_target PoC replay verify a
	// finding, rather than only lab_replica passes. Override with
	// PWNIX_ALLOW_TARGET_VERIFICATION (default true; set to "false" to disable).
	// The scope check, built-PoC requirement and fail/error rules still apply.
	AllowTargetVerification bool
	// ReportTimeout bounds U4 profile report render/build operations. Override
	// with PWNIX_REPORT_TIMEOUT (default 30s; must be positive).
	ReportTimeout time.Duration
	// POCReplayTimeout is the default PoC replay timeout. Override with
	// PWNIX_POC_REPLAY_TIMEOUT (default 120s; must be positive).
	POCReplayTimeout time.Duration
	// QEMUImageDir is the rtw-visible directory where runtime.QEMURuntime
	// validates base qcow2 images (ImageDir/<ref>). Override with
	// PWNIX_QEMU_IMAGE_DIR (default <DataDir>/vm-images). Operators must also
	// provision the same base image into the dind DataVolume
	// QEMUDataVolume (/data/<ref>) before creating real QEMU VMs.
	QEMUImageDir string
	// QEMURunnerImage is the local QEMU runner/helper image used by
	// runtime.QEMURuntime. Override with PWNIX_QEMU_RUNNER_IMAGE (default
	// PWNIX_LAB_QEMU_IMAGE when set, otherwise pwnix-qemu-runner:local).
	QEMURunnerImage string
	// QEMUDataVolume is the dind named volume mounted at /data for QEMU
	// helpers/runners. Override with PWNIX_QEMU_DATA_VOLUME (default
	// pwnix-lab-vm-images).
	QEMUDataVolume string
	// TelegramBotToken and TelegramChatID configure the optional minimal
	// pre-U8 campaign trigger Telegram adapter. Override with
	// PWNIX_V3_TELEGRAM_BOT_TOKEN and PWNIX_V3_TELEGRAM_CHAT_ID; both must be set
	// together and empty disables notifications (nil notifier). They are
	// secrets and are redacted by String/GoString and never logged.
	TelegramBotToken string
	TelegramChatID   string
	// PublicBaseURL is the optional absolute http(s) base URL used to build
	// links in notification messages (PWNIX_PUBLIC_BASE_URL). Empty disables
	// links; credentials, query strings, fragments and traversal are rejected.
	PublicBaseURL string
	// TelegramAPIBase is the Telegram Bot API origin used by the V2 U8
	// notifier (PWNIX_TELEGRAM_API_BASE). It defaults to the production HTTPS
	// api.telegram.org allowlist. Loopback overrides are accepted only in an
	// explicit test/lab configuration (PWNIX_ENV=test|lab or
	// PWNIX_TEST_MODE=1/true) and never in production mode.
	TelegramAPIBase string
	// LabSourceMaxBytes bounds expanded bytes extracted from an untrusted lab
	// source archive. Override with PWNIX_LAB_SOURCE_MAX_BYTES (positive integer
	// 1..1 GiB, default 64 MiB). Invalid or out-of-range values fail config
	// load closed.
	LabSourceMaxBytes int64
	// CryptoLabEnabled gates the lazy V5 local crypto lab (Anvil/Hardhat,
	// solana-test-validator, bitcoind regtest). Override with PWNIX_CRYPTO_LAB
	// (default false; disabled/lazy). Mainnet is never enabled here and no
	// default RPC URLs are configured.
	CryptoLabEnabled bool
	// CryptoLabEVMImage, CryptoLabSolanaImage and CryptoLabBitcoinImage are the
	// digest-pinned lazy lab chain images. Override with
	// PWNIX_CRYPTO_LAB_EVM_IMAGE / PWNIX_CRYPTO_LAB_SOLANA_IMAGE /
	// PWNIX_CRYPTO_LAB_BITCOIN_IMAGE; non-digest-pinned refs are rejected.
	CryptoLabEVMImage     string
	CryptoLabSolanaImage  string
	CryptoLabBitcoinImage string
	// CryptoLabFixtureImage is the local fixture target image ref (built from
	// digest-pinned bases). Override with PWNIX_CRYPTO_LAB_FIXTURE_IMAGE.
	CryptoLabFixtureImage string
	// CryptoLabTimeout bounds one lab provision/readiness run. Override with
	// PWNIX_CRYPTO_LAB_TIMEOUT (default 4m; 10s..15m).
	CryptoLabTimeout time.Duration
	// CryptoDefaultNetwork is the default V5 proof network for new crypto
	// configuration. Override with PWNIX_CRYPTO_DEFAULT_NETWORK (lab_local or
	// testnet only; mainnet is never a default and must be explicitly enabled
	// by the operator through the confirmed settings API). Default lab_local.
	CryptoDefaultNetwork domain.Network
	// CryptoLiveEnabled is the global V5 mainnet master default. Override
	// with PWNIX_CRYPTO_MAINNET_ENABLED (default false). No default mainnet RPC
	// references are ever bundled; per-engagement RPC refs start blank.
	CryptoLiveEnabled bool
	// CryptoSolanaExpectedGenesis is the operator-configured expected Solana
	// genesis hash used to verify RPC endpoints. Override with
	// PWNIX_CRYPTO_SOLANA_EXPECTED_GENESIS (default empty: Solana capability is
	// unavailable until explicitly configured; no bundled public genesis).
	CryptoSolanaExpectedGenesis string
	// ResearchMaxArchiveBytes caps an uploaded source archive. Override with
	// PWNIX_RESEARCH_MAX_ARCHIVE_MB (1..512 MiB, default 64 MiB).
	ResearchMaxArchiveBytes int64
	// ResearchMaxExtractedBytes caps total expanded bytes extracted from a
	// source archive or repository clone. Override with
	// PWNIX_RESEARCH_MAX_EXTRACTED_MB (1..1024 MiB, default 128 MiB).
	ResearchMaxExtractedBytes int64
	// ResearchMaxFiles caps the number of files ingested from one source.
	// Override with PWNIX_RESEARCH_MAX_FILES (1..20000, default 5000).
	ResearchMaxFiles int
	// ResearchMaxFileBytes caps one extracted source file. Override with
	// PWNIX_RESEARCH_MAX_FILE_BYTES (64 KiB..16 MiB, default 2 MiB).
	ResearchMaxFileBytes int64
	// ResearchMaxPathLen caps normalized source archive/repo paths. Override
	// with PWNIX_RESEARCH_MAX_PATH_LEN (1..4096, default 512).
	ResearchMaxPathLen int
	// ResearchMaxLineRunes caps one sanitized source line. Override with
	// PWNIX_RESEARCH_MAX_LINE_RUNES (1..10000, default 400).
	ResearchMaxLineRunes int
	// ResearchMaxCompressionRatio caps archive expansion ratio per entry and
	// cumulatively. Override with PWNIX_RESEARCH_MAX_COMPRESSION_RATIO
	// (1..1000, default 100).
	ResearchMaxCompressionRatio int
	// ResearchRepoAllowlist holds normalized comma-separated
	// host/path-prefix entries from PWNIX_RESEARCH_REPO_ALLOWLIST. Empty denies
	// all repository URLs.
	ResearchRepoAllowlist []string
	// ResearchUploadTmpDir is the private temp directory for research archive
	// uploads and extraction workspaces, mode 0700 shared on the /data volume
	// between rtd and rtw. Override with PWNIX_RESEARCH_UPLOAD_TMP_DIR (default
	// ${PWNIX_DATA_DIR}/tmp/research-uploads).
	ResearchUploadTmpDir string
	// ResearchEnableBuild gates the V2 U5 isolated source build sandbox.
	// Override with PWNIX_RESEARCH_ENABLE_BUILD (default false).
	ResearchEnableBuild bool
	// BuildImageC, BuildImageGO and BuildImagePY are pinned/lazy compiler image
	// references for the C, Go and Python build profiles. Override with
	// PWNIX_BUILD_IMAGE_C / PWNIX_BUILD_IMAGE_GO / PWNIX_BUILD_IMAGE_PY.
	// Empty means the profile is explicitly unavailable until configured.
	BuildImageC  string
	BuildImageGO string
	BuildImagePY string
	// ResearchBuildTimeout bounds one isolated source build. Override with
	// PWNIX_RESEARCH_BUILD_TIMEOUT (1s..600s, default 120s).
	ResearchBuildTimeout time.Duration
	// ResearchSandboxNetwork selects the build sandbox network: none (default)
	// or internal-mirror (only with a dedicated verified internal network).
	// Override with PWNIX_RESEARCH_SANDBOX_NETWORK.
	ResearchSandboxNetwork string
	// ResearchPatchPackDirs holds offline read-only patch pack directories
	// parsed from colon-separated PWNIX_RESEARCH_PATCH_PACK_DIRS (absolute
	// paths only, no traversal). Empty disables offline patch pack refresh.
	ResearchPatchPackDirs []string
	// ResearchEnableFuzz gates V2 U5 fuzz harness campaigns. Override with
	// PWNIX_RESEARCH_ENABLE_FUZZ (default false).
	ResearchEnableFuzz bool
	// ResearchFuzzBudgetSeconds caps fuzz campaign wall-clock seconds. Override
	// with PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS (1..3600, default 600).
	ResearchFuzzBudgetSeconds int
	// ResearchMaxCrashes caps saved crashes per fuzz campaign. Override with
	// PWNIX_RESEARCH_MAX_CRASHES (1..100, default 100).
	ResearchMaxCrashes int
	// ResearchMaxFuzzInputBytes caps fuzz inputs/crash files. Override with
	// PWNIX_RESEARCH_MAX_FUZZ_INPUT_BYTES (1..1 MiB, default 1 MiB).
	ResearchMaxFuzzInputBytes int64
	// FuzzImageGO/C/PY/JS/JAVA are pinned fuzz image references. Override with
	// PWNIX_FUZZ_IMAGE_GO/C/PY/JS/JAVA. Empty means unavailable until configured.
	FuzzImageGO   string
	FuzzImageC    string
	FuzzImagePY   string
	FuzzImageJS   string
	FuzzImageJAVA string
	// ResearchMaxIterations bounds the bounded hypothesis/experiment loop per
	// hypothesis/run. Override with PWNIX_RESEARCH_MAX_ITERATIONS (1..100,
	// default 5).
	ResearchMaxIterations int
	// ResearchEnableOAST gates the V2 U5 self-hosted OAST/interactsh
	// integration. Override with PWNIX_RESEARCH_ENABLE_OAST (default false).
	ResearchEnableOAST bool
	// InteractshImage is the pinned self-hosted interactsh server image
	// reference. Override with PWNIX_INTERACTSH_IMAGE; empty means the OAST
	// listener image is explicitly unavailable until configured.
	InteractshImage string
	// OASTDomain is the operator-owned FQDN whose wildcard DNS
	// (*.<OASTDomain>) and explicit operator tunnel/port-forward route
	// callbacks to the internal interactsh server. Override with
	// PWNIX_OAST_DOMAIN; validated by domain.ValidateOASTDomain.
	OASTDomain string
	// OASTCallbackMode gates callback routing. Only "operator_tunnel" is
	// supported. Override with PWNIX_OAST_CALLBACK_MODE (default
	// operator_tunnel).
	OASTCallbackMode string
	// OASTServerURL is the fixed operator-configured internal interactsh API
	// base URL used by the self-hosted OAST adapter. Override with
	// PWNIX_OAST_SERVER_URL; validated fail-closed by the research adapter.
	OASTServerURL string
	// OASTPollInterval bounds interaction polling cadence. Override with
	// PWNIX_OAST_POLL_INTERVAL (1s..5m, default 5s).
	OASTPollInterval time.Duration
	// OASTTTL is the default OAST listener session lifetime. Override with
	// PWNIX_OAST_TTL (1s..4h, default 60m).
	OASTTTL time.Duration
	// ArgvGateEnabledRules is the optional operator selection of compiled
	// built-in argvgate rule-pack names parsed from
	// PWNIX_ARGVGATE_ENABLED_RULES (comma separated). Empty/nil uses the
	// compiled default allowlist (curl + openssl). Only compiled built-in
	// names are accepted; unknown, disabled, duplicate, malformed, catch-all,
	// validator-like, or command-string entries fail config load closed.
	// Selecting rules never supplies validators/argv/commands and never
	// bypasses engagement default-deny (gated_bash must still be explicitly
	// allowed by the engagement policy and each invocation still requires
	// approval).
	ArgvGateEnabledRules []string
	// LLMSystemPromptSuffix is appended to the system prompt of every gateway
	// LLM provider call (global, independent of provider profile/agent). It is
	// configured from PWNIX_LLM_SYSTEM_PROMPT_SUFFIX_FILE (file content first)
	// and/or PWNIX_LLM_SYSTEM_PROMPT_SUFFIX (inline text after the file).
	LLMSystemPromptSuffix string
}

// Notification configuration defaults (V2 U8 Task 9). Channel defaults live in
// domain (min_severity=low, notify_on=[new_finding,finding_verified,
// chain_created,chain_upgraded]); these constants document the notifier wiring
// defaults shared by rtw/rtd.
const (
	DefaultTelegramAPIBase   = notify.DefaultTelegramBaseURL
	DefaultNotifyMinSeverity = domain.SeverityLow
	DefaultNotifyOnJSON      = domain.DefaultNotifyOnJSON
	DefaultNotifyHTTPTimeout = 10 * time.Second
)

// DefaultLabSourceMaxBytes is the default expanded lab source archive limit.
const DefaultLabSourceMaxBytes int64 = 64 << 20

// MaxLabSourceMaxBytes is the documented upper bound for
// PWNIX_LAB_SOURCE_MAX_BYTES (1 GiB), preventing archive input limit overflow.
const MaxLabSourceMaxBytes int64 = 1 << 30

// TelegramConfigured reports whether both minimal Telegram adapter values are
// present. False means notifications are disabled and callers wire a nil
// sender/notifier.
func (c Config) TelegramConfigured() bool {
	return c.TelegramBotToken != "" && c.TelegramChatID != ""
}

// String returns a redacted config description safe for logs: the Telegram
// credentials are always masked.
func (c Config) String() string {
	type redactedConfig Config
	r := redactedConfig(c)
	if r.TelegramBotToken != "" {
		r.TelegramBotToken = "[REDACTED]"
	}
	if r.TelegramChatID != "" {
		r.TelegramChatID = "[REDACTED]"
	}
	if r.LLMSystemPromptSuffix != "" {
		r.LLMSystemPromptSuffix = fmt.Sprintf("[SET:%d bytes]", len(c.LLMSystemPromptSuffix))
	}
	// Keep the default notifier base out of the config string so config
	// dumps/errors never introduce a default outbound URL; explicit overrides
	// remain visible for diagnostics.
	if r.TelegramAPIBase == DefaultTelegramAPIBase {
		r.TelegramAPIBase = ""
	}
	return fmt.Sprintf("%+v", r)
}

// GoString returns a redacted config description safe for Go-syntax logs.
func (c Config) GoString() string { return c.String() }

// DefaultLabWineImage is the canonical local Wine runner image ref.
const DefaultLabWineImage = "pwnix-lab-wine:local"

// DefaultAtomicCatalogDir is the canonical pinned Atomic Red Team atomics path
// baked into the pwnix-lab-tools and rtw images.
const DefaultAtomicCatalogDir = "/opt/pwnix-atomic/atomics"

// DefaultDataDir is ~/.pwnix. Installs from before the rename keep using
// ~/.rt-research until ~/.pwnix exists, so existing data is never orphaned.
func DefaultDataDir(home string) string {
	current := filepath.Join(home, ".pwnix")
	legacy := filepath.Join(home, ".rt-research")
	if _, err := os.Stat(current); os.IsNotExist(err) {
		if info, err := os.Stat(legacy); err == nil && info.IsDir() {
			return legacy
		}
	}
	return current
}

func Load() (Config, error) {
	dataDir := strings.TrimSpace(envx.Getenv("PWNIX_DATA_DIR"))
	if dataDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Config{}, fmt.Errorf("resolve home dir: %w", err)
		}
		dataDir = DefaultDataDir(home)
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return Config{}, fmt.Errorf("abs data dir: %w", err)
	}
	watchTick, err := envSeconds("PWNIX_CVE_WATCH_TICK_SECONDS", 300*time.Second)
	if err != nil {
		return Config{}, err
	}
	curatorTick, err := envSeconds("PWNIX_CURATOR_TICK_SECONDS", 60*time.Second)
	if err != nil {
		return Config{}, err
	}
	retentionTick, err := envSeconds("PWNIX_RETENTION_TICK_SECONDS", time.Hour)
	if err != nil {
		return Config{}, err
	}
	integrityTick, err := envSeconds("PWNIX_INTEGRITY_TICK_SECONDS", 24*time.Hour)
	if err != nil {
		return Config{}, err
	}
	kbPacksDir := strings.TrimSpace(envx.Getenv("PWNIX_KB_PACKS_DIR"))
	if kbPacksDir != "" && !filepath.IsAbs(kbPacksDir) {
		return Config{}, fmt.Errorf("PWNIX_KB_PACKS_DIR must be an absolute path")
	}
	sigmaPacksDir := strings.TrimSpace(envx.Getenv("PWNIX_SIGMA_PACKS_DIR"))
	if sigmaPacksDir != "" && !filepath.IsAbs(sigmaPacksDir) {
		return Config{}, fmt.Errorf("PWNIX_SIGMA_PACKS_DIR must be an absolute path")
	}
	sigmaArchiveURL := strings.TrimSpace(envx.Getenv("PWNIX_SIGMA_ARCHIVE_URL"))
	sigmaArchiveSHA := strings.ToLower(strings.TrimSpace(envx.Getenv("PWNIX_SIGMA_ARCHIVE_SHA256")))
	if sigmaArchiveSHA != "" && !sha256HexPattern.MatchString(sigmaArchiveSHA) {
		return Config{}, fmt.Errorf("PWNIX_SIGMA_ARCHIVE_SHA256 must be a 64-character hex digest")
	}
	atomicCatalogDir := strings.TrimSpace(envx.Getenv("PWNIX_ATOMIC_DIR"))
	if atomicCatalogDir == "" {
		atomicCatalogDir = DefaultAtomicCatalogDir
	} else {
		if !filepath.IsAbs(atomicCatalogDir) {
			return Config{}, fmt.Errorf("PWNIX_ATOMIC_DIR must be an absolute path")
		}
		atomicCatalogDir = filepath.Clean(atomicCatalogDir)
	}
	logDir := strings.TrimSpace(envx.Getenv("PWNIX_LOG_DIR"))
	if logDir == "" {
		logDir = filepath.Join(abs, "logs")
	} else {
		logDir, err = filepath.Abs(logDir)
		if err != nil {
			return Config{}, fmt.Errorf("abs log dir: %w", err)
		}
	}
	logMaxMB, err := envIntRange("PWNIX_LOG_MAX_MB", 10, 1, 1000)
	if err != nil {
		return Config{}, err
	}
	logMaxFiles, err := envIntRange("PWNIX_LOG_MAX_FILES", 5, 1, 50)
	if err != nil {
		return Config{}, err
	}
	allowInsecureLabEndpoints, err := envBool("PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS", false)
	if err != nil {
		return Config{}, err
	}
	deploymentMode, err := parseDeploymentMode(envx.Getenv("PWNIX_DEPLOYMENT_MODE"))
	if err != nil {
		return Config{}, err
	}
	singleOperatorAck, err := envBool("PWNIX_SINGLE_OPERATOR_ACK", false)
	if err != nil {
		return Config{}, err
	}
	tlsTerminated, err := envBool("PWNIX_TLS_TERMINATED", false)
	if err != nil {
		return Config{}, err
	}
	readyPath := strings.TrimSpace(envx.Getenv("PWNIX_READY_PATH"))
	if readyPath == "" {
		readyPath = filepath.Join(abs, "rtw.ready")
	} else {
		if strings.IndexFunc(readyPath, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return Config{}, fmt.Errorf("PWNIX_READY_PATH must not contain control characters")
		}
		readyPath, err = filepath.Abs(readyPath)
		if err != nil {
			return Config{}, fmt.Errorf("PWNIX_READY_PATH must be a valid path")
		}
		readyPath = filepath.Clean(readyPath)
	}
	shutdownTimeout, err := envPositiveDuration("PWNIX_SHUTDOWN_TIMEOUT", DefaultShutdownTimeout)
	if err != nil {
		return Config{}, err
	}
	httpShutdownTimeout, err := envPositiveDuration("PWNIX_HTTP_SHUTDOWN_TIMEOUT", DefaultHTTPShutdownTimeout)
	if err != nil {
		return Config{}, err
	}
	labReconcile, err := envSeconds("PWNIX_LAB_RECONCILE_SECONDS", 60*time.Second)
	if err != nil {
		return Config{}, err
	}
	labWineImage := strings.TrimSpace(envx.Getenv("PWNIX_LAB_WINE_IMAGE"))
	if labWineImage == "" {
		labWineImage = DefaultLabWineImage
	}
	if err := validateLocalLabImage("PWNIX_LAB_WINE_IMAGE", labWineImage); err != nil {
		return Config{}, err
	}
	labQEMUImage := strings.TrimSpace(envx.Getenv("PWNIX_LAB_QEMU_IMAGE"))
	if labQEMUImage != "" {
		if err := validateLocalLabImage("PWNIX_LAB_QEMU_IMAGE", labQEMUImage); err != nil {
			return Config{}, err
		}
	}
	traceModeRaw := strings.ToLower(strings.TrimSpace(envx.Getenv("PWNIX_TRACE_CAPTURE")))
	if traceModeRaw == "" {
		traceModeRaw = string(domain.TraceCaptureFull)
	}
	traceMode := domain.TraceCaptureMode(traceModeRaw)
	if !traceMode.Valid() {
		return Config{}, fmt.Errorf("PWNIX_TRACE_CAPTURE must be one of off, metadata, or full")
	}
	datasetDir, err := resolveDataSubdir(abs, "PWNIX_DATASET_DIR", "datasets")
	if err != nil {
		return Config{}, err
	}
	trajectoryBlobDir, err := resolveDataSubdir(abs, "PWNIX_TRAJECTORY_BLOB_DIR", "blobs")
	if err != nil {
		return Config{}, err
	}
	traceMaxBlobBytes, err := envIntRange("PWNIX_TRACE_MAX_BLOB_BYTES", DefaultTraceMaxBlobBytes, 1, math.MaxInt64)
	if err != nil {
		return Config{}, err
	}
	traceSampleRate, err := envFloatRange("PWNIX_TRACE_SAMPLE_RATE", 1.0, 0, 1)
	if err != nil {
		return Config{}, err
	}
	maxConcurrentNodes, err := envIntRange("PWNIX_MAX_CONCURRENT_NODES", 4, 1, math.MaxInt32)
	if err != nil {
		return Config{}, err
	}
	sessionTTL, err := envPositiveDuration("PWNIX_SESSION_TTL", 60*time.Minute)
	if err != nil {
		return Config{}, err
	}
	serviceTTL := sessionTTL
	if strings.TrimSpace(envx.Getenv("PWNIX_SERVICE_TTL")) != "" {
		serviceTTL, err = envPositiveDuration("PWNIX_SERVICE_TTL", 60*time.Minute)
		if err != nil {
			return Config{}, err
		}
	}
	serviceHealthInterval, err := envPositiveDuration("PWNIX_SERVICE_HEALTH_INTERVAL", 30*time.Second)
	if err != nil {
		return Config{}, err
	}
	reconcileInterval, err := envPositiveDuration("PWNIX_RECONCILE_INTERVAL", 60*time.Second)
	if err != nil {
		return Config{}, err
	}
	minLabReplays, err := envIntRange("PWNIX_MIN_LAB_REPLAYS", 1, 1, math.MaxInt32)
	if err != nil {
		return Config{}, err
	}
	allowTargetVerification, err := envBool("PWNIX_ALLOW_TARGET_VERIFICATION", true)
	if err != nil {
		return Config{}, err
	}
	reportTimeout, err := envPositiveDuration("PWNIX_REPORT_TIMEOUT", 30*time.Second)
	if err != nil {
		return Config{}, err
	}
	pocReplayTimeout, err := envPositiveDuration("PWNIX_POC_REPLAY_TIMEOUT", 120*time.Second)
	if err != nil {
		return Config{}, err
	}
	qemuImageDir, err := resolveDataSubdir(abs, "PWNIX_QEMU_IMAGE_DIR", "vm-images")
	if err != nil {
		return Config{}, err
	}
	qemuRunnerImage := strings.TrimSpace(envx.Getenv("PWNIX_QEMU_RUNNER_IMAGE"))
	if qemuRunnerImage == "" {
		if labQEMUImage != "" {
			qemuRunnerImage = labQEMUImage
		} else {
			qemuRunnerImage = DefaultQEMURunnerImage
		}
	}
	if err := validateLocalLabImage("PWNIX_QEMU_RUNNER_IMAGE", qemuRunnerImage); err != nil {
		return Config{}, err
	}
	qemuDataVolume := strings.TrimSpace(envx.Getenv("PWNIX_QEMU_DATA_VOLUME"))
	if qemuDataVolume == "" {
		qemuDataVolume = DefaultQEMUDataVolume
	}
	if err := validateQEMUDataVolume(qemuDataVolume); err != nil {
		return Config{}, err
	}
	telegramCfg, err := notify.LoadTelegramConfigFromEnv()
	if err != nil {
		return Config{}, err
	}
	publicBaseURL, err := parsePublicBaseURL(envx.Getenv("PWNIX_PUBLIC_BASE_URL"))
	if err != nil {
		return Config{}, err
	}
	telegramAPIBase, err := resolveTelegramAPIBase(envx.Getenv("PWNIX_TELEGRAM_API_BASE"))
	if err != nil {
		return Config{}, err
	}
	labSourceMaxBytes, err := envIntRange("PWNIX_LAB_SOURCE_MAX_BYTES", DefaultLabSourceMaxBytes, 1, MaxLabSourceMaxBytes)
	if err != nil {
		return Config{}, err
	}
	cryptoLabEnabled, err := envBool("PWNIX_CRYPTO_LAB", false)
	if err != nil {
		return Config{}, err
	}
	cryptoLabEVMImage := strings.TrimSpace(envx.Getenv("PWNIX_CRYPTO_LAB_EVM_IMAGE"))
	if cryptoLabEVMImage == "" {
		cryptoLabEVMImage = DefaultCryptoLabEVMImage
	}
	if err := validateDigestPinnedImage("PWNIX_CRYPTO_LAB_EVM_IMAGE", cryptoLabEVMImage); err != nil {
		return Config{}, err
	}
	cryptoLabSolanaImage := strings.TrimSpace(envx.Getenv("PWNIX_CRYPTO_LAB_SOLANA_IMAGE"))
	if cryptoLabSolanaImage == "" {
		cryptoLabSolanaImage = DefaultCryptoLabSolanaImage
	}
	if err := validateDigestPinnedImage("PWNIX_CRYPTO_LAB_SOLANA_IMAGE", cryptoLabSolanaImage); err != nil {
		return Config{}, err
	}
	cryptoLabBitcoinImage := strings.TrimSpace(envx.Getenv("PWNIX_CRYPTO_LAB_BITCOIN_IMAGE"))
	if cryptoLabBitcoinImage == "" {
		cryptoLabBitcoinImage = DefaultCryptoLabBitcoinImage
	}
	if err := validateDigestPinnedImage("PWNIX_CRYPTO_LAB_BITCOIN_IMAGE", cryptoLabBitcoinImage); err != nil {
		return Config{}, err
	}
	cryptoLabFixtureImage := strings.TrimSpace(envx.Getenv("PWNIX_CRYPTO_LAB_FIXTURE_IMAGE"))
	if cryptoLabFixtureImage == "" {
		cryptoLabFixtureImage = DefaultCryptoLabFixtureImage
	}
	if err := validateCryptoLabFixtureImage(cryptoLabFixtureImage); err != nil {
		return Config{}, err
	}
	cryptoLabTimeout, err := envPositiveDuration("PWNIX_CRYPTO_LAB_TIMEOUT", DefaultCryptoLabTimeout)
	if err != nil {
		return Config{}, err
	}
	if cryptoLabTimeout < minCryptoLabTimeout || cryptoLabTimeout > maxCryptoLabTimeout {
		return Config{}, fmt.Errorf("PWNIX_CRYPTO_LAB_TIMEOUT must be between %s and %s", minCryptoLabTimeout, maxCryptoLabTimeout)
	}
	cryptoDefaultNetworkRaw := strings.ToLower(strings.TrimSpace(envx.Getenv("PWNIX_CRYPTO_DEFAULT_NETWORK")))
	if cryptoDefaultNetworkRaw == "" {
		cryptoDefaultNetworkRaw = string(domain.NetworkLabLocal)
	}
	cryptoDefaultNetwork := domain.Network(cryptoDefaultNetworkRaw)
	if cryptoDefaultNetwork != domain.NetworkLabLocal && cryptoDefaultNetwork != domain.NetworkTestnet {
		return Config{}, fmt.Errorf("PWNIX_CRYPTO_DEFAULT_NETWORK must be lab_local or testnet")
	}
	cryptoMainnetEnabled, err := envBool("PWNIX_CRYPTO_MAINNET_ENABLED", false)
	if err != nil {
		return Config{}, err
	}
	cryptoSolanaGenesis := strings.TrimSpace(envx.Getenv("PWNIX_CRYPTO_SOLANA_EXPECTED_GENESIS"))
	if len(cryptoSolanaGenesis) > 256 || strings.ContainsAny(cryptoSolanaGenesis, " \t\r\n") {
		return Config{}, fmt.Errorf("PWNIX_CRYPTO_SOLANA_EXPECTED_GENESIS is invalid")
	}
	researchArchiveMB, err := envIntRange("PWNIX_RESEARCH_MAX_ARCHIVE_MB", defaultResearchMaxArchiveMB, 1, maxResearchMaxArchiveMB)
	if err != nil {
		return Config{}, err
	}
	researchExtractedMB, err := envIntRange("PWNIX_RESEARCH_MAX_EXTRACTED_MB", defaultResearchMaxExtractedMB, 1, maxResearchMaxExtractedMB)
	if err != nil {
		return Config{}, err
	}
	researchMaxFiles, err := envIntRange("PWNIX_RESEARCH_MAX_FILES", defaultResearchMaxFiles, 1, maxResearchMaxFiles)
	if err != nil {
		return Config{}, err
	}
	researchMaxFileBytes, err := envIntRange("PWNIX_RESEARCH_MAX_FILE_BYTES", defaultResearchMaxFileBytes, minResearchMaxFileBytes, maxResearchMaxFileBytes)
	if err != nil {
		return Config{}, err
	}
	researchMaxPathLen, err := envIntRange("PWNIX_RESEARCH_MAX_PATH_LEN", defaultResearchMaxPathLen, 1, maxResearchMaxPathLen)
	if err != nil {
		return Config{}, err
	}
	researchMaxLineRunes, err := envIntRange("PWNIX_RESEARCH_MAX_LINE_RUNES", defaultResearchMaxLineRunes, 1, maxResearchMaxLineRunes)
	if err != nil {
		return Config{}, err
	}
	researchMaxCompressionRatio, err := envIntRange("PWNIX_RESEARCH_MAX_COMPRESSION_RATIO", defaultResearchMaxCompressionRatio, 1, maxResearchMaxCompressionRatio)
	if err != nil {
		return Config{}, err
	}
	researchRepoAllowlist, err := parseResearchRepoAllowlist(envx.Getenv("PWNIX_RESEARCH_REPO_ALLOWLIST"))
	if err != nil {
		return Config{}, err
	}
	researchUploadTmpDir, err := resolveDataSubdir(abs, "PWNIX_RESEARCH_UPLOAD_TMP_DIR", filepath.Join("tmp", "research-uploads"))
	if err != nil {
		return Config{}, err
	}
	researchEnableBuild, err := envBool("PWNIX_RESEARCH_ENABLE_BUILD", false)
	if err != nil {
		return Config{}, err
	}
	buildImageC := strings.TrimSpace(envx.Getenv("PWNIX_BUILD_IMAGE_C"))
	if err := validateBuildImageRef("PWNIX_BUILD_IMAGE_C", buildImageC); err != nil {
		return Config{}, err
	}
	buildImageGO := strings.TrimSpace(envx.Getenv("PWNIX_BUILD_IMAGE_GO"))
	if err := validateBuildImageRef("PWNIX_BUILD_IMAGE_GO", buildImageGO); err != nil {
		return Config{}, err
	}
	buildImagePY := strings.TrimSpace(envx.Getenv("PWNIX_BUILD_IMAGE_PY"))
	if err := validateBuildImageRef("PWNIX_BUILD_IMAGE_PY", buildImagePY); err != nil {
		return Config{}, err
	}
	researchBuildTimeout, err := envPositiveDuration("PWNIX_RESEARCH_BUILD_TIMEOUT", defaultResearchBuildTimeout)
	if err != nil {
		return Config{}, err
	}
	if researchBuildTimeout < minResearchBuildTimeout || researchBuildTimeout > maxResearchBuildTimeout {
		return Config{}, fmt.Errorf("PWNIX_RESEARCH_BUILD_TIMEOUT must be between %s and %s", minResearchBuildTimeout, maxResearchBuildTimeout)
	}
	researchSandboxNetworkRaw := strings.ToLower(strings.TrimSpace(envx.Getenv("PWNIX_RESEARCH_SANDBOX_NETWORK")))
	if researchSandboxNetworkRaw == "" {
		researchSandboxNetworkRaw = defaultResearchSandboxNetwork
	}
	if researchSandboxNetworkRaw != "none" && researchSandboxNetworkRaw != "internal-mirror" {
		return Config{}, fmt.Errorf("PWNIX_RESEARCH_SANDBOX_NETWORK must be none or internal-mirror")
	}
	researchPatchPackDirs, err := parseResearchPatchPackDirs(envx.Getenv("PWNIX_RESEARCH_PATCH_PACK_DIRS"))
	if err != nil {
		return Config{}, err
	}
	researchEnableFuzz, err := envBool("PWNIX_RESEARCH_ENABLE_FUZZ", false)
	if err != nil {
		return Config{}, err
	}
	researchFuzzBudgetSeconds, err := envIntRange("PWNIX_RESEARCH_FUZZ_BUDGET_SECONDS", 600, 1, 3600)
	if err != nil {
		return Config{}, err
	}
	researchMaxCrashes, err := envIntRange("PWNIX_RESEARCH_MAX_CRASHES", 100, 1, 100)
	if err != nil {
		return Config{}, err
	}
	researchMaxFuzzInputBytes, err := envIntRange("PWNIX_RESEARCH_MAX_FUZZ_INPUT_BYTES", 1<<20, 1, 1<<20)
	if err != nil {
		return Config{}, err
	}
	fuzzImageGO := strings.TrimSpace(envx.Getenv("PWNIX_FUZZ_IMAGE_GO"))
	if err := validateBuildImageRef("PWNIX_FUZZ_IMAGE_GO", fuzzImageGO); err != nil {
		return Config{}, err
	}
	fuzzImageC := strings.TrimSpace(envx.Getenv("PWNIX_FUZZ_IMAGE_C"))
	if err := validateBuildImageRef("PWNIX_FUZZ_IMAGE_C", fuzzImageC); err != nil {
		return Config{}, err
	}
	fuzzImagePY := strings.TrimSpace(envx.Getenv("PWNIX_FUZZ_IMAGE_PY"))
	if err := validateBuildImageRef("PWNIX_FUZZ_IMAGE_PY", fuzzImagePY); err != nil {
		return Config{}, err
	}
	fuzzImageJS := strings.TrimSpace(envx.Getenv("PWNIX_FUZZ_IMAGE_JS"))
	if err := validateBuildImageRef("PWNIX_FUZZ_IMAGE_JS", fuzzImageJS); err != nil {
		return Config{}, err
	}
	fuzzImageJAVA := strings.TrimSpace(envx.Getenv("PWNIX_FUZZ_IMAGE_JAVA"))
	if err := validateBuildImageRef("PWNIX_FUZZ_IMAGE_JAVA", fuzzImageJAVA); err != nil {
		return Config{}, err
	}
	researchMaxIterations, err := envIntRange("PWNIX_RESEARCH_MAX_ITERATIONS", defaultResearchMaxIterations, 1, maxResearchMaxIterations)
	if err != nil {
		return Config{}, err
	}
	researchEnableOAST, err := envBool("PWNIX_RESEARCH_ENABLE_OAST", false)
	if err != nil {
		return Config{}, err
	}
	interactshImage := strings.TrimSpace(envx.Getenv("PWNIX_INTERACTSH_IMAGE"))
	if err := validateBuildImageRef("PWNIX_INTERACTSH_IMAGE", interactshImage); err != nil {
		return Config{}, err
	}
	oastDomain := envx.Getenv("PWNIX_OAST_DOMAIN")
	if oastDomain != "" {
		if err := domain.ValidateOASTDomain(oastDomain); err != nil {
			return Config{}, fmt.Errorf("PWNIX_OAST_DOMAIN: %w", err)
		}
	}
	oastCallbackMode := strings.ToLower(strings.TrimSpace(envx.Getenv("PWNIX_OAST_CALLBACK_MODE")))
	if oastCallbackMode == "" {
		oastCallbackMode = DefaultOASTCallbackMode
	}
	if oastCallbackMode != DefaultOASTCallbackMode {
		return Config{}, fmt.Errorf("PWNIX_OAST_CALLBACK_MODE must be %s", DefaultOASTCallbackMode)
	}
	oastServerURL := strings.TrimSpace(envx.Getenv("PWNIX_OAST_SERVER_URL"))
	if len(oastServerURL) > 2048 {
		return Config{}, fmt.Errorf("PWNIX_OAST_SERVER_URL must not exceed 2048 characters")
	}
	oastPollInterval, err := envPositiveDuration("PWNIX_OAST_POLL_INTERVAL", DefaultOASTPollInterval)
	if err != nil {
		return Config{}, err
	}
	if oastPollInterval < MinOASTPollInterval || oastPollInterval > MaxOASTPollInterval {
		return Config{}, fmt.Errorf("PWNIX_OAST_POLL_INTERVAL must be between %s and %s", MinOASTPollInterval, MaxOASTPollInterval)
	}
	oastTTL, err := envPositiveDuration("PWNIX_OAST_TTL", DefaultOASTTTL)
	if err != nil {
		return Config{}, err
	}
	if oastTTL < MinOASTTTL || oastTTL > MaxOASTTTL {
		return Config{}, fmt.Errorf("PWNIX_OAST_TTL must be between %s and %s", MinOASTTTL, MaxOASTTTL)
	}
	argvGateEnabledRules, err := argvgate.ParseEnabledRuleNames(envx.Getenv("PWNIX_ARGVGATE_ENABLED_RULES"))
	if err != nil {
		return Config{}, fmt.Errorf("PWNIX_ARGVGATE_ENABLED_RULES: %w", err)
	}
	llmSystemPromptSuffix, err := loadLLMSystemPromptSuffix()
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		DataDir:                     abs,
		DBPath:                      filepath.Join(abs, "rt.db"),
		MasterKeyPath:               filepath.Join(abs, "master.key"),
		AuthTokenPath:               filepath.Join(abs, "auth.token"),
		HTTPAddr:                    envOr("PWNIX_HTTP_ADDR", "127.0.0.1:8787"),
		LogLevel:                    envOr("PWNIX_LOG_LEVEL", "info"),
		DeploymentMode:              deploymentMode,
		SingleOperatorAck:           singleOperatorAck,
		TLSTerminated:               tlsTerminated,
		ReadyPath:                   readyPath,
		ShutdownTimeout:             shutdownTimeout,
		HTTPShutdownTimeout:         httpShutdownTimeout,
		WorkerID:                    envOr("PWNIX_WORKER_ID", defaultWorkerID()),
		DockerHost:                  envOr("PWNIX_DOCKER_HOST", "tcp://dind:2375"),
		AssetsDir:                   envOr("PWNIX_ASSETS_DIR", "/opt/pwnix-assets"),
		CVEWatchTickInterval:        watchTick,
		CuratorTickInterval:         curatorTick,
		RetentionTickInterval:       retentionTick,
		IntegrityTickInterval:       integrityTick,
		KBPacksDir:                  kbPacksDir,
		SigmaPacksDir:               sigmaPacksDir,
		SigmaArchiveURL:             sigmaArchiveURL,
		SigmaArchiveSHA256:          sigmaArchiveSHA,
		AtomicCatalogDir:            atomicCatalogDir,
		LogDir:                      logDir,
		LogMaxBytes:                 logMaxMB * 1024 * 1024,
		LogMaxFiles:                 int(logMaxFiles),
		AllowInsecureLabEndpoints:   allowInsecureLabEndpoints,
		LabReconcileInterval:        labReconcile,
		LabWineImage:                labWineImage,
		LabQEMUImage:                labQEMUImage,
		TraceCaptureMode:            string(traceMode),
		DatasetDir:                  datasetDir,
		TrajectoryBlobDir:           trajectoryBlobDir,
		TraceMaxBlobBytes:           traceMaxBlobBytes,
		TraceSampleRate:             traceSampleRate,
		MaxConcurrentNodes:          int(maxConcurrentNodes),
		SessionTTL:                  sessionTTL,
		ServiceTTL:                  serviceTTL,
		ServiceHealthInterval:       serviceHealthInterval,
		ReconcileInterval:           reconcileInterval,
		MinLabReplays:               int(minLabReplays),
		AllowTargetVerification:     allowTargetVerification,
		ReportTimeout:               reportTimeout,
		POCReplayTimeout:            pocReplayTimeout,
		QEMUImageDir:                qemuImageDir,
		QEMURunnerImage:             qemuRunnerImage,
		QEMUDataVolume:              qemuDataVolume,
		TelegramBotToken:            telegramCfg.BotToken,
		TelegramChatID:              telegramCfg.ChatID,
		PublicBaseURL:               publicBaseURL,
		TelegramAPIBase:             telegramAPIBase,
		LabSourceMaxBytes:           labSourceMaxBytes,
		CryptoLabEnabled:            cryptoLabEnabled,
		CryptoLabEVMImage:           cryptoLabEVMImage,
		CryptoLabSolanaImage:        cryptoLabSolanaImage,
		CryptoLabBitcoinImage:       cryptoLabBitcoinImage,
		CryptoLabFixtureImage:       cryptoLabFixtureImage,
		CryptoLabTimeout:            cryptoLabTimeout,
		CryptoDefaultNetwork:        cryptoDefaultNetwork,
		CryptoLiveEnabled:           cryptoMainnetEnabled,
		CryptoSolanaExpectedGenesis: cryptoSolanaGenesis,
		ResearchMaxArchiveBytes:     researchArchiveMB * 1024 * 1024,
		ResearchMaxExtractedBytes:   researchExtractedMB * 1024 * 1024,
		ResearchMaxFiles:            int(researchMaxFiles),
		ResearchMaxFileBytes:        researchMaxFileBytes,
		ResearchMaxPathLen:          int(researchMaxPathLen),
		ResearchMaxLineRunes:        int(researchMaxLineRunes),
		ResearchMaxCompressionRatio: int(researchMaxCompressionRatio),
		ResearchRepoAllowlist:       researchRepoAllowlist,
		ResearchUploadTmpDir:        researchUploadTmpDir,
		ResearchEnableBuild:         researchEnableBuild,
		BuildImageC:                 buildImageC,
		BuildImageGO:                buildImageGO,
		BuildImagePY:                buildImagePY,
		ResearchBuildTimeout:        researchBuildTimeout,
		ResearchSandboxNetwork:      researchSandboxNetworkRaw,
		ResearchPatchPackDirs:       researchPatchPackDirs,
		ResearchEnableFuzz:          researchEnableFuzz,
		ResearchFuzzBudgetSeconds:   int(researchFuzzBudgetSeconds),
		ResearchMaxCrashes:          int(researchMaxCrashes),
		ResearchMaxFuzzInputBytes:   researchMaxFuzzInputBytes,
		ResearchMaxIterations:       int(researchMaxIterations),
		FuzzImageGO:                 fuzzImageGO,
		FuzzImageC:                  fuzzImageC,
		FuzzImagePY:                 fuzzImagePY,
		FuzzImageJS:                 fuzzImageJS,
		FuzzImageJAVA:               fuzzImageJAVA,
		ResearchEnableOAST:          researchEnableOAST,
		InteractshImage:             interactshImage,
		OASTDomain:                  oastDomain,
		OASTCallbackMode:            oastCallbackMode,
		OASTServerURL:               oastServerURL,
		OASTPollInterval:            oastPollInterval,
		OASTTTL:                     oastTTL,
		ArgvGateEnabledRules:        argvGateEnabledRules,
		LLMSystemPromptSuffix:       llmSystemPromptSuffix,
	}
	if err := cfg.ValidateProduction(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// parsePublicBaseURL validates the optional PWNIX_PUBLIC_BASE_URL. It accepts
// absolute http(s) URLs with a host, no credentials/query/fragment/control
// characters and no path traversal segments. The trimmed URL is returned.
func parsePublicBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if len(raw) > 2048 || containsControlOrSpace(raw) {
		return "", fmt.Errorf("PWNIX_PUBLIC_BASE_URL is invalid")
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Opaque != "" || u.Scheme == "" || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("PWNIX_PUBLIC_BASE_URL must be an http(s) URL without credentials, query, or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("PWNIX_PUBLIC_BASE_URL must use http or https")
	}
	if u.Hostname() == "" || strings.ContainsAny(u.Host, " \t\r\n") {
		return "", fmt.Errorf("PWNIX_PUBLIC_BASE_URL is invalid")
	}
	escapedPath := strings.ToLower(u.EscapedPath())
	if strings.Contains(u.Path, "..") || strings.Contains(u.Path, "\\") ||
		strings.Contains(escapedPath, "..") || strings.Contains(escapedPath, "%2e") {
		return "", fmt.Errorf("PWNIX_PUBLIC_BASE_URL must not contain path traversal")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == ".." || seg == "." {
			return "", fmt.Errorf("PWNIX_PUBLIC_BASE_URL must not contain path traversal")
		}
	}
	return raw, nil
}

// resolveTelegramAPIBase validates PWNIX_TELEGRAM_API_BASE. Empty defaults to
// the production HTTPS Telegram Bot API allowlist. The only permitted
// non-default values are loopback http(s) origins in explicit test/lab mode;
// production/deployment modes reject them fail-closed.
func resolveTelegramAPIBase(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultTelegramAPIBase, nil
	}
	if containsControlOrSpace(raw) {
		return "", fmt.Errorf("PWNIX_TELEGRAM_API_BASE is invalid")
	}
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Opaque != "" || u.Scheme == "" || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("PWNIX_TELEGRAM_API_BASE must be the https://api.telegram.org origin")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("PWNIX_TELEGRAM_API_BASE is invalid")
	}
	if scheme == "https" && host == "api.telegram.org" {
		if port := u.Port(); port != "" && port != "443" {
			return "", fmt.Errorf("PWNIX_TELEGRAM_API_BASE must use the https://api.telegram.org origin")
		}
		return raw, nil
	}
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	if !loopback || (scheme != "http" && scheme != "https") {
		return "", fmt.Errorf("PWNIX_TELEGRAM_API_BASE must be https://api.telegram.org (loopback override only allowed in test/lab)")
	}
	allowed, err := telegramAPIBaseTestOverrideAllowed()
	if err != nil {
		return "", err
	}
	if !allowed {
		return "", fmt.Errorf("PWNIX_TELEGRAM_API_BASE loopback override is only allowed with PWNIX_ENV=test|lab or PWNIX_TEST_MODE=1 in test/lab")
	}
	return raw, nil
}

func telegramAPIBaseTestOverrideAllowed() (bool, error) {
	if strings.EqualFold(strings.TrimSpace(envx.Getenv("PWNIX_DEPLOYMENT_MODE")), "production") {
		return false, nil
	}
	env := strings.ToLower(strings.TrimSpace(envx.Getenv("PWNIX_ENV")))
	if env == "production" {
		return false, nil
	}
	if env == "test" || env == "lab" {
		return true, nil
	}
	return envBool("PWNIX_TEST_MODE", false)
}

func containsControlOrSpace(v string) bool {
	for _, r := range v {
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// parseResearchPatchPackDirs parses colon-separated offline patch pack dirs.
// Empty input disables refresh; each dir must be absolute with no control
// characters or traversal segments. Duplicates are removed preserving order.
func parseResearchPatchPackDirs(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	seen := map[string]struct{}{}
	out := []string{}
	for _, part := range strings.Split(raw, ":") {
		dir := strings.TrimSpace(part)
		if dir == "" {
			continue
		}
		for _, r := range dir {
			if r == 0 || r == 0x7f || r < 0x20 {
				return nil, fmt.Errorf("PWNIX_RESEARCH_PATCH_PACK_DIRS must not contain control characters")
			}
		}
		if !filepath.IsAbs(dir) {
			return nil, fmt.Errorf("PWNIX_RESEARCH_PATCH_PACK_DIRS entries must be absolute paths")
		}
		for _, seg := range strings.Split(filepath.ToSlash(dir), "/") {
			if seg == ".." {
				return nil, fmt.Errorf("PWNIX_RESEARCH_PATCH_PACK_DIRS must not contain traversal segments")
			}
		}
		clean := filepath.Clean(dir)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// Research source ingestion configuration defaults and strict bounds.
const (
	defaultResearchMaxArchiveMB              = 64
	maxResearchMaxArchiveMB                  = 512
	defaultResearchMaxExtractedMB            = 128
	maxResearchMaxExtractedMB                = 1024
	defaultResearchMaxFiles                  = 5000
	maxResearchMaxFiles                      = 20000
	defaultResearchMaxFileBytes        int64 = 2 << 20
	minResearchMaxFileBytes            int64 = 64 << 10
	maxResearchMaxFileBytes            int64 = 16 << 20
	defaultResearchMaxPathLen                = 512
	maxResearchMaxPathLen                    = 4096
	defaultResearchMaxLineRunes              = 400
	maxResearchMaxLineRunes                  = 10000
	defaultResearchMaxCompressionRatio       = 100
	maxResearchMaxCompressionRatio           = 1000
	defaultResearchBuildTimeout              = 120 * time.Second
	minResearchBuildTimeout                  = time.Second
	maxResearchBuildTimeout                  = 600 * time.Second
	defaultResearchSandboxNetwork            = "none"
	defaultResearchMaxIterations             = 5
	maxResearchMaxIterations                 = 100
)

// OAST callback routing and listener configuration constants (V2 U5 Task 10).
const (
	// DefaultOASTCallbackMode is the only supported callback routing mode:
	// callbacks reach the internal dind interactsh server exclusively through
	// an explicit operator-owned tunnel/port-forward (U5 never publishes host
	// ports in code, compose, or runtime specs).
	DefaultOASTCallbackMode = "operator_tunnel"
	// DefaultOASTPollInterval is the default interaction poll interval.
	DefaultOASTPollInterval = 5 * time.Second
	// MinOASTPollInterval and MaxOASTPollInterval bound PWNIX_OAST_POLL_INTERVAL.
	MinOASTPollInterval = time.Second
	MaxOASTPollInterval = 5 * time.Minute
	// DefaultOASTTTL is the default OAST session lifetime (60 minutes).
	DefaultOASTTTL = 60 * time.Minute
	// MinOASTTTL and MaxOASTTTL bound PWNIX_OAST_TTL; max is 4 hours (14400s).
	MinOASTTTL = time.Second
	MaxOASTTTL = 4 * time.Hour
)

// validatePinnedImageBase validates the name[:tag] portion of a pinned image
// reference. requireTag reports whether an explicit tag is mandatory (true for
// tag-only refs, false for digest refs where name@sha256 is also valid).
func validatePinnedImageBase(base string, requireTag bool) error {
	if base == "" || strings.HasSuffix(base, "/") {
		return fmt.Errorf("must include a valid image name before the digest")
	}
	if err := labrunner.ValidateImageRef(base); err != nil {
		return fmt.Errorf("must use a valid pinned image reference: %w", err)
	}
	lastSlash := strings.LastIndex(base, "/")
	lastColon := strings.LastIndex(base, ":")
	if lastColon <= lastSlash {
		if requireTag {
			return fmt.Errorf("must include an explicit tag or @sha256 digest (untagged/latest refs rejected)")
		}
		return nil
	}
	name := base[lastSlash+1 : lastColon]
	tag := base[lastColon+1:]
	if name == "" || strings.Contains(name, ":") {
		return fmt.Errorf("must include a valid image name before the tag")
	}
	if tag == "" || !imageTagPattern.MatchString(tag) {
		return fmt.Errorf("must use a valid explicit image tag")
	}
	if strings.EqualFold(tag, "latest") {
		return fmt.Errorf("must not use :latest")
	}
	return nil
}

// ValidatePinnedImageRef validates a non-empty Docker image reference pinned
// by an explicit tag or @sha256:<64 lowercase hex> digest. Untagged/implicit
// latest refs, :latest, schemes, traversal, whitespace, malformed digests and
// malformed name/tag bases (including extra '@' or empty/bad tags) fail
// closed. Callers must not include the raw reference in user-facing error
// text unless it is already validated.
func ValidatePinnedImageRef(ref string) error {
	if ref == "" || ref != strings.TrimSpace(ref) || len(ref) > 512 ||
		strings.ContainsAny(ref, " \t\r\n\x00") || strings.Contains(ref, "://") ||
		strings.Contains(ref, "..") || strings.HasPrefix(ref, "-") {
		return fmt.Errorf("must be a pinned image reference (explicit tag or @sha256 digest)")
	}
	if err := labrunner.ValidateImageRef(ref); err != nil {
		return fmt.Errorf("must be a valid pinned image reference: %w", err)
	}
	if strings.Contains(ref, "@") {
		if strings.Count(ref, "@") != 1 {
			return fmt.Errorf("must contain at most one @sha256 digest separator")
		}
		if !digestPinnedImageRegexp.MatchString(ref) {
			return fmt.Errorf("must use a valid @sha256:<64 lowercase hex> digest")
		}
		at := strings.Index(ref, "@")
		if err := validatePinnedImageBase(ref[:at], false); err != nil {
			return err
		}
		return nil
	}
	return validatePinnedImageBase(ref, true)
}

// ValidateOASTDomain validates the operator-owned OAST callback FQDN using
// the shared domain helper. It is exported from config for operator env/config
// validation alongside ValidatePinnedImageRef.
func ValidateOASTDomain(domainName string) error {
	return domain.ValidateOASTDomain(domainName)
}

var imageTagPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)

// sha256HexPattern matches a lowercase 64-character hex SHA-256 digest.
var sha256HexPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// validateBuildImageRef validates an optional PWNIX_BUILD_IMAGE_* reference.
// Empty means the profile is unavailable until configured.
func validateBuildImageRef(key, ref string) error {
	if ref == "" {
		return nil
	}
	if err := ValidatePinnedImageRef(ref); err != nil {
		return fmt.Errorf("%s %w", key, err)
	}
	return nil
}

// parseResearchRepoAllowlist parses PWNIX_RESEARCH_REPO_ALLOWLIST into
// normalized host[/path-prefix] entries. Empty input denies all repo URLs.
// Entries are comma-separated; blank/malformed entries fail closed.
func parseResearchRepoAllowlist(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	seen := map[string]struct{}{}
	for _, part := range parts {
		entry, err := normalizeResearchAllowlistEntry(part)
		if err != nil {
			return nil, fmt.Errorf("PWNIX_RESEARCH_REPO_ALLOWLIST: %w", err)
		}
		if _, ok := seen[entry]; ok {
			continue
		}
		seen[entry] = struct{}{}
		out = append(out, entry)
	}
	return out, nil
}

func normalizeResearchAllowlistEntry(raw string) (string, error) {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return "", fmt.Errorf("empty allowlist entry")
	}
	for _, r := range entry {
		if r == 0 || r == 0x7f || r < 0x20 || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return "", fmt.Errorf("allowlist entry contains whitespace or control characters")
		}
	}
	if strings.ContainsAny(entry, `\?#@`) {
		return "", fmt.Errorf("allowlist entry contains invalid characters")
	}
	hostPart := entry
	prefix := ""
	if i := strings.Index(entry, "/"); i >= 0 {
		hostPart = entry[:i]
		prefixRaw := strings.TrimSuffix(entry[i+1:], "/")
		if prefixRaw == "" {
			return "", fmt.Errorf("allowlist path prefix is empty")
		}
		if strings.HasPrefix(prefixRaw, "/") {
			return "", fmt.Errorf("allowlist path prefix contains an empty segment")
		}
		segments := strings.Split(prefixRaw, "/")
		for _, seg := range segments {
			if seg == "" || seg == "." || seg == ".." {
				return "", fmt.Errorf("allowlist path prefix contains an unsafe segment")
			}
		}
		prefix = strings.Join(segments, "/")
	}
	host := strings.ToLower(hostPart)
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("invalid allowlist host")
	}
	if strings.HasPrefix(host, "*.") {
		suffix := host[2:]
		if suffix == "" || strings.Contains(suffix, "*") || !validAllowlistHostname(suffix) {
			return "", fmt.Errorf("invalid wildcard allowlist host")
		}
	} else {
		if strings.Contains(host, "*") || !validAllowlistHostname(host) {
			return "", fmt.Errorf("invalid allowlist host")
		}
	}
	if prefix != "" {
		return host + "/" + prefix, nil
	}
	return host, nil
}

func validAllowlistHostname(host string) bool {
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

// Default digest-pinned lazy crypto lab images (resolved with Docker on
// 2026-12-21; never floating tags).
const (
	DefaultCryptoLabEVMImage     = "ghcr.io/foundry-rs/foundry:v1.4.1@sha256:629bebb49d1ba44a52a9fc14229dd58930e3193b4b206ae43ad00089e9ead95b"
	DefaultCryptoLabSolanaImage  = "solanalabs/solana:v1.18.26@sha256:098806e64d44bccdbedbf07c2edabd1c850b92c8a4a0f81eba9c789034813db6"
	DefaultCryptoLabBitcoinImage = "bitcoin/bitcoin:28.0@sha256:45002e8f1e4abde81dc92117e91972352b5d2df171126a4a6a827f7eccb10d5b"
	DefaultCryptoLabFixtureImage = "pwnix-crypto-lab-target:local"
	DefaultCryptoLabTimeout      = 4 * time.Minute
	minCryptoLabTimeout          = 10 * time.Second
	maxCryptoLabTimeout          = 15 * time.Minute
)

// DefaultQEMURunnerImage is the canonical local QEMU runner/helper image ref.
const DefaultQEMURunnerImage = "pwnix-qemu-runner:local"

// DefaultQEMUDataVolume is the dind named volume mounted at /data for QEMU
// base images and per-VM overlays (matches compose pwnix-lab-vm-images).
const DefaultQEMUDataVolume = "pwnix-lab-vm-images"

func validateQEMUDataVolume(name string) error {
	if name == "" || len(name) > 255 || name == "." || name == ".." || strings.Contains(name, "..") {
		return fmt.Errorf("PWNIX_QEMU_DATA_VOLUME must be a valid Docker volume name")
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-':
			if i == 0 {
				return fmt.Errorf("PWNIX_QEMU_DATA_VOLUME must be a valid Docker volume name")
			}
		default:
			return fmt.Errorf("PWNIX_QEMU_DATA_VOLUME must be a valid Docker volume name")
		}
	}
	return nil
}

var digestPinnedImageRegexp = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

func validateDigestPinnedImage(key, ref string) error {
	if strings.TrimSpace(ref) == "" || strings.ContainsAny(ref, " \t\r\n") ||
		strings.Contains(strings.ToLower(ref), ":latest") ||
		!digestPinnedImageRegexp.MatchString(ref) {
		return fmt.Errorf("%s must be a digest-pinned image reference (@sha256:<64hex>)", key)
	}
	return nil
}

func validateCryptoLabFixtureImage(ref string) error {
	if strings.TrimSpace(ref) == "" || strings.ContainsAny(ref, " \t\r\n") ||
		strings.Contains(strings.ToLower(ref), ":latest") {
		return fmt.Errorf("PWNIX_CRYPTO_LAB_FIXTURE_IMAGE must be a valid local or digest-pinned image reference")
	}
	if digestPinnedImageRegexp.MatchString(ref) {
		return nil
	}
	if err := labrunner.ValidateLocalImageRef(ref); err != nil {
		return fmt.Errorf("PWNIX_CRYPTO_LAB_FIXTURE_IMAGE must be a valid local image reference (name:tag): %w", err)
	}
	return nil
}

// resolveDataSubdir resolves an optional path override relative to the
// current working directory, defaulting to <dataDir>/<fallback>.
func resolveDataSubdir(dataDir, key, fallback string) (string, error) {
	raw := strings.TrimSpace(envx.Getenv(key))
	if raw == "" {
		return filepath.Join(dataDir, fallback), nil
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("resolve %s: %w", key, err)
	}
	return abs, nil
}

func envFloatRange(key string, fallback, min, max float64) (float64, error) {
	raw := strings.TrimSpace(envx.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < min || v > max {
		return 0, fmt.Errorf("%s must be a number between %g and %g", key, min, max)
	}
	return v, nil
}

// validateLocalLabImage validates a local-only image ref override for lab
// runners using the same validator as the Wine runner, so config load rejects
// exactly the refs NewWineRunner would reject at startup.
func validateLocalLabImage(key, ref string) error {
	if err := labrunner.ValidateLocalImageRef(ref); err != nil {
		return fmt.Errorf("%s must be a valid local image reference (name:tag): %w", key, err)
	}
	return nil
}

func envBool(key string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(strings.ToLower(envx.Getenv(key)))
	if raw == "" {
		return fallback, nil
	}
	switch raw {
	case "1", "true":
		return true, nil
	case "0", "false":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be a boolean (1/0/true/false)", key)
	}
}

func envIntRange(key string, fallback, min, max int64) (int64, error) {
	raw := strings.TrimSpace(envx.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < min || v > max {
		return 0, fmt.Errorf("%s must be an integer between %d and %d", key, min, max)
	}
	return v, nil
}

// envPositiveDuration parses a positive Go duration (for example "60m" or
// "30s"). Zero, negative, or unparseable values fail closed with the env key
// named in the error.
func envPositiveDuration(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(envx.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration (for example 60m or 30s)", key)
	}
	return d, nil
}

func envSeconds(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(envx.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	secs, err := strconv.ParseInt(raw, 10, 64)
	maxSecs := int64(math.MaxInt64 / int64(time.Second))
	if err != nil || secs < 0 || secs > maxSecs {
		return 0, fmt.Errorf("%s must be a non-negative integer number of seconds", key)
	}
	return time.Duration(secs) * time.Second, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(envx.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func defaultWorkerID() string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		return "worker"
	}
	return host
}
