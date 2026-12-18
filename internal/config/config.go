package config

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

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
	// RT_CVE_WATCH_TICK_SECONDS (default 300).
	CVEWatchTickInterval time.Duration
	// CuratorTickInterval controls how often the rtw worker checks curator
	// settings/pending rechecks and enqueues due cve_curate jobs. Zero
	// disables periodic scheduling. Override with RT_CURATOR_TICK_SECONDS
	// (default 60).
	CuratorTickInterval time.Duration
	// LogDir is the directory for rotating JSONL system logs. Override with
	// RT_LOG_DIR (default <DataDir>/logs).
	LogDir string
	// LogMaxBytes is the maximum active system log size before rotation.
	// Override with RT_LOG_MAX_MB (1..1000 MiB, default 10 MiB).
	LogMaxBytes int64
	// LogMaxFiles is the maximum total number of rotated system log files
	// (active plus backups). Override with RT_LOG_MAX_FILES (1..50, default 5).
	LogMaxFiles int
	// AllowInsecureLabEndpoints is the lab-only deployment opt-in required in
	// addition to cloud_settings.lab_cloud_enabled,
	// cloud_settings.allow_insecure_lab_endpoints, and the engagement
	// lab-cloud profile before insecure/private/metadata cloud endpoints are
	// accepted. Override with RT_ALLOW_INSECURE_LAB_ENDPOINTS (default false).
	AllowInsecureLabEndpoints bool
}

func Load() (Config, error) {
	dataDir := strings.TrimSpace(os.Getenv("RT_DATA_DIR"))
	if dataDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Config{}, fmt.Errorf("resolve home dir: %w", err)
		}
		dataDir = filepath.Join(home, ".rt-research")
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return Config{}, fmt.Errorf("abs data dir: %w", err)
	}
	watchTick, err := envSeconds("RT_CVE_WATCH_TICK_SECONDS", 300*time.Second)
	if err != nil {
		return Config{}, err
	}
	curatorTick, err := envSeconds("RT_CURATOR_TICK_SECONDS", 60*time.Second)
	if err != nil {
		return Config{}, err
	}
	logDir := strings.TrimSpace(os.Getenv("RT_LOG_DIR"))
	if logDir == "" {
		logDir = filepath.Join(abs, "logs")
	} else {
		logDir, err = filepath.Abs(logDir)
		if err != nil {
			return Config{}, fmt.Errorf("abs log dir: %w", err)
		}
	}
	logMaxMB, err := envIntRange("RT_LOG_MAX_MB", 10, 1, 1000)
	if err != nil {
		return Config{}, err
	}
	logMaxFiles, err := envIntRange("RT_LOG_MAX_FILES", 5, 1, 50)
	if err != nil {
		return Config{}, err
	}
	allowInsecureLabEndpoints, err := envBool("RT_ALLOW_INSECURE_LAB_ENDPOINTS", false)
	if err != nil {
		return Config{}, err
	}
	return Config{
		DataDir:                   abs,
		DBPath:                    filepath.Join(abs, "rt.db"),
		MasterKeyPath:             filepath.Join(abs, "master.key"),
		AuthTokenPath:             filepath.Join(abs, "auth.token"),
		HTTPAddr:                  envOr("RT_HTTP_ADDR", "127.0.0.1:8787"),
		LogLevel:                  envOr("RT_LOG_LEVEL", "info"),
		WorkerID:                  envOr("RT_WORKER_ID", defaultWorkerID()),
		DockerHost:                envOr("RT_DOCKER_HOST", "tcp://dind:2375"),
		AssetsDir:                 envOr("RT_ASSETS_DIR", "/opt/rt-assets"),
		CVEWatchTickInterval:      watchTick,
		CuratorTickInterval:       curatorTick,
		LogDir:                    logDir,
		LogMaxBytes:               logMaxMB * 1024 * 1024,
		LogMaxFiles:               int(logMaxFiles),
		AllowInsecureLabEndpoints: allowInsecureLabEndpoints,
	}, nil
}

func envBool(key string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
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
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < min || v > max {
		return 0, fmt.Errorf("%s must be an integer between %d and %d", key, min, max)
	}
	return v, nil
}

func envSeconds(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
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
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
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
