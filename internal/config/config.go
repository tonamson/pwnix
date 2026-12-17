package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
	return Config{
		DataDir:       abs,
		DBPath:        filepath.Join(abs, "rt.db"),
		MasterKeyPath: filepath.Join(abs, "master.key"),
		AuthTokenPath: filepath.Join(abs, "auth.token"),
		HTTPAddr:      envOr("RT_HTTP_ADDR", "127.0.0.1:8787"),
		LogLevel:      envOr("RT_LOG_LEVEL", "info"),
		WorkerID:      envOr("RT_WORKER_ID", defaultWorkerID()),
		DockerHost:    envOr("RT_DOCKER_HOST", "tcp://dind:2375"),
		AssetsDir:     envOr("RT_ASSETS_DIR", "/opt/rt-assets"),
	}, nil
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
