package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DeploymentMode selects the deployment safety profile. Local is the default
// and preserves the historical behavior; production enables additive,
// fail-closed validation and production operating requirements.
type DeploymentMode string

const (
	DeploymentLocal      DeploymentMode = "local"
	DeploymentProduction DeploymentMode = "production"
)

const (
	// DefaultShutdownTimeout is the default rtw graceful drain timeout.
	DefaultShutdownTimeout = 45 * time.Second
	// DefaultHTTPShutdownTimeout is the default rtd HTTP shutdown timeout.
	DefaultHTTPShutdownTimeout = 10 * time.Second
)

// ProductionSettings groups the production deployment acknowledgement and
// lifecycle settings exposed by Config.
type ProductionSettings struct {
	SingleOperatorAck   bool
	TLSTerminated       bool
	ReadyPath           string
	ShutdownTimeout     time.Duration
	HTTPShutdownTimeout time.Duration
}

// ProductionSettings returns the production acknowledgement/lifecycle subset
// of the configuration.
func (c Config) ProductionSettings() ProductionSettings {
	return ProductionSettings{
		SingleOperatorAck:   c.SingleOperatorAck,
		TLSTerminated:       c.TLSTerminated,
		ReadyPath:           c.ReadyPath,
		ShutdownTimeout:     c.ShutdownTimeout,
		HTTPShutdownTimeout: c.HTTPShutdownTimeout,
	}
}

func parseDeploymentMode(raw string) (DeploymentMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(DeploymentLocal):
		return DeploymentLocal, nil
	case string(DeploymentProduction):
		return DeploymentProduction, nil
	default:
		return "", fmt.Errorf("PWNIX_DEPLOYMENT_MODE must be local or production")
	}
}

// ValidateProduction applies production-only safety validation. Local mode and
// an unset mode are unchanged (no-op). Production validation is additive and
// fails closed on unsupported single-operator exposure, insecure lab settings,
// debug logging, non-loopback HTTP without an explicit TLS-termination
// acknowledgement, and unsafe/symlinked security-critical paths. Error text is
// sanitized: it never includes secret values or absolute paths.
func (c Config) ValidateProduction() error {
	mode, err := parseDeploymentMode(string(c.DeploymentMode))
	if err != nil {
		return err
	}
	if mode != DeploymentProduction {
		return nil
	}
	if !c.SingleOperatorAck {
		return fmt.Errorf("production mode requires PWNIX_SINGLE_OPERATOR_ACK=1 single-operator acknowledgement")
	}
	if c.AllowInsecureLabEndpoints {
		return fmt.Errorf("production mode forbids PWNIX_ALLOW_INSECURE_LAB_ENDPOINTS=true")
	}
	level := strings.ToLower(strings.TrimSpace(c.LogLevel))
	if level == "" {
		level = "info"
	}
	switch level {
	case "info", "warn", "error":
	default:
		return fmt.Errorf("production mode requires log level info, warn, or error (debug and trace are forbidden)")
	}
	if err := validateProductionHTTPAddr(c.HTTPAddr, c.TLSTerminated); err != nil {
		return err
	}
	return validateProductionPaths(c)
}

func validateProductionHTTPAddr(addr string, tlsTerminated bool) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("production HTTP address must be a valid host:port")
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("production HTTP address must use a valid port")
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	loopback := strings.EqualFold(host, "localhost")
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	if !loopback && !tlsTerminated {
		return fmt.Errorf("production HTTP address must bind loopback unless PWNIX_TLS_TERMINATED=1 acknowledges TLS termination")
	}
	return nil
}

// ProductionPathError marks a production filesystem/path safety failure. The
// config-check CLI classifies these as environment failures (exit 3) rather
// than pure configuration errors while still validating them in production.
type ProductionPathError struct {
	Check   string
	Message string
}

func (e *ProductionPathError) Error() string {
	if e == nil {
		return "production path is unsafe"
	}
	return e.Message
}

func pathErr(check, message string) error {
	return &ProductionPathError{Check: check, Message: message}
}

func validateProductionPaths(c Config) error {
	if c.DataDir != "" {
		if err := checkProductionPath("data_dir", "data directory", c.DataDir, true); err != nil {
			return err
		}
	}
	if c.LogDir != "" {
		if err := checkProductionPath("log_dir", "log directory", c.LogDir, true); err != nil {
			return err
		}
	}
	if c.DBPath != "" {
		if err := checkProductionPath("db_path", "database path", c.DBPath, false); err != nil {
			return err
		}
	}
	if c.ReadyPath != "" {
		if err := checkProductionPath("ready_path", "worker ready path", c.ReadyPath, false); err != nil {
			return err
		}
	}
	if c.MasterKeyPath != "" {
		if err := checkProductionSecretFile("master_key_path", "master key file", c.MasterKeyPath); err != nil {
			return err
		}
	}
	if c.AuthTokenPath != "" {
		if err := checkProductionSecretFile("auth_token_path", "auth token file", c.AuthTokenPath); err != nil {
			return err
		}
	}
	if c.DataDir != "" {
		if err := checkProductionBackupDir("backup_dir", filepath.Join(c.DataDir, "backups")); err != nil {
			return err
		}
	}
	return nil
}

func checkProductionPath(check, label, path string, wantDir bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return pathErr(check, fmt.Sprintf("production %s is not accessible", label))
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return pathErr(check, fmt.Sprintf("production %s must not be a symlink", label))
	}
	if wantDir && !info.IsDir() {
		return pathErr(check, fmt.Sprintf("production %s must be a directory", label))
	}
	if wantDir && info.Mode().Perm()&0o222 == 0 {
		return pathErr(check, fmt.Sprintf("production %s is not writable", label))
	}
	if !wantDir && !info.Mode().IsRegular() {
		return pathErr(check, fmt.Sprintf("production %s must be a regular file", label))
	}
	return nil
}

func checkProductionSecretFile(check, label, path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return pathErr(check, fmt.Sprintf("production %s is not accessible", label))
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return pathErr(check, fmt.Sprintf("production %s must not be a symlink", label))
	}
	if !info.Mode().IsRegular() {
		return pathErr(check, fmt.Sprintf("production %s must be a regular file", label))
	}
	if info.Mode().Perm()&0o077 != 0 || info.Mode().Perm()&0o400 == 0 {
		return pathErr(check, fmt.Sprintf("production %s has unsafe permissions (must be owner-readable/writable only, e.g. 0600)", label))
	}
	return nil
}

func checkProductionBackupDir(check, dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return pathErr(check, "production backup directory is not accessible")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return pathErr(check, "production backup directory must not be a symlink")
	}
	if !info.IsDir() {
		return pathErr(check, "production backup directory must be a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return pathErr(check, "production backup directory is not readable")
	}
	for _, entry := range entries {
		entryInfo, err := entry.Info()
		if err != nil {
			return pathErr(check, "production backup file is not accessible")
		}
		if entryInfo.Mode()&os.ModeSymlink != 0 {
			return pathErr(check, "production backup entries must not be symlinks")
		}
		if entryInfo.Mode().IsRegular() && entryInfo.Mode().Perm()&0o077 != 0 {
			return pathErr(check, "production backup file has unsafe permissions (group/other access forbidden)")
		}
	}
	return nil
}
