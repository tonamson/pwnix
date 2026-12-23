# Pwnix M1 — Docker Foundation + Provider Gateway Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the M1 foundation of Pwnix: a 100% Dockerized Go/Next workspace, SQLite store + queue, encrypted provider profiles, and a provider gateway supporting Anthropic Messages, OpenAI Responses, and OpenAI Chat Completions with usage accounting and a local-auth API/UI.

**Architecture:** Two Go binaries (`rtd` control-plane, `rtw` worker) run as containers from multi-stage images; a private Docker-in-Docker (`dind`) service hosts all sandbox/rtguard containers in later milestones (no host docker.sock). All build/test commands run through `docker compose` (`gotool` Go 1.26 container, `web` Node 24 container). SQLite WAL (`modernc.org/sqlite`) stores provider profiles, usage records, and the SQLite fallback job queue; River adapter trial moves to M3 behind the queue interface.

**Tech Stack:** Go 1.26 (in container), chi v5, modernc.org/sqlite, goose migrations, AES-256-GCM secrets, Next.js 15 App Router + next-intl + TypeScript (in container), testify, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-16-pwnix-design.md`

This plan implements **M1 only**. M2–M7 (engagement/scope, sandbox + rtguard + rate limits, engine/supervisor/planner/workers/reporter, curator/KB, reports, packs) get separate plans after M1 passes.

## Global Constraints

- **GLOBAL MANDATORY — Tor-only Internet target egress (operator decision 2026-12-24):** every request to any Internet target or victim (HTTP/HTTPS/TCP/UDP/DNS, browser/scanners/recon/web/cloud/OSINT/partner/remote APIs, repo clone/fetch, OAST/notifications to Internet targets, PoC/replay, all engagements/roles/tools/jobs/APIs — NOT opt-in and NOT limited to anonymous/partner engagements) MUST use the Tor proxy chain (Tor SOCKS5 + DNS-over-Tor via the single shared `rtguard`/Tor egress guard). Direct dial/resolver, IPv6, system DNS, host networking, or any route bypassing Tor are forbidden. If Tor is unavailable/unbootstrapped/unhealthy/control or proxy fails/circuit fails, fail closed immediately with structured `tor_unavailable` (bounded Tor-only retries exhausted = terminal); NEVER retry/fallback over the real IP or direct connection. Real IP never enters logs/events/artifacts/approvals/reports/prompts/DB (Tor exit fingerprint hash only). Only explicitly private/internal local lab segments in operator policy are exempt; public/Internet resolution forces Tor. Tests/probes must prove the direct dialer/resolver is never called and Tor loss fails closed; if Tor egress is not wired yet for any path, Internet-target requests must fail closed `tor_unavailable` until wired. Full policy: `docs/superpowers/specs/2026-12-24-pwnix-tor-only-egress-policy.md`.

- **100% Docker:** host only needs Docker Engine + Compose. Never run host `go`, `node`, `npm`, or security tools. Every build/test command is `docker compose ...`.
- **No host Docker socket:** never mount `/var/run/docker.sock` into any service. Sandbox orchestration in later milestones talks only to `dind` (`tcp://dind:2375`) over `dind-net`.
- **Go toolchain:** Go 1.26 inside `gotool` / multi-stage build images; module name `pwnix`; `CGO_ENABLED=0`.
- **Storage:** SQLite WAL via `modernc.org/sqlite`; timestamps stored as UTC text in layout `2006-01-02T15:04:05.000000000Z`; named volume `pwnix-data` at `/data` in runtime.
- **Secrets:** API keys encrypted AES-256-GCM with `master.key` (0600); never returned raw by API or written to logs.
- **Protocols:** exactly `anthropic_messages`, `openai_responses`, `openai_chat`.
- **Auth:** local operator token in `auth.token` (0600); API accepts `Authorization: Bearer <token>` or `rt_token` HttpOnly cookie.
- **Commits:** every task ends with a commit using heredoc and the trailer `Co-authored-by: CommandCodeBot <noreply@commandcode.ai>`.
- **No placeholders:** each task must end with passing tests run through `docker compose run --rm gotool ...` / `docker compose run --rm web ...`.

---

### Task 1: Docker-only workspace, config, logging

**Files:**
- Create: `.dockerignore`, `docker/gotool.Dockerfile`, `compose.yaml`, `go.mod`, `web/.gitkeep`, `internal/config/config.go`, `internal/config/config_test.go`, `internal/logging/logging.go`, `internal/logging/logging_test.go`
- Modify: `.gitignore`

**Interfaces:**
- Produces: `config.Load() (Config, error)`; `Config{DataDir, DBPath, MasterKeyPath, AuthTokenPath, HTTPAddr, LogLevel, WorkerID string}`; `logging.New(level string, w io.Writer) *slog.Logger`.

- [ ] **Step 1: Write failing config and logging tests**

`internal/config/config_test.go`:
```go
package config

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadUsesEnvAndDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PWNIX_DATA_DIR", filepath.Join(dir, "data"))
	t.Setenv("PWNIX_HTTP_ADDR", "")
	t.Setenv("PWNIX_LOG_LEVEL", "")
	t.Setenv("PWNIX_WORKER_ID", "w-test")

	cfg, err := Load()
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, "data", "rt.db"), cfg.DBPath)
	require.Equal(t, filepath.Join(dir, "data", "master.key"), cfg.MasterKeyPath)
	require.Equal(t, filepath.Join(dir, "data", "auth.token"), cfg.AuthTokenPath)
	require.Equal(t, "127.0.0.1:8787", cfg.HTTPAddr)
	require.Equal(t, "info", cfg.LogLevel)
	require.Equal(t, "w-test", cfg.WorkerID)
}
```

`internal/logging/logging_test.go`:
```go
package logging

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewJSONLoggerHonorsLevel(t *testing.T) {
	var buf bytes.Buffer
	log := New("warn", &buf)
	log.Info("suppressed")
	log.Warn("kept", "run_id", "r1")
	require.NotContains(t, buf.String(), "suppressed")
	var line map[string]any
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &line))
	require.Equal(t, "WARN", line["level"])
	require.Equal(t, "kept", line["msg"])
	require.Equal(t, "r1", line["run_id"])
}
```

- [ ] **Step 2: Create Docker workspace files**

`.dockerignore`:
```
.git
.code-review-graph
web/node_modules
web/.next
web/out
data
*.db
```

`docker/gotool.Dockerfile`:
```dockerfile
FROM golang:1.26-alpine
RUN apk add --no-cache git ca-certificates
ENV CGO_ENABLED=0
WORKDIR /src
```

`go.mod`:
```
module pwnix

go 1.26
```

`compose.yaml`:
```yaml
services:
  gotool:
    build:
      context: .
      dockerfile: docker/gotool.Dockerfile
    profiles: ["dev"]
    working_dir: /src
    environment:
      CGO_ENABLED: "0"
    volumes:
      - .:/src
      - go-mod:/go/pkg/mod
      - go-build:/root/.cache/go-build
    networks: [control]

  web:
    image: node:24-alpine
    profiles: ["dev"]
    working_dir: /src/web
    volumes:
      - ./web:/src/web
      - web-node-modules:/src/web/node_modules
      - npm-cache:/root/.npm
    command: ["tail", "-f", "/dev/null"]
    networks: [control]

  dind:
    image: docker:29-dind
    privileged: true
    environment:
      DOCKER_TLS_CERTDIR: ""
    networks: [dind-net]
    volumes:
      - dind-data:/var/lib/docker
    healthcheck:
      test: ["CMD", "docker", "info"]
      interval: 5s
      timeout: 3s
      retries: 20

networks:
  control: {}
  dind-net: {}

volumes:
  go-mod:
  go-build:
  web-node-modules:
  npm-cache:
  pwnix-data:
  dind-data:
```

Create empty web directory marker:
```bash
mkdir -p web && : > web/.gitkeep
```

Append to `.gitignore`:
```
/web/node_modules
/web/.next
/web/out
/data/
```

- [ ] **Step 3: Run tests to verify they fail (undefined symbols)**

Run: `docker compose build gotool && docker compose run --rm gotool sh -c "go mod tidy && go test ./internal/config ./internal/logging"`
Expected: FAIL — `undefined: Load`, `undefined: New`.

- [ ] **Step 4: Implement config and logging**

`internal/config/config.go`:
```go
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
}

func Load() (Config, error) {
	dataDir := strings.TrimSpace(os.Getenv("PWNIX_DATA_DIR"))
	if dataDir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Config{}, fmt.Errorf("resolve home dir: %w", err)
		}
		dataDir = filepath.Join(home, ".pwnix")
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
		HTTPAddr:      envOr("PWNIX_HTTP_ADDR", "127.0.0.1:8787"),
		LogLevel:      envOr("PWNIX_LOG_LEVEL", "info"),
		WorkerID:      envOr("PWNIX_WORKER_ID", defaultWorkerID()),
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
```

`internal/logging/logging.go`:
```go
package logging

import (
	"io"
	"log/slog"
	"strings"
)

func New(level string, w io.Writer) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl}))
}
```

- [ ] **Step 5: Run tests to verify they pass, then commit**

Run: `docker compose run --rm gotool sh -c "go mod tidy && go test ./internal/config ./internal/logging"`
Expected: PASS.

```bash
git add .dockerignore .gitignore compose.yaml docker/gotool.Dockerfile go.mod go.sum web/.gitkeep internal/config internal/logging
git commit -F - <<'EOF'
feat: bootstrap dockerized go toolchain, config and logging

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 2: SQLite store + goose migrations

**Files:**
- Create: `internal/store/store.go`, `internal/store/migrations/00001_init.sql`, `internal/store/store_test.go`
- Modify: `go.mod`/`go.sum` via `go mod tidy`

**Interfaces:**
- Produces: `store.Open(ctx context.Context, path string) (*Store, error)`; `(*Store).Close() error`; `(*Store).DB() *sql.DB`; package helper `formatTime(time.Time) string` (layout `2006-01-02T15:04:05.000000000Z`, UTC).

- [ ] **Step 1: Write failing store test**

`internal/store/store_test.go`:
```go
package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenMigratesAndEnablesWAL(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })

	var mode string
	require.NoError(t, st.DB().QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode))
	require.Equal(t, "wal", mode)

	for _, table := range []string{"provider_profiles", "usage_records", "jobs"} {
		var name string
		err := st.DB().QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
		require.NoError(t, err, "table %s", table)
	}
}

func TestOpenIdempotent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rt.db")
	st1, err := Open(ctx, path)
	require.NoError(t, err)
	require.NoError(t, st1.Close())
	st2, err := Open(ctx, path)
	require.NoError(t, err)
	require.NoError(t, st2.Close())
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `docker compose run --rm gotool sh -c "go mod tidy && go test ./internal/store"`
Expected: FAIL — `undefined: Open`.

- [ ] **Step 3: Implement store and initial migration**

`internal/store/migrations/00001_init.sql`:
```sql
-- +goose Up
CREATE TABLE provider_profiles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  protocol TEXT NOT NULL,
  base_url TEXT NOT NULL,
  api_key_encrypted BLOB,
  auth_style TEXT NOT NULL DEFAULT '',
  auth_header_name TEXT NOT NULL DEFAULT '',
  extra_headers_encrypted BLOB,
  default_model TEXT NOT NULL DEFAULT '',
  models_json TEXT NOT NULL DEFAULT '[]',
  price_table_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE usage_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT,
  node_id TEXT,
  agent_role TEXT NOT NULL DEFAULT '',
  provider_profile_id TEXT NOT NULL,
  protocol TEXT NOT NULL,
  model TEXT NOT NULL,
  input_tokens INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  cache_read_tokens INTEGER NOT NULL DEFAULT 0,
  cache_write_tokens INTEGER NOT NULL DEFAULT 0,
  reasoning_tokens INTEGER NOT NULL DEFAULT 0,
  total_tokens INTEGER NOT NULL DEFAULT 0,
  estimated INTEGER NOT NULL DEFAULT 0,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  provider_request_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX idx_usage_model ON usage_records(model);
CREATE INDEX idx_usage_created_at ON usage_records(created_at);

CREATE TABLE jobs (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  payload BLOB NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  run_at TEXT NOT NULL,
  lease_owner TEXT NOT NULL DEFAULT '',
  lease_expires_at TEXT NOT NULL DEFAULT '',
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX idx_jobs_claim ON jobs(status, run_at);

CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- +goose Down
DROP TABLE settings;
DROP TABLE jobs;
DROP TABLE usage_records;
DROP TABLE provider_profiles;
```

`internal/store/store.go`:
```go
package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"time"

	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const timeLayout = "2006-01-02T15:04:05.000000000Z"

type Store struct{ db *sql.DB }

func Open(ctx context.Context, path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	goose.SetBaseFS(migrationsFS)
	if err := goose.SetDialect("sqlite3"); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := goose.UpContext(ctx, db, "migrations"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }
func (s *Store) DB() *sql.DB  { return s.db }

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTime(v string) time.Time {
	t, _ := time.Parse(timeLayout, v)
	return t
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose run --rm gotool sh -c "go mod tidy && go test ./internal/store"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/store go.mod go.sum
git commit -F - <<'EOF'
feat: add sqlite store with goose migrations

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 3: Secrets sealer (AES-256-GCM)

**Files:**
- Create: `internal/secrets/sealer.go`, `internal/secrets/sealer_test.go`

**Interfaces:**
- Produces: `secrets.New(key []byte) (*Sealer, error)`; `secrets.LoadOrCreate(path string) (*Sealer, error)`; `(*Sealer).Seal(plaintext []byte) ([]byte, error)`; `(*Sealer).Open(sealed []byte) ([]byte, error)`.

- [ ] **Step 1: Write failing sealer tests**

`internal/secrets/sealer_test.go`:
```go
package secrets

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSealOpenAndTamper(t *testing.T) {
	s, err := New(bytes.Repeat([]byte{9}, 32))
	require.NoError(t, err)
	sealed, err := s.Seal([]byte("sk-secret"))
	require.NoError(t, err)
	require.NotContains(t, string(sealed), "sk-secret")
	opened, err := s.Open(sealed)
	require.NoError(t, err)
	require.Equal(t, "sk-secret", string(opened))

	sealed[len(sealed)-1] ^= 0xff
	_, err = s.Open(sealed)
	require.Error(t, err)

	other, err := New(bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	_, err = other.Open(sealed)
	require.Error(t, err)
	_, err = New([]byte("short"))
	require.Error(t, err)
}

func TestLoadOrCreatePermsAndReuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "master.key")
	s1, err := LoadOrCreate(path)
	require.NoError(t, err)
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	sealed, err := s1.Seal([]byte("value"))
	require.NoError(t, err)

	s2, err := LoadOrCreate(path)
	require.NoError(t, err)
	opened, err := s2.Open(sealed)
	require.NoError(t, err)
	require.Equal(t, "value", string(opened))
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `docker compose run --rm gotool go test ./internal/secrets`
Expected: FAIL — `undefined: New`.

- [ ] **Step 3: Implement sealer**

`internal/secrets/sealer.go`:
```go
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

var ErrInvalidCiphertext = errors.New("invalid ciphertext")

type Sealer struct {
	aead cipher.AEAD
}

func New(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

func LoadOrCreate(path string) (*Sealer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	key, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		key = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, key, 0o600); err != nil {
			return nil, err
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, err
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("master key file %s has insecure permissions %o", path, info.Mode().Perm())
	}
	return New(key)
}

func (s *Sealer) Seal(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plaintext, nil), nil
}

func (s *Sealer) Open(sealed []byte) ([]byte, error) {
	ns := s.aead.NonceSize()
	if len(sealed) < ns {
		return nil, ErrInvalidCiphertext
	}
	plaintext, err := s.aead.Open(nil, sealed[:ns], sealed[ns:], nil)
	if err != nil {
		return nil, ErrInvalidCiphertext
	}
	return plaintext, nil
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose run --rm gotool go test ./internal/secrets`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/secrets
git commit -F - <<'EOF'
feat: add AES-256-GCM secrets sealer

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 4: Domain types + provider/usage store methods

**Files:**
- Create: `internal/domain/provider.go`, `internal/store/providers.go`, `internal/store/usage.go`, `internal/store/providers_test.go`, `internal/store/usage_test.go`

**Interfaces:**
- Produces: `domain.Protocol` (`ProtocolAnthropicMessages`, `ProtocolOpenAIResponses`, `ProtocolOpenAIChat`) with `Valid() bool`; `domain.AuthStyle` (`AuthXAPIKey`, `AuthBearer`, `AuthCustom`) with `Valid() bool`; `domain.ProviderProfile`, `domain.UsageRecord`, `domain.UsageAggregate`.
- Produces store methods: `CreateProviderProfile(ctx, domain.ProviderProfile) error`, `GetProviderProfile(ctx, id) (*domain.ProviderProfile, error)`, `ListProviderProfiles(ctx) ([]domain.ProviderProfile, error)`, `UpdateProviderProfile(ctx, domain.ProviderProfile) error`, `DeleteProviderProfile(ctx, id) error`, `InsertUsage(ctx, domain.UsageRecord) (int64, error)`, `AggregateUsage(ctx, store.UsageFilter) ([]domain.UsageAggregate, error)`; sentinel `store.ErrNotFound`.

- [ ] **Step 1: Write failing store tests**

`internal/store/providers_test.go`:
```go
package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), filepath.Join(t.TempDir(), "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestProviderProfileCRUD(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	p := domain.ProviderProfile{
		ID: "p1", Name: "claude-main", Protocol: domain.ProtocolAnthropicMessages,
		BaseURL: "https://api.anthropic.com/v1", APIKeyEncrypted: []byte{1, 2, 3},
		AuthStyle: domain.AuthXAPIKey, ExtraHeadersEncrypted: []byte{4, 5},
		DefaultModel: "claude-sonnet-4", Models: []string{"claude-sonnet-4"}, Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}
	require.NoError(t, st.CreateProviderProfile(ctx, p))
	got, err := st.GetProviderProfile(ctx, "p1")
	require.NoError(t, err)
	require.Equal(t, p.Name, got.Name)
	require.Equal(t, p.Protocol, got.Protocol)
	require.Equal(t, p.APIKeyEncrypted, got.APIKeyEncrypted)
	require.Equal(t, p.Models, got.Models)

	p.Name = "renamed"
	p.UpdatedAt = now.Add(time.Hour)
	require.NoError(t, st.UpdateProviderProfile(ctx, p))
	list, err := st.ListProviderProfiles(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "renamed", list[0].Name)

	require.NoError(t, st.DeleteProviderProfile(ctx, "p1"))
	_, err = st.GetProviderProfile(ctx, "p1")
	require.ErrorIs(t, err, ErrNotFound)
	require.ErrorIs(t, st.DeleteProviderProfile(ctx, "p1"), ErrNotFound)
}
```

`internal/store/usage_test.go`:
```go
package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
)

func TestInsertAndAggregateUsage(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	rows := []domain.UsageRecord{
		{AgentRole: "analyst", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "m1", InputTokens: 100, OutputTokens: 20, TotalTokens: 120, CreatedAt: now},
		{AgentRole: "analyst", ProviderProfileID: "p1", Protocol: domain.ProtocolOpenAIChat, Model: "m1", InputTokens: 10, OutputTokens: 5, TotalTokens: 15, CreatedAt: now.Add(time.Minute)},
		{AgentRole: "supervisor", ProviderProfileID: "p2", Protocol: domain.ProtocolAnthropicMessages, Model: "m2", InputTokens: 7, OutputTokens: 3, TotalTokens: 10, CreatedAt: now},
	}
	for _, r := range rows {
		_, err := st.InsertUsage(ctx, r)
		require.NoError(t, err)
	}
	agg, err := st.AggregateUsage(ctx, UsageFilter{Model: "m1"})
	require.NoError(t, err)
	require.Len(t, agg, 1)
	require.Equal(t, 110, agg[0].InputTokens)
	require.Equal(t, 25, agg[0].OutputTokens)
	require.Equal(t, 135, agg[0].TotalTokens)
	require.Equal(t, 2, agg[0].Requests)

	since := now.Add(30 * time.Second)
	agg, err = st.AggregateUsage(ctx, UsageFilter{Since: &since})
	require.NoError(t, err)
	require.Len(t, agg, 1)
	require.Equal(t, "analyst", agg[0].AgentRole)
}
```
Expected: FAIL — undefined types/methods.

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose run --rm gotool go test ./internal/store`
Expected: FAIL.

- [ ] **Step 3: Implement domain + store methods**

`internal/domain/provider.go`:
```go
package domain

import "time"

type Protocol string

const (
	ProtocolAnthropicMessages Protocol = "anthropic_messages"
	ProtocolOpenAIResponses   Protocol = "openai_responses"
	ProtocolOpenAIChat        Protocol = "openai_chat"
)

func (p Protocol) Valid() bool {
	switch p {
	case ProtocolAnthropicMessages, ProtocolOpenAIResponses, ProtocolOpenAIChat:
		return true
	}
	return false
}

type AuthStyle string

const (
	AuthXAPIKey AuthStyle = "x_api_key"
	AuthBearer  AuthStyle = "bearer"
	AuthCustom  AuthStyle = "custom"
)

func (a AuthStyle) Valid() bool {
	switch a {
	case AuthXAPIKey, AuthBearer, AuthCustom:
		return true
	}
	return false
}

type ProviderProfile struct {
	ID                    string
	Name                  string
	Protocol              Protocol
	BaseURL               string
	APIKeyEncrypted       []byte
	AuthStyle             AuthStyle
	AuthHeaderName        string
	ExtraHeadersEncrypted []byte
	DefaultModel          string
	Models                []string
	PriceTableJSON        string
	Status                string
	CreatedAt             time.Time
	UpdatedAt             time.Time
}

type UsageRecord struct {
	ID                int64
	RunID             string
	NodeID            string
	AgentRole         string
	ProviderProfileID string
	Protocol          Protocol
	Model             string
	InputTokens       int
	OutputTokens      int
	CacheReadTokens   int
	CacheWriteTokens  int
	ReasoningTokens   int
	TotalTokens       int
	Estimated         bool
	LatencyMS         int
	ProviderRequestID string
	CreatedAt         time.Time
}

type UsageAggregate struct {
	Model             string `json:"model"`
	ProviderProfileID string `json:"provider_profile_id"`
	AgentRole         string `json:"agent_role"`
	InputTokens       int    `json:"input_tokens"`
	OutputTokens      int    `json:"output_tokens"`
	TotalTokens       int    `json:"total_tokens"`
	Requests          int    `json:"requests"`
}
```

`internal/store/providers.go`:
```go
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"pwnix/internal/domain"
)

var ErrNotFound = errors.New("not found")

const providerCols = `id, name, protocol, base_url, api_key_encrypted, auth_style, auth_header_name, extra_headers_encrypted, default_model, models_json, price_table_json, status, created_at, updated_at`

func (s *Store) CreateProviderProfile(ctx context.Context, p domain.ProviderProfile) error {
	modelsJSON, err := json.Marshal(p.Models)
	if err != nil {
		return fmt.Errorf("marshal models: %w", err)
	}
	if len(modelsJSON) == 0 {
		modelsJSON = []byte("[]")
	}
	price := p.PriceTableJSON
	if price == "" {
		price = "{}"
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO provider_profiles (`+providerCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, string(p.Protocol), p.BaseURL, p.APIKeyEncrypted, string(p.AuthStyle), p.AuthHeaderName,
		p.ExtraHeadersEncrypted, p.DefaultModel, string(modelsJSON), price, p.Status,
		formatTime(p.CreatedAt), formatTime(p.UpdatedAt))
	return err
}

func scanProvider(sc interface{ Scan(...any) error }) (domain.ProviderProfile, error) {
	var p domain.ProviderProfile
	var protocol, authStyle, modelsJSON, createdAt, updatedAt string
	err := sc.Scan(&p.ID, &p.Name, &protocol, &p.BaseURL, &p.APIKeyEncrypted, &authStyle, &p.AuthHeaderName,
		&p.ExtraHeadersEncrypted, &p.DefaultModel, &modelsJSON, &p.PriceTableJSON, &p.Status, &createdAt, &updatedAt)
	if err != nil {
		return p, err
	}
	p.Protocol = domain.Protocol(protocol)
	p.AuthStyle = domain.AuthStyle(authStyle)
	_ = json.Unmarshal([]byte(modelsJSON), &p.Models)
	p.CreatedAt = parseTime(createdAt)
	p.UpdatedAt = parseTime(updatedAt)
	return p, nil
}

func (s *Store) GetProviderProfile(ctx context.Context, id string) (*domain.ProviderProfile, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+providerCols+` FROM provider_profiles WHERE id=?`, id)
	p, err := scanProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) ListProviderProfiles(ctx context.Context) ([]domain.ProviderProfile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+providerCols+` FROM provider_profiles ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.ProviderProfile{}
	for rows.Next() {
		p, err := scanProvider(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) UpdateProviderProfile(ctx context.Context, p domain.ProviderProfile) error {
	modelsJSON, err := json.Marshal(p.Models)
	if err != nil {
		return fmt.Errorf("marshal models: %w", err)
	}
	if p.PriceTableJSON == "" {
		p.PriceTableJSON = "{}"
	}
	res, err := s.db.ExecContext(ctx, `UPDATE provider_profiles SET name=?, protocol=?, base_url=?, api_key_encrypted=?, auth_style=?, auth_header_name=?, extra_headers_encrypted=?, default_model=?, models_json=?, price_table_json=?, status=?, updated_at=? WHERE id=?`,
		p.Name, string(p.Protocol), p.BaseURL, p.APIKeyEncrypted, string(p.AuthStyle), p.AuthHeaderName,
		p.ExtraHeadersEncrypted, p.DefaultModel, string(modelsJSON), p.PriceTableJSON, p.Status, formatTime(p.UpdatedAt), p.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteProviderProfile(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM provider_profiles WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
```

`internal/store/usage.go`:
```go
package store

import (
	"context"
	"time"

	"pwnix/internal/domain"
)

type UsageFilter struct {
	Model             string
	AgentRole         string
	ProviderProfileID string
	Since             *time.Time
	Until             *time.Time
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) InsertUsage(ctx context.Context, u domain.UsageRecord) (int64, error) {
	res, err := s.db.ExecContext(ctx, `INSERT INTO usage_records (run_id, node_id, agent_role, provider_profile_id, protocol, model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, reasoning_tokens, total_tokens, estimated, latency_ms, provider_request_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		nullString(u.RunID), nullString(u.NodeID), u.AgentRole, u.ProviderProfileID, string(u.Protocol), u.Model,
		u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens, u.ReasoningTokens, u.TotalTokens,
		boolInt(u.Estimated), u.LatencyMS, u.ProviderRequestID, formatTime(u.CreatedAt))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) AggregateUsage(ctx context.Context, f UsageFilter) ([]domain.UsageAggregate, error) {
	q := `SELECT model, provider_profile_id, agent_role, COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(total_tokens),0), COUNT(*) FROM usage_records WHERE 1=1`
	var args []any
	if f.Model != "" {
		q += ` AND model = ?`
		args = append(args, f.Model)
	}
	if f.AgentRole != "" {
		q += ` AND agent_role = ?`
		args = append(args, f.AgentRole)
	}
	if f.ProviderProfileID != "" {
		q += ` AND provider_profile_id = ?`
		args = append(args, f.ProviderProfileID)
	}
	if f.Since != nil {
		q += ` AND created_at >= ?`
		args = append(args, formatTime(*f.Since))
	}
	if f.Until != nil {
		q += ` AND created_at <= ?`
		args = append(args, formatTime(*f.Until))
	}
	q += ` GROUP BY model, provider_profile_id, agent_role ORDER BY total_tokens DESC, model ASC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.UsageAggregate{}
	for rows.Next() {
		var a domain.UsageAggregate
		if err := rows.Scan(&a.Model, &a.ProviderProfileID, &a.AgentRole, &a.InputTokens, &a.OutputTokens, &a.TotalTokens, &a.Requests); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose run --rm gotool go test ./internal/store ./internal/domain`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/domain internal/store
git commit -F - <<'EOF'
feat: add provider profile and usage repositories

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 5: Queue interface + SQLite fallback queue

**Files:**
- Create: `internal/queue/queue.go`, `internal/queue/sqlite.go`, `internal/queue/sqlite_test.go`

**Interfaces:**
- Produces: `queue.Job{ID, Kind string; Payload []byte; Attempts int; LeaseOwner string; LeaseExpiresAt time.Time; RunAt time.Time}`; `queue.Queue` interface: `Enqueue(ctx, kind string, payload []byte, runAt time.Time) (string, error)`, `Claim(ctx, owner string, leaseTTL time.Duration) (*Job, error)`, `Heartbeat(ctx, id, owner string, leaseTTL time.Duration) error`, `Complete(ctx, id, owner string) error`, `Fail(ctx, id, owner string, reason string) error`, `ReclaimExpired(ctx) (int64, error)`; errors `queue.ErrLeaseLost`; constructor `queue.NewSQLite(db *sql.DB, opts ...Option) *SQLiteQueue`, option `WithClock(func() time.Time)`.

- [ ] **Step 1: Write failing queue tests**

`internal/queue/sqlite_test.go`:
```go
package queue

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pwnix/internal/store"
)

func newTestQueue(t *testing.T, now *time.Time) *SQLiteQueue {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "q.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return NewSQLite(st.DB(), WithClock(func() time.Time { return *now }))
}

func TestClaimHeartbeatComplete(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	q := newTestQueue(t, &now)

	id, err := q.Enqueue(ctx, "run", []byte(`{"run_id":"r1"}`), now)
	require.NoError(t, err)
	job, err := q.Claim(ctx, "w1", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)
	require.Equal(t, id, job.ID)
	require.Equal(t, "run", job.Kind)
	require.Equal(t, 1, job.Attempts)

	empty, err := q.Claim(ctx, "w2", 30*time.Second)
	require.NoError(t, err)
	require.Nil(t, empty)

	now = now.Add(10 * time.Second)
	require.NoError(t, q.Heartbeat(ctx, id, "w1", 30*time.Second))
	require.ErrorIs(t, q.Complete(ctx, id, "w2"), ErrLeaseLost)
	require.NoError(t, q.Complete(ctx, id, "w1"))
}

func TestReclaimExpiredLease(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	q := newTestQueue(t, &now)
	_, err := q.Enqueue(ctx, "run", []byte(`{}`), now)
	require.NoError(t, err)
	job, err := q.Claim(ctx, "w1", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job)

	now = now.Add(31 * time.Second)
	n, err := q.ReclaimExpired(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	job2, err := q.Claim(ctx, "w2", 30*time.Second)
	require.NoError(t, err)
	require.NotNil(t, job2)
	require.Equal(t, "w2", job2.LeaseOwner)
	require.Equal(t, 2, job2.Attempts)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `docker compose run --rm gotool go test ./internal/queue`
Expected: FAIL — undefined symbols.

- [ ] **Step 3: Implement queue interface and SQLite queue**

`internal/queue/queue.go`:
```go
package queue

import (
	"context"
	"errors"
	"time"
)

var ErrLeaseLost = errors.New("queue lease lost")

type Job struct {
	ID             string
	Kind           string
	Payload        []byte
	Attempts       int
	LeaseOwner     string
	LeaseExpiresAt time.Time
	RunAt          time.Time
}

type Queue interface {
	Enqueue(ctx context.Context, kind string, payload []byte, runAt time.Time) (string, error)
	Claim(ctx context.Context, owner string, leaseTTL time.Duration) (*Job, error)
	Heartbeat(ctx context.Context, id, owner string, leaseTTL time.Duration) error
	Complete(ctx context.Context, id, owner string) error
	Fail(ctx context.Context, id, owner, reason string) error
	ReclaimExpired(ctx context.Context) (int64, error)
}
```
`internal/queue/sqlite.go`:
```go
package queue

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

const timeLayout = "2006-01-02T15:04:05.000000000Z"

type SQLiteQueue struct {
	db  *sql.DB
	now func() time.Time
}

type Option func(*SQLiteQueue)

func WithClock(now func() time.Time) Option {
	return func(q *SQLiteQueue) { q.now = now }
}

func NewSQLite(db *sql.DB, opts ...Option) *SQLiteQueue {
	q := &SQLiteQueue{db: db, now: time.Now}
	for _, opt := range opts {
		opt(q)
	}
	return q
}

func ts(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTS(v string) time.Time {
	t, _ := time.Parse(timeLayout, v)
	return t
}

func (q *SQLiteQueue) Enqueue(ctx context.Context, kind string, payload []byte, runAt time.Time) (string, error) {
	now := q.now().UTC()
	id := uuid.NewString()
	_, err := q.db.ExecContext(ctx, `INSERT INTO jobs (id, kind, payload, status, run_at, created_at, updated_at) VALUES (?,?,?,?,?,?,?)`,
		id, kind, payload, "queued", ts(runAt), ts(now), ts(now))
	return id, err
}

func (q *SQLiteQueue) Claim(ctx context.Context, owner string, leaseTTL time.Duration) (*Job, error) {
	now := q.now().UTC()
	expires := now.Add(leaseTTL)
	row := q.db.QueryRowContext(ctx, `UPDATE jobs SET status='leased', lease_owner=?, lease_expires_at=?, attempts=attempts+1, updated_at=? WHERE id=(SELECT id FROM jobs WHERE status='queued' AND run_at <= ? ORDER BY run_at, id LIMIT 1) AND status='queued' RETURNING id, kind, payload, attempts, run_at`,
		owner, ts(expires), ts(now), ts(now))
	var j Job
	var runAt string
	err := row.Scan(&j.ID, &j.Kind, &j.Payload, &j.Attempts, &runAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	j.LeaseOwner = owner
	j.LeaseExpiresAt = expires
	j.RunAt = parseTS(runAt)
	return &j, nil
}

func (q *SQLiteQueue) Heartbeat(ctx context.Context, id, owner string, leaseTTL time.Duration) error {
	now := q.now().UTC()
	res, err := q.db.ExecContext(ctx, `UPDATE jobs SET lease_expires_at=?, updated_at=? WHERE id=? AND status='leased' AND lease_owner=?`,
		ts(now.Add(leaseTTL)), ts(now), id, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLeaseLost
	}
	return nil
}

func (q *SQLiteQueue) Complete(ctx context.Context, id, owner string) error {
	now := q.now().UTC()
	res, err := q.db.ExecContext(ctx, `UPDATE jobs SET status='done', lease_owner='', lease_expires_at='', updated_at=? WHERE id=? AND status='leased' AND lease_owner=?`, ts(now), id, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLeaseLost
	}
	return nil
}

func (q *SQLiteQueue) Fail(ctx context.Context, id, owner, reason string) error {
	now := q.now().UTC()
	res, err := q.db.ExecContext(ctx, `UPDATE jobs SET status='failed', last_error=?, lease_owner='', lease_expires_at='', updated_at=? WHERE id=? AND status='leased' AND lease_owner=?`, reason, ts(now), id, owner)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrLeaseLost
	}
	return nil
}

func (q *SQLiteQueue) ReclaimExpired(ctx context.Context) (int64, error) {
	now := q.now().UTC()
	res, err := q.db.ExecContext(ctx, `UPDATE jobs SET status='queued', lease_owner='', lease_expires_at='', updated_at=? WHERE status='leased' AND lease_expires_at <= ?`, ts(now), ts(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose run --rm gotool go test ./internal/queue`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/queue
git commit -F - <<'EOF'
feat: add durable queue interface and sqlite fallback queue

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 6: Provider gateway core — normalized types, SSE parser, usage, retry, HTTP helpers

**Files:**
- Create: `internal/providers/types.go`, `internal/providers/sse.go`, `internal/providers/sse_test.go`, `internal/providers/usage.go`, `internal/providers/usage_test.go`, `internal/providers/retry.go`, `internal/providers/retry_test.go`, `internal/providers/http.go`

**Interfaces:**
- Produces: `providers.Role`, `ContentPart`, `Message`, `ToolSpec`, `Request`, `ToolCall`, `Usage`, `StreamEventType` (`EventTextDelta`, `EventToolCall`, `EventUsage`, `EventDone`, `EventError`), `StreamEvent`, `Credentials{APIKey string; ExtraHeaders map[string]string}`, `Adapter` interface: `Protocol() domain.Protocol`, `Stream(ctx, domain.ProviderProfile, Credentials, Request) (<-chan StreamEvent, error)`, `HTTPError{StatusCode int; Body string}`.
- Produces helpers: `WithTotal(domain.Protocol, Usage) Usage`, `IsRetryableStatus(int) bool`, `ParseRetryAfter(string, time.Time) time.Duration`, `Backoff(int, time.Duration) time.Duration`.
- Produces test helper in `sse_test.go` (package `providers`): `collectEvents(<-chan StreamEvent) []StreamEvent`.

- [ ] **Step 1: Write failing tests for SSE, usage, retry**

`internal/providers/sse_test.go`:
```go
package providers

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadSSEHandlesEventDataCommentsCRLF(t *testing.T) {
	input := ": comment\r\nevent: message_start\r\ndata: line1\r\ndata: line2\r\n\r\ndata: plain\n\n"
	var got []SSEEvent
	err := ReadSSE(strings.NewReader(input), func(ev SSEEvent) error {
		got = append(got, ev)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []SSEEvent{
		{Event: "message_start", Data: "line1\nline2"},
		{Event: "", Data: "plain"},
	}, got)
}

func collectEvents(ch <-chan StreamEvent) []StreamEvent {
	var events []StreamEvent
	for ev := range ch {
		events = append(events, ev)
	}
	return events
}
```

`internal/providers/usage_test.go`:
```go
package providers

import (
	"testing"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
)

func TestWithTotalPerProtocol(t *testing.T) {
	anthropic := WithTotal(domain.ProtocolAnthropicMessages, Usage{InputTokens: 10, OutputTokens: 20, CacheReadTokens: 5, CacheWriteTokens: 2})
	require.Equal(t, 37, anthropic.TotalTokens)

	openai := WithTotal(domain.ProtocolOpenAIResponses, Usage{InputTokens: 12, OutputTokens: 8, CacheReadTokens: 4, ReasoningTokens: 3})
	require.Equal(t, 20, openai.TotalTokens)
	require.Equal(t, 4, openai.CacheReadTokens)
	require.Equal(t, 3, openai.ReasoningTokens)
}
```

`internal/providers/retry_test.go`:
```go
package providers

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRetryHelpers(t *testing.T) {
	require.True(t, IsRetryableStatus(http.StatusTooManyRequests))
	require.True(t, IsRetryableStatus(http.StatusBadGateway))
	require.False(t, IsRetryableStatus(http.StatusBadRequest))

	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	require.Equal(t, 5*time.Second, ParseRetryAfter("5", now))
	require.Equal(t, 2*time.Second, ParseRetryAfter(now.Add(2*time.Second).Format(http.TimeFormat), now))
	require.Equal(t, time.Duration(0), ParseRetryAfter("garbage", now))
	require.Equal(t, time.Duration(0), Backoff(0, 3*time.Second))
	require.Equal(t, 3*time.Second, Backoff(0, 3*time.Second))
	require.Equal(t, time.Second, Backoff(1, 0))
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose run --rm gotool go test ./internal/providers`
Expected: FAIL — undefined symbols.

- [ ] **Step 3: Implement core provider package**

`internal/providers/types.go`:
```go
package providers

import (
	"context"
	"encoding/json"
	"fmt"

	"pwnix/internal/domain"
)

type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

type ContentPart struct {
	Type       string `json:"type"`
	Text       string `json:"text,omitempty"`
	ToolCallID string `json:"tool_call_id,omitempty"`
	ToolName   string `json:"tool_name,omitempty"`
	Arguments  string `json:"arguments,omitempty"`
	Output     string `json:"output,omitempty"`
	IsError    bool   `json:"is_error,omitempty"`
}

type Message struct {
	Role    Role          `json:"role"`
	Content []ContentPart `json:"content"`
}

type ToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
}

type Request struct {
	Model       string
	System      string
	Messages    []Message
	Tools       []ToolSpec
	MaxTokens   int
	Temperature *float64
}

type ToolCall struct {
	ID        string
	Name      string
	Arguments string
}

type Usage struct {
	InputTokens      int  `json:"input_tokens"`
	OutputTokens     int  `json:"output_tokens"`
	CacheReadTokens  int  `json:"cache_read_tokens"`
	CacheWriteTokens int  `json:"cache_write_tokens"`
	ReasoningTokens  int  `json:"reasoning_tokens"`
	TotalTokens      int  `json:"total_tokens"`
	Estimated        bool `json:"estimated"`
}

type StreamEventType string

const (
	EventTextDelta StreamEventType = "text_delta"
	EventToolCall  StreamEventType = "tool_call"
	EventUsage     StreamEventType = "usage"
	EventDone      StreamEventType = "done"
	EventError     StreamEventType = "error"
)

type StreamEvent struct {
	Type       StreamEventType `json:"type"`
	Text       string          `json:"text,omitempty"`
	ToolCall   *ToolCall       `json:"tool_call,omitempty"`
	Usage      *Usage          `json:"usage,omitempty"`
	StopReason string          `json:"stop_reason,omitempty"`
	Error      string          `json:"error,omitempty"`
}

type Credentials struct {
	APIKey       string
	ExtraHeaders map[string]string
}

type Adapter interface {
	Protocol() domain.Protocol
	Stream(ctx context.Context, profile domain.ProviderProfile, creds Credentials, req Request) (<-chan StreamEvent, error)
}

type HTTPError struct {
	StatusCode int
	Body       string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("provider http %d: %s", e.StatusCode, e.Body)
}
```

`internal/providers/sse.go`:
```go
package providers

import (
	"bufio"
	"io"
	"strings"
)

type SSEEvent struct {
	Event string
	Data  string
}

func ReadSSE(r io.Reader, emit func(SSEEvent) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var event string
	var data []string
	flush := func() error {
		if event == "" && len(data) == 0 {
			return nil
		}
		ev := SSEEvent{Event: event, Data: strings.Join(data, "\n")}
		event = ""
		data = nil
		return emit(ev)
	}
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, found := strings.Cut(line, ":")
		if !found {
			field = line
			value = ""
		}
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			event = value
		case "data":
			data = append(data, value)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return flush()
}
```

`internal/providers/usage.go`:
```go
package providers

import "pwnix/internal/domain"

func WithTotal(protocol domain.Protocol, u Usage) Usage {
	if protocol == domain.ProtocolAnthropicMessages {
		u.TotalTokens = u.InputTokens + u.OutputTokens + u.CacheReadTokens + u.CacheWriteTokens
	} else {
		u.TotalTokens = u.InputTokens + u.OutputTokens
	}
	return u
}
```

`internal/providers/retry.go`:
```go
package providers

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

func IsRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusRequestTimeout || code >= 500
}

func ParseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}
	if secs, err := strconv.Atoi(value); err == nil {
		if secs < 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(value); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

func Backoff(attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		return retryAfter
	}
	if attempt < 0 {
		attempt = 0
	}
	base := 500 * time.Millisecond << uint(min(attempt, 6))
	if base > 30*time.Second {
		base = 30 * time.Second
	}
	return base
}
```

`internal/providers/http.go`:
```go
package providers

import (
	"io"
	"net/http"
	"strings"

	"pwnix/internal/domain"
)

const maxErrorBody = 4096

func joinEndpoint(baseURL, path string) string {
	return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(path, "/")
}

func applyAuth(h http.Header, profile domain.ProviderProfile, apiKey string) {
	if apiKey == "" {
		return
	}
	style := profile.AuthStyle
	if style == "" {
		if profile.Protocol == domain.ProtocolAnthropicMessages {
			style = domain.AuthXAPIKey
		} else {
			style = domain.AuthBearer
		}
	}
	switch style {
	case domain.AuthBearer:
		h.Set("Authorization", "Bearer "+apiKey)
	case domain.AuthCustom:
		name := profile.AuthHeaderName
		if name == "" {
			name = "Authorization"
		}
		h.Set(name, apiKey)
	default:
		h.Set("x-api-key", apiKey)
	}
}

func applyExtraHeaders(h http.Header, creds Credentials) {
	for k, v := range creds.ExtraHeaders {
		h.Set(k, v)
	}
}

func doRequest(req *http.Request) (*http.Response, error) {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		return nil, &HTTPError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(b))}
	}
	return resp, nil
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose run --rm gotool go test ./internal/providers`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/providers
git commit -F - <<'EOF'
feat: add provider gateway core types, SSE parser, usage and retry helpers

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 7: Anthropic Messages adapter

**Files:**
- Create: `internal/providers/anthropic.go`, `internal/providers/anthropic_test.go`

**Interfaces:**
- Consumes: Task 6 types/helpers.
- Produces: `providers.NewAnthropicAdapter() Adapter` for `domain.ProtocolAnthropicMessages` (POST `<base_url>/messages`, `anthropic-version: 2023-06-01`, SSE parse of text/tool_use/usage).

- [ ] **Step 1: Write failing Anthropic adapter test**

`internal/providers/anthropic_test.go`:
```go
package providers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
)

func TestAnthropicAdapterStreamsTextToolAndUsage(t *testing.T) {
	fixture := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"usage":{"input_tokens":10,"cache_creation_input_tokens":2,"cache_read_input_tokens":5}}}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello "}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":0}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"lookup","input":{}}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"q\":\"x\"}"}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":1}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":20}}`,
		``,
		`event: message_stop`,
		`data: {"type":"message_stop"}`,
	}, "\n") + "\n\n"

	var gotPath, gotKey, gotVersion string
	var gotBody anthropicRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil { t.Errorf("decode body: %v", err) }
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, fixture)
	}))
	defer srv.Close()

	ch, err := NewAnthropicAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolAnthropicMessages, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "k-test"},
		Request{Model: "claude-test", System: "sys", MaxTokens: 100, Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)
	events := collectEvents(ch)

	require.Equal(t, "/v1/messages", gotPath)
	require.Equal(t, "k-test", gotKey)
	require.Equal(t, "2023-06-01", gotVersion)
	require.Equal(t, "claude-test", gotBody.Model)

	var text strings.Builder
	var tool *ToolCall
	var usage *Usage
	var done *StreamEvent
	for _, ev := range events {
		switch ev.Type {
		case EventTextDelta:
			text.WriteString(ev.Text)
		case EventToolCall:
			tool = ev.ToolCall
		case EventUsage:
			usage = ev.Usage
		case EventDone:
			done = &ev
		case EventError:
			t.Fatalf("unexpected error event: %s", ev.Error)
		}
	}
	require.Equal(t, "hello ", text.String())
	require.NotNil(t, tool)
	require.Equal(t, "toolu_1", tool.ID)
	require.Equal(t, "lookup", tool.Name)
	require.Equal(t, `{"q":"x"}`, tool.Arguments)
	require.NotNil(t, usage)
	require.Equal(t, 10, usage.InputTokens)
	require.Equal(t, 20, usage.OutputTokens)
	require.Equal(t, 5, usage.CacheReadTokens)
	require.Equal(t, 2, usage.CacheWriteTokens)
	require.Equal(t, 37, usage.TotalTokens)
	require.NotNil(t, done)
	require.Equal(t, "tool_use", done.StopReason)
}

func TestAnthropicAdapterReturnsHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"rate limited"}`, http.StatusTooManyRequests)
	}))
	defer srv.Close()
	_, err := NewAnthropicAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolAnthropicMessages, BaseURL: srv.URL},
		Credentials{APIKey: "k"}, Request{Model: "m", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	var he *HTTPError
	require.ErrorAs(t, err, &he)
	require.Equal(t, http.StatusTooManyRequests, he.StatusCode)
	require.True(t, IsRetryableStatus(he.StatusCode))
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `docker compose run --rm gotool go test ./internal/providers -run TestAnthropic`
Expected: FAIL — undefined `NewAnthropicAdapter`, `anthropicRequest`.

- [ ] **Step 3: Implement Anthropic adapter**

`internal/providers/anthropic.go`:
```go
package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"pwnix/internal/domain"
)

type anthropicAdapter struct{}

func NewAnthropicAdapter() Adapter { return &anthropicAdapter{} }

func (a *anthropicAdapter) Protocol() domain.Protocol { return domain.ProtocolAnthropicMessages }

type anthropicRequest struct {
	Model       string             `json:"model"`
	MaxTokens   int                `json:"max_tokens"`
	System      string             `json:"system,omitempty"`
	Messages    []anthropicMessage `json:"messages"`
	Tools       []anthropicTool    `json:"tools,omitempty"`
	Stream      bool               `json:"stream"`
	Temperature *float64           `json:"temperature,omitempty"`
}

type anthropicMessage struct {
	Role    string           `json:"role"`
	Content []anthropicBlock `json:"content"`
}

type anthropicBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   string          `json:"content,omitempty"`
	IsError   bool            `json:"is_error,omitempty"`
}

type anthropicTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema"`
}

func buildAnthropicRequest(req Request) anthropicRequest {
	out := anthropicRequest{Model: req.Model, MaxTokens: req.MaxTokens, System: req.System, Stream: true, Temperature: req.Temperature}
	if out.MaxTokens <= 0 {
		out.MaxTokens = 1024
	}
	for _, m := range req.Messages {
		role := string(m.Role)
		if role == "tool" {
			role = "user"
		}
		am := anthropicMessage{Role: role}
		for _, part := range m.Content {
			switch part.Type {
			case "text":
				am.Content = append(am.Content, anthropicBlock{Type: "text", Text: part.Text})
			case "tool_call":
				input := json.RawMessage(part.Arguments)
				if !json.Valid(input) {
					input = json.RawMessage(`{}`)
				}
				am.Content = append(am.Content, anthropicBlock{Type: "tool_use", ID: part.ToolCallID, Name: part.ToolName, Input: input})
			case "tool_result":
				am.Content = append(am.Content, anthropicBlock{Type: "tool_result", ToolUseID: part.ToolCallID, Content: part.Output, IsError: part.IsError})
			}
		}
		if len(am.Content) == 0 {
			am.Content = []anthropicBlock{{Type: "text", Text: ""}}
		}
		out.Messages = append(out.Messages, am)
	}
	for _, t := range req.Tools {
		out.Tools = append(out.Tools, anthropicTool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema})
	}
	return out
}

func (a *anthropicAdapter) Stream(ctx context.Context, profile domain.ProviderProfile, creds Credentials, req Request) (<-chan StreamEvent, error) {
	payload, err := json.Marshal(buildAnthropicRequest(req))
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, joinEndpoint(profile.BaseURL, "messages"), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	applyAuth(httpReq.Header, profile, creds.APIKey)
	applyExtraHeaders(httpReq.Header, creds)
	resp, err := doRequest(httpReq)
	if err != nil {
		return nil, err
	}
	ch := make(chan StreamEvent, 16)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		parseAnthropicStream(resp.Body, ch, ctx)
	}()
	return ch, nil
}

type anthropicWireUsage struct {
	InputTokens              int `json:"input_tokens"`
	OutputTokens             int `json:"output_tokens"`
	CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int `json:"cache_read_input_tokens"`
}

type anthropicWireEvent struct {
	Type    string `json:"type"`
	Message *struct {
		Usage anthropicWireUsage `json:"usage"`
	} `json:"message"`
	Index        int `json:"index"`
	ContentBlock *struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"content_block"`
	Delta *struct {
		Type        string `json:"type"`
		Text        string `json:"text"`
		PartialJSON string `json:"partial_json"`
		StopReason  string `json:"stop_reason"`
	} `json:"delta"`
	Usage *anthropicWireUsage `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func parseAnthropicStream(r io.Reader, out chan<- StreamEvent, ctx context.Context) {
	type toolState struct {
		id   string
		name string
		args []byte
	}
	tools := map[int]*toolState{}
	usage := Usage{}
	stopReason := ""
	send := func(ev StreamEvent) {
		select {
		case out <- ev:
		case <-ctx.Done():
		}
	}
	err := ReadSSE(r, func(ev SSEEvent) error {
		data := strings.TrimSpace(ev.Data)
		if data == "" {
			return nil
		}
		var e anthropicWireEvent
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return err
		}
		switch e.Type {
		case "message_start":
			if e.Message != nil {
				usage.InputTokens = e.Message.Usage.InputTokens
				usage.CacheReadTokens = e.Message.Usage.CacheReadInputTokens
				usage.CacheWriteTokens = e.Message.Usage.CacheCreationInputTokens
			}
		case "content_block_start":
			if e.ContentBlock != nil && e.ContentBlock.Type == "tool_use" {
				tools[e.Index] = &toolState{id: e.ContentBlock.ID, name: e.ContentBlock.Name}
			}
		case "content_block_delta":
			if e.Delta != nil {
				if e.Delta.Type == "text_delta" {
					send(StreamEvent{Type: EventTextDelta, Text: e.Delta.Text})
				}
				if e.Delta.Type == "input_json_delta" {
					if st := tools[e.Index]; st != nil {
						st.args = append(st.args, e.Delta.PartialJSON...)
					}
				}
			}
		case "content_block_stop":
			if st := tools[e.Index]; st != nil {
				send(StreamEvent{Type: EventToolCall, ToolCall: &ToolCall{ID: st.id, Name: st.name, Arguments: string(st.args)}})
				delete(tools, e.Index)
			}
		case "message_delta":
			if e.Delta != nil && e.Delta.StopReason != "" {
				stopReason = e.Delta.StopReason
			}
			if e.Usage != nil {
				usage.OutputTokens = e.Usage.OutputTokens
			}
		case "message_stop":
			total := WithTotal(domain.ProtocolAnthropicMessages, usage)
			send(StreamEvent{Type: EventUsage, Usage: &total})
			send(StreamEvent{Type: EventDone, StopReason: stopReason})
		case "error":
			msg := "anthropic stream error"
			if e.Error != nil && e.Error.Message != "" {
				msg = e.Error.Message
			}
			send(StreamEvent{Type: EventError, Error: msg})
		}
		return nil
	})
	if err != nil {
		send(StreamEvent{Type: EventError, Error: err.Error()})
	}
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose run --rm gotool go test ./internal/providers`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/providers/anthropic.go internal/providers/anthropic_test.go
git commit -F - <<'EOF'
feat: add Anthropic Messages streaming adapter

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 8: OpenAI Responses adapter (Codex wire)

**Files:**
- Create: `internal/providers/openai_responses.go`, `internal/providers/openai_responses_test.go`

**Interfaces:**
- Produces: `providers.NewOpenAIResponsesAdapter() Adapter` for `domain.ProtocolOpenAIResponses` (POST `<base_url>/responses`, bearer auth default, SSE `response.output_text.delta`, function_call items, `response.completed` usage).

- [ ] **Step 1: Write failing Responses adapter test**

`internal/providers/openai_responses_test.go`:
```go
package providers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
)

func TestOpenAIResponsesAdapterStreamsTextToolAndUsage(t *testing.T) {
	fixture := strings.Join([]string{
		`event: response.output_text.delta`,
		`data: {"type":"response.output_text.delta","item_id":"msg_1","delta":"hello "}`,
		``,
		`event: response.output_item.added`,
		`data: {"type":"response.output_item.added","item":{"id":"fc_1","type":"function_call","call_id":"call_1","name":"lookup","arguments":""}}`,
		``,
		`event: response.function_call_arguments.delta`,
		`data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","delta":"{\"q\":\"x\"}"}`,
		``,
		`event: response.output_item.done`,
		`data: {"type":"response.output_item.done","item":{"id":"fc_1","type":"function_call","call_id":"call_1","name":"lookup","arguments":"{\"q\":\"x\"}"}}`,
		``,
		`event: response.completed`,
		`data: {"type":"response.completed","response":{"usage":{"input_tokens":12,"output_tokens":8,"input_tokens_details":{"cached_tokens":4},"output_tokens_details":{"reasoning_tokens":3}}}}`,
	}, "\n") + "\n\n"

	var gotPath, gotAuth string
	var gotBody responsesRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil { t.Errorf("decode body: %v", err) }
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, fixture)
	}))
	defer srv.Close()

	ch, err := NewOpenAIResponsesAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolOpenAIResponses, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "sk-test"},
		Request{Model: "gpt-codex-test", System: "sys", MaxTokens: 64, Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)
	events := collectEvents(ch)

	require.Equal(t, "/v1/responses", gotPath)
	require.Equal(t, "Bearer sk-test", gotAuth)
	require.Equal(t, "gpt-codex-test", gotBody.Model)
	require.True(t, gotBody.Stream)

	var text strings.Builder
	var tool *ToolCall
	var usage *Usage
	for _, ev := range events {
		switch ev.Type {
		case EventTextDelta:
			text.WriteString(ev.Text)
		case EventToolCall:
			tool = ev.ToolCall
		case EventUsage:
			usage = ev.Usage
		case EventError:
			t.Fatalf("unexpected error: %s", ev.Error)
		}
	}
	require.Equal(t, "hello ", text.String())
	require.NotNil(t, tool)
	require.Equal(t, "call_1", tool.ID)
	require.Equal(t, "lookup", tool.Name)
	require.Equal(t, `{"q":"x"}`, tool.Arguments)
	require.NotNil(t, usage)
	require.Equal(t, 12, usage.InputTokens)
	require.Equal(t, 8, usage.OutputTokens)
	require.Equal(t, 4, usage.CacheReadTokens)
	require.Equal(t, 3, usage.ReasoningTokens)
	require.Equal(t, 20, usage.TotalTokens)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `docker compose run --rm gotool go test ./internal/providers -run TestOpenAIResponses`
Expected: FAIL — undefined symbols.

- [ ] **Step 3: Implement Responses adapter**

`internal/providers/openai_responses.go`:
```go
package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"pwnix/internal/domain"
)

type openaiResponsesAdapter struct{}

func NewOpenAIResponsesAdapter() Adapter { return &openaiResponsesAdapter{} }

func (a *openaiResponsesAdapter) Protocol() domain.Protocol { return domain.ProtocolOpenAIResponses }

type responsesRequest struct {
	Model           string          `json:"model"`
	Instructions    string          `json:"instructions,omitempty"`
	Input           []any           `json:"input"`
	Tools           []responsesTool `json:"tools,omitempty"`
	MaxOutputTokens int             `json:"max_output_tokens,omitempty"`
	Stream          bool            `json:"stream"`
	Temperature     *float64        `json:"temperature,omitempty"`
}

type responsesTool struct {
	Type        string          `json:"type"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

func buildResponsesRequest(req Request) responsesRequest {
	out := responsesRequest{Model: req.Model, Instructions: req.System, Stream: true, Temperature: req.Temperature}
	if req.MaxTokens > 0 {
		out.MaxOutputTokens = req.MaxTokens
	}
	for _, m := range req.Messages {
		switch m.Role {
		case RoleTool:
			for _, part := range m.Content {
				if part.Type == "tool_result" {
					out.Input = append(out.Input, map[string]any{"type": "function_call_output", "call_id": part.ToolCallID, "output": part.Output})
				}
			}
		case RoleAssistant:
			var texts []string
			for _, part := range m.Content {
				switch part.Type {
				case "text":
					texts = append(texts, part.Text)
				case "tool_call":
					out.Input = append(out.Input, map[string]any{"type": "function_call", "call_id": part.ToolCallID, "name": part.ToolName, "arguments": part.Arguments})
				}
			}
			if len(texts) > 0 {
				out.Input = append(out.Input, map[string]any{"role": "assistant", "content": strings.Join(texts, "\n")})
			}
		default:
			var texts []string
			for _, part := range m.Content {
				if part.Type == "text" {
					texts = append(texts, part.Text)
				}
			}
			if len(texts) > 0 {
				out.Input = append(out.Input, map[string]any{"role": string(m.Role), "content": strings.Join(texts, "\n")})
			}
		}
	}
	for _, t := range req.Tools {
		out.Tools = append(out.Tools, responsesTool{Type: "function", Name: t.Name, Description: t.Description, Parameters: t.InputSchema})
	}
	return out
}

func (a *openaiResponsesAdapter) Stream(ctx context.Context, profile domain.ProviderProfile, creds Credentials, req Request) (<-chan StreamEvent, error) {
	payload, err := json.Marshal(buildResponsesRequest(req))
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, joinEndpoint(profile.BaseURL, "responses"), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	applyAuth(httpReq.Header, profile, creds.APIKey)
	applyExtraHeaders(httpReq.Header, creds)
	resp, err := doRequest(httpReq)
	if err != nil {
		return nil, err
	}
	ch := make(chan StreamEvent, 16)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		parseResponsesStream(resp.Body, ch, ctx)
	}()
	return ch, nil
}

type responsesWireEvent struct {
	Type      string `json:"type"`
	Delta     string `json:"delta"`
	ItemID    string `json:"item_id"`
	Arguments string `json:"arguments"`
	Item      *struct {
		ID        string `json:"id"`
		Type      string `json:"type"`
		CallID    string `json:"call_id"`
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"item"`
	Response *struct {
		Usage struct {
			InputTokens        int `json:"input_tokens"`
			OutputTokens       int `json:"output_tokens"`
			InputTokensDetails struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			OutputTokensDetails struct {
				ReasoningTokens int `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	} `json:"response"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func parseResponsesStream(r io.Reader, out chan<- StreamEvent, ctx context.Context) {
	type toolState struct {
		id   string
		name string
		args strings.Builder
	}
	tools := map[string]*toolState{}
	send := func(ev StreamEvent) {
		select {
		case out <- ev:
		case <-ctx.Done():
		}
	}
	err := ReadSSE(r, func(ev SSEEvent) error {
		data := strings.TrimSpace(ev.Data)
		if data == "" {
			return nil
		}
		var e responsesWireEvent
		if err := json.Unmarshal([]byte(data), &e); err != nil {
			return err
		}
		switch e.Type {
		case "response.output_item.added":
			if e.Item != nil && e.Item.Type == "function_call" {
				key := e.Item.ID
				if key == "" {
					key = e.Item.CallID
				}
				tools[key] = &toolState{id: e.Item.CallID, name: e.Item.Name}
			}
		case "response.function_call_arguments.delta":
			if st := tools[e.ItemID]; st != nil {
				st.args.WriteString(e.Delta)
			}
		case "response.output_item.done":
			if e.Item != nil && e.Item.Type == "function_call" {
				key := e.Item.ID
				if key == "" {
					key = e.Item.CallID
				}
				st := tools[key]
				args := e.Item.Arguments
				if args == "" && st != nil {
					args = st.args.String()
				}
				id := e.Item.CallID
				if id == "" && st != nil {
					id = st.id
				}
				send(StreamEvent{Type: EventToolCall, ToolCall: &ToolCall{ID: id, Name: e.Item.Name, Arguments: args}})
				delete(tools, key)
			}
		case "response.output_text.delta":
			send(StreamEvent{Type: EventTextDelta, Text: e.Delta})
		case "response.completed":
			var usage Usage
			if e.Response != nil {
				u := e.Response.Usage
				usage = WithTotal(domain.ProtocolOpenAIResponses, Usage{
					InputTokens:     u.InputTokens,
					OutputTokens:    u.OutputTokens,
					CacheReadTokens: u.InputTokensDetails.CachedTokens,
					ReasoningTokens: u.OutputTokensDetails.ReasoningTokens,
				})
			}
			send(StreamEvent{Type: EventUsage, Usage: &usage})
			send(StreamEvent{Type: EventDone})
		case "response.failed", "error":
			msg := "response failed"
			if e.Response != nil && e.Response.Error != nil && e.Response.Error.Message != "" {
				msg = e.Response.Error.Message
			}
			if e.Error != nil && e.Error.Message != "" {
				msg = e.Error.Message
			}
			send(StreamEvent{Type: EventError, Error: msg})
		}
		return nil
	})
	if err != nil {
		send(StreamEvent{Type: EventError, Error: err.Error()})
	}
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose run --rm gotool go test ./internal/providers`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/providers/openai_responses.go internal/providers/openai_responses_test.go
git commit -F - <<'EOF'
feat: add OpenAI Responses streaming adapter

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 9: OpenAI Chat Completions adapter

**Files:**
- Create: `internal/providers/openai_chat.go`, `internal/providers/openai_chat_test.go`

**Interfaces:**
- Produces: `providers.NewOpenAIChatAdapter() Adapter` for `domain.ProtocolOpenAIChat` (POST `<base_url>/chat/completions`, `stream_options.include_usage=true`, SSE text/tool_calls/usage).

- [ ] **Step 1: Write failing Chat adapter test**

`internal/providers/openai_chat_test.go`:
```go
package providers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
)

func TestOpenAIChatAdapterStreamsTextToolAndUsage(t *testing.T) {
	fixture := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"hel"}}]}`,
		``,
		`data: {"choices":[{"delta":{"content":"lo"}}]}`,
		``,
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"lookup","arguments":"{\"q\":"}}]}}]}`,
		``,
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"x\"}"}}]},"finish_reason":"tool_calls"}]}`,
		``,
		`data: {"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":2},"completion_tokens_details":{"reasoning_tokens":1}}}`,
		``,
		`data: [DONE]`,
	}, "\n") + "\n\n"

	var gotPath, gotAuth string
	var gotBody chatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil { t.Errorf("decode body: %v", err) }
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, fixture)
	}))
	defer srv.Close()

	ch, err := NewOpenAIChatAdapter().Stream(context.Background(),
		domain.ProviderProfile{Protocol: domain.ProtocolOpenAIChat, BaseURL: srv.URL + "/v1"},
		Credentials{APIKey: "sk-chat"},
		Request{Model: "gpt-chat-test", Messages: []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "hi"}}}}})
	require.NoError(t, err)
	events := collectEvents(ch)

	require.Equal(t, "/v1/chat/completions", gotPath)
	require.Equal(t, "Bearer sk-chat", gotAuth)
	require.Equal(t, "gpt-chat-test", gotBody.Model)
	require.NotNil(t, gotBody.StreamOptions)
	require.True(t, gotBody.StreamOptions.IncludeUsage)

	var text strings.Builder
	var tool *ToolCall
	var usage *Usage
	for _, ev := range events {
		switch ev.Type {
		case EventTextDelta:
			text.WriteString(ev.Text)
		case EventToolCall:
			tool = ev.ToolCall
		case EventUsage:
			usage = ev.Usage
		case EventError:
			t.Fatalf("unexpected error: %s", ev.Error)
		}
	}
	require.Equal(t, "hello", text.String())
	require.NotNil(t, tool)
	require.Equal(t, "call_1", tool.ID)
	require.Equal(t, "lookup", tool.Name)
	require.Equal(t, `{"q":"x"}`, tool.Arguments)
	require.NotNil(t, usage)
	require.Equal(t, 11, usage.InputTokens)
	require.Equal(t, 7, usage.OutputTokens)
	require.Equal(t, 2, usage.CacheReadTokens)
	require.Equal(t, 1, usage.ReasoningTokens)
	require.Equal(t, 18, usage.TotalTokens)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `docker compose run --rm gotool go test ./internal/providers -run TestOpenAIChat`
Expected: FAIL — undefined symbols.

- [ ] **Step 3: Implement Chat Completions adapter**

`internal/providers/openai_chat.go`:
```go
package providers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"pwnix/internal/domain"
)

type openaiChatAdapter struct{}

func NewOpenAIChatAdapter() Adapter { return &openaiChatAdapter{} }

func (a *openaiChatAdapter) Protocol() domain.Protocol { return domain.ProtocolOpenAIChat }

type chatRequest struct {
	Model         string             `json:"model"`
	Messages      []chatMessage      `json:"messages"`
	Tools         []chatTool         `json:"tools,omitempty"`
	MaxTokens     int                `json:"max_tokens,omitempty"`
	Temperature   *float64           `json:"temperature,omitempty"`
	Stream        bool               `json:"stream"`
	StreamOptions *chatStreamOptions `json:"stream_options,omitempty"`
}

type chatStreamOptions struct {
	IncludeUsage bool `json:"include_usage"`
}

type chatMessage struct {
	Role       string         `json:"role"`
	Content    string         `json:"content,omitempty"`
	ToolCalls  []chatToolCall `json:"tool_calls,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
}

type chatToolCall struct {
	ID       string       `json:"id"`
	Type     string       `json:"type"`
	Function chatFunction `json:"function"`
}

type chatFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type chatTool struct {
	Type     string          `json:"type"`
	Function chatToolFuncDef `json:"function"`
}

type chatToolFuncDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

func buildChatRequest(req Request) chatRequest {
	out := chatRequest{Model: req.Model, Stream: true, StreamOptions: &chatStreamOptions{IncludeUsage: true}, Temperature: req.Temperature}
	if req.MaxTokens > 0 {
		out.MaxTokens = req.MaxTokens
	}
	if req.System != "" {
		out.Messages = append(out.Messages, chatMessage{Role: "system", Content: req.System})
	}
	for _, m := range req.Messages {
		switch m.Role {
		case RoleTool:
			for _, part := range m.Content {
				if part.Type == "tool_result" {
					out.Messages = append(out.Messages, chatMessage{Role: "tool", ToolCallID: part.ToolCallID, Content: part.Output})
				}
			}
		case RoleAssistant:
			cm := chatMessage{Role: "assistant"}
			var texts []string
			for _, part := range m.Content {
				switch part.Type {
				case "text":
					texts = append(texts, part.Text)
				case "tool_call":
					cm.ToolCalls = append(cm.ToolCalls, chatToolCall{ID: part.ToolCallID, Type: "function", Function: chatFunction{Name: part.ToolName, Arguments: part.Arguments}})
				}
			}
			cm.Content = strings.Join(texts, "\n")
			out.Messages = append(out.Messages, cm)
		default:
			var texts []string
			for _, part := range m.Content {
				if part.Type == "text" {
					texts = append(texts, part.Text)
				}
			}
			out.Messages = append(out.Messages, chatMessage{Role: string(m.Role), Content: strings.Join(texts, "\n")})
		}
	}
	for _, t := range req.Tools {
		out.Tools = append(out.Tools, chatTool{Type: "function", Function: chatToolFuncDef{Name: t.Name, Description: t.Description, Parameters: t.InputSchema}})
	}
	return out
}

func (a *openaiChatAdapter) Stream(ctx context.Context, profile domain.ProviderProfile, creds Credentials, req Request) (<-chan StreamEvent, error) {
	payload, err := json.Marshal(buildChatRequest(req))
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, joinEndpoint(profile.BaseURL, "chat/completions"), bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	applyAuth(httpReq.Header, profile, creds.APIKey)
	applyExtraHeaders(httpReq.Header, creds)
	resp, err := doRequest(httpReq)
	if err != nil {
		return nil, err
	}
	ch := make(chan StreamEvent, 16)
	go func() {
		defer close(ch)
		defer resp.Body.Close()
		parseChatStream(resp.Body, ch, ctx)
	}()
	return ch, nil
}

type chatWireChunk struct {
	Choices []struct {
		Delta struct {
			Content   string `json:"content"`
			ToolCalls []struct {
				Index    int    `json:"index"`
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens        int `json:"prompt_tokens"`
		CompletionTokens    int `json:"completion_tokens"`
		PromptTokensDetails struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
		CompletionTokensDetails struct {
			ReasoningTokens int `json:"reasoning_tokens"`
		} `json:"completion_tokens_details"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func parseChatStream(r io.Reader, out chan<- StreamEvent, ctx context.Context) {
	type toolState struct {
		id   string
		name strings.Builder
		args strings.Builder
	}
	tools := map[int]*toolState{}
	usage := Usage{}
	hasUsage := false
	finished := false
	send := func(ev StreamEvent) {
		select {
		case out <- ev:
		case <-ctx.Done():
		}
	}
	flushTools := func() {
		keys := make([]int, 0, len(tools))
		for k := range tools {
			keys = append(keys, k)
		}
		sort.Ints(keys)
		for _, k := range keys {
			st := tools[k]
			id := st.id
			if id == "" {
				id = fmt.Sprintf("call_%d", k)
			}
			send(StreamEvent{Type: EventToolCall, ToolCall: &ToolCall{ID: id, Name: st.name.String(), Arguments: st.args.String()}})
			delete(tools, k)
		}
	}
	finish := func() {
		if finished {
			return
		}
		finished = true
		flushTools()
		if hasUsage {
			total := WithTotal(domain.ProtocolOpenAIChat, usage)
			send(StreamEvent{Type: EventUsage, Usage: &total})
		}
		send(StreamEvent{Type: EventDone})
	}
	err := ReadSSE(r, func(ev SSEEvent) error {
		data := strings.TrimSpace(ev.Data)
		if data == "" {
			return nil
		}
		if data == "[DONE]" {
			finish()
			return nil
		}
		var c chatWireChunk
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			return err
		}
		if c.Error != nil && c.Error.Message != "" {
			send(StreamEvent{Type: EventError, Error: c.Error.Message})
			return nil
		}
		if c.Usage != nil {
			hasUsage = true
			usage = Usage{
				InputTokens:     c.Usage.PromptTokens,
				OutputTokens:    c.Usage.CompletionTokens,
				CacheReadTokens: c.Usage.PromptTokensDetails.CachedTokens,
				ReasoningTokens: c.Usage.CompletionTokensDetails.ReasoningTokens,
			}
		}
		for _, choice := range c.Choices {
			if choice.Delta.Content != "" {
				send(StreamEvent{Type: EventTextDelta, Text: choice.Delta.Content})
			}
			for _, tc := range choice.Delta.ToolCalls {
				st := tools[tc.Index]
				if st == nil {
					st = &toolState{}
					tools[tc.Index] = st
				}
				if tc.ID != "" {
					st.id = tc.ID
				}
				st.name.WriteString(tc.Function.Name)
				st.args.WriteString(tc.Function.Arguments)
			}
			if choice.FinishReason != nil && *choice.FinishReason != "" {
				flushTools()
			}
		}
		return nil
	})
	if err != nil {
		send(StreamEvent{Type: EventError, Error: err.Error()})
	}
	finish()
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose run --rm gotool go test ./internal/providers`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/providers/openai_chat.go internal/providers/openai_chat_test.go
git commit -F - <<'EOF'
feat: add OpenAI Chat Completions streaming adapter

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 10: Provider registry + connection tester

**Files:**
- Create: `internal/providers/registry.go`, `internal/providers/registry_test.go`

**Interfaces:**
- Produces: `providers.NewRegistry() *Registry`; `providers.NewRegistryWith(map[domain.Protocol]Adapter) *Registry`; `(*Registry).Adapter(domain.Protocol) (Adapter, error)`; `(*Registry).TestConnection(ctx, domain.ProviderProfile, Credentials, model string) (Usage, error)`.

- [ ] **Step 1: Write failing registry test**

`internal/providers/registry_test.go`:
```go
package providers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
)

type fakeAdapter struct {
	protocol domain.Protocol
	events   []StreamEvent
	err      error
}

func (f fakeAdapter) Protocol() domain.Protocol { return f.protocol }
func (f fakeAdapter) Stream(_ context.Context, _ domain.ProviderProfile, _ Credentials, _ Request) (<-chan StreamEvent, error) {
	if f.err != nil {
		return nil, f.err
	}
	ch := make(chan StreamEvent, len(f.events))
	for _, ev := range f.events {
		ch <- ev
	}
	close(ch)
	return ch, nil
}

func TestRegistryTestConnectionReturnsUsage(t *testing.T) {
	adapter := fakeAdapter{protocol: domain.ProtocolAnthropicMessages, events: []StreamEvent{
		{Type: EventTextDelta, Text: "pong"},
		{Type: EventUsage, Usage: &Usage{InputTokens: 3, OutputTokens: 2, TotalTokens: 5}},
		{Type: EventDone},
	}}
	reg := NewRegistryWith(map[domain.Protocol]Adapter{domain.ProtocolAnthropicMessages: adapter})
	usage, err := reg.TestConnection(context.Background(), domain.ProviderProfile{Protocol: domain.ProtocolAnthropicMessages, DefaultModel: "m"}, Credentials{APIKey: "k"}, "")
	require.NoError(t, err)
	require.Equal(t, 5, usage.TotalTokens)
}

func TestRegistryTestConnectionErrors(t *testing.T) {
	adapter := fakeAdapter{protocol: domain.ProtocolOpenAIChat, events: []StreamEvent{{Type: EventError, Error: "boom"}}}
	reg := NewRegistryWith(map[domain.Protocol]Adapter{domain.ProtocolOpenAIChat: adapter})
	_, err := reg.TestConnection(context.Background(), domain.ProviderProfile{Protocol: domain.ProtocolOpenAIChat, DefaultModel: "m"}, Credentials{}, "")
	require.ErrorContains(t, err, "boom")
	_, err = NewRegistry().Adapter(domain.Protocol("unknown"))
	require.Error(t, err)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `docker compose run --rm gotool go test ./internal/providers -run TestRegistry`
Expected: FAIL — undefined `NewRegistryWith`.

- [ ] **Step 3: Implement registry**

`internal/providers/registry.go`:
```go
package providers

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"pwnix/internal/domain"
)

type Registry struct {
	adapters map[domain.Protocol]Adapter
}

func NewRegistry() *Registry {
	return NewRegistryWith(map[domain.Protocol]Adapter{
		domain.ProtocolAnthropicMessages: NewAnthropicAdapter(),
		domain.ProtocolOpenAIResponses:   NewOpenAIResponsesAdapter(),
		domain.ProtocolOpenAIChat:        NewOpenAIChatAdapter(),
	})
}

func NewRegistryWith(adapters map[domain.Protocol]Adapter) *Registry {
	cp := make(map[domain.Protocol]Adapter, len(adapters))
	for k, v := range adapters {
		cp[k] = v
	}
	return &Registry{adapters: cp}
}

func (r *Registry) Adapter(p domain.Protocol) (Adapter, error) {
	a, ok := r.adapters[p]
	if !ok {
		return nil, fmt.Errorf("unsupported provider protocol %q", p)
	}
	return a, nil
}

func (r *Registry) TestConnection(ctx context.Context, profile domain.ProviderProfile, creds Credentials, model string) (Usage, error) {
	adapter, err := r.Adapter(profile.Protocol)
	if err != nil {
		return Usage{}, err
	}
	if model == "" {
		model = strings.TrimSpace(profile.DefaultModel)
	}
	if model == "" {
		return Usage{}, errors.New("model is required")
	}
	req := Request{
		Model:     model,
		MaxTokens: 16,
		Messages:  []Message{{Role: RoleUser, Content: []ContentPart{{Type: "text", Text: "ping"}}}},
	}
	ch, err := adapter.Stream(ctx, profile, creds, req)
	if err != nil {
		return Usage{}, err
	}
	var usage *Usage
	for ev := range ch {
		switch ev.Type {
		case EventError:
			return Usage{}, errors.New(ev.Error)
		case EventUsage:
			u := *ev.Usage
			usage = &u
		}
	}
	if usage == nil {
		return Usage{Estimated: true}, nil
	}
	return *usage, nil
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose run --rm gotool go test ./internal/providers`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/providers/registry.go internal/providers/registry_test.go
git commit -F - <<'EOF'
feat: add provider adapter registry and connection tester

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 11: Local-auth API server — provider profiles, test connection, usage stats

**Files:**
- Create: `internal/api/errors.go`, `internal/api/auth.go`, `internal/api/server.go`, `internal/api/providers.go`, `internal/api/stats.go`, `internal/api/server_test.go`
- Modify: `go.mod`/`go.sum` via `go mod tidy`

**Interfaces:**
- Consumes: store, secrets, domain, providers (Tasks 2–10).
- Produces: `api.LoadOrCreateToken(path) (string, error)`; `api.NewAuth(token) *Auth` with `Middleware`, `Login`, `Logout`; `api.New(Deps) *Server`; `(*Server).Handler() http.Handler`; `api.Tester` interface; `api.Deps{Store, Sealer, Auth, Tester, Now}`.

- [ ] **Step 1: Write failing API tests**

`internal/api/server_test.go`:
```go
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pwnix/internal/domain"
	"pwnix/internal/providers"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

type fakeTester struct {
	gotProfile domain.ProviderProfile
	gotCreds   providers.Credentials
	gotModel   string
	usage      providers.Usage
	err        error
}

func (f *fakeTester) TestConnection(_ context.Context, p domain.ProviderProfile, c providers.Credentials, model string) (providers.Usage, error) {
	f.gotProfile = p
	f.gotCreds = c
	f.gotModel = model
	return f.usage, f.err
}

func newTestEnv(t *testing.T, tester Tester) (*httptest.Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(context.Background(), filepath.Join(dir, "rt.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	sealer, err := secrets.New(bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	token, err := LoadOrCreateToken(filepath.Join(dir, "auth.token"))
	require.NoError(t, err)
	srv := New(Deps{Store: st, Sealer: sealer, Auth: NewAuth(token), Tester: tester})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, token
}

func doJSON(t *testing.T, method, url, token string, body any) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rd)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp, data
}

func TestAuthAndProviderCRUD(t *testing.T) {
	ts, st, token := newTestEnv(t, nil)

	resp, _ := doJSON(t, http.MethodGet, ts.URL+"/api/v1/health", "", nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/providers", "", nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{"token": "wrong"})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodPost, ts.URL+"/api/v1/auth/login", "", map[string]string{"token": token})
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	require.NotEmpty(t, resp.Cookies())

	create := providerRequest{
		Name:         "claude-main",
		Protocol:     domain.ProtocolAnthropicMessages,
		BaseURL:      "https://api.anthropic.com/v1",
		APIKey:       "sk-ant-secret-123456",
		DefaultModel: "claude-sonnet-4",
		Models:       []string{"claude-sonnet-4"},
		ExtraHeaders: map[string]string{"X-Team": "rt"},
	}
	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers", token, create)
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	var created providerResponse
	require.NoError(t, json.Unmarshal(data, &created))
	require.NotEmpty(t, created.ID)
	require.True(t, created.APIKeySet)
	require.NotContains(t, string(data), "sk-ant-secret-123456")
	require.Equal(t, []string{"X-Team"}, created.ExtraHeaderNames)

	stored, err := st.GetProviderProfile(context.Background(), created.ID)
	require.NoError(t, err)
	require.NotContains(t, string(stored.APIKeyEncrypted), "sk-ant-secret-123456")

	resp, data = doJSON(t, http.MethodPut, ts.URL+"/api/v1/providers/"+created.ID, token, providerRequest{
		Name:         "claude-renamed",
		Protocol:     domain.ProtocolAnthropicMessages,
		BaseURL:      "https://api.anthropic.com/v1",
		DefaultModel: "claude-sonnet-4",
		Models:       []string{"claude-sonnet-4"},
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var updated providerResponse
	require.NoError(t, json.Unmarshal(data, &updated))
	require.Equal(t, "claude-renamed", updated.Name)
	require.True(t, updated.APIKeySet)

	resp, _ = doJSON(t, http.MethodDelete, ts.URL+"/api/v1/providers/"+created.ID, token, nil)
	require.Equal(t, http.StatusNoContent, resp.StatusCode)
	resp, _ = doJSON(t, http.MethodGet, ts.URL+"/api/v1/providers/"+created.ID, token, nil)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
}

func TestProviderTestConnectionAndUsageStats(t *testing.T) {
	tester := &fakeTester{usage: providers.Usage{InputTokens: 10, OutputTokens: 5, TotalTokens: 15}}
	ts, st, token := newTestEnv(t, tester)

	resp, data := doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers", token, map[string]any{
		"name": "openai-main", "protocol": "openai_chat", "base_url": "https://api.openai.com/v1",
		"api_key": "sk-openai-secret", "default_model": "gpt-test",
	})
	require.Equal(t, http.StatusCreated, resp.StatusCode, string(data))
	var created providerResponse
	require.NoError(t, json.Unmarshal(data, &created))

	resp, data = doJSON(t, http.MethodPost, ts.URL+"/api/v1/providers/"+created.ID+"/test", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	require.Equal(t, "sk-openai-secret", tester.gotCreds.APIKey)
	require.Equal(t, "gpt-test", tester.gotModel)

	now := time.Now().UTC()
	_, err := st.InsertUsage(context.Background(), domain.UsageRecord{AgentRole: "analyst", ProviderProfileID: created.ID, Protocol: domain.ProtocolOpenAIChat, Model: "gpt-test", InputTokens: 100, OutputTokens: 20, TotalTokens: 120, CreatedAt: now})
	require.NoError(t, err)
	_, err = st.InsertUsage(context.Background(), domain.UsageRecord{AgentRole: "supervisor", ProviderProfileID: created.ID, Protocol: domain.ProtocolOpenAIChat, Model: "gpt-test", InputTokens: 30, OutputTokens: 10, TotalTokens: 40, CreatedAt: now})
	require.NoError(t, err)

	resp, data = doJSON(t, http.MethodGet, ts.URL+"/api/v1/stats/usage?model=gpt-test", token, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(data))
	var stats struct {
		Data []domain.UsageAggregate `json:"data"`
	}
	require.NoError(t, json.Unmarshal(data, &stats))
	require.Len(t, stats.Data, 2)
	total := 0
	for _, a := range stats.Data {
		total += a.TotalTokens
	}
	require.Equal(t, 160, total)
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `docker compose run --rm gotool go test ./internal/api`
Expected: FAIL — undefined API symbols.

- [ ] **Step 3: Implement API package**

`internal/api/errors.go`:
```go
package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}
```

`internal/api/auth.go`:
```go
package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const authCookieName = "rt_token"

type Auth struct {
	token string
}

func LoadOrCreateToken(path string) (string, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if b, err := os.ReadFile(path); err == nil {
		tok := strings.TrimSpace(string(b))
		if len(tok) < 32 {
			return "", errors.New("auth token too short")
		}
		if err := os.Chmod(path, 0o600); err != nil {
			return "", err
		}
		return tok, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(tok+"\n"), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}

func NewAuth(token string) *Auth { return &Auth{token: token} }

func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		presented := ""
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			presented = strings.TrimPrefix(h, "Bearer ")
		}
		if c, err := r.Cookie(authCookieName); err == nil && presented == "" {
			presented = c.Value
		}
		if subtle.ConstantTimeCompare([]byte(presented), []byte(a.token)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	if subtle.ConstantTimeCompare([]byte(body.Token), []byte(a.token)) != 1 {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid token")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: authCookieName, Value: a.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(http.StatusNoContent)
}

func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: authCookieName, Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}
```

`internal/api/server.go`:
```go
package api

import (
	"context"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"pwnix/internal/domain"
	"pwnix/internal/providers"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

type Tester interface {
	TestConnection(ctx context.Context, profile domain.ProviderProfile, creds providers.Credentials, model string) (providers.Usage, error)
}

type Deps struct {
	Store  *store.Store
	Sealer *secrets.Sealer
	Auth   *Auth
	Tester Tester
	Now    func() time.Time
}

type Server struct {
	deps   Deps
	router chi.Router
}

func New(deps Deps) *Server {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	s := &Server{deps: deps}
	r := chi.NewRouter()
	r.Get("/api/v1/health", s.handleHealth)
	r.Post("/api/v1/auth/login", deps.Auth.Login)
	r.Group(func(pr chi.Router) {
		pr.Use(deps.Auth.Middleware)
		pr.Post("/api/v1/auth/logout", deps.Auth.Logout)
		pr.Route("/api/v1/providers", func(pr chi.Router) {
			pr.Get("/", s.listProviders)
			pr.Post("/", s.createProvider)
			pr.Get("/{id}", s.getProvider)
			pr.Put("/{id}", s.updateProvider)
			pr.Delete("/{id}", s.deleteProvider)
			pr.Post("/{id}/test", s.testProvider)
		})
		pr.Get("/api/v1/stats/usage", s.usageStats)
	})
	s.router = r
	return s
}

func (s *Server) Handler() http.Handler { return s.router }

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
```

`internal/api/providers.go`:
```go
package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"pwnix/internal/domain"
	"pwnix/internal/providers"
	"pwnix/internal/store"
)

type providerRequest struct {
	Name           string            `json:"name"`
	Protocol       domain.Protocol   `json:"protocol"`
	BaseURL        string            `json:"base_url"`
	APIKey         string            `json:"api_key"`
	AuthStyle      domain.AuthStyle  `json:"auth_style"`
	AuthHeaderName string            `json:"auth_header_name"`
	ExtraHeaders   map[string]string `json:"extra_headers"`
	DefaultModel   string            `json:"default_model"`
	Models         []string          `json:"models"`
	PriceTableJSON string            `json:"price_table_json"`
}

type providerResponse struct {
	ID               string           `json:"id"`
	Name             string           `json:"name"`
	Protocol         domain.Protocol  `json:"protocol"`
	BaseURL          string           `json:"base_url"`
	AuthStyle        domain.AuthStyle `json:"auth_style"`
	AuthHeaderName   string           `json:"auth_header_name"`
	DefaultModel     string           `json:"default_model"`
	Models           []string         `json:"models"`
	Status           string           `json:"status"`
	APIKeySet        bool             `json:"api_key_set"`
	APIKeyMasked     string           `json:"api_key_masked"`
	ExtraHeaderNames []string         `json:"extra_header_names"`
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

func validateProviderRequest(req providerRequest) error {
	if strings.TrimSpace(req.Name) == "" {
		return errors.New("name is required")
	}
	if !req.Protocol.Valid() {
		return errors.New("protocol must be anthropic_messages, openai_responses, or openai_chat")
	}
	u, err := url.Parse(strings.TrimSpace(req.BaseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("base_url must be an http(s) URL")
	}
	if req.AuthStyle != "" && !req.AuthStyle.Valid() {
		return errors.New("auth_style must be x_api_key, bearer, or custom")
	}
	if req.AuthStyle == domain.AuthCustom && strings.TrimSpace(req.AuthHeaderName) == "" {
		return errors.New("auth_header_name is required when auth_style is custom")
	}
	return nil
}

func (s *Server) sealHeaders(h map[string]string) ([]byte, error) {
	if len(h) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	return s.deps.Sealer.Seal(b)
}

func (s *Server) decryptCreds(p domain.ProviderProfile) (providers.Credentials, error) {
	var c providers.Credentials
	if len(p.APIKeyEncrypted) > 0 {
		b, err := s.deps.Sealer.Open(p.APIKeyEncrypted)
		if err != nil {
			return c, err
		}
		c.APIKey = string(b)
	}
	if len(p.ExtraHeadersEncrypted) > 0 {
		b, err := s.deps.Sealer.Open(p.ExtraHeadersEncrypted)
		if err != nil {
			return c, err
		}
		if len(b) > 0 {
			if err := json.Unmarshal(b, &c.ExtraHeaders); err != nil {
				return c, err
			}
		}
	}
	return c, nil
}

func maskKey(k string) string {
	if k == "" {
		return ""
	}
	r := []rune(k)
	if len(r) <= 4 {
		return "****"
	}
	return string(r[:2]) + "****" + string(r[len(r)-2:])
}

func (s *Server) providerResponse(p domain.ProviderProfile) (providerResponse, error) {
	creds, err := s.decryptCreds(p)
	if err != nil {
		return providerResponse{}, err
	}
	names := make([]string, 0, len(creds.ExtraHeaders))
	for k := range creds.ExtraHeaders {
		names = append(names, k)
	}
	slices.Sort(names)
	return providerResponse{
		ID: p.ID, Name: p.Name, Protocol: p.Protocol, BaseURL: p.BaseURL,
		AuthStyle: p.AuthStyle, AuthHeaderName: p.AuthHeaderName,
		DefaultModel: p.DefaultModel, Models: p.Models, Status: p.Status,
		APIKeySet: creds.APIKey != "", APIKeyMasked: maskKey(creds.APIKey),
		ExtraHeaderNames: names, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}, nil
}

func defaultAuthStyle(p domain.Protocol, style domain.AuthStyle) domain.AuthStyle {
	if style != "" {
		return style
	}
	if p == domain.ProtocolAnthropicMessages {
		return domain.AuthXAPIKey
	}
	return domain.AuthBearer
}

func (s *Server) listProviders(w http.ResponseWriter, r *http.Request) {
	ps, err := s.deps.Store.ListProviderProfiles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	out := make([]providerResponse, 0, len(ps))
	for _, p := range ps {
		resp, err := s.providerResponse(p)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		out = append(out, resp)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
}

func (s *Server) createProvider(w http.ResponseWriter, r *http.Request) {
	var req providerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := validateProviderRequest(req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	var encKey []byte
	if req.APIKey != "" {
		b, err := s.deps.Sealer.Seal([]byte(req.APIKey))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		encKey = b
	}
	encHeaders, err := s.sealHeaders(req.ExtraHeaders)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	now := s.deps.Now().UTC()
	p := domain.ProviderProfile{
		ID: uuid.NewString(), Name: strings.TrimSpace(req.Name), Protocol: req.Protocol,
		BaseURL: strings.TrimRight(strings.TrimSpace(req.BaseURL), "/"), APIKeyEncrypted: encKey,
		AuthStyle: defaultAuthStyle(req.Protocol, req.AuthStyle), AuthHeaderName: strings.TrimSpace(req.AuthHeaderName),
		ExtraHeadersEncrypted: encHeaders, DefaultModel: strings.TrimSpace(req.DefaultModel),
		Models: req.Models, PriceTableJSON: req.PriceTableJSON, Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := s.deps.Store.CreateProviderProfile(r.Context(), p); err != nil {
		writeError(w, http.StatusConflict, "conflict", err.Error())
		return
	}
	resp, err := s.providerResponse(p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) getProvider(w http.ResponseWriter, r *http.Request) {
	p, err := s.deps.Store.GetProviderProfile(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "provider profile not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	resp, err := s.providerResponse(*p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) updateProvider(w http.ResponseWriter, r *http.Request) {
	existing, err := s.deps.Store.GetProviderProfile(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "provider profile not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	var req providerRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := validateProviderRequest(req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	existing.Name = strings.TrimSpace(req.Name)
	existing.Protocol = req.Protocol
	existing.BaseURL = strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	existing.AuthStyle = defaultAuthStyle(req.Protocol, req.AuthStyle)
	existing.AuthHeaderName = strings.TrimSpace(req.AuthHeaderName)
	if req.APIKey != "" {
		b, err := s.deps.Sealer.Seal([]byte(req.APIKey))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		existing.APIKeyEncrypted = b
	}
	if req.ExtraHeaders != nil {
		b, err := s.sealHeaders(req.ExtraHeaders)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		existing.ExtraHeadersEncrypted = b
	}
	existing.DefaultModel = strings.TrimSpace(req.DefaultModel)
	existing.Models = req.Models
	existing.PriceTableJSON = req.PriceTableJSON
	existing.UpdatedAt = s.deps.Now().UTC()
	if err := s.deps.Store.UpdateProviderProfile(r.Context(), *existing); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	resp, err := s.providerResponse(*existing)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) deleteProvider(w http.ResponseWriter, r *http.Request) {
	err := s.deps.Store.DeleteProviderProfile(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "provider profile not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testProvider(w http.ResponseWriter, r *http.Request) {
	p, err := s.deps.Store.GetProviderProfile(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "provider profile not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	creds, err := s.decryptCreds(*p)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	model := strings.TrimSpace(p.DefaultModel)
	if model == "" && len(p.Models) > 0 {
		model = p.Models[0]
	}
	if model == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "default_model or models[0] is required")
		return
	}
	if s.deps.Tester == nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "provider tester not configured")
		return
	}
	usage, err := s.deps.Tester.TestConnection(r.Context(), *p, creds, model)
	if err != nil {
		writeError(w, http.StatusBadGateway, "provider_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "usage": usage})
}
```

`internal/api/stats.go`:
```go
package api

import (
	"net/http"
	"time"

	"pwnix/internal/store"
)

func (s *Server) usageStats(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.UsageFilter{Model: q.Get("model"), AgentRole: q.Get("agent_role"), ProviderProfileID: q.Get("provider_profile_id")}
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "since must be RFC3339")
			return
		}
		f.Since = &t
	}
	if v := q.Get("until"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "until must be RFC3339")
			return
		}
		f.Until = &t
	}
	rows, err := s.deps.Store.AggregateUsage(r.Context(), f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": rows})
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `docker compose run --rm gotool sh -c "go mod tidy && go test ./internal/api ./internal/providers ./internal/store"`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/api go.mod go.sum
git commit -F - <<'EOF'
feat: add local-auth API for providers, test connection and usage stats

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 12: Next.js provider profiles UI (EN/VI, container-built)

**Files:**
- Create: `web/package.json`, `web/tsconfig.json`, `web/next-env.d.ts`, `web/next.config.ts`, `web/i18n/routing.ts`, `web/i18n/navigation.ts`, `web/i18n/request.ts`, `web/messages/en.json`, `web/messages/vi.json`, `web/app/[locale]/layout.tsx`, `web/app/[locale]/page.tsx`, `web/app/[locale]/providers/page.tsx`, `web/components/ProvidersClient.tsx`, `web/tests/i18n.test.mjs`

**Interfaces:**
- Produces: static export at `web/out` via `npm run build`; routes `/en/providers` and `/vi/providers` (and `/en`, `/vi`) rendering provider manager calling `/api/v1/providers` with bearer token stored in `localStorage.rt_token`; `npm test` checks EN/VI key parity.

- [ ] **Step 1: Create package/config and failing i18n parity test**

`web/package.json`:
```json
{
  "name": "pwnix-web",
  "private": true,
  "scripts": {
    "dev": "next dev -p 3000",
    "build": "next build",
    "start": "next start",
    "test": "node --test tests/*.test.mjs"
  },
  "dependencies": {
    "next": "^15.3.0",
    "next-intl": "^4.1.0",
    "react": "^19.1.0",
    "react-dom": "^19.1.0"
  },
  "devDependencies": {
    "@types/node": "^22.0.0",
    "@types/react": "^19.1.0",
    "@types/react-dom": "^19.1.0",
    "typescript": "^5.6.0"
  }
}
```

`web/tsconfig.json`:
```json
{
  "compilerOptions": {
    "target": "ES2022",
    "lib": ["dom", "dom.iterable", "esnext"],
    "skipLibCheck": true,
    "strict": true,
    "noEmit": true,
    "esModuleInterop": true,
    "module": "esnext",
    "moduleResolution": "bundler",
    "resolveJsonModule": true,
    "isolatedModules": true,
    "jsx": "preserve",
    "incremental": true,
    "plugins": [{"name": "next"}],
    "paths": {"@/*": ["./*"]}
  },
  "include": ["next-env.d.ts", "**/*.ts", "**/*.tsx", ".next/types/**/*.ts"],
  "exclude": ["node_modules"]
}
```

`web/next-env.d.ts`:
```ts
/// <reference types="next" />
/// <reference types="next/image-types/global" />
```

`web/next.config.ts`:
```ts
import createNextIntlPlugin from 'next-intl/plugin';

const withNextIntl = createNextIntlPlugin('./i18n/request.ts');

export default withNextIntl({ output: 'export' });
```

`web/tests/i18n.test.mjs`:
```js
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

function flatten(obj, prefix = '') {
  return Object.entries(obj).flatMap(([k, v]) => {
    const key = prefix ? `${prefix}.${k}` : k;
    return v && typeof v === 'object' && !Array.isArray(v) ? flatten(v, key) : [key];
  });
}

test('en and vi messages have identical keys', () => {
  const en = JSON.parse(readFileSync(new URL('../messages/en.json', import.meta.url), 'utf8'));
  const vi = JSON.parse(readFileSync(new URL('../messages/vi.json', import.meta.url), 'utf8'));
  assert.deepEqual(flatten(vi).sort(), flatten(en).sort());
});
```

- [ ] **Step 2: Install deps in container and verify test fails**

Run: `docker compose run --rm web npm install && docker compose run --rm web npm test`
Expected: FAIL — cannot resolve `../messages/en.json`.

- [ ] **Step 3: Implement i18n config, messages, layout and provider page**

`web/i18n/routing.ts`:
```ts
import {defineRouting} from 'next-intl/routing';

export const routing = defineRouting({
  locales: ['en', 'vi'],
  defaultLocale: 'en',
});
```
`web/i18n/navigation.ts`:
```ts
import {createNavigation} from 'next-intl/navigation';
import {routing} from './routing';

export const {Link, redirect, usePathname, useRouter, getPathname} = createNavigation(routing);
```
`web/i18n/request.ts`:
```ts
import {getRequestConfig} from 'next-intl/server';
import {hasLocale} from 'next-intl';
import {routing} from './routing';

export default getRequestConfig(async ({requestLocale}) => {
  const requested = await requestLocale;
  const locale = hasLocale(routing.locales, requested) ? requested : routing.defaultLocale;
  return {
    locale,
    messages: (await import(`../messages/${locale}.json`)).default,
  };
});
```
`web/messages/en.json`:
```json
{
  "Nav": {"providers": "Providers", "language": "Language"},
  "Providers": {
    "title": "AI Provider Profiles",
    "token": "Operator token",
    "saveToken": "Save token",
    "loading": "Loading...",
    "empty": "No provider profiles yet.",
    "name": "Name",
    "protocol": "Protocol",
    "baseURL": "Base URL",
    "apiKey": "API key",
    "defaultModel": "Default model",
    "create": "Create provider",
    "test": "Test connection",
    "delete": "Delete",
    "created": "Provider saved",
    "testOk": "Connection OK",
    "error": "Request failed"
  }
}
```
`web/messages/vi.json`:
```json
{
  "Nav": {"providers": "Nhà cung cấp", "language": "Ngôn ngữ"},
  "Providers": {
    "title": "Hồ sơ nhà cung cấp AI",
    "token": "Token vận hành",
    "saveToken": "Lưu token",
    "loading": "Đang tải...",
    "empty": "Chưa có hồ sơ nhà cung cấp.",
    "name": "Tên",
    "protocol": "Giao thức",
    "baseURL": "Base URL",
    "apiKey": "API key",
    "defaultModel": "Model mặc định",
    "create": "Tạo nhà cung cấp",
    "test": "Kiểm tra kết nối",
    "delete": "Xoá",
    "created": "Đã lưu nhà cung cấp",
    "testOk": "Kết nối OK",
    "error": "Yêu cầu thất bại"
  }
}
```
`web/app/[locale]/layout.tsx`:
```tsx
import type {Metadata} from 'next';
import type {ReactNode} from 'react';
import {NextIntlClientProvider, hasLocale} from 'next-intl';
import {getMessages, setRequestLocale} from 'next-intl/server';
import {notFound} from 'next/navigation';
import {routing} from '@/i18n/routing';

export const metadata: Metadata = { title: 'Pwnix' };

export function generateStaticParams() {
  return routing.locales.map((locale) => ({locale}));
}

export default async function LocaleLayout({children, params}: {children: ReactNode; params: Promise<{locale: string}>}) {
  const {locale} = await params;
  if (!hasLocale(routing.locales, locale)) {
    notFound();
  }
  setRequestLocale(locale);
  const messages = await getMessages();
  return (
    <html lang={locale}>
      <body style={{margin: 0, fontFamily: 'system-ui, sans-serif', background: '#0b1020', color: '#e6ecff'}}>
        <NextIntlClientProvider messages={messages}>{children}</NextIntlClientProvider>
      </body>
    </html>
  );
}
```
`web/app/[locale]/page.tsx` and `web/app/[locale]/providers/page.tsx` (identical content):
```tsx
import {setRequestLocale} from 'next-intl/server';
import ProvidersClient from '@/components/ProvidersClient';

export default async function Page({params}: {params: Promise<{locale: string}>}) {
  const {locale} = await params;
  setRequestLocale(locale);
  return <ProvidersClient />;
}
```
`web/components/ProvidersClient.tsx`:
```tsx
'use client';

import {useEffect, useState} from 'react';
import {useLocale, useTranslations} from 'next-intl';

type Provider = {
  id: string;
  name: string;
  protocol: string;
  base_url: string;
  default_model: string;
  api_key_set: boolean;
  api_key_masked: string;
};

const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? '';

export default function ProvidersClient() {
  const t = useTranslations('Providers');
  const nav = useTranslations('Nav');
  const locale = useLocale();
  const otherLocale = locale === 'en' ? 'vi' : 'en';
  const [token, setToken] = useState('');
  const [providers, setProviders] = useState<Provider[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [form, setForm] = useState({name: '', protocol: 'anthropic_messages', base_url: '', api_key: '', default_model: ''});

  async function api(path: string, init: RequestInit = {}) {
    const res = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? {Authorization: `Bearer ${token}`} : {}),
        ...(init.headers ?? {}),
      },
    });
    if (!res.ok) {
      let msg = t('error');
      try {
        const body = await res.json();
        msg = body?.error?.message ?? msg;
      } catch {
        // keep default message
      }
      throw new Error(msg);
    }
    if (res.status === 204) return null;
    return res.json();
  }

  async function refresh() {
    if (!token) return;
    setLoading(true);
    try {
      const body = await api('/api/v1/providers');
      setProviders(body.data ?? []);
      setError('');
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    const saved = window.localStorage.getItem('rt_token');
    if (saved) setToken(saved);
  }, []);

  useEffect(() => {
    void refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token]);

  async function saveToken(e: React.FormEvent) {
    e.preventDefault();
    window.localStorage.setItem('rt_token', token);
    await refresh();
  }

  async function createProvider(e: React.FormEvent) {
    e.preventDefault();
    try {
      await api('/api/v1/providers', {method: 'POST', body: JSON.stringify(form)});
      setForm({name: '', protocol: form.protocol, base_url: '', api_key: '', default_model: ''});
      setError('');
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function testProvider(id: string) {
    try {
      await api(`/api/v1/providers/${id}/test`, {method: 'POST'});
      setError(t('testOk'));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function deleteProvider(id: string) {
    try {
      await api(`/api/v1/providers/${id}`, {method: 'DELETE'});
      await refresh();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <main style={{maxWidth: 900, margin: '0 auto', padding: 24}}>
      <header style={{display: 'flex', justifyContent: 'space-between', alignItems: 'center'}}>
        <h1>{t('title')}</h1>
        <nav>
          <span>{nav('providers')}</span> · <a style={{color: '#9cc2ff'}} href={`/${otherLocale}/providers`}>{nav('language')}: {otherLocale.toUpperCase()}</a>
        </nav>
      </header>

      <form onSubmit={saveToken} style={{display: 'flex', gap: 8, marginBottom: 16}}>
        <input value={token} onChange={(e) => setToken(e.target.value)} placeholder={t('token')} style={{flex: 1}} />
        <button type="submit">{t('saveToken')}</button>
      </form>

      {error && <p style={{color: '#ff9c9c'}}>{error}</p>}
      {loading && <p>{t('loading')}</p>}

      <form onSubmit={createProvider} style={{display: 'grid', gap: 8, marginBottom: 24}}>
        <input value={form.name} onChange={(e) => setForm({...form, name: e.target.value})} placeholder={t('name')} required />
        <select value={form.protocol} onChange={(e) => setForm({...form, protocol: e.target.value})}>
          <option value="anthropic_messages">anthropic_messages (Claude)</option>
          <option value="openai_responses">openai_responses (Codex wire)</option>
          <option value="openai_chat">openai_chat (OpenAI-compatible)</option>
        </select>
        <input value={form.base_url} onChange={(e) => setForm({...form, base_url: e.target.value})} placeholder={`${t('baseURL')} (https://api.anthropic.com/v1)`} required />
        <input type="password" value={form.api_key} onChange={(e) => setForm({...form, api_key: e.target.value})} placeholder={t('apiKey')} />
        <input value={form.default_model} onChange={(e) => setForm({...form, default_model: e.target.value})} placeholder={t('defaultModel')} />
        <button type="submit">{t('create')}</button>
      </form>

      {providers.length === 0 ? (
        <p>{t('empty')}</p>
      ) : (
        <table style={{width: '100%', borderCollapse: 'collapse'}}>
          <thead>
            <tr>
              <th align="left">{t('name')}</th>
              <th align="left">{t('protocol')}</th>
              <th align="left">{t('baseURL')}</th>
              <th align="left">{t('apiKey')}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {providers.map((p) => (
              <tr key={p.id}>
                <td>{p.name}</td>
                <td>{p.protocol}</td>
                <td>{p.base_url}</td>
                <td>{p.api_key_set ? p.api_key_masked : '-'}</td>
                <td>
                  <button type="button" onClick={() => testProvider(p.id)}>{t('test')}</button>{' '}
                  <button type="button" onClick={() => deleteProvider(p.id)}>{t('delete')}</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </main>
  );
}
```

- [ ] **Step 4: Run tests + static build in container**

Run: `docker compose run --rm web npm test && docker compose run --rm web npm run build`
Expected: PASS and `out/` static export created (including `en/providers.html`, `vi/providers.html`).

- [ ] **Step 5: Commit (include lockfile)**

```bash
git add web
git commit -F - <<'EOF'
feat: add EN/VI Next.js provider profiles UI with static export

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```

---

### Task 13: Runtime images, `rtd`/`rtw` entrypoints, compose wiring, smoke test

**Files:**
- Create: `cmd/pwnixd/web.go`, `cmd/pwnixd/static_test.go`, `cmd/pwnixd/webdist/.keep`, `cmd/pwnixd/main.go`, `cmd/pwnixw/main.go`, `docker/pwnixd.Dockerfile`, `docker/pwnixw.Dockerfile`
- Modify: `compose.yaml`

**Interfaces:**
- Produces: `rtd` container serving `/api/*` via `api.Server` and Next static export embedded from `cmd/pwnixd/webdist` (`go:embed all:webdist`); `rtw` container skeleton logging ready and waiting for signals; compose services `rtd`, `rtw` on `control` (rtw also `dind-net`) sharing `pwnix-data`.

- [ ] **Step 1: Write failing static handler test**

`cmd/pwnixd/static_test.go`:
```go
package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestStaticHandlerServesNextExport(t *testing.T) {
	webFS := fstest.MapFS{
		"en/providers.html": &fstest.MapFile{Data: []byte("<html>providers</html>")},
		"vi/providers.html": &fstest.MapFile{Data: []byte("<html>vi</html>")},
	}
	h := newStaticHandler(webFS)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/en/providers", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "providers")

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/vi/providers", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "vi")

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/missing", nil))
	require.Equal(t, http.StatusNotFound, rec.Code)
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `docker compose run --rm gotool go test ./cmd/pwnixd`
Expected: FAIL — undefined `newStaticHandler`.

- [ ] **Step 3: Implement entrypoints, static handler, Dockerfiles, compose services**

`cmd/pwnixd/web.go`:
```go
package main

import (
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
)

func newStaticHandler(webFS fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := path.Clean("/" + r.URL.Path)
		if clean == "/" {
			http.Redirect(w, r, "/en/providers", http.StatusFound)
			return
		}
		name := strings.TrimPrefix(clean, "/")
		for _, c := range []string{name, name + ".html", name + "/index.html"} {
			data, err := fs.ReadFile(webFS, c)
			if err != nil {
				continue
			}
			if ct := mime.TypeByExtension(path.Ext(c)); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			_, _ = w.Write(data)
			return
		}
		http.NotFound(w, r)
	})
}
```

`cmd/pwnixd/webdist/.keep`: empty file.

`cmd/pwnixd/main.go`:
```go
package main

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pwnix/internal/api"
	"pwnix/internal/config"
	"pwnix/internal/logging"
	"pwnix/internal/providers"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

//go:embed all:webdist
var webDistFS embed.FS

func main() {
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}
	logger := logging.New(cfg.LogLevel, os.Stdout)
	if err := run(cfg, logger); err != nil {
		logger.Error("rtd exited", "error", err)
		os.Exit(1)
	}
}

func run(cfg config.Config, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()
	sealer, err := secrets.LoadOrCreate(cfg.MasterKeyPath)
	if err != nil {
		return err
	}
	token, err := api.LoadOrCreateToken(cfg.AuthTokenPath)
	if err != nil {
		return err
	}
	apiSrv := api.New(api.Deps{Store: st, Sealer: sealer, Auth: api.NewAuth(token), Tester: providers.NewRegistry()})
	webFS, err := fs.Sub(webDistFS, "webdist")
	if err != nil {
		return err
	}
	static := newStaticHandler(webFS)
	apiHandler := apiSrv.Handler()
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			apiHandler.ServeHTTP(w, r)
			return
		}
		static.ServeHTTP(w, r)
	})
	httpSrv := &http.Server{Addr: cfg.HTTPAddr, Handler: root, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		logger.Info("rtd listening", "addr", cfg.HTTPAddr)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "error", err)
		}
	}()
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutdownCtx)
}
```

`cmd/pwnixw/main.go`:
```go
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"pwnix/internal/config"
	"pwnix/internal/logging"
	"pwnix/internal/secrets"
	"pwnix/internal/store"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		panic(err)
	}
	logger := logging.New(cfg.LogLevel, os.Stdout)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		logger.Error("create data dir", "error", err)
		os.Exit(1)
	}
	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		logger.Error("open store", "error", err)
		os.Exit(1)
	}
	defer st.Close()
	if _, err := secrets.LoadOrCreate(cfg.MasterKeyPath); err != nil {
		logger.Error("load master key", "error", err)
		os.Exit(1)
	}
	logger.Info("rtw ready", "worker_id", cfg.WorkerID)
	<-ctx.Done()
	logger.Info("rtw stopping", "worker_id", cfg.WorkerID)
}
```

`docker/pwnixd.Dockerfile`:
```dockerfile
FROM node:24-alpine AS web-build
WORKDIR /web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM golang:1.26-alpine AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web-build /web/out ./cmd/pwnixd/webdist
RUN CGO_ENABLED=0 go build -trimpath -o /out/pwnixd ./cmd/pwnixd

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 rt
COPY --from=go-build /out/pwnixd /usr/local/bin/pwnixd
USER 65532:65532
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/pwnixd"]
```

`docker/pwnixw.Dockerfile`:
```dockerfile
FROM golang:1.26-alpine AS go-build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/pwnixw ./cmd/pwnixw

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 rt
COPY --from=go-build /out/pwnixw /usr/local/bin/pwnixw
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/pwnixw"]
```

Append `rtd` and `rtw` services to `compose.yaml` under `services:`:
```yaml
  rtd:
    build:
      context: .
      dockerfile: docker/pwnixd.Dockerfile
    environment:
      PWNIX_DATA_DIR: /data
      PWNIX_HTTP_ADDR: 0.0.0.0:8787
    ports:
      - "127.0.0.1:8787:8787"
    volumes:
      - pwnix-data:/data
    networks: [control]
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://127.0.0.1:8787/api/v1/health"]
      interval: 5s
      timeout: 3s
      retries: 10

  rtw:
    build:
      context: .
      dockerfile: docker/pwnixw.Dockerfile
    environment:
      PWNIX_DATA_DIR: /data
      DOCKER_HOST: tcp://dind:2375
    volumes:
      - pwnix-data:/data
    networks: [control, dind-net]
    depends_on:
      dind:
        condition: service_healthy
```

- [ ] **Step 4: Run full test suite + build + container smoke test**

Run:
```bash
docker compose run --rm gotool go test ./...
docker compose run --rm web npm test
docker compose build rtd rtw
docker compose up -d --wait dind rtd
docker compose run --rm --no-deps gotool wget -qO- http://rtd:8787/api/v1/health
docker compose down
```
Expected: tests PASS, images build, health output `{"status":"ok"}`, compose stops cleanly. No host Go/Node/npm/Docker CLI tools beyond `docker compose` (host `git`/shell are fine).

- [ ] **Step 5: Commit**

```bash
git add cmd docker compose.yaml
git commit -F - <<'EOF'
feat: add dockerized rtd/rtw runtime images and compose services

Co-authored-by: CommandCodeBot <noreply@commandcode.ai>
EOF
```
