#!/usr/bin/env bash
# Read-only U6 image-pin resolver. Lists every image reference discovered in
# the repository (Dockerfiles, compose.yaml, embedded Go constants, scripts),
# resolves repo:tag -> repo@sha256:<digest> via `docker buildx imagetools
# inspect` (fallback `docker pull` + RepoDigests), and prints skip candidates.
# It never edits repository files.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/resolve-image-pins.sh [--help]

Read-only inspection:
  - discovers external image refs in docker/*Dockerfile, compose.yaml,
    non-test internal/sandbox/internal/runtime Go constants, and scripts/*.sh
  - resolves each ref with docker buildx imagetools inspect (fallback docker
    pull + docker image inspect RepoDigests)
  - compares committed @sha256 pins and reports mismatches
  - prints local/canonical skip candidates

Never edits files. Exits non-zero if Docker is unavailable, a ref cannot be
resolved, or a committed digest differs from the registry.
EOF
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  "")
    ;;
  *)
    echo "[resolve-image-pins] ERROR: unknown argument: $1" >&2
    usage >&2
    exit 2
    ;;
esac

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

if ! command -v docker >/dev/null 2>&1; then
  echo "[resolve-image-pins] ERROR: docker CLI is required" >&2
  exit 1
fi
if ! docker info >/dev/null 2>&1; then
  echo "[resolve-image-pins] ERROR: Docker daemon is not reachable" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/pwnix-resolve-pins.XXXXXX")"
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT

EXTERNAL_LIST="$TMP_DIR/external.txt"
LOCAL_LIST="$TMP_DIR/local.txt"
: > "$EXTERNAL_LIST"
: > "$LOCAL_LIST"

KNOWN_REPOS='(ghcr\.io/foundry-rs/foundry|mcr\.microsoft/playwright|localstack/localstack|bkimminich/juice-shop|webgoat/webgoat|jeroenwillemsen/wrongsecrets|owasp/benchmark|vulnerables/web-dvwa|solanalabs/solana|bitcoin/bitcoin|alpine|golang|node|docker|debian|python|gradle)'

# 1) Dockerfiles: every FROM ref that is not scratch or a stage alias.
while IFS= read -r df; do
  [ -n "$df" ] || continue
  awk '
    tolower($1)=="from" {
      ref=$2
      for (i=2; i<=NF; i++) if (tolower($i)=="as") break
      if (ref ~ /^--/) next
      if (ref == "scratch") next
      if (ref ~ /[:@\/]/) print ref
    }
  ' "$df" >> "$TMP_DIR/raw.txt" || true
done < <(find docker -type f \( -name 'Dockerfile' -o -name '*.Dockerfile' \) | sort)
if [ -f "$TMP_DIR/raw.txt" ]; then
  cat "$TMP_DIR/raw.txt" >> "$EXTERNAL_LIST"
fi

# 2) compose.yaml: external image values (local :local tags are skip candidates).
if [ -f compose.yaml ]; then
  awk '
    /^[[:space:]]*image:[[:space:]]*/ {
      val=$0
      sub(/^[[:space:]]*image:[[:space:]]*/, "", val)
      sub(/[[:space:]]*#.*$/, "", val)
      gsub(/^"|"$/, "", val)
      gsub(/^'\''|'\''$/, "", val)
      if (val == "") next
      if (val ~ /:local$/) print val > "/dev/stderr"
      else print val
    }
  ' compose.yaml 2>>"$LOCAL_LIST" >> "$EXTERNAL_LIST"
  grep -oE '[A-Za-z0-9._/-]+:local' compose.yaml | grep -E '^(pwnix-|rtguard:|rtnet:)' >> "$LOCAL_LIST" || true
fi

# 3) Embedded Go constants under internal/sandbox and internal/runtime (non-test).
if [ -d internal/sandbox ]; then
  grep -rhoE "${KNOWN_REPOS}(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}" \
    --include='*.go' --exclude='*_test.go' internal/sandbox internal/runtime 2>/dev/null \
    >> "$EXTERNAL_LIST" || true
  grep -rhoE '^FROM[[:space:]]+[^[:space:]]+' --include='*.go' --exclude='*_test.go' \
    internal/sandbox internal/runtime 2>/dev/null | awk '{print $2}' \
    | grep -E '[:@/]' | grep -v '^scratch$' >> "$EXTERNAL_LIST" || true
fi

# 4) scripts/*.sh known external refs on non-comment lines.
if [ -d scripts ]; then
  for sh in scripts/*.sh; do
    [ -f "$sh" ] || continue
    grep -v '^[[:space:]]*#' "$sh" \
      | grep -oE "${KNOWN_REPOS}(:[A-Za-z0-9._-]+)?(@sha256:[0-9a-f]{64})?" \
      | grep -E '[:@]' >> "$EXTERNAL_LIST" || true
  done
fi

# 5) Local canonical image names and documented skip candidates.
if [ -d internal ]; then
  grep -rhoE '(pwnix-[a-z0-9-]+|rtguard|rtnet):local' \
    --include='*.go' --exclude='*_test.go' internal cmd 2>/dev/null >> "$LOCAL_LIST" || true
fi
if [ -d scripts ]; then
  for sh in scripts/*.sh; do
    [ -f "$sh" ] || continue
    grep -v '^[[:space:]]*#' "$sh" | grep -oE '(pwnix-[a-z0-9-]+|rtguard|rtnet):local' >> "$LOCAL_LIST" || true
  done
fi
if [ -f internal/hardening/pins.go ]; then
  grep -E 'skipOnly\("' internal/hardening/pins.go \
    | sed -E 's/.*skipOnly\("([^"]+)".*/\1/' >> "$LOCAL_LIST" || true
fi

sort -u "$EXTERNAL_LIST" -o "$EXTERNAL_LIST"
sort -u "$LOCAL_LIST" -o "$LOCAL_LIST"

resolve_ref() {
  local ref="$1" out digest
  if out="$(docker buildx imagetools inspect "$ref" 2>/dev/null)"; then
    digest="$(printf '%s\n' "$out" | awk '/^Digest:/{print $2; exit}')"
    if [ -n "$digest" ]; then
      printf '%s\n' "$digest"
      return 0
    fi
  fi
  if docker pull -q "$ref" >/dev/null 2>&1; then
    digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$ref" 2>/dev/null | head -n 1 | awk -F@ '{print $2}')"
    if [ -n "$digest" ]; then
      printf '%s\n' "$digest"
      return 0
    fi
  fi
  return 1
}

fail=0
resolved_count=0
mismatched=0
echo "[resolve-image-pins] repo: $ROOT"
echo "[resolve-image-pins] external image references (resolved with buildx imagetools inspect, RepoDigests fallback):"
if [ -s "$EXTERNAL_LIST" ]; then
  while IFS= read -r ref; do
    [ -n "$ref" ] || continue
    if printf '%s' "$ref" | grep -q '@sha256:'; then
      base="${ref%%@*}"
      committed="${ref#*@}"
      if printf '%s' "$base" | grep -Eq ':[A-Za-z0-9._-]+$'; then
        resolved_digest="$(resolve_ref "$base")" || {
          echo "  UNRESOLVED $ref"
          fail=1
          continue
        }
        resolved_ref="$base@$resolved_digest"
        if [ "$resolved_digest" = "$committed" ]; then
          echo "  VERIFIED   $resolved_ref (committed)"
          resolved_count=$((resolved_count + 1))
        else
          echo "  MISMATCH   $resolved_ref (committed $ref)"
          mismatched=$((mismatched + 1))
          fail=1
        fi
      else
        resolved_digest="$(resolve_ref "$ref")" || {
          echo "  UNRESOLVED $ref"
          fail=1
          continue
        }
        if [ "$resolved_digest" = "$committed" ]; then
          echo "  VERIFIED   $ref"
          resolved_count=$((resolved_count + 1))
        else
          echo "  MISMATCH   $ref resolves to @$resolved_digest"
          mismatched=$((mismatched + 1))
          fail=1
        fi
      fi
    else
      resolved_digest="$(resolve_ref "$ref")" || {
        echo "  UNRESOLVED $ref"
        fail=1
        continue
      }
      echo "  UNPINNED   $ref -> $ref@$resolved_digest"
      resolved_count=$((resolved_count + 1))
    fi
  done < "$EXTERNAL_LIST"
else
  echo "  (none discovered)"
fi

echo "[resolve-image-pins] skip candidates (local images / documented skips; not external pins):"
if [ -s "$LOCAL_LIST" ]; then
  while IFS= read -r ref; do
    [ -n "$ref" ] || continue
    echo "  SKIP-CANDIDATE $ref"
  done < "$LOCAL_LIST"
else
  echo "  (none discovered)"
fi

echo "[resolve-image-pins] summary: resolved=$resolved_count mismatched=$mismatched skip_candidates=$(wc -l < "$LOCAL_LIST" | tr -d ' ')"
if [ "$mismatched" -gt 0 ] || [ "$fail" -ne 0 ]; then
  echo "[resolve-image-pins] FAIL: unresolved refs or committed digest mismatches found" >&2
  exit 1
fi
echo "[resolve-image-pins] PASS: inspection only; no files modified"
