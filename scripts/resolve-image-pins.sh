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

# 3) Embedded Go constants/string literals under internal/sandbox/internal/runtime (non-test).
if [ -d internal/sandbox ]; then
  grep -rhoE '[A-Za-z0-9][A-Za-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}' \
    --include='*.go' --exclude='*_test.go' internal/sandbox internal/runtime 2>/dev/null \
    >> "$EXTERNAL_LIST" || true
  grep -rhoE '"[A-Za-z0-9][A-Za-z0-9._/-]*:[A-Za-z0-9._-]+(@sha256:[0-9a-f]{64})?"' \
    --include='*.go' --exclude='*_test.go' internal/sandbox internal/runtime 2>/dev/null \
    | tr -d '"' >> "$TMP_DIR/go_quoted.txt" || true
  grep -rhoE '"[A-Za-z0-9][A-Za-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}"' \
    --include='*.go' --exclude='*_test.go' internal/sandbox internal/runtime 2>/dev/null \
    | tr -d '"' >> "$TMP_DIR/go_quoted.txt" || true
  if [ -f "$TMP_DIR/go_quoted.txt" ]; then
    sort -u "$TMP_DIR/go_quoted.txt" | awk '
      {
        ref=$0
        if (ref == "" || ref ~ /^(sha256:|127\.|localhost:|[0-9])/) next
        if (ref ~ /@sha256:/) { print ref; next }
        pos = match(ref, /:[^:\/]*$/)
        if (pos == 0) next
        repo = substr(ref, 1, RSTART-1)
        tag = substr(ref, RSTART+1)
        if (ref ~ /\// || repo ~ /\./) { print ref; next }
        if (tag ~ /[0-9]/ && tag !~ /^[0-9]+$/) { print ref; next }
        if (tag ~ /^(latest|bookworm|bullseye|buster|trixie|slim|stable|edge|rolling)(-|$)/) { print ref; next }
      }
    ' | while IFS= read -r ref; do
      if printf '%s\n' "$ref" | grep -Eq '^(pwnix-[a-z0-9-]+|rtguard|rtnet):local$'; then
        printf '%s\n' "$ref" >> "$LOCAL_LIST"
      else
        printf '%s\n' "$ref" >> "$EXTERNAL_LIST"
      fi
    done
  fi
  grep -rhoE '^FROM[[:space:]]+[^[:space:]]+' --include='*.go' --exclude='*_test.go' \
    internal/sandbox internal/runtime 2>/dev/null | awk '{print $2}' \
    | grep -E '[:@/]' | grep -v '^scratch$' >> "$EXTERNAL_LIST" || true
fi

# 4) scripts/*.sh generic external image refs (no repository allowlist).
if [ -d scripts ]; then
  cat > "$TMP_DIR/docker-args.awk" <<'AWK'
function is_bool_flag(f) {
  return f ~ /^(--rm|-d|--detach|-i|--interactive|-t|--tty|--init|--privileged|--read-only|--publish-all|-P|--no-healthcheck|--oom-kill-disable|--sig-proxy|--quiet|-q|--disable-content-trust|--help|--tls|--tlsverify)$/
}
function is_val_flag(f) {
  return f ~ /^(--add-host|--annotation|--attach|-a|--blkio-weight|--blkio-weight-device|--cap-add|--cap-drop|--cgroup-parent|--cgroupns|--cidfile|--cpu-count|--cpu-percent|--cpu-period|--cpu-quota|--cpu-rt-period|--cpu-rt-runtime|--cpu-shares|-c|--cpus|--cpuset-cpus|--cpuset-mems|--device|--device-cgroup-rule|--device-read-bps|--device-read-iops|--device-write-bps|--device-write-iops|--detach-keys|--dns|--dns-option|--dns-search|--domainname|--entrypoint|--env|-e|--env-file|--expose|--gpus|--group-add|--health-cmd|--health-interval|--health-retries|--health-start-interval|--health-start-period|--health-timeout|--hostname|-h|--ip|--ip6|--ipc|--isolation|--kernel-memory|--label|-l|--label-file|--link|--link-local-ip|--log-driver|--log-opt|--mac-address|--memory|-m|--memory-reservation|--memory-swap|--memory-swappiness|--mount|--name|--network|--net|--network-alias|--oom-score-adj|--pid|--pids-limit|--platform|--publish|-p|--pull|--restart|--runtime|--security-opt|--shm-size|--stop-signal|--stop-timeout|--storage-opt|--sysctl|--tmpfs|--ulimit|--user|-u|--userns|--uts|--volume|-v|--volume-driver|--volumes-from|--workdir|-w)$/
}
function is_pull_bool(f) {
  return f ~ /^(-a|--all-tags|-q|--quiet|--disable-content-trust|--help)$/
}
function is_pull_val(f) {
  return f ~ /^(--platform|--auth-config)$/
}
function is_combined_bool(t,   i) {
  if (length(t) < 2 || substr(t,1,1) != "-" || substr(t,1,2) == "--") return 0
  for (i=2; i<=length(t); i++) if (index("ditPq", substr(t,i,1)) == 0) return 0
  return 1
}
function dequote(t) {
  gsub(/^["'\'']/, "", t)
  gsub(/["'\'']$/, "", t)
  return t
}
function shell_words(line, words,   i, n, c, q, cur, inw) {
  n = 0; q = ""; cur = ""; inw = 0
  for (i = 1; i <= length(line); i++) {
    c = substr(line, i, 1)
    if (q == "'\''") {
      if (c == "'\''") q = ""
      else { cur = cur c; inw = 1 }
      continue
    }
    if (q == "\"") {
      if (c == "\"") q = ""
      else { cur = cur c; inw = 1 }
      continue
    }
    if (c == "'\''" || c == "\"") { q = c; inw = 1; continue }
    if (c == " " || c == "\t") {
      if (inw) { n++; words[n] = cur; cur = ""; inw = 0 }
      continue
    }
    if (c == ";" || c == "|" || c == "&" || c == "(" || c == ")" || c == "<" || c == ">") {
      if (inw) { n++; words[n] = cur; cur = ""; inw = 0 }
      continue
    }
    if (c == "#" && !inw) break
    cur = cur c; inw = 1
  }
  if (inw) { n++; words[n] = cur }
  return n
}
function emit_ref(t) {
  t = dequote(t)
  if (t == "" || t ~ /^\$/ || t ~ /^-/ || t ~ /@[A-Za-z0-9]+\[/) return
  print t
}
function handle_flags(words, start, n, mode,   j, t, name, eq) {
  for (j = start; j <= n; j++) {
    t = dequote(words[j])
    if (t == "") continue
    if (t ~ /^\$\{[A-Za-z_][A-Za-z0-9_]*\[@\]\}$/) continue
    if (t == "--") {
      if (j + 1 <= n) emit_ref(words[j + 1])
      return
    }
    if (t ~ /^--image=/) { emit_ref(substr(t, index(t, "=") + 1)); continue }
    if (t == "--image" && j + 1 <= n) { emit_ref(words[j + 1]); j++; continue }
    if (t ~ /^-/) {
      eq = index(t, "=")
      name = t
      if (eq > 0) name = substr(t, 1, eq - 1)
      if (mode == "pull") {
        if (is_pull_bool(name) || is_pull_val(name)) { if (eq == 0 && is_pull_val(name)) j++; continue }
        print "[resolve-image-pins] WARN unknown docker pull flag " name > "/dev/stderr"
        return
      }
      if (is_bool_flag(name)) continue
      if (is_val_flag(name)) { if (eq == 0) j++; continue }
      if (eq == 0 && is_combined_bool(t)) continue
      if (eq == 0 && length(t) > 2 && is_val_flag(substr(t,1,2))) continue
      print "[resolve-image-pins] WARN unknown docker run flag " name > "/dev/stderr"
      return
    }
    if (t ~ /^\$/) return
    emit_ref(t)
    return
  }
}
function flush(line,   i, n, tok, k, j, t, words, has_docker) {
  n = shell_words(line, words)
  has_docker = 0
  for (i = 1; i <= n; i++) if (dequote(words[i]) == "docker") has_docker = 1
  if (has_docker) {
    for (i = 1; i <= n; i++) {
      tok = dequote(words[i])
      if (tok ~ /^--image=/) emit_ref(substr(tok, index(tok, "=") + 1))
      if (tok == "--image" && i + 1 <= n) emit_ref(words[i + 1])
    }
  }
  for (i = 1; i <= n; i++) {
    tok = dequote(words[i])
    if (tok != "docker") continue
    k = i + 1
    if (k <= n && dequote(words[k]) == "container") k++
    if (k > n) continue
    t = dequote(words[k])
    if (t == "pull") { handle_flags(words, k + 1, n, "pull"); continue }
    if (t == "image" && k + 1 <= n && dequote(words[k + 1]) == "pull") { handle_flags(words, k + 2, n, "pull"); continue }
    if (t != "run" && t != "create") continue
    handle_flags(words, k + 1, n, "run")
  }
}
{
  line = $0
  sub(/\r$/, "", line)
  if (line ~ /^[[:space:]]*#/) next
  if (line ~ /\\[[:space:]]*$/) {
    sub(/\\[[:space:]]*$/, "", line)
    buf = buf " " line
    next
  }
  if (buf != "") { line = buf " " line; buf = "" }
  flush(line)
}
END { if (buf != "") flush(buf) }
AWK
  for sh in scripts/*.sh; do
    [ -f "$sh" ] || continue
    grep -v '^[[:space:]]*#' "$sh" \
      | grep -oE '[A-Za-z0-9][A-Za-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}' \
      >> "$EXTERNAL_LIST" || true
    awk -f "$TMP_DIR/docker-args.awk" "$sh" >> "$TMP_DIR/script_docker_args.txt" || true
    sort -u "$TMP_DIR/script_docker_args.txt" | while IFS= read -r ref; do
      [ -n "$ref" ] || continue
      case "$ref" in
        *'$'*|*'${'*|*'}'*|*=*) continue ;;
      esac
      if printf '%s\n' "$ref" | grep -Eq '^(pwnix-[a-z0-9-]+|rtguard|rtnet):local$'; then
        printf '%s\n' "$ref" >> "$LOCAL_LIST"
      else
        printf '%s\n' "$ref" >> "$EXTERNAL_LIST"
      fi
    done
    : > "$TMP_DIR/script_docker_args.txt"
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
