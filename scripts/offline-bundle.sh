#!/usr/bin/env bash
# Build an offline / air-gapped install bundle.
#
# Saves the production images (rtd, rtw), the dind engine image and every pinned
# tool/lab image into a single directory, copies the compose files, operator
# docs, SBOM and checksums, and writes bundle-manifest.json (image digests/tags,
# version/commit, and a SHA256 for every copied file). The bundle NEVER contains
# operator secrets: master.key, auth.token, passphrase files and .env files are
# excluded by construction. Key escrow is shipped out of band (see
# docs/guides/offline-airgap.md).
#
# Usage: scripts/offline-bundle.sh --out PATH [--version V] [--help]
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

usage() {
  cat <<'EOF'
Pwnix — offline bundle builder

Usage: scripts/offline-bundle.sh --out PATH [--version V] [--help]

  --out PATH      Destination directory for the bundle (created if absent).
  --version V     Image/bundle version tag (default: $PWNIX_VERSION or "dev").
  --help          Show this help.

Verifies U6 image pins, saves the production + dind + pinned tool images with
`docker save`, copies compose files, docs, SBOM and checksums, and writes
bundle-manifest.json. Operator secrets (master.key, auth.token, *.passphrase,
*.secret, .env*) are never included; distribute key escrow separately.

Exit codes: 0 ok, 2 usage, 3 environment/build failure.
EOF
}

OUT=""
VERSION="${PWNIX_VERSION:-dev}"
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --out) [ "$#" -ge 2 ] || { echo "[offline-bundle] ERROR: --out requires a value" >&2; exit 2; }
      OUT="$2"; shift 2 ;;
    --out=*) OUT="${1#--out=}"; shift ;;
    --version) [ "$#" -ge 2 ] || { echo "[offline-bundle] ERROR: --version requires a value" >&2; exit 2; }
      VERSION="$2"; shift 2 ;;
    --version=*) VERSION="${1#--version=}"; shift ;;
    *) echo "[offline-bundle] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$OUT" ] || { echo "[offline-bundle] ERROR: --out is required" >&2; usage >&2; exit 2; }
command -v docker >/dev/null 2>&1 || { echo "[offline-bundle] ERROR: docker CLI is required" >&2; exit 3; }

cd "$ROOT"
COMMIT="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
GENERATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

IMAGES_DIR="$OUT/images"
FILES_DIR="$OUT/files"
mkdir -p "$IMAGES_DIR" "$FILES_DIR"

echo "[offline-bundle] verifying U6 image pins..."
if ! "$SCRIPT_DIR/verify-image-pins.sh"; then
  echo "[offline-bundle] ERROR: image pins failed verification; refusing to bundle" >&2
  exit 3
fi

# Images to save: production, dind engine, and the pinned tool/lab images this
# install needs offline. rt-research-{rtd,rtw} are the local production tags the
# offline compose override expects (see compose.offline.yaml).
HOST_IMAGES=(
  "rt-research-rtd:${VERSION}"
  "rt-research-rtw:${VERSION}"
  "docker:29-dind"
)
TOOL_IMAGES=(
  "pwnix-lab-tools:local"
  "pwnix-qemu-runner:local"
)

sha256_of() { shasum -a 256 "$1" 2>/dev/null | awk '{print $1}' || sha256sum "$1" | awk '{print $1}'; }

digest_of() {
  docker image inspect "$1" --format '{{range .RepoDigests}}{{println .}}{{end}}' 2>/dev/null \
    | awk -F@ 'NF==2{print $2; exit}'
}

MANIFEST="$OUT/bundle-manifest.json"
IMG_JSON=""
save_image() {
  local ref="$1" slug tarball digest
  slug="$(echo "$ref" | tr '/:@' '___')"
  tarball="$IMAGES_DIR/${slug}.tar"
  echo "[offline-bundle] saving image $ref"
  docker save -o "$tarball" "$ref"
  digest="$(digest_of "$ref")"
  IMG_JSON="${IMG_JSON}    {\"ref\": \"${ref}\", \"digest\": \"${digest}\", \"tag\": \"${ref##*:}\"},"$'\n'
}

for ref in "${HOST_IMAGES[@]}" "${TOOL_IMAGES[@]}"; do
  save_image "$ref"
done

# Copy non-secret payload: compose, operator docs, SBOM and checksums.
copy_payload() {
  cp -f compose.yaml compose.offline.yaml "$FILES_DIR/" 2>/dev/null || true
  mkdir -p "$FILES_DIR/docs/guides"
  for d in offline-airgap deployment-boundaries security-disclosure operator-runbook incident-safety-sop; do
    [ -f "docs/guides/${d}.md" ] && cp -f "docs/guides/${d}.md" "$FILES_DIR/docs/guides/" || true
  done
  [ -f sbom.json ] && cp -f sbom.json "$FILES_DIR/" || true
  [ -f checksums.txt ] && cp -f checksums.txt "$FILES_DIR/" || true
}
copy_payload

# Defense in depth: never let a secret leak into the bundle even if copied by
# mistake. Delete anything matching a secret pattern before hashing.
find "$OUT" \( -name 'master.key' -o -name 'auth.token' -o -name '*.passphrase' \
  -o -name '*.secret' -o -name '*.key' -o -name '*.pem' -o -name '.env' \
  -o -name '.env.*' \) -type f -print -delete

# Hash every bundled file (relative to OUT) for the install-time checksum gate.
FILE_JSON=""
while IFS= read -r f; do
  rel="${f#"$OUT"/}"
  [ "$rel" = "bundle-manifest.json" ] && continue
  FILE_JSON="${FILE_JSON}    {\"path\": \"${rel}\", \"sha256\": \"$(sha256_of "$f")\"},"$'\n'
done < <(find "$OUT" -type f ! -name bundle-manifest.json | sort)

{
  echo "{"
  echo "  \"version\": \"${VERSION}\","
  echo "  \"commit\": \"${COMMIT}\","
  echo "  \"generatedAt\": \"${GENERATED_AT}\","
  echo "  \"images\": ["
  printf '%s' "${IMG_JSON%,$'\n'}"
  echo ""
  echo "  ],"
  echo "  \"files\": ["
  printf '%s' "${FILE_JSON%,$'\n'}"
  echo ""
  echo "  ]"
  echo "}"
} > "$MANIFEST"

echo "[offline-bundle] wrote $MANIFEST"
echo "[offline-bundle] bundle ready at $OUT (version ${VERSION}, commit ${COMMIT})"
echo "[offline-bundle] NOTE: distribute key escrow (master.key) out of band; it is NOT in this bundle."
