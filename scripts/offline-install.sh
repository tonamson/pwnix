#!/usr/bin/env bash
# Install the production stack from an offline / air-gapped bundle.
#
# Verifies the bundle checksums and manifest, loads the host images with
# `docker load`, loads the tool images into the dind engine, then brings up the
# stack with the offline compose override (no build, no registry pull) and
# verifies image pins and readiness. No network access is required or used.
#
# Usage: scripts/offline-install.sh --bundle PATH --confirm [--help]
set -euo pipefail

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"

usage() {
  cat <<'EOF'
Pwnix — offline bundle installer

Usage: scripts/offline-install.sh --bundle PATH --confirm [--help]

  --bundle PATH   Bundle directory produced by scripts/offline-bundle.sh.
  --confirm       Required: load images and start the stack on this host.
  --help          Show this help.

Verifies bundle checksums + manifest, `docker load`s the host images, loads the
tool images into the dind engine, then:

  docker compose -f compose.yaml -f compose.offline.yaml up -d \
    --no-build --wait dind rtd rtw

and verifies pins/readiness. Requires no network. The operator master key is NOT
in the bundle; place it at the configured data dir before starting (see
docs/guides/offline-airgap.md).

Exit codes: 0 ok, 2 usage, 3 verification/install failure.
EOF
}

BUNDLE=""
CONFIRM=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --bundle) [ "$#" -ge 2 ] || { echo "[offline-install] ERROR: --bundle requires a value" >&2; exit 2; }
      BUNDLE="$2"; shift 2 ;;
    --bundle=*) BUNDLE="${1#--bundle=}"; shift ;;
    --confirm) CONFIRM=1; shift ;;
    *) echo "[offline-install] ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -n "$BUNDLE" ] || { echo "[offline-install] ERROR: --bundle is required" >&2; usage >&2; exit 2; }
[ -d "$BUNDLE" ] || { echo "[offline-install] ERROR: bundle directory not found: $BUNDLE" >&2; exit 2; }
[ "$CONFIRM" -eq 1 ] || { echo "[offline-install] ERROR: refusing to install without --confirm" >&2; exit 2; }
command -v docker >/dev/null 2>&1 || { echo "[offline-install] ERROR: docker CLI is required" >&2; exit 3; }

MANIFEST="$BUNDLE/bundle-manifest.json"
[ -f "$MANIFEST" ] || { echo "[offline-install] ERROR: missing bundle-manifest.json" >&2; exit 3; }

sha256_of() { shasum -a 256 "$1" 2>/dev/null | awk '{print $1}' || sha256sum "$1" | awk '{print $1}'; }

echo "[offline-install] verifying bundle checksums..."
# Each manifest file entry is "path": "...", "sha256": "..."; re-hash and compare.
if ! python3 - "$BUNDLE" "$MANIFEST" <<'PY'
import hashlib, json, os, sys
bundle, manifest = sys.argv[1], sys.argv[2]
m = json.load(open(manifest))
bad = 0
for f in m.get("files", []):
    p = os.path.join(bundle, f["path"])
    if not os.path.isfile(p):
        print(f"[offline-install] MISSING {f['path']}", file=sys.stderr); bad += 1; continue
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    if h != f["sha256"]:
        print(f"[offline-install] CHECKSUM MISMATCH {f['path']}", file=sys.stderr); bad += 1
# Refuse any secret that slipped into the manifest.
import os.path as op
for f in m.get("files", []):
    base = op.basename(f["path"]).lower()
    if base in ("master.key", "auth.token") or base.startswith(".env") or \
       base.endswith((".key", ".pem", ".passphrase", ".secret")):
        print(f"[offline-install] SECRET IN BUNDLE {f['path']}", file=sys.stderr); bad += 1
sys.exit(1 if bad else 0)
PY
then
  echo "[offline-install] ERROR: bundle verification failed" >&2
  exit 3
fi

cd "$ROOT"
echo "[offline-install] loading host images..."
for tar in "$BUNDLE"/images/*.tar; do
  [ -f "$tar" ] || continue
  echo "[offline-install] docker load < $(basename "$tar")"
  docker load -i "$tar"
done

# Load the tool images into the dind engine so inner sandbox containers can run
# without a registry. dind must be up first.
echo "[offline-install] starting dind engine..."
docker compose -f compose.yaml -f compose.offline.yaml up -d --no-build --wait dind

echo "[offline-install] loading tool images into dind..."
for tar in "$BUNDLE"/images/*pwnix-lab-tools* "$BUNDLE"/images/*pwnix-qemu-runner*; do
  [ -f "$tar" ] || continue
  echo "[offline-install] dind load < $(basename "$tar")"
  docker compose -f compose.yaml -f compose.offline.yaml exec -T dind docker load < "$tar"
done

echo "[offline-install] starting stack (no build, no pull)..."
docker compose -f compose.yaml -f compose.offline.yaml up -d --no-build --wait dind rtd rtw

echo "[offline-install] verifying image pins are the loaded offline tags..."
docker compose -f compose.yaml -f compose.offline.yaml config | grep -q 'rt-research-rtd' \
  || { echo "[offline-install] ERROR: offline rtd image not pinned" >&2; exit 3; }

echo "[offline-install] verifying readiness..."
docker compose -f compose.yaml -f compose.offline.yaml exec -T rtd \
  wget -qO- http://127.0.0.1:8787/api/v1/readyz >/dev/null \
  || { echo "[offline-install] ERROR: rtd not ready" >&2; exit 3; }

echo "[offline-install] offline install complete and verified."
