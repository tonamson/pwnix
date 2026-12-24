# Release checklist — gate, SBOM and vulnerability allowlist

This is the gate a Pwnix build must pass before it is tagged and shipped. The
machine-checkable parts are enforced by `pwnixops release-check`; the rest are
operator sign-offs. Nothing here embeds secrets or target/campaign evidence.

## 1. Build the SBOM

```bash
./scripts/ops-sbom.sh --json --out ops/sbom.json
```

The SBOM (`internal/ops.SBOM`) records:

- Go modules — the `require` blocks of `go.mod`.
- npm **production** dependencies — `web/package.json` `dependencies` only
  (`devDependencies` are excluded).
- Pinned container images — digests from the U6 pin manifest
  (`internal/hardening.DefaultPinManifest`), plus any extra `--images`.

It carries a self-describing `sha256` computed over its canonical JSON with the
`sha256` field cleared. Ordering is deterministic (every slice is sorted), so
the same inputs always produce the same hash.

## 2. Run the release gate

```bash
./scripts/ops-release-check.sh --mode production \
  --version "$VERSION" --commit "$(git rev-parse --short HEAD)" \
  --sbom ops/sbom.json --scan-report security-reports/scan.json --json
```

Exit codes: `0` pass, `2` usage/config error, `3` gate failure.

Gates evaluated in-process (fail the release when not OK):

- **version** / **commit** present.
- **sbom** present and `sha256` matches its contents.
- **scan** — a critical or high finding blocks the release unless a valid
  allowlist waiver covers it (see below). With no scan report, pass
  `--allow-missing-scan` to record explicit operator acceptance.
- **allowlist** — every waiver must be valid (non-expired, with id/owner/reason).

Gates reported as **skipped** (owned by CI scripts / the live stack, not this
process — verify them separately, never assume clean):

- `tests` — unit/race/integration suites (`docker compose run gotool go test`).
- `security_scan_suite` — `scripts/security-scan.sh`.
- `image_pins` — `scripts/verify-image-pins.sh` and `internal/hardening` tests.
- `migration` — `pwnixops migrate-plan` against the target DB.
- `backup_drill` — `scripts/ops-backup-drill.sh`.
- `readiness_slo` — `pwnixops slo` and `/readyz` against the live stack.

## 3. Vulnerability allowlist policy

Reference policy: `ops/release-policy.json`. Block levels: **critical** and
**high**. A blocking finding ships only under a time-bounded, owner-approved
waiver:

```json
[
  {
    "id": "CVE-2026-12345",
    "reason": "vulnerable code path is not compiled into the shipped binary",
    "owner": "security-owner",
    "expires_at": "2027-01-31T00:00:00Z"
  }
]
```

Pass the file with `--allowlist ops/allowlist.json`. A waiver with **no future
`expires_at`** (expired or unset) is invalid and **fails** the release — renew
or remove it. A waiver missing `id`, `owner` or `reason` also fails.

## 4. Rollback

If a release regresses in production, roll back to the previous known-good tag:

```bash
# Re-deploy the previous image tag and roll the DB schema back if needed.
PWNIX_RELEASE_TAG="$PREVIOUS_GOOD_TAG" ./scripts/pwnix-bootstrap.sh production
pwnixops migrate-plan --json   # review before applying any down migration
```

Keep the prior SBOM (`ops/sbom.json` from the last good release) so the rolled-
back image set can be verified against known digests.
