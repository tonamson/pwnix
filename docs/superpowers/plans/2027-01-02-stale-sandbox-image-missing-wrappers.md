# Plan: rebuild a stale sandbox image whose wrapper binaries are missing

## Symptom
Juice Shop lab run `fde57a58-e8c7-4cde-a459-7fbc2d67f8ce`, every exploit node:

```
http_request  POST http://lab:3000/rest/user/login →
  tool_error: container start: runc create: exec "/usr/local/bin/pwnix-request":
  stat /usr/local/bin/pwnix-request: no such file or directory
jwt_tamper    → same defect for /usr/local/bin/pwnix-jwt
race_send     → same defect for /usr/local/bin/pwnix-race
```

`list_available_tools` reported all of them `available=true`, so the agent burned
turns retrying tools that cannot start. `http_fetch` worked (it is baked into the
older image) and returned `403 {"error":"resolution failed"}` for `lab:3000`,
so the whole run produced zero target observations and the stall watchdog
paused it (`run_paused reason=no_progress_watchdog`).

## Repro
1. dind contains `pwnix-sandbox-web:local` built before `pwnix-request`,
   `pwnix-jwt`, `pwnix-race` were added to `sandboxDockerfile`
   (the image in this workspace was built 2026-12-27).
2. Start rtw → `sandbox.Manager.EnsureImages` runs.
3. `docker run --rm --entrypoint sh pwnix-sandbox-web:local -c 'ls /usr/local/bin'`
   → only `pwnix-fetch`, `rt-fetch`, `pwnix-argv-runner`.
4. Any approval-gated `http_request` / `jwt_tamper` / `race_send` call fails at
   container start.

## Root cause
`internal/sandbox/manager.go::EnsureImages` treats "image exists" as "image is
usable":

```go
sandboxPresent, err := engine.ImageInspect(ctx, sandboxImage)
...
if guardPresent && sandboxPresent { return nil }
```

`ImageInspect` is a pure presence check (`internal/dind/client.go:207`). The
sandbox image is only rebuilt when it is absent, so an image baked from an older
Dockerfile is never refreshed after the wrapper set changes. The binaries are
present in rtw's `/opt/pwnix-assets`, they were simply never copied into the
image in dind.

## Fix
Stamp the sandbox image with a digest over the exact wrapper binaries it bakes
in, and rebuild when an existing image's label does not match the assets on disk.

- `internal/sandbox/manager.go`
  - `const sandboxAssetsLabel = "pwnix.sandbox.assets"`
  - `var sandboxAssetNames = []string{"pwnix-fetch","pwnix-argv-runner","pwnix-request","pwnix-jwt","pwnix-race"}`
  - `(*Manager).sandboxAssetsDigest()` → `sha256` over `name\0bytes\0` for each name.
  - `EnsureImages`: when the sandbox image exists, read its labels through
    `engine.ImageMetadata` and compare against the digest. Mismatch (or a missing
    label) ⇒ `sandboxStale = true` ⇒ the image is rebuilt. When the asset files
    are not on disk (image-only worker) the digest is unknown and the old
    "present is good enough" behaviour is kept so startup never regresses.
  - build context Dockerfile now ends with `LABEL pwnix.sandbox.assets="sha256:…"`.
- `internal/sandbox/manager_test.go`
  - fake engine `/build` records `LABEL` lines parsed from the Dockerfile tar,
    like real Docker does (only when the test has not preset labels).
  - `dockerfileLabels()` helper.

## Test (RED → GREEN)
`internal/sandbox/manager_test.go::TestEnsureImagesRebuildsStaleSandboxImage`
- image present without the label → rebuilt once, Dockerfile carries the label;
- second `EnsureImages` → no rebuild (fake records the label from the build);
- change `pwnix-request` bytes → rebuilt again.

RED: `internal/sandbox/manager_test.go:2596: undefined: sandboxAssetsLabel`
then (after adding only the const) `builds: expected 0, actual 1`.

## Build
Go only: `docker compose build rtw && docker compose up -d --no-build rtw`.
Verify after restart:
`docker exec pwnix-dind-1 docker run --rm --entrypoint sh pwnix-sandbox-web:local -c 'ls /usr/local/bin'`
must list `pwnix-request pwnix-jwt pwnix-race`.

## Retest
1. Rebuild + restart rtw, confirm the three wrappers exist in the image.
2. Clear the project (state machine/scope target changes), recreate the lab
   engagement against the documented lab address, confirm brief + plan.
3. Confirm an approval-gated `http_request POST /rest/user/login` returns a real
   Juice Shop response (HTTP 200 + JWT) instead of a container-start error.

## Known pre-existing failure (not from this change)
`TestIAPDockerfileSyncPinsAndLabels` fails on `main` as well
(`go test ./internal/sandbox/ -run TestIAPDockerfileSyncPinsAndLabels` → FAIL
before this change too). Tracked separately for the `go test ./...` green gate.
