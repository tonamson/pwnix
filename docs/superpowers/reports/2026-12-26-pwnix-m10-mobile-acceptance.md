# Pwnix M10 — Mobile Platform Acceptance Report

- Execution UTC date: 2026-12-26
- HEAD verified: see latest `main` commit at closeout (`docs(m10)` mobile/coverage commits)
- Scope: M10 mobile ATT&CK registry/mapping, mobile capability skips, curated Frida catalogue tool, mobile platform guide.

## Reconciliation note

V4 migration 00025 and `internal/mobiletools`/`internal/toolexec/mobile.go` already provide the canonical `mobile_devices` / `mobile_app_authorizations` / `app_artifacts` tables, the `apk_static`/`ipa_static`/`adb_action`/`frida_action`/`objection_action` manifests/pins/parsers and the curated embedded Frida script catalogue. M10 reuses these contracts instead of duplicating them (per Task 1 contract re-verification): `internal/mobile.AuthorizationService` operates on the canonical V4 tables, the Frida catalogue is exposed metadata-only via `mobile_frida_catalog`, and the mobile ATT&CK registry is the 145-row v20 Mobile matrix from the addendum spec §3.2.

## Verification

- `go test ./internal/attcoverage ./internal/mobile ./internal/attack ./internal/mobiletoolreg -count=1` (Docker gotool): PASS.
- `go test ./... -count=1 && go vet ./... && test -z "$(gofmt -l .)" && go build ./...` (Docker gotool): PASS (recorded at closeout).
- Mobile registry: 145 `(ID,TacticID,PlatformMobile)` rows, 12 tactics (TA0027/TA0041/TA0028/TA0029/TA0030/TA0031/TA0032/TA0033/TA0035/TA0037/TA0036/TA0034), statuses 20 executable / 40 mapped / 45 skipped / 40 excluded.
- Docs contract `TestMobileDocsContract`: guide `docs/guides/mobile-platform.md` matches registry IDs/tactics exactly, no duplicate matrix rows, mobile skip names+reasons present.

## Documented skips / honest limitations

- `mobile_ios_dynamic`: iOS dynamic instrumentation requires macOS/device tooling not assumed by M10; static IPA analysis only.
- `mobsf_scan`: no deployed MobSF service in M10; no lab compose service; manifest omitted.
- `drozer_action`: drozer binary is not pinned in the U6 image pin manifest and no verified proxy/device smoke exists; manifest omitted.
- Live assigned-device smoke (`TestMobileAssignedDeviceSmoke`, env `PWNIX_ASSIGNED_MOBILE_LIVE=1`) was NOT run: no operator-assigned mobile device endpoint/app artifact was configured in this environment (truthful skip; no pass claimed).
- V4 manifests do not expose every M10-plan action name (for example `clipboard_get`, `ip_config`, `connectivity_check`, `find_app_data`, `input_deeplink`, drozer modules). Executable ATT&CK rows for those plan-only actions have no live mapping yet; static/registry status remains truthful.
