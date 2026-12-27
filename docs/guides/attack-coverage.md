# Pwnix M9 — Attack Coverage Guide

## Goal and safety model
M9 extends ATT&CK coverage strictly against an operator-assigned target with scope allowlists, pinned endpoint fingerprints, explicit approvals, caps, cleanup and redaction. It adds no lab target mode and no direct-egress assumption; M11 owns the Tor-only Internet egress boundary.

## Assigned-target model
Every target-facing action resolves an operator-assigned target descriptor (authorization record, endpoints, credential refs, services) through `internal/assignedtarget`; endpoints must pass the explicit scope allowlist and fingerprint pin before any connection. There is **No lab target mode**.

## ATT&CK coverage matrix
| ID | Tactic | Technique | Workstream | Status | Mechanism | Note |
|----|--------|-----------|------------|--------|-----------|------|
| T1005 | TA0009 | Data from Local System | Collection | implemented | session_collect local session |  |
| T1039 | TA0009 | Data from Network Shared Drive | Collection | implemented | session_collect over SMB session path | Implemented where the session targets a share |
| T1074 | TA0009 | Data Staged | Collection + Exfil | implemented | stage_data, exfil_stage |  |
| T1074.001 | TA0009 | Local Data Staging | Collection + Exfil | implemented | stage_data, exfil_stage |  |
| T1560 | TA0009 | Archive Collected Data | Collection + Exfil | implemented | stage_data tar.gz/zip |  |
| T1560.001 | TA0009 | Archive via Utility | Collection + Exfil | implemented | stage_data tar.gz/zip |  |
| T1113 | TA0009 | Screen Capture | Collection | implemented | PNG evidence hardening on gowitness_scan | Implemented only if browser image verified (extends M6 gowitness_scan) |
| T1115 | TA0009 | Clipboard Data | Collection | deferred | skip record | clipboard_capture: interactive desktop + pinned capture agent absent |
| T1056 | TA0009 | Input Capture | Collection | deferred | skip record | input_capture: invasive, no detection value |
| T1056.001 | TA0009 | Keylogging | Collection | deferred | skip record | input_capture: invasive, no detection value |
| T1114 | TA0009 | Email Collection | Collection | deferred | no M365 pack | m365_collection: no M365/Entra pack or scope |
| T1213 | TA0009 | Data from Information Repositories | Collection | deferred | no SharePoint/OneDrive pack | m365_collection: no M365/Entra pack or scope |
| T1041 | TA0010 | Exfiltration Over C2 Channel | Exfiltration | implemented | exfil_c2_send |  |
| T1048 | TA0010 | Exfiltration Over Alternative Protocol | Exfiltration | implemented | exfil_send | DNS/SMB |
| T1567 | TA0010 | Exfiltration Over Web Service | Exfiltration | implemented | exfil_send HTTP | Implemented against harness-controlled mock only |
| T1030 | TA0010 | Data Transfer Size Limits | Exfiltration | implemented | size caps/chunking |  |
| T1029 | TA0010 | Scheduled Transfer | Exfiltration | implemented | repeat/interval_s caps | Implemented bounded |
| T1052 | TA0010 | Exfiltration Over Physical Medium | Exfiltration | excluded | no physical medium |  |
| T1052.001 | TA0010 | Exfiltration Over Physical Medium | Exfiltration | excluded | no physical medium |  |
| T1562 | TA0005 | Impair Defenses | Defense impairment | implemented | defense_impairment atomics | Implemented on assigned target |
| T1562.001 | TA0005 | Disable or Modify Tools | Defense impairment | implemented | defense_impairment atomics | Implemented on assigned target |
| T1562.002 | TA0005 | Disable Windows Event Logging | Defense impairment | implemented | log_tamper | Implemented on assigned target |
| T1055 | TA0004 | Process Injection | Defense impairment | implemented | process_inject | Implemented on assigned target |
| T1070 | TA0005 | Indicator Removal | Defense impairment | implemented | log_clear | Implemented on assigned target |
| T1070.001 | TA0005 | Clear Windows Event Logs | Defense impairment | implemented | log_clear | Implemented on assigned target |
| T1485 | TA0040 | Data Destruction | Impact | implemented | canary_delete_restore | Implemented assigned-target, canary restore only |
| T1486 | TA0040 | Data Encrypted for Impact | Impact | implemented | canary_encrypt_restore | Implemented assigned-target, canary restore only |
| T1489 | TA0040 | Service Stop | Impact | implemented | service_stop_restart | Implemented assigned-target |
| T1490 | TA0040 | Inhibit System Recovery | Impact | implemented | config_toggle_restore | Implemented assigned-target, reversible config only |
| T1491 | TA0040 | Defacement | Impact | implemented | deface_marker | Implemented assigned-target |
| T1491.001 | TA0040 | Internal Defacement | Impact | implemented | deface_marker | Implemented assigned-target |
| T1565.001 | TA0040 | Stored Data Manipulation | Impact | implemented | canary_modify | Implemented assigned-target |
| T1498 | TA0040 | Network Denial of Service | Impact | excluded | DoS remains out of scope |  |
| T1499 | TA0040 | Endpoint Denial of Service | Impact | excluded | DoS remains out of scope |  |
| T1566 | TA0001 | Phishing | Initial Access | implemented | phishing_simulate | Operator SMTP/landing endpoints, inert markers |
| T1566.001 | TA0001 | Spearphishing Attachment | Initial Access | implemented | phishing_simulate | Operator SMTP/landing endpoints, inert markers |
| T1566.002 | TA0001 | Spearphishing Link | Initial Access | implemented | phishing_simulate | Operator SMTP/landing endpoints, inert markers |
| T1566.003 | TA0001 | Spearphishing via Service | Initial Access | deferred | documented skip | Only operator-provided mail/landing services exist; no third-party service channel is simulated |
| T1133 | TA0001 | External Remote Services | Initial Access | implemented | remote_access_check with assigned SSH/SMB/WinRM/RDP endpoints | Implemented against assigned target |
| T1078 | TA0001 | Valid Accounts | Initial Access | implemented | U1 vault credential_ref, no duplicate store | Implemented (reuse) |
| T1078.002 | TA0001 | Domain Accounts | Initial Access | implemented | U1 vault credential_ref, no duplicate store | Implemented (reuse) |
| T1078.004 | TA0001 | Cloud Accounts | Initial Access | deferred | documented skip | No M9 task exercises a cloud account; U3 cloud credential paths stay outside M9 |
| T1195 | TA0001 | Supply Chain Compromise | Initial Access | implemented | supply_chain_simulate against the target registry service | Implemented when assigned target has a registry |
| T1195.001 | TA0001 | Software Dependencies and Development Tools | Initial Access | implemented | supply_chain_simulate against the target registry service | Implemented when assigned target has a registry |
| T1195.002 | TA0001 | Software Supply Chain | Initial Access | implemented | supply_chain_simulate against the target registry service | Implemented when assigned target has a registry |
| T1195.003 | TA0001 | Compromise Hardware Supply Chain | Initial Access | excluded | No physical hardware in scope |  |
| T1189 | TA0001 | Drive-by Compromise | Initial Access | excluded | No browser exploit; documented skip |  |
| T1200 | TA0001 | Hardware Additions | Initial Access | excluded | No physical device; documented skip |  |
| T1199 | TA0001 | Trusted Relationship | Initial Access | excluded | No federated tenant; documented skip |  |
| T1583 | TA0042 | Acquire Infrastructure | Resource Development | deferred | operator-provided target services and existing harness components | Assigned-target context only; never real VPS/domain purchases |
| T1587 | TA0042 | Develop Capabilities | Resource Development | deferred | operator-provided target services and existing harness components | Assigned-target context only; never real VPS/domain purchases |
| T1588 | TA0042 | Obtain Capabilities | Resource Development | deferred | operator-provided target services and existing harness components | Assigned-target context only; never real VPS/domain purchases |
| T1608 | TA0042 | Stage Capabilities | Resource Development | deferred | operator-provided target services and existing harness components | Assigned-target context only; never real VPS/domain purchases |

## Collection
`session_collect` downloads one allowlisted file from a running assigned-target session (Linux `/tmp/rt-collect/`, `/var/tmp/rt-collect/`, `/home/rt/collect/`, `/var/log/rt-collect/`; Windows `C:\ProgramData\rt\collect\`, `C:\Windows\Temp\rt-collect\`), rejects traversal/glob/control/trailing-separator/overlong paths, verifies symlinks remotely, redacts via `vault.Redactor` + `intel.RedactSecrets`, stores an untrusted artifact with SHA-256 and creates a `loot_items` row. `stage_data` builds deterministic tar.gz/zip archives (max 64 artifacts, 32 MiB, 256 entries) with per-entry redaction and manifest; `gowitness_scan` screenshot hardening is deferred with the `browser_screenshot` skip.

## Exfiltration
Canary-only (`RT-CANARY-...`) synthetic payloads are staged by `exfil_stage` and bound by `exfil_send`/`exfil_c2_send`. Destinations are the closed allowlist `oast-http`, `oast-dns`, `target-smb`, `target-c2`; no arbitrary URL/host. `exfil_send` uses pinned `pwnix-tools-exfil:local` with fixed argv and strict `exfil-json` metrics; `exfil_c2_send` uploads via an assigned C2 session with C2 exfiltration evidence, approval, cleanup delete and attestation. Caps: 64 KiB default/1 MiB max, 64 KiB DNS, repeat 1–3, wall clock ≤120s; SMB/C2 register cleanup attestations.

## Defense impairment
`defense_impairment` exposes five fixed actions (`amsi_patch`, `etw_patch`, `process_inject`, `log_tamper`, `log_clear`) mapped to pinned Windows atomics with step-up approval, cleanup registered before execution, restore verification (retry once), attestation and redacted output. No arbitrary process kill or host command exists.

## Impact simulation
`impact_simulate` defaults non-destructive (`canary_create`, `canary_modify`, `config_toggle_restore`, `detection_time`). Destructive actions (`canary_encrypt_restore`, `canary_delete_restore`, `service_stop_restart`, `deface_marker`) require sandbox/honeypot target, both campaign rules, two-key `impact_confirmation` + `tool_invocation` approvals, all preconditions true, backup/restore with SHA-256 verification, retry once and attestation. Wiper/ransomware/DoS actions do not exist; irreversible real-system destruction is out of scope.

## Initial Access
`phishing_simulate` uses inert markers over assigned SMTP/landing/capture services with operator-seeded demo users and never stores passwords; `remote_access_check` uses curated `users-small`/`passwords-small`, max 20 attempts at 1/s, stops on first success and never records passwords (RDP/VPN documented skips); `supply_chain_simulate` only resolves/downloads/verifies assigned registry packages with cleanup and never publishes. Real infrastructure/phishing/supply-chain publication is excluded.

## APT playbooks
M9 catalog playbooks: `apt-ad-chain`, `apt-phishing-chain`, `apt-windows-chain` (environment `any`); `apt-cloud-chain` is intentionally absent with the `apt_cloud_chain` skip. Reuse only existing pinned tools and M9 internal tools.

## Purple team detection validation
Sigma rule ingestion into U2 KB (`internal/detection/sigma.go`, `ingest.go`, `cmd/pwnixsigmafetch`) plus bounded matcher, telemetry parser/collector, coverage report and U4 Navigator reuse. Statuses: `detected`, `missed`, `no_rule`, `not_executed`, `unsupported_rule`; detection requires an actual rule match. `coverage_validate` requires research_action approval, caps and assigned-target resolution.

## Environment variables
- `PWNIX_M9_TARGET_SMOKE=1`: enable env-gated assigned-target live smoke; unset prints explicit SKIP.
- `PWNIX_M9_TARGET_PURPLE=1`: enable purple detection smoke.
- `PWNIX_SIGMA_PACK_LIVE=1`: enable pinned Sigma pack fetch.

## Troubleshooting
Missing assigned-target descriptor, scope mismatch, fingerprint mismatch, missing approval, cap exhaustion, unavailable atomic/endpoint/telemetry all fail closed with structured reasons; never fake success.

## Skips and exact reasons
- `apt_cloud_chain` (capability, M9 Task 1): T1078.004 cloud account valid-accounts chain is deferred: U3 cloud account/credential_ref + CloudEnabled are outside the assigned-target descriptor
- `browser_screenshot` (capability, M9 Task 3): optional pwnix-tools-browser:local image was not verified by M6 (no digest-pinned Chromium runtime + gowitness combination passed hardened non-root headless smoke; Chromium requires --no-sandbox); image is not registered, no gowitness_scan manifest exists and no M9 screenshot manifest/tool is added
- `clipboard_capture` (capability, M9 Task 1): T1115 Clipboard Data: interactive desktop sessions and a pinned capture agent are not available in the assigned-target contract
- `evilginx_proxy` (capability, M9 Task 1): evilginx is not digest-pinnable or license-verified for the pinned tool image set; the operator-assigned landing page service is used instead
- `input_capture` (capability, M9 Task 1): T1056/T1056.001 Input Capture/Keylogging: invasive input capture has no detection value and no pinned capture agent is available
- `m365_collection` (capability, M9 Task 1): T1114/T1213 Email Collection and Data from Information Repositories: no M365/Entra pack or assigned-target scope exists
- `network_dos` (excluded, M9 Task 1): T1498/T1499 network/endpoint denial of service is permanently excluded from M9 (irreversible destruction/DoS out of scope)
- `rdp_client` (capability, M9 Task 8): RDP client action in remote_access_check has no verified pinned client wrapper in the post-M8 inventory; the tool fails closed with ErrRDPClientUnavailable
- `siem_container_profile` (capability, M9 Task 1): No verified pinned Wazuh/Elastic SIEM image exists; file-based telemetry is the M9 detection contract
- `vpn_appliance` (capability, M9 Task 8): No assigned-target VPN service kind/client exists in the M9 target descriptor or pinned inventory; remote access check exposes ssh/smb/winrm only plus documented rdp skip
- `windows_vm_screenshot` (capability, M9 Task 1): The assigned-target session contract has no screen-capture operation for Windows VM sessions

## Licenses
SigmaHQ rules license as verified at execution; Atomic Red Team MIT; gowitness GPL-3.0 internal-only; Sliver GPL-3.0; Samba GPL-3.0 internal-only; curl MIT-like; bind MPL-2.0.

## Non-goals
- No lab target mode.
- No irreversible real-system destruction is allowed even in destructive mode.
- ICS/OT/IoT is a permanent non-goal.
- macOS tooling is out of scope; Mobile ATT&CK is M10 platform-expansion scope (see `docs/superpowers/specs/2026-12-18-pwnix-platform-expansion-addendum.md`).
- No real third-party exfiltration is allowed.
- No production AV/EDR tampering is allowed; defense impairment targets only the assigned lab/sandbox endpoint with approved atomics.
- No real infrastructure/phishing/supply-chain publication is allowed.
- Real malware/zero-day/weaponized payloads, drive-by compromise, hardware additions, trusted relationship and third-party spearphishing service are excluded or documented skips.
- M365/Entra collection, Clipboard/Input Capture, Windows-VM screenshots and SIEM container profile are deferred with the skip reasons above.
- Platform expansion (Mobile, Identity, Kubernetes, Endpoint) is documented in [attack-coverage-platforms.md](attack-coverage-platforms.md).
- M10 has no lab target mode and no deployed lab infrastructure; every execution targets an explicitly assigned target.
- ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping is planned or implemented.

## M12 L4/L5 mode supersession note
M12 adds explicit, operator-confirmed autonomous APT profiles (`docs/guides/autonomous-apt-l4-l5.md`). The non-goals above remain in force for M9 and every non-M12 mode; only capabilities explicitly authorized inside a validated `AutonomousAPTProfile` on an assigned target (and still subject to scope, approval, caps, Tor-only egress, redaction, cleanup and restore) receive the additive M12 behavior. M12 introduces no lab target mode.
