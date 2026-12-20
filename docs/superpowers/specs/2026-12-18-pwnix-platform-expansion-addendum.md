# Pwnix M10 — Platform Expansion Addendum

- Date: 2026-12-18
- Status: Active implementation addendum to `docs/superpowers/specs/2026-12-16-pwnix-design.md`, `docs/superpowers/specs/2026-12-17-pwnix-m2-m3-delivery-addendum.md`, `docs/superpowers/specs/2026-12-17-pwnix-v2-apt-research-upgrade-design.md`, `docs/superpowers/specs/2026-12-18-pwnix-recon-readiness-addendum.md` (M8), `docs/superpowers/specs/2026-12-18-pwnix-attack-coverage-addendum.md` (M9) and `docs/superpowers/specs/2026-12-18-pwnix-anonymized-egress-addendum.md` (M11).
- Ordering: M10 executes after M9 and before M11: `... → U6 → Production hardening → M8 → M9 → M10 → M11`. The master roadmap row is added by the orchestrator after the concurrent roadmap edit finishes; this document does not edit the roadmap.
- Implementation plan: `docs/superpowers/plans/2026-12-18-pwnix-m10-platform-expansion.md`.
- Grounding: the plan's **Codebase & Contract Grounding (HEAD 38699e1)** section labels every referenced file/symbol **EXISTING** (verified at committed HEAD `38699e1`; applied migrations `00001`–`00012_v2_sessions.sql`; 20 embedded manifests) or **PLANNED** (dependency from a named prior-phase plan with an execution-time verification gate). U1 vault/redactor/sessions, M6 Task 10 (web2/OAST) and the M6 cloud/L3 and M7 cloud-runner artifacts are EXISTING at `38699e1`; U1 approvals/policy v2/caps, U2–U6, U8, M8 and M9 remain PLANNED and are verified in Task 1. The M9 spec/plan are present in the working tree as in-progress untracked documents; M10 treats them as PLANNED and never edits them (except the Task 17 `docs/guides/attack-coverage.md` handoff explicitly listed in the plan).

## 1. Goal

Expand the harness beyond the Web/APT/Cloud/Windows-Linux surface delivered by M1–M9 into four platforms plus measurement, running **only against explicitly assigned targets supplied for the engagement** — never against a lab target mode, deployed lab profile or local mock infrastructure. **Mobile ATT&CK is the mandatory first and strongest workstream**:

1. **A. Mobile ATT&CK** (mandatory, first): honest MITRE ATT&CK Mobile matrix mapping, authorized APK/IPA static analysis of operator-provided artifacts, dynamic instrumentation against an assigned target device over ADB/Frida, iOS static-only with documented dynamic limits, and a full tool/manifest/parser/approval/redaction contract.
2. **B. SaaS/Identity**: Microsoft 365/Entra ID, Okta and Google Workspace-style identity attack simulation against an explicitly assigned partner-provided sandbox tenant (`assigned_sandbox` mode, the only target mode).
3. **C. Kubernetes/containers**: pinned/verified container tooling and first-class execution against an explicitly assigned partner-provided cluster endpoint (`assigned_sandbox` mode), covering RBAC, service-account tokens, API/kubelet/etcd exposure, admission bypass, secrets and container escape with strict scope and approval.
4. **D. Linux/macOS endpoint**: Linux local enumeration/privilege-escalation/collection tooling against explicitly assigned Linux host(s) with strict manifests, host-key pinning and allowlists; macOS static-only with an explicit documented limitation unless an authorized macOS device/host is assigned.
5. **E. Measurement/infrastructure**: an ATT&CK coverage report generator from manifests/playbooks/KB/action catalogs producing per-tactic/per-platform coverage percentages and ATT&CK Navigator layer JSON (extending the U4 Navigator export), plus assigned-sandbox effectiveness metrics.

**Permanent non-goals:** ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope for this harness. They are not planned, not implemented and not deferred to a later milestone: ICS/OT requires a separate safety-critical design and matrix, and IoT is a different device class; neither is the direction this harness targets. **M10 has no lab target mode and no deployed lab/mock infrastructure**: every execution targets the assigned partner-provided endpoint/device/tenant/cluster/host configured for the engagement; no `lab` mode, `lab-*` compose profile/service, mock tenant server, local cluster, emulator lab, lab app catalogue, lab DNS/mail sink, mock EDR or lab package registry is built. Unit/fake/httptest fixtures are allowed for deterministic tests; env-gated live tests run only against `PWNIX_ASSIGNED_*` assigned targets and record truthful skips.

M10 is an expansion milestone: it composes the existing pipeline (scope → policy/approval → sandbox/runtime/network guard → artifacts/evidence → audit) and never creates a parallel pipeline, a second approval store, a second ATT&CK registry, a second Navigator builder, or a second benchmark framework.

## 2. Relationship to existing milestones

| Existing artifact | Owner | M10 extension point |
|---|---|---|
| Manifest schema, validation, action policy, builder/parser registries | M6/M8 `internal/toolcatalog`, `internal/toolexec` (EXISTING at `38699e1`: 20 manifests) | New M10 manifests, `args_*` builders and `parsers_*` parsers registered through `RegisterArgBuilder`/`RegisterParser`/`RegisterFileParser`; Task 1 extends validation for M10 packs/classes. |
| Lazy tool images inside `dind` | M6/M7/M8 `internal/sandbox/toolimages.go` (`ToolImageSpec`, `RegisterToolImage`, `EnsureToolImage`, EXISTING) | Register each M10 image (`pwnix-tools-mobile-static:local`, `pwnix-tools-mobile-dynamic:local`, `pwnix-tools-identity:local`, `pwnix-tools-k8s:local`, `pwnix-tools-endpoint:local`) with digest/checksum or a documented capability skip. |
| Shared internal-tool registry | M8 `internal/engine/internal_tools.go` (`InternalToolSpec`, `RegisterInternalTool`, `LookupInternalTool`, `ListInternalTools`, `InternalToolSpecsForRole`; EXISTING registry, M8 adds init helper) | M10 tool packages own `Register() error` functions; `internal/platformtools.RegisterAll` calls them once in `rtd`/`rtw`; no edits to `internal/engine/kbtools.go`. |
| Planner/worker tool inventory | M8 `internal/agents.PlannerToolAvailability`, `internal/engine.toolInventoryForPlanner`, `ValidatePlanTools` (PLANNED M8) | M10 tools appear automatically through the shared registry; Task 15 adds equality tests for every M10 tool and role. |
| ATT&CK registry and capability skips | M9 `internal/attcoverage` (`Technique`, `Techniques()`, `DocumentedSkips()`; PLANNED M9) | M10 adds `PlatformTechnique`, `Platform`, `MatrixTactic`, platform registry files plus `capabilities_*.go` and a `PlatformSkips`/`AllDocumentedSkips` registry; it does not modify M9's registry semantics. |
| ATT&CK Navigator layer | U4 `internal/report/navigator.go` `BuildAttackNavigatorLayer` (PLANNED U4) | M10 builds a `report.Document` from the coverage report and calls the U4 builder; no second layer builder. |
| Approvals, canonical hash, step-up, caps | U1 `internal/approval.Service`, `internal/policy.CanonicalApprovalHash`, `EvaluateV2`, `CapTracker`; `domain.DefaultStepUpClasses()`; M9 shared kinds (PLANNED U1/M9; U1 vault/redactor/sessions EXISTING, approval/policy v2 PLANNED) | M10 reuses the same service and adds no approval table/route/hash. `policy_m10.go` approval classes are appended to `domain.DefaultStepUpClasses()` and legacy policy sets in Task 1. |
| Credential/loot vault and redaction | U1 `internal/vault.Service`, `vault.Redactor` (EXISTING; migration `00010_v2_vault.sql`); `internal/domain/vault.go` (EXISTING) | M10 stores identity tokens, kubeconfigs and endpoint SSH credentials only as sealed vault credentials referenced by `credential_ref`; `CredentialSink` seals tool-produced secrets (no secret in stdout/artifacts/events). |
| Sessions/session actions, collection, staging | U1 `sessions`/`session_actions` store + `domain/session.go` (EXISTING; migration `00012_v2_sessions.sql`); M9 `internal/collection`, `session_collect`, `stage_data` (PLANNED M9) | Mobile collection reuses M9 `stage_data` for archives; endpoint work uses fixed SSH commands; no second collection subsystem. |
| M7 runner/service/cloud runners | M7 runner/service manager (`internal/labrunner`, `internal/labservice`) and cloud runner (`internal/sandbox/cloudrunner.go`; EXISTING) | M10 adds **no** lab profile, lab compose profile or lab-service manager; assigned targets are external endpoints configured per engagement. |
| L3 gateway/DNS guard and proxy | M6/U1/U2 `internal/rtnet` (`AdminClient`, gateway controller; EXISTING `rtnet` client/admin at HEAD; `rtguard` proxy EXISTING) | Identity/K8s tools use the existing `proxy` mode (rtguard, later M11 Tor-only proxy) — not `gateway`/raw 6443. Mobile ADB/Frida and endpoint SSH use the existing `gateway`/rtnet private plane with explicit scope/port allowlist; see §10 M11 dependency. No direct egress. |
| Hardening pins, race and CI | U6 `internal/hardening/pins.go`; M8 `scripts/race-tests.sh`, `scripts/ci-docker.sh` (PLANNED) | M10 images/skips are added to the U6 pin manifest; M10 packages are added to the M8 race scope and CI script (`scripts/ci-docker.sh` modified only if its package list is duplicated). |
| Detection/Sigma and coverage report | M9 `internal/detection`, `coverage_validate`, `docs/guides/attack-coverage.md` (PLANNED M9) | M10 does not duplicate detection validation; Task 17 modifies `docs/guides/attack-coverage.md` only to supersede non-goal wording/cross-link and append the M10 supersede note beside the preserved exact M9 `m365_collection` skip line; it never replaces M9 skip lines or modifies M9 `internal/attcoverage/capabilities.go`/M9 docs contract test. |

## 3. Workstream A (mandatory first) — Mobile ATT&CK

### 3.1 Objective

Give the harness a real mobile attack surface with the same evidence, approval, scope, redaction and cleanup discipline as the rest of the system, while being explicit about what a static analyzer, an assigned Android/iOS device and an iOS constraint can and cannot do.

### 3.2 ATT&CK Mobile matrix mapping (verified 2026-12-18, ATT&CK v20)

The Mobile matrix was read from `https://attack.mitre.org/matrices/mobile/` on 2026-12-18 (v20 permalink). It has 12 tactics (Android/iOS platforms) and is a **separate matrix** from Enterprise. Every row below is one `(ID, TacticID, Platform)` record; multi-tactic techniques appear once per tactic. Exact IDs are re-verified at execution by `scripts/verify-attack-ids.sh`; no ID is invented.

| Tactic | ID | Top-level techniques in v20 | `(ID,TacticID,Platform)` rows incl. sub-techniques (authoritative snapshot basis) |
|---|---|---:|---:|
| Initial Access | TA0027 | 9 | 12 |
| Execution | TA0041 | 4 | 5 |
| Persistence | TA0028 | 8 | 10 |
| Privilege Escalation | TA0029 | 3 | 5 |
| Defense Evasion | TA0030 | 17 | 33 |
| Credential Access | TA0031 | 6 | 10 |
| Discovery | TA0032 | 8 | 13 |
| Lateral Movement | TA0033 | 2 | 2 |
| Collection | TA0035 | 15 | 24 |
| Command and Control | TA0037 | 9 | 17 |
| Exfiltration | TA0036 | 2 | 3 |
| Impact | TA0034 | 10 | 11 |
| **Total** | | **93 top-level technique-tactic rows (78 unique top-level IDs)** | **145 rows (125 unique IDs; 47 unique sub-technique IDs)** |

Note: the Mobile matrix keeps the name **Defense Evasion (TA0030)**. The Enterprise matrix v20 renamed TA0005 to **Stealth** and added **Defense Impairment (TA0112)**. M10 keeps the matrices separate and never maps a Mobile technique onto an Enterprise tactic ID or vice versa. The ATT&CK snapshot records **all** `T####` and `T####.###` IDs per tactic (the 145-row basis above), so `TacticSnapshot.Techniques` includes sub-technique IDs; the top-level counts (93 technique-tactic rows; 78 unique top-level IDs) are a cross-check only, not the coverage denominator.

#### Status vocabulary

`TechniqueStatus` is the platform-registry status; `CoverageStatus` is the coverage-report status. `TechniqueStatus` values are the four non-`unmapped` `CoverageStatus` values; `CoverageStatusOf(TechniqueStatus)` converts and registry rows never use `unmapped`.

- `executable`: at least one verified callable M10 tool/action performs the behavior against the assigned target and records a U2 `attack.Recorder` step.
- `mapped`: the technique is observed or referenced by a manifest/playbook/KB/docs mapping or static analysis, but no verified executable action exists.
- `skipped`: documented capability skip with a reason (`internal/attcoverage/capabilities_mobile.go` and `PlatformSkips()`).
- `excluded`: intentionally out of scope for safety (real initial access, impact, privacy-invasive collection, real exploitation).

`mapped` is never counted as covered. A technique can appear under multiple tactics; registry uniqueness is `(ID, TacticID, Platform)`.

#### Technique mapping

| ID | Technique | Tactic | M10 status | Mechanism / reason |
|---|---|---|---|---|
| T1661 | Application Versioning | Initial Access | mapped | Static version code/name and downgrade indicators only |
| T1476 | Deliver Malicious Application via Other Means | Initial Access | excluded | No malicious app delivery or distribution action |
| T1456 | Drive-By Compromise | Initial Access | excluded | No drive-by compromise or real exploitation |
| T1664 | Exploitation for Initial Access | Initial Access | excluded | No exploitation for initial access |
| T1461 | Lockscreen Bypass | Initial Access | excluded | No lockscreen bypass action |
| T1660 | Phishing | Initial Access | excluded | No phishing or real email/SMS delivery |
| T1458 | Replication Through Removable Media | Initial Access | excluded | No removable media or physical access |
| T1451 | SIM Card Swap | Initial Access | excluded | No SIM swap or telephony action |
| T1474 | Supply Chain Compromise | Initial Access | mapped | Static app provenance and signing-certificate inspection only |
| T1474.001 | Compromise Software Dependencies and Development Tools | Initial Access | excluded | No dependency or development-tool compromise action |
| T1474.002 | Compromise Hardware Supply Chain | Initial Access | excluded | No hardware supply-chain action |
| T1474.003 | Compromise Software Supply Chain | Initial Access | excluded | No software supply-chain action |
| T1623 | Command and Scripting Interpreter | Execution | mapped | Parent technique covered through Unix Shell sub-technique action |
| T1623.001 | Unix Shell | Execution | executable | Allowlisted `adb shell` fixed actions via `adb_action` (`getprop`, `pm_list`, `ps`, `dumpsys_package`, `screencap`, `clipboard_get`, `logcat`, `netstat`, `find_app_data`, `ip_config`, `connectivity_check`, `input_deeplink`) on the assigned device |
| T1658 | Exploitation for Client Execution | Execution | excluded | No exploitation for client execution |
| T1575 | Native API | Execution | mapped | Frida NativeFunction hooks observe API use; no module-enumeration script |
| T1603 | Scheduled Task/Job | Execution | mapped | WorkManager/JobScheduler manifest analysis only |
| T1398 | Boot or Logon Initialization Scripts | Persistence | mapped | Manifest receivers/services inspection only |
| T1577 | Compromise Application Executable | Persistence | skipped | No repackaging or compromise of real apps |
| T1645 | Compromise Client Software Binary | Persistence | skipped | No client binary replacement |
| T1624 | Event Triggered Execution | Persistence | mapped | Manifest receiver/service inspection and dumpsys receiver enumeration |
| T1624.001 | Broadcast Receivers | Persistence | mapped | Manifest and dumpsys receiver enumeration |
| T1541 | Foreground Persistence | Persistence | skipped | Foreground persistence not implemented |
| T1625 | Hijack Execution Flow | Persistence | mapped | Native library loading inspection only |
| T1625.001 | System Runtime API Hijacking | Persistence | mapped | Frida hook observations; no system-runtime hijack script |
| T1676 | Linked Devices | Persistence | skipped | No paired-device collection |
| T1603 | Scheduled Task/Job | Persistence | mapped | WorkManager/JobScheduler manifest analysis only |
| T1626 | Abuse Elevation Control Mechanism | Privilege Escalation | mapped | Parent observed through device-admin manifest analysis |
| T1626.001 | Device Administrator Permissions | Privilege Escalation | mapped | Manifest device-admin receiver inspection only |
| T1404 | Exploitation for Privilege Escalation | Privilege Escalation | excluded | No real privilege-escalation exploit |
| T1631 | Process Injection | Privilege Escalation | skipped | Frida attach is not claimed as process injection |
| T1631.001 | Ptrace System Calls | Privilege Escalation | skipped | No ptrace injection action |
| T1661 | Application Versioning | Defense Evasion | mapped | Static version code/name and downgrade indicators only |
| T1407 | Download New Code at Runtime | Defense Evasion | skipped | No runtime code download action; static analysis only |
| T1627 | Execution Guardrails | Defense Evasion | skipped | No execution guardrail/geofencing action |
| T1627.001 | Geofencing | Defense Evasion | skipped | No geofencing action |
| T1541 | Foreground Persistence | Defense Evasion | skipped | Foreground persistence not implemented |
| T1628 | Hide Artifacts | Defense Evasion | mapped | Manifest components/icon flags observed statically |
| T1628.001 | Suppress Application Icon | Defense Evasion | mapped | Manifest android:enabled/icon absence inspection |
| T1628.002 | User Evasion | Defense Evasion | skipped | No GUI deception simulation |
| T1628.003 | Conceal Multimedia Files | Defense Evasion | skipped | No media file concealment action |
| T1617 | Hooking | Defense Evasion | executable | Curated Frida hook script (class_trace/webview_inspect) on the assigned device |
| T1629 | Impair Defenses | Defense Evasion | mapped | App-side detection bypass scripts only; device defenses not modified |
| T1629.001 | Prevent Application Removal | Defense Evasion | skipped | No app-removal prevention action |
| T1629.002 | Device Lockout | Defense Evasion | skipped | No device lockout action |
| T1629.003 | Disable or Modify Tools | Defense Evasion | mapped | Bypass of app-side detection only (root/emulator checks) |
| T1630 | Indicator Removal on Host | Defense Evasion | mapped | Root/security indicator inspection; no host artifact removal |
| T1630.001 | Uninstall Malicious Application | Defense Evasion | skipped | No uninstall action |
| T1630.002 | File Deletion | Defense Evasion | skipped | No file deletion outside authorized cleanup |
| T1630.003 | Disguise Root/Jailbreak Indicators | Defense Evasion | executable | Curated root_detection_bypass Frida script on the assigned device |
| T1516 | Input Injection | Defense Evasion | skipped | No UI automation or input-injection action |
| T1655 | Masquerading | Defense Evasion | mapped | Package name and signing-certificate inspection only |
| T1655.001 | Match Legitimate Name or Location | Defense Evasion | mapped | Package/certificate name comparison only |
| T1575 | Native API | Defense Evasion | mapped | Frida NativeFunction hooks observe API use; no module-enumeration script |
| T1406 | Obfuscated Files or Information | Defense Evasion | mapped | Static decompile/strings/packing indicators observed; obfuscation not executed |
| T1406.001 | Steganography | Defense Evasion | skipped | No steganography detection tooling |
| T1406.002 | Software Packing | Defense Evasion | mapped | Packer/loader indicators observed statically; packing not executed |
| T1631 | Process Injection | Defense Evasion | skipped | Frida attach is not claimed as process injection |
| T1631.001 | Ptrace System Calls | Defense Evasion | skipped | No ptrace injection action |
| T1604 | Proxy Through Victim | Defense Evasion | skipped | Proxy-through-victim out of scope |
| T1632 | Subvert Trust Controls | Defense Evasion | mapped | Signature/trust inspection only; trust controls not modified |
| T1632.001 | Code Signing Policy Modification | Defense Evasion | skipped | Signatures are inspected, never modified |
| T1670 | Virtualization Solution | Defense Evasion | skipped | No nested virtualization action |
| T1633 | Virtualization/Sandbox Evasion | Defense Evasion | mapped | Parent covered through System Checks sub-technique action |
| T1633.001 | System Checks | Defense Evasion | executable | Curated emulator_detection_bypass Frida script on the assigned device |
| T1453 | Abuse Accessibility Features | Credential Access | skipped | No accessibility-feature abuse |
| T1517 | Access Notifications | Credential Access | skipped | No notification harvesting |
| T1414 | Clipboard Data | Credential Access | executable | Bounded adb clipboard_get on the assigned device |
| T1634 | Credentials from Password Store | Credential Access | mapped | iOS static entitlements/keychain groups inspection only |
| T1634.001 | Keychain | Credential Access | mapped | iOS static entitlements/keychain groups only; no dynamic keychain dump |
| T1417 | Input Capture | Credential Access | skipped | Invasive; no keylogging or GUI input capture |
| T1417.001 | Keylogging | Credential Access | skipped | Invasive; no keylogging |
| T1417.002 | GUI Input Capture | Credential Access | skipped | Invasive; no GUI input capture |
| T1635 | Steal Application Access Token | Credential Access | executable | Curated shared_prefs_dump/keystore_probe Frida script on the assigned device; output sealed via CredentialSink |
| T1635.001 | URI Hijacking | Credential Access | executable | Deep-link intent test on the authorized app on the assigned device |
| T1420 | File and Directory Discovery | Discovery | executable | `adb_action find_app_data` bounded find in the authorized app sandbox on the assigned device |
| T1430 | Location Tracking | Discovery | excluded | Privacy-invasive; no location access |
| T1430.001 | Remote Device Management Services | Discovery | excluded | Privacy-invasive; no remote device management |
| T1430.002 | Impersonate SS7 Nodes | Discovery | excluded | No SS7 impersonation |
| T1423 | Network Service Scanning | Discovery | mapped | No network scan tool; adb netstat is connection discovery only |
| T1424 | Process Discovery | Discovery | executable | adb shell ps and Frida process enumeration on the assigned device |
| T1418 | Software Discovery | Discovery | executable | Bounded pm list packages on the assigned device |
| T1418.001 | Security Software Discovery | Discovery | executable | Root/security app package check on the assigned device |
| T1426 | System Information Discovery | Discovery | executable | Allowlisted getprop keys on the assigned device |
| T1422 | System Network Configuration Discovery | Discovery | executable | `adb_action ip_config` allowlisted `ip addr`/`ip route` on the assigned device |
| T1422.001 | Internet Connection Discovery | Discovery | executable | `adb_action connectivity_check` bounded ping to the preparer-validated allowlisted assigned target only |
| T1422.002 | Wi-Fi Discovery | Discovery | mapped | Synthetic Wi-Fi state; dumpsys wifi bounded observation only |
| T1421 | System Network Connections Discovery | Discovery | executable | Allowlisted ss/netstat on the assigned device |
| T1428 | Exploitation of Remote Services | Lateral Movement | excluded | No remote-service exploitation |
| T1458 | Replication Through Removable Media | Lateral Movement | excluded | No removable media or physical access |
| T1453 | Abuse Accessibility Features | Collection | skipped | No accessibility-feature abuse |
| T1517 | Access Notifications | Collection | skipped | No notification harvesting |
| T1638 | Adversary-in-the-Middle | Collection | skipped | No Adversary-in-the-Middle action; TLS pinning test only |
| T1532 | Archive Collected Data | Collection | mapped | M9 `stage_data` archives collected data (Enterprise T1560); Mobile T1532 not separately recorded |
| T1429 | Audio Capture | Collection | excluded | No microphone access |
| T1616 | Call Control | Collection | excluded | No telephony/call control |
| T1414 | Clipboard Data | Collection | executable | Bounded adb clipboard_get on the assigned device |
| T1533 | Data from Local System | Collection | executable | Bounded adb pull from the authorized app sandbox on the assigned device |
| T1417 | Input Capture | Collection | skipped | Invasive; no keylogging or GUI input capture |
| T1417.001 | Keylogging | Collection | skipped | Invasive; no keylogging |
| T1417.002 | GUI Input Capture | Collection | skipped | Invasive; no GUI input capture |
| T1676 | Linked Devices | Collection | skipped | No paired-device collection |
| T1430 | Location Tracking | Collection | excluded | Privacy-invasive; no location access |
| T1430.001 | Remote Device Management Services | Collection | excluded | Privacy-invasive; no remote device management |
| T1430.002 | Impersonate SS7 Nodes | Collection | excluded | No SS7 impersonation |
| T1636 | Protected User Data | Collection | excluded | No contacts/SMS/call-log/calendar/accounts collection |
| T1636.001 | Calendar Entries | Collection | excluded | No calendar collection |
| T1636.002 | Call Log | Collection | excluded | No call-log collection |
| T1636.003 | Contact List | Collection | excluded | No contact-list collection |
| T1636.004 | SMS Messages | Collection | excluded | No SMS collection |
| T1636.005 | Accounts | Collection | excluded | No account collection |
| T1513 | Screen Capture | Collection | executable | Bounded adb exec-out screencap on the assigned device; capped and redacted |
| T1409 | Stored Application Data | Collection | executable | Shared preferences, SQLite and authorized app files via adb pull on the assigned device |
| T1512 | Video Capture | Collection | excluded | No camera access |
| T1437 | Application Layer Protocol | Command and Control | mapped | Mobile app traffic observed through the configured proxy log |
| T1437.001 | Web Protocols | Command and Control | mapped | Web-protocol traffic observed through the configured proxy; no protocol execution action claimed |
| T1616 | Call Control | Command and Control | excluded | No telephony/call control |
| T1637 | Dynamic Resolution | Command and Control | mapped | Static DGA/string indicators only |
| T1637.001 | Domain Generation Algorithms | Command and Control | mapped | Static DGA/string indicators only |
| T1521 | Encrypted Channel | Command and Control | mapped | TLS observed; cryptography not broken |
| T1521.001 | Symmetric Cryptography | Command and Control | mapped | TLS cipher observation only |
| T1521.002 | Asymmetric Cryptography | Command and Control | mapped | TLS certificate observation only |
| T1521.003 | SSL Pinning | Command and Control | executable | Curated ssl_pinning_bypass Frida script on the assigned device |
| T1544 | Ingress Tool Transfer | Command and Control | mapped | Instrumentation delivery to the assigned device is setup, not an adversary claim |
| T1509 | Non-Standard Port | Command and Control | mapped | Proxy connection-log observation only |
| T1644 | Out of Band Data | Command and Control | skipped | No OAST destination in mobile scope |
| T1663 | Remote Access Software | Command and Control | skipped | Remote-access software not implemented |
| T1481 | Web Service | Command and Control | skipped | Web-service C2 not implemented |
| T1481.001 | Dead Drop Resolver | Command and Control | skipped | No web-service C2 action |
| T1481.002 | Bidirectional Communication | Command and Control | skipped | No bidirectional web-service C2 action |
| T1481.003 | One-Way Communication | Command and Control | skipped | No one-way web-service C2 action |
| T1639 | Exfiltration Over Alternative Protocol | Exfiltration | skipped | M9 owns canary exfiltration; mobile does not exfiltrate |
| T1639.001 | Exfiltration Over Unencrypted Non-C2 Protocol | Exfiltration | skipped | M9 owns canary exfiltration; mobile does not exfiltrate |
| T1646 | Exfiltration Over C2 Channel | Exfiltration | skipped | M9 owns canary exfiltration; mobile does not exfiltrate |
| T1640 | Account Access Removal | Impact | excluded | No destructive account-access action |
| T1616 | Call Control | Impact | excluded | No telephony/call control |
| T1662 | Data Destruction | Impact | excluded | No data destruction |
| T1471 | Data Encrypted for Impact | Impact | excluded | No data encryption for impact |
| T1641 | Data Manipulation | Impact | excluded | No data manipulation |
| T1641.001 | Transmitted Data Manipulation | Impact | excluded | No transmitted data manipulation |
| T1642 | Endpoint Denial of Service | Impact | excluded | No endpoint denial of service |
| T1643 | Generate Traffic from Victim | Impact | excluded | No traffic generation from victim |
| T1516 | Input Injection | Impact | skipped | No UI automation or input-injection action |
| T1464 | Network Denial of Service | Impact | excluded | No network denial of service |
| T1582 | SMS Control | Impact | excluded | No SMS control |

Every row above becomes a `PlatformTechnique` record at execution. The final set is exactly the set printed in `docs/guides/mobile-platform.md`, enforced by a docs contract test (set equality over `(ID, TacticID, Platform)`; `docs/guides/attack-coverage-platforms.md` carries the cross-platform summary). IDs that disappear from a future ATT&CK version fail the verification gate instead of being silently retained.

### 3.3 Assigned mobile target (no lab mode)

- Mobile has no lab profile, emulator lab, local device container, lab proxy or vulnerable-app catalogue. The operator supplies for the engagement:
  - an **assigned device** row in `mobile_devices` (platform `android|ios`, device kind `physical|emulator|simulator`, `endpoint` host:port for ADB/Frida over the assigned network, `adb_serial` and/or `device_udid`, `authorized_by`, `authorization_note`, status `authorized|active|stopped|revoked`); the endpoint host/port must be in engagement scope and in the platform target/device allowlist, and the preview records the device row ID and authorization note;
  - **authorized app artifacts** in `mobile_app_authorizations` (an existing artifact in the engagement's artifact store, platform, package/bundle ID, SHA-256, source note, authorization note). APKs/IPAs are never committed to git and no Play Store/App Store scraping occurs.
- Physical and assigned devices are reached only through the configured ADB/Frida TCP endpoint (`PWNIX_ASSIGNED_MOBILE_ADB_HOST`/`PWNIX_ASSIGNED_MOBILE_ADB_PORT` env-gated live confirmation must match the `mobile_devices` row). Never USB passthrough, never a real user device, never an unassigned device.
- `frida-server` must be pre-installed and running on the assigned Android device (reported by the device onboarding check); M10 never pushes or installs binaries on the assigned device. If the server/version is absent, dynamic actions fail closed with an explicit skip reason. Any temporary file created on the device by an M10 action is deleted in a `finally` cleanup and recorded in a cleanup attestation; tests cover the cleanup path.
- The assigned device may be an emulator or simulator provided by the partner; M10 does not provision, boot, factory-reset, wipe or uninstall apps on it. iOS dynamic instrumentation remains a documented skip (requires macOS/device tooling that M10 does not assume; static IPA analysis is cross-platform).

### 3.4 Static analysis pack

- Image `pwnix-tools-mobile-static:local` (Alpine digest-pinned base): OpenJDK 17 JRE, pinned `jadx`, pinned `apktool`, pinned `androguard` (Python), `unzip`, `libplist` (`plistutil`), `openssl`, `binutils` (`strings`), LLVM `llvm-objdump` for Mach-O static inspection. Every binary/package version and SHA-256 is verified at build; unpinnable components are omitted with a documented skip.
- Manifests:
  - `apk_static` (pack `mobile`, class `mobile`, `network_mode:"offline"`, image above, roles `recon|analyst`, risk medium, `requires_approval:true`, approval class `mobile_static`, timeout ≤300 s, output cap 4 MiB, `uses_credentials:false`, `lab_only:false`, `lab_profile:""`, `sandbox_limits` bounded). Actions: `manifest`, `components`, `permissions`, `certificates`, `decompile`, `strings`.
  - `ipa_static` (same image/pack/class/roles/approval, offline). Actions: `plist`, `entitlements`, `urlschemes`, `frameworks`, `provisioning`, `strings`.
- Inputs: exactly one `input_artifact_id`; the artifact must have a matching `mobile_app_authorizations` row (engagement, platform, SHA-256, authorization note). No arbitrary host path. The APK/IPA is staged read-only as `/work/input/app.apk` or `/work/input/app.ipa` (0444, uid/gid 65532).
- Fixed argv per action; no arbitrary flags. `decompile` writes one bounded archive to `/work/out/jadx.tar.gz` through a wrapper action (`/opt/rt-mobile/apk_static.py --action decompile --input /work/input/app.apk --output-archive /work/out/jadx.tar.gz --max-bytes <n>`), collected through `CollectFiles` and parsed as a file index, never thousands of loose files; raw `jadx --output-dir` is not collected directly. `ipa_static` uses fixed wrapper actions only and never executes the IPA.
- Strict parsers produce normalized JSON: package/bundle ID, version, permissions, exported components, deep links, certificate fingerprints, ATS/network-security-config, embedded frameworks, provisioning metadata. Raw output is an untrusted artifact; token-like values are redacted.

### 3.5 Dynamic instrumentation pack

- Image `pwnix-tools-mobile-dynamic:local`: `adb` (android-tools), pinned `frida-tools`, pinned `objection`, pinned `drozer` only if a Python-3 compatible pinned release verifies (otherwise skip), `sqlite3`, `openssl`. No `frida-server` binary is bundled or pushed by M10.
- Curated Frida script catalog (embedded, SHA-256 pinned, ID-selected only; no agent-supplied script paths): `ssl_pinning_bypass`, `root_detection_bypass`, `emulator_detection_bypass`, `clipboard_monitor`, `shared_prefs_dump`, `keystore_probe`, `webview_inspect`, `intent_monitor`, `class_trace`. Each has ATT&CK Mobile IDs and a bounded output contract.
- Manifests: `adb_action`, `frida_action`, `objection_action`; `drozer_action` only if pinned; `mobsf_scan` is a documented skip (no deployed MobSF service in M10; no lab compose service).
  - `adb_action` actions: `devices`, `getprop`, `pm_list`, `ps`, `dumpsys_package`, `screencap`, `clipboard_get`, `logcat`, `netstat`, `find_app_data`, `ip_config`, `connectivity_check`, `pull_app_data`, `backup_app`, `input_deeplink`. Fixed argv only through the in-image wrapper `/opt/rt-mobile/run_mobile_tool.sh`, which reads preparer-validated env (`PWNIX_MOBILE_DEVICE_HOST`, `PWNIX_MOBILE_DEVICE_PORT`, `PWNIX_MOBILE_DEVICE_SERIAL`, `PWNIX_MOBILE_PACKAGE`, `PWNIX_MOBILE_SCRIPT_FILE`, `PWNIX_MOBILE_CONNECTIVITY_HOST`) and `exec`s fixed adb/frida/objection/drozer argv with no `eval`, no word-splitting and no agent-controlled shell text; only validated env values are inserted (quoted) into fixed argv positions. For adb actions the wrapper first runs `adb connect "$PWNIX_MOBILE_DEVICE_HOST:$PWNIX_MOBILE_DEVICE_PORT"` and verifies the assigned `$PWNIX_MOBILE_DEVICE_SERIAL` appears in `adb devices` before any shell/pull/backup action. `devices` verifies the assigned device endpoint is present and never lists/uses an unassigned device. `find_app_data` runs a bounded fixed `run-as <authorized package> find` inside the authorized app sandbox; `ip_config` runs fixed `ip addr`/`ip route`; `connectivity_check` runs bounded `ping -c 1 -W 2` only to a preparer-validated allowlisted assigned target host (never an agent-supplied host).
  - `frida_action`: `{device_id, package_id, script_id, duration_s ≤ 60}`.
  - `objection_action`: fixed action enum on the authorized package.
  - `drozer_action`: fixed module enum on the authorized package (skip if unavailable).
- Every dynamic call requires: an active `mobile_devices` row for the engagement, an authorized `mobile_app_authorizations` row for the package, the device endpoint in scope/allowlist, `mobile_dynamic` step-up approval, caps (`actions`, `hosts`), per-host rate caps and 429/backoff, cleanup of temporary device files, and redaction before persistence.
- Tool-produced secrets (`shared_prefs_dump`, `keystore_probe` token output, backup extraction of secrets) are written only to `/work/secret-out/...`, transported by `ToolRunResult.CredentialOutFiles` and sealed through `CredentialSink` into the U1 vault; they never appear in stdout, collected files, artifacts, parser output, events or logs.
- Collected app data goes through the M9 `stage_data` archive tool when an archive is requested; M10 adds no second archiver.

### 3.6 Mobile tool/data matrix

| Tool | Pack | Class/risk | Approval | Roles | Network | Image | Parser |
|---|---|---|---|---|---|---|---|
| `apk_static` | `mobile` | mobile / medium | `mobile_static` | recon, analyst | offline | `pwnix-tools-mobile-static:local` | `apk-static-json` |
| `ipa_static` | `mobile` | mobile / medium | `mobile_static` | recon, analyst | offline | `pwnix-tools-mobile-static:local` | `ipa-static-json` |
| `adb_action` | `mobile` | mobile / high | `mobile_dynamic` | exploit, verifier | gateway | `pwnix-tools-mobile-dynamic:local` | `adb-json` |
| `frida_action` | `mobile` | mobile / high | `mobile_dynamic` | exploit, verifier | gateway | `pwnix-tools-mobile-dynamic:local` | `frida-jsonl` |
| `objection_action` | `mobile` | mobile / high | `mobile_dynamic` | exploit, verifier | gateway | `pwnix-tools-mobile-dynamic:local` | `objection-text` |
| `drozer_action` | `mobile` | mobile / high | `mobile_dynamic` | exploit, verifier | gateway | `pwnix-tools-mobile-dynamic:local` | `drozer-json` |
| `mobsf_scan` (documented skip) | `mobile` | — | — | — | — | — | — |

Skipped entries have no manifest and a capability record; they are never placeholders. Every manifest carries complete policy metadata: `license`, `license_note`, `approval_class`, `action_classes` (every action key), `action_policy` per action as needed, `allowed_roles`, `timeout_max_s`, `max_output_bytes`, `sandbox_limits`, `attack_technique_ids`, `network_mode`, `uses_credentials:false` for all mobile manifests (device/app rows are IDs, not secrets; Frida scripts are embedded), `lab_only:false`, `lab_profile:""`.

### 3.7 Mobile safety rules (binding)

1. Analyze only APK/IPA artifacts provided by the operator with an authorization row; never a third party's app and never an unassigned device.
2. Never develop, deliver or repackage malicious APKs; no Play Store/App Store scraping; no real account credentials.
3. Dynamic actions only on an authorized assigned device row; no factory reset, device wipe, uninstall of apps, or deletion outside the authorized app sandbox and M10-created temporary files.
4. Clipboard/screenshot only on the assigned device, capped and redacted; no keylogging, audio/video, location, contacts, SMS or call-log collection.
5. iOS dynamic instrumentation is a documented skip; iOS static IPA analysis is cross-platform and remains available.
6. No macOS host assumption: even on a macOS operator host, all analysis runs in Docker/Linux containers.
7. No lab mode: no emulator lab profile, local device container, lab proxy or vulnerable-app catalogue exists in M10.

## 4. Workstream B — SaaS/Identity (assigned target only)

### 4.1 Target mode (single mode)

The only supported target mode is `assigned_sandbox`: the operator/partner explicitly supplies the sandbox SaaS tenant, endpoint(s) and vault credential for this engagement. There is no `lab` mode and no separate `production` mode; a production tenant is allowed only as an explicitly assigned target with the same strict controls (authorization note, assigned_by, exact-host allowlist, tenant match, read-only default, per-action step-up, rate caps, audit, cleanup/attestation). `internal/domain/platform.go` defines `TargetMode` with the single constant `TargetModeAssignedSandbox = "assigned_sandbox"`; `ParseTargetMode` rejects `lab`, `production` and any other value with `ErrUnsupportedTargetMode`. A target mode is stored per `platform_targets` row and never inferred from a URL.

### 4.2 Assigned-target contract (SaaS/Identity)

- Target config fields (`platform_targets`, platform `identity`): `provider_kind` (`entra|okta|google`), `tenant_id`, Graph/OIDC/Okta/Google base `endpoint`, `allowed_hosts_json` (exact hosts), `credential_ref`, `target_mode` (`assigned_sandbox`), `authorization_note`, `assigned_by`, `status`.
- Validation (`platformtarget.Validate` + `identitytarget.ValidateIdentityTarget`): exact-host allowlist, HTTPS only, no userinfo/query/fragment; `tenant_id` must equal the configured target tenant and must appear in the token claims; an arbitrary domain is rejected even if it resolves to an allowed IP; redirects are re-validated and confined to the allowlist; credential_ref must belong to the engagement (`vault.Service.Resolve` checks engagement ownership) and be of a suitable kind; one active target per `(engagement, platform)`.
- Credentials/API tokens/cookies are supplied at engagement setup, sealed through the existing U1 vault (`credential_ref` only), injected transiently as `CredentialFiles` (0400) or allowlisted env placeholders, and never appear in args, stored argv, events, logs, artifacts or prompts. Tool-produced tokens go through `CredentialOutFiles` → `CredentialSink` → vault.
- Actions: read-first (Graph/OAuth enumeration, user/app/service-principal listing, token introspection metadata) with no mutation; consent/device-code/token-abuse/PRT/OAuth-app mutation actions require `identity_cloud` step-up and operate only against the assigned target tenant with the supplied credentials. No real users, no email sending, no external SMTP.
- Rate limits: per-host token bucket via existing rate-limit settings plus per-run caps; HTTP 429 honored with bounded exponential backoff + jitter (default 5 attempts, 2s base, 30s max); all requests and denials audited; no password spraying.
- Evidence: every action produces a redacted artifact and a `secret_use` audit row when a credential is used; cleanup/attestation for any object created in the tenant (delete created app/role/consent object; record attestation or explicit non-destructive read attestation). Cleanup is idempotent and tested.
- Tests: unit/fake/`httptest` fixtures are in-process test doubles only (not a deployed lab). Env-gated live checks use `PWNIX_ASSIGNED_SAAS_ENDPOINT`, `PWNIX_ASSIGNED_SAAS_TENANT`, `PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF`, `PWNIX_ASSIGNED_SAAS_PROVIDER`; when absent print an explicit skip; when present and wrong/failing, fail (never skip).

### 4.3 Identity tools and ATT&CK mapping (verified v20 Enterprise IDs)

- Tools (pin-or-skip): our fixed-argv `identity_action` wrapper (`token_devicecode`, `token_client_credentials`, `graph_users`, `graph_apps`, `consent_grant`, `prt_issue`, `oauth_app_register`, `okta_authn`, `google_directory_users`), `roadtools_dump` (only if pinned and authority override verified), `azurehound_collect` (same), `aadinternals_action` and `graphrunner_action` (only if PowerShell modules are digest-pinnable; otherwise documented skip). `okta` and Google actions are covered by `identity_action`; no separate unpinned CLI. Package: `internal/identitytarget` (target validation) + `internal/identitytools` (internal-tool registry specs) + `cmd/rt-identity` (fixed-action wrapper) + `internal/toolexec/identityinputs.go` (preparer). There is no mock tenant server or lab compose profile.
- Per-ID mapping (Enterprise v20; verified at execution by `scripts/verify-attack-ids.sh`):

| ID | Technique | TacticID | TacticName | Status | Mechanism |
|---|---|---|---|---|---|
| T1078.004 | Cloud Accounts | TA0005 | Stealth | executable | `token_client_credentials`/`token_devicecode`/`okta_authn` authenticate against the assigned tenant |
| T1078.004 | Cloud Accounts | TA0003 | Persistence | executable | `token_client_credentials`/`token_devicecode`/`okta_authn` authenticate against the assigned tenant |
| T1078.004 | Cloud Accounts | TA0004 | Privilege Escalation | executable | `token_client_credentials`/`token_devicecode`/`okta_authn` authenticate against the assigned tenant |
| T1078.004 | Cloud Accounts | TA0001 | Initial Access | executable | `token_client_credentials`/`token_devicecode`/`okta_authn` authenticate against the assigned tenant |
| T1528 | Steal Application Access Token | TA0006 | Credential Access | executable | `token_devicecode` obtains an app token written only to `/work/secret-out/token` and sealed via `CredentialSink` |
| T1550.001 | Application Access Token | TA0008 | Lateral Movement | executable | `token_client_credentials`/`prt_issue`/`consent_grant` use the assigned token against the assigned tenant only |
| T1098.001 | Additional Cloud Credentials | TA0003 | Persistence | executable | `oauth_app_register` creates an app credential in the assigned tenant (step-up; cleanup/attestation) |
| T1098.001 | Additional Cloud Credentials | TA0004 | Privilege Escalation | executable | `oauth_app_register` creates an app credential in the assigned tenant (step-up; cleanup/attestation) |
| T1098.003 | Additional Cloud Roles | TA0003 | Persistence | executable | `consent_grant`/`oauth_app_register` adds an app permission/role in the assigned tenant (step-up; cleanup) |
| T1098.003 | Additional Cloud Roles | TA0004 | Privilege Escalation | executable | `consent_grant`/`oauth_app_register` adds an app permission/role in the assigned tenant (step-up; cleanup) |
| T1087.004 | Cloud Account | TA0007 | Discovery | executable | `graph_users`/`google_directory_users`/`okta_authn` enumerate the assigned tenant |
| T1526 | Cloud Service Discovery | TA0007 | Discovery | executable | `graph_apps`/Okta apps/Google directory listing of the assigned tenant |
| T1539 | Steal Web Session Cookie | TA0006 | Credential Access | mapped | token endpoint/cookie metadata inspection only; no cookie theft action |
| T1606.001 | Web Cookies | TA0006 | Credential Access | mapped | no cookie forging action |
| T1606.002 | SAML Tokens | TA0006 | Credential Access | mapped | no SAML token forging action |
| T1621 | Multi-Factor Authentication Request Generation | TA0006 | Credential Access | mapped | no MFA push generation; consent/device-code only |
| T1566.002 | Spearphishing Link | TA0001 | Initial Access | skipped | no email/SMTP or phishing link delivery action |
| T1556.006 | Multi-Factor Authentication | TA0112 | Defense Impairment | mapped | no MFA configuration modification; observation only |
| T1556.006 | Multi-Factor Authentication | TA0003 | Persistence | mapped | no MFA configuration modification; observation only |
| T1556.006 | Multi-Factor Authentication | TA0006 | Credential Access | mapped | no MFA configuration modification; observation only |
| T1556.009 | Conditional Access Policies | TA0112 | Defense Impairment | mapped | no conditional-access policy modification; observation only |
| T1556.009 | Conditional Access Policies | TA0003 | Persistence | mapped | no conditional-access policy modification; observation only |
| T1556.009 | Conditional Access Policies | TA0006 | Credential Access | mapped | no conditional-access policy modification; observation only |

Identity registry: **23 rows** from 14 unique IDs, expanded per `(ID,TacticID,Platform)` using Enterprise v20 tactic IDs/names (including Stealth TA0005 and Defense Impairment TA0112); test cross-checks every row's TacticID/TacticName against `Tactics(PlatformEnterprise)`.

## 5. Workstream C — Kubernetes/containers (assigned target only)

### 5.1 Target contract

- Single `assigned_sandbox` target mode; `platform_targets` row for platform `kubernetes` with `endpoint` (API server URL), `cluster_fingerprint` (pinned SHA-256 over API server URL + CA certificate + context/cluster name), `namespace_allowlist_json`, `label_allowlist_json`, `credential_ref` (kubeconfig or API endpoint + token/SA), `authorization_note`, `assigned_by`, `status`. There is no local cluster, k3s/kind/k3d/minikube compose service, lab profile or lab script.
- Credentials: kubeconfig or API token is supplied per engagement, sealed through the U1 vault, and injected only as a transient `CredentialFiles` entry (`/work/creds/kubeconfig`, 0400) or an allowlisted placeholder. It never enters args, stored argv, env dumps, events, logs, artifacts, prompts or reports. The API `k8s/bootstrap` reads only the operator-provisioned server config path `PWNIX_K8S_KUBECONFIG_PATH` (read-only deployment mount; empty disables bootstrap; no request path field) and seals it into the vault.
- Validation (`platformtarget.Validate` + `k8starget.ValidateKubernetesTarget` + `ValidateKubeconfig`): kubeconfig server URL must equal the configured target endpoint; cluster identity fingerprint must match the pinned value on every invocation; `exec` auth plugins and `file`/path credentials outside the embedded data and arbitrary `--server/--token/--kubeconfig` flags are rejected; namespace and label allowlists bound every action; production-tenant-like targets use the same tight allowlist and read-only default.
- Network: **Kubernetes assigned access uses the existing proxy/HTTPS seam (`network_mode:"proxy"`, rtguard/M11 Tor-capable HTTPS proxy), never raw TCP gateway/port 6443 and never direct egress.** `kubectl` and API clients honor `HTTPS_PROXY`/`HTTP_PROXY` injected by the sandbox runtime; the endpoint host must be in the exact allowlist and scope. M11 later enforces Tor-only/no-real-IP on this same proxy seam; M10 makes no direct-egress assumption.
- Actions: read-only default (`get_pods`, `get_secrets`, `get_resources`/`describe`, `auth_can_i`, `logs`). Writes (`apply_scenario`/`delete_resource` of allowlisted M10-created resources), `exec_pod`, privileged/escape scenario checks require `kubernetes_access` step-up approval. `port_forward` is intentionally absent (long-running/unbounded). No host cluster, no cloud Kubernetes credentials outside the assigned scope, no image push, no registry credentials.
- Rate caps per API host (requests/min, burst, max concurrent), 429 Retry-After honored with bounded backoff + jitter (default 5 attempts, 2s base, 30s max), audit events for every request, redacted evidence, cleanup of every created resource with idempotent cleanup + attestation. Sensitive read actions (`get_secrets`, `exec_pod` token/env output) route any secret value only to `/work/secret-out/...` → `CredentialSink`; base64 Kubernetes Secrets and service-account tokens are never persisted in artifacts/events/logs/parser output (sentinel tests).
- Scenario manifests (`internal/k8starget/manifests/*.yaml`, authored in-repo, MIT; Kubernetes Goat only as optional reference, not vendored): over-permissive RBAC, auto-mounted service-account token, API exposure, kubelet exposure (documented skip if not exposed by the assigned cluster), etcd exposure assessment (no local etcd service is deployed; assessed only if unauthenticated etcd is present on the assigned target; `etcd_unauth_exposure` skip when not observable), admission/PodSecurity bypass, secret exposure, privileged pod + hostPath escape to the assigned cluster node (never the host). Manifests are bounded, namespaced `rt-*`, labeled `rt.engagement=<id>`, and cleaned by the tool/cleanup path; scenario IDs are allowlisted, never agent-supplied YAML.
- Packaging: `internal/k8starget/{target.go,kubeconfig.go,scenarios.go,manifests/*.yaml}` owns target validation/fingerprint/scenarios; `internal/k8stools/{specs.go,executor.go}` registers internal helper specs; `internal/toolexec/k8sinputs.go` preparer; `cmd`-less tool image `pwnix-tools-k8s:local`; no local cluster script/compose.
- Per-ID mapping (Enterprise v20):

| ID | Technique | TacticID | TacticName | Status | Mechanism |
|---|---|---|---|---|---|
| T1613 | Container and Resource Discovery | TA0007 | Discovery | executable | `kubectl_action` allowlisted `get_pods`/`describe`/`auth_can_i` on the assigned cluster |
| T1526 | Cloud Service Discovery | TA0007 | Discovery | executable | `kubectl_action get_resources` allowlisted resource/API discovery on the assigned cluster (read-only; unconditional Recorder mapping to T1613,T1526; other read-only actions map T1613) |
| T1552.007 | Container API | TA0006 | Credential Access | executable | `kubectl_action get_secrets` reads allowlisted namespaces; values go only to `CredentialSink` (never artifacts) |
| T1609 | Container Administration Command | TA0002 | Execution | executable | `kubectl_action exec_pod` fixed command allowlist; token/env output goes only to `CredentialSink` |
| T1610 | Deploy Container | TA0002 | Execution | executable | `kubectl_action apply_scenario` applies allowlisted M10 scenario manifests (step-up; cleanup/attestation) |
| T1611 | Escape to Host | TA0004 | Privilege Escalation | executable | `kubectl_action apply_scenario privileged_escape` + fixed `exec_pod` confined to the assigned cluster node (step-up; cleanup; no host mounts) |
| T1068 | Exploitation for Privilege Escalation | TA0004 | Privilege Escalation | mapped | no real privilege-escalation exploit; scenario manifests only |
| T1612 | Build Image on Host | TA0005 | Stealth | skipped | no image build/push/registry credentials |

Kubernetes registry: **8 rows** (8 unique IDs, one row per `(ID,TacticID,Platform)`; Enterprise v20 names incl. Stealth TA0005).

## 6. Workstream D — Linux/macOS endpoint (assigned host only)

- There is no lab endpoint container/profile/script. The operator supplies an explicitly assigned Linux host as a `platform_targets` row with platform `endpoint`: `endpoint` (`ssh://host:port` or `host:port`), `allowed_hosts_json`, `host_key_fingerprint` (pinned SHA-256 SSH host key), `credential_ref` (SSH private key/password in the U1 vault), `authorization_note`, `assigned_by`, `status` active. The host must be in engagement scope and reachable only through the existing gateway/private plane (or M11 jump plane); no direct public egress; no host-mounted Docker socket and no host commands on the operator machine.
- Tools: `linux_enum` (fixed action set: `system_info`, `users`, `suid`, `capabilities`, `cron`, `services`, `network`, `linpeas`), `pspy_capture` (bounded 5..30 s), `lsof_enum` (bounded), all with `credential_ref` for the assigned SSH credential, fixed argv through the in-image wrapper `/opt/rt-endpoint/run_endpoint.sh`, output caps, strict parsers and redaction. The wrapper reads preparer-validated env (`PWNIX_ENDPOINT_HOST`, `PWNIX_ENDPOINT_PORT`, `PWNIX_ENDPOINT_USER`) and `exec`s fixed ssh/scp argv with no `eval`, no word-splitting and no agent-controlled shell text; only validated env values are inserted (quoted) into fixed argv positions; `linpeas` pipes the image's `/opt/rt-endpoint/linpeas.sh` into `ssh ... bash -s` via stdin (never a remote path/redirection); `pspy` uploads `/tmp/pspy64` via fixed scp, runs `timeout N /tmp/pspy64 -pf -i 1000`, then deletes it in a `finally` cleanup with attestation; `lsof` runs fixed `lsof -nP -i`. Image `pwnix-tools-endpoint:local` includes checksum-pinned linpeas, pspy, lsof, OpenSSH client, findutils and libcap. SSH uses pinned `known_hosts` from `host_key_fingerprint`, batch mode, no password prompt, no arbitrary command field; linpeas creates no remote file and records a no-file cleanup attestation.
- `macos_static` (offline artifact analysis of a provided Mach-O/plist/pkg: `macho_info`, `plist`, `codesign_metadata`, `strings`) is an operator-provided artifact workflow, reuses `pwnix-tools-mobile-static:local` (contains `llvm-objdump`, `plistutil`, `openssl`, `strings`), offline, medium risk, `requires_approval:true`, approval class `mobile_static` (documented as applying to mobile APK/IPA and macOS Mach-O/plist artifacts; no dynamic macOS action exists). Dynamic macOS actions are a documented limitation: no authorized macOS host lab is assumed, and M10 never assumes the operator's macOS host is a target or executes host tools. If an operator later assigns an authorized macOS host, it is a separate extension.
- Non-goals: kernel exploitation, real privilege-escalation exploits, host scanning of unassigned hosts, persistence beyond the assigned host's authorized scope, macOS dynamic execution.
- Per-ID mapping (Enterprise v20):

| ID | Technique | TacticID | TacticName | Status | Mechanism |
|---|---|---|---|---|---|
| T1082 | System Information Discovery | TA0007 | Discovery | executable | `linux_enum system_info` fixed SSH command on the assigned host |
| T1057 | Process Discovery | TA0007 | Discovery | executable | `linux_enum services` / `pspy_capture` fixed SSH command |
| T1083 | File and Directory Discovery | TA0007 | Discovery | executable | `linux_enum suid`/`capabilities`/`cron` bounded fixed SSH commands |
| T1049 | System Network Connections Discovery | TA0007 | Discovery | executable | `linux_enum network` (`ss -tulpn`) and `lsof_enum` on the assigned host |
| T1548.001 | Setuid and Setgid | TA0004 | Privilege Escalation | mapped | SUID enumeration is discovery, not privilege-escalation abuse |
| T1548.003 | Sudo and Sudo Caching | TA0004 | Privilege Escalation | mapped | sudo rule enumeration only; no sudo abuse action |
| T1053.003 | Cron | TA0002 | Execution | mapped | cron file inspection only; no cron persistence created |
| T1053.003 | Cron | TA0003 | Persistence | mapped | cron file inspection only; no cron persistence created |
| T1053.003 | Cron | TA0004 | Privilege Escalation | mapped | cron file inspection only; no cron persistence created |
| T1543.002 | Systemd Service | TA0003 | Persistence | mapped | service enumeration only; no service created/modified |
| T1543.002 | Systemd Service | TA0004 | Privilege Escalation | mapped | service enumeration only; no service created/modified |
| T1003.007 | Proc Filesystem | TA0006 | Credential Access | mapped | read-only enumeration of process metadata; no credential extraction |
| T1068 | Exploitation for Privilege Escalation | TA0004 | Privilege Escalation | excluded | no real privilege-escalation exploit |
| T1553.001 | Gatekeeper Bypass | TA0112 | Defense Impairment | mapped | macOS static codesign/quarantine metadata only; no bypass action |
| T1553.002 | Code Signing | TA0112 | Defense Impairment | mapped | macOS static signature inspection only |
| T1543.001 | Launch Agent | TA0003 | Persistence | mapped | macOS static plist inspection only; no persistence created |
| T1543.001 | Launch Agent | TA0004 | Privilege Escalation | mapped | macOS static plist inspection only; no persistence created |
| T1547.015 | Login Items | TA0003 | Persistence | mapped | macOS static plist inspection only |
| T1547.015 | Login Items | TA0004 | Privilege Escalation | mapped | macOS static plist inspection only |
| T1059.002 | AppleScript | TA0002 | Execution | mapped | macOS static strings/plist inspection only; no execution |

Endpoint registry: **20 rows** from 15 unique IDs, expanded per `(ID,TacticID,Platform)` using Enterprise v20 tactic IDs/names. `T1575` Native API is a Mobile-only technique (mapped in §3.2) and is deliberately **not** registered under the Enterprise endpoint platform.

## 7. Permanent non-goal — ICS/OT and IoT

ICS/OT (ATT&CK for ICS) and IoT are **permanently out of scope** for this harness. They are not planned, not implemented, and not deferred to a later milestone. ICS/OT requires a separate safety-critical design, a separate ATT&CK matrix and PLC/OT process safety; IoT is a different device class. Neither is the direction this harness targets. M10 adds no ICS/OT/IoT tool, image, profile, descriptor, manifest or ATT&CK mapping.

## 8. Workstream E — Measurement / ATT&CK coverage

### 8.1 Coverage model

`internal/attcoverage` (M9) is extended with a platform-aware coverage generator. Registry types live in `platform_m10.go`; coverage types live in `coverage.go`:

```go
type Platform string // enterprise | mobile

type TechniqueStatus string // executable | mapped | skipped | excluded
const (
    TechniqueExecutable TechniqueStatus = "executable"
    TechniqueMapped     TechniqueStatus = "mapped"
    TechniqueSkipped    TechniqueStatus = "skipped"
    TechniqueExcluded   TechniqueStatus = "excluded"
)

type CoverageStatus string // executable | mapped | skipped | excluded | unmapped
const (
    CoverageExecutable CoverageStatus = "executable"
    CoverageMapped     CoverageStatus = "mapped"
    CoverageSkipped    CoverageStatus = "skipped"
    CoverageExcluded   CoverageStatus = "excluded"
    CoverageUnmapped   CoverageStatus = "unmapped"
)
func CoverageStatusOf(s TechniqueStatus) CoverageStatus // identity for the four non-unmapped statuses

type PlatformSkip struct {
    Name       string
    Kind       string
    Reason     string
    PlanOrigin string
    Platform   Platform
    TechniqueID string
}

type MatrixTactic struct {
    ID       string
    Name     string
    Platform Platform
}

type PlatformTechnique struct {
    ID         string
    Name       string
    TacticID   string
    TacticName string
    Platform   Platform
    Workstream string
    Status     TechniqueStatus
    Mechanism  string
    Note       string
}

func Tactics(p Platform) []MatrixTactic // Enterprise 15 (v20, incl Stealth TA0005, Defense Impairment TA0112); Mobile 12 (v20)
func RegisterPlatformTechniques(rows ...PlatformTechnique)
func PlatformTechniques() []PlatformTechnique // sorted by platform, tactic, ID; deduplicated by (ID,TacticID,Platform)
func TechniquesForPlatform(p Platform) []PlatformTechnique // filtered + sorted; used by Task 6/17 docs contracts
func ValidatePlatformTechnique(t PlatformTechnique) error
func RegisterPlatformSkip(skip PlatformSkip) error
func PlatformSkips() []PlatformSkip      // M10 platform capability skips, sorted
func AllDocumentedSkips() []PlatformSkip // M9 DocumentedSkips mapped to PlatformSkip + PlatformSkips; single feed for docs/coverage
```

Coverage types:

```go
type CoverageRef struct {
    TechniqueID string
    SourceKind  string // manifest | playbook | kb_ttp | action_catalog | platform_registry
    SourceName  string
    Executable  bool
    Verified    bool
}

type TechniqueCoverage struct {
    TechniqueID, Name, TacticID, TacticName string
    Platform                               Platform
    Status                                 CoverageStatus
    Refs                                   []CoverageRef
}

type TacticCoverage struct {
    TacticID, TacticName string
    TotalTechniques      int
    Executable, Mapped, Skipped, Excluded, Unmapped int
    ExecutablePct, MappedPct, SkippedPct           float64
}

type TacticSnapshot struct {
    ID, Name   string
    Techniques []string
}

type MatrixSnapshot struct {
    Tactics []TacticSnapshot
}

type AttackSnapshot struct {
    Version   string
    FetchedAt string
    Matrices  map[string]MatrixSnapshot
}

type CoverageInput struct {
    Matrix        Platform
    AttackVersion string
    GeneratedAt   time.Time
    Techniques    []PlatformTechnique
    Refs          []CoverageRef
    Skips         []PlatformSkip
    Snapshot      AttackSnapshot
}

type CoverageReport struct {
    Matrix        Platform
    AttackVersion string
    GeneratedAt   time.Time
    Tactics       []TacticCoverage
    Techniques    []TechniqueCoverage
    Sources       []string
    Skips         []PlatformSkip
}

var (
    ErrAttackSnapshotMissing = errors.New("attcoverage: attack snapshot missing")
    ErrUnknownTechnique      = errors.New("attcoverage: unknown technique")
)

func BuildCoverage(in CoverageInput) (CoverageReport, error)
func (r CoverageReport) NavigatorDocument() (*report.Document, error)
func (r CoverageReport) NavigatorLayer() ([]byte, error) // calls report.BuildAttackNavigatorLayer once
```

Rules:
- `TotalTechniques` comes from a pinned ATT&CK snapshot generated from attack.mitre.org at execution; no hand-maintained denominator. `TacticSnapshot.Techniques` contains every `T####` and `T####.###` ID listed for that tactic in the matrix (the authoritative 145-row Mobile basis; top-level counts are cross-check only). If the snapshot is missing, `BuildCoverage` fails with `ErrAttackSnapshotMissing` (API code `attack_snapshot_missing`) instead of inventing percentages; registry/ref IDs absent from the snapshot return `ErrUnknownTechnique`.
- `Executable` requires a verified callable tool (manifest image present/verified or internal tool registered) whose ATT&CK ID matches; a skipped image never counts as executable.
- `Mapped` is a reference without an executable action. `Skipped` comes only from capability skip records (`AllDocumentedSkips()`/`CoverageInput.Skips`). `Excluded` comes from the platform registry's `excluded` rows. `Unmapped` is the honest remainder.
- Percentages are per tactic and per matrix; Enterprise and Mobile are never mixed.
- Sources: tool manifests (`attack_technique_ids`), playbook specs (`techniques[]`), KB TTPs (`kb_ttps`), action catalogs (M7 descriptor metadata and manifest `action_classes`), platform registry, capability skips.

### 8.2 Navigator layer

`internal/attcoverage/navigator.go` converts `CoverageReport` into a `report.Document` and calls the existing U4 `report.BuildAttackNavigatorLayer`. It does not implement a second layer builder. One layer is produced per matrix/platform. Score/color convention: executable 100 green, mapped 50 yellow, skipped 10 gray, excluded 0 red, unmapped absent. Comments carry status, mechanism, source names and skip reason.

### 8.3 ATT&CK version/ID verification gate

`scripts/verify-attack-ids.sh` runs inside `gotool` (network allowed on the control network) and fetches `https://attack.mitre.org/matrices/enterprise/` and `https://attack.mitre.org/matrices/mobile/`. It extracts `TA####` and `T####(.###)?` IDs, compares them with `internal/attcoverage/testdata/attack_v20.json` and the registry, and exits:
- `0` on exact match,
- `1` on mismatch/unknown/invented ID,
- `2` with an explicit `SKIP: network unavailable` when the fetch fails.

`--write` regenerates the snapshot. A skip is never reported as a pass. The Enterprise matrix at v20 has 15 tactics including **Stealth (TA0005)** and **Defense Impairment (TA0112)**; the Mobile matrix has the 12 tactics in §3.2.

### 8.4 API/UI

- Internal tool `attack_coverage_report` in package `internal/coveragetools` (local, no network, low risk, roles analyst/verifier): `{matrix, format: json|markdown|navigator}` → bounded report output (≤64 KiB) + summary (no artifact-store dependency); policy metadata non-empty; registered through `coveragetools.Register() error` from `platformtools.RegisterAll`.
- M9 routes are preserved: `GET/POST /api/v1/attack-coverage/*` remain owned by M9's `internal/api/attack_coverage.go`. M10 **modifies** that M9 file and its test (not Create) to add `GET /api/v1/attack-coverage/platform?matrix=enterprise|mobile` (platform coverage JSON) and `GET /api/v1/attack-coverage/platform/navigator?matrix=enterprise|mobile` (layer JSON with `Content-Disposition: attachment`); operator-authenticated.
- UI extends the M9 `Attack Coverage` page with a platform coverage panel (matrix selector, per-tactic table, status filters, source list, download layer). EN/VI key parity, static export, node test and browser verification.
- `docs/guides/attack-coverage-platforms.md` is checked against `PlatformTechniques()`/`Tactics()` by a docs contract test using set equality over `(ID, TacticID, Platform)` and tactic IDs. In Task 17, `docs/guides/attack-coverage.md` (M9) is modified using the exact current M9 text recorded by Task 1: preserve the exact M9 `m365_collection` skip line/reason and every other M9 skip line so M9's docs contract stays green, append an M10 supersede cross-link beside the skip line and after the non-goal section, and replace the M9 future-candidate non-goal lines with a cross-link to the M10 guide while preserving M9's exact permanent ICS/OT/IoT non-goal line.

### 8.5 Assigned-sandbox effectiveness evaluation

The measurement workstream proves red-team effectiveness on the assigned target, not just coverage counts:

- `internal/platformeval` reuses the U5 `BenchmarkRunner`/`BenchmarkRequest`/`BenchmarkResult`/`BenchmarkMetrics` conventions (as M8 `recon_eval.go` does; `Runner` embeds `*research.BenchmarkRunner`, `PlatformEvalMetrics` embeds `research.BenchmarkMetrics` and adds platform fields; no parallel benchmark framework) with:
```go
type PlatformEvalRequest struct {
    EngagementID string
    Platform     string // identity | kubernetes
    Fixture      string
    MaxRunMS     int
}
type PlatformEvalMetrics struct {
    research.BenchmarkMetrics // shared status/skip/tokens/scope/secret conventions
    FindingsBySeverity  map[string]int // info..critical
    TechniquesExercised int
    TechniquesCovered   int
    POCsAttempted       int
    POCsVerified        int
    POCSuccessPct       float64
    CleanupVerified     bool
    DetectionRate       *float64 // nil with reason when no telemetry
    CostUSD             *float64 // nil unless a provider price ledger exists
}
type PlatformEvalResult struct {
    Metrics           PlatformEvalMetrics
    Gated             bool
    Status            string // pass | fail | skip | blocked
    SkipReason        string
    OperatorDeviation string
    ReportPath        string
}
type EvalServices interface {
    RunIdentity(ctx context.Context, req PlatformEvalRequest) ([]domain.ToolInvocation, error)
    RunKubernetes(ctx context.Context, req PlatformEvalRequest) ([]domain.ToolInvocation, error)
}
```
- Metrics per engagement: findings by severity, ATT&CK technique coverage (executable techniques actually exercised), false positives, time-to-find (ms), PoC/verification success percentage, scope violations (must be 0), secret leaks (must be 0), cleanup verified (bool), detection rate when telemetry is provided (0..1 or `null` with reason), tokens used from `usage_records` via `store.Store.SumUsageTokensByRun(ctx, runID)` summed over the distinct `RunID`s of returned invocations (never invoker-supplied; fixture mode with no invocations records 0), and `cost_usd:null` unless a provider price ledger exists.
- Execution: `cmd/platform-eval` (Docker-only `scripts/platform-eval.sh` wrapper) requires `--engagement`, `--platform identity|kubernetes`, `--mode fixture|assigned`, optional `--fixture <expected.json>` and `--output <path>`. It resolves the engagement's active `platform_targets` row via `platformtarget.Service.RequireActive` (never synthesizes a fake target; missing row fails). Fixture mode runs deterministic in-process fixture services against an explicit expected JSON (no network/lab) and always runs. Assigned live mode is env-gated (`PWNIX_ASSIGNED_SAAS_ENDPOINT`/`PWNIX_ASSIGNED_SAAS_TENANT`/`PWNIX_ASSIGNED_SAAS_CREDENTIAL_REF`/`PWNIX_ASSIGNED_SAAS_PROVIDER` or `PWNIX_ASSIGNED_K8S_ENDPOINT`/`PWNIX_ASSIGNED_K8S_CREDENTIAL_REF`); env values must match the target row; missing env prints an explicit skip; a failed run is a fail, never a skip.
- No fabricated metrics: fixture expectations are explicit JSON; live results come from stored evidence, `usage_records` and verification records. The dated acceptance report records exact commands, metrics, target mode (`assigned_sandbox`) and skips.

## 9. Architecture and contracts

### 9.1 Shared extension points

- **Input preparation registry:** `internal/toolexec/inputprep.go` adds `InputPrepDeps`, `PrepareRequest`, `PrepareResult`, `PreparedTarget`, `InputPreparer`, `RegisterInputPreparer`, `PrepareToolInput`; the executor injects `InputPrepDeps` (Artifacts, Store, Vault/CredentialResolver, PlatformTargets, MobileAuth, Now) and calls `PrepareToolInput` **before** policy evaluation, scope/gateway target resolution, approval hash computation and approval creation/preview. A target-mode/authorization/tenant/fingerprint/device-app mismatch fails before any approval record is created (negative test). Prepared fields (target endpoint, tenant/cluster fingerprint, device/app authorization IDs, Frida script ID/hash, prepared targets, credential_ref IDs, non-secret env keys, collect files, cleanup plan) are included in the canonical approval payload and approval hash; secret bytes never are. `PrepareResult.Env` is merged into `sandbox.ToolRunSpec.Env` (`Env: nil` at HEAD) with conflict rules against runtime/credential env; `PrepareResult.CollectFiles` is merged with existing collect files (duplicates fail closed); `ReadOnlyFiles`/`CredentialFiles` conflicts with `stageDataInputs`/`stageCredentialFiles` fail closed on duplicate paths. No platform-specific edits to `executor.go` after Task 1/Task 2.
- **Credential sink:** `internal/toolexec/credential_sink.go` adds `CredentialSink` and `SealCredentialInput`; `sandbox.ToolRunSpec` adds `CredentialOutFiles []string` (absolute `/work/secret-out/...`, ≤4 files, ≤64 KiB each, total ≤128 KiB); `sandbox.ToolRunResult` adds `CredentialOutFiles []SecretOutFile` where `SecretOutFile{Path string; Data []byte}` (separate bounded transport, never merged into `CollectedFiles`, never parsed by `ParseToolOutputFiles`, never stored as artifacts). `sandbox.Manager.RunTool` reads only those bounded files after exit, removes them and force-removes the container; the executor seals each through the sink, zeroes the byte buffers, and returns only credential IDs in `ExecuteResult.CredentialRefs`. A sink error fails the invocation; oversized/extra/outside-prefix paths fail closed. `PrepareResult.CredentialOutFiles` is merged with manifest/executor-declared secret outputs (Task 2 owns this block and `sandbox/manager.go` changes; Task 5/8/10 consume it).
- **Policy extension:** `internal/policy/policy_m10.go` adds packs `mobile`, `identity`, `kubernetes`, `endpoint`, `coverage`; classes `mobile`, `identity`, `kubernetes`, `endpoint`; approval classes `mobile_static`, `mobile_dynamic`, `identity_cloud`, `kubernetes_access`, `endpoint_access`. All except `mobile_static` are dangerous/step-up. `internal/policy/policy.go` legacy sets are appended once in Task 1, and `domain.DefaultStepUpClasses()` (U1/M9 `internal/domain/security.go`) is extended additively with `identity_cloud`, `kubernetes_access`, `endpoint_access`, `mobile_dynamic`; Task 1 verifies `policy.EvaluateV2` and tests legacy + v2 dangerous/step-up behavior. No lab profile additions are made (`internal/domain/m7.go` and `validLabProfiles` are not changed by M10).
- **Target-mode extension:** `internal/domain/platform.go` adds `TargetMode` with the single `assigned_sandbox` value and validation (`ParseTargetMode` rejects `lab`/`production`/other; `ErrUnsupportedTargetMode`). `platform_targets` rows bind an engagement to an identity, Kubernetes or endpoint target with mode, endpoint, allowlists, tenant, cluster/host fingerprint, namespace/label allowlist, `credential_ref`, `assigned_by` and `authorization_note`; `platformtarget.Service`/`Validate` enforce them; production targets are allowed only through explicit assignment with the same strict controls; lab mode does not exist. Mobile uses `mobile_devices` + `mobile_app_authorizations`.
- **Internal tools:** `internal/platformtools.RegisterAll()` calls `mobiletools.Register()`, `identitytools.Register()`, `k8stools.Register()`, `endpointtools.Register()`, `coveragetools.Register()` (each `Register() error`). Each tool package owns its `internal_tool` specs (`InternalToolSpec` fields: Name, Description, Roles, Schema, PolicyMeta, Validate, Sanitize, ApprovalHash, Execute) and calls `engine.RegisterInternalTool`; `platformtools` imports `engine` and the tool packages; `engine` never imports `platformtools` or any M10 tool package (no import cycle). `cmd/pwnixw` and `cmd/pwnixd` call `platformtools.RegisterAll()` once after engine initialization. Registration is idempotent and duplicate names fail closed. No new tool is added to `internal/engine/kbtools.go`.
- **Recorder mapping extension:** `internal/attack/m10_hooks.go` (Task 1) defines `M10StepMapping{Tool, Action, ScriptID, Scenario string; TechniqueIDs []string}` (exact `(tool,action,script,scenario)` key with empty-scenario default fallback; duplicate keys fail closed; idempotent per platform registration), `RegisterM10StepMapping(m M10StepMapping) error`, `M10StepTechniques(tool, action, scriptID, scenario string) []string`, and `M10Hooks(rec Recorder) toolexec.AttackStepHook`; `AttackStepInput` includes `Scenario` (e.g. K8s `privileged_escape`) and `Action` is extracted from args `action` or, for `drozer_action`, from args `module`; `M10Hooks` calls only the verified U2 `Recorder.RecordStep` once per successful invocation. Task 1's executor post-run hook calls the configured `AttackStepHook` once on successful runs. Platform files `internal/attack/m10_mobile.go` (Task 6), `internal/attack/m10_identity.go` (Task 8), `internal/attack/m10_k8s.go` (Task 10), `internal/attack/m10_endpoint.go` (Task 11) register their mappings from `init()`; Task 1's gate verifies the U2 `attack.Recorder.RecordStep` signature and adapts the single `M10Hooks` adapter at the boundary. No second recorder; no later task edits `m10_hooks.go`.
- **Planner inventory:** M8's dynamic inventory is the only source. M10 adds no hardcoded prompt names.
- **Approvals:** the U1 `approval.Service` request/decide/consume flow and `policy.CanonicalApprovalHash` are reused. M10 adds no table, route or hash function. The approval preview includes tool, exact argv, assigned target endpoint, matched scope rule, image digest, script ID/hash, device/app authorization IDs, credential refs (IDs only), blast radius and cleanup plan. No lab-profile fields are used in previews.
- **Artifacts/redaction:** all tool output is untrusted; raw output is an artifact with SHA-256; `vault.Redactor` and `intel.RedactSecrets` run before persistence. No secret in args, argv, events, audit, logs, prompts, reports or KB content.

### 9.2 Data model and migration

One migration placeholder is planned: `000NN_m10_platform.sql` with `platform_targets`, `mobile_devices` and `mobile_app_authorizations` (exact Up/Down SQL in the plan Task 2). At execution it is renumbered after **all** applied migrations; at planning HEAD `38699e1` the applied set is `00001`–`00012_v2_sessions.sql` (20 embedded manifests). Applied migrations are never modified. Every other M10 capability reuses existing tables (`engagements`, `assets`, `sessions`, `session_actions`, `credentials`, `loot_items`, `approvals`, `artifacts`, `tool_invocations`, `events`, `kb_*`, `report_runs`, `lab_*`, `intel_*`).

`platform_targets` stores identity/Kubernetes/endpoint target configuration (mode `assigned_sandbox`, endpoint, allowlists, tenant, cluster fingerprint/host-key fingerprint, namespace/label allowlists, `credential_ref`, `assigned_by`, `authorization_note`); secrets themselves stay in `credentials`. `mobile_devices`/`mobile_app_authorizations` are the mobile safety gate for assigned devices and operator-provided app artifacts. If execution finds that these rows can be replaced by existing `assets`/`artifacts` without losing authorization binding, the migration may be documented as not required, but the default design keeps explicit authorization rows.

## 10. Safety, secrets and network gating

- **Assigned-target gates:** every M10 platform manifest requires an active `platform_targets` row (identity/Kubernetes/endpoint) or `mobile_devices`+`mobile_app_authorizations` row (mobile). There is no `lab` target mode and no `production` mode shortcut. The target endpoint must match the exact allowlist; tenant ID must match token claims; cluster fingerprint / SSH host-key fingerprint / mobile device endpoint must be pinned; credential_ref must be owned by the engagement; step-up approval is mandatory for dangerous classes; rate caps/429 backoff/audit/cleanup/attestation apply. A mode/authorization mismatch is denied even with an approval.
- **No unassigned real infrastructure:** only the explicitly assigned partner-provided sandbox tenant/cluster/host/device and operator-provided app artifacts are used. There is no real mobile device or app store, no unassigned identity tenant/account/email, no unassigned Kubernetes cluster or cloud credentials, and no ICS/OT/IoT asset. No lab target mode, lab profile, mock tenant, local cluster, emulator lab, lab compose profile or lab deployment script exists in M10.
- **Network / M11 dependency:** no direct egress assumption. Identity and Kubernetes tools use existing `proxy` mode (rtguard; M11 later swaps the proxy dial path to Tor-only with no real-IP leak) — K8s never uses `gateway`/raw 6443. Mobile ADB/Frida and endpoint SSH use the existing `gateway`/rtnet private plane (or M11 approved jump/private plane) with explicit scope/port allowlist; M11's Tor-only profile is incompatible with raw TCP/gateway and must route such assigned private targets through its documented jump/private plane or fail closed (`private_target_requires_jump`). M10 adds no direct-dial path, no host network, and no `gateway` assumption for identity/K8s.
- **Approvals:** high/critical platform actions are step-up, single-use and hash-bound; mobile static is medium but still `requires_approval:true`; identity, dynamic mobile, K8s and endpoint actions are dangerous classes. Mutating identity/K8s actions require step-up even in an assigned sandbox. Approval hash/preview includes prepared target/authorization fields; invalid target/auth mismatch creates no approval.
- **Secrets:** tokens, kubeconfigs, SSH credentials and app secrets live only in the U1 vault; tools receive `credential_ref` → transient `CredentialFiles` (0400) or env placeholders; tool-produced secrets go through `CredentialOutFiles` → `CredentialSink` → vault; K8s Secrets/service-account tokens and mobile token extraction are sealed, never persisted in artifacts/events. Redaction and audit are mandatory.
- **Scope:** target hosts/IPs/ports must be in engagement scope and exact allowlist; identity endpoints validated against the configured exact-host allowlist with redirect re-validation; mobile static analysis is gated by app authorization rather than network scope; kubeconfig server URLs, cluster fingerprints, SSH host keys and adb device endpoints are validated against configured assigned values.
- **No destructive mobile actions:** no device wipe, factory reset, uninstall of apps, or deletion outside authorized app sandboxes and M10 temporary files. K8s escape scenarios are confined to the assigned cluster node and cleaned up with attestation; no host filesystem access and no host mounts.
- **Rate caps and cleanup:** identity/K8s per-host token bucket + per-run caps + bounded 429 backoff (default 5 attempts, 2s base, 30s max) + audit; cleanup is idempotent with attestation for every created object/resource/upload (Frida/ADB temp files, K8s manifests/Jobs, identity app/role/consent objects, SSH pspy upload).

## 11. Non-goals

- **ICS/OT (ATT&CK for ICS) and IoT**: permanently out of scope; no tooling, lab, profile, manifest or ATT&CK mapping is planned or implemented.
- **Lab target mode and lab infrastructure**: no `lab` target mode, no lab compose profile/service, no mock tenant server, no local cluster, no emulator lab, no vulnerable-app catalogue, no lab proxy/DNS/mail sink/mock EDR/package registry or lab deployment script. Everything runs only against assigned targets.
- Unauthorized real mobile devices or app stores (only an explicitly assigned device over its configured ADB/Frida endpoint is allowed), malicious APK development/delivery, repackaging third-party apps, real account credentials.
- iOS dynamic instrumentation, jailbreaking, keychain dumping; macOS dynamic endpoint work by default.
- Unassigned real Microsoft 365/Entra ID, Okta or Google tenants/accounts/emails; unassigned production targets. Assigned partner sandbox targets are in scope only through the controls in §4/§5.
- Real Kubernetes clusters or cloud Kubernetes credentials outside the assigned target; image registries/builds; host-level container escape.
- Real Windows/AD or cloud targets outside the assigned target; real malware; real zero-days.
- Keyboard logging, audio/video/location/contacts/SMS/call-log collection on mobile.
- Host Go/Node/npm/red-team binaries; all commands remain Docker-only.

## 12. Testing and acceptance

- Contract gate at execution: every PLANNED dependency is verified at the final post-M9 HEAD before use; missing contracts fail clearly, never fall back to assumed symbols.
- Unit/fixture tests for every manifest schema, fixed-argv builder (injection corpus: leading dash, newline/NUL/control, shell metacharacters, path traversal, oversize arrays/strings, unknown fields), parser (malformed/oversize/control/secret redaction) and authorization gate.
- Fake-backend tests are in-process test doubles only (not a deployed lab): fake adb/device endpoint, fake SSH server/executable, `httptest` identity IdP, fake Kubernetes API for builder/preparer tests, fake sandbox for credential sink. Guarded live tests run against assigned targets only: `PWNIX_ASSIGNED_SAAS_*`, `PWNIX_ASSIGNED_K8S_*`, `PWNIX_ASSIGNED_MOBILE_*`, `PWNIX_ASSIGNED_ENDPOINT_*`; unavailable env prints explicit skips. There are no `lab` profile or lab target-mode tests.
- Target-mode tests: `assigned_sandbox` fixtures always run (in-process); assigned live integration is env-gated and prints an explicit skip when absent; when env is present, a failure is a failure, never a skip. `ParseTargetMode` rejects `lab`, `production` and unknown modes. Security negatives cover wrong tenant, wrong cluster fingerprint, wrong SSH host key, out-of-scope endpoint, token leak, approval hash mismatch, cross-engagement isolation, and target-row/device/app authorization mismatch creating no approval.
- Security tests: no token/key/kubeconfig/SSH secret in any persisted surface; no unassigned real IdP host reachable; no host filesystem mount; no unassigned real cluster/device/tenant; approval replay/double-consume/expiry/tamper rejected; scope mismatch denied; required target authorization enforced; destructive mobile actions absent; K8s secrets/tokens sealed via CredentialSink.
- Coverage honesty tests: mapped is not covered; skipped is not executable; unknown ATT&CK ID fails; missing snapshot fails; Navigator layer is valid and generated by the U4 builder; docs matrix set equality; `PlatformSkips`/`AllDocumentedSkips` feed both docs and coverage.
- Browser verification: Task 13 and Task 15 each add a browser spec (`web/tests/browser/m10-attack-coverage.spec.mjs`, `web/tests/browser/m10-platform-settings.spec.mjs`) run through the Task 1-verified browser harness with an exact Docker-only command; Task 17 runs both specs in the final gate; truthful skip recording when browser binaries/network are unavailable; screenshots only under `.superpowers/validation/` (never staged).
- Docker-only verification: `docker compose run --rm gotool go test ./... -count=1`, `go vet ./...`, `gofmt`, `go build`, race scope, `docker compose run --rm web npm test`, `npm run build` with config restore, browser specs, U6 pin verification, M8 CI script.

## 13. Risks

- Assigned mobile device may be unavailable or lacks a running Frida server. Mitigation: static analysis of operator-provided artifacts always available; fake unit tests always run; dynamic env-gated live runs skip truthfully or fail on mismatch; no fake dynamic result.
- iOS dynamic is impossible without macOS/device. Mitigation: static IPA only; explicit skip.
- Unpinnable mobile/SaaS/K8s/endpoint tooling (drozer, MobSF, roadtools, AzureHound, AADInternals, GraphRunner, Peirates, CDK). Mitigation: verify-pin-or-documented-skip per tool/image; no placeholder manifests; MobSF is a documented skip (no deployed service).
- Container escape scenario could be misunderstood. Mitigation: confined to the assigned cluster node via allowlisted scenario and `exec_pod`, step-up approval, cleanup/attestation, no host mounts; documented clearly.
- Assigned target availability/credentials absent during acceptance. Mitigation: deterministic in-process fixtures always run; live assigned checks are env-gated and record an explicit skip, never a fake pass; a present-but-wrong target fails.
- Assigned-sandbox credential or scope mistake (wrong tenant/cluster, token leak). Mitigation: `platform_targets` validation, vault-only `credential_ref`, tenant-ID match and cluster/host fingerprint pinning, exact host allowlist, read-only default, step-up for mutations, rate caps, negative tests and cross-engagement isolation tests.
- ATT&CK version drift (v20 → later). Mitigation: snapshot + verification script; unknown IDs fail; never silently retain.
- Post-M9 contract drift. Mitigation: Task 1 mandatory re-verification and adaptation at the boundary.
- M11 Tor-only egress change. Mitigation: identity/K8s use the proxy seam only; raw-TCP mobile/endpoint use the assigned private/jump plane contract; M11 verifies the final M10 contract in its Task 1 and reconciles via jump/private plane or fails closed.

## 14. Exit criteria

1. Mobile workstream complete first: authorized APK/IPA static analysis; dynamic instrumentation against an assigned target device when an authorized device/Frida server is supplied (documented skip/fail otherwise); ATT&CK Mobile matrix mapping with honest expanded rows/statuses; approvals/redaction/CredentialSink/cleanup; tests and docs.
2. Identity workstream complete against an explicitly assigned target tenant: target configuration with exact-host allowlist and tenant match, credentials sealed in vault, tokens via `CredentialSink`, read-only default and step-up mutations, rate caps/429 backoff/audit, cleanup/attestation, no unassigned tenant contact, tests.
3. Kubernetes workstream complete against an explicitly assigned cluster: endpoint/kubeconfig sealed in vault with pinned cluster fingerprint and namespace/label allowlist, proxy/HTTPS (no gateway/raw 6443), read-only default with step-up writes, RBAC/SA/API/etcd/admission/secrets/escape scenarios confined to the assigned cluster, secret outputs via CredentialSink, cleanup attestation, no unassigned cluster/cloud credentials.
4. Linux endpoint tools complete against an assigned host with pinned SSH host key and vault credential; macOS static-only limitation documented; no host tool execution; no Linux/endpoint lab container.
5. No lab target mode or deployed lab/mock infrastructure exists: no lab profile/compose service/mock tenant/local cluster/emulator lab/app catalogue; every run targets the assigned endpoint/device/tenant/cluster/host.
6. ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping exists, and none is planned or deferred.
7. Coverage generator produces per-tactic/per-platform executable/mapped/skipped/excluded/unmapped percentages and a U4-builder Navigator layer; the ATT&CK v20 verification gate passes or records an explicit network skip; Enterprise 15 tactics (incl Stealth TA0005 and Defense Impairment TA0112) and Mobile 12 tactics are never mixed; `PlatformSkips`/`AllDocumentedSkips` feed docs/coverage.
8. Assigned-sandbox effectiveness evaluation records findings by severity, technique coverage, false positives, time-to-find, PoC/verification success, scope violations=0, secret leaks=0, cleanup verified and detection rate when telemetry exists; fixtures always run, live runs skip truthfully when env/credentials are absent, target rows resolve from the engagement.
9. All M10 tools appear in the M8 dynamic planner inventory and `/api/v1/tools` with non-empty metadata; EN/VI parity, static export build and browser specs green or truthfully skipped.
10. Full Docker verification green; no unassigned tenant/cluster/device/store contact; no secret leakage; no fake success; no lab target mode.
