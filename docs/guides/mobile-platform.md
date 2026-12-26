# Pwnix M10 — Mobile Platform Guide

## Safety model and non-goals
- Only operator-assigned mobile devices and operator-provided app artifacts are in scope (assigned_sandbox device/app authorization rows).
- M10 has no lab target mode and no deployed lab infrastructure; every execution targets an explicitly assigned target.
- **No lab target mode**; no emulator-based lab, mock device, vulnerable-app catalogue or MobSF compose service exists.
- iOS dynamic instrumentation is excluded; static IPA analysis only.
- No real phishing, real exploitation, malware delivery, SIM swap, lockscreen bypass or drive-by compromise actions exist.
- Frida scripts are embedded and license-audited in-repo; no agent-supplied script path or third-party script is loaded.

## Assigned device and app workflow
1. Operator authorizes the device endpoint (`mobile.AuthorizationService.AuthorizeDevice`, host:port, adb_serial/device_udid, authorized_by/note) and activates it through the canonical V4 mobile_devices lifecycle (authorized -> active -> offline/revoked).
2. Operator validates an untrusted app artifact (`app_artifacts` validated lifecycle) and authorizes it (`AuthorizeApp`), binding SHA-256, platform and package/bundle id on the canonical mobile_app_authorizations table.
3. Static `apk_static` / `ipa_static` run offline against `/work/input/app.apk|ipa` after `RequireAuthorizedApp` verification; dynamic `adb_action`/`frida_action`/`objection_action` run over the gateway to the active assigned device endpoint with `PreparedTargets` and scope enforcement.
4. Extracted tool secrets use the bounded `/work/secret-out/` transport and `CredentialSink`; they never enter stdout, artifacts, events, logs or the database plaintext.

## Mobile ATT&CK tactics (12, ATT&CK Mobile v20)
- `TA0027` — Initial Access
- `TA0041` — Execution
- `TA0028` — Persistence
- `TA0029` — Privilege Escalation
- `TA0030` — Defense Evasion
- `TA0031` — Credential Access
- `TA0032` — Discovery
- `TA0033` — Lateral Movement
- `TA0035` — Collection
- `TA0037` — Command and Control
- `TA0036` — Exfiltration
- `TA0034` — Impact

## Mobile ATT&CK coverage matrix (145 rows, one per `(ID,TacticID,Platform)`)

| ID | Technique | Tactic ID | Tactic | Status | Mechanism |
|----|-----------|-----------|--------|--------|-----------|
| T1661 | Application Versioning | TA0027 | Initial Access | mapped | Static version code/name and downgrade indicators only |
| T1476 | Deliver Malicious Application via Other Means | TA0027 | Initial Access | excluded | No malicious app delivery or distribution action |
| T1456 | Drive-By Compromise | TA0027 | Initial Access | excluded | No drive-by compromise or real exploitation |
| T1664 | Exploitation for Initial Access | TA0027 | Initial Access | excluded | No exploitation for initial access |
| T1461 | Lockscreen Bypass | TA0027 | Initial Access | excluded | No lockscreen bypass action |
| T1660 | Phishing | TA0027 | Initial Access | excluded | No phishing or real email/SMS delivery |
| T1458 | Replication Through Removable Media | TA0027 | Initial Access | excluded | No removable media or physical access |
| T1451 | SIM Card Swap | TA0027 | Initial Access | excluded | No SIM swap or telephony action |
| T1474 | Supply Chain Compromise | TA0027 | Initial Access | mapped | Static app provenance and signing-certificate inspection only |
| T1474.001 | Compromise Software Dependencies and Development Tools | TA0027 | Initial Access | excluded | No dependency or development-tool compromise action |
| T1474.002 | Compromise Hardware Supply Chain | TA0027 | Initial Access | excluded | No hardware supply-chain action |
| T1474.003 | Compromise Software Supply Chain | TA0027 | Initial Access | excluded | No software supply-chain action |
| T1623 | Command and Scripting Interpreter | TA0041 | Execution | mapped | Parent technique covered through Unix Shell sub-technique action |
| T1623.001 | Unix Shell | TA0041 | Execution | executable | Allowlisted `adb shell` fixed actions via `adb_action` (`getprop`, `pm_list`, `ps`, `dumpsys_package`, `screencap`, `clipboard_get`, `logcat`, `netstat`, `find_app_data`, `ip_config`, `connectivity_check`, `input_deeplink`) on the assigned device |
| T1658 | Exploitation for Client Execution | TA0041 | Execution | excluded | No exploitation for client execution |
| T1575 | Native API | TA0041 | Execution | mapped | Frida NativeFunction hooks observe API use; no module-enumeration script |
| T1603 | Scheduled Task/Job | TA0041 | Execution | mapped | WorkManager/JobScheduler manifest analysis only |
| T1398 | Boot or Logon Initialization Scripts | TA0028 | Persistence | mapped | Manifest receivers/services inspection only |
| T1577 | Compromise Application Executable | TA0028 | Persistence | skipped | No repackaging or compromise of real apps |
| T1645 | Compromise Client Software Binary | TA0028 | Persistence | skipped | No client binary replacement |
| T1624 | Event Triggered Execution | TA0028 | Persistence | mapped | Manifest receiver/service inspection and dumpsys receiver enumeration |
| T1624.001 | Broadcast Receivers | TA0028 | Persistence | mapped | Manifest and dumpsys receiver enumeration |
| T1541 | Foreground Persistence | TA0028 | Persistence | skipped | Foreground persistence not implemented |
| T1625 | Hijack Execution Flow | TA0028 | Persistence | mapped | Native library loading inspection only |
| T1625.001 | System Runtime API Hijacking | TA0028 | Persistence | mapped | Frida hook observations; no system-runtime hijack script |
| T1676 | Linked Devices | TA0028 | Persistence | skipped | No paired-device collection |
| T1603 | Scheduled Task/Job | TA0028 | Persistence | mapped | WorkManager/JobScheduler manifest analysis only |
| T1626 | Abuse Elevation Control Mechanism | TA0029 | Privilege Escalation | mapped | Parent observed through device-admin manifest analysis |
| T1626.001 | Device Administrator Permissions | TA0029 | Privilege Escalation | mapped | Manifest device-admin receiver inspection only |
| T1404 | Exploitation for Privilege Escalation | TA0029 | Privilege Escalation | excluded | No real privilege-escalation exploit |
| T1631 | Process Injection | TA0029 | Privilege Escalation | skipped | Frida attach is not claimed as process injection |
| T1631.001 | Ptrace System Calls | TA0029 | Privilege Escalation | skipped | No ptrace injection action |
| T1661 | Application Versioning | TA0030 | Defense Evasion | mapped | Static version code/name and downgrade indicators only |
| T1407 | Download New Code at Runtime | TA0030 | Defense Evasion | skipped | No runtime code download action; static analysis only |
| T1627 | Execution Guardrails | TA0030 | Defense Evasion | skipped | No execution guardrail/geofencing action |
| T1627.001 | Geofencing | TA0030 | Defense Evasion | skipped | No geofencing action |
| T1541 | Foreground Persistence | TA0030 | Defense Evasion | skipped | Foreground persistence not implemented |
| T1628 | Hide Artifacts | TA0030 | Defense Evasion | mapped | Manifest components/icon flags observed statically |
| T1628.001 | Suppress Application Icon | TA0030 | Defense Evasion | mapped | Manifest android:enabled/icon absence inspection |
| T1628.002 | User Evasion | TA0030 | Defense Evasion | skipped | No GUI deception simulation |
| T1628.003 | Conceal Multimedia Files | TA0030 | Defense Evasion | skipped | No media file concealment action |
| T1617 | Hooking | TA0030 | Defense Evasion | executable | Curated Frida hook script (class_trace/webview_inspect) on the assigned device |
| T1629 | Impair Defenses | TA0030 | Defense Evasion | mapped | App-side detection bypass scripts only; device defenses not modified |
| T1629.001 | Prevent Application Removal | TA0030 | Defense Evasion | skipped | No app-removal prevention action |
| T1629.002 | Device Lockout | TA0030 | Defense Evasion | skipped | No device lockout action |
| T1629.003 | Disable or Modify Tools | TA0030 | Defense Evasion | mapped | Bypass of app-side detection only (root/emulator checks) |
| T1630 | Indicator Removal on Host | TA0030 | Defense Evasion | mapped | Root/security indicator inspection; no host artifact removal |
| T1630.001 | Uninstall Malicious Application | TA0030 | Defense Evasion | skipped | No uninstall action |
| T1630.002 | File Deletion | TA0030 | Defense Evasion | skipped | No file deletion outside authorized cleanup |
| T1630.003 | Disguise Root/Jailbreak Indicators | TA0030 | Defense Evasion | executable | Curated root_detection_bypass Frida script on the assigned device |
| T1516 | Input Injection | TA0030 | Defense Evasion | skipped | No UI automation or input-injection action |
| T1655 | Masquerading | TA0030 | Defense Evasion | mapped | Package name and signing-certificate inspection only |
| T1655.001 | Match Legitimate Name or Location | TA0030 | Defense Evasion | mapped | Package/certificate name comparison only |
| T1575 | Native API | TA0030 | Defense Evasion | mapped | Frida NativeFunction hooks observe API use; no module-enumeration script |
| T1406 | Obfuscated Files or Information | TA0030 | Defense Evasion | mapped | Static decompile/strings/packing indicators observed; obfuscation not executed |
| T1406.001 | Steganography | TA0030 | Defense Evasion | skipped | No steganography detection tooling |
| T1406.002 | Software Packing | TA0030 | Defense Evasion | mapped | Packer/loader indicators observed statically; packing not executed |
| T1631 | Process Injection | TA0030 | Defense Evasion | skipped | Frida attach is not claimed as process injection |
| T1631.001 | Ptrace System Calls | TA0030 | Defense Evasion | skipped | No ptrace injection action |
| T1604 | Proxy Through Victim | TA0030 | Defense Evasion | skipped | Proxy-through-victim out of scope |
| T1632 | Subvert Trust Controls | TA0030 | Defense Evasion | mapped | Signature/trust inspection only; trust controls not modified |
| T1632.001 | Code Signing Policy Modification | TA0030 | Defense Evasion | skipped | Signatures are inspected, never modified |
| T1670 | Virtualization Solution | TA0030 | Defense Evasion | skipped | No nested virtualization action |
| T1633 | Virtualization/Sandbox Evasion | TA0030 | Defense Evasion | mapped | Parent covered through System Checks sub-technique action |
| T1633.001 | System Checks | TA0030 | Defense Evasion | executable | Curated emulator_detection_bypass Frida script on the assigned device |
| T1453 | Abuse Accessibility Features | TA0031 | Credential Access | skipped | No accessibility-feature abuse |
| T1517 | Access Notifications | TA0031 | Credential Access | skipped | No notification harvesting |
| T1414 | Clipboard Data | TA0031 | Credential Access | executable | Bounded adb clipboard_get on the assigned device |
| T1634 | Credentials from Password Store | TA0031 | Credential Access | mapped | iOS static entitlements/keychain groups inspection only |
| T1634.001 | Keychain | TA0031 | Credential Access | mapped | iOS static entitlements/keychain groups only; no dynamic keychain dump |
| T1417 | Input Capture | TA0031 | Credential Access | skipped | Invasive; no keylogging or GUI input capture |
| T1417.001 | Keylogging | TA0031 | Credential Access | skipped | Invasive; no keylogging |
| T1417.002 | GUI Input Capture | TA0031 | Credential Access | skipped | Invasive; no GUI input capture |
| T1635 | Steal Application Access Token | TA0031 | Credential Access | executable | Curated shared_prefs_dump/keystore_probe Frida script on the assigned device; output sealed via CredentialSink |
| T1635.001 | URI Hijacking | TA0031 | Credential Access | executable | Deep-link intent test on the authorized app on the assigned device |
| T1420 | File and Directory Discovery | TA0032 | Discovery | executable | `adb_action find_app_data` bounded find in the authorized app sandbox on the assigned device |
| T1430 | Location Tracking | TA0032 | Discovery | excluded | Privacy-invasive; no location access |
| T1430.001 | Remote Device Management Services | TA0032 | Discovery | excluded | Privacy-invasive; no remote device management |
| T1430.002 | Impersonate SS7 Nodes | TA0032 | Discovery | excluded | No SS7 impersonation |
| T1423 | Network Service Scanning | TA0032 | Discovery | mapped | No network scan tool; adb netstat is connection discovery only |
| T1424 | Process Discovery | TA0032 | Discovery | executable | adb shell ps and Frida process enumeration on the assigned device |
| T1418 | Software Discovery | TA0032 | Discovery | executable | Bounded pm list packages on the assigned device |
| T1418.001 | Security Software Discovery | TA0032 | Discovery | executable | Root/security app package check on the assigned device |
| T1426 | System Information Discovery | TA0032 | Discovery | executable | Allowlisted getprop keys on the assigned device |
| T1422 | System Network Configuration Discovery | TA0032 | Discovery | executable | `adb_action ip_config` allowlisted `ip addr`/`ip route` on the assigned device |
| T1422.001 | Internet Connection Discovery | TA0032 | Discovery | executable | `adb_action connectivity_check` bounded ping to the preparer-validated allowlisted assigned target only |
| T1422.002 | Wi-Fi Discovery | TA0032 | Discovery | mapped | Synthetic Wi-Fi state; dumpsys wifi bounded observation only |
| T1421 | System Network Connections Discovery | TA0032 | Discovery | executable | Allowlisted ss/netstat on the assigned device |
| T1428 | Exploitation of Remote Services | TA0033 | Lateral Movement | excluded | No remote-service exploitation |
| T1458 | Replication Through Removable Media | TA0033 | Lateral Movement | excluded | No removable media or physical access |
| T1453 | Abuse Accessibility Features | TA0035 | Collection | skipped | No accessibility-feature abuse |
| T1517 | Access Notifications | TA0035 | Collection | skipped | No notification harvesting |
| T1638 | Adversary-in-the-Middle | TA0035 | Collection | skipped | No Adversary-in-the-Middle action; TLS pinning test only |
| T1532 | Archive Collected Data | TA0035 | Collection | mapped | M9 `stage_data` archives collected data (Enterprise T1560); Mobile T1532 not separately recorded |
| T1429 | Audio Capture | TA0035 | Collection | excluded | No microphone access |
| T1616 | Call Control | TA0035 | Collection | excluded | No telephony/call control |
| T1414 | Clipboard Data | TA0035 | Collection | executable | Bounded adb clipboard_get on the assigned device |
| T1533 | Data from Local System | TA0035 | Collection | executable | Bounded adb pull from the authorized app sandbox on the assigned device |
| T1417 | Input Capture | TA0035 | Collection | skipped | Invasive; no keylogging or GUI input capture |
| T1417.001 | Keylogging | TA0035 | Collection | skipped | Invasive; no keylogging |
| T1417.002 | GUI Input Capture | TA0035 | Collection | skipped | Invasive; no GUI input capture |
| T1676 | Linked Devices | TA0035 | Collection | skipped | No paired-device collection |
| T1430 | Location Tracking | TA0035 | Collection | excluded | Privacy-invasive; no location access |
| T1430.001 | Remote Device Management Services | TA0035 | Collection | excluded | Privacy-invasive; no remote device management |
| T1430.002 | Impersonate SS7 Nodes | TA0035 | Collection | excluded | No SS7 impersonation |
| T1636 | Protected User Data | TA0035 | Collection | excluded | No contacts/SMS/call-log/calendar/accounts collection |
| T1636.001 | Calendar Entries | TA0035 | Collection | excluded | No calendar collection |
| T1636.002 | Call Log | TA0035 | Collection | excluded | No call-log collection |
| T1636.003 | Contact List | TA0035 | Collection | excluded | No contact-list collection |
| T1636.004 | SMS Messages | TA0035 | Collection | excluded | No SMS collection |
| T1636.005 | Accounts | TA0035 | Collection | excluded | No account collection |
| T1513 | Screen Capture | TA0035 | Collection | executable | Bounded adb exec-out screencap on the assigned device; capped and redacted |
| T1409 | Stored Application Data | TA0035 | Collection | executable | Shared preferences, SQLite and authorized app files via adb pull on the assigned device |
| T1512 | Video Capture | TA0035 | Collection | excluded | No camera access |
| T1437 | Application Layer Protocol | TA0037 | Command and Control | mapped | Mobile app traffic observed through the configured proxy log |
| T1437.001 | Web Protocols | TA0037 | Command and Control | mapped | Web-protocol traffic observed through the configured proxy; no protocol execution action claimed |
| T1616 | Call Control | TA0037 | Command and Control | excluded | No telephony/call control |
| T1637 | Dynamic Resolution | TA0037 | Command and Control | mapped | Static DGA/string indicators only |
| T1637.001 | Domain Generation Algorithms | TA0037 | Command and Control | mapped | Static DGA/string indicators only |
| T1521 | Encrypted Channel | TA0037 | Command and Control | mapped | TLS observed; cryptography not broken |
| T1521.001 | Symmetric Cryptography | TA0037 | Command and Control | mapped | TLS cipher observation only |
| T1521.002 | Asymmetric Cryptography | TA0037 | Command and Control | mapped | TLS certificate observation only |
| T1521.003 | SSL Pinning | TA0037 | Command and Control | executable | Curated ssl_pinning_bypass Frida script on the assigned device |
| T1544 | Ingress Tool Transfer | TA0037 | Command and Control | mapped | Instrumentation delivery to the assigned device is setup, not an adversary claim |
| T1509 | Non-Standard Port | TA0037 | Command and Control | mapped | Proxy connection-log observation only |
| T1644 | Out of Band Data | TA0037 | Command and Control | skipped | No OAST destination in mobile scope |
| T1663 | Remote Access Software | TA0037 | Command and Control | skipped | Remote-access software not implemented |
| T1481 | Web Service | TA0037 | Command and Control | skipped | Web-service C2 not implemented |
| T1481.001 | Dead Drop Resolver | TA0037 | Command and Control | skipped | No web-service C2 action |
| T1481.002 | Bidirectional Communication | TA0037 | Command and Control | skipped | No bidirectional web-service C2 action |
| T1481.003 | One-Way Communication | TA0037 | Command and Control | skipped | No one-way web-service C2 action |
| T1639 | Exfiltration Over Alternative Protocol | TA0036 | Exfiltration | skipped | M9 owns canary exfiltration; mobile does not exfiltrate |
| T1639.001 | Exfiltration Over Unencrypted Non-C2 Protocol | TA0036 | Exfiltration | skipped | M9 owns canary exfiltration; mobile does not exfiltrate |
| T1646 | Exfiltration Over C2 Channel | TA0036 | Exfiltration | skipped | M9 owns canary exfiltration; mobile does not exfiltrate |
| T1640 | Account Access Removal | TA0034 | Impact | excluded | No destructive account-access action |
| T1616 | Call Control | TA0034 | Impact | excluded | No telephony/call control |
| T1662 | Data Destruction | TA0034 | Impact | excluded | No data destruction |
| T1471 | Data Encrypted for Impact | TA0034 | Impact | excluded | No data encryption for impact |
| T1641 | Data Manipulation | TA0034 | Impact | excluded | No data manipulation |
| T1641.001 | Transmitted Data Manipulation | TA0034 | Impact | excluded | No transmitted data manipulation |
| T1642 | Endpoint Denial of Service | TA0034 | Impact | excluded | No endpoint denial of service |
| T1643 | Generate Traffic from Victim | TA0034 | Impact | excluded | No traffic generation from victim |
| T1516 | Input Injection | TA0034 | Impact | skipped | No UI automation or input-injection action |
| T1464 | Network Denial of Service | TA0034 | Impact | excluded | No network denial of service |
| T1582 | SMS Control | TA0034 | Impact | excluded | No SMS control |

## Documented mobile capability skips
- `mobile_ios_dynamic` (ios_dynamic): iOS dynamic instrumentation requires macOS/device tooling not assumed by M10; static IPA analysis only
- `mobsf_scan` (mobile_tool): no deployed MobSF service in M10; no lab compose service; manifest omitted
- `drozer_action` (mobile_tool): drozer binary is not pinned in the U6 image pin manifest and no verified proxy/device smoke exists; manifest omitted

## Executable mechanisms
- `adb_action`: fixed allowlisted adb actions (`package_info`, `logcat_tail`, `install_test_package`, `uninstall_test_package`, `uiautomator_dump`, `pull_app_file`, `screenshot`) on the active assigned device serial; no arbitrary shell.
- `frida_action`: curated embedded scripts selected by allowlisted ID (`ssl-pinning-bypass`, `root-detection-bypass`, `java-class-enum`, `objc-class-enum`, `il2cpp-metadata-enum`, `attestation-probe`); no script body or path supplied by the agent.
- `objection_action`: fixed actions (`env_info`, `activity_list`, `ssl_pinning_bypass`, `root_detection_bypass`).
- `mobile_frida_catalog`: metadata + SHA-256 only internal tool for the embedded script catalogue.
- Static `apk_static`/`ipa_static` observations register no executable ATT&CK step (mapped-only).
