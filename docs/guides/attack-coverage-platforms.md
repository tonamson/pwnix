# Pwnix M10 — Platform ATT&CK Coverage Guide

## Goal and safety model
Coverage is computed only against operator-assigned targets (assigned_sandbox), with explicit approvals, scope allowlists, redaction, rate caps and cleanup/attestation. **No lab target mode** exists.

M10 has no lab target mode and no deployed lab infrastructure; every execution targets an explicitly assigned target.

## Permanent non-goals
- Irreversible real-system destruction is excluded even in destructive mode.
- ICS/OT/IoT is a permanent non-goal; no ICS/IoT tool, profile, descriptor, manifest or ATT&CK mapping exists.
- ICS/OT (ATT&CK for ICS) and IoT are permanently out of scope: no tooling, lab, profile, manifest or ATT&CK mapping is planned or implemented.
- No real third-party exfiltration is allowed.

## Status vocabulary
`TechniqueStatus`: `executable`, `mapped`, `skipped`, `excluded`. `CoverageStatus`: adds `unmapped`. Mapped is never counted as covered; skipped never becomes executable. Percentages are executable/mapped/skipped divided by the authoritative snapshot tactic denominator (all IDs including sub-techniques), rounded to 2 decimals.

## Enterprise tactics (15, ATT&CK v20)
- `TA0043` — Reconnaissance
- `TA0042` — Resource Development
- `TA0001` — Initial Access
- `TA0002` — Execution
- `TA0003` — Persistence
- `TA0004` — Privilege Escalation
- `TA0005` — Stealth
- `TA0112` — Defense Impairment
- `TA0006` — Credential Access
- `TA0007` — Discovery
- `TA0008` — Lateral Movement
- `TA0009` — Collection
- `TA0011` — Command and Control
- `TA0010` — Exfiltration
- `TA0040` — Impact

## Mobile tactics (12, ATT&CK Mobile v20)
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

## Registry matrix
| ID | Technique | Tactic ID | Tactic | Platform | Workstream | Status | Mechanism |
|---|---|---|---|---|---|---|---|
| T1078.004 | Cloud Accounts | TA0001 | Initial Access | PlatformEnterprise | identity | executable | `token_client_credentials`/`token_devicecode`/`okta_authn` authenticate against the assigned tenant |
| T1566.002 | Spearphishing Link | TA0001 | Initial Access | PlatformEnterprise | identity | skipped | no email/SMTP or phishing link delivery action |
| T1053.003 | Cron | TA0002 | Execution | PlatformEnterprise | endpoint | mapped | cron file inspection only; no cron persistence created |
| T1059.002 | AppleScript | TA0002 | Execution | PlatformEnterprise | endpoint | mapped | macOS static strings/plist inspection only; no execution |
| T1609 | Container Administration Command | TA0002 | Execution | PlatformEnterprise | kubernetes | executable | `kubectl_action exec_pod` fixed command allowlist; token/env output goes only to `CredentialSink` |
| T1610 | Deploy Container | TA0002 | Execution | PlatformEnterprise | kubernetes | executable | `kubectl_action apply_scenario` applies allowlisted M10 scenario manifests (step-up; cleanup/attestation) |
| T1053.003 | Cron | TA0003 | Persistence | PlatformEnterprise | endpoint | mapped | cron file inspection only; no cron persistence created |
| T1078.004 | Cloud Accounts | TA0003 | Persistence | PlatformEnterprise | identity | executable | `token_client_credentials`/`token_devicecode`/`okta_authn` authenticate against the assigned tenant |
| T1098.001 | Additional Cloud Credentials | TA0003 | Persistence | PlatformEnterprise | identity | executable | `oauth_app_register` creates an app credential in the assigned tenant (step-up; cleanup/attestation) |
| T1098.003 | Additional Cloud Roles | TA0003 | Persistence | PlatformEnterprise | identity | executable | `consent_grant`/`oauth_app_register` adds an app permission/role in the assigned tenant (step-up; cleanup) |
| T1543.001 | Launch Agent | TA0003 | Persistence | PlatformEnterprise | endpoint | mapped | macOS static plist inspection only; no persistence created |
| T1543.002 | Systemd Service | TA0003 | Persistence | PlatformEnterprise | endpoint | mapped | service enumeration only; no service created/modified |
| T1547.015 | Login Items | TA0003 | Persistence | PlatformEnterprise | endpoint | mapped | macOS static plist inspection only |
| T1556.006 | Multi-Factor Authentication | TA0003 | Persistence | PlatformEnterprise | identity | mapped | no MFA configuration modification; observation only |
| T1556.009 | Conditional Access Policies | TA0003 | Persistence | PlatformEnterprise | identity | mapped | no conditional-access policy modification; observation only |
| T1053.003 | Cron | TA0004 | Privilege Escalation | PlatformEnterprise | endpoint | mapped | cron file inspection only; no cron persistence created |
| T1068 | Exploitation for Privilege Escalation | TA0004 | Privilege Escalation | PlatformEnterprise | endpoint | excluded | no real privilege-escalation exploit |
| T1068 | Exploitation for Privilege Escalation | TA0004 | Privilege Escalation | PlatformEnterprise | kubernetes | mapped | no real privilege-escalation exploit; scenario manifests only |
| T1078.004 | Cloud Accounts | TA0004 | Privilege Escalation | PlatformEnterprise | identity | executable | `token_client_credentials`/`token_devicecode`/`okta_authn` authenticate against the assigned tenant |
| T1098.001 | Additional Cloud Credentials | TA0004 | Privilege Escalation | PlatformEnterprise | identity | executable | `oauth_app_register` creates an app credential in the assigned tenant (step-up; cleanup/attestation) |
| T1098.003 | Additional Cloud Roles | TA0004 | Privilege Escalation | PlatformEnterprise | identity | executable | `consent_grant`/`oauth_app_register` adds an app permission/role in the assigned tenant (step-up; cleanup) |
| T1543.001 | Launch Agent | TA0004 | Privilege Escalation | PlatformEnterprise | endpoint | mapped | macOS static plist inspection only; no persistence created |
| T1543.002 | Systemd Service | TA0004 | Privilege Escalation | PlatformEnterprise | endpoint | mapped | service enumeration only; no service created/modified |
| T1547.015 | Login Items | TA0004 | Privilege Escalation | PlatformEnterprise | endpoint | mapped | macOS static plist inspection only |
| T1548.001 | Setuid and Setgid | TA0004 | Privilege Escalation | PlatformEnterprise | endpoint | mapped | SUID enumeration is discovery, not privilege-escalation abuse |
| T1548.003 | Sudo and Sudo Caching | TA0004 | Privilege Escalation | PlatformEnterprise | endpoint | mapped | sudo rule enumeration only; no sudo abuse action |
| T1611 | Escape to Host | TA0004 | Privilege Escalation | PlatformEnterprise | kubernetes | executable | `kubectl_action apply_scenario privileged_escape` + fixed `exec_pod` confined to the assigned cluster node (step-up; cleanup; no host mounts) |
| T1078.004 | Cloud Accounts | TA0005 | Stealth | PlatformEnterprise | identity | executable | `token_client_credentials`/`token_devicecode`/`okta_authn` authenticate against the assigned tenant |
| T1612 | Build Image on Host | TA0005 | Stealth | PlatformEnterprise | kubernetes | skipped | no image build/push/registry credentials |
| T1003.007 | Proc Filesystem | TA0006 | Credential Access | PlatformEnterprise | endpoint | mapped | read-only enumeration of process metadata; no credential extraction |
| T1528 | Steal Application Access Token | TA0006 | Credential Access | PlatformEnterprise | identity | executable | `token_devicecode` obtains an app token written only to `/work/secret-out/token` and sealed via `CredentialSink` |
| T1539 | Steal Web Session Cookie | TA0006 | Credential Access | PlatformEnterprise | identity | mapped | token endpoint/cookie metadata inspection only; no cookie theft action |
| T1552.007 | Container API | TA0006 | Credential Access | PlatformEnterprise | kubernetes | executable | `kubectl_action get_secrets` reads allowlisted namespaces; values go only to `CredentialSink` (never artifacts) |
| T1556.006 | Multi-Factor Authentication | TA0006 | Credential Access | PlatformEnterprise | identity | mapped | no MFA configuration modification; observation only |
| T1556.009 | Conditional Access Policies | TA0006 | Credential Access | PlatformEnterprise | identity | mapped | no conditional-access policy modification; observation only |
| T1606.001 | Web Cookies | TA0006 | Credential Access | PlatformEnterprise | identity | mapped | no cookie forging action |
| T1606.002 | SAML Tokens | TA0006 | Credential Access | PlatformEnterprise | identity | mapped | no SAML token forging action |
| T1621 | Multi-Factor Authentication Request Generation | TA0006 | Credential Access | PlatformEnterprise | identity | mapped | no MFA push generation; consent/device-code only |
| T1049 | System Network Connections Discovery | TA0007 | Discovery | PlatformEnterprise | endpoint | executable | `linux_enum network` (`ss -tulpn`) and `lsof_enum` on the assigned host |
| T1057 | Process Discovery | TA0007 | Discovery | PlatformEnterprise | endpoint | executable | `linux_enum services` / `pspy_capture` fixed SSH command |
| T1082 | System Information Discovery | TA0007 | Discovery | PlatformEnterprise | endpoint | executable | `linux_enum system_info` fixed SSH command on the assigned host |
| T1083 | File and Directory Discovery | TA0007 | Discovery | PlatformEnterprise | endpoint | executable | `linux_enum suid`/`capabilities`/`cron` bounded fixed SSH commands |
| T1087.004 | Cloud Account | TA0007 | Discovery | PlatformEnterprise | identity | executable | `graph_users`/`google_directory_users`/`okta_authn` enumerate the assigned tenant |
| T1526 | Cloud Service Discovery | TA0007 | Discovery | PlatformEnterprise | identity | executable | `graph_apps`/Okta apps/Google directory listing of the assigned tenant |
| T1526 | Cloud Service Discovery | TA0007 | Discovery | PlatformEnterprise | kubernetes | executable | `kubectl_action get_resources` allowlisted resource/API discovery on the assigned cluster (read-only; unconditional Recorder mapping to T1613,T1526; other read-only actions map T1613) |
| T1613 | Container and Resource Discovery | TA0007 | Discovery | PlatformEnterprise | kubernetes | executable | `kubectl_action` allowlisted `get_pods`/`describe`/`auth_can_i` on the assigned cluster |
| T1550.001 | Application Access Token | TA0008 | Lateral Movement | PlatformEnterprise | identity | executable | `token_client_credentials`/`prt_issue`/`consent_grant` use the assigned token against the assigned tenant only |
| T1553.001 | Gatekeeper Bypass | TA0112 | Defense Impairment | PlatformEnterprise | endpoint | mapped | macOS static codesign/quarantine metadata only; no bypass action |
| T1553.002 | Code Signing | TA0112 | Defense Impairment | PlatformEnterprise | endpoint | mapped | macOS static signature inspection only |
| T1556.006 | Multi-Factor Authentication | TA0112 | Defense Impairment | PlatformEnterprise | identity | mapped | no MFA configuration modification; observation only |
| T1556.009 | Conditional Access Policies | TA0112 | Defense Impairment | PlatformEnterprise | identity | mapped | no conditional-access policy modification; observation only |
| T1451 | SIM Card Swap | TA0027 | Initial Access | PlatformMobile | mobile | excluded | No SIM swap or telephony action |
| T1456 | Drive-By Compromise | TA0027 | Initial Access | PlatformMobile | mobile | excluded | No drive-by compromise or real exploitation |
| T1458 | Replication Through Removable Media | TA0027 | Initial Access | PlatformMobile | mobile | excluded | No removable media or physical access |
| T1461 | Lockscreen Bypass | TA0027 | Initial Access | PlatformMobile | mobile | excluded | No lockscreen bypass action |
| T1474 | Supply Chain Compromise | TA0027 | Initial Access | PlatformMobile | mobile | mapped | Static app provenance and signing-certificate inspection only |
| T1474.001 | Compromise Software Dependencies and Development Tools | TA0027 | Initial Access | PlatformMobile | mobile | excluded | No dependency or development-tool compromise action |
| T1474.002 | Compromise Hardware Supply Chain | TA0027 | Initial Access | PlatformMobile | mobile | excluded | No hardware supply-chain action |
| T1474.003 | Compromise Software Supply Chain | TA0027 | Initial Access | PlatformMobile | mobile | excluded | No software supply-chain action |
| T1476 | Deliver Malicious Application via Other Means | TA0027 | Initial Access | PlatformMobile | mobile | excluded | No malicious app delivery or distribution action |
| T1660 | Phishing | TA0027 | Initial Access | PlatformMobile | mobile | excluded | No phishing or real email/SMS delivery |
| T1661 | Application Versioning | TA0027 | Initial Access | PlatformMobile | mobile | mapped | Static version code/name and downgrade indicators only |
| T1664 | Exploitation for Initial Access | TA0027 | Initial Access | PlatformMobile | mobile | excluded | No exploitation for initial access |
| T1398 | Boot or Logon Initialization Scripts | TA0028 | Persistence | PlatformMobile | mobile | mapped | Manifest receivers/services inspection only |
| T1541 | Foreground Persistence | TA0028 | Persistence | PlatformMobile | mobile | skipped | Foreground persistence not implemented |
| T1577 | Compromise Application Executable | TA0028 | Persistence | PlatformMobile | mobile | skipped | No repackaging or compromise of real apps |
| T1603 | Scheduled Task/Job | TA0028 | Persistence | PlatformMobile | mobile | mapped | WorkManager/JobScheduler manifest analysis only |
| T1624 | Event Triggered Execution | TA0028 | Persistence | PlatformMobile | mobile | mapped | Manifest receiver/service inspection and dumpsys receiver enumeration |
| T1624.001 | Broadcast Receivers | TA0028 | Persistence | PlatformMobile | mobile | mapped | Manifest and dumpsys receiver enumeration |
| T1625 | Hijack Execution Flow | TA0028 | Persistence | PlatformMobile | mobile | mapped | Native library loading inspection only |
| T1625.001 | System Runtime API Hijacking | TA0028 | Persistence | PlatformMobile | mobile | mapped | Frida hook observations; no system-runtime hijack script |
| T1645 | Compromise Client Software Binary | TA0028 | Persistence | PlatformMobile | mobile | skipped | No client binary replacement |
| T1676 | Linked Devices | TA0028 | Persistence | PlatformMobile | mobile | skipped | No paired-device collection |
| T1404 | Exploitation for Privilege Escalation | TA0029 | Privilege Escalation | PlatformMobile | mobile | excluded | No real privilege-escalation exploit |
| T1626 | Abuse Elevation Control Mechanism | TA0029 | Privilege Escalation | PlatformMobile | mobile | mapped | Parent observed through device-admin manifest analysis |
| T1626.001 | Device Administrator Permissions | TA0029 | Privilege Escalation | PlatformMobile | mobile | mapped | Manifest device-admin receiver inspection only |
| T1631 | Process Injection | TA0029 | Privilege Escalation | PlatformMobile | mobile | skipped | Frida attach is not claimed as process injection |
| T1631.001 | Ptrace System Calls | TA0029 | Privilege Escalation | PlatformMobile | mobile | skipped | No ptrace injection action |
| T1406 | Obfuscated Files or Information | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Static decompile/strings/packing indicators observed; obfuscation not executed |
| T1406.001 | Steganography | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No steganography detection tooling |
| T1406.002 | Software Packing | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Packer/loader indicators observed statically; packing not executed |
| T1407 | Download New Code at Runtime | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No runtime code download action; static analysis only |
| T1516 | Input Injection | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No UI automation or input-injection action |
| T1541 | Foreground Persistence | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | Foreground persistence not implemented |
| T1575 | Native API | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Frida NativeFunction hooks observe API use; no module-enumeration script |
| T1604 | Proxy Through Victim | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | Proxy-through-victim out of scope |
| T1617 | Hooking | TA0030 | Defense Evasion | PlatformMobile | mobile | executable | Curated Frida hook script (class_trace/webview_inspect) on the assigned device |
| T1627 | Execution Guardrails | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No execution guardrail/geofencing action |
| T1627.001 | Geofencing | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No geofencing action |
| T1628 | Hide Artifacts | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Manifest components/icon flags observed statically |
| T1628.001 | Suppress Application Icon | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Manifest android:enabled/icon absence inspection |
| T1628.002 | User Evasion | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No GUI deception simulation |
| T1628.003 | Conceal Multimedia Files | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No media file concealment action |
| T1629 | Impair Defenses | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | App-side detection bypass scripts only; device defenses not modified |
| T1629.001 | Prevent Application Removal | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No app-removal prevention action |
| T1629.002 | Device Lockout | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No device lockout action |
| T1629.003 | Disable or Modify Tools | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Bypass of app-side detection only (root/emulator checks) |
| T1630 | Indicator Removal on Host | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Root/security indicator inspection; no host artifact removal |
| T1630.001 | Uninstall Malicious Application | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No uninstall action |
| T1630.002 | File Deletion | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No file deletion outside authorized cleanup |
| T1630.003 | Disguise Root/Jailbreak Indicators | TA0030 | Defense Evasion | PlatformMobile | mobile | executable | Curated root_detection_bypass Frida script on the assigned device |
| T1631 | Process Injection | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | Frida attach is not claimed as process injection |
| T1631.001 | Ptrace System Calls | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No ptrace injection action |
| T1632 | Subvert Trust Controls | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Signature/trust inspection only; trust controls not modified |
| T1632.001 | Code Signing Policy Modification | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | Signatures are inspected, never modified |
| T1633 | Virtualization/Sandbox Evasion | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Parent covered through System Checks sub-technique action |
| T1633.001 | System Checks | TA0030 | Defense Evasion | PlatformMobile | mobile | executable | Curated emulator_detection_bypass Frida script on the assigned device |
| T1655 | Masquerading | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Package name and signing-certificate inspection only |
| T1655.001 | Match Legitimate Name or Location | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Package/certificate name comparison only |
| T1661 | Application Versioning | TA0030 | Defense Evasion | PlatformMobile | mobile | mapped | Static version code/name and downgrade indicators only |
| T1670 | Virtualization Solution | TA0030 | Defense Evasion | PlatformMobile | mobile | skipped | No nested virtualization action |
| T1414 | Clipboard Data | TA0031 | Credential Access | PlatformMobile | mobile | executable | Bounded adb clipboard_get on the assigned device |
| T1417 | Input Capture | TA0031 | Credential Access | PlatformMobile | mobile | skipped | Invasive; no keylogging or GUI input capture |
| T1417.001 | Keylogging | TA0031 | Credential Access | PlatformMobile | mobile | skipped | Invasive; no keylogging |
| T1417.002 | GUI Input Capture | TA0031 | Credential Access | PlatformMobile | mobile | skipped | Invasive; no GUI input capture |
| T1453 | Abuse Accessibility Features | TA0031 | Credential Access | PlatformMobile | mobile | skipped | No accessibility-feature abuse |
| T1517 | Access Notifications | TA0031 | Credential Access | PlatformMobile | mobile | skipped | No notification harvesting |
| T1634 | Credentials from Password Store | TA0031 | Credential Access | PlatformMobile | mobile | mapped | iOS static entitlements/keychain groups inspection only |
| T1634.001 | Keychain | TA0031 | Credential Access | PlatformMobile | mobile | mapped | iOS static entitlements/keychain groups only; no dynamic keychain dump |
| T1635 | Steal Application Access Token | TA0031 | Credential Access | PlatformMobile | mobile | executable | Curated shared_prefs_dump/keystore_probe Frida script on the assigned device; output sealed via CredentialSink |
| T1635.001 | URI Hijacking | TA0031 | Credential Access | PlatformMobile | mobile | executable | Deep-link intent test on the authorized app on the assigned device |
| T1418 | Software Discovery | TA0032 | Discovery | PlatformMobile | mobile | executable | Bounded pm list packages on the assigned device |
| T1418.001 | Security Software Discovery | TA0032 | Discovery | PlatformMobile | mobile | executable | Root/security app package check on the assigned device |
| T1420 | File and Directory Discovery | TA0032 | Discovery | PlatformMobile | mobile | executable | `adb_action find_app_data` bounded find in the authorized app sandbox on the assigned device |
| T1421 | System Network Connections Discovery | TA0032 | Discovery | PlatformMobile | mobile | executable | Allowlisted ss/netstat on the assigned device |
| T1422 | System Network Configuration Discovery | TA0032 | Discovery | PlatformMobile | mobile | executable | `adb_action ip_config` allowlisted `ip addr`/`ip route` on the assigned device |
| T1422.001 | Internet Connection Discovery | TA0032 | Discovery | PlatformMobile | mobile | executable | `adb_action connectivity_check` bounded ping to the preparer-validated allowlisted assigned target only |
| T1422.002 | Wi-Fi Discovery | TA0032 | Discovery | PlatformMobile | mobile | mapped | Synthetic Wi-Fi state; dumpsys wifi bounded observation only |
| T1423 | Network Service Scanning | TA0032 | Discovery | PlatformMobile | mobile | mapped | No network scan tool; adb netstat is connection discovery only |
| T1424 | Process Discovery | TA0032 | Discovery | PlatformMobile | mobile | executable | adb shell ps and Frida process enumeration on the assigned device |
| T1426 | System Information Discovery | TA0032 | Discovery | PlatformMobile | mobile | executable | Allowlisted getprop keys on the assigned device |
| T1430 | Location Tracking | TA0032 | Discovery | PlatformMobile | mobile | excluded | Privacy-invasive; no location access |
| T1430.001 | Remote Device Management Services | TA0032 | Discovery | PlatformMobile | mobile | excluded | Privacy-invasive; no remote device management |
| T1430.002 | Impersonate SS7 Nodes | TA0032 | Discovery | PlatformMobile | mobile | excluded | No SS7 impersonation |
| T1428 | Exploitation of Remote Services | TA0033 | Lateral Movement | PlatformMobile | mobile | excluded | No remote-service exploitation |
| T1458 | Replication Through Removable Media | TA0033 | Lateral Movement | PlatformMobile | mobile | excluded | No removable media or physical access |
| T1464 | Network Denial of Service | TA0034 | Impact | PlatformMobile | mobile | excluded | No network denial of service |
| T1471 | Data Encrypted for Impact | TA0034 | Impact | PlatformMobile | mobile | excluded | No data encryption for impact |
| T1516 | Input Injection | TA0034 | Impact | PlatformMobile | mobile | skipped | No UI automation or input-injection action |
| T1582 | SMS Control | TA0034 | Impact | PlatformMobile | mobile | excluded | No SMS control |
| T1616 | Call Control | TA0034 | Impact | PlatformMobile | mobile | excluded | No telephony/call control |
| T1640 | Account Access Removal | TA0034 | Impact | PlatformMobile | mobile | excluded | No destructive account-access action |
| T1641 | Data Manipulation | TA0034 | Impact | PlatformMobile | mobile | excluded | No data manipulation |
| T1641.001 | Transmitted Data Manipulation | TA0034 | Impact | PlatformMobile | mobile | excluded | No transmitted data manipulation |
| T1642 | Endpoint Denial of Service | TA0034 | Impact | PlatformMobile | mobile | excluded | No endpoint denial of service |
| T1643 | Generate Traffic from Victim | TA0034 | Impact | PlatformMobile | mobile | excluded | No traffic generation from victim |
| T1662 | Data Destruction | TA0034 | Impact | PlatformMobile | mobile | excluded | No data destruction |
| T1409 | Stored Application Data | TA0035 | Collection | PlatformMobile | mobile | executable | Shared preferences, SQLite and authorized app files via adb pull on the assigned device |
| T1414 | Clipboard Data | TA0035 | Collection | PlatformMobile | mobile | executable | Bounded adb clipboard_get on the assigned device |
| T1417 | Input Capture | TA0035 | Collection | PlatformMobile | mobile | skipped | Invasive; no keylogging or GUI input capture |
| T1417.001 | Keylogging | TA0035 | Collection | PlatformMobile | mobile | skipped | Invasive; no keylogging |
| T1417.002 | GUI Input Capture | TA0035 | Collection | PlatformMobile | mobile | skipped | Invasive; no GUI input capture |
| T1429 | Audio Capture | TA0035 | Collection | PlatformMobile | mobile | excluded | No microphone access |
| T1430 | Location Tracking | TA0035 | Collection | PlatformMobile | mobile | excluded | Privacy-invasive; no location access |
| T1430.001 | Remote Device Management Services | TA0035 | Collection | PlatformMobile | mobile | excluded | Privacy-invasive; no remote device management |
| T1430.002 | Impersonate SS7 Nodes | TA0035 | Collection | PlatformMobile | mobile | excluded | No SS7 impersonation |
| T1453 | Abuse Accessibility Features | TA0035 | Collection | PlatformMobile | mobile | skipped | No accessibility-feature abuse |
| T1512 | Video Capture | TA0035 | Collection | PlatformMobile | mobile | excluded | No camera access |
| T1513 | Screen Capture | TA0035 | Collection | PlatformMobile | mobile | executable | Bounded adb exec-out screencap on the assigned device; capped and redacted |
| T1517 | Access Notifications | TA0035 | Collection | PlatformMobile | mobile | skipped | No notification harvesting |
| T1532 | Archive Collected Data | TA0035 | Collection | PlatformMobile | mobile | mapped | M9 `stage_data` archives collected data (Enterprise T1560); Mobile T1532 not separately recorded |
| T1533 | Data from Local System | TA0035 | Collection | PlatformMobile | mobile | executable | Bounded adb pull from the authorized app sandbox on the assigned device |
| T1616 | Call Control | TA0035 | Collection | PlatformMobile | mobile | excluded | No telephony/call control |
| T1636 | Protected User Data | TA0035 | Collection | PlatformMobile | mobile | excluded | No contacts/SMS/call-log/calendar/accounts collection |
| T1636.001 | Calendar Entries | TA0035 | Collection | PlatformMobile | mobile | excluded | No calendar collection |
| T1636.002 | Call Log | TA0035 | Collection | PlatformMobile | mobile | excluded | No call-log collection |
| T1636.003 | Contact List | TA0035 | Collection | PlatformMobile | mobile | excluded | No contact-list collection |
| T1636.004 | SMS Messages | TA0035 | Collection | PlatformMobile | mobile | excluded | No SMS collection |
| T1636.005 | Accounts | TA0035 | Collection | PlatformMobile | mobile | excluded | No account collection |
| T1638 | Adversary-in-the-Middle | TA0035 | Collection | PlatformMobile | mobile | skipped | No Adversary-in-the-Middle action; TLS pinning test only |
| T1676 | Linked Devices | TA0035 | Collection | PlatformMobile | mobile | skipped | No paired-device collection |
| T1639 | Exfiltration Over Alternative Protocol | TA0036 | Exfiltration | PlatformMobile | mobile | skipped | M9 owns canary exfiltration; mobile does not exfiltrate |
| T1639.001 | Exfiltration Over Unencrypted Non-C2 Protocol | TA0036 | Exfiltration | PlatformMobile | mobile | skipped | M9 owns canary exfiltration; mobile does not exfiltrate |
| T1646 | Exfiltration Over C2 Channel | TA0036 | Exfiltration | PlatformMobile | mobile | skipped | M9 owns canary exfiltration; mobile does not exfiltrate |
| T1437 | Application Layer Protocol | TA0037 | Command and Control | PlatformMobile | mobile | mapped | Mobile app traffic observed through the configured proxy log |
| T1437.001 | Web Protocols | TA0037 | Command and Control | PlatformMobile | mobile | mapped | Web-protocol traffic observed through the configured proxy; no protocol execution action claimed |
| T1481 | Web Service | TA0037 | Command and Control | PlatformMobile | mobile | skipped | Web-service C2 not implemented |
| T1481.001 | Dead Drop Resolver | TA0037 | Command and Control | PlatformMobile | mobile | skipped | No web-service C2 action |
| T1481.002 | Bidirectional Communication | TA0037 | Command and Control | PlatformMobile | mobile | skipped | No bidirectional web-service C2 action |
| T1481.003 | One-Way Communication | TA0037 | Command and Control | PlatformMobile | mobile | skipped | No one-way web-service C2 action |
| T1509 | Non-Standard Port | TA0037 | Command and Control | PlatformMobile | mobile | mapped | Proxy connection-log observation only |
| T1521 | Encrypted Channel | TA0037 | Command and Control | PlatformMobile | mobile | mapped | TLS observed; cryptography not broken |
| T1521.001 | Symmetric Cryptography | TA0037 | Command and Control | PlatformMobile | mobile | mapped | TLS cipher observation only |
| T1521.002 | Asymmetric Cryptography | TA0037 | Command and Control | PlatformMobile | mobile | mapped | TLS certificate observation only |
| T1521.003 | SSL Pinning | TA0037 | Command and Control | PlatformMobile | mobile | executable | Curated ssl_pinning_bypass Frida script on the assigned device |
| T1544 | Ingress Tool Transfer | TA0037 | Command and Control | PlatformMobile | mobile | mapped | Instrumentation delivery to the assigned device is setup, not an adversary claim |
| T1616 | Call Control | TA0037 | Command and Control | PlatformMobile | mobile | excluded | No telephony/call control |
| T1637 | Dynamic Resolution | TA0037 | Command and Control | PlatformMobile | mobile | mapped | Static DGA/string indicators only |
| T1637.001 | Domain Generation Algorithms | TA0037 | Command and Control | PlatformMobile | mobile | mapped | Static DGA/string indicators only |
| T1644 | Out of Band Data | TA0037 | Command and Control | PlatformMobile | mobile | skipped | No OAST destination in mobile scope |
| T1663 | Remote Access Software | TA0037 | Command and Control | PlatformMobile | mobile | skipped | Remote-access software not implemented |
| T1575 | Native API | TA0041 | Execution | PlatformMobile | mobile | mapped | Frida NativeFunction hooks observe API use; no module-enumeration script |
| T1603 | Scheduled Task/Job | TA0041 | Execution | PlatformMobile | mobile | mapped | WorkManager/JobScheduler manifest analysis only |
| T1623 | Command and Scripting Interpreter | TA0041 | Execution | PlatformMobile | mobile | mapped | Parent technique covered through Unix Shell sub-technique action |
| T1623.001 | Unix Shell | TA0041 | Execution | PlatformMobile | mobile | executable | Allowlisted `adb shell` fixed actions via `adb_action` (`getprop`, `pm_list`, `ps`, `dumpsys_package`, `screencap`, `clipboard_get`, `logcat`, `netstat`, `find_app_data`, `ip_config`, `connectivity_check`, `input_deeplink`) on the assigned device |
| T1658 | Exploitation for Client Execution | TA0041 | Execution | PlatformMobile | mobile | excluded | No exploitation for client execution |

## Documented skips

- `clipboard_capture`: T1115 Clipboard Data: interactive desktop sessions and a pinned capture agent are not available in the assigned-target contract
- `input_capture`: T1056/T1056.001 Input Capture/Keylogging: invasive input capture has no detection value and no pinned capture agent is available
- `m365_collection`: T1114/T1213 Email Collection and Data from Information Repositories: no M365/Entra pack or assigned-target scope exists
- `windows_vm_screenshot`: The assigned-target session contract has no screen-capture operation for Windows VM sessions
- `siem_container_profile`: No verified pinned Wazuh/Elastic SIEM image exists; file-based telemetry is the M9 detection contract
- `network_dos`: T1498/T1499 network/endpoint denial of service is permanently excluded from M9 (irreversible destruction/DoS out of scope)
- `evilginx_proxy`: evilginx is not digest-pinnable or license-verified for the pinned tool image set; the operator-assigned landing page service is used instead
- `browser_screenshot`: optional pwnix-tools-browser:local image was not verified by M6 (no digest-pinned Chromium runtime + gowitness combination passed hardened non-root headless smoke; Chromium requires --no-sandbox); image is not registered, no gowitness_scan manifest exists and no M9 screenshot manifest/tool is added
- `rdp_client`: RDP client action in remote_access_check has no verified pinned client wrapper in the post-M8 inventory; the tool fails closed with ErrRDPClientUnavailable
- `vpn_appliance`: No assigned-target VPN service kind/client exists in the M9 target descriptor or pinned inventory; remote access check exposes ssh/smb/winrm only plus documented rdp skip
- `apt_cloud_chain`: T1078.004 cloud account valid-accounts chain is deferred: U3 cloud account/credential_ref + CloudEnabled are outside the assigned-target descriptor
- `mobile_ios_dynamic`: iOS dynamic instrumentation requires macOS/device tooling not assumed by M10; static IPA analysis only
- `mobsf_scan`: no deployed MobSF service in M10; no lab compose service; manifest omitted
- `drozer_action`: drozer binary is not pinned in the U6 image pin manifest and no verified proxy/device smoke exists; manifest omitted
- `roadtools_dump`: RoadTools binary is not pinned in the U6 image pin manifest with a verified upstream license; manifest omitted
- `azurehound_collect`: AzureHound binary is not pinned in the U6 image pin manifest with a verified upstream license; manifest omitted
- `aadinternals_action`: AADInternals PowerShell module is not digest-pinned/licensed in the U6 pin manifest; manifest omitted
- `graphrunner_action`: GraphRunner PowerShell module is not digest-pinned/licensed in the U6 pin manifest; manifest omitted
- `kubelet_exposure_unavailable`: kubelet exposure is observation-only and unavailable unless the assigned cluster exposes kubelet
- `peirates_action`: interactive tool mode is not supported by the fixed-argv M10 wrapper; no manifest exists
- `kube_hunter_scan`: kube-hunter binary is not pinned with a verified HTTPS/proxy-compatible mode in the U6 pin manifest; manifest omitted
- `cdk_action`: cdk binary is not pinned/licensed for proxy-compatible fixed actions in the U6 pin manifest; manifest omitted
- `etcd_unauth_exposure`: no etcd service is deployed by M10; unauthenticated etcd exposure is only assessable if present on the assigned target
- `macos_dynamic`: no dynamic macOS host lab is assumed; static Mach-O/plist artifact analysis only (never the operator host)
