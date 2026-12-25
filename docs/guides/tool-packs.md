# APT/Internal, Web Phase 2 and Curated Data Tool Packs

> The M8 web-mvp/recon-ext recon pack is documented separately in the [recon pack guide](recon-pack.md).

This guide documents the tool packs delivered by M6: **APT/Internal**
(`apt-internal`), **Web Phase 2** (`web-phase2`) and **Curated Data**
(`curated-data`). It records the final manifests, fixed-argv builders, strict
schemas, parsers, image pins/checksums, curated data checksums, license notes,
the approval/risk matrix, the tools that were intentionally skipped, and the
current runtime limitations.

See also:

- [L3 Scope Gateway guide](l3-gateway.md) for `network_mode: gateway` policy,
  nftables/DNS enforcement, rate caps, audit, and the current dind limitation.
- [Tool library approval matrix](../research/tool-library-approval-matrix.md)
  for the operator-approved research matrix and the M6 implementation notes.
- [CVE Research guide](cve-research.md) for the research allowlist that also
  gates the OAST server host.

## Shipped scope and skip policy

**Final shipped state (as committed):**

| Area | Planned | Shipped |
|---|---|---|
| APT/Internal CLI manifests | 7 | **6**: `nmap_scan`, `impacket_action`, `bloodhound_collect`, `certipy_action`, `kerbrute_enum`, `winrm_powershell` (`netexec_action` lands with Task 5; `evil_winrm_exec` omitted, see skip table) |
| Web Phase 2 CLI manifests | 11 | **4**: `naabu_scan`, `nikto_scan`, `gitleaks_scan`, `trufflehog_scan` |
| Internal tools | 2 | **2**: `interactsh_poll` (OAST control plane) and `payload_lookup` (local curated payloads) |
| Pack images registered lazily | 4 pack images + `rtnet:local` | `pwnix-tools-apt:local`, `pwnix-tools-web2:local`, `pwnix-oast:local`, `pwnix-data:local` (plus `rtnet:local` in the L3 gateway guide); optional `pwnix-tools-browser:local` is **not** built/registered |
| Curated datasets | 6 IDs | **6**: `dir-small`, `dir-medium`, `dns-small`, `users-small`, `passwords-small`, `payloads-index` |

**Skip policy (exact):** *keep a manifest only if the pinned image build and
help/version output are verified in dind; otherwise omit the manifest and
record the exact skip reason; never ship placeholder manifests or placeholder
checksums.* The machine-readable skip lists are
`toolcatalog.APTSkippedManifests`, `toolcatalog.Web2SkippedManifests()` and
`sandbox.SkippedToolCapabilities()`; tests assert they stay documented and
non-empty where applicable.

Deferrals that are **documented in shipped manifests** rather than skipped
manifests:

- Nmap NSE: only the eight allowlisted scripts are installed (`http-title`,
  `http-headers`, `smb-os-discovery`, `smb-security-mode`, `smb2-security-mode`,
  `ldap-rootdse`, `ssl-cert`, `krb5-enum-users`); optional `vulners` (needs API key)
  and `vulscan` (GPL-3.0 offline CSV not bundled) are excluded.
- Certipy: action allowlist is `find`/`enum_ca`/`auth`. Pinned Certipy 5.1.0
  does not expose `-stdout`/`-json` for `ca`, `req` or `account` (and `account`
  requires positional CRUD arguments), so those actions are rejected before a
  container starts. PFX/private-key material is staged only for the fixed auth
  helper; PFX/ccache outputs are never collected.
- Kerbrute: actions are `userenum` and `passwordspray`. Both require an explicit
  `dc`; the wrapper fixes single-thread execution and derives `--delay` from
  `rate`; only the curated `users-small`/`passwords-small` lists are accepted.
- Impacket: `GetNPUsers` is credential-mode only; unauthenticated wordlist-only
  mode was dropped because it required a credential placeholder without a
  `credential_ref`.

## Tool matrix (shipped manifests, internal tools, curated data)

All shipped manifests carry `requires_approval: true`, mandatory
`license`/`license_note`, a real `sha256:<64hex>` image Dockerfile checksum,
`attack_technique_ids` (1–8 unique IDs), `approval_class`, `action_classes`,
`gateway_protocols` for gateway manifests, and `sandbox_limits`.

| Tool / manifest | Pack | License | Verified manifest `license_note` | `attack_technique_ids` |
|---|---|---|---|---|
| `nmap_scan` | `apt-internal` | `Nmap Public Source License` | NPSL 0.95 (GPLv2-derived); internal-only, not redistributed by default; upstream NPSL notice bundled in pwnix-tools-apt:local at /usr/share/licenses/pwnix-tools-apt/nmap-NPSL.txt. The curated eight-script subset only is installed; vulners (requires API key) and vulscan (GPL-3.0 offline CSV not bundled) are excluded. | `T1046`, `T1595` |
| `impacket_action` | `apt-internal` | `Apache-2.0 (modified)` | Upstream Impacket LICENSE is a slightly modified Apache Software License; internal-only, not redistributed; upstream Impacket LICENSE bundled in pwnix-tools-apt:local at /usr/share/licenses/pwnix-tools-apt/impacket-LICENSE.txt. | `T1003.006`, `T1558.003`, `T1021.002`, `T1047` |
| `bloodhound_collect` | `apt-internal` | `MIT` | BloodHound.py MIT; internal-only; license at /opt/rt/licenses/bloodhound | `T1087.002`, `T1069.002`, `T1018`, `T1482` |
| `certipy_action` | `apt-internal` | `MIT` | Certipy MIT; internal-only; license at /opt/rt/licenses/certipy | `T1649` |
| `kerbrute_enum` | `apt-internal` | `Apache-2.0` | Kerbrute Apache-2.0; internal-only; license at /opt/rt/licenses/kerbrute. Actions: `userenum` and `passwordspray`. | `T1087.002` |
| `winrm_powershell` | `apt-internal` | `MIT` | pywinrm MIT + RT wrapper; internal-only; license at /opt/rt/licenses | `T1021.006`, `T1059.001` |
| `naabu_scan` | `web-phase2` | `MIT` | naabu 2.8.0 (projectdiscovery/naabu) MIT license; pinned musl release binary verified by SHA-256 and built into internal image pwnix-tools-web2:local; internal-only, not redistributed | `T1046` |
| `nikto_scan` | `web-phase2` | `GPL-3.0-only` | nikto 2.6.1 (sullo/nikto) GPL-3.0-only verified from upstream COPYING; internal-only, not redistributed by default; pinned commit source built into pwnix-tools-web2:local | `T1190`, `T1595.002` |
| `gitleaks_scan` | `web-phase2` | `MIT` | gitleaks 8.30.1 (gitleaks/gitleaks) MIT license; pinned release binary verified by SHA-256 and built into internal image pwnix-tools-web2:local; internal-only, not redistributed | `T1552.001` |
| `trufflehog_scan` | `web-phase2` | `AGPL-3.0` | trufflehog 3.100.2 (trufflesecurity/trufflehog) AGPL-3.0; internal-only, not redistributed by default; pinned release binary verified by SHA-256 and built into internal image pwnix-tools-web2:local | `T1552.001` |
| `interactsh_poll` (internal tool) | `web-phase2` | `MIT` | interactsh 1.4.1 (projectdiscovery/interactsh) MIT license; OAST client runs in the rtw control plane only; operator token is DB-encrypted and never passed to sandboxes | `T1190` |
| `payload_lookup` (internal tool) | `curated-data` | not set in tool metadata | Internal tool `InternalToolSpec` currently sets no `license`/`license_note` or `attack_technique_ids`; the curated `payloads-index` dataset and every citation carry `license:"MIT"` (PayloadsAllTheThings MIT). See "Known gaps and limitations" below. | none set (omitted) |
| SecLists curated datasets (`pwnix-data:local`) | `curated-data` | `MIT` | SecLists commit `5f007371eecc99c4a2c335b806f78cf5fc03cf57`; upstream LICENSE bundled at `/opt/pwnix-data/licenses/SecLists-LICENSE.txt`; bounded subsets only; image labels record MIT | n/a |
| PayloadsAllTheThings curated datasets (`pwnix-data:local`) | `curated-data` | `MIT` | PayloadsAllTheThings commit `40ec65b3d4b2d48f7879791ef5066b4e481f42cb`; upstream LICENSE bundled at `/opt/pwnix-data/licenses/PayloadsAllTheThings-LICENSE.txt`; bounded allowlisted docs/index only; image labels record MIT | n/a |
| `pwnix-oast:local` (operator-only server image) | — | `MIT` | interactsh-server 1.4.1 (MIT) from pinned release; image is built lazily for operator runbook/smoke only, is never started at worker startup, and is never the internal OAST client used in a sandbox | n/a |

### Risk, approval, roles, network mode and runtime limits

| Tool | Class / risk | Network mode | `approval_class` / `action_classes` | Allowed roles | Timeout / max output | `sandbox_limits` (Mem/CPU/Pids) |
|---|---|---|---|---|---|---|
| `nmap_scan` | `apt` / `high` | `gateway` (`tcp`) | `recon` / `_default: recon` | recon, analyst, exploit, verifier | 180s / 262144 B | 256 MiB / 0.5 / 256 |
| `impacket_action` | `apt` / `high` | `gateway` (`tcp`) | `credential_access` / `secretsdump: credential_access`, `GetNPUsers: credential_access`, `GetUserSPNs: credential_access`, `smbclient_ls: auth_check`, `wmiexec: remote_exec` | analyst, exploit, verifier | 180s / 262144 B | 256 MiB / 0.5 / 256 |
| `bloodhound_collect` | `apt` / `high` | `gateway` (`tcp`, `udp`; 88 tcp+udp, 389/445 tcp) | `ad_graph` / `_default: ad_graph` | recon, analyst, exploit | 300s / 2097152 B | 512 MiB / 0.5 / 256 |
| `certipy_action` | `apt` / `high` | `gateway` (`tcp`, `udp`; find/enum_ca 389/636 tcp, auth +88 tcp+udp) | `adcs_abuse` / `find: adcs_abuse`, `enum_ca: adcs_abuse`, `auth: adcs_abuse` | recon, analyst, exploit | 180s / 1048576 B | 256 MiB / 0.5 / 256 |
| `kerbrute_enum` | `apt` / `high` | `gateway` (`tcp`, `udp`) | `kerberos_abuse` / `userenum: kerberos_abuse`, `passwordspray: credential_access` | recon, analyst, exploit | 600s / 1048576 B | 256 MiB / 0.5 / 256 |
| `winrm_powershell` | `apt` / `high` | `gateway` (`tcp`) | `remote_exec` / `_default: remote_exec` | recon, analyst, exploit, verifier | 120s / 1048576 B | 256 MiB / 0.5 / 256 |
| `naabu_scan` | `active` / `high` | `gateway` (`tcp`) | `scan` / `_default: scan` | recon, analyst, exploit | 300s / 262144 B | 512 MiB / 0.5 / 256 |
| `nikto_scan` | `active` / `high` | `proxy` | `web_scan` / `_default: web_scan` | recon, analyst, exploit | 180s / 262144 B | 512 MiB / 0.5 / 256 |
| `gitleaks_scan` | `passive` / `medium` | `offline` | `scan` / `_default: scan` | recon, analyst | 180s / 262144 B | 512 MiB / 0.5 / 256 |
| `trufflehog_scan` | `passive` / `medium` | `offline` | `scan` / `_default: scan` | recon, analyst | 180s / 262144 B | 512 MiB / 0.5 / 256 |
| `interactsh_poll` | `web_research` / `high` | `local` (control plane only, no sandbox) | `web_scan` / `_default: web_scan` | analyst, exploit, verifier | internal tool default | n/a |
| `payload_lookup` | `kb` / `low` | `local` (no sandbox/network) | `kb` / `_default: kb` | recon, analyst, exploit, verifier | internal tool default | n/a |

Manifest `uses_credentials: true` is set for `impacket_action`,
`bloodhound_collect`, `certipy_action` and `winrm_powershell`.
`kerbrute_enum` declares `data_inputs: ["users-small", "passwords-small"]`
(direct curated dataset IDs); Kerbrute never receives vault credential
material. All other shipped CLI manifests are credential-free.

Each shipped CLI manifest's `checksum` is the real SHA-256 of its image
Dockerfile: APT manifests
`sha256:7e5df405a1e02272f945883565b4092d0a75ffadf2e4302c73bc71ef7565e6b1`;
Web Phase 2 manifests
`sha256:5b29b3ea4b269d0248a2133151fd3f4745dfeb65f18c117c77b24a7b0f0d5856`.

## Approval and action policy

New pack names are `apt-internal`, `web-phase2`, `curated-data`. The catalogue
classes include `apt` (final classes also keep `internal`, `passive`, `active`,
`web_research`, `intel`, `kb`, with later workstreams adding their own classes);
risks include `critical` alongside `low`, `medium`, `high`.

`toolcatalog.ActionPolicyForManifest(manifest, validatedArgs)` resolves the
effective policy used by policy evaluation, toolexec, approval hashing and the
API/UI:

- Validates risk, class, lab profile, network mode and gateway protocols; an
  invalid value fails closed.
- Determines `actionKey`: `validatedArgs["action"]` when the schema declares
  an `action` property (missing/non-string/empty or not in the schema enum is
  an error), otherwise `_default`.
- Resolves `approval_class` from `action_classes[actionKey]`, then
  `action_classes["_default"]`, then `approval_class`; `action_classes` keys
  must be in the schema action enum or exactly `_default` (action-less schemas
  allow only `_default`); values must be valid approval classes.
- Escalates effective risk to at least `high` for dangerous approval classes:
  `credential_access`, `credential_dump`, `remote_exec`, `adcs_abuse`,
  `kerberos_abuse`, `ad_graph`, `cloud_write`, `c2_listener`, `persistence`,
  `destructive`, `l2_poisoning`, `pivot_tunnel`.
- Sets `requires_approval` when the manifest flag is true, effective risk is
  `high`/`critical`, class is `apt`, or the approval class is dangerous.

Policy evaluation (`internal/policy.Evaluate`) then applies, in order:
engagement authorized window; pack/tool allowlist denial (denial always wins);
unknown approval mode/risk denial; `critical` risk, class `apt`, and dangerous
approval classes **always require approval** under both `risk_based` and
`strict`; `strict` requires approval for every remaining tool; `risk_based`
requires approval for high and medium risk tools (all M6 CLI manifests also set
`requires_approval: true`); `payload_lookup` (low-risk `kb`, local) is
auto-allowed under `risk_based` and requires approval under `strict`, subject
to the pack allowlist.

For gateway manifests, the engagement policy must also have
`l3_gateway_enabled=true`; otherwise the invocation is denied before container
creation (`ErrDenied`, or `ErrApprovalInvalid` when an approval ID is
supplied) and emits no `l3_gateway_unavailable` event. See the
[L3 Scope Gateway guide](l3-gateway.md).

### Approval proposal and hash

The approval row and UI show the exact stored argv (credential placeholders
become `<credential_ref>`, proxy placeholders `<redacted>`; no secret), image
ref/digest, scope rule count, effective risk/class/approval class/action key,
network mode, sandbox limits, and for gateway tools the canonical L3 policy
JSON, effective packet/connection/DNS caps, resolved IPs, matched scope rule
IDs and gateway protocols.

The canonical invocation hash is
`approvalhash.Compute(Binding)` — hex SHA-256 over
`"pwnix.approval.v1\x00"` plus canonical JSON (sorted keys, no HTML
escaping, no insignificant whitespace) binding: engagement ID, tool name,
canonical validated args, effective policy fields, image ref, image digest,
network mode, L3 policy JSON (gateway only; empty otherwise), credential
scope (`credential_ref`), account scope (`cloud_account_id`), action refs,
service refs, and extra fields including canonical sorted scope rules. Any
args/scope/caps/policy/image/digest change invalidates a pending approval with
`ErrApprovalInvalid`. Approvals expire after 15 minutes (`toolexec.ApprovalTTL`)
and are single-use (the linked invocation is claimed atomically).

### Gateway requirement (connect mode only)

Gateway manifests (`nmap_scan`, `impacket_action`, `bloodhound_collect`,
`certipy_action`, `kerbrute_enum`, `naabu_scan`) send every target through
`rtnet`:

- Targets must be IP/CIDR literals in the schema, or DNS hostnames for
  manifests that accept them (`bloodhound_collect` domain/dc, `certipy_action`
  target, `kerbrute_enum` domain/dc). Domain targets are resolved at execution
  time via `HostResolver`; zero/unresolvable answers or
  metadata/loopback/link-local/multicast/unspecified/broadcast answers deny
  before container creation. Private resolved IPs require a matched explicit
  domain/wildcard scope rule.
- Every target must match an include scope rule (`ip`/`cidr`/`domain`/
  `wildcard`) with explicit non-empty `Ports`. If the manifest schema declares
  a `ports` argument (`nmap_scan`, `naabu_scan`) its validated ports must be a
  subset of the matched scope ports; manifests without a `ports` argument use
  the scope rule's explicit ports. Missing/empty ports deny.
- Scope exclude rules are evaluated for every effective port; exclusions that
  cannot be represented as IP/CIDR in rtnet fail closed. At most 64 allow
  rules (and 64 DNS allow entries) per engagement; more fail closed. No
  allow rules fail closed.
- Tool containers run **connect mode only**: `--cap-drop=ALL`, no `NET_RAW`,
  non-root `65532:65532`, read-only rootfs, no proxy environment, attached only
  to the internal per-engagement L3 network, DNS at `.2`. SYN/raw-socket/OS
  fingerprinting/script-arg/arbitrary-flag modes are deferred/documented and
  not available.

## Strict schemas, fixed argv builders and parsers

Every argument is a separate argv element built by a registered fixed-argv
builder (`toolcatalog/args_apt.go`, `toolcatalog/args_web2.go` registered via
`RegisterArgBuilder`). Schemas are strict (`additionalProperties: false`) with
validators rejecting unknown fields, wrong types, bad enums, leading dashes in
value positions, NUL/CR/LF/control characters, path traversal, shell
metacharacters and oversize arrays/strings before any sandbox call. No shell
interpolation is used.

Parsers register via `toolexec.RegisterParser` (stdout) and
`toolexec.RegisterFileParser` (collected files); collect paths register via
`RegisterCollectFiles`. `ParseToolOutput` tries the registry before legacy
built-ins and applies built-in secret redaction plus the executor redactor.
`ParseToolOutputWithRedactor` and `ParseToolOutputFilesWithRedactor` add the
per-run credential/proxy redactor.

**`ParseToolOutputFiles(tool, files)` / `ParseToolOutputFilesWithRedactor`** is
registry-only and fail-closed: unknown tools return an error; collected file
paths must be clean, non-empty and traversal-free; caps are **max 8 files, 4
MiB per file, 12 MiB total** (matching sandbox collection limits); built-in
secret redaction is always applied to collected file bytes before the file
parser runs, and to parser result strings/values after parsing (the
`WithRedactor` variant additionally applies the per-run credential/proxy
redactor at both stages). Executor output prefers a successful file parser when
collected files exist and exit code is 0, otherwise it uses the per-action
stdout parser, and otherwise returns a sanitized snippet.

### APT/Internal tools

#### `nmap_scan`

- **Schema:** `targets` (array of 1–16 IP/CIDR strings, validated and
  canonicalized; duplicates are not rejected, unlike `naabu_scan`), `ports`
  (required validated port spec, max 128 chars), optional `service_detect`
  (bool), optional `scripts_ids` (array max 4, unique, enum
  from the eight installed NSE scripts above).
- **Fixed argv:** `/usr/bin/nmap -n -Pn -sT --reason -T3 --max-retries 2
  --host-timeout 30s -p <ports> -oX -` + optional `-sV --version-light` +
  optional `--script <comma-joined IDs>` + `--` + targets. No raw/SYN/OS
  scan, arbitrary scripts/script-args, input-file or output-file flags.
- **Parser:** `nmap-xml` (registered stdout parser). Strict bounded
  `encoding/xml`, rejects `<!ENTITY>` and any doctype other than
  `<!DOCTYPE nmaprun>`, input cap 4 MiB, normalized
  `{parser:"nmap-xml", hosts:[{address, hostnames[], ports:[{port, protocol,
  state, service, product, version, scripts?: [{id, output}]}]}], truncated}`
  with limits 200 hosts / 2000 ports and per-script/per-value bounds; text is
  sanitized and redacted.
- **Network:** gateway (`tcp`); connect mode only (`-sT`).

#### `impacket_action`

- **Schema:** required `action` enum [`secretsdump`, `GetNPUsers`,
  `GetUserSPNs`, `smbclient_ls`, `wmiexec`], required `target` (concrete IP
  only; hostnames rejected), required `credential_ref` (safe reference ID,
  1..128 chars), optional `share` (safe name, default `IPC$`, only for
  `smbclient_ls`), optional `command` (1..2048 chars, no NUL/CR/LF/control or
  leading dash; required iff `wmiexec`), optional `just_dc` (bool; allowed only
  for `secretsdump`). Strict `allOf` enforces `command` required for
  `wmiexec` and `just_dc: false` for every non-`secretsdump` action.
- **Action allowlist (exact):** `secretsdump`, `GetNPUsers`, `GetUserSPNs`,
  `smbclient_ls`, `wmiexec`. Excluded: `psexec`, `smbexec`, `atexec`,
  `dcomexec`, `ntlmrelayx`, `-hashes`, `-sam`, hive/file reads, arbitrary
  flags.
- **Fixed argv per action** (all require `credential_ref`; credential
  placeholders are resolved only at execution):
  - `secretsdump`: `/usr/local/bin/impacket-secretsdump -dc-ip <target>
    [-just-dc] {{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}@<target>`.
  - `GetNPUsers`: `/usr/local/bin/impacket-GetNPUsers -request -dc-ip
    <target> {{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}@<target>`
    (credential mode only).
  - `GetUserSPNs`: `/usr/local/bin/impacket-GetUserSPNs -request -dc-ip
    <target> {{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}@<target>`.
  - `smbclient_ls`: `/usr/local/bin/impacket-smbclient -inputfile
    /work/input/smbclient-ls.txt
    {{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}@<target>`, where
    the executor stages a read-only `0444` file containing
    `use <share>\nls\n`.
  - `wmiexec`: `/usr/local/bin/impacket-wmiexec
    {{PWNIX_CRED_DOMAIN}}/{{PWNIX_CRED_USER}}:{{PWNIX_CRED_PASSWORD}}@<target>
    <command>` (command is one argv element).
- **Parsers (per-action dispatch):** `impacket-secretsdump` (normalized
  principals/sections/counts with hashes, secrets and session keys masked
  `[REDACTED]`), `impacket-GetNPUsers` and `impacket-GetUserSPNs`
  (AS-REP/TGS hashes masked; principals/counts only), `impacket-smbclient`
  and `impacket-wmiexec` (sanitized bounded text, max 200 lines, 512
  runes/line).
- **Network:** gateway (`tcp`).

#### `bloodhound_collect`

- **Schema:** required `domain` (DNS hostname), required `credential_ref`,
  optional `dc` (DNS hostname; pinned BloodHound.py rejects IP `-dc`), optional
  `collection` enum [`Default`, `All`] default `Default`, optional `zip` bool
  default `false`.
- **Fixed argv / image wrapper:** `/usr/local/bin/bloodhound-collect -d
  <domain> -c <Default|All> -u {{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}} -p
  {{PWNIX_CRED_PASSWORD}} -op /work/out/bh [-dc <dc>] [--zip]`. The pinned wrapper
  strips upstream `--zip`, validates the fixed output prefix/collection, and
  normalizes timestamped
  outputs to `/work/out/bh/<kind>.json` (default: users, groups, computers,
  domains; `All` adds gpos, ous, containers) or `/work/out/bh.zip`. No shell
  interpolation.
- **Collection / parsers:** `bloodhound-summary` stdout parser consumes
  combined stdout+stderr (BloodHound logs counts to stderr) and returns
  `{users,groups,computers,domains,gpos,ous,containers,messages,truncated}`.
  File parser `bloodhound-files` (registered for `bloodhound_collect` and
  alias `bloodhound-files`) is invoked through `ParseToolOutputFiles`; it
  strictly validates 1–8 bounded JSON files under `/work/out/`, requires a
  top-level `data` array of objects, caps at 10,000 entries/file, and returns
  `{files:[{name,users,groups,computers,domains,gpos,ous,containers}],
  truncated}`. Collected files are stored as untrusted artifacts; max 8 files
  / 12 MiB total collection caps apply.
- **Network:** gateway (`tcp`, `udp`; per-port metadata grants 88 tcp+udp and 389/445 tcp only).

#### `certipy_action`

- **Schema:** required `action` enum [`find`, `enum_ca`, `auth`], required
  `target` IPv4 literal, required `credential_ref`, optional
  `auth_kind` (`password` default, `certificate` required for `auth`),
  `vulnerable_only` bool default `false` (find only), optional
  `cert_password_credential_ref` (auth only), `timeout_s` 5..180.
- **Allowlist/flags:** pinned Certipy 5.1.0 does not support `-stdout`/`-json`
  for `ca`, `req` or `account`, and `account` requires positional CRUD
  arguments, so those actions are rejected before a container starts. Fixed
  find/enum argv: `/opt/venv/bin/certipy find -u
  {{PWNIX_CRED_USER}}@{{PWNIX_CRED_DOMAIN}} -p {{PWNIX_CRED_PASSWORD}} -target <ipv4>
  -dc-ip <ipv4> -json -output /work/out/certipy [-vulnerable]`. The pinned
  image wrapper rewrites the fixed output prefix to a relative `certipy`
  prefix with cwd `/work/out`, producing `/work/out/certipy_Certipy.json`.
  `auth` uses the fixed `/opt/rt/bin/pwnix-certipy-auth.py --target <ipv4> --pfx
  /work/.rt/cert.pfx --cred-file /work/.rt/cred.json --json` helper.
- **Collect / artifacts:** find/enum collect only
  `/work/out/certipy_Certipy.json`; auth collects no file. Raw Certipy JSON is
  never persisted: the executor parses and sanitizes it before storing the
  artifact. `.pfx`, `.p12`, `.key`, `.pem`, `.ccache`, `.kirbi` files are
  explicitly rejected/never collected.
- **Parsers:** `certipy-json` stdout parser and file parser registered for
  `certipy_action` (and alias `certipy-json`) via `ParseToolOutputFiles`.
  Strict bounded (4 MiB input, max 500 findings), normalized
  `{parser:"certipy-json", findings:[{category,name,vulnerability,detail?}],
  objects:[...], status?, account?, error?, truncated}`. PFX/private
  key/certificate/ccache/NT-hash fields and >4 KiB base64 blobs are stripped.
- **Network:** gateway (`tcp`, `udp`; find/enum_ca only 389/636 tcp, auth adds
  88 tcp+udp for PKINIT).

#### `kerbrute_enum`

- **Schema:** required `action` enum [`userenum`, `passwordspray`], required
  `domain` (DNS hostname), required `dc` (IPv4 or hostname; IPv6 rejected),
  optional legacy `wordlist_id` enum [`users-small`, `passwords-small`],
  `users_wordlist_id` enum [`users-small`], `passwords_wordlist_id` enum
  [`passwords-small`], optional `rate` 1–50 (default 2) and `timeout_s` 10–600
  (default 300).
- **Wordlist invariants:** `userenum` defaults to `users-small` and rejects
  password lists; `passwordspray` requires an explicit `users-small` and
  `passwords-small` list.
- **Fixed argv:** `/opt/rt/bin/pwnix-kerbrute-run.sh <action> --domain <domain>
  --dc <dc> --rate <rate> --users /work/data/users-small` plus
  `--passwords /work/data/passwords-small` for passwordspray. The wrapper fixes
  `--threads 1` and derives `--delay` from the rate; the builder never passes
  raw paths.
- **Input staging:** curated direct dataset IDs `users-small` and
  `passwords-small` are staged read-only at `/work/data/<id>` (`0444`, uid/gid
  `65532`).
- **Parser:** `kerbrute-text` extracts valid/invalid usernames, `VALID LOGIN`
  principals (password hits are never echoed), errors and done counts; bounded
  ANSI/control-stripped redacted output with a 2,000 input-line cap.
- **Network:** gateway (`tcp` and `udp`); requires explicit scope port 88.

#### `winrm_powershell`

- **Schema:** required `target` (IPv4 or DNS hostname; IPv6 rejected),
  `credential_ref`, `script` (1–4096 bytes, no NUL) and optional `timeout_s`
  5–120 (default 120; the pinned helper runs at most 120s).
- **Fixed argv:** `/opt/rt/bin/pwnix-winrm-ps.py --host <target> --user
  {{PWNIX_CRED_USER}} --password {{PWNIX_CRED_PASSWORD}} --port 5985 --script-b64
  <base64(script)>`. Password material only; hash/ccache credentials fail
  closed.
- **Parser:** `winrm-ps` parses the wrapper's strict JSON
  `{status_code,stdout,stderr,error}`, strips ANSI/CLIXML, redacts secrets and
  bounds each stream.
- **Network:** gateway (`tcp`); requires explicit scope port 5985.

### Web Phase 2 CLI tools

#### `naabu_scan`

- **Schema:** required `targets` (array 1–16 unique IP/CIDR strings; hostnames
  rejected for gateway), required `ports` (validated port spec; explicit ports
  feed L3 allow rules).
- **Fixed argv (verified adaptions vs plan):** `/usr/local/bin/naabu
  -scan-type c -silent -json -disable-update-check -timeout 1000 -rate 10
  -c 1 -p <ports> -host <comma-joined targets>`. Pinned naabu 2.8.0 has no
  `-threads` flag and no positional target after `--`; connect mode requires
  no libpcap and no `NET_RAW`; no SYN/raw scan, no update check, no proxy.
- **Parser:** `naabu-jsonl` stdout parser; bounded/deduped results
  `{parser:"naabu-jsonl", results:[{ip,port,protocol,tls,timestamp}], total,
  truncated, malformed?, snippet?}`, max 500 results, malformed fallback is a
  sanitized/redacted JSON snippet.
- **Network:** gateway (`tcp`).

#### `nikto_scan`

- **Schema:** required `url` (http/https URL, validated `ValidateURLTarget`,
  max 2048 chars, no braces).
- **Fixed argv:** `/usr/local/bin/nikto -host <url> -Format json -output
  /work/out/nikto.json -nointeractive -nocheck -maxtime 120 -Pause 1 -useproxy
  {{PWNIX_PROXY_URL}}`. `-nocheck` disables the startup update/telemetry check
  verified to contact an external host; the proxy placeholder is resolved at
  execution time only and stored argv/approval show `<redacted>` with outputs
  redacted.
- **Collection / parsers:** collects `/work/out/nikto.json`; file parser
  `nikto-json` (registered for `nikto_scan`) and stdout parser `nikto-json`
  are bounded (max 50 hosts, 200 vulnerabilities), sanitize/redact strings,
  and normalize pinned plugin JSON shape `{parser:"nikto-json", hosts:[{host,
  ip, port, server_banner, ssl_info, start_time, end_time, vulnerabilities:
  [{id,references,method,url,msg}]}], total_findings, truncated, ...}`.
- **Network:** `proxy` (rtguard scope/rate enforcement, proxy URL injected
  env-only at runtime; not in stored argv).

#### `gitleaks_scan`

- **Schema:** required `input_artifact_id` (safe artifact ID, 1..128 chars).
- **Input staging:** artifact bytes are read (≤8 MiB) and extracted by
  `ExtractSourceArchive` (zip/tar/tar.gz; ≤8 MiB compressed, ≤1000 entries,
  2 MiB/file, 8 MiB total, 16 MiB gzip bound; rejects absolute/traversal/
  backslash/NUL/duplicates/symlinks/hardlinks/devices/bombs) into read-only
  `/work/input/...` files (mode `0444`, uid/gid `65532`).
- **Fixed argv:** `/usr/local/bin/gitleaks dir /work/input --no-banner
  --redact --report-format json --report-path /work/out/gitleaks.json
  --exit-code 0`. `--exit-code 0` prevents gitleaks' default exit 1 on leaks
  from failing the invocation before parsing.
- **Collection / parsers:** collects `/work/out/gitleaks.json`; file parser
  `gitleaks-json` (registered for `gitleaks_scan`) and stdout parser
  `gitleaks-json`; bounded 200 findings, `Secret` is always `[REDACTED]` and
  the raw secret is stripped from `Match`; malformed input falls back to a
  redacted snippet.
- **Network:** `offline` (`Offline: true`, internal offline network, no proxy,
  no URL/config/network flags).

#### `trufflehog_scan`

- **Schema:** required `input_artifact_id` (safe artifact ID).
- **Input staging:** same bounded `ExtractSourceArchive` staging as gitleaks
  to read-only `/work/input/...`.
- **Fixed argv:** `/usr/local/bin/trufflehog filesystem /work/input --json
  --no-verification --no-update --concurrency 1` (no network verification or
  update checks).
- **Parser:** `trufflehog-jsonl` stdout parser ignores structured info logs;
  bounded 200 findings with detector/file/line/verified/decoder and fixed
  `redacted:"[REDACTED]"`; it never emits `Raw`, `RawV2`, `SecretParts` or
  `Redacted` field values. For `trufflehog_scan`, the executor stores the
  parser-normalized redacted output as the run stdout artifact instead of raw
  tool JSON.
- **Network:** `offline` (`Offline: true`).

### Internal tool: `interactsh_poll` (self-hosted OAST)

`interactsh_poll` is registered in the shared internal-tool registry
(`internal/engine/oasttools.go`), never launches a sandbox, and generates no
L3 gateway rules.

- **Schema (strict):** `action` enum [`register`, `poll`]; optional
  `correlation_id` matching `^[A-Za-z0-9_-]{1,64}$`, required iff
  `action=="poll"` and forbidden for `register`.
- **Policy:** pack `web-phase2`, class `web_research`, risk `high`, network
  `local`, approval class `web_scan` (`_default: web_scan`), roles `analyst`,
  `exploit`, `verifier`; requires approval on every invocation; approval hash
  binds tool+args+policy and never a token.
- **Settings/UI:** `GET/PUT /api/v1/settings/oast` and **Settings → Tools →
  OAST / Interactsh** card. Stored in the generic settings table key
  `oast.config` as JSON `{enabled, server_url, token_encrypted,
  allow_private}`; the token is write-only, sealed with AES-256-GCM via
  `secrets.Sealer` (base64), never returned by GET/PUT/audit/logs/args/events,
  and preserved when omitted or empty on PUT. `GET` returns only
  `{enabled, server_url, allow_private, token_set}`. PUT records audit event
  `oast_settings_updated` with `{enabled, server_url, allow_private,
  token_set}`; token state is reported only via `token_set` (never the token
  or ciphertext).
- **Server URL/SSRF validation:** `https://` required for public hosts;
  `http://` allowed only when `allow_private:true` and the target is
  loopback/RFC1918/lab hostname (`.localhost`, `.local`, `.lab`, `.internal`,
  `.lan`, `.home.arpa`, single-label Compose names, `.test` for http lab);
  private/loopback addresses or lab hostnames require `allow_private`; metadata
  hostnames (`metadata`, `metadata.google.internal`, `metadata.goog`,
  `instance-data`, `instance-data.ec2.internal`) and metadata/link-local/
  unspecified/multicast/broadcast/CGNAT/reserved/NAT64-embedded dangerous
  addresses are always rejected; userinfo/path/query/fragment rejected; port
  must be 1..65535; TLS verification enabled; 15s timeout; 1 MiB response body
  cap; redirects rejected; dialer connects only to validated resolved IPs (no
  DNS rebinding); strict JSON decoding.
- **Research allowlist:** the OAST server host must be explicitly present in
  the existing CVE research allowlist (`intel.LoadResearchAllowlist`, from
  `IntelSettings.ResearchAllowlistJSON`, fallback built-in defaults). OAST
  validation applies an **exact normalized-host match** (wildcard suffix
  matching is not applied by OAST validation). A missing host causes HTTP 400
  `server_url host is not in the research allowlist` on PUT and a structured
  `oast_allowlist_denied` tool status.
- **Protocol:** pinned interactsh-server 1.4.1 behavior verified against
  upstream source and exercised with a protocol-accurate fixture server:
  `POST /register` with JSON `{public-key, secret-key, correlation-id}` and raw
  `Authorization: <token>` (RSA-2048 PKIX public key base64 inside a PEM block
  labeled `RSA PUBLIC KEY`), `GET /poll?id=<correlation>&secret=<secret>`
  returning RSA-OAEP (SHA-256) wrapped AES-256-CTR encrypted interactions.
  Register replies include `correlation_id`, `server_host`, `nonce`,
  `callback_host` (`<correlation><nonce>.<host>`) and never include the token
  or poll secret. Sessions are in-memory only, capped at 128, TTL 12h.
- **Output/statuses:** structured JSON statuses `oast_registered`,
  `oast_polled`, `oast_disabled`, `oast_unavailable`,
  `oast_allowlist_denied`. Poll results are bounded to 100 interactions,
  sanitized/redacted, marked `untrusted:true`, and carry citations
  `{source:"interactsh", correlation_id, server_host}`; the engine wraps the
  output as untrusted data. Register output `callback_host`/`nonce` lets the
  agent build callback URLs. Audit events `oast_registered`/`oast_polled`
  contain no token/secret.
- **Self-hosted server image:** `pwnix-oast:local` bundles pinned
  `interactsh-server` 1.4.1 (MIT) with entrypoint
  `/usr/local/bin/interactsh-server` and default `CMD ["-h"]`; it is **not**
  auto-started or wired into compose startup. Operators run it manually for
  the OAST runbook/smoke, configure a public/lab `server_url` and token in
  Settings → Tools → OAST, and ensure callback reachability outside the
  sandbox.

### Internal tool: `payload_lookup` (curated data)

- **Policy:** pack `curated-data`, class `kb`, risk `low`, network `local`,
  approval class `kb` (`_default: kb`), roles `recon`, `analyst`, `exploit`,
  `verifier`; auto-allowed under `risk_based`, approval required under
  `strict`; pack allowlist applies. It does not launch a sandbox, never touches
  the network, and never executes payloads. Its approval hash binds the pinned
  `payloads-index` source commit + SHA-256.
- **Schema (strict):** `query` string 1..256 chars (trimmed, no control
  chars, valid UTF-8); optional `category` enum [`xss`, `sqli`, `ssrf`,
  `command-injection`, `file-inclusion`, `directory-traversal`, `ssti`,
  `graphql-api`]; optional `limit` integer 1..10 (default 5).
- **Behavior:** lazily loads only the `payloads-index` dataset through the
  configured provider (`sandbox.Manager.ReadDataFile` in production), strictly
  validates the index (license MIT, bounded entries/headings/snippets),
  searches titles/headings/snippets case-insensitively, filters by category,
  returns bounded snippets (≤2 KiB each), output capped at 32 KiB, redacted.
- **Untrusted behavior:** response is `{query, category?, limit, total,
  truncated?, trust:"untrusted", results:[{category,file,title,snippet,
  citation:{category,file,title,source_commit,sha256,license:"MIT",
  trust:"untrusted"}}]}`; the engine also wraps the tool result in per-run
  untrusted delimiters for the model. `/api/v1/tools` lists it with
  `internal:true` and policy metadata.
- **Metadata gap:** `payload_lookup`'s `InternalToolSpec` currently does not
  populate `license`, `license_note` or `attack_technique_ids`, so
  `/api/v1/tools` omits those fields for this tool; the curated index/citation
  still carries `license:"MIT"`.

### Parsers summary

| Parser kind | Registered names / keys | Notes |
|---|---|---|
| Stdout parsers | `nmap-xml`, `netexec-json`, `netexec-text`, `impacket-secretsdump`, `impacket-GetNPUsers`, `impacket-GetUserSPNs`, `impacket-smbclient`, `impacket-wmiexec`, `bloodhound-summary`, `certipy-json`, `kerbrute-text`, `winrm-ps`, `naabu-jsonl`, `nikto-json`, `gitleaks-json`, `trufflehog-jsonl` | Registered in package `init()`; unknown parser fails/falls back safely. `netexec-json` is used by `netexec_action`: pinned NetExec 1.5.1 has no `--json`, so it accepts the stable nxc text status lines (and pre-normalized JSON) and emits a whitelisted normalized schema covering users/groups/computers/shares/password_policy/auth/command_output. NetExec's gateway port map is protocol-keyed with exact TCP ports (445/389/5985/1433/22); live gateway executions are single-target and `gateway_target_args=["targets"]` keeps an auth `domain` from being treated as a destination. |
| Stdout parsers registered for future/contract only | `evil-winrm-text` | No manifest references it (evil-winrm manifest skipped because pinned 4.1 has no non-interactive flag); fixtures/contract tests only. |
| File parsers (`ParseToolOutputFiles` keys) | `bloodhound_collect`, `bloodhound-files`, `certipy_action`, `certipy-json`, `nikto_scan`, `gitleaks_scan` | Registry-only; fail closed on unknown tool, invalid path, >8 files, >4 MiB/file or >12 MiB total. |
| Collect-path resolvers | `bloodhound_collect` (`/work/out/bh.zip` or 4/7 JSON files), `certipy_action` (`/work/out/certipy_Certipy.json`), `nikto_scan` (`/work/out/nikto.json`), `gitleaks_scan` (`/work/out/gitleaks.json`) | Allowlisted `/work/out/...` paths only. |

### Sandbox hardening and runtime caps

Tool containers run non-root `65532:65532`, `--cap-drop=ALL`,
`no-new-privileges`, read-only rootfs, tmpfs `/tmp` (`rw,noexec,nosuid,size=64m`),
an anonymous `/work` volume (removed together with the container using
`force=1&v=1` on every path), no host mounts/Docker socket, no secrets in the
environment (`PWNIX_GUARD_*`, `PWNIX_RTNET_*`, provider/API keys and secret-like env
names are filtered), and proxy env only for proxy-mode tools. Gateway tools
additionally have no proxy env, no caller-supplied DNS override (DNS is pinned
to gateway `.2`), and no `NET_RAW`.

Executor defaults: 512 MiB memory, 0.5 CPU, 256 pids. Manifest
`sandbox_limits` are schema-bounded (`memory_bytes` 64 MiB..4 GiB, `nano_cpus`
0.05..2.0, `pids_limit` 32..2048); the executor clamps effective pids to 1024
and records requested/clamped values in the `sandbox_limits` event and
proposal. Timeout is `timeout_max_s` (clamped by optional schema `timeout_s`,
never above the manifest maximum); stdout/stderr are output-capped. Collected
files are stored as untrusted artifacts with provenance
`tool:<name>:out:<relative file>`.

## Credential boundary and V2 U1 vault integration

- APT manifests use only `credential_ref` (a safe opaque ID; never a secret,
  never `creds_ref`/`cloud_creds_ref`). `uses_credentials:true` manifests
  require a `credential_ref` schema property; raw passwords/hashes/NThashes
  are never accepted as arguments.
- The only allowlisted runtime placeholders are `{{PWNIX_CRED_USER}}`,
  `{{PWNIX_CRED_DOMAIN}}`, `{{PWNIX_CRED_PASSWORD}}`, `{{PWNIX_CRED_NTHASH}}` and
  `{{PWNIX_PROXY_URL}}`; unknown `{{...}}` tokens are rejected. Builders emit
  placeholders; stored canonical args, normalized/stored argv, proposed
  actions, approvals, events, errors, artifacts, parser outputs and logs
  contain `<credential_ref>`/`<redacted>` or `[REDACTED]`, never the secret.
- At execution time only, `CredentialResolver.ResolveCredential(ctx,
  engagementID, credentialRef)` returns `CredentialMaterial{User, Domain,
  Password, NTHash, Files map[string][]byte}`. The executor substitutes
  runtime argv/credential files, requires every placeholder-used field,
  fails closed on empty/error material, and fails closed for hash-only material
  (`NTHash` without `Password`) when the runtime argv needs
  `{{PWNIX_CRED_PASSWORD}}`. Resolver error text is never propagated.
- Resolver-provided files are bounded (≤8 files, ≤1 MiB each, ≤4 MiB total),
  staged at random `/work/creds/<24hex>` paths with mode `0400` uid/gid
  `65532` in the ephemeral container (removed with the container and anonymous
  volume), and their contents/resolved values are added to the per-run
  redactor applied to stdout/stderr, collected files, parser inputs/results,
  artifacts, events and returned errors. Structural JSON keys and markers are
  protected from accidental corruption.
- **Production M6 wiring:** `cmd/pwnixw/main.go` sets
  `Executor.CredentialResolver = nil` intentionally. Therefore every
  credential-requiring action (`impacket_action` all actions,
  `bloodhound_collect`, `certipy_action`) fails closed with
  `credential_unavailable` before approval/network/container creation until
  **V2 U1 Task 15** wires the vault-backed resolver into the same
  `CredentialResolver` seam. Fake resolvers are used only in tests; no secret
  is persisted.
- The OAST token follows a separate boundary: sealed in the DB setting and used
  only by the `rtw` control plane; it is never sent to a sandbox, placed in
  tool args, approval hashes, audit payloads, logs or error strings.

## Curated data (`pwnix-data:local`)

`toolcatalog/data.go` defines six fixed dataset IDs. All are pinned to real
upstream commits and verified SHA-256 values; `ValidateDataCatalog` enforces
unique IDs, safe relative paths, allowlisted categories, per-file caps and a
25 MiB total catalog cap.

| Dataset ID | Source / catalog path | Category | Max bytes | SHA-256 | License |
|---|---|---|---|---|---:|---|
| `dir-small` | SecLists `Discovery/Web-Content/common.txt` → `seclists/dir-small.txt` | `directory-traversal` | 262144 | `47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a` | MIT |
| `dir-medium` | SecLists first 20,000 lines of `Discovery/Web-Content/raft-small-words.txt` → `seclists/dir-medium.txt` | `directory-traversal` | 2097152 | `2cd8c7b89a9981abeb9edae42e7aff923fb43f626d4887fe1689b2dc7e92950f` | MIT |
| `dns-small` | SecLists `Discovery/DNS/subdomains-top1million-5000.txt` → `seclists/dns-small.txt` | `ssrf` | 131072 | `e331367c140298cb179114fdeefa78f58f696219f0dec017a28bb79487cfcf19` | MIT |
| `users-small` | SecLists first 2,000 lines of `Usernames/xato-net-10-million-usernames.txt` → `seclists/users-small.txt` | `command-injection` | 262144 | `8aa737d5cdf42c19b11afe1deb392ae15d3bd8f90d2608b5b63860f28c2c7c6e` | MIT |
| `passwords-small` | SecLists `Passwords/Common-Credentials/xato-net-10-million-passwords-10000.txt` → `seclists/passwords-small.txt` | `command-injection` | 524288 | `c63d5e4ccc31344d662583cc39ca4bd5bd20517ff1d24501f0c4e0c22d9b722a` | MIT |
| `payloads-index` | PayloadsAllTheThings generated index → `payloads/payloads-index.json` | `xss` | 2097152 | `88752c53579ac4d6765446a8aa6f46514190bfa4a996b4b35dd9144a9c239588` | MIT |

Pinned source builds (verified in `docker/data-pack.Dockerfile` and the
embedded copy in `internal/sandbox/datapack.go`):

- **SecLists** commit `5f007371eecc99c4a2c335b806f78cf5fc03cf57`; commit
  tarball SHA-256
  `4dbaf5eaac0a06963cb0ddc66b841d654f97adf2efed526598f0f7a4ab4f1b20`.
- **PayloadsAllTheThings** commit `40ec65b3d4b2d48f7879791ef5066b4e481f42cb`;
  commit tarball SHA-256
  `391e1a9b69b7cd84384470f4ab8cc044090261024988449a8f7f10fb75a072ec`.
- Allowlisted PayloadsAllTheThings content covers all 8 categories
  (`xss`, `sqli`, `ssrf`, `command-injection`, `file-inclusion`,
  `directory-traversal`, `ssti`, `graphql-api`) with 51 docs plus per-file
  SHA-256 verification; the index and all dataset files total 57 files
  (~1.1 MiB) under `/opt/pwnix-data/files`, enforced ≤25 MiB at build. The first
  build downloads the ~711 MB transient SecLists tarball; archives/build
  scratch are removed before the final stage. Upstream MIT LICENSE files are
  bundled under `/opt/pwnix-data/licenses/`.
- Image `pwnix-data:local` checksum:
  `sha256:d78c67ea683e328d80972728c2ab8489983637bd013d1e0f86ac1c5f20589038`
  (SHA-256 of the Dockerfile). It runs `USER 65532:65532`, files mode `0444`,
  directories `0555`, read-only-rootfs compatible.

**Staging into tools:** `Executor` stages every manifest `data_inputs` field
by resolving the dataset ID through `toolcatalog.GetDataSet`/`ValidateDatasetID`
and calling `DataStager.StageDataset` (production `datatools.Stager{Reader:
manager}`). At most 2 unique datasets are staged per invocation; bytes must
be ≤ the dataset `MaxBytes`; each is uploaded to `/work/data/<id>` via
`ReadOnlyFiles` with mode `0444` and uid/gid `65532` (read-only). Events only
record dataset IDs (`data_staged`); content is never placed in events/logs.
`kerbrute_enum` stages direct dataset IDs `users-small` and `passwords-small`
this way.

**Data helper:** `sandbox.Manager.ReadDataFile(ctx, datasetID)` validates the
ID/path, lazily ensures `pwnix-data:local`, then runs a temporary container with
fixed argv `["/bin/cat", "/opt/pwnix-data/files/<catalog path>"]`, user
`65532:65532`, read-only rootfs, `network none`, `cap-drop ALL`,
`no-new-privileges`, 64 MiB memory / 64 pids / 0.25 CPU, no env/mounts. It
enforces `MaxBytes`, removes the helper with `force=1&v=1` on every path, and
caches results in a bounded (≤32 MiB) in-memory cache returning defensive
copies.

## Pinned images, checksums, architecture and lazy build workflow

All M6 images use the digest-pinned base
`alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`.
They are built **lazily inside dind** on first use; `EnsureImages`/worker
startup never builds them. `Manager.EnsureToolImage(imageRef)` checks
`ImageInspect`; if absent, it takes a per-image build lock, pulls the
digest-pinned base if needed, sends a tar build context with the embedded
Dockerfile/BuildFiles to Docker, verifies the image exists, and returns a
clear error on failure without affecting startup or other images. Unknown image
refs fail closed if no lazy builder is registered. Every tool binary/archive
is downloaded from a pinned URL/version/commit with SHA-256 verification at
build time (or pinned Alpine package versions), with no `curl | sh`,
unpinned downloads or guessed hashes; Dockerfile checksums are asserted in
tests and match manifests.

| Image ref | Dockerfile checksum (real SHA-256) | Pinned tools/versions | Build files | Real verification status |
|---|---|---|---|---|
| `pwnix-tools-apt:local` | `sha256:7e5df405a1e02272f945883565b4092d0a75ffadf2e4302c73bc71ef7565e6b1` | nmap 7.97-r0 (+ `nmap-nselibs=7.97-r0`, eight curated NSE scripts); impacket 0.13.1; NetExec 1.5.1 (from pinned GitHub source tarball + oscrypto/pyNfsClient commits); certipy-ad 5.1.0; bloodhound 1.9.0; kerbrute 1.0.3 (amd64 official binary; arm64 built from pinned source with pinned Go 1.24.13-r0); evil-winrm 4.1 + 17 pinned gems; pywinrm 0.5.0 + requests-ntlm 1.3.0; Python 3.12.16 venv; Ruby 3.4.13-r0 | `apt-build-requirements.txt`, `apt-requirements.txt`, `apt-gems.txt`, `bloodhound-collect.py`, `certipy-wrapper.py`, `pwnix-winrm-ps.py`, `pwnix-impacket-smbclient-ls.py`, `pwnix-kerbrute-run.sh`, `pwnix-certipy-auth.py` | U2 Task 3 extended the canonical image in place; real-dind `TestAPTToolImagesBuildLive` **PASS** on `linux/arm64` (66.41s, unique temp tag; nmap 7.97, nxc 1.5.1, certipy v5.1.0, kerbrute `Version: dev`, evil-winrm v4.1, pywinrm 0.5.0) including 8 NSE/allowlist/licenses/helper smoke. Certipy 5.1.0 `auth` lacks `-stdout`/`-json`; `pwnix-certipy-auth.py` uses fixed `-pfx`/optional `-password`/`-dc-ip`/`-no-save`/`-no-hash` and sanitized JSON (plan amendment). U2 Task 7 adds build-time `certipy find -h` checks for `-json`/`-output`/`-target`/`-dc-ip`/`-vulnerable`. |
| `pwnix-tools-web2:local` | `sha256:5b29b3ea4b269d0248a2133151fd3f4745dfeb65f18c117c77b24a7b0f0d5856` | naabu 2.8.0; dalfox 3.3.0; interactsh-client 1.4.1; gobuster 3.8.2; amass 5.1.3; proxify 0.0.16; gitleaks 8.30.1; trufflehog 3.100.2; WhatWeb 0.6.4 (commit `d279d93042d034f3fd29d5a893d44ccc0595d3f8`); nikto 2.6.1 (commit `d201dac320fc5187eac75e723dd07a716196ec5a`); Ruby/Perl pinned Alpine packages; 10 CLI tools (only 4 exposed by manifests) | Dockerfile only (embedded) | Task 7 host-Docker arm64 build + hardened runtime smoke **PASS** (all 10 tools versions/help/offline flags; naabu connect without libpcap); Task 10 real-dind `TestWeb2ToolImageBuildInDind` **PASS** (62.47s, rebuilt/reused with anonymous `/work` volume; `/work/out` ownership and gitleaks/nikto output writes verified). |
| `pwnix-oast:local` | `sha256:5a626fcf21484743b8d25fa32ba2d2862db89b7dc56c75cb80eb219668344b86` | interactsh-server 1.4.1 (MIT) | Dockerfile only (embedded) | Task 7 host-Docker arm64 build (`pwnix-oast:verify`) + hardened runtime smoke **PASS** (`-version` 1.4.1, help exit 0, default run prints help and exits, uid 65532, read-only rootfs). Guarded real-dind `TestOASTImageBuildInDind` was not enabled/run (`PWNIX_DIND_IMAGE_BUILD` unset). |
| `pwnix-data:local` | `sha256:d78c67ea683e328d80972728c2ab8489983637bd013d1e0f86ac1c5f20589038` | SecLists + PayloadsAllTheThings pinned commits above; 57 dataset files | `payloads-index.py` | Task 8 real-dind build + hardened smoke **PASS** (initial ~207.5s; cached 0.79s): uid 65532, read-only rootfs, manifest, 57 files, `payloads.sha256`, licenses; `ReadDataFile` staged all 6 datasets matching catalog SHA-256. |
| `pwnix-tools-browser:local` | — | (gowitness/Chromium) | — | **Not built, not registered, no Dockerfile.** See skipped table. |

**Architecture note:** real Docker builds/tests were executed on
`linux/arm64` (the host/dind architecture). amd64 binary/archive SHA-256
values were computed from real downloaded artifacts and checked against
upstream checksum files (and requirements hashes sourced from live PyPI), but
amd64 binaries were not executed under emulation. Kerbrute arm64 is compiled
from the pinned source tarball with module verification via its `go.sum`
because upstream publishes no `linux_arm64` release asset; x86_64 uses the
official release binary.

> **Stale image warning:** `EnsureToolImage` only checks whether the image tag
> exists in dind; it does not compare the Dockerfile checksum or rebuild an
> existing tag. After a Dockerfile/checksum change, remove the old tag in dind
> (or use a fresh dind data volume) before rebuilding. The guarded
> `Test*Image*InDind` tests call the same lazy builder, so a stale tag can make
> them smoke an old image.

### Lazy build/verification workflow (Docker-only)

Use the compose `gotool-dind` profile service (attached to `dind-net`, no host
Docker socket) and set the explicit guard variable:

```sh
COMPOSE_PROJECT_NAME=pwnix docker compose --profile dind run --rm \
  -e PWNIX_DIND_IMAGE_BUILD=1 gotool-dind \
  sh -c 'go test ./internal/sandbox -run TestBuildToolImageInDind -count=1 -v'
```

Equivalent guards: `TestWeb2ToolImageBuildInDind`,
`TestOASTImageBuildInDind`, `TestBuildDataImageInDind` in
`internal/sandbox`. Without `PWNIX_DIND_IMAGE_BUILD=1` they print a clear `SKIP`.
For a real-dind L3 smoke see the [L3 guide](l3-gateway.md). Do not use host
`go`/`node`/`npm` or host Docker socket for tool runs; all normal verification
goes through `gotool`/`gotool-dind` compose services.

## Skipped tools and images (exact observed reasons)

These tools are **not** shipped as manifests/parsers. The exact reasons are
taken from `toolcatalog.APTSkippedManifests`, `toolcatalog.Web2SkippedManifests()`
and `sandbox.SkippedToolCapabilities()` (do not paraphrase away the verified
incompatibility). Several skipped tools still exist inside the pinned image
(installed and version-smoke verified) but have no safe manifest/parser; they
are marked "(installed in image)".

| Planned tool / manifest | Upstream license (from code/image comment/inventory) | Exact observed skip reason |
|---|---|---|
| `evil_winrm_exec` (evil-winrm 4.1; installed in APT image) | LGPL-3.0-only (image label; internal-only, not redistributed; upstream LICENSE bundled) | "omitted: pinned evil-winrm 4.1 has no non-interactive command flag (-x/--exec is not defined by its OptionParser; v4.1 only provides an interactive Readline PowerShell shell); safe non-interactive execution uses the separate winrm_powershell manifest instead" |
| `feroxbuster_scan` (feroxbuster 2.14.0; **not** installed in image) | MIT (research inventory; no manifest) | "pinned feroxbuster 2.14.0 Linux release binaries (amd64/arm64) are glibc-only and fail on the pinned Alpine 3.22 base (__res_init symbol missing; no musl release asset); omitted from pwnix-tools-web2:local per Task 7; no manifest or parser" (`SkippedToolCapabilities`: same failure at startup with gcompat 1.1.0-r4 + libgcc 14.2.0-r6; no musl asset until a pinned static/musl build is verified) |
| `gowitness_scan` (optional browser image; not built) | GPL-3.0 (research matrix/plan; no manifest; internal-only/not redistributed if ever built) | "optional pwnix-tools-browser:local image was not built/verified: no digest-pinned Chromium runtime + gowitness combination passed hardened non-root headless smoke (Chromium requires --no-sandbox); image not registered and no manifest or parser" |
| `gobuster_scan` (gobuster 3.8.2; installed in Web2 image) | Apache-2.0 | "pinned gobuster 3.8.2 dir mode has no JSON output format flag (verified help: no --format/json option; --format json is rejected as an undefined flag) so the required gobuster-json output contract cannot be implemented without faking flags/parsers; proxy env works but JSON output is unsupported" |
| `dalfox_scan` (dalfox 3.3.0; installed in Web2 image) | MIT | "pinned dalfox 3.3.0 does not honor HTTP_PROXY/HTTPS_PROXY (verified smoke through a local proxy capture: env proxy ignored and only explicit --proxy flag works, but proxy must be injected env-only), and its reqwest HTTP client is built without proxy-from-environment support; manifest omitted" |
| `whatweb_scan` (WhatWeb 0.6.4; installed in Web2 image) | GPL-2.0 (internal-only, not redistributed; image label/comment) | "pinned WhatWeb 0.6.4 ignores HTTP_PROXY/HTTPS_PROXY env (verified smoke and source: ExtendedHTTP only uses explicit --proxy host:port via $USE_PROXY) so required env-only proxy enforcement cannot be verified; manifest omitted" |
| `amass_enum` (amass 5.1.3; installed in Web2 image) | Apache-2.0 | "pinned amass 5.1.3 `amass enum` is a client to a separate engine API on 127.0.0.1:4000; engine startup fails in network-isolated sandboxes (BGPtools DNS lookup) and the brief's flags (-json /work/out/amass.jsonl, -max-dns-queries) are not supported by v5.1.3 (no -json flag registered); manifest omitted" |
| `proxify_capture` (proxify 0.0.16; installed in Web2 image) | MIT | "pinned proxify 0.0.16 is a long-running local HTTP/SOCKS proxy listener with no one-shot non-interactive replay/capture mode or input-request artifact flag; the input_artifact_id replay/capture contract cannot be implemented; manifest omitted" |

`pwnix-tools-browser:local` / gowitness is also documented in
`sandbox.SkippedToolCapabilities()`: no digest-pinned Chromium runtime +
gowitness combination was verified with headless non-root hardened sandbox
smoke; Chromium requires `--no-sandbox`, weakening the hardened sandbox; no
Dockerfile/Go file/image is registered and no `gowitness_scan` manifest/parser
exists.

## Known gaps and limitations

- `payload_lookup` lacks `license`/`license_note`/`attack_technique_ids` in its
  `InternalToolSpec` (API omits them); curated data/citations carry MIT.
- Final `pwnix-tools-apt:local` (with BloodHound/Certipy wrappers) was not rebuilt
  and smoke-tested in real dind after Task 9 changed its Dockerfile/checksum;
  the earlier Task 6 image build/smoke passed on arm64. The optional guarded
  APT smoke was not run in Task 11 (guarded L3 smoke blocked earlier).
- `pwnix-oast:local` was verified only via host Docker build + hardened runtime
  smoke on arm64; the guarded real-dind build test was not enabled.
- Real builds were verified on `linux/arm64`; amd64 binaries were hash-pinned
  but not executed under emulation.
- No live AD/HTTP-tool smoke was run for APT/Web2 tools against a lab
  target/AD because the guarded L3 lab smoke is blocked by the dind routing
  limitation (see [L3 guide](l3-gateway.md)). Unit/fake-dind suites cover
  schemas/builders/parsers/redaction/approval/gateway logic.
- Curated data first build downloads a ~711 MB transient SecLists tarball
  (space/network required in dind); final dataset files are ~1.1 MiB; no
  dataset was skipped.
- The trufflehog parser normalizes/redacts findings and the executor stores the
  normalized output as the run artifact; raw stdout is not retained as the
  run stdout artifact.

## L3 gateway mode usage

Gateway-mode tools (`nmap_scan`, `impacket_action`, `bloodhound_collect`,
`certipy_action`, `kerbrute_enum`, `winrm_powershell`, `naabu_scan`) are enabled per engagement:

1. Create/activate the engagement and add scope rules (`ip`/`cidr`/`domain`/
   `wildcard`) **with explicit non-empty `Ports`** matching the intended
   target ports. Domain/wildcard targets are resolved at execution time;
   include the target domain in scope for private resolved IPs.
2. Enable the gateway in the engagement policy:
   `PUT /api/v1/engagements/{id}/policy` with required
   `approval_mode: "risk_based"` (or `"strict"`; missing/invalid returns 400)
   and `l3_gateway_enabled: true`, plus optional per-engagement L3 cap
   overrides (zero fields inherit global caps). PUT replaces all policy fields,
   so clients must preserve existing fields (GET first; the UI does this).
   Alternatively use **Engagement → Scope & Policy → L3 Gateway** in the UI.
   The global L3 rate caps live in **Settings → Rate limits → L3 Gateway Rate Caps**
   (`/api/v1/settings/rate-limits`), with effective preview via
   `GET /api/v1/settings/rate-limits/effective-l3?engagement_id=<id>`.
3. Invoke the tool through the normal engine/worker path. The executor validates
   scope/ports, resolves domains, compiles and pushes the complete rtnet L3
   policy snapshot (all active L3 engagements preserved), requires approval
   (high/APT/dangerous always approval; gateway policy/caps/args are part of
   the approval hash), runs the tool container connect-mode-only on the
   internal L3 segment, and drains rtnet audit into hash-chained events.
4. The approval UI shows `l3_policy`, allow rules, matched scope rule IDs,
   resolved IPs, effective packet/connection/DNS caps and gateway protocols.

Current environment caveat: on the local Docker 29.10.2 dind the L3 dataplane
routing is not functional (`Network unreachable` at the allowed-flow probe;
Docker does not honor the endpoint `Gateway` override and IPAM gateway `.2`
conflicts with rtnet static `.2`). Gateway tools remain fail-closed; see
[L3 Scope Gateway guide](l3-gateway.md#lab-smoke-and-current-dind-limitation).

## Smoke script usage

`scripts/m6-lab-smoke.sh` is the guarded lab smoke wrapper:

```sh
# Always runs bash -n and docker compose config checks, then SKIP (exit 0):
scripts/m6-lab-smoke.sh

# Guarded live L3 smoke (requires PWNIX_M6_LAB_SMOKE=1; reuses running dind,
# never stops other stacks; expected BLOCKED exit 2 on current dind):
PWNIX_M6_LAB_SMOKE=1 COMPOSE_PROJECT_NAME=pwnix scripts/m6-lab-smoke.sh

# Optional APT image build/version smoke:
PWNIX_M6_APT_SMOKE=1 PWNIX_M6_LAB_SMOKE=1 scripts/m6-lab-smoke.sh
```

With `PWNIX_M6_LAB_SMOKE=1` it runs `TestL3GatewayLabSmoke` from `gotool-dind`,
checks that the rtnet admin token is not leaked in output, inspects dind for
leftover `rtnet`/`rt-tool-*/pwnix-lab-target-*` containers and `rt-l3-lab-smoke-*`
networks, reports `BLOCKED` (exit 2) rather than passing when routing is
unavailable, and never attacks external hosts. Only the raw L3 probe plus
cleanup is live-covered; engine gateway approval flow, DNS cap, rtguard proxy,
persistent cursor/no-secrets events and proxy manifests are covered by
unit/fake tests or skipped manifests. See the L3 guide for the exact Task 11
result.

## Troubleshooting

| Symptom | Likely cause / resolution |
|---|---|
| Tool image build fails (`ensure tool image "...": build failed`) | Check dind network access to pinned release URLs/PyPI/rubygems/codeload and disk space (SecLists download is ~711 MB transient); check pinned SHA-256 failures; check architecture support (amd64/arm64). Builds are lazy and isolated — startup and other images are unaffected. Retry after fixing network/disk. Do not use host tools; run guarded builds via `gotool-dind`. |
| Build appears to succeed instantly but old behavior persists | A stale image tag exists in dind; `EnsureToolImage` reuses existing tags without checksum comparison. Remove the tag in dind (or fresh dind volume) and rebuild. |
| `unknown tool` / missing tool in `/api/v1/tools` | Tool was intentionally skipped (see skipped table) or manifest load failed; `/api/v1/tools` is authoritative. `evil_winrm_exec`, `feroxbuster_scan`, `gowitness_scan`, `gobuster_scan`, `dalfox_scan`, `whatweb_scan`, `amass_enum`, `proxify_capture` have no manifests by design. |
| Tool runs denied before approval or `ErrApprovalInvalid` | Approval expired (15 min), was already used/denied, or args/scope/image/network/L3 caps/policy changed after approval (hash mismatch); request a new approval. Pack allowlist denial always wins; gateway requires `l3_gateway_enabled=true`; strict mode requires approval for every tool. |
| `credential_unavailable` | Production M6 has `CredentialResolver=nil` by design until V2 U1 Task 15 vault wiring; credential-requiring actions cannot run yet. Missing `credential_ref`, hash-only `NTHash` for a password placeholder, resolver error/empty material also fail closed before container creation. |
| Rate-limit/429/dropped traffic | Proxy-mode tools (nikto) use rtguard rate rules/settings; gateway tools use L3 packet/connection/DNS caps and drop excess packets/connections. Check `GET /api/v1/settings/rate-limits` and `effective-l3`; engagement overrides must be 0 (inherit) or ≤ current global (400 if above); lowering global defaults clamps effective caps and invalidates pending gateway approvals. |
| `l3_gateway_unavailable` / `l3_gateway_policy_failed` | A disabled toggle (`l3_gateway_enabled=false`) returns `ErrDenied`/`ErrApprovalInvalid` with no event. `l3_gateway_unavailable` means missing NetGuard/NetAudit/AuditStore wiring or `EnsureNet`/`EnsureL3Network` failure; `l3_gateway_policy_failed` means full-snapshot rebuild/push/persist failure after compilation (e.g., missing/disabled stored compiled policy for another L3 engagement, fingerprint mismatch after scope/engagement L3 changes, or PushPolicy/nft apply error); compile-time policy denials emit no event. See [L3 guide](l3-gateway.md#operations-and-troubleshooting). Known dind routing limitation currently blocks live dataplane verification; no host/proxy fallback exists. |
| `l3_audit_read_failed` | Audit cursor read, `/admin/audit` read, or transactional cursor commit failed; invocation is marked failed, artifacts retained, approval consumed, event `l3_audit_read_failed` emitted best-effort. Check rtnet admin connectivity/token/cursor table; retry requires a new approval. |
| `data_stage_failed` / curated data missing | DataStager not configured, unknown/invalid dataset ID, data helper failed, or bytes exceed `MaxBytes`. Ensure `pwnix-data:local` builds and `ReadDataFile` succeeds; kerbrute stages direct `users-small`/`passwords-small` IDs. |
| OAST PUT returns 400 `server_url host is not in the research allowlist` or tool status `oast_allowlist_denied` | Add the exact OAST server host to the CVE research allowlist (`IntelSettings.ResearchAllowlistJSON`; Settings → CVE Research allowlist or `PUT /api/v1/settings/cve-research`). OAST uses exact normalized host matching; include the host again if you override the built-in allowlist. |
| OAST `oast_disabled` / `oast_unavailable` / token rejected | Enable OAST and set `server_url` (required when enabled); use `https://` for public hosts, `http://` only with `allow_private` for loopback/RFC1918/lab hosts; enter a non-whitespace token (write-only, preserved when omitted); check server reachability/TLS/timeout (15s, 1 MiB cap, no redirects). Disabled/unavailable/allowlist are reported as structured statuses without sandbox calls or token leakage. `pwnix-oast:local` is not auto-started — run it manually. |
| `pwnix-oast:local` default container prints help and exits | Expected: image `CMD` is `-h` (never auto-started). Run it with explicit interactsh-server flags for the operator runbook; it is not used as the sandbox OAST client. |
| Parser returns `malformed:true` snippet or collect-file error | The tool emitted malformed/oversize output or failed to produce the expected file; collected files are capped (8 files/4 MiB each/12 MiB total) and parsed strictly; secrets are redacted to `[REDACTED]`. Check tool exit code/artifacts; raw output is not passed through unredacted. |
| Archive scan rejects input (`gitleaks_scan`/`trufflehog_scan`) | Input artifact must be a valid zip/tar/tar.gz ≤8 MiB compressed, ≤1000 entries, ≤2 MiB/file, ≤8 MiB total, with clean relative paths and no links/devices/duplicates. Re-export the archive. |
