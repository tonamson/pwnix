# L3 Scope Gateway (`rtnet`) Guide

The L3 scope gateway enforces network scope, packet/connection/DNS rate caps,
DNS validation and audit for gateway-mode tools without giving tool containers
raw sockets or host-network access. It is implemented by `internal/rtnet` and
`cmd/pwnixnet`, provisioned lazily inside `dind` by `internal/sandbox`
(`Manager.EnsureNet` / `EnsureL3Network`), driven by `internal/toolexec`
(`network_mode: gateway`), and configured through global L3 rate settings and
per-engagement policies.

For the tool manifests that rely on this mode see
[APT/Internal, Web Phase 2 and Curated Data Tool Packs](tool-packs.md).

## Architecture

```
dind engine (inside Docker-in-Docker)
├── rt-egress network ── rtnet container (rtnet:local, NET_ADMIN only, ip_forward=1)
│                           ├── admin API :18081 (bearer auth; bound to dind host IP)
│                           ├── DNS guard :53/udp + :53/tcp (validates QNAME + answers)
│                           └── nftables table inet rtnet (forward/input/postrouting)
├── rt-l3-<engagement> internal bridge network (172.30.N.0/24 candidate, no masquerade)
│       rtnet static .2 alias "rtnet"; gateway/DNS .2; tool containers only
└── target containers placed ONLY on rt-egress (never on the L3 segment)
```

- **`rtnet` container**: image `rtnet:local`, runtime-only Dockerfile
  `FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`
  with pinned `nftables=1.1.3-r0` and `ca-certificates` (not version-pinned;
  Alpine resolves it at build) and `COPY rtnet /usr/local/bin/pwnixnet`. The
  binary is built by `docker/pwnixw.Dockerfile` into `/opt/pwnix-assets/pwnixnet`.
  `docker/pwnixnet.Dockerfile` must stay byte-equal to the embedded template in
  `internal/sandbox/netguard.go` (sync test).
- **Lazy provisioning**: `cmd/pwnixw` wires the admin client/token but never
  builds or health-checks `rtnet` at worker startup (`EnsureImages` also never
  builds it). `Manager.EnsureNet(ctx, adminToken)` is called on the first
  gateway invocation (before approval/container): it resolves the dind host
  IP, ensures the egress network, builds/ensures `rtnet:local` from the
  embedded Dockerfile + `/opt/pwnix-assets/pwnixnet` asset (mode 0755), starts a
  container named `rtnet` on `rt-egress` with:
  - `CapAdd:["NET_ADMIN"]`, `CapDrop:["ALL"]`,
    `no-new-privileges`, `Sysctls{"net.ipv4.ip_forward":"1"}`,
    `ReadOnlyRootfs:true`, tmpfs `/tmp` (`rw,noexec,nosuid,size=16m`),
    memory 256 MiB/pids 128 CPU 0.25, no host mounts/socket;
  - env `PWNIX_RTNET_ADMIN_TOKEN`, `PWNIX_RTNET_ADMIN_ADDR=0.0.0.0:<port>`,
    `PWNIX_RTNET_ADMIN_PORT=<port>` (still passed by `EnsureNet` but ignored by
    the current `cmd/pwnixnet` binary), `PWNIX_RTNET_DNS_ADDR=0.0.0.0:53`;
  - admin port published only on the resolved dind host IP (default **18081**;
    parameterized by `sandbox.Manager.RTNetAdminPort`, default
    `DefaultRTNetAdminPort = 18081`; `cmd/pwnixnet` derives the admin listener
    and nft input-rule port solely from `PWNIX_RTNET_ADMIN_ADDR`, default
    `0.0.0.0:18081`, with port `0` falling back to 18081 for tests, and
    `PWNIX_RTNET_ADMIN_TOKEN` is required);
  - waits for bearer-authenticated `GET /admin/health` before succeeding;
  - removes failed containers; on success, reconnects a freshly started rtnet
    container to every existing `rt.profile=l3` network at static `.2` alias
    `rtnet`, failing closed on reconnect errors.
- **Per-engagement L3 network**: `Manager.EnsureL3Network(ctx, engagementID)`
  derives a deterministic name `rt-l3-<sanitized>` (≤25 chars, `[a-z0-9-]`,
  hash suffix) and a deterministic `/24` candidate in `172.30.0.0/16` derived
  from `sha256(engagementID)`. Before allocating, it lists/inspects **all**
  existing dind networks (IPAM subnets plus `rt.segment_cidr` labels) and bumps
  within the 256 candidates if any overlap; exhaustion fails closed. It creates
  an internal bridge network with labels `rt.profile=l3`, `rt.engagement`,
  `rt.segment_name`, `rt.segment_id`, `rt.segment_cidr` and option
  `com.docker.network.bridge.enable_ip_masquerade=false`, connects `rtnet` at
  static `.2` with alias `rtnet`, and returns
  `L3NetworkInfo{EngagementID, Name, SegmentName, SegmentID, SegmentCIDR,
  GatewayIP:".2", DNSIP:".2"}`. `ListL3Networks` returns all L3-labeled
  networks sorted.
- **Tool container placement**: gateway tools run with `Gateway:true` on only
  the per-engagement internal L3 network, **DNS at `.2`**, network gateway `.2`,
  no proxy URL, no proxy env, `--cap-drop=ALL` (no `NET_RAW`), non-root
  `65532:65532`, read-only rootfs, tmpfs `/tmp`, no host mounts, and an
  anonymous `/work` volume removed with the container (`force=1&v=1`). No
  proxy-as-gateway or host-network fallback exists.
- **Target placement**: targets must be attached ONLY to the egress/target
  network reachable through `rtnet` (for example `rt-egress`), never to the
  per-engagement L3 segment, so traffic must traverse the rtnet forward chain
  and cannot bypass it at L2 (see `labAttachTargetToEgress` /
  `attachTargetToEgress` helper and `scripts/m6-lab-smoke.sh`).

## Policy snapshots and nftables

`rtnet.PolicySnapshot{Version int64; Engagements map[string]
EngagementNetPolicy}` is validated fail-closed by `ValidateSnapshot`:
positive version, non-empty engagements, safe IDs/segment names (segment
name `^[a-z0-9][a-z0-9-]{1,24}$`, segment ID
`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, engagement ID
`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`), unique segment names/CIDRs, no
overlapping segment prefixes across engagements, no
multicast/loopback/unspecified segment prefixes, valid CIDRs/IPs, ports
(`any`, `N`, `N-M`, no commas),
protocols (`tcp|udp`), and rate bounds. `EngagementNetPolicy` contains
`SegmentName`, `SegmentID`, `SegmentCIDR`, `Allow []AllowRule`, `Exclude
[]string`, `DNSAllow []string`, `Rate RatePolicy`.

`GenerateNftables` / `GenerateNftablesWithOptions` produce deterministic
`table inet rtnet` scripts (`NftablesOptions{EgressInterface, AdminPort}`;
default egress `eth0`, admin port 18081):

- Named counters (hash8 suffix) per allow rule, rate drop, per-exclude drop,
  and `rt_default_drop`.
- **forward chain** (`type filter hook forward priority 0; policy drop`):
  - `ct state established,related accept`;
  - per engagement, matched on validated **source segment prefix**:
    `ip saddr <SegmentCIDR>` (or `ip6 saddr` for IPv6) — never `iifname` or raw
    user strings;
  - exclude rules first (`ip daddr <exclude> drop` with counter);
  - per allow rule (sorted/deduped):
    - `limit rate over <PacketsPerSecond>/second burst <PacketBurst> packets
      counter ... drop` (packet cap);
    - `ct state new limit rate over <ConnectionsPerMinute>/minute burst
      <ConnectionBurst> packets counter ... drop` (new-connection rate cap);
    - `ct state new ct count over <MaxConcurrent> counter ... drop`
      (concurrent connection cap);
    - accept with allow counter;
  - final `rt_default_drop` drop for everything else.
- **input chain** (`policy drop`): established/related accept; blocks the
  admin port from every engagement segment prefix; accepts admin TCP port only
  on `lo` and the egress/trusted admin interface (never from segment
  prefixes); accepts DNS 53 UDP/TCP from validated segment prefixes.
- **output chain**: accept.
- **postrouting**: `oifname <egress> masquerade` (only on the egress side;
  L3 segment masquerade disabled at the network level).
- `GenerateBaseNftables`/`GenerateBaseNftablesWithOptions` render the empty
  policy (fail-closed drop table, still allowing admin access on loopback/
  egress) installed before `rtnet` serves any policy.

### Admin API and applier recovery

- Endpoints: `POST /admin/policy`, `GET /admin/health`, `GET /admin/audit?since=N`
  (and an authenticated `GET /health` liveness alias). **All endpoints require
  `Authorization: Bearer <token>`**; there is no unauthenticated health route.
  Token comparison is constant-time (SHA-256 + `subtle.ConstantTimeCompare`).
- `POST /admin/policy` enforces strict JSON (`DisallowUnknownFields` +
  trailing-data rejection), body ≤1 MiB, snapshot validation and nft
  generation, and a strictly monotonic version (`409` for stale/equal
  versions; `400` malformed/unknown field/invalid snapshot; `401`
  unauthorized; `500` apply failure). On success it returns the accepted
  version.
- `GET /admin/audit` converts `nft -j list table inet rtnet` counter deltas
  into rule-level `AuditEntry` records (seq, UTC timestamp, engagement,
  segment, src/dst IP, dst port, protocol, action, reason, rule, packets,
  bytes) using typed `json.Number`/int64 parsing (never float64), plus DNS
  decisions from the shared bounded audit ring (default 1000 entries). Zero
  deltas emit nothing.
- `cmd/pwnixnet` installs the base fail-closed table at startup and then serves
  admin HTTP + DNS UDP/TCP. Its exported `Applier` (`nftApplier`) executes
  `nft delete table inet rtnet` (ignoring not-found) and `nft -f -` with the
  script on stdin only (no shell interpolation), each with a 5s timeout. On
  any apply failure it immediately restores the last-good script, or the base
  fail-closed drop table when none has succeeded, before returning the error;
  the previous snapshot remains current. A post-startup apply failure returns
  500 to the admin client and leaves routing fail-closed.
- Startup env in `cmd/pwnixnet`: `PWNIX_RTNET_ADMIN_TOKEN` (required),
  `PWNIX_RTNET_ADMIN_ADDR` (default `0.0.0.0:18081`; its port supplies both the
  admin listener and the nft input rules; port `0` falls back to 18081 for
  tests), `PWNIX_RTNET_DNS_ADDR` (default `0.0.0.0:53`),
  `PWNIX_RTNET_EGRESS_IFACE` (default `eth0`). `PWNIX_RTNET_ADMIN_PORT` is passed
  by `EnsureNet` but ignored by the current `cmd/pwnixnet` binary.
- `internal/rtnet/client.go` provides the single shared `AdminClient`
  (`Health`, `PushPolicy`, `AuditSince`) used by `toolexec` and reused by V2
  U1 Task 15; no duplicate client exists.

## DNS guard

`NewDNSServer(current, resolver, now)` runs on UDP and TCP port 53 inside
`rtnet` and fails closed:

- Refuses queries before any policy snapshot (`REFUSED`) and maps queries to
  an engagement by validated source segment prefix (with a single-engagement
  fallback when only one engagement exists); refuses when no engagement maps
  (`REFUSED`, `source_not_in_segment`). Only DNS class IN A/AAAA queries are
  answered.
- Validates QNAME against the engagement's `DNSAllow`: a bare domain entry
  matches that domain and its subdomains (`example.com` matches `example.com`
  and `a.example.com`), while a leading `*.` entry (`*.suffix`) matches strict
  subdomains only and excludes the apex; validates every resolved answer IP
  against the engagement allow CIDRs, excludes, and dangerous-address rules
  (metadata `169.254.169.254`/`fd00:ec2::254`,
  loopback/link-local/multicast/unspecified unless explicitly allowed are
  blocked). Mixed answers return only permitted
  IPs; denied names/sources/IPs return `REFUSED`, resolver failures return
  `SERVFAIL`, with DNS audit
  reasons (`dns_name_not_allowed`, `dns_resolved_ip_not_allowed`,
  `dns_resolved_ip_excluded`, `dns_rate_limited`, `dns_policy`,
  `source_not_in_segment`, `no_policy_snapshot`, etc.). Resolved IPs are also
  pinned into nft allow rules at invocation compile time, so DNS changes after
  approval cannot widen reachable endpoints.
- Applies early token-bucket DNS rate caps (pre-policy and per-engagement)
  **before** parsing/forwarding; over-cap queries are dropped/refused and
  audited `rate_limited`/`dns_rate_limited`.
- UDP queries/responses are capped at **512 bytes**; oversized answers are
  truncated and the **TC bit** is set. TCP is bounded: max message 4096 bytes,
  max 16 queries per connection, max 16 concurrent connections via semaphore,
  5s read timeout, and active connections are tracked/closed on shutdown.
- DNS decisions share the bounded audit ring exposed through `/admin/audit`;
  malformed packets are bounded and never crash the server.

## Rate caps: defaults, bounds, clamping and APIs

`internal/l3policy` holds the neutral cap math (`RateCaps`, `Defaults`,
`EffectiveL3Rate`) with no `domain`/`rtnet` imports.

| Cap | Default | Bounds | Nftables / DNS enforcement |
|---|---:|---|---|
| Packets per second | 100 | 1..100000 | `limit rate over N/second burst <packet_burst> packets` |
| Packet burst | 200 | 1..100000 | same |
| Connections per minute | 60 | 1..10000 | new-connection rate `limit rate over N/minute burst <connection_burst>` |
| Connection burst | 10 | 1..10000 | same |
| Max concurrent | 2 | 1..256 | `ct state new ct count over N` |
| DNS queries per minute | 60 | 1..10000 | DNS token bucket |
| DNS burst | 10 | 1..10000 | DNS token bucket |

- **Global defaults** are stored in `rate_limit_settings` columns
  `default_l3_packets_per_second`, `default_l3_packet_burst`,
  `default_l3_connections_per_minute`, `default_l3_connection_burst`,
  `default_l3_max_concurrent`, `default_l3_dns_queries_per_minute`,
  `default_l3_dns_burst`. A zero DNS pair in the neutral math normalizes to
  conservative 60/10; API validation requires positive global values within
  bounds. Global defaults are managed via
  `GET/PUT /api/v1/settings/rate-limits` (PUT records operator audit
  `rate_limit_settings_updated`) and the **Settings → Rate limits → L3 Gateway
  Rate Caps** UI form. PUT pointer-preserves omitted L3 fields.
- **Engagement overrides** live in `engagement_policies` columns
  `l3_gateway_enabled` and `l3_max_packets_per_second`,
  `l3_max_packet_burst`, `l3_max_connections_per_minute`,
  `l3_max_connection_burst`, `l3_max_concurrent`,
  `l3_dns_queries_per_minute`, `l3_dns_burst`. Override `0` means inherit;
  positive values must be ≤ current global defaults (API returns 400
  `must not exceed the current global default ...` otherwise); negative or
  invalid values are 400. Managed via
  `GET/PUT /api/v1/engagements/{id}/policy` (audit
  `engagement_policy_updated`) and **Engagement → Scope & Policy → L3
  Gateway** (toggle, 7 override fields, live effective-cap preview, warning
  that changing caps invalidates pending approvals).
- **Effective caps:** zero override field inherits global; positive override
  is clamped to `min(override, global)`; lowering global defaults later
  **clamps** effective values downward and **never widens** them. Preview
  endpoint `GET /api/v1/settings/rate-limits/effective-l3?engagement_id=<id>`
  returns `{engagement_id, l3_gateway_enabled, effective, global, override,
  source, clamped}` with per-field source `global|override|clamped`.
- **Approval hash invalidation:** gateway approvals bind the canonical L3
  policy JSON including segment, allow/exclude/DNS rules, effective rate caps
  and effective caps, matched scope rule IDs and resolved IPs, plus image
  digest/args/policy. Changing global defaults (clamping), engagement L3
  overrides, `l3_gateway_enabled`, scope rules, target ports, image, or args
  invalidates pending approvals with `ErrApprovalInvalid` (approvals expire
  after 15 minutes and are single-use).
- **Stored compiled policy:** each engagement's exact compiled policy and
  normalized protocols are persisted in generic settings key
  `l3:compiled_policy:<engagement_id>` only after approval and successful rtnet
  push. It includes a SHA-256 fingerprint over canonical scope rules plus all
  engagement L3 policy fields (toggle + 7 overrides). Full snapshot rebuilds
  for other active L3 engagements require a valid, matching stored record and
  fail closed if it is missing, corrupt, disabled, mismatched, or contains
  protocols outside the persisted set. Global cap lowering clamps the stored
  policy's rate downward; engagement override changes fail the fingerprint
  check until that engagement executes again (fail closed, never stale widen).
  A post-push persistence failure advances the local version, deletes/invalidates
  the stored record, marks the invocation failed and records
  `l3_gateway_policy_failed`.
- Global L3 rate limits in `RateLimitSettings` default to 100/200/60/10/2/60/10
  when rows are absent; domain/store default values mirror `l3policy.Defaults`.

## Gateway invocation flow, scope rules and limits

`toolexec.Executor.Execute` for `network_mode: gateway`:

1. Validates `manifest.GatewayProtocols` (non-empty subset `tcp|udp`),
   resolves `ActionPolicyForManifest`, requires the engagement policy
   `l3_gateway_enabled=true` (otherwise denied before container; with an
   approval ID returns `ErrApprovalInvalid`), and requires configured
   `NetGuard`/`NetAudit`/`AuditStore` interfaces (otherwise event
   `l3_gateway_unavailable` and deny).
2. Lazily calls `EnsureNet` and `EnsureL3Network` for the engagement (failures
   → `l3_gateway_unavailable` event and deny before approval/container).
3. **Compiles policy from validated args + scope rules:**
   - target keys extracted from `target`, `targets`, `domain`, `domains`,
     `host`, `hosts` and `dc` (required by `kerbrute_enum`); each parsed as IP, canonical CIDR, or
     DNS hostname; dangerous addresses/prefixes rejected (metadata, loopback,
     link-local, multicast, unspecified, broadcast, zones, prefix length ≤0,
     prefixes overlapping disallowed ranges).
   - every target must match an include scope rule (`ip`, `cidr`, `domain`,
     `wildcard`) that has **explicit non-empty `Ports`**; a scope include
     without ports is ignored and zero matching include rules deny.
   - if the manifest schema declares a `ports` property (`nmap_scan`,
     `naabu_scan`), the validated `ports` argument is required and every port
     must be a subset of the matched scope ports; if the schema has no `ports`
     argument, the matched scope rule's explicit ports supply the allow ports.
     Fixed-port manifests (`kerbrute_enum`: 88 tcp+udp, `winrm_powershell`:
     5985 tcp) require those ports in the matched scope and restrict effective
     ports to the fixed set; extra scope ports are never effective.
     When scope `port` rules exist, every effective port must be allowed by
     them; any effective port outside the allowed port rules denies. Empty
     ports/zero effective ports deny.
   - exclude rules are evaluated for every effective port; an applicable
     exclusion denies the invocation (hostname/URL exclusions that cannot be
     proven disjoint from IP/CIDR targets fail closed); representable IP/CIDR
     excludes are included in rtnet `Exclude`.
   - IP targets add literal IP allow rules; CIDR targets add CIDR rules; domain
     targets are resolved at execution time via `HostResolver` (default
     `net.DefaultResolver`): zero/unresolvable or dangerous answers deny; every
     resolved IP is pinned as an allow rule; compilation always adds the target
     host as a bare `DNSAllow` entry (matching the host and its subdomains),
     plus a `*.suffix` entry only when a matching wildcard scope rule authorized
     the target (`*.suffix` matches strict subdomains only, excluding the apex);
     and private resolved IPs require a matched explicit domain/wildcard scope
     rule. Resolved addresses are checked against excludes per port.
   - allow rules combine every effective port and manifest protocol; deduped/
     sorted; **max 64 allow rules** and **max 64 DNS allow entries** per
     engagement; zero allow rules fail closed.
   - effective caps computed by `l3policy.EffectiveL3Rate` from request rate
     settings + policy overrides (falling back to stored/default global caps
     when request L3 fields are all zero), mapped to `rtnet.RatePolicy`.
   - canonical L3 policy JSON (gateway/network_mode/segment/allow/exclude/
     DNSAllow/rate/effective caps/matched scope IDs/resolved IPs) is included
     in the approval proposal and approval hash.
   - compile-time validation failures (scope/ports/targets/excludes/no allow
     rules/>64 limits/caps) return from `compileGatewayPlan` with errors
     matching `ErrScopeDenied`/`ErrDenied` before approval request/consumption
     or container creation and emit **no** `l3_gateway_policy_failed` event.
4. **Approval**: gateway decisions require approval (`apt`/high/dangerous
   always; strict always; approval proposal contains exact redacted argv,
   image digest, effective policy/approval class, L3 policy/effective caps/
   resolved IPs/matched rules/gateway protocols).
5. **Full snapshot push**: under `Executor.l3Mu`, list all L3 networks, merge
   with the target engagement plan, rebuild every other active engagement from
   stored compiled policy (validated against its current scope/L3 fingerprint
   and network segment labels), validate the full snapshot, compute monotonic
   version `max(lastVersion+1, now.UnixNano())` (clock-based across rtw
   restarts), push via `NetGuard.PushPolicy`. Push or rebuild failure denies
   the invocation before container creation and records
   `l3_gateway_policy_failed` (bounded reason). The compiled policy is persisted
   only after successful push; a post-push persistence failure invalidates it,
   fails the invocation, and also records `l3_gateway_policy_failed` via the
   same push-error path.
6. **Execution**: `RunTool` with `Gateway:true` (internal L3 network only,
   DNS `.2`, no proxy/env, cap-drop ALL). Collected artifacts are persisted as
   untrusted files as usual.

**Limits / scope decisions:**

- Direct targets must be IP/CIDR or schema-allowed hostnames; gateway manifests
  accept only IP/CIDR literals for `nmap_scan` and `naabu_scan`; domain
  execution-time resolution applies to `bloodhound_collect` (`domain`, optional
  `dc`), `certipy_action` (`target`), `kerbrute_enum` (`domain`, required
  `dc`), and `winrm_powershell` (`target`).
- Explicit ports are always required (via `ports` arg/scope rule ports);
  missing/empty port scope denies before container creation.
- Max 64 allow rules/DNS entries; ports expand within the schema's validated
  port spec; unreachable/too-broad policies fail closed.
- Tool containers are connect-mode only (`--cap-drop=ALL`, no `NET_RAW`); raw/
  SYN/OS-fingerprint modes are not available.
- No host-network, direct-network, or proxy-as-gateway fallback exists.
- Each engagement has a fixed round-robin candidate range of 256 `/24`s in
  `172.30.0.0/16`; collision bump only within that bounded range and fails
  closed when exhausted.

## Persistent audit cursor and failure semantics

- Migration `00007_m6_l3.sql` creates `rtnet_audit_cursors(engagement_id TEXT
  PRIMARY KEY REFERENCES engagements(id) ON DELETE CASCADE, last_seq INTEGER
  NOT NULL DEFAULT 0, updated_at TEXT NOT NULL)`.
- `store.GetRTNetAuditCursor` returns `0` when the row is absent (not an
  error). `AppendEventsAndAdvanceRTNetCursor` appends all events with the
  normal hash-chain logic and upserts the cursor in **one SQLite transaction**
  (`BEGIN IMMEDIATE`); rollback leaves neither events nor cursor advanced, and
  the cursor update is monotonic (`max(old, next)`). In-process event appends
  are serialized with the existing event mutex.
- After a gateway tool container executes (even if artifact persistence/output
  formatting failed), the executor drains audit per engagement under a
  per-engagement mutex (`auditLocks`):
  1. read persisted cursor;
  2. `NetAudit.AuditSince(ctx, cursor)` (`GET /admin/audit?since=...` with
     bearer auth);
  3. defensively skip entries with `Seq <= cursor`, filter to the engagement,
     summarize entries into `network_flow_allowed`/`network_flow_denied`
     events (bounded fields: engagement/tool/invocation/run/segment/src/dst/
     port/protocol/action/reason/rule/audit_seq/packets/bytes; no raw payloads)
     and redact secrets;
  4. commit events + cursor advance together.
- **Failure semantics:** cursor read failure, `/admin/audit` read failure, or
  cursor-commit failure marks the invocation **failed**, retains already
  collected artifacts, leaves the approval consumed, attempts to append a
  best-effort `l3_audit_read_failed` event, and returns the error. No audit is
  silently dropped. `rtw` restarts resume from the persisted cursor, and
  concurrent invocations in one engagement are serialized without duplicate or
  lost events.
- **Audit baseline / limits:** packet/connection/DNS audit is derived from
  **aggregated named nftables counter deltas** plus DNS decisions in an
  in-memory bounded ring (default 1000 entries), not per-packet/per-flow log
  records. Deltas are computed against the previous `/admin/audit` counter
  read (initially zero), so the first read reports nonzero counters accumulated
  since startup; zero deltas emit nothing. Per-flow packet payload/detail via
  NFLOG is a planned V2 enhancement, not part of this baseline. The DNS/audit
  ring and
  sequence are in-memory inside `rtnet`; restarting `rtnet` resets the ring/seq
  while the DB cursor remains monotonic, so entries at/below the stored cursor
  after an rtnet restart are deduped until sequence numbers advance past it
  (operational limitation; restart awareness or NFLOG follow-up). Ring wrap
  can also drop old entries not yet drained; keep drain intervals short.

## Approval, hash and expiry

Gateway approval hashes use the canonical `internal/approvalhash`
(domain-separated `pwnix.approval.v1\x00` + canonical JSON). The binding
includes engagement ID, tool name, validated args, effective policy, image
ref/digest, network mode `gateway`, canonical L3 policy JSON (including
effective caps/resolved IPs/matched rule IDs), credential scope, account
scope, action refs, service refs and canonical scope rules. Any change to L3
caps/scope/gateway toggle/image/args invalidates the pending approval with
`ErrApprovalInvalid`; approvals are single-use and expire after 15 minutes.
Proposed actions include `l3_policy`, `effective_l3_caps`, `resolved_ips`,
`matched_scope_rule_ids`, `gateway_protocols`, `network_mode: gateway`, risk,
class and approval class.

## Migration numbering

The plan used the placeholder `000NN_m6_l3.sql`. At execution the next free
sequential number after all applied migrations (latest was
`00006_m4_kb.sql`) was **`00007_m6_l3.sql`**, which is the actual committed
filename. It adds the 7 global L3 defaults to `rate_limit_settings`, the 8
engagement L3 columns (`l3_gateway_enabled` + 7 overrides) to
`engagement_policies`, and the `rtnet_audit_cursors` table; its Down migration
drops them in reverse order. Migrations `00001`–`00006` were never modified.
Later workstreams in the repository already occupy higher sequential numbers
(`00008` and above); always allocate after the current maximum and never
renumber existing migrations.

## Pinned base/package behavior and limitation

- Base image:
  `alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f`.
- `docker/pwnixnet.Dockerfile` pins `nftables=1.1.3-r0` (verified available on
  that pinned Alpine 3.22 base); `ca-certificates` is installed without an
  explicit version pin (follows the Alpine repository for that base).
- The image is intentionally runtime-only (no Go build stage); the binary is
  supplied as `/opt/pwnix-assets/pwnixnet` from `rtw`'s image build and copied into
  the dind build context.
- Verified behavior: Task 3/11 real-dind work built/starts `rtnet`, passed
  bearer `/admin/health`, accepted a policy push through the fail-closed
  applier (`nft -f -` with `nft delete table inet rtnet`), and confirmed
  cleanup removes rtnet/target/tool containers and the L3 network. The nft
  script semantics and restoration paths are covered by unit/fake tests. The
  local dind dataplane routing limitation below prevented proving live allowed/
  denied/rate-cap/audit behavior; that limitation is an environment/Docker
  routing issue, not a claim that nftables was verified end-to-end.

## Lab smoke and current dind limitation

`scripts/m6-lab-smoke.sh` always runs `bash -n` and `docker compose config`
(+ dind profile) checks. Without `PWNIX_M6_LAB_SMOKE=1` it prints `SKIP` and exits
0. With `PWNIX_M6_LAB_SMOKE=1` it:

- reuses a running dind (starts only `dind` if absent); never calls
  `docker compose down`/`stop` and never touches running `rtw`/`lab`;
- runs `go test ./internal/toolexec -run TestL3GatewayLabSmoke -count=1 -v`
  from `gotool-dind`; the test skips unless `PWNIX_M6_LAB_SMOKE=1`, provisions
  rtnet + a per-engagement L3 network, attaches a target listener **only** to
  the egress network (`rt-egress`, e.g. `172.29.0.10:3000`), runs raw `wget`
  probes through `sandbox.Manager.RunTool(Gateway:true)`, and (only on a
  routing-capable dind) checks allowed port 3000, denied port 3001, connection
  rate cap, and `AuditSince`; cleanup removes tool/target/rtnet containers and
  the L3 network, then the script inspects dind for leftovers and fails if
  inspection cannot be verified;
- fails or reports `BLOCKED` with the exact test output; it never claims a
  pass. No external hosts are attacked; all traffic stays inside dind.
- Optional `PWNIX_M6_APT_SMOKE=1` runs the APT image build/version smoke too.

**Actual Task 11 result in this environment:**

- Unguarded (re-run after review fix `93b75a7`):
  ```
  [m6-lab-smoke] PASS: compose config valid (default + dind profile)
  [m6-lab-smoke] SKIP: PWNIX_M6_LAB_SMOKE not set; live L3 gateway smoke skipped (static checks ran)
  EXIT=0
  ```
- Guarded (`PWNIX_M6_LAB_SMOKE=1`) against the already-running healthy dind,
  historical run from `4e95912` (guarded flow was not re-run after wording fix
  `93b75a7`; known blocked environment):
  ```
  === RUN   TestL3GatewayLabSmoke
      executor_l3_test.go:2241: L3 gateway capability unavailable: allowed flow to 172.29.0.10:3000 failed via rtnet (exit=1 stdout="" stderr="wget: can't connect to remote host (172.29.0.10): Network unreachable\n"); endpoint gateway routing/nftables not supported by this dind
  --- FAIL: TestL3GatewayLabSmoke (2.08s)
  [m6-lab-smoke] cleanup verified: no rt-tool-/pwnix-lab-target- containers remain in dind
  [m6-lab-smoke] BLOCKED: this dind cannot route L3-gateway traffic (known Task 3 limitation).
  EXIT=2
  ```
  **Not a pass.** Exact limitation: Docker Engine 29.10.2 does not honor the
  `NetworkingConfig.EndpointsConfig[...].Gateway` override used for the tool
  container, and the L3 internal bridge's IPAM gateway stays `.1` while `rtnet`
  sits at static `.2` (setting IPAM gateway `.2` was also experimentally tried
  and conflicts with attaching rtnet at `.2`). The tool container therefore has
  no route to the `rt-egress` target (`Network unreachable`). What actually ran before
  failure: `EnsureNet` (rtnet build/start + `/admin/health`), `EnsureL3Network`,
  egress target container creation, initial policy push (allow port 3000,
  default caps), and cleanup. Reached failure at the allowed-flow probe; the
  denied-port probe, connection rate-cap push/probes, `AuditSince` audit read,
  audit cursor persistence and no-secrets-in-events checks were **not reached
  or verified live**. The live script is also explicitly narrowed to this raw
  probe; engine `nmap_scan`/`naabu_scan` gateway approval flow, DNS cap,
  rtguard proxy rate limiting, persistent audit events and proxy tools
  (`whatweb_scan`/`gobuster_scan`, both skipped manifests with no executable
  tool contract) are covered by unit/fake tests or skipped manifests. Fixing
  the routing limitation requires a production
  networking design change outside the task scope.

**Gateway capability fail-closed behavior:** when `rtnet` cannot be verified
or provisioned (image build/start/health failure, missing L3 network/nftables
routing, unavailable admin API, push failure), gateway invocations fail closed
with `l3_gateway_unavailable` or `l3_gateway_policy_failed` and deny before
tool-container creation. There is no host/direct-network/proxy fallback. The
live smoke reports `BLOCKED` (exit 2) rather than a pass when routing cannot be
verified.

## Operations and troubleshooting

| Symptom | Cause / checks / action |
|---|---|
| `l3_gateway_unavailable` event or denied before approval | A disabled toggle (`l3_gateway_enabled` false) denies before approval/container creation with `ErrDenied` (or `ErrApprovalInvalid` when an approval ID was supplied) and emits **no** `l3_gateway_unavailable` event. The `l3_gateway_unavailable` event is emitted only when `NetGuard`/`NetAudit`/`AuditStore` are not configured; `EnsureNet` failed (rtnet image build failure, `/opt/pwnix-assets/pwnixnet` missing in rtw image, admin port/token conflict, `/admin/health` timeout); or `EnsureL3Network` failed (rtnet container not running, L3 subnet range exhausted, network name/labels conflict, collision-scan inspect error). Check `cmd/pwnixw` wiring (single `rtnet.AdminClient`, generated token, manager runner), dind logs/network list, and manager admin URL/port. |
| `l3_gateway_policy_failed` | Emitted only when the full-snapshot push (`pushL3Snapshot`) fails after compilation: listing L3 networks/conflicting network info failed, another active L3 engagement's stored compiled policy is missing/corrupt/disabled/fingerprint-mismatched, snapshot validation failed, rtnet `PushPolicy`/nft apply failed, or post-push persistence/invalidation failed. Compile-time policy denials (invalid/empty ports or target, insufficient scope rules, exclude fail-closed, no allow rules, >64 allow/DNS rules, invalid L3 caps) fail earlier in `compileGatewayPlan` with `ErrScopeDenied`/`ErrDenied` and emit no `l3_gateway_policy_failed` event. Inspect the bounded event reason; verify stored policies and engagement L3 fields were not changed since another engagement's last successful run. |
| `l3_audit_read_failed` | Cursor read, `/admin/audit` read or transactional cursor commit failed. Invocation is failed with artifacts retained and approval consumed; check admin URL/token/connectivity and `rtnet_audit_cursors`; request a new approval to retry. Do not expect silent audit drop. |
| DNS REFUSED/SERVFAIL or DNS rate-limited | QNAME not in `DNSAllow`, resolved IP outside allow CIDRs/blocked as dangerous, source not in segment CIDR (when no unique engagement mapping exists), no policy snapshot, or DNS token bucket exhausted (default 60/min burst 10). Verify domain/wildcard scope rules + explicit ports and rebuild via a new invocation. |
| Packets/connections unexpectedly dropped | L3 rate caps are active: defaults 100 pps/200 burst, 60 conn/min/10 burst, max concurrent 2, DNS 60/10. Check effective caps via `/api/v1/settings/rate-limits/effective-l3?engagement_id=...`; engagement override must be 0 or ≤ global; lowering global clamps pending approvals and invalidates them. |
| Approval rejected (`ErrApprovalInvalid`) after policy/cap/scope edit | Expected: L3 policy/caps/scope/image/args are part of the canonical approval hash. Request a fresh approval. Changing an engagement's L3 overrides also breaks stored-policy fingerprint rebuild for other engagements until re-run (fail closed). |
| `rtnet` container missing after `rtw` restart | Expected lazy behavior: next gateway invocation calls `EnsureNet`, which starts rtnet, reconnects it to existing L3 networks at `.2` alias `rtnet`, then pushes the complete snapshot rebuilt from store + L3 network list. Watch for stale `rtnet` container/token mismatch; `EnsureNet` removes a stale container before restart. |
| Live smoke `BLOCKED` / `Network unreachable` | Known Docker 29.10.2 dind limitation described above (endpoint gateway override not honored, IPAM gateway `.2` conflict). Do not claim live L3 pass; gateway tools remain fail-closed. Fake/unit suites validate policy/nftables/DNS/audit logic. |
| Admin API 401/403/404 | All admin endpoints require `Authorization: Bearer <PWNIX_RTNET_ADMIN_TOKEN>`; there is no unauthenticated health endpoint. 404 on unknown path; 405 wrong method. Token is generated/wired in `rtw`, not logged. |
| Admin API 409 on policy push | Snapshot version is not strictly greater than the current/accepted version. Executor uses `max(last+1, now.UnixNano())`; a restarted executor clock should be newer; inspect duplicate/stale clients. |
| nft apply failed / fail-closed drop | The applier restored last-good/base drop table. Check `nft` errors in rtnet logs, egress interface name (`PWNIX_RTNET_EGRESS_IFACE`, default `eth0`), admin port consistency (`PWNIX_RTNET_ADMIN_ADDR`; `cmd/pwnixnet` derives the nft input port from the address port and ignores `PWNIX_RTNET_ADMIN_PORT`), and Docker NET_ADMIN capability/sysctl ip_forward. |
| Subnet allocation exhausted | All 256 `/24` candidates in the engagement's bounded probe sequence overlap existing dind networks; remove stale `rt-l3-*` networks or inspect IPAM collisions. Allocation never widens outside `172.30.0.0/16`. |
| `l3_gateway_enabled` toggle/UI mismatch | `PUT /engagements/{id}/policy` replaces the policy fields and requires valid `approval_mode` (`risk_based`/`strict`); ensure clients send existing fields (the UI preserves cloud/phase3 fields) and check effective preview endpoint/audit events. |
