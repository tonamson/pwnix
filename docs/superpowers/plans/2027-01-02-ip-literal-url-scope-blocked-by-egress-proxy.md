# Plan: URL scope rule on an IP-literal host is blocked by the egress proxy (403 "target IP is not allowed")

2027-01-02 11:26 UTC, run `70976731-efc7-49a0-9d4d-c9b91c6e8993` (Juice Shop lab,
engagement `3c06096d-58bc-4c49-8fe0-4467636785af`).

## Symptom
Every exploit request to the lab died at the egress proxy. Finding
`13b2a99a` (info, `vuln_class=scope_denial`):

```
5 request/response pairs → HTTP 403 {"error":"target IP is not allowed"}
get_asset bf72954f → in_scope=false, scope_reason "no matching allow rule"
list_assets(scope_only=true) → total=0
```

Engagement state: scope rule `{type: url, value: "http://172.31.240.10:3000"}`,
asset `172.31.240.10` verified. So the target was in scope and still every
probe was refused → zero findings on Juice Shop.

## Repro (deterministic)
`internal/rtguard/server_test.go::TestProxyAllowsIPLiteralURLScope` — proxy with
one URL scope rule `http://127.0.0.1:<port>`, GET `/rest/products/search?q=apple`
through rtguard → `403 {"error":"target IP is not allowed"}` (upstream never hit).

## Root cause
`internal/rtguard/server.go::compileScopeMatchers` builds two matchers:

- `full` = all rules (used by `CheckURL` on the request URL), and
- `ipMatcher` = only `ip`/`cidr`/`port`/`exclude` rules (used by
  `selectValidatedIP` to decide whether a *resolved/typed IP* is allowed).

With an IP-literal URL rule the two disagree:

1. `CheckURL("http://172.31.240.10:3000/…")` → **allowed** (URL rule matches).
2. Because the host is an IP literal, the proxy takes the `target.IP != ""`
   branch and calls `selectValidatedIP(engagement.ipMatcher, [172.31.240.10], 3000)`.
3. `ipMatcher` contains no rules at all (a `url` rule is not copied into it) →
   `CheckHost` returns "no matching allow rule" → since 172.31.240.10 is a
   private address, the selection rejects it → 403.

So a URL rule on an IP-literal host can never pass the proxy; a URL rule on a
hostname passes (it resolves and uses the hostname path). `CheckHost` on the
`url` rule is also not implemented by design (`ruleMatchesHost` has no
`ScopeURL` case), so the fix belongs in the IP-matcher synthesis, not in
`CheckHost`.

## Fix (`internal/rtguard/server.go::compileScopeMatchers`)
For every `url` allow rule whose host parses as an IP literal, synthesize an
equivalent `ip` allow rule into `ipMatcher` carrying the URL's port:

```go
case domain.ScopeURL:
    target, terr := scope.ParseTarget(strings.TrimSpace(rule.Value))
    if terr != nil || net.ParseIP(target.Host) == nil { continue }
    ipRule := domain.ScopeRule{ID: rule.ID, Type: domain.ScopeIP, Value: target.Host}
    if target.Port > 0 { ipRule.Ports = strconv.Itoa(target.Port) }
    ipRules = append(ipRules, ipRule)
```

Hostname URL rules, CIDR/IP rules, excludes and port rules are unchanged.

## Test (RED → GREEN)
`TestProxyAllowsIPLiteralURLScope` — RED:
`Not equal: expected 200 actual 403 · body={"error":"target IP is not allowed"}`
→ GREEN: 200 + upstream body + 1 hit. `go test ./internal/rtguard/ ./internal/scope/` ok.

## Build / deploy
`pwnixguard` is baked into the rtw image (`/opt/pwnix-assets/pwnixguard`) and the
dind image `rtguard:local` is built from it only when absent
(`sandbox.Manager.EnsureImages`). The apk layer of the guard image cannot be
rebuilt offline here (`apk add ca-certificates=…` fails with no network), so
the running guard image was refreshed by committing the new binary:

```
docker compose build rtw
docker cp /tmp/pwnixguard.new dind:/root/pwnixguard.new && chmod 0755
docker create --name rtguard-new --entrypoint /usr/local/bin/pwnixguard rtguard:local
docker cp /root/pwnixguard.new rtguard-new:/usr/local/bin/pwnixguard
docker commit --change 'USER 65532:65532' --change 'ENTRYPOINT ["/usr/local/bin/pwnixguard"]' rtguard-new rtguard:local
docker compose restart rtw     # recreates the rtguard container from the new image
```

## Retest
Same run resumed; the next approval-gated `http_fetch` returned
`tool_result status=done` (event 11:26:44) instead of the 403 denial, and the
exploit nodes kept requesting approvals for real probes.

## Follow-ups found while doing this (not fixed)
1. `EnsureImages` rebuilds `rtguard:local` only when the image is **absent**; a
   new `pwnixguard` binary in rtw is silently ignored (same class as the stale
   sandbox image bug). Needs the same assets-digest label treatment.
2. When the guard image rebuild fails (offline apk), `rtw` logs
   `ensure sandbox images` ERROR and **exits** — a transient registry/network
   failure takes the whole worker down instead of degrading.
