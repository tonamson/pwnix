# Pwnix Detection Coverage (Sigma matcher)

The detection-coverage building blocks assess, offline, how well a set of
SigmaHQ detection rules would catch the ATT&CK techniques exercised during a
run. They are pure, deterministic logic: they evaluate already-collected
telemetry against detection rules and produce a coverage report. They perform
**no command execution and no live log collection** — those producers (the
live collector, the atomic runner, and the `coverage_validate` tool wiring) are
separate and out of scope here.

See also: [Sigma rule ingestion](sigma-ingest.md) (if present),
[reports](reports.md), [ATT&CK Navigator export](navigator.md).

## Components

| Package symbol | Purpose |
|----------------|---------|
| `detection.ParseTelemetryJSONL` | Parse newline-delimited JSON telemetry for one source into a bounded, redacted `Batch`. |
| `detection.Matcher.Match` | Evaluate one bounded Sigma rule against normalized `Event`s, returning `Match`es. |
| `detection.BuildCoverageReport` | Map executed techniques + loaded rules + per-rule matches into per-technique coverage. |
| `detection.ComputeMetrics` | Derive benchmark-style coverage metrics (embeds `research.BenchmarkMetrics`). |
| `detection.BuildCoverageNavigator` | Render an ATT&CK Navigator layer via the single `report.BuildAttackNavigatorLayer`. |

## Telemetry parsing and redaction

`ParseTelemetryJSONL(source, data, maxBytes)` reads one JSONL line per event
(`{channel,event_id,timestamp,fields,raw}`), rejecting non-UTF-8 input and
malformed lines so a corrupt export is never silently treated as empty. It is
bounded: `maxBytes` defaults to 8 MiB and is capped at 32 MiB, with a
100,000-event limit; when a cap is reached the `Batch` is marked `Truncated`.

Every field value and the raw line are redacted before they enter an `Event`:
the whole value is tested against the shared secret heuristic (`looksSecretLike`)
and replaced wholesale on a hit — covering secret patterns that span whitespace
such as `password: …`, `Authorization: Bearer …` and PEM headers — and
standalone secret-like tokens (cloud keys, JWTs) embedded in an otherwise clean
line are scrubbed individually. Over-long values are truncated at a rune
boundary so no event ever carries a live credential forward.

## The bounded Sigma matcher

`Matcher.Match(rule, events)` supports a deliberately bounded subset of Sigma so
it can never silently mismatch:

- **Selection modifiers:** `contains`, `startswith`, `endswith`, `re`, `all`,
  `exists`. Default comparison is case-insensitive equality; `re` is RE2
  (no catastrophic backtracking) and length-capped.
- **Field semantics:** multiple fields in a selection are ANDed; a list value is
  ORed, unless `|all` makes it an AND; `|exists` checks presence; a `null` value
  matches an absent field.
- **Conditions:** `and`, `or`, `not`, parentheses, and the quantifiers
  `1 of …` / `all of …` over `them` or a `name*` prefix. Precedence is
  `not` > `and` > `or`.

Anything outside this grammar — an unsupported modifier, an aggregation/`near`
condition, an unknown selection, an unbalanced expression — returns
`ErrUnsupportedSigma` so the rule is **skipped**, never treated as a match. The
parser is bounded (token, selection and regex caps) and is covered by a Go
fuzz test (`FuzzSigmaMatcher`) asserting it never panics on adversarial input.

## Coverage report and metrics

`BuildCoverageReport(executed, rules, matches)` produces a deterministic,
per-technique status. `matches` is keyed by rule ID; a technique is
`detected` **only** when a supported rule for it produced at least one real
match — there is no heuristic detection. Statuses:

| Status | Meaning |
|--------|---------|
| `detected` | Technique executed and a supported rule matched its telemetry. |
| `missed` | Technique executed, a supported rule exists, but nothing matched. |
| `no_rule` | Technique executed but no rule maps to it. |
| `unsupported_rule` | Technique executed but its only rules use unsupported features. |
| `not_executed` | Technique was not executed (atomic/endpoint/telemetry unavailable). |

`Summary` gives the full status breakdown (summing to the technique total), and
`ComputeMetrics` adds benchmark-style counters — `RulesLoaded`, `RulesMatched`,
`RulesUnsupported`, and `DetectionRate = detected / (detected + missed)` —
while embedding the U5 `research.BenchmarkMetrics` conventions rather than
duplicating them.

## ATT&CK Navigator export

`BuildCoverageNavigator(report)` builds a grounded `report.Document` containing
**only executed techniques** and delegates to the single U4 layer builder
`report.BuildAttackNavigatorLayer`. Detected techniques score 100 and every
other executed technique scores 50, matching U4's existing verified/partial
score mapping; not-executed techniques are excluded. The output is
deterministic (sorted) and valid Navigator 4.x JSON.
